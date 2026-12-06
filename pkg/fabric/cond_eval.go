package fabric

import (
	"fmt"
	"math"
	"net"
	"strings"
	"time"
	"unicode/utf8"
)

// condEnv is what a condition is evaluated against.
type condEnv struct {
	s     *Session
	vars  map[string]any
	scope map[string]any // variables bound by quantifiers
	// rowVars are quantifier variables that range over a row's list column
	// while a filter is being reduced.
	rowVars map[string]bool
	// collVars are the rowVars whose elements are rows of a child table, so
	// their fields can be read ("@c.expires").
	collVars map[string]bool
}

// rowName says how a path relates to the unknown row during filter
// reduction: touches is true when it reads the row, ok is false when it does
// so in a way that cannot be expressed (a field of a list element).
func (env *condEnv) rowName(path string) (name string, touches, ok bool) {
	root, rest, _ := strings.Cut(path, ".")
	if env.rowVars[root] {
		if rest == "" {
			return "@" + root, true, true
		}
		if env.collVars[root] {
			return "@" + path, true, true
		}
		return "", true, false
	}
	if isResourceField(path) {
		return path, true, true
	}
	return "", false, true
}

func (env *condEnv) dialect() string {
	if env.s == nil || env.s.dialect == "" {
		return DialectANSI
	}
	return env.s.dialect
}

func (env *condEnv) withRowVar(name string, coll bool) *condEnv {
	rv := map[string]bool{name: true}
	for k := range env.rowVars {
		rv[k] = true
	}
	cv := map[string]bool{}
	for k := range env.collVars {
		cv[k] = true
	}
	if coll {
		cv[name] = true
	}
	return &condEnv{s: env.s, vars: env.vars, scope: env.scope, rowVars: rv, collVars: cv}
}

type condResult struct {
	Status Status
	Node   *ProofNode
}

func (env *condEnv) lookup(path string) (any, bool) {
	root, _, _ := strings.Cut(path, ".")
	if env.scope != nil {
		if _, ok := env.scope[root]; ok {
			return lookupPath(env.scope, path)
		}
	}
	return lookupPath(env.vars, path)
}

func (env *condEnv) now() time.Time { return env.s.now }

// evalCond evaluates a condition with three-valued logic and builds the proof.
func evalCond(c Cond, env *condEnv) condResult {
	switch t := c.(type) {
	case *CCheck:
		return t.eval(env)
	case *CGroup:
		return t.eval(env)
	case *CQuant:
		return t.eval(env)
	case *CConst:
		return t.eval()
	case *CExpr:
		return t.eval(env)
	case *CUse:
		r := evalCond(t.Body, env)
		node := &ProofNode{Kind: "use", Name: t.Name, Status: r.Status, Detail: "condition " + t.Target, Children: []*ProofNode{r.Node}, Hint: r.Node.Hint}
		return condResult{r.Status, node}
	}
	return condResult{StUnknown, &ProofNode{Kind: "check", Name: c.Label(), Status: StUnknown, Detail: "node cannot be evaluated"}}
}

// ---- values -----------------------------------------------------------------

// toVal converts a runtime value to a typed value, using the field's declared
// type to interpret text as a time or duration where needed.
func toVal(raw any, hint Type) (Val, error) {
	switch t := raw.(type) {
	case string:
		switch hint.Kind {
		case TTime:
			tm, ok := asTime(t)
			if !ok {
				return Val{}, fmt.Errorf("%q is not a time", t)
			}
			return Val{T: tTime, Tm: tm}, nil
		case TDuration:
			d, err := parseDuration(t)
			if err != nil {
				return Val{}, fmt.Errorf("%q is not a duration", t)
			}
			return Val{T: tDuration, D: d}, nil
		case TNumber, TBool, TList:
			return Val{}, fmt.Errorf("is a string, expected %s", hint)
		}
		return Val{T: tString, S: t}, nil
	case bool:
		if hint.Kind != TAny && hint.Kind != TBool {
			return Val{}, fmt.Errorf("is a bool, expected %s", hint)
		}
		return Val{T: tBool, B: t}, nil
	case time.Time:
		return Val{T: tTime, Tm: t.UTC()}, nil
	case time.Duration:
		return Val{T: tDuration, D: t}, nil
	case []any, []string:
		if hint.Kind != TAny && hint.Kind != TList {
			return Val{}, fmt.Errorf("is a list, expected %s", hint)
		}
		var items []any
		switch l := t.(type) {
		case []any:
			items = l
		case []string:
			items = toAnySlice(l)
		}
		out := Val{T: listOf(TAny)}
		if hint.Kind == TList {
			out.T = hint
		}
		for _, it := range items {
			ev, err := toVal(it, Type{Kind: hint.Elem})
			if err != nil {
				return Val{}, fmt.Errorf("element %v: %v", it, err)
			}
			if out.T.Elem == TAny {
				out.T.Elem = ev.T.Kind
			}
			out.L = append(out.L, ev)
		}
		return out, nil
	case map[string]any:
		return Val{T: tObject, N: float64(len(t)), S: fmt.Sprint(len(t))}, nil
	}
	if f, ok := asFloat(raw); ok {
		if hint.Kind != TAny && hint.Kind != TNumber {
			return Val{}, fmt.Errorf("is a number, expected %s", hint)
		}
		return Val{T: tNumber, N: f}, nil
	}
	return Val{}, fmt.Errorf("has unsupported type %T", raw)
}

func fmtRaw(raw any) string {
	switch t := raw.(type) {
	case string:
		return fmt.Sprintf("%q", t)
	case []any:
		parts := make([]string, len(t))
		for i, e := range t {
			parts[i] = fmtRaw(e)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case []string:
		return fmtRaw(toAnySlice(t))
	case float64:
		return trimFloat(t)
	case map[string]any:
		return "{...}"
	}
	return fmt.Sprint(raw)
}

func valuesEqual(a, b Val) (bool, error) {
	if a.T.Kind != b.T.Kind {
		return false, fmt.Errorf("cannot compare %s with %s", a.T, b.T)
	}
	switch a.T.Kind {
	case TString:
		return a.S == b.S, nil
	case TNumber:
		return a.N == b.N, nil
	case TBool:
		return a.B == b.B, nil
	case TTime:
		return a.Tm.Equal(b.Tm), nil
	case TDuration:
		return a.D == b.D, nil
	}
	return false, fmt.Errorf("cannot compare %s values", a.T)
}

// order returns -1, 0 or 1.
func order(a, b Val) (int, error) {
	if a.T.Kind != b.T.Kind {
		return 0, fmt.Errorf("cannot order %s against %s", a.T, b.T)
	}
	cmp := func(less, greater bool) int {
		switch {
		case less:
			return -1
		case greater:
			return 1
		}
		return 0
	}
	switch a.T.Kind {
	case TNumber:
		return cmp(a.N < b.N, a.N > b.N), nil
	case TString:
		return cmp(a.S < b.S, a.S > b.S), nil
	case TTime:
		return cmp(a.Tm.Before(b.Tm), a.Tm.After(b.Tm)), nil
	case TDuration:
		return cmp(a.D < b.D, a.D > b.D), nil
	}
	return 0, fmt.Errorf("%s values have no order", a.T)
}

func listHas(l Val, x Val) (bool, error) {
	for _, e := range l.L {
		eq, err := valuesEqual(e, x)
		if err != nil {
			return false, err
		}
		if eq {
			return true, nil
		}
	}
	return false, nil
}

// applyOp evaluates the operator. right is the operand (a literal or the value
// of the `to` field); min and max serve between.
func applyOp(op Op, c *CCheck, left, right Val, now time.Time) (bool, error) {
	switch op {
	case OpEq, OpNe:
		eq, err := valuesEqual(left, right)
		return eq == (op == OpEq), err
	case OpLt, OpLe, OpGt, OpGe:
		o, err := order(left, right)
		if err != nil {
			return false, err
		}
		switch op {
		case OpLt:
			return o < 0, nil
		case OpLe:
			return o <= 0, nil
		case OpGt:
			return o > 0, nil
		}
		return o >= 0, nil
	case OpIn, OpNotIn:
		has, err := listHas(right, left)
		return has == (op == OpIn), err
	case OpContains, OpNotContains:
		var has bool
		if left.T.Kind == TString {
			has = strings.Contains(left.S, right.S)
		} else {
			var err error
			if has, err = listHas(left, right); err != nil {
				return false, err
			}
		}
		return has == (op == OpContains), nil
	case OpHasAny, OpHasAll, OpHasNone:
		hits := 0
		for _, r := range right.L {
			has, err := listHas(left, r)
			if err != nil {
				return false, err
			}
			if has {
				hits++
			}
		}
		switch op {
		case OpHasAny:
			return hits > 0, nil
		case OpHasAll:
			return hits == len(right.L), nil
		}
		return hits == 0, nil
	case OpStartsWith:
		return strings.HasPrefix(left.S, right.S), nil
	case OpEndsWith:
		return strings.HasSuffix(left.S, right.S), nil
	case OpGlob:
		return glob(right.S, left.S), nil
	case OpMatches:
		return c.re.MatchString(left.S), nil
	case OpBetween:
		lo, err := order(left, c.Min)
		if err != nil {
			return false, err
		}
		hi, err := order(left, c.Max)
		return lo >= 0 && hi <= 0, err
	case OpEmpty, OpNotEmpty:
		empty := false
		switch left.T.Kind {
		case TList:
			empty = len(left.L) == 0
		case TString:
			empty = left.S == ""
		case TObject:
			empty = left.S == "0"
		}
		return empty == (op == OpEmpty), nil
	case OpIsTrue:
		return left.B, nil
	case OpIsFalse:
		return !left.B, nil
	case OpBefore:
		return left.Tm.Before(right.Tm), nil
	case OpAfter:
		return left.Tm.After(right.Tm), nil
	case OpWithinLast:
		age := now.Sub(left.Tm)
		return age >= 0 && age <= right.D, nil
	case OpOlderThan:
		return now.Sub(left.Tm) > right.D, nil
	case OpInCIDR, OpNotInCIDR:
		ip := net.ParseIP(strings.TrimSpace(left.S))
		if ip == nil {
			return false, fmt.Errorf("%q is not an IP address", left.S)
		}
		in := false
		for _, n := range c.cidrs {
			if n.Contains(ip) {
				in = true
			}
		}
		return in == (op == OpInCIDR), nil
	case OpSubsetOf:
		for _, e := range left.L {
			has, err := listHas(right, e)
			if err != nil {
				return false, err
			}
			if !has {
				return false, nil
			}
		}
		return true, nil
	}
	return false, fmt.Errorf("unsupported operator %s", op)
}

// applyTransform applies a field transform. Times are read in UTC.
func applyTransform(name string, v Val, now time.Time) (Val, error) {
	num := func(f float64) (Val, error) { return Val{T: tNumber, N: f}, nil }
	switch name {
	case "len", "count":
		switch v.T.Kind {
		case TList:
			return num(float64(len(v.L)))
		case TString:
			return num(float64(utf8.RuneCountInString(v.S)))
		case TObject:
			return num(v.N)
		}
	case "lower":
		return Val{T: tString, S: strings.ToLower(v.S)}, nil
	case "upper":
		return Val{T: tString, S: strings.ToUpper(v.S)}, nil
	case "trim":
		return Val{T: tString, S: strings.TrimSpace(v.S)}, nil
	case "abs":
		return num(math.Abs(v.N))
	case "hour":
		return num(float64(v.Tm.UTC().Hour()))
	case "minute_of_day":
		return num(float64(v.Tm.UTC().Hour()*60 + v.Tm.UTC().Minute()))
	case "weekday":
		return Val{T: tString, S: weekdays[v.Tm.UTC().Weekday()]}, nil
	case "date":
		return Val{T: tString, S: v.Tm.UTC().Format("2006-01-02")}, nil
	case "age":
		return Val{T: tDuration, D: now.Sub(v.Tm)}, nil
	case "sum", "min", "max", "avg":
		if len(v.L) == 0 {
			if name == "sum" {
				return num(0)
			}
			return Val{}, fmt.Errorf("%s of an empty list", name)
		}
		acc := v.L[0].N
		sum := 0.0
		for _, e := range v.L {
			sum += e.N
			switch name {
			case "min":
				acc = math.Min(acc, e.N)
			case "max":
				acc = math.Max(acc, e.N)
			}
		}
		switch name {
		case "sum":
			return num(sum)
		case "avg":
			return num(sum / float64(len(v.L)))
		}
		return num(acc)
	}
	return Val{}, fmt.Errorf("transform %s does not apply to a %s", name, v.T)
}

// adjustRight applies scale and offset to the `to` operand.
func (c *CCheck) adjustRight(v Val) Val {
	switch v.T.Kind {
	case TNumber:
		if c.HasScale {
			v.N *= c.Scale
		}
		v.N += c.OffN
	case TDuration:
		if c.HasScale {
			v.D = time.Duration(float64(v.D) * c.Scale)
		}
		v.D += c.OffD
	case TTime:
		v.Tm = v.Tm.Add(c.OffD)
	}
	return v
}

// ---- leaves -----------------------------------------------------------------

func (c *CCheck) rightText() string {
	spec := opSpecs[c.Op]
	switch {
	case spec.shape == shapeNone:
		return ""
	case spec.shape == shapeBetween:
		return fmt.Sprintf("%s and %s", c.Min, c.Max)
	case c.To != "":
		return c.toText()
	}
	return c.Value.String()
}

func (c *CCheck) need(actual string) string {
	if c.Hint != "" {
		return c.Hint
	}
	spec := opSpecs[c.Op]
	s := "needs " + c.leftText() + " " + spec.text
	if spec.shape != shapeNone {
		s += " " + c.rightText()
	}
	if actual != "" {
		s += " (is " + actual + ")"
	}
	return s
}

func (c *CCheck) node(st Status, detail, hint string) condResult {
	return condResult{st, &ProofNode{Kind: "check", Name: c.Name, Status: st, Detail: detail, Hint: hint}}
}

func (c *CCheck) onMissing(what string) condResult {
	detail := what + " is missing"
	switch c.Missing {
	case StPass:
		return c.node(StPass, detail+" (allowed by missing pass)", "")
	case StFail:
		return c.node(StFail, detail, "needs "+what)
	}
	return c.node(StUnknown, detail, "needs "+what+" to be known")
}

// readHint is the type the raw field value should be read as.
func (c *CCheck) readHint() Type {
	hint := c.rtype
	if c.Transform != "" {
		if ts := transformSpecs[c.Transform]; hint.Kind == TAny {
			hint = ts.in
		}
		return hint
	}
	if hint.Kind == TAny { // untyped data: the operator or literal says what it must be
		switch {
		case c.Op == OpBefore || c.Op == OpAfter || c.Op == OpWithinLast || c.Op == OpOlderThan:
			hint = tTime
		case c.Value.T.Kind == TTime || c.Min.T.Kind == TTime:
			hint = tTime
		case c.Value.T.Kind == TDuration:
			hint = tDuration
		case c.OffD != 0 && c.To != "": // time arithmetic on the other side
			hint = tTime
		}
	}
	return hint
}

func (c *CCheck) eval(env *condEnv) condResult {
	spec := opSpecs[c.Op]
	raw, present := env.lookup(c.Field)
	present = present && raw != nil
	switch c.Op {
	case OpExists:
		return c.presence(present, true)
	case OpMissing:
		return c.presence(present, false)
	}
	if !present {
		return c.onMissing(c.Field)
	}
	hint := c.readHint()
	left, err := toVal(raw, hint)
	if err != nil {
		return c.node(StUnknown, fmt.Sprintf("%s %v", c.Field, err), "needs "+c.Field+" to be a "+hint.String())
	}
	if c.Transform != "" {
		if left, err = applyTransform(c.Transform, left, env.now()); err != nil {
			return c.node(StUnknown, fmt.Sprintf("%s: %v", c.leftText(), err), "")
		}
	}
	actualVal := left
	if c.IgnoreCase {
		left = lowerVal(left)
	}
	var right Val
	switch {
	case spec.shape == shapeValue && c.To != "":
		rraw, ok := env.lookup(c.To)
		if !ok || rraw == nil {
			return c.onMissing(c.To)
		}
		want := spec.right(left.T)
		if want.Kind == TAny {
			want = Type{}
		}
		rv, err := toVal(rraw, want)
		if err != nil {
			return c.node(StUnknown, fmt.Sprintf("%s %v", c.To, err), "")
		}
		right = c.adjustRight(rv)
		if c.IgnoreCase {
			right = lowerVal(right)
		}
	case spec.shape == shapeValue:
		right = c.Value
	}
	ok, err := applyOp(c.Op, c, left, right, env.now())
	if err != nil {
		return c.node(StUnknown, fmt.Sprintf("%s: %v", c.leftText(), err), "")
	}
	actual := fmtVal(actualVal)
	text := spec.text
	switch {
	case ok && spec.shape == shapeNone:
		return c.node(StPass, fmt.Sprintf("%s %s", c.leftText(), text), "")
	case ok:
		return c.node(StPass, fmt.Sprintf("%s = %s %s %s", c.leftText(), actual, text, c.resolvedRight(right)), "")
	case spec.shape == shapeNone:
		return c.node(StFail, fmt.Sprintf("%s = %s, so it %s is false", c.leftText(), actual, text), c.need(actual))
	}
	return c.node(StFail, fmt.Sprintf("%s = %s, but needs %s %s", c.leftText(), actual, text, c.resolvedRight(right)), c.need(actual))
}

// fmtVal renders a typed value for explanations.
func fmtVal(v Val) string {
	if v.T.Kind == TObject {
		return "{...}"
	}
	return v.String()
}

func (c *CCheck) resolvedRight(right Val) string {
	switch {
	case opSpecs[c.Op].shape == shapeBetween:
		return fmt.Sprintf("%s and %s", c.Min, c.Max)
	case c.To != "":
		return fmt.Sprintf("%s (%s)", c.toText(), right)
	}
	return right.String()
}

func (c *CCheck) presence(present, wantPresent bool) condResult {
	ok := present == wantPresent
	text := opSpecs[c.Op].text
	switch {
	case ok:
		return c.node(StPass, fmt.Sprintf("%s %s", c.Field, text), "")
	case wantPresent:
		return c.node(StFail, fmt.Sprintf("%s is missing", c.Field), "needs "+c.Field)
	}
	return c.node(StFail, fmt.Sprintf("%s is present", c.Field), "needs "+c.Field+" to be absent")
}

// ---- constants and opaque string expressions ----------------------------------

func (c *CConst) eval() condResult {
	st := StFail
	if c.Value {
		st = StPass
	}
	return condResult{st, &ProofNode{Kind: "const", Name: c.Name, Status: st, Detail: "constant " + c.String()}}
}

func (c *CExpr) eval(env *condEnv) condResult {
	node := func(st Status, detail, hint string) condResult {
		return condResult{st, &ProofNode{Kind: "expr", Name: c.Name, Status: st, Detail: detail, Hint: hint}}
	}
	var missing []string
	for _, f := range c.fields {
		if v, ok := env.lookup(f); !ok || v == nil {
			missing = append(missing, f)
		}
	}
	if len(missing) > 0 {
		switch c.Missing {
		case StPass:
		case StFail:
			return node(StFail, "missing "+quoteList(missing), "needs "+strings.Join(missing, ", "))
		default:
			return node(StUnknown, "missing "+quoteList(missing), "needs "+strings.Join(missing, ", ")+" to be known")
		}
	}
	vars := env.vars
	if len(env.scope) > 0 {
		vars = copyMap(env.vars)
		for k, v := range env.scope {
			vars[k] = v
		}
	}
	ok, err := env.s.evalBool(c.Raw, vars)
	if err != nil {
		return node(StUnknown, "cannot evaluate: "+err.Error(), "")
	}
	if ok {
		return node(StPass, c.Raw, "")
	}
	return node(StFail, "not satisfied: "+c.Raw, "requires "+c.Raw)
}

// ---- groups -----------------------------------------------------------------

func (g *CGroup) eval(env *condEnv) condResult {
	node := &ProofNode{Kind: string(g.Kind), Name: g.Name}
	statuses := make([]Status, len(g.Kids))
	for i, k := range g.Kids {
		r := evalCond(k, env)
		node.Children = append(node.Children, r.Node)
		statuses[i] = r.Status
	}
	st := aggregate(g.Kind, g.K, g.K2, statuses)
	node.Status = st
	pass := 0
	for _, s := range statuses {
		if s == StPass {
			pass++
		}
	}
	node.Detail = fmt.Sprintf("%d of %d pass", pass, len(statuses))
	if st < StPass {
		node.Hint = groupHint(g.Kind, g.K, g.K2, node.Children)
	}
	return condResult{st, node}
}

// groupHint says what would make a group pass, from its children's hints.
func groupHint(kind GroupKind, k, k2 int, kids []*ProofNode) string {
	var hints []string
	failing := func() []string {
		var out []string
		for _, c := range kids {
			if c.Status < StPass && c.Hint != "" {
				out = append(out, c.Hint)
			}
		}
		return out
	}
	pass := 0
	for _, c := range kids {
		if c.Status == StPass {
			pass++
		}
	}
	switch kind {
	case GAll:
		return strings.Join(failing(), "; ")
	case GAny:
		for _, c := range kids {
			if c.Hint != "" {
				hints = append(hints, c.Hint)
			}
		}
		if len(hints) > 1 {
			return "one of: " + strings.Join(hints, " | ")
		}
		return strings.Join(hints, "")
	case GAtLeast, GMajority:
		need := k
		if kind == GMajority {
			need = len(kids)/2 + 1
		}
		return fmt.Sprintf("%d of: %s", need, strings.Join(failing(), " | "))
	case GNone:
		for _, c := range kids {
			if c.Status == StPass {
				hints = append(hints, c.Name+" must not hold ("+c.Detail+")")
			}
		}
		return strings.Join(hints, "; ")
	case GImplies:
		// premise holds but the conclusion does not
		return fmt.Sprintf("when %s holds, %s must too: %s", kids[0].Name, kids[1].Name, kids[1].Hint)
	case GIff:
		return fmt.Sprintf("%s and %s must either both hold or both fail", kids[0].Name, kids[1].Name)
	}
	return fmt.Sprintf("needs %s of %d to pass (%d do)", phrase(kind, k, k2, len(kids)), len(kids), pass)
}

// ---- quantifiers ------------------------------------------------------------

func (q *CQuant) eval(env *condEnv) condResult {
	node := &ProofNode{Kind: string(q.Kind), Name: q.Name}
	raw, present := env.lookup(q.Over)
	if !present || raw == nil {
		node.Status, node.Detail, node.Hint = StUnknown, q.Over+" is missing", "needs "+q.Over+" to be known"
		return condResult{StUnknown, node}
	}
	var items []any
	switch l := raw.(type) {
	case []any:
		items = l
	case []string:
		items = toAnySlice(l)
	default:
		node.Status, node.Detail = StUnknown, fmt.Sprintf("%s is not a list", q.Over)
		return condResult{StUnknown, node}
	}
	var statuses []Status
	hits := 0
	for i, it := range items {
		scope := map[string]any{}
		for k, v := range env.scope {
			scope[k] = v
		}
		scope[q.As] = it
		inner := &condEnv{s: env.s, vars: env.vars, scope: scope}
		r := evalCond(q.Body, inner)
		r.Node.Name = fmt.Sprintf("%s[%d]", q.As, i)
		node.Children = append(node.Children, r.Node)
		if r.Status == StPass {
			hits++
		}
		statuses = append(statuses, r.Status)
	}
	if q.Kind == GAtLeast || q.Kind == GAtMost || q.Kind == GExactly || q.Kind == GBounded {
		// counts larger than the list can never be met; the range handles it
	}
	st := aggregate(q.Kind, q.K, q.K2, statuses)
	node.Status = st
	node.Detail = fmt.Sprintf("%d of %d elements of %s satisfy %s", hits, len(items), q.Over, q.Body.Label())
	if st < StPass {
		need := phrase(q.Kind, q.K, q.K2, len(items))
		switch q.Kind {
		case GNone:
			node.Hint = fmt.Sprintf("needs no element of %s to satisfy %s (%d do)", q.Over, q.Body.Label(), hits)
		case GAll:
			node.Hint = fmt.Sprintf("needs every element of %s to satisfy %s (%d of %d do)", q.Over, q.Body.Label(), hits, len(items))
		case GAny:
			if len(items) == 0 {
				node.Hint = "needs at least one element in " + q.Over
			} else {
				node.Hint = fmt.Sprintf("needs some element of %s to satisfy %s", q.Over, q.Body.Label())
			}
		default:
			node.Hint = fmt.Sprintf("needs %s of the %d elements of %s to satisfy %s (%d do)", need, len(items), q.Over, q.Body.Label(), hits)
		}
	}
	return condResult{st, node}
}
