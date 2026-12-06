package fabric

import (
	"fmt"
	"math"
	"math/big"
	"sort"
	"strings"
)

// Connects the theories (finite automata for text, linear arithmetic for
// numbers) to the condition solver. A check the theories can express becomes a
// theory literal; one they cannot stays an opaque proposition, so the solver
// is never wrong, only less decisive.

// theoryCheckF translates a check into a formula over the theories, or returns
// nil when the check is not one of theirs.
func theoryCheckF(c *CCheck, neg bool) *fnode {
	if c.Missing != StUnknown {
		return nil
	}
	if f := textCheckF(c, neg); f != nil {
		return f
	}
	if f := absCheckF(c, neg); f != nil {
		return f
	}
	if f := textPairF(c, neg); f != nil {
		return f
	}
	return linearCheckF(c, neg)
}

// ---- text -------------------------------------------------------------------

// stringOnlyOps are the operators on text that the plain value domain cannot
// express; they always go through an automaton.
var stringOnlyOps = map[Op]bool{
	OpStartsWith: true, OpEndsWith: true, OpContains: true, OpNotContains: true,
	OpGlob: true, OpMatches: true, OpEmpty: true, OpNotEmpty: true,
}

func textCheckF(c *CCheck, neg bool) *fnode {
	if c.To != "" {
		return nil
	}
	tr := c.Transform
	switch tr {
	case "", "lower", "upper", "trim", "len":
	default:
		return nil
	}
	var d *dfa
	var err error
	switch {
	case tr == "len":
		if c.rtype.Kind != TString || c.IgnoreCase {
			return nil
		}
		d, err = lenLang(c)
	default:
		switch {
		case c.rtype.Kind == TString:
		case c.rtype.Kind == TAny && tr != "":
		default:
			return nil
		}
		if tr == "" && !c.IgnoreCase && !stringOnlyOps[c.Op] {
			return nil // plain comparisons stay in the value domain
		}
		d, err = valueLang(c)
	}
	if err != nil || d == nil {
		return nil
	}
	if neg {
		d = d.complement()
	}
	if c.IgnoreCase {
		d = preimageDFA(d, lowerMap)
	}
	switch tr {
	case "lower":
		d = preimageDFA(d, lowerMap)
	case "upper":
		d = preimageDFA(d, upperMap)
	case "trim":
		if d, err = trimPreimage(d); err != nil {
			return nil
		}
	}
	return fLit(&lit{path: c.Field, lang: d})
}

// valueLang is the language of texts for which the check's operator holds.
func valueLang(c *CCheck) (*dfa, error) {
	text := c.Value.T.Kind == TString
	switch c.Op {
	case OpEq, OpNe:
		if !text {
			return nil, errUnsupportedRegex
		}
		d, err := dfaLiteral(c.Value.S)
		if err == nil && c.Op == OpNe {
			d = d.complement()
		}
		return d, err
	case OpIn, OpNotIn:
		if !theoryList(c.Value) {
			return nil, errUnsupportedRegex
		}
		ws := make([]string, 0, len(c.Value.L))
		for _, v := range c.Value.L {
			if v.T.Kind != TString {
				return nil, errUnsupportedRegex
			}
			ws = append(ws, v.S)
		}
		d, err := dfaWords(ws)
		if err == nil && c.Op == OpNotIn {
			d = d.complement()
		}
		return d, err
	case OpLt:
		return lexOf(c.Value, true, false)
	case OpLe:
		return lexOf(c.Value, true, true)
	case OpGt:
		return lexOf(c.Value, false, false)
	case OpGe:
		return lexOf(c.Value, false, true)
	case OpBetween:
		if c.Min.T.Kind != TString || c.Max.T.Kind != TString {
			return nil, errUnsupportedRegex
		}
		a, err := dfaLex(c.Min.S, false, true)
		if err != nil {
			return nil, err
		}
		b, err := dfaLex(c.Max.S, true, true)
		if err != nil {
			return nil, err
		}
		return intersect(a, b)
	case OpStartsWith, OpEndsWith, OpContains, OpNotContains:
		if !text {
			return nil, errUnsupportedRegex
		}
		d, err := dfaAffix(c.Value.S, c.Op == OpStartsWith, c.Op == OpEndsWith)
		if err == nil && c.Op == OpNotContains {
			d = d.complement()
		}
		return d, err
	case OpGlob:
		// the runtime reads `?` as one byte, the solver reads runes
		if !text || strings.ContainsRune(c.Value.S, '?') {
			return nil, errUnsupportedRegex
		}
		return dfaGlob(c.Value.S)
	case OpMatches:
		if c.re == nil {
			return nil, errUnsupportedRegex
		}
		return dfaRegex(c.re.String())
	case OpEmpty, OpNotEmpty:
		d, err := dfaLiteral("")
		if err == nil && c.Op == OpNotEmpty {
			d = d.complement()
		}
		return d, err
	}
	return nil, errUnsupportedRegex
}

func lexOf(v Val, less, orEqual bool) (*dfa, error) {
	if v.T.Kind != TString {
		return nil, errUnsupportedRegex
	}
	return dfaLex(v.S, less, orEqual)
}

// lenLang is the language of texts whose length in runes satisfies the check.
func lenLang(c *CCheck) (*dfa, error) {
	empty := func() (*dfa, error) { return univDFA(false, realRunes), nil }
	const top = math.MaxInt32
	lo, hi := 0, top
	num := func(v Val) (float64, bool) {
		return v.N, v.T.Kind == TNumber && !math.IsNaN(v.N) && !math.IsInf(v.N, 0) && math.Abs(v.N) < 1e9
	}
	switch c.Op {
	case OpBetween:
		a, ok1 := num(c.Min)
		b, ok2 := num(c.Max)
		if !ok1 || !ok2 {
			return nil, errUnsupportedRegex
		}
		lo, hi = int(math.Ceil(a)), int(math.Floor(b))
	case OpEq, OpNe, OpLt, OpLe, OpGt, OpGe:
		v, ok := num(c.Value)
		if !ok {
			return nil, errUnsupportedRegex
		}
		switch c.Op {
		case OpEq, OpNe:
			if v != math.Floor(v) {
				if c.Op == OpEq {
					return empty()
				}
				return univDFA(true, realRunes), nil
			}
			lo, hi = int(v), int(v)
		case OpLt:
			hi = int(math.Ceil(v)) - 1
		case OpLe:
			hi = int(math.Floor(v))
		case OpGt:
			lo = int(math.Floor(v)) + 1
		case OpGe:
			lo = int(math.Ceil(v))
		}
	default:
		return nil, errUnsupportedRegex
	}
	if lo < 0 {
		lo = 0
	}
	var d *dfa
	var err error
	switch {
	case hi < lo:
		d, err = empty()
	case hi == top:
		d, err = dfaLen(lo, -1)
	default:
		d, err = dfaLen(lo, hi)
	}
	if err == nil && c.Op == OpNe {
		d = d.complement()
	}
	return d, err
}

// langWitness finds a text satisfying every language on the field and every
// plain constraint the field also carries.
func (d *fieldDomain) langWitness() (Val, bool) {
	cur := univDFA(true, realRunes)
	meet := func(x *dfa, err error) bool {
		if err != nil {
			d.langApprox = true
			return true
		}
		n, err := intersect(cur, x)
		if err != nil {
			d.langApprox = true
			return true
		}
		cur = n
		return !cur.isEmpty()
	}
	for _, l := range d.langs {
		if !meet(l, nil) {
			return Val{}, false
		}
	}
	if d.eqSet {
		ws := make([]string, 0, len(d.eq))
		for _, v := range d.eq {
			ws = append(ws, v.S)
		}
		x, err := dfaWords(ws)
		if !meet(x, err) {
			return Val{}, false
		}
	}
	if len(d.ne) > 0 {
		ws := make([]string, 0, len(d.ne))
		for _, v := range d.ne {
			ws = append(ws, v.S)
		}
		x, err := dfaWords(ws)
		if err == nil {
			x = x.complement()
		}
		if !meet(x, err) {
			return Val{}, false
		}
	}
	if d.lo != nil {
		x, err := dfaLex(d.lo.S, false, d.loInc)
		if !meet(x, err) {
			return Val{}, false
		}
	}
	if d.hi != nil {
		x, err := dfaLex(d.hi.S, true, d.hiInc)
		if !meet(x, err) {
			return Val{}, false
		}
	}
	w, ok := cur.shortest()
	if !ok {
		if d.langApprox {
			return Val{T: tString, S: "x"}, true
		}
		return Val{}, false
	}
	return Val{T: tString, S: w}, true
}

// shortest returns a shortest accepted word.
func (d *dfa) shortest() (string, bool) {
	type back struct {
		from int
		r    rune
	}
	prev := make([]*back, d.n())
	seen := make([]bool, d.n())
	seen[d.start] = true
	queue := []int{d.start}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		if d.acc[s] {
			var rs []rune
			for p := prev[s]; p != nil; p = prev[p.from] {
				rs = append(rs, p.r)
				if p.from == d.start {
					break
				}
			}
			for i, j := 0, len(rs)-1; i < j; i, j = i+1, j-1 {
				rs[i], rs[j] = rs[j], rs[i]
			}
			return string(rs), true
		}
		for _, e := range d.edges[s] {
			if e.set.isEmpty() || seen[e.to] {
				continue
			}
			seen[e.to] = true
			prev[e.to] = &back{s, e.set.pick()}
			queue = append(queue, e.to)
		}
	}
	return "", false
}

// ---- numbers ----------------------------------------------------------------

var flipOp = map[Op]Op{OpEq: OpNe, OpNe: OpEq, OpLt: OpGe, OpGe: OpLt, OpLe: OpGt, OpGt: OpLe}

func finite(f float64) bool { return !math.IsNaN(f) && !math.IsInf(f, 0) }

// absCheckF handles abs(field) compared with a constant:
// |x| < c is -c < x < c, |x| > c is x < -c or x > c, and so on.
func absCheckF(c *CCheck, neg bool) *fnode {
	if c.Transform != "abs" || c.To != "" || c.IgnoreCase || c.rtype.Kind != TNumber ||
		c.Value.T.Kind != TNumber || !finite(c.Value.N) {
		return nil
	}
	op := c.Op
	if _, ok := flipOp[op]; !ok {
		return nil
	}
	if neg {
		op = flipOp[op]
	}
	v := c.Value.N
	x := func(o Op, f float64) *fnode {
		return fLit(&lit{path: c.Field, op: o, vals: []Val{{T: tNumber, N: f}}})
	}
	present := fLit(&lit{path: c.Field, op: OpExists})
	if v < 0 { // an absolute value is never negative
		switch op {
		case OpGt, OpGe, OpNe:
			return present
		}
		return fFalse
	}
	switch op {
	case OpEq:
		return fOr(x(OpEq, v), x(OpEq, -v))
	case OpNe:
		return fAnd(x(OpNe, v), x(OpNe, -v))
	case OpLt:
		return fAnd(x(OpLt, v), x(OpGt, -v))
	case OpLe:
		return fAnd(x(OpLe, v), x(OpGe, -v))
	case OpGt:
		return fOr(x(OpGt, v), x(OpLt, -v))
	}
	if v == 0 { // abs >= 0 holds for any number
		return present
	}
	return fOr(x(OpGe, v), x(OpLe, -v))
}

// linearCheckF handles a comparison of two number fields,
// field op scale*to + offset.
func linearCheckF(c *CCheck, neg bool) *fnode {
	if c.To == "" || c.Transform != "" || c.IgnoreCase || c.rtype.Kind != TNumber {
		return nil
	}
	if _, ok := flipOp[c.Op]; !ok {
		return nil
	}
	scale := 1.0
	if c.HasScale {
		scale = c.Scale
	}
	if !finite(scale) || !finite(c.OffN) {
		return nil
	}
	op := c.Op
	if neg {
		op = flipOp[op]
	}
	return fLit(&lit{path: c.Field, op: op, to: c.To, scale: scale, off: c.OffN})
}

func ratOf(f float64) *big.Rat { return new(big.Rat).SetFloat64(f) }

// solveLinear decides the number fields tied together by field-to-field
// comparisons, with the constant bounds they also carry. A field restricted to
// a finite set (in [..]) is decided by trying each member.
func solveLinear(doms map[string]*fieldDomain, lins []*lit, linked map[string]bool) (bool, []string, map[string]Val, bool) {
	paths := make([]string, 0, len(linked))
	for p := range linked {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var base []*linCons
	mk := func(rel linRel, k *big.Rat, terms map[string]*big.Rat) *linCons {
		c := newLin(rel)
		c.k.Set(k)
		for v, co := range terms {
			c.add(v, co)
		}
		return c
	}
	zero := new(big.Rat)
	for _, l := range lins {
		terms := map[string]*big.Rat{}
		k := new(big.Rat)
		if l.terms != nil {
			for p, c := range l.terms {
				r := ratOf(c)
				if r == nil {
					return true, nil, nil, true
				}
				terms[p] = r
			}
			if k = ratOf(l.k); k == nil {
				return true, nil, nil, true
			}
		} else {
			s, o := ratOf(l.scale), ratOf(l.off)
			if s == nil || o == nil {
				return true, nil, nil, true
			}
			terms[l.path] = big.NewRat(1, 1)
			if cur, ok := terms[l.to]; ok {
				terms[l.to] = new(big.Rat).Sub(cur, s)
			} else {
				terms[l.to] = new(big.Rat).Neg(s)
			}
			k = new(big.Rat).Neg(o)
		}
		neg := func() (map[string]*big.Rat, *big.Rat) {
			nt := map[string]*big.Rat{}
			for v, co := range terms {
				nt[v] = new(big.Rat).Neg(co)
			}
			return nt, new(big.Rat).Neg(k)
		}
		switch l.op {
		case OpEq:
			base = append(base, mk(relEq, k, terms))
		case OpNe:
			base = append(base, mk(relNe, k, terms))
		case OpLt:
			base = append(base, mk(relLt, k, terms))
		case OpLe:
			base = append(base, mk(relLe, k, terms))
		case OpGt:
			nt, nk := neg()
			base = append(base, mk(relLt, nk, nt))
		case OpGe:
			nt, nk := neg()
			base = append(base, mk(relLe, nk, nt))
		}
	}
	type branch struct {
		path string
		vals []float64
	}
	var branches []branch
	for _, p := range paths {
		d := doms[p]
		if d.bad {
			return false, nil, nil, false
		}
		if d.eqSet {
			var vs []float64
			for _, v := range d.eq {
				if !containsVal(d.ne, v) && d.inBounds(v) && finite(v.N) {
					vs = append(vs, v.N)
				}
			}
			if len(vs) == 0 {
				return false, nil, nil, false
			}
			branches = append(branches, branch{p, vs})
			continue
		}
		one := big.NewRat(1, 1)
		if d.lo != nil {
			r := ratOf(d.lo.N)
			if r == nil {
				return true, nil, nil, true
			}
			rel := relLe
			if !d.loInc {
				rel = relLt
			}
			base = append(base, mk(rel, r, map[string]*big.Rat{p: new(big.Rat).Neg(one)}))
		}
		if d.hi != nil {
			r := ratOf(d.hi.N)
			if r == nil {
				return true, nil, nil, true
			}
			rel := relLe
			if !d.hiInc {
				rel = relLt
			}
			base = append(base, mk(rel, new(big.Rat).Neg(r), map[string]*big.Rat{p: one}))
		}
		for _, v := range d.ne {
			r := ratOf(v.N)
			if r == nil {
				continue
			}
			base = append(base, mk(relNe, new(big.Rat).Neg(r), map[string]*big.Rat{p: one}))
		}
	}
	_ = zero

	tries := 0
	var result map[string]*big.Rat
	var try func(i int, cons []*linCons) bool
	try = func(i int, cons []*linCons) bool {
		if i == len(branches) {
			tries++
			res, m := lraSolve(cons, true)
			if res == lraSat {
				result = m
				return true
			}
			return false
		}
		b := branches[i]
		for _, f := range b.vals {
			if tries > 4096 {
				return false
			}
			next := append(append([]*linCons(nil), cons...),
				mk(relEq, new(big.Rat).Neg(ratOf(f)), map[string]*big.Rat{b.path: big.NewRat(1, 1)}))
			if try(i+1, next) {
				return true
			}
		}
		return false
	}
	if !try(0, base) {
		if tries > 4096 {
			return true, nil, nil, true // gave up: possibly satisfiable
		}
		return false, nil, nil, false
	}
	values := map[string]Val{}
	var model []string
	for _, p := range paths {
		r := result[p]
		if r == nil {
			r = new(big.Rat)
		}
		f, _ := r.Float64()
		v := Val{T: tNumber, N: f}
		values[p] = v
		model = append(model, fmt.Sprintf("%s = %s", p, v))
	}
	return true, model, values, false
}

// ---- quantifiers ------------------------------------------------------------

// quantFeasible reports whether some list can make the quantifier pass (or,
// with neg, definitely fail). The elements are independent: each one can make
// the body pass, fail, or come out unknown, and the combinator's range decides
// whether some mix of them at some length works. A false answer is a proof
// that the quantifier is never true (or never false) whatever the list holds;
// a true answer says only that it might be, so the quantifier stays a free
// proposition for the rest of the formula, which may tie its body to fields
// outside the element.
func quantFeasible(q *CQuant, neg bool) bool {
	if q.Body == nil {
		return true
	}
	canPass := !solveF(toF(q.Body, false)).isUnsat()
	canFail := !solveF(toF(q.Body, true)).isUnsat()
	_, constant := q.Body.(*CConst)
	canUnknown := !constant
	top := max(q.K, q.K2) + 4
	top = min(max(top, 6), 40)
	for n := 0; n <= top; n++ {
		lo, hi, ok := countRange(q.Kind, q.K, q.K2, n)
		if !ok {
			return true
		}
		for p := 0; p <= n; p++ {
			if p > 0 && !canPass {
				break
			}
			for f := 0; f <= n-p; f++ {
				if f > 0 && !canFail {
					break
				}
				if n-p-f > 0 && !canUnknown {
					continue
				}
				passes := p >= lo && n-f <= hi
				fails := n-f < lo || p > hi
				if (!neg && passes) || (neg && fails) {
					return true
				}
			}
		}
	}
	return false
}

func (s Sat) isUnsat() bool { return !s.Satisfiable && !s.Unknown }

// linPaths lists the fields a linear literal reads.
func linPaths(l *lit) []string {
	if l.terms == nil {
		return []string{l.path, l.to}
	}
	out := make([]string, 0, len(l.terms))
	for p := range l.terms {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// linearExprF recognizes a string expression that compares two sums of
// number fields and constants, such as `a + b > 2` or `2*x - y <= 10`.
func linearExprF(e *CExpr, neg bool) *fnode {
	if e.Missing != StUnknown {
		return nil
	}
	toks, err := lexExpr(e.Raw)
	if err != nil {
		return nil
	}
	terms := map[string]float64{}
	k := 0.0
	var cmp Op
	side := 1.0 // +1 left of the comparison, -1 right
	sign := 1.0
	i := 0
	expectTerm := true
	for ; toks[i].kind != "eof"; i++ {
		t := toks[i]
		if !expectTerm {
			switch {
			case t.kind == "op" && (t.text == "+" || t.text == "-"):
				sign = 1
				if t.text == "-" {
					sign = -1
				}
				expectTerm = true
			case t.kind == "op" && cmp == "":
				op, ok := map[string]Op{"==": OpEq, "!=": OpNe, "<": OpLt, "<=": OpLe, ">": OpGt, ">=": OpGe}[t.text]
				if !ok {
					return nil
				}
				cmp, side, sign, expectTerm = op, -1, 1, true
			default:
				return nil
			}
			continue
		}
		expectTerm = false
		coef := 1.0
		path := ""
		take := func(t exprTok) bool {
			switch t.kind {
			case "num":
				coef *= t.num
			case "ident":
				if path != "" || !pathPattern.MatchString(t.text) {
					return false
				}
				path = t.text
			default:
				return false
			}
			return true
		}
		if !take(t) {
			return nil
		}
		if toks[i+1].kind == "op" && toks[i+1].text == "*" {
			if !take(toks[i+2]) {
				return nil
			}
			i += 2
		}
		if path == "" {
			k += side * sign * coef
		} else {
			terms[path] += side * sign * coef
		}
	}
	if expectTerm || cmp == "" || !finite(k) {
		return nil
	}
	for p, c := range terms {
		if c == 0 {
			delete(terms, p)
		} else if !finite(c) {
			return nil
		}
	}
	if len(terms) == 0 {
		return nil
	}
	if neg {
		cmp = flipOp[cmp]
	}
	var first string
	for p := range terms {
		if first == "" || p < first {
			first = p
		}
	}
	return fLit(&lit{path: first, op: cmp, terms: terms, k: k})
}

// ---- text compared between two fields ------------------------------------------

// textPairF handles `a == b` and `a != b` for two text fields.
func textPairF(c *CCheck, neg bool) *fnode {
	if c.To == "" || c.Transform != "" || c.IgnoreCase || c.rtype.Kind != TString || (c.Op != OpEq && c.Op != OpNe) {
		return nil
	}
	op := c.Op
	if neg {
		op = flipOp[op]
	}
	return fLit(&lit{path: c.Field, op: op, to: c.To, text: true})
}

// solveTied decides the text fields tied together by == and != between fields.
// Fields that must be equal form a class, which is decided as one field with the
// constraints of all its members. A != between two classes is satisfied by
// choosing different witnesses; the solver claims "unsatisfiable" only when that
// is provably impossible (the same class, an empty class, or two classes that
// can only be the same single value), and otherwise answers "possibly".
func solveTied(doms map[string]*fieldDomain, pairs []*lit) (bool, []string, map[string]Val, bool) {
	parent := map[string]string{}
	var find func(x string) string
	find = func(x string) string {
		if p, ok := parent[x]; ok && p != x {
			r := find(p)
			parent[x] = r
			return r
		}
		parent[x] = x
		return x
	}
	for _, l := range pairs {
		find(l.path)
		find(l.to)
	}
	for _, l := range pairs {
		if l.op == OpEq {
			parent[find(l.path)] = find(l.to)
		}
	}
	members := map[string][]string{}
	for p := range parent {
		r := find(p)
		members[r] = append(members[r], p)
	}
	roots := make([]string, 0, len(members))
	for r := range members {
		sort.Strings(members[r])
		roots = append(roots, r)
	}
	sort.Strings(roots)
	merged := map[string]*fieldDomain{}
	for _, r := range roots {
		cd := &fieldDomain{}
		for _, p := range members[r] {
			d := doms[p]
			if d.bad || d.missing {
				return false, nil, nil, false
			}
			cd.present = true
			cd.setKind(TString)
			for _, l := range d.src {
				cd.add(l)
			}
		}
		if _, ok := cd.witness(); !ok {
			return false, nil, nil, false
		}
		merged[r] = cd
	}
	for _, l := range pairs {
		if l.op == OpNe && find(l.path) == find(l.to) {
			return false, nil, nil, false
		}
	}
	// choose values, honouring each != against the classes already chosen
	chosen := map[string]Val{}
	approx := false
	for _, r := range roots {
		cd := merged[r]
		for _, l := range pairs {
			if l.op != OpNe {
				continue
			}
			a, b := find(l.path), find(l.to)
			other := ""
			switch r {
			case a:
				other = b
			case b:
				other = a
			}
			if v, ok := chosen[other]; ok && other != "" {
				cd.ne = append(cd.ne, v)
			}
		}
		v, ok := cd.witness()
		if !ok {
			// two classes confined to the same single value are a proof of
			// impossibility; anything else may just be this greedy order
			if singleValued(merged) {
				return false, nil, nil, false
			}
			approx = true
			v = Val{T: tString, S: "x"}
		}
		if cd.langApprox {
			approx = true
		}
		chosen[r] = v
	}
	values := map[string]Val{}
	var model []string
	var all []string
	for _, r := range roots {
		all = append(all, members[r]...)
	}
	sort.Strings(all)
	for _, r := range roots {
		for _, p := range members[r] {
			values[p] = chosen[r]
		}
	}
	for _, p := range all {
		model = append(model, fmt.Sprintf("%s = %s", p, values[p]))
	}
	return true, model, values, approx
}

// singleValued is a conservative test used only to decide whether a failed
// choice is a proof: it holds when every class is pinned to one value by an
// equality or a one-element set.
func singleValued(merged map[string]*fieldDomain) bool {
	for _, d := range merged {
		if !d.eqSet || len(d.eq) != 1 {
			return false
		}
	}
	return true
}
