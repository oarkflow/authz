package fabric

import (
	"fmt"
	"strings"
	"time"
)

// Partial evaluation of conditions.
//
// For a list endpoint the engine knows the subject, the environment and the
// facts, but not the row. Every check that does not touch the row is decided
// now; every check that does becomes a predicate over the row's fields. Because
// checks are typed data, almost all of them reduce exactly: a comparison becomes
// a comparison, `in` becomes IN, `starts_with` becomes LIKE, and a comparison of
// two row fields becomes a column comparison. Only operators with no portable
// SQL form (regular expressions, array membership, time arithmetic) stay opaque.
//
// Each node reduces to a pair of predicates: the rows where it definitely
// passes and the rows where it definitely fails. Rows where it is unknown (a
// NULL column) are in neither, which is exactly how SQL's three-valued logic
// treats NOT, so negation stays sound.

// CondPair is the passing and failing regions of a condition.
type CondPair struct {
	Pass Pred
	Fail Pred
}

// PairResidualer is implemented by compiled rules that reduce to both a
// passing and a failing region. Filter mode prefers it over Residualer because
// negation needs the failing region, not just the complement of the passing
// one.
type PairResidualer interface {
	ResidualPair(s *Session, r *Rule) CondPair
}

func constPair(st Status, includeConditional bool) CondPair {
	switch st {
	case StPass:
		return CondPair{PTrue{}, PFalse{}}
	case StFail:
		return CondPair{PFalse{}, PTrue{}}
	case StChallenge, StPending:
		if includeConditional {
			return CondPair{PTrue{}, PFalse{}}
		}
	}
	return CondPair{PFalse{}, PFalse{}}
}

// residualCond reduces a condition for a request whose row is unknown.
func residualCond(c Cond, env *condEnv, includeConditional bool) CondPair {
	switch t := c.(type) {
	case *CCheck:
		return t.residual(env, includeConditional)
	case *CConst:
		return constPair(t.eval().Status, includeConditional)
	case *CExpr:
		touches := false
		for _, f := range t.fields {
			if isResourceField(f) {
				touches = true
			}
		}
		if touches {
			o := POpaque{Rule: t.Name, Expr: t.Raw}
			return CondPair{o, pNot(o)}
		}
		return constPair(t.eval(env).Status, includeConditional)
	case *CUse:
		return residualCond(t.Body, env, includeConditional)
	case *CQuant:
		if !condTouchesRow(t) {
			return constPair(evalCond(t, env).Status, includeConditional)
		}
		return t.residual(env, includeConditional)
	case *CGroup:
		pairs := make([]CondPair, len(t.Kids))
		for i, k := range t.Kids {
			pairs[i] = residualCond(k, env, includeConditional)
		}
		return groupPair(t, pairs)
	}
	return CondPair{PFalse{}, PFalse{}}
}

func collectPairs(ps []CondPair) (pass, fail []Pred) {
	for _, p := range ps {
		pass, fail = append(pass, p.Pass), append(fail, p.Fail)
	}
	return pass, fail
}

func groupPair(g *CGroup, ps []CondPair) CondPair {
	switch g.Kind {
	case GImplies:
		p, c := ps[0], ps[1]
		return CondPair{pOr(p.Fail, c.Pass), pAnd(p.Pass, c.Fail)}
	case GIff:
		p, c := ps[0], ps[1]
		return CondPair{
			pOr(pAnd(p.Pass, c.Pass), pAnd(p.Fail, c.Fail)),
			pOr(pAnd(p.Pass, c.Fail), pAnd(p.Fail, c.Pass)),
		}
	}
	n := len(ps)
	if n > 10 {
		o := POpaque{Rule: g.Name, Expr: g.String()}
		return CondPair{o, pNot(o)}
	}
	lo, hi, _ := countRange(g.Kind, g.K, g.K2, n)
	pass, fail := collectPairs(ps)
	return rangePair(pass, fail, lo, hi)
}

// atLeastPair reduces "at least k of these pass" to a passing and a failing
// region: it passes where some k children pass, and fails where n-k+1 fail.
func atLeastPair(pass, fail []Pred, k int) CondPair {
	n := len(pass)
	switch {
	case k <= 0:
		return CondPair{PTrue{}, PFalse{}}
	case k > n:
		return CondPair{PFalse{}, PTrue{}}
	}
	build := func(src []Pred, m int) Pred {
		var alts []Pred
		combos(n, m, func(idx []int) {
			sel := make([]Pred, len(idx))
			for i, j := range idx {
				sel[i] = src[j]
			}
			alts = append(alts, pAnd(sel...))
		})
		return pOr(alts...)
	}
	return CondPair{build(pass, k), build(fail, n-k+1)}
}

// rangePair reduces "between lo and hi of these pass". Every counting
// combinator (all, any, none, nand, one, majority, atleast, atmost, exactly,
// bounded) is such a range.
func rangePair(pass, fail []Pred, lo, hi int) CondPair {
	a := atLeastPair(pass, fail, lo)
	b := atLeastPair(pass, fail, hi+1)
	return CondPair{pAnd(a.Pass, b.Fail), pOr(a.Fail, b.Pass)}
}

// condTouchesRow reports whether a condition reads a row attribute.
func condTouchesRow(c Cond) bool {
	for _, f := range condFields(c) {
		if isResourceField(f) {
			return true
		}
	}
	return false
}

// residual reduces one check.
func (c *CCheck) residual(env *condEnv, includeConditional bool) CondPair {
	lname, lTouch, lOK := env.rowName(c.Field)
	rname, rTouch, rOK := "", false, true
	if c.To != "" {
		rname, rTouch, rOK = env.rowName(c.To)
	}
	if !lTouch && !rTouch {
		return constPair(c.eval(env).Status, includeConditional)
	}
	opaque := func() CondPair {
		o := POpaque{Rule: c.Name, Expr: c.String()}
		return CondPair{o, pNot(o)}
	}
	if !lOK || !rOK {
		return opaque()
	}
	d := env.dialect()
	spec := opSpecs[c.Op]

	// both sides are columns: a plain column comparison
	if lTouch && rTouch {
		if c.Transform != "" || c.IgnoreCase || c.HasScale || c.HasOff {
			return opaque()
		}
		switch c.Op {
		case OpEq, OpNe, OpLt, OpLe, OpGt, OpGe:
			return nullPair(c, PColCmp{Left: lname, Op: string(c.Op), Right: rname}, lname, rname)
		}
		return opaque()
	}
	// the column is on the right: only symmetric comparisons reduce
	if !lTouch {
		if c.Transform != "" || c.IgnoreCase || (c.Op != OpEq && c.Op != OpNe) {
			return opaque()
		}
		raw, ok := env.lookup(c.Field)
		if !ok || raw == nil {
			return constPair(c.Missing, includeConditional)
		}
		v, err := toVal(raw, tAny)
		if err != nil {
			return constPair(StUnknown, includeConditional)
		}
		if !sqlScalar(v) {
			return opaque()
		}
		return nullPair(c, PCmp{Field: rname, Op: string(c.Op), Value: sqlArg(v)}, rname)
	}

	// the column is on the left
	field := lname
	var val Val
	switch {
	case spec.shape == shapeBetween:
		val = c.Min
	case c.To != "":
		raw, ok := env.lookup(c.To)
		if !ok || raw == nil {
			return constPair(c.Missing, includeConditional)
		}
		v, err := toVal(raw, tAny)
		if err != nil {
			return constPair(StUnknown, includeConditional)
		}
		if c.IgnoreCase {
			v = lowerVal(v)
		}
		val = c.adjustRight(v)
	case spec.shape == shapeValue:
		val = c.Value
	}

	listCol := c.rtype.Kind == TList
	now := env.s.now
	age := c.Transform == "age"
	if c.Transform != "" && !age {
		fn := c.Transform
		switch fn {
		case "count":
			fn = "len"
		}
		if fn == "len" && listCol {
			fn = "cardinality"
		}
		if (fn == "sum" || fn == "min" || fn == "max" || fn == "avg") && !listCol {
			return opaque()
		}
		if !canFn(d, fn) {
			return opaque()
		}
		field = fnField(fn, field)
	}
	if c.IgnoreCase && c.Op != OpMatches { // regexes fold case themselves
		switch c.Op {
		case OpEq, OpNe, OpIn, OpNotIn, OpContains, OpNotContains, OpStartsWith, OpEndsWith, OpGlob:
		default:
			return opaque()
		}
		if listCol && c.Transform == "" {
			return opaque() // case-folding a list column's elements has no portable form
		}
		field = fnField("lower", field)
	}

	var base Pred
	switch c.Op {
	case OpEq, OpNe, OpLt, OpLe, OpGt, OpGe:
		if age {
			return c.ageCompare(lname, string(c.Op), val, now, opaque)
		}
		if !sqlScalar(val) {
			return opaque()
		}
		base = PCmp{Field: field, Op: string(c.Op), Value: sqlArg(val)}
	case OpBefore, OpAfter:
		if val.T.Kind != TTime {
			return opaque()
		}
		op := "lt"
		if c.Op == OpAfter {
			op = "gt"
		}
		base = PCmp{Field: field, Op: op, Value: val.Tm}
	case OpWithinLast, OpOlderThan:
		if val.T.Kind != TDuration || c.Transform != "" {
			return opaque()
		}
		if c.Op == OpOlderThan {
			base = PCmp{Field: field, Op: "lt", Value: now.Add(-val.D)}
		} else {
			base = pAnd(PCmp{Field: field, Op: "ge", Value: now.Add(-val.D)}, PCmp{Field: field, Op: "le", Value: now})
		}
	case OpIn, OpNotIn:
		if val.T.Kind != TList || !sqlScalarList(val) {
			return opaque()
		}
		in := PIn{Field: field, Values: sqlList(val)}
		if c.Op == OpIn {
			base = in
		} else {
			base = pNot(in)
		}
	case OpContains, OpNotContains:
		switch {
		case listCol && c.Transform == "" && d == DialectPostgres && sqlScalar(val):
			base = PArr{Field: field, Op: "has_elem", Values: []any{sqlArg(val)}, Elem: val.T.Kind}
		case !listCol && val.T.Kind == TString:
			base = likeLiteral(field, "contains", val.S)
		default:
			return opaque()
		}
		if c.Op == OpNotContains {
			base = pNot(base)
		}
	case OpStartsWith:
		base = likeLiteral(field, "prefix", val.S)
	case OpEndsWith:
		base = likeLiteral(field, "suffix", val.S)
	case OpGlob:
		base = likeFromGlob(field, val.S)
	case OpMatches:
		if !env.s.allowRegex || !canRegex(d, c.IgnoreCase) || c.Transform != "" && c.Transform != "lower" {
			return opaque()
		}
		base = PRegex{Field: field, Pattern: val.S, IgnoreCase: c.IgnoreCase}
	case OpBetween:
		if age {
			if val.T.Kind != TDuration || c.Max.T.Kind != TDuration {
				return opaque()
			}
			lo, hi := c.Min.D, c.Max.D
			return nullPair(c, pAnd(PCmp{Field: lname, Op: "le", Value: now.Add(-lo)}, PCmp{Field: lname, Op: "ge", Value: now.Add(-hi)}), lname)
		}
		if !sqlScalar(c.Min) || !sqlScalar(c.Max) {
			return opaque()
		}
		base = pAnd(PCmp{Field: field, Op: "ge", Value: sqlArg(c.Min)}, PCmp{Field: field, Op: "le", Value: sqlArg(c.Max)})
	case OpIsTrue:
		base = PCmp{Field: field, Op: "eq", Value: true}
	case OpIsFalse:
		base = PCmp{Field: field, Op: "eq", Value: false}
	case OpExists:
		return CondPair{PNull{Field: lname, IsNull: false}, PNull{Field: lname, IsNull: true}}
	case OpMissing:
		return CondPair{PNull{Field: lname, IsNull: true}, PNull{Field: lname, IsNull: false}}
	case OpEmpty, OpNotEmpty:
		switch {
		case listCol && d == DialectPostgres && c.Transform == "":
			op := "empty"
			if c.Op == OpNotEmpty {
				op = "nonempty"
			}
			base = PArr{Field: field, Op: op}
		case !listCol && c.rtype.Kind == TString && c.Transform == "":
			cmp := "eq"
			if c.Op == OpNotEmpty {
				cmp = "ne"
			}
			base = PCmp{Field: field, Op: cmp, Value: ""}
		default:
			return opaque()
		}
	case OpHasAny, OpHasAll, OpHasNone, OpSubsetOf:
		if !listCol || d != DialectPostgres || c.Transform != "" || c.IgnoreCase || val.T.Kind != TList || !sqlScalarList(val) {
			return opaque()
		}
		op := map[Op]string{OpHasAny: "overlap", OpHasNone: "overlap", OpHasAll: "contains_all", OpSubsetOf: "contained_by"}[c.Op]
		base = PArr{Field: field, Op: op, Values: sqlList(val), Elem: val.T.Elem}
		if c.Op == OpHasNone {
			base = pNot(base)
		}
	case OpInCIDR, OpNotInCIDR:
		if d != DialectPostgres || c.Transform != "" || c.IgnoreCase || val.T.Kind != TList {
			return opaque()
		}
		nets := make([]string, len(val.L))
		for i, e := range val.L {
			nets[i] = e.S
		}
		base = PCIDR{Field: field, Nets: nets}
		if c.Op == OpNotInCIDR {
			base = pNot(base)
		}
	default:
		return opaque()
	}
	return nullPair(c, base, lname)
}

// ageCompare reduces a comparison of age(column), a duration, to a comparison of
// the column itself with a moment: older than D means earlier than now-D.
func (c *CCheck) ageCompare(col, op string, v Val, now time.Time, opaque func() CondPair) CondPair {
	if v.T.Kind != TDuration {
		return opaque()
	}
	flip := map[string]string{"gt": "lt", "ge": "le", "lt": "gt", "le": "ge", "eq": "eq", "ne": "ne"}
	return nullPair(c, PCmp{Field: col, Op: flip[op], Value: now.Add(-v.D)}, col)
}

// sqlScalar reports whether a value can be bound as a SQL parameter.
func sqlScalar(v Val) bool {
	switch v.T.Kind {
	case TString, TNumber, TBool, TTime:
		return true
	}
	return false
}

func sqlScalarList(v Val) bool {
	for _, e := range v.L {
		if !sqlScalar(e) || e.T.Kind == TTime {
			return false
		}
	}
	return true
}

// sqlArg converts a typed value to the Go value bound as a parameter.
func sqlArg(v Val) any {
	if v.T.Kind == TTime {
		return v.Tm
	}
	return v.raw()
}

func sqlList(v Val) []any {
	out := make([]any, len(v.L))
	for i, e := range v.L {
		out[i] = sqlArg(e)
	}
	return out
}

// residual reduces a quantifier over a list column (postgres). The body is
// reduced with the element variable bound to the column's elements, and the
// quantifier counts the elements that pass and fail.
func (q *CQuant) residual(env *condEnv, includeConditional bool) CondPair {
	opaque := func() CondPair {
		o := POpaque{Rule: q.Name, Expr: q.String()}
		return CondPair{o, pNot(o)}
	}
	name, touches, ok := env.rowName(q.Over)
	if root, _, _ := strings.Cut(q.Over, "."); env.rowVars[root] {
		return opaque() // a list inside an element of another list
	}
	if !touches || !ok {
		return opaque()
	}
	// a list stored in a child table works in every dialect; an array column
	// only in postgres
	var coll *Collection
	if env.s != nil {
		if c, found := env.s.collections[q.Over]; found {
			cc := c
			coll = &cc
		}
	}
	if coll == nil && (env.dialect() != DialectPostgres || q.elem.Kind == TObject) {
		return opaque()
	}
	inner := env.withRowVar(q.As, coll != nil)
	body := residualCond(q.Body, inner, includeConditional)
	if hasOpaque(body.Pass) || hasOpaque(body.Fail) {
		return opaque()
	}
	mk := func(mode string) Pred {
		return PQuant{Field: name, Var: q.As, Pass: body.Pass, Fail: body.Fail, Kind: q.Kind, K: q.K, K2: q.K2, Mode: mode, Coll: coll}
	}
	return CondPair{mk("pass"), mk("fail")}
}

func (c *CCheck) onMissingStatus() Status { return c.Missing }

// nullPair applies the check's `missing` setting to a base predicate. With the
// default (unknown) a NULL column is in neither region; `missing pass` and
// `missing fail` say which region NULL belongs to.
func nullPair(c *CCheck, base Pred, fields ...string) CondPair {
	var isNull, notNull []Pred
	for _, f := range fields {
		isNull = append(isNull, PNull{Field: f, IsNull: true})
		notNull = append(notNull, PNull{Field: f, IsNull: false})
	}
	anyNull, allPresent := pOr(isNull...), pAnd(notNull...)
	switch c.Missing {
	case StPass:
		return CondPair{pOr(anyNull, base), pAnd(allPresent, pNot(base))}
	case StFail:
		return CondPair{base, pOr(anyNull, pNot(base))}
	}
	return CondPair{base, pNot(base)}
}

// ResidualPair reduces a condition rule for filter mode.
func (e *condEval) ResidualPair(s *Session, r *Rule) CondPair {
	vars, _ := s.Vars(e.needs)
	return residualCond(e.root, &condEnv{s: s, vars: vars}, false)
}

// Residual implements Residualer for callers that only need the passing region.
func (e *condEval) Residual(s *Session, r *Rule) (Status, Pred) {
	p := e.ResidualPair(s, r)
	return StPass, p.Pass
}

// describePred is used in tests and diagnostics.
func describePred(p Pred) string { return strings.TrimSpace(fmt.Sprint(p)) }
