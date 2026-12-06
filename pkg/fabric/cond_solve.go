package fabric

import (
	"fmt"
	"sort"
	"strings"
)

// Static analysis of conditions.
//
// A condition is converted to negation normal form and then to disjunctive
// normal form: an OR of conjunctions of literals. A literal is either a theory
// literal (a comparison of one field with a constant, which the solver
// understands) or an opaque atom (a rule that is not a condition, a quantifier,
// a regular expression, a time comparison, a field-to-field comparison). Opaque
// atoms are treated as free propositions: they may be true or false
// independently, except that an atom and its negation cannot both hold.
//
// The solver decides each conjunction exactly for the theory literals, so:
//
//   - "unsatisfiable" is a proof: no facts can make the condition pass;
//   - "satisfiable" is exact when no opaque atom took part, and otherwise means
//     "possibly satisfiable".
//
// The modelled semantics are the runtime semantics for a decision that
// passes: every check needs its field to be present, so a missing field makes
// a check unknown and never lets a condition pass. (Only `exists` and `missing`
// talk about presence directly.) Checks with `missing pass` or `missing fail`
// and checks that compare two fields are treated as opaque.

type lit struct {
	opaque bool
	key    string // identity of an opaque atom
	neg    bool   // polarity of an opaque atom
	label  string // readable form of an opaque atom
	path   string
	op     Op // eq ne lt le gt ge in not_in exists missing
	vals   []Val

	// lang, when set, says the field's text lies in this language (a regular
	// expression, a glob, an affix, a length bound, ... already pulled back
	// through any transform).
	lang *dfa
	// to, when set, makes this a comparison of two number fields:
	// path op scale*to + off.
	to         string
	scale, off float64
	// terms, when set, makes this a linear comparison over several number
	// fields: sum(terms[path]*path) + k  op  0.
	terms map[string]float64
	k     float64
	// text marks `to` as a text comparison (eq or ne) between two fields.
	text bool
}

type fnode struct {
	kind string // and, or, lit, true, false
	kids []*fnode
	l    *lit
}

var (
	fTrue  = &fnode{kind: "true"}
	fFalse = &fnode{kind: "false"}
)

func fAnd(kids ...*fnode) *fnode { return &fnode{kind: "and", kids: kids} }
func fOr(kids ...*fnode) *fnode  { return &fnode{kind: "or", kids: kids} }
func fLit(l *lit) *fnode         { return &fnode{kind: "lit", l: l} }

// theoryValue reports whether a value can take part in solver reasoning.
func theoryValue(v Val) bool {
	switch v.T.Kind {
	case TNumber, TString, TBool:
		return true
	}
	return false
}

func theoryList(v Val) bool {
	if v.T.Kind != TList {
		return false
	}
	for _, e := range v.L {
		if !theoryValue(e) {
			return false
		}
	}
	return true
}

func opaqueLit(key, label string, neg bool) *fnode {
	return fLit(&lit{opaque: true, key: key, neg: neg, label: label})
}

// toF converts a condition to negation normal form. neg asks for its negation.
func toF(c Cond, neg bool) *fnode {
	switch t := c.(type) {
	case *CGroup:
		kids := func(n bool) []*fnode {
			out := make([]*fnode, len(t.Kids))
			for i, k := range t.Kids {
				out[i] = toF(k, n)
			}
			return out
		}
		switch t.Kind {
		case GImplies:
			if neg {
				return fAnd(toF(t.Kids[0], false), toF(t.Kids[1], true))
			}
			return fOr(toF(t.Kids[0], true), toF(t.Kids[1], false))
		case GIff:
			a, b := t.Kids[0], t.Kids[1]
			if neg {
				return fOr(fAnd(toF(a, false), toF(b, true)), fAnd(toF(a, true), toF(b, false)))
			}
			return fOr(fAnd(toF(a, false), toF(b, false)), fAnd(toF(a, true), toF(b, true)))
		}
		n := len(t.Kids)
		lo, hi, _ := countRange(t.Kind, t.K, t.K2, n)
		switch {
		case lo == n && hi == n: // all
			if neg {
				return fOr(kids(true)...)
			}
			return fAnd(kids(false)...)
		case lo == 1 && hi == n: // any
			if neg {
				return fAnd(kids(true)...)
			}
			return fOr(kids(false)...)
		case lo == 0 && hi == 0: // none
			if neg {
				return fOr(kids(false)...)
			}
			return fAnd(kids(true)...)
		case lo == 0 && hi == n-1: // nand
			if neg {
				return fAnd(kids(false)...)
			}
			return fOr(kids(true)...)
		}
		if n <= maxCountedExpansion {
			return countedF(kids(false), kids(true), lo, hi, neg)
		}
		return opaqueLit("count|"+t.String(), t.String(), neg)
	case *CUse:
		return toF(t.Body, neg)
	case *CQuant:
		if !quantFeasible(t, neg) {
			return fFalse
		}
		return opaqueLit("quant|"+t.String(), t.String(), neg)
	case *CRuleAtom:
		return opaqueLit("rule|"+t.Rule, "rule "+t.Rule+" passes", neg)
	case *CConst:
		if t.Value != neg {
			return fTrue
		}
		return fFalse
	case *CExpr:
		if f := linearExprF(t, neg); f != nil {
			return f
		}
		return opaqueLit("expr|"+t.Raw, t.Raw, neg)
	case *CCheck:
		return checkF(t, neg)
	}
	return opaqueLit("?|"+c.String(), c.String(), neg)
}

func checkF(c *CCheck, neg bool) *fnode {
	if f := theoryCheckF(c, neg); f != nil {
		return f
	}
	op := func(o Op, v ...Val) *fnode { return fLit(&lit{path: c.Field, op: o, vals: v}) }
	key := fmt.Sprintf("check|%s|%s|%s|%s|%s|%v", c.leftText(), c.Op, c.toText(), c.rightText(), c.Missing, c.IgnoreCase)
	opq := func() *fnode { return opaqueLit(key, c.String(), neg) }
	if c.To != "" || c.Missing != StUnknown || c.Transform != "" || c.IgnoreCase {
		return opq()
	}
	flip := func(a, b Op) Op {
		if neg {
			return b
		}
		return a
	}
	switch c.Op {
	case OpEq, OpNe, OpLt, OpLe, OpGt, OpGe:
		if !theoryValue(c.Value) {
			return opq()
		}
		switch c.Op {
		case OpEq, OpNe:
			return op(flip(c.Op, map[Op]Op{OpEq: OpNe, OpNe: OpEq}[c.Op]), c.Value)
		case OpLt, OpGe:
			return op(flip(c.Op, map[Op]Op{OpLt: OpGe, OpGe: OpLt}[c.Op]), c.Value)
		default:
			return op(flip(c.Op, map[Op]Op{OpLe: OpGt, OpGt: OpLe}[c.Op]), c.Value)
		}
	case OpIn, OpNotIn:
		if !theoryList(c.Value) {
			return opq()
		}
		o := c.Op
		if neg {
			o = map[Op]Op{OpIn: OpNotIn, OpNotIn: OpIn}[c.Op]
		}
		return fLit(&lit{path: c.Field, op: o, vals: c.Value.L})
	case OpBetween:
		if !theoryValue(c.Min) || c.Min.T.Kind == TBool {
			return opq()
		}
		if neg {
			return fOr(op(OpLt, c.Min), op(OpGt, c.Max))
		}
		return fAnd(op(OpGe, c.Min), op(OpLe, c.Max))
	case OpExists:
		return op(flip(OpExists, OpMissing))
	case OpMissing:
		return op(flip(OpMissing, OpExists))
	case OpIsTrue, OpIsFalse:
		want := c.Op == OpIsTrue
		if neg {
			want = !want
		}
		return op(OpEq, Val{T: tBool, B: want})
	}
	return opq()
}

// maxCountedExpansion bounds the children of a counted group the solver
// expands exactly; larger groups stay a free proposition.
const maxCountedExpansion = 10

// atLeastF is "at least k of these formulas hold": an OR over every k-subset of
// the AND of its members.
func atLeastF(ks []*fnode, k int) *fnode {
	n := len(ks)
	switch {
	case k <= 0:
		return fTrue
	case k > n:
		return fFalse
	}
	var alts []*fnode
	combos(n, k, func(idx []int) {
		sel := make([]*fnode, len(idx))
		for i, j := range idx {
			sel[i] = ks[j]
		}
		alts = append(alts, fAnd(sel...))
	})
	return fOr(alts...)
}

// countedF expresses "between lo and hi of the children hold", or its
// negation, exactly. pos are the children as written and neg their negations.
// "At most hi" is "at least n-hi of them fail", so
//
//	holds  = atleast(lo, pos) and atleast(n-hi, neg)
//	fails  = atleast(n-lo+1, neg) or atleast(hi+1, pos)
func countedF(pos, neg []*fnode, lo, hi int, negate bool) *fnode {
	n := len(pos)
	if negate {
		return fOr(atLeastF(neg, n-lo+1), atLeastF(pos, hi+1))
	}
	return fAnd(atLeastF(pos, lo), atLeastF(neg, n-hi))
}

// ---- DNF --------------------------------------------------------------------

const maxDNFTerms = 512

// dnf expands a formula into conjunctions of literals. ok is false when the
// expansion exceeded the cap, in which case no conclusion should be drawn.
func dnf(n *fnode) (terms [][]*lit, ok bool) {
	switch n.kind {
	case "true":
		return [][]*lit{{}}, true
	case "false":
		return nil, true
	case "lit":
		return [][]*lit{{n.l}}, true
	case "or":
		var out [][]*lit
		for _, k := range n.kids {
			t, ok := dnf(k)
			if !ok {
				return nil, false
			}
			out = append(out, t...)
			if len(out) > maxDNFTerms {
				return nil, false
			}
		}
		return out, true
	}
	out := [][]*lit{{}}
	for _, k := range n.kids {
		t, ok := dnf(k)
		if !ok {
			return nil, false
		}
		var next [][]*lit
		for _, a := range out {
			for _, b := range t {
				merged := append(append([]*lit(nil), a...), b...)
				next = append(next, merged)
				if len(next) > maxDNFTerms {
					return nil, false
				}
			}
		}
		out = next
	}
	return out, true
}

// ---- theory solver ----------------------------------------------------------

type fieldDomain struct {
	present, missing bool
	kind             TKind
	kindSet          bool
	eq               []Val
	eqSet            bool
	ne               []Val
	lo, hi           *Val
	loInc, hiInc     bool
	bad              bool
	langs            []*dfa
	src              []*lit
	langApprox       bool
}

func valEq(a, b Val) bool {
	eq, err := valuesEqual(a, b)
	return err == nil && eq
}

func containsVal(vs []Val, v Val) bool {
	for _, x := range vs {
		if valEq(x, v) {
			return true
		}
	}
	return false
}

func (d *fieldDomain) setKind(k TKind) {
	if d.kindSet && d.kind != k {
		d.bad = true
	}
	d.kind, d.kindSet = k, true
}

func (d *fieldDomain) addEq(vs []Val) {
	for _, v := range vs {
		d.setKind(v.T.Kind)
	}
	if !d.eqSet {
		d.eq, d.eqSet = append([]Val(nil), vs...), true
		return
	}
	var keep []Val
	for _, x := range d.eq {
		if containsVal(vs, x) {
			keep = append(keep, x)
		}
	}
	d.eq = keep
}

func (d *fieldDomain) tighten(v Val, upper, inclusive bool) {
	d.setKind(v.T.Kind)
	if upper {
		if d.hi == nil {
			d.hi, d.hiInc = &v, inclusive
			return
		}
		o, err := order(v, *d.hi)
		if err != nil {
			d.bad = true
			return
		}
		if o < 0 || (o == 0 && !inclusive) {
			d.hi, d.hiInc = &v, inclusive
		}
		return
	}
	if d.lo == nil {
		d.lo, d.loInc = &v, inclusive
		return
	}
	o, err := order(v, *d.lo)
	if err != nil {
		d.bad = true
		return
	}
	if o > 0 || (o == 0 && !inclusive) {
		d.lo, d.loInc = &v, inclusive
	}
}

func (d *fieldDomain) add(l *lit) {
	if l.lang != nil {
		d.present = true
		d.setKind(TString)
		d.langs = append(d.langs, l.lang)
		return
	}
	switch l.op {
	case OpExists:
		d.present = true
	case OpMissing:
		d.missing = true
	case OpEq:
		d.present = true
		d.addEq(l.vals[:1])
	case OpIn:
		d.present = true
		d.addEq(l.vals)
	case OpNe:
		d.present = true
		d.setKind(l.vals[0].T.Kind)
		d.ne = append(d.ne, l.vals[0])
	case OpNotIn:
		d.present = true
		for _, v := range l.vals {
			d.setKind(v.T.Kind)
			d.ne = append(d.ne, v)
		}
	case OpLt:
		d.present = true
		d.tighten(l.vals[0], true, false)
	case OpLe:
		d.present = true
		d.tighten(l.vals[0], true, true)
	case OpGt:
		d.present = true
		d.tighten(l.vals[0], false, false)
	case OpGe:
		d.present = true
		d.tighten(l.vals[0], false, true)
	}
}

// inBounds reports whether v satisfies the interval.
func (d *fieldDomain) inBounds(v Val) bool {
	if d.lo != nil {
		o, err := order(v, *d.lo)
		if err != nil || o < 0 || (o == 0 && !d.loInc) {
			return false
		}
	}
	if d.hi != nil {
		o, err := order(v, *d.hi)
		if err != nil || o > 0 || (o == 0 && !d.hiInc) {
			return false
		}
	}
	return true
}

// witness finds a value satisfying the domain, or reports that none exists.
func (d *fieldDomain) witness() (Val, bool) {
	if d.bad {
		return Val{}, false
	}
	if len(d.langs) > 0 {
		return d.langWitness()
	}
	if d.eqSet {
		for _, v := range d.eq {
			if !containsVal(d.ne, v) && d.inBounds(v) {
				return v, true
			}
		}
		return Val{}, false
	}
	switch d.kind {
	case TBool:
		for _, b := range []bool{true, false} {
			v := Val{T: tBool, B: b}
			if !containsVal(d.ne, v) {
				return v, true
			}
		}
		return Val{}, false
	case TNumber:
		var cands []float64
		extra := len(d.ne) + 3
		switch {
		case d.lo != nil && d.hi != nil:
			lo, hi := d.lo.N, d.hi.N
			cands = append(cands, lo, hi)
			// dyadic points between the bounds: finitely many excluded values
			// cannot cover them all
			for m := 1; m <= 8; m++ {
				for k := 1; k < 1<<m; k += 2 {
					cands = append(cands, lo+(hi-lo)*float64(k)/float64(int(1)<<m))
				}
			}
		case d.lo != nil:
			for i := 0; i <= extra; i++ {
				cands = append(cands, d.lo.N+float64(i))
			}
		case d.hi != nil:
			for i := 0; i <= extra; i++ {
				cands = append(cands, d.hi.N-float64(i))
			}
		default:
			for i := 0; i <= extra; i++ {
				cands = append(cands, float64(i))
			}
		}
		for _, f := range cands {
			v := Val{T: tNumber, N: f}
			if !containsVal(d.ne, v) && d.inBounds(v) {
				return v, true
			}
		}
		return Val{}, false
	case TString:
		var cands []string
		if d.lo != nil {
			cands = append(cands, d.lo.S, d.lo.S+"a", d.lo.S+"~")
		}
		if d.hi != nil {
			cands = append(cands, d.hi.S, "")
		}
		cands = append(cands, "x", "a", "")
		for _, s := range cands {
			v := Val{T: tString, S: s}
			if !containsVal(d.ne, v) && d.inBounds(v) {
				return v, true
			}
		}
		return Val{}, false
	}
	return Val{T: tString, S: "x"}, true
}

// solveConj decides one conjunction. It returns a readable model on success.
func solveConj(lits []*lit) (bool, []string, map[string]Val, bool) {
	doms := map[string]*fieldDomain{}
	opaque := map[string]*lit{}
	values := map[string]Val{}
	var model []string
	var lins []*lit
	var pairs []*lit
	tied := map[string]bool{}
	linked := map[string]bool{}
	approx := false
	for _, l := range lits {
		if l.opaque {
			if prev, ok := opaque[l.key]; ok {
				if prev.neg != l.neg {
					return false, nil, nil, false
				}
				continue
			}
			opaque[l.key] = l
			continue
		}
		d := doms[l.path]
		if d == nil {
			d = &fieldDomain{}
			doms[l.path] = d
		}
		if l.text {
			pairs = append(pairs, l)
			o := doms[l.to]
			if o == nil {
				o = &fieldDomain{}
				doms[l.to] = o
			}
			for _, x := range []*fieldDomain{d, o} {
				x.present = true
				x.setKind(TString)
			}
			tied[l.path], tied[l.to] = true, true
			continue
		}
		if l.to != "" || l.terms != nil {
			lins = append(lins, l)
			for _, p := range linPaths(l) {
				o := doms[p]
				if o == nil {
					o = &fieldDomain{}
					doms[p] = o
				}
				o.present = true
				o.setKind(TNumber)
				linked[p] = true
			}
			continue
		}
		d.src = append(d.src, l)
		d.add(l)
	}
	paths := make([]string, 0, len(doms))
	for p := range doms {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		d := doms[p]
		if d.missing && d.present {
			return false, nil, nil, false
		}
		if d.missing {
			model = append(model, p+" is absent")
			continue
		}
		if linked[p] || tied[p] {
			continue
		}
		v, ok := d.witness()
		if !ok {
			return false, nil, nil, false
		}
		if d.langApprox {
			approx = true
		}
		if d.present || d.eqSet || d.lo != nil || d.hi != nil || len(d.ne) > 0 {
			model = append(model, fmt.Sprintf("%s = %s", p, v))
			values[p] = v
		}
	}
	if len(pairs) > 0 {
		sat, tm, tv, ap := solveTied(doms, pairs)
		if !sat {
			return false, nil, nil, false
		}
		approx = approx || ap
		model = append(model, tm...)
		for k, v := range tv {
			values[k] = v
		}
	}
	if len(lins) > 0 {
		sat, lm, lv, ap := solveLinear(doms, lins, linked)
		if !sat {
			return false, nil, nil, false
		}
		approx = approx || ap
		model = append(model, lm...)
		for k, v := range lv {
			values[k] = v
		}
	}
	keys := make([]string, 0, len(opaque))
	for k := range opaque {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		l := opaque[k]
		if l.neg {
			model = append(model, "not ("+l.label+")")
		} else {
			model = append(model, l.label)
		}
	}
	return true, model, values, approx
}

// Sat is the result of a satisfiability check.
type Sat struct {
	Satisfiable bool
	// Exact is true when no opaque atom took part, so the answer is decisive in
	// both directions. When false, Satisfiable==true means "possibly".
	Exact bool
	// Unknown is true when the formula was too large to analyse.
	Unknown bool
	Model   []string
	// Values maps each constrained field to a value that satisfies the
	// condition; feeding them to the condition makes it pass (when Exact).
	Values map[string]any
}

func solveF(f *fnode) Sat {
	terms, ok := dnf(f)
	if !ok {
		return Sat{Satisfiable: true, Unknown: true}
	}
	exact := true
	for _, t := range terms {
		for _, l := range t {
			if l.opaque {
				exact = false
			}
		}
	}
	for _, t := range terms {
		if sat, model, vals, approx := solveConj(t); sat {
			exact := exact && !approx
			raw := map[string]any{}
			for k, v := range vals {
				raw[k] = v.raw()
			}
			return Sat{Satisfiable: true, Exact: exact, Model: model, Values: raw}
		}
	}
	return Sat{Satisfiable: false, Exact: true}
}

// Satisfiable decides whether any facts can make the condition pass.
func Satisfiable(c Cond) Sat { return solveF(toF(c, false)) }

// Tautology reports whether the condition passes for all facts that are
// present. It is only proven when the negation is exactly unsatisfiable.
func Tautology(c Cond) bool {
	s := solveF(toF(c, true))
	return !s.Satisfiable && !s.Unknown
}

// Implies reports whether every world that passes a also passes b. It is a
// proof: false means "not proven".
func Implies(a, b Cond) bool {
	f := fAnd(toF(a, false), toF(b, true))
	s := solveF(f)
	return !s.Satisfiable && !s.Unknown
}

// ---- lint ---------------------------------------------------------------------

// conditionRoots returns the condition rules of a policy with their roots.
func conditionRules(p *Policy) map[string]Cond {
	out := map[string]Cond{}
	for _, r := range p.Rules {
		if ce, ok := r.impl.(*condEval); ok {
			out[r.Name] = ce.root
		}
	}
	return out
}

func lintConditions(p *Policy) []Finding {
	var out []Finding
	add := func(sev, code, format string, args ...any) {
		out = append(out, Finding{Severity: sev, Policy: p.ID, Code: code, Message: fmt.Sprintf(format, args...)})
	}
	for _, r := range p.Rules {
		switch impl := r.impl.(type) {
		case *condEval:
			root := impl.root
			walkCond(root, func(c Cond) {
				if x, ok := c.(*CExpr); ok {
					if linearExprF(x, false) != nil {
						add("info", "opaque-expression", "rule %q uses arithmetic outside the typed grammar (%s); the solver reads it, but it cannot be type-checked or pushed into a query", r.Name, x.Raw)
						return
					}
					add("info", "opaque-expression", "rule %q uses syntax outside the typed grammar (%s); it still works but cannot be type-checked, pushed into a query or analysed", r.Name, x.Raw)
				}
			})
			s := Satisfiable(root)
			if !s.Satisfiable && !s.Unknown {
				add("warn", "unsatisfiable-condition", "rule %q can never pass: its checks contradict each other", r.Name)
				continue
			}
			if Tautology(root) {
				add("warn", "tautological-condition", "rule %q passes whenever its fields are present: its checks cover every case", r.Name)
			}
			walkCond(root, func(c Cond) {
				g, ok := c.(*CGroup)
				if !ok || (g.Kind != GAll && g.Kind != GAny) {
					return
				}
				for i := range g.Kids {
					for j := range g.Kids {
						if i == j {
							continue
						}
						a, b := g.Kids[i], g.Kids[j]
						if !Implies(a, b) {
							continue
						}
						if Implies(b, a) && j < i {
							continue // equivalent pair: report once
						}
						if g.Kind == GAll {
							add("warn", "redundant-check", "in rule %q group %q, %q is implied by %q and adds nothing", r.Name, g.Name, b.Label(), a.Label())
						} else {
							add("warn", "redundant-check", "in rule %q group %q, %q is covered by %q and adds nothing", r.Name, g.Name, a.Label(), b.Label())
						}
					}
				}
			})
		}
	}
	// clauses whose requirement can never hold
	for _, c := range p.Clauses {
		s := Satisfiable(clauseFormula(p, c.Require))
		if !s.Satisfiable && !s.Unknown {
			add("warn", "dead-clause", "clause %q can never apply: its rules contradict each other", c.ID)
		}
	}
	return out
}

// clauseFormula inlines condition rules into a clause's algebra. Rules that
// are not conditions become free propositions.
func clauseFormula(p *Policy, a Alg) Cond {
	switch t := a.(type) {
	case *algLeaf:
		if r := p.ruleIdx[t.Name]; r != nil {
			if ce, ok := r.impl.(*condEval); ok {
				return &CUse{Name: t.Name, Target: t.Name, Body: ce.root}
			}
		}
		return &CRuleAtom{Rule: t.Name}
	case *algAnd:
		return &CGroup{Name: "and", Kind: GAll, Kids: clauseKids(p, t.Kids)}
	case *algOr:
		return &CGroup{Name: "or", Kind: GAny, Kids: clauseKids(p, t.Kids)}
	case *algNot:
		return &CGroup{Name: "not", Kind: GNot, Kids: []Cond{clauseFormula(p, t.Kid)}}
	case *algAtLeast:
		return &CGroup{Name: "atleast", Kind: GAtLeast, K: t.K, Kids: clauseKids(p, t.Kids)}
	}
	return &CRuleAtom{Rule: a.String()}
}

func clauseKids(p *Policy, kids []Alg) []Cond {
	out := make([]Cond, len(kids))
	for i, k := range kids {
		out[i] = clauseFormula(p, k)
	}
	return out
}

// ---- assume invariants --------------------------------------------------------

// verifyAssume proves `assume { condition } never allow`: that no facts
// satisfying the condition can lead the policy to allow.
//
// An allow is possible when some allow clause's requirement holds and no
// deny clause that outranks it applies. Condition rules are inlined and so are
// reasoned about exactly; any other rule is a free proposition, which can only
// make the check more cautious (a reported counterexample may then involve a
// rule outcome that cannot actually occur, and is flagged as not exact).
func (e *Engine) verifyAssume(p *Policy, inv Invariant) VerifyResult {
	res := VerifyResult{Policy: p.ID, Invariant: inv.ID, Holds: true}
	if e.Config().OnIndeterminate == "ignore" {
		res.Holds = false
		res.Note = "assume invariants need on_indeterminate deny (an unreadable deny clause must count as a deny)"
		return res
	}
	var denies []*Clause
	for _, c := range p.Clauses {
		if c.Effect == "deny" {
			denies = append(denies, c)
		}
	}
	assume := toF(inv.Assume, false)
	checked := 0
	for idx, c := range p.Clauses {
		if c.Effect != "allow" {
			continue
		}
		parts := []*fnode{assume, toF(clauseFormula(p, c.Require), false)}
		for di, d := range denies {
			outranks := true
			switch p.Combine {
			case PermitOverrides:
				outranks = false
			case FirstApplicable:
				outranks = indexOf(p.Clauses, d) < idx
			}
			_ = di
			if outranks {
				parts = append(parts, toF(clauseFormula(p, d.Require), true))
			}
		}
		terms, ok := dnf(fAnd(parts...))
		if !ok {
			res.Holds = false
			res.Note = fmt.Sprintf("clause %q is too large to analyse", c.ID)
			return res
		}
		for _, t := range terms {
			checked++
			if sat, model, _, _ := solveConj(t); sat {
				res.Holds = false
				res.Clause = c.ID
				res.Witness = model
				res.Effect = Allow
				res.Note = fmt.Sprintf("clause %q can still allow under the assumption", c.ID)
				res.Checked = checked
				return res
			}
		}
	}
	res.Checked = checked
	res.Note = fmt.Sprintf("proved: under the assumption, no allow clause can apply for any facts (%d cases examined)", checked)
	return res
}

func indexOf(cs []*Clause, c *Clause) int {
	for i, x := range cs {
		if x == c {
			return i
		}
	}
	return -1
}

func describeModel(m []string) string { return strings.Join(m, "; ") }
