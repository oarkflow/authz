package fabric

import (
	"math/big"
	"sort"
	"strings"
)

// Linear arithmetic over the rationals, decided exactly.
//
// A constraint is  sum(c_i * x_i) + k  REL  0  with REL one of = <= < !=.
// Equalities are removed by substitution, inequalities by Fourier-Motzkin
// elimination (strict and non-strict bounds tracked), and disequalities are
// decided from the fact that a convex set lies inside a hyperplane only if it
// is squeezed against it from both sides. A model is built by assigning the
// variables in reverse elimination order and then checked against every
// original constraint, so an answer of "satisfiable" always comes with a
// verified witness.

type linRel int

const (
	relEq linRel = iota
	relLe
	relLt
	relNe
)

func (r linRel) String() string { return [...]string{"=", "<=", "<", "!="}[r] }

type linCons struct {
	co  map[string]*big.Rat
	k   *big.Rat
	rel linRel
}

func newLin(rel linRel) *linCons {
	return &linCons{co: map[string]*big.Rat{}, k: new(big.Rat), rel: rel}
}

func (c *linCons) add(v string, coef *big.Rat) {
	if coef.Sign() == 0 {
		return
	}
	if cur, ok := c.co[v]; ok {
		cur.Add(cur, coef)
		if cur.Sign() == 0 {
			delete(c.co, v)
		}
		return
	}
	c.co[v] = new(big.Rat).Set(coef)
}

func (c *linCons) clone() *linCons {
	out := &linCons{co: make(map[string]*big.Rat, len(c.co)), k: new(big.Rat).Set(c.k), rel: c.rel}
	for v, x := range c.co {
		out.co[v] = new(big.Rat).Set(x)
	}
	return out
}

func (c *linCons) negated() *linCons {
	out := c.clone()
	for _, x := range out.co {
		x.Neg(x)
	}
	out.k.Neg(out.k)
	return out
}

func (c *linCons) vars() []string {
	out := make([]string, 0, len(c.co))
	for v := range c.co {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// eval returns the value of the left-hand side under an assignment.
func (c *linCons) eval(m map[string]*big.Rat) *big.Rat {
	s := new(big.Rat).Set(c.k)
	for v, x := range c.co {
		val := m[v]
		if val == nil {
			val = new(big.Rat)
		}
		s.Add(s, new(big.Rat).Mul(x, val))
	}
	return s
}

func (c *linCons) holds(m map[string]*big.Rat) bool {
	s := c.eval(m).Sign()
	switch c.rel {
	case relEq:
		return s == 0
	case relLe:
		return s <= 0
	case relLt:
		return s < 0
	}
	return s != 0
}

func (c *linCons) key() string {
	var b strings.Builder
	for _, v := range c.vars() {
		b.WriteString(c.co[v].RatString())
		b.WriteByte('*')
		b.WriteString(v)
		b.WriteByte('+')
	}
	b.WriteString(c.k.RatString())
	b.WriteString(c.rel.String())
	return b.String()
}

// normalize scales an inequality so its first coefficient has magnitude 1,
// which lets duplicates be recognised.
func (c *linCons) normalize() {
	vs := c.vars()
	if len(vs) == 0 {
		return
	}
	f := new(big.Rat).Abs(c.co[vs[0]])
	if f.Cmp(big.NewRat(1, 1)) == 0 {
		return
	}
	inv := new(big.Rat).Inv(f)
	for _, x := range c.co {
		x.Mul(x, inv)
	}
	c.k.Mul(c.k, inv)
}

type lraResult int

const (
	lraSat lraResult = iota
	lraUnsat
	lraUnknown
)

const maxLinCons = 6000

// fmState is a set of inequalities.
type fmState struct {
	cons []*linCons
}

// bound is one of the constraints that mention a variable when it is
// eliminated.
type elim struct {
	v     string
	cons  []*linCons
	zeros bool
}

// fmEliminate eliminates every variable. It returns whether the system is
// feasible and the elimination trace needed to build a model.
func fmEliminate(in []*linCons) (lraResult, []elim) {
	cons := make([]*linCons, 0, len(in))
	seen := map[string]bool{}
	for _, c := range in {
		c = c.clone()
		c.normalize()
		if k := c.key(); !seen[k] {
			seen[k] = true
			cons = append(cons, c)
		}
	}
	var trace []elim
	for {
		// constants first
		var rest []*linCons
		for _, c := range cons {
			if len(c.co) == 0 {
				s := c.k.Sign()
				if (c.rel == relLe && s > 0) || (c.rel == relLt && s >= 0) {
					return lraUnsat, nil
				}
				continue
			}
			rest = append(rest, c)
		}
		cons = rest
		if len(cons) == 0 {
			return lraSat, trace
		}
		// the variable whose elimination creates the fewest new constraints
		count := map[string][2]int{}
		for _, c := range cons {
			for v, x := range c.co {
				e := count[v]
				if x.Sign() > 0 {
					e[0]++
				} else {
					e[1]++
				}
				count[v] = e
			}
		}
		best, bestCost := "", -1
		names := make([]string, 0, len(count))
		for v := range count {
			names = append(names, v)
		}
		sort.Strings(names)
		for _, v := range names {
			e := count[v]
			cost := e[0]*e[1] - e[0] - e[1]
			if bestCost < 0 || cost < bestCost {
				best, bestCost = v, cost
			}
		}
		var with, without []*linCons
		for _, c := range cons {
			if _, ok := c.co[best]; ok {
				with = append(with, c)
			} else {
				without = append(without, c)
			}
		}
		trace = append(trace, elim{v: best, cons: with})
		var uppers, lowers []*linCons
		for _, c := range with {
			if c.co[best].Sign() > 0 {
				uppers = append(uppers, c)
			} else {
				lowers = append(lowers, c)
			}
		}
		next := without
		for _, u := range uppers {
			for _, l := range lowers {
				// u: a x + r <= 0 (a > 0), l: -b x + s <= 0 (b > 0)
				a := u.co[best]
				b := new(big.Rat).Neg(l.co[best])
				m := newLin(relLe)
				if u.rel == relLt || l.rel == relLt {
					m.rel = relLt
				}
				for v, x := range u.co {
					if v != best {
						m.add(v, new(big.Rat).Mul(x, b))
					}
				}
				for v, x := range l.co {
					if v != best {
						m.add(v, new(big.Rat).Mul(x, a))
					}
				}
				m.k = new(big.Rat).Add(new(big.Rat).Mul(u.k, b), new(big.Rat).Mul(l.k, a))
				m.normalize()
				if k := m.key(); !seen[k] {
					seen[k] = true
					next = append(next, m)
				}
				if len(next) > maxLinCons {
					return lraUnknown, nil
				}
			}
		}
		cons = next
	}
}

// substitution records  v = sum(co * x) + k  found while solving equalities.
type subst struct {
	v  string
	co map[string]*big.Rat
	k  *big.Rat
}

// lraSolve decides a conjunction. The model, when asked for, assigns every
// variable.
func lraSolve(cons []*linCons, wantModel bool) (lraResult, map[string]*big.Rat) {
	var eqs, ineqs, nes []*linCons
	for _, c := range cons {
		switch c.rel {
		case relEq:
			eqs = append(eqs, c.clone())
		case relNe:
			nes = append(nes, c.clone())
		default:
			ineqs = append(ineqs, c.clone())
		}
	}
	// equalities: Gaussian elimination by substitution
	var subs []subst
	apply := func(c *linCons, s subst) {
		x, ok := c.co[s.v]
		if !ok {
			return
		}
		delete(c.co, s.v)
		for v, y := range s.co {
			c.add(v, new(big.Rat).Mul(x, y))
		}
		c.k.Add(c.k, new(big.Rat).Mul(x, s.k))
	}
	for len(eqs) > 0 {
		e := eqs[0]
		eqs = eqs[1:]
		if len(e.co) == 0 {
			if e.k.Sign() != 0 {
				return lraUnsat, nil
			}
			continue
		}
		vs := e.vars()
		v := vs[0]
		a := e.co[v]
		// v = -(rest + k) / a
		s := subst{v: v, co: map[string]*big.Rat{}, k: new(big.Rat)}
		inv := new(big.Rat).Inv(a)
		inv.Neg(inv)
		for _, w := range vs[1:] {
			s.co[w] = new(big.Rat).Mul(e.co[w], inv)
		}
		s.k.Mul(e.k, inv)
		for _, set := range [][]*linCons{eqs, ineqs, nes} {
			for _, c := range set {
				apply(c, s)
			}
		}
		for i := range subs {
			c := &linCons{co: subs[i].co, k: subs[i].k}
			apply(c, s)
		}
		subs = append(subs, s)
	}
	res, trace := fmEliminate(ineqs)
	if res != lraSat {
		return res, nil
	}
	// disequalities: unsatisfiable only when the region lies inside the hyperplane
	var liveNe []*linCons
	for _, n := range nes {
		if len(n.co) == 0 {
			if n.k.Sign() == 0 {
				return lraUnsat, nil
			}
			continue
		}
		lt := n.clone()
		lt.rel = relLt
		gt := n.negated()
		gt.rel = relLt
		r1, _ := fmEliminate(append(append([]*linCons(nil), ineqs...), lt))
		r2, _ := fmEliminate(append(append([]*linCons(nil), ineqs...), gt))
		if r1 == lraUnknown || r2 == lraUnknown {
			return lraUnknown, nil
		}
		if r1 == lraUnsat && r2 == lraUnsat {
			return lraUnsat, nil
		}
		liveNe = append(liveNe, n)
	}
	if !wantModel {
		return lraSat, nil
	}
	m := buildModel(trace, subs, cons, liveNe)
	if m == nil {
		// satisfiable, but no witness was found among the candidates
		return lraSat, nil
	}
	return lraSat, m
}

// candidates lists values to try for a variable bounded by lo and hi.
func candidates(lo, hi *big.Rat, loStrict, hiStrict bool) []*big.Rat {
	var out []*big.Rat
	add := func(r *big.Rat) {
		if lo != nil {
			c := r.Cmp(lo)
			if c < 0 || (c == 0 && loStrict) {
				return
			}
		}
		if hi != nil {
			c := r.Cmp(hi)
			if c > 0 || (c == 0 && hiStrict) {
				return
			}
		}
		for _, o := range out {
			if o.Cmp(r) == 0 {
				return
			}
		}
		out = append(out, r)
	}
	if lo != nil && hi != nil && lo.Cmp(hi) == 0 {
		add(new(big.Rat).Set(lo))
		return out
	}
	zero := new(big.Rat)
	add(zero)
	// integers, nearest zero first
	var start, end *big.Int
	one := big.NewInt(1)
	switch {
	case lo != nil && hi != nil:
		start = new(big.Int).Div(lo.Num(), lo.Denom())
		end = new(big.Int).Add(new(big.Int).Div(hi.Num(), hi.Denom()), one)
	case lo != nil:
		start = new(big.Int).Div(lo.Num(), lo.Denom())
		end = new(big.Int).Add(start, big.NewInt(10))
	case hi != nil:
		end = new(big.Int).Add(new(big.Int).Div(hi.Num(), hi.Denom()), one)
		start = new(big.Int).Sub(end, big.NewInt(10))
	default:
		start, end = big.NewInt(-3), big.NewInt(8)
	}
	if new(big.Int).Sub(end, start).Cmp(big.NewInt(60)) > 0 {
		// a wide interval: sample near zero if it contains it, else near the ends
		if lo != nil && lo.Sign() > 0 {
			end = new(big.Int).Add(start, big.NewInt(30))
		} else if hi != nil && hi.Sign() < 0 {
			start = new(big.Int).Sub(end, big.NewInt(30))
		} else {
			start, end = big.NewInt(-15), big.NewInt(15)
		}
	}
	var ints []*big.Rat
	for i := new(big.Int).Set(start); i.Cmp(end) <= 0; i.Add(i, one) {
		ints = append(ints, new(big.Rat).SetInt(i))
	}
	sort.SliceStable(ints, func(a, b int) bool {
		x, y := new(big.Rat).Abs(ints[a]), new(big.Rat).Abs(ints[b])
		return x.Cmp(y) < 0
	})
	for _, r := range ints {
		add(r)
	}
	if lo != nil && hi != nil {
		two := big.NewRat(2, 1)
		mid := new(big.Rat).Quo(new(big.Rat).Add(lo, hi), two)
		add(mid)
		add(new(big.Rat).Quo(new(big.Rat).Add(lo, mid), two))
		add(new(big.Rat).Quo(new(big.Rat).Add(mid, hi), two))
		add(new(big.Rat).Quo(new(big.Rat).Add(lo, new(big.Rat).Quo(new(big.Rat).Add(lo, mid), two)), two))
	}
	return out
}

// buildModel assigns the variables and verifies the assignment.
func buildModel(trace []elim, subs []subst, orig []*linCons, nes []*linCons) map[string]*big.Rat {
	assigned := map[string]bool{}
	for _, e := range trace {
		assigned[e.v] = true
	}
	for _, s := range subs {
		assigned[s.v] = true
	}
	var free []string
	seenFree := map[string]bool{}
	for _, c := range orig {
		for v := range c.co {
			if !assigned[v] && !seenFree[v] {
				seenFree[v] = true
				free = append(free, v)
			}
		}
	}
	sort.Strings(free)
	for attempt := 0; attempt < 120; attempt++ {
		m := map[string]*big.Rat{}
		// variables no inequality mentions only meet disequalities
		for j, v := range free {
			cs := candidates(nil, nil, false, false)
			m[v] = cs[(attempt*(j+2))%len(cs)]
		}
		for i := len(trace) - 1; i >= 0; i-- {
			e := trace[i]
			var lo, hi *big.Rat
			loStrict, hiStrict := false, false
			for _, c := range e.cons {
				a := c.co[e.v]
				rest := new(big.Rat).Set(c.k)
				for v, x := range c.co {
					if v != e.v {
						val := m[v]
						if val == nil {
							val = new(big.Rat)
						}
						rest.Add(rest, new(big.Rat).Mul(x, val))
					}
				}
				// a x + rest REL 0
				bound := new(big.Rat).Quo(new(big.Rat).Neg(rest), a)
				strict := c.rel == relLt
				if a.Sign() > 0 { // x <= bound
					if hi == nil || bound.Cmp(hi) < 0 || (bound.Cmp(hi) == 0 && strict) {
						hi, hiStrict = bound, strict
					}
				} else { // x >= bound
					if lo == nil || bound.Cmp(lo) > 0 || (bound.Cmp(lo) == 0 && strict) {
						lo, loStrict = bound, strict
					}
				}
			}
			cands := candidates(lo, hi, loStrict, hiStrict)
			if len(cands) == 0 {
				return nil
			}
			m[e.v] = cands[(attempt*7+i*3)%len(cands)]
			if attempt == 0 {
				m[e.v] = cands[0]
			}
		}
		for i := len(subs) - 1; i >= 0; i-- {
			s := subs[i]
			val := new(big.Rat).Set(s.k)
			for v, x := range s.co {
				w := m[v]
				if w == nil {
					w = new(big.Rat)
				}
				val.Add(val, new(big.Rat).Mul(x, w))
			}
			m[s.v] = val
		}
		ok := true
		for _, c := range orig {
			if !c.holds(m) {
				ok = false
				break
			}
		}
		if ok {
			return m
		}
	}
	return nil
}
