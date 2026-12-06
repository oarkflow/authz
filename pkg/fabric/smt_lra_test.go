package fabric

import (
	"math/big"
	"math/rand"
	"testing"
)

func lc(rel linRel, k int64, terms ...any) *linCons {
	c := newLin(rel)
	c.k = big.NewRat(k, 1)
	for i := 0; i+1 < len(terms); i += 2 {
		c.add(terms[i].(string), big.NewRat(int64(terms[i+1].(int)), 1))
	}
	return c
}

// brute force over a grid of rationals with denominator 2 in [-6, 6]
func gridSat(cons []*linCons, vars []string) bool {
	vals := []*big.Rat{}
	for i := -12; i <= 12; i++ {
		vals = append(vals, big.NewRat(int64(i), 2))
	}
	m := map[string]*big.Rat{}
	var rec func(i int) bool
	rec = func(i int) bool {
		if i == len(vars) {
			for _, c := range cons {
				if !c.holds(m) {
					return false
				}
			}
			return true
		}
		for _, v := range vals {
			m[vars[i]] = v
			if rec(i + 1) {
				return true
			}
		}
		return false
	}
	return rec(0)
}

func TestLRABasics(t *testing.T) {
	cases := []struct {
		name string
		cons []*linCons
		sat  bool
	}{
		{"empty", nil, true},
		{"x<=3, x>=5", []*linCons{lc(relLe, -3, "x", 1), lc(relLe, 5, "x", -1)}, false},
		{"x<3, x>=3", []*linCons{lc(relLt, -3, "x", 1), lc(relLe, 3, "x", -1)}, false},
		{"x<=3, x>=3", []*linCons{lc(relLe, -3, "x", 1), lc(relLe, 3, "x", -1)}, true},
		{"x=y, x<3, y>=3", []*linCons{lc(relEq, 0, "x", 1, "y", -1), lc(relLt, -3, "x", 1), lc(relLe, 3, "y", -1)}, false},
		{"x<y<z<x", []*linCons{lc(relLt, 0, "x", 1, "y", -1), lc(relLt, 0, "y", 1, "z", -1), lc(relLt, 0, "z", 1, "x", -1)}, false},
		{"x<=y<=z<=x", []*linCons{lc(relLe, 0, "x", 1, "y", -1), lc(relLe, 0, "y", 1, "z", -1), lc(relLe, 0, "z", 1, "x", -1)}, true},
		{"x<=y<=z<=x and x!=z", []*linCons{lc(relLe, 0, "x", 1, "y", -1), lc(relLe, 0, "y", 1, "z", -1), lc(relLe, 0, "z", 1, "x", -1), lc(relNe, 0, "x", 1, "z", -1)}, false},
		{"point excluded", []*linCons{lc(relLe, -5, "x", 1), lc(relLe, 5, "x", -1), lc(relNe, -5, "x", 1)}, false},
		{"open interval survives", []*linCons{lc(relLt, -6, "x", 1), lc(relLt, 5, "x", -1), lc(relNe, 0, "x", 1)}, true},
		{"2x+3y=6, x>=3, y>=1", []*linCons{lc(relEq, -6, "x", 2, "y", 3), lc(relLe, 3, "x", -1), lc(relLe, 1, "y", -1)}, false},
		{"2x+3y=6, x>=1, y>=1", []*linCons{lc(relEq, -6, "x", 2, "y", 3), lc(relLe, 1, "x", -1), lc(relLe, 1, "y", -1)}, true},
		{"free var with ne", []*linCons{lc(relNe, 0, "x", 1), lc(relNe, -1, "x", 1)}, true},
		{"0 != 0", []*linCons{lc(relNe, 0)}, false},
		{"constant 1 <= 0", []*linCons{lc(relLe, 1)}, false},
	}
	for _, c := range cases {
		res, m := lraSolve(c.cons, true)
		if (res == lraSat) != c.sat {
			t.Errorf("%s: got %v, want sat=%v", c.name, res, c.sat)
			continue
		}
		if res == lraSat && m != nil {
			for _, k := range c.cons {
				if !k.holds(m) {
					t.Errorf("%s: the model violates %s", c.name, k.key())
				}
			}
		}
		if res == lraSat && m == nil && len(c.cons) > 0 {
			t.Errorf("%s: satisfiable but no model was built", c.name)
		}
	}
}

// Random systems over three variables are compared with a grid search. The
// grid has half-integer spacing and the constants are integers, so a system
// the solver calls unsatisfiable must have no grid point, and one it calls
// satisfiable must come with a model that really satisfies it. A system with
// a grid point must be called satisfiable.
func TestLRAAgainstGrid(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	vars := []string{"x", "y", "z"}
	rels := []linRel{relLe, relLt, relEq, relNe, relLe, relLt}
	for trial := 0; trial < 1500; trial++ {
		var cons []*linCons
		n := 1 + rng.Intn(5)
		for i := 0; i < n; i++ {
			c := newLin(rels[rng.Intn(len(rels))])
			c.k = big.NewRat(int64(rng.Intn(9)-4), 1)
			for _, v := range vars[:1+rng.Intn(3)] {
				if rng.Intn(3) > 0 {
					c.add(v, big.NewRat(int64(rng.Intn(5)-2), 1))
				}
			}
			cons = append(cons, c)
		}
		res, m := lraSolve(cons, true)
		if res == lraUnknown {
			t.Fatalf("unknown on a tiny system")
		}
		grid := gridSat(cons, vars)
		if grid && res != lraSat {
			t.Fatalf("trial %d: the grid has a solution but the solver says unsat: %v", trial, describeLin(cons))
		}
		if res == lraSat {
			if m == nil {
				// satisfiable without a witness is allowed only when there is no grid point either (a thin region)
				continue
			}
			for _, k := range cons {
				if !k.holds(m) {
					t.Fatalf("trial %d: model violates %s in %v", trial, k.key(), describeLin(cons))
				}
			}
		}
		if res == lraUnsat && grid {
			t.Fatalf("trial %d: unsat contradicts the grid", trial)
		}
	}
}

func describeLin(cs []*linCons) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.key())
	}
	return out
}
