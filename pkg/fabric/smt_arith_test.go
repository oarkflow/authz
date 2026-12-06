package fabric

import "testing"

func TestArithmeticExpressionsAreSolved(t *testing.T) {
	ex := func(src string) string {
		return "expr \"e" + src[:2] + "\" {\n source `" + src + "`\n}"
	}
	cases := []struct {
		name string
		kids []string
		sat  bool
	}{
		{"sum too large", []string{ex(`d.x + d.y > 10`), chk("a", "d.x", "lt", "3"), chk("b", "d.y", "lt", "3")}, false},
		{"sum reachable", []string{ex(`d.x + d.y > 10`), chk("a", "d.x", "lt", "8"), chk("b", "d.y", "lt", "8")}, true},
		{"scaled", []string{ex(`2 * d.x - d.y <= -4`), chk("a", "d.x", "ge", "0"), chk("b", "d.y", "le", "3")}, false},
		{"scaled ok", []string{ex(`2 * d.x - d.y <= -4`), chk("a", "d.x", "ge", "0"), chk("b", "d.y", "le", "5")}, true},
		{"both sides", []string{ex(`d.x + 1 == d.y - 1`), chk("a", "d.x", "eq", "3"), chk("b", "d.y", "ne", "5")}, false},
		{"three fields", []string{ex(`d.x + d.y + d.z == 6`), chk("a", "d.x", "eq", "1"), chk("b", "d.y", "eq", "2"), chk("c", "d.z", "eq", "3")}, true},
		{"three fields off", []string{ex(`d.x + d.y + d.z == 7`), chk("a", "d.x", "eq", "1"), chk("b", "d.y", "eq", "2"), chk("c", "d.z", "eq", "3")}, false},
	}
	for _, tc := range cases {
		cond := mustCond(t, allOf(tc.kids...), wireSchema)
		s := Satisfiable(cond)
		if s.Satisfiable != tc.sat {
			t.Errorf("%s: sat=%v exact=%v model=%v, want %v", tc.name, s.Satisfiable, s.Exact, s.Model, tc.sat)
			continue
		}
		if s.Satisfiable {
			if !s.Exact {
				t.Errorf("%s: want exact", tc.name)
				continue
			}
			vars := map[string]any{}
			for p, v := range s.Values {
				setPath(vars, p, v)
			}
			if r := evalVars(cond, vars); r.Status != StPass {
				t.Errorf("%s: witness %v fails: %s", tc.name, s.Model, r.Node.Detail)
			}
		}
	}
	if !Implies(mustCond(t, allOf(ex(`d.x + d.y > 10`), chk("a", "d.y", "lt", "2")), wireSchema), mustCond(t, allOf(chk("b", "d.x", "gt", "8")), wireSchema)) {
		t.Error("x+y>10 and y<2 implies x>8")
	}
}
