package fabric

import (
	"fmt"
	"strings"
	"testing"
)

const wireSchema = `fact_schema "d" {
  x number
  y number
  z number
  s string
  t string
}`

// chk builds a check block; extra lines are raw attributes.
func chk(name, path, op, value string, extra ...string) string {
	v := ""
	if value != "" {
		v = "\n  value " + value
	}
	return fmt.Sprintf("check %q {\n  path %q\n  op %q%s\n  %s\n}", name, path, op, v, strings.Join(extra, "\n  "))
}

func allOf(kids ...string) string {
	return fmt.Sprintf("all \"g\" {\n%s\n}", strings.Join(kids, "\n"))
}

func TestTheorySolving(t *testing.T) {
	none := func(k string) string { return "none \"n\" {\n" + k + "\n}" }
	cases := []struct {
		name string
		root string
		sat  bool
	}{
		// regular expressions
		{"regex ok", allOf(chk("a", "d.s", "matches", `"^ab+$"`), chk("b", "d.s", "starts_with", `"abb"`)), true},
		{"regex vs literal", allOf(chk("a", "d.s", "matches", `"^ab+$"`), chk("b", "d.s", "eq", `"ac"`)), false},
		{"regex vs regex", allOf(chk("a", "d.s", "matches", `"^[0-9]+$"`), chk("b", "d.s", "matches", `"[a-z]"`)), false},
		{"regex negated", allOf(chk("a", "d.s", "matches", `"^a"`), none(chk("b", "d.s", "matches", `"^ab"`))), true},
		{"regex negated unsat", allOf(chk("a", "d.s", "matches", `"^ab"`), none(chk("b", "d.s", "matches", `"^a"`))), false},
		// affixes, globs, emptiness
		{"prefix vs suffix", allOf(chk("a", "d.s", "starts_with", `"ab"`), chk("b", "d.s", "ends_with", `"ba"`)), true},
		{"prefix conflict", allOf(chk("a", "d.s", "starts_with", `"ab"`), chk("b", "d.s", "starts_with", `"ac"`)), false},
		{"glob vs prefix", allOf(chk("a", "d.s", "glob", `"a*z"`), chk("b", "d.s", "starts_with", `"b"`)), false},
		{"contains vs not_contains", allOf(chk("a", "d.s", "contains", `"q"`), chk("b", "d.s", "not_contains", `"q"`)), false},
		{"empty vs starts_with", allOf(chk("a", "d.s", "empty", ""), chk("b", "d.s", "starts_with", `"a"`)), false},
		// length
		{"len range", allOf(chk("a", "d.s", "ge", "3", `transform "len"`), chk("b", "d.s", "le", "5", `transform "len"`)), true},
		{"len empty range", allOf(chk("a", "d.s", "gt", "5", `transform "len"`), chk("b", "d.s", "lt", "3", `transform "len"`)), false},
		{"len vs regex", allOf(chk("a", "d.s", "matches", `"^a+$"`), chk("b", "d.s", "eq", "3", `transform "len"`)), true},
		{"len vs literal", allOf(chk("a", "d.s", "eq", `"abcd"`), chk("b", "d.s", "lt", "4", `transform "len"`)), false},
		// case transforms
		{"lower eq", allOf(chk("a", "d.s", "eq", `"abc"`, `transform "lower"`), chk("b", "d.s", "starts_with", `"A"`)), true},
		{"lower vs upper", allOf(chk("a", "d.s", "eq", `"abc"`, `transform "lower"`), chk("b", "d.s", "eq", `"ABD"`, `transform "upper"`)), false},
		{"lower of upper-case literal", allOf(chk("a", "d.s", "eq", `"ABC"`, `transform "lower"`)), false},
		{"ignore_case", allOf(chk("a", "d.s", "eq", `"Admin"`, `ignore_case true`), chk("b", "d.s", "starts_with", `"AD"`)), true},
		{"ignore_case conflict", allOf(chk("a", "d.s", "eq", `"admin"`, `ignore_case true`), chk("b", "d.s", "ne", `"ADMIN"`), chk("c", "d.s", "ne", `"admin"`), chk("d", "d.s", "ne", `"Admin"`), chk("e", "d.s", "matches", `"^[a-z]+$"`)), false},
		{"trim", allOf(chk("a", "d.s", "eq", `"ab"`, `transform "trim"`), chk("b", "d.s", "starts_with", `" "`)), true},
		{"trim conflict", allOf(chk("a", "d.s", "eq", `"ab"`, `transform "trim"`), chk("b", "d.s", "eq", `"abc"`)), false},
		// string plus plain domain constraints on the same field
		{"regex vs range", allOf(chk("a", "d.s", "matches", `"^b"`), chk("b", "d.s", "lt", `"b"`)), false},
		{"regex vs in", allOf(chk("a", "d.s", "matches", `"^b"`), chk("b", "d.s", "in", `["x", "by"]`)), true},
		{"regex vs ne", allOf(chk("a", "d.s", "matches", `"^b$"`), chk("b", "d.s", "ne", `"b"`)), false},
		// field to field
		{"x<y<z<x", allOf(chk("a", "d.x", "lt", "", `to "d.y"`), chk("b", "d.y", "lt", "", `to "d.z"`), chk("c", "d.z", "lt", "", `to "d.x"`)), false},
		{"x<=y<=z<=x", allOf(chk("a", "d.x", "le", "", `to "d.y"`), chk("b", "d.y", "le", "", `to "d.z"`), chk("c", "d.z", "le", "", `to "d.x"`)), true},
		{"x<=y<=x, x!=y", allOf(chk("a", "d.x", "le", "", `to "d.y"`), chk("b", "d.y", "le", "", `to "d.x"`), chk("c", "d.x", "ne", "", `to "d.y"`)), false},
		{"x>y, y>5, x<3", allOf(chk("a", "d.x", "gt", "", `to "d.y"`), chk("b", "d.y", "gt", "5"), chk("c", "d.x", "lt", "3")), false},
		{"x>y, y>5, x<9", allOf(chk("a", "d.x", "gt", "", `to "d.y"`), chk("b", "d.y", "gt", "5"), chk("c", "d.x", "lt", "9")), true},
		{"scale", allOf(chk("a", "d.x", "gt", "", `to "d.y"`, `scale 2`), chk("b", "d.y", "gt", "5"), chk("c", "d.x", "lt", "10")), false},
		{"scale ok", allOf(chk("a", "d.x", "gt", "", `to "d.y"`, `scale 2`), chk("b", "d.y", "gt", "5"), chk("c", "d.x", "lt", "11")), true},
		{"offset", allOf(chk("a", "d.x", "ge", "", `to "d.y"`, `offset 10`), chk("b", "d.y", "ge", "0"), chk("c", "d.x", "le", "9")), false},
		{"field-field with in", allOf(chk("a", "d.x", "gt", "", `to "d.y"`), chk("b", "d.y", "in", "[1, 5]"), chk("c", "d.x", "in", "[2, 3]")), true},
		{"field-field with in unsat", allOf(chk("a", "d.x", "gt", "", `to "d.y"`), chk("b", "d.y", "in", "[5, 7]"), chk("c", "d.x", "in", "[2, 3]")), false},
		// text compared between two fields
		{"s==t, s!=t", allOf(chk("a", "d.s", "eq", "", `to "d.t"`), chk("b", "d.s", "ne", "", `to "d.t"`)), false},
		{"s==t, s=x, t=y", allOf(chk("a", "d.s", "eq", "", `to "d.t"`), chk("b", "d.s", "eq", `"x"`), chk("c", "d.t", "eq", `"y"`)), false},
		{"s==t, s=x", allOf(chk("a", "d.s", "eq", "", `to "d.t"`), chk("b", "d.s", "eq", `"x"`)), true},
		{"s!=t, s=x, t=x", allOf(chk("a", "d.s", "ne", "", `to "d.t"`), chk("b", "d.s", "eq", `"x"`), chk("c", "d.t", "eq", `"x"`)), false},
		{"s!=t, s=x", allOf(chk("a", "d.s", "ne", "", `to "d.t"`), chk("b", "d.s", "eq", `"x"`)), true},
		{"s==t, regexes disjoint", allOf(chk("a", "d.s", "eq", "", `to "d.t"`), chk("b", "d.s", "matches", `"^[0-9]+$"`), chk("c", "d.t", "matches", `"^[a-z]+$"`)), false},
		{"s==t, regexes overlap", allOf(chk("a", "d.s", "eq", "", `to "d.t"`), chk("b", "d.s", "matches", `"^a+$"`), chk("c", "d.t", "starts_with", `"aa"`)), true},
		{"s!=t, both free", allOf(chk("a", "d.s", "ne", "", `to "d.t"`), chk("b", "d.s", "starts_with", `"a"`), chk("c", "d.t", "starts_with", `"a"`)), true},
		// abs
		{"abs", allOf(chk("a", "d.x", "lt", "3", `transform "abs"`), chk("b", "d.x", "lt", "-2")), true},
		{"abs unsat", allOf(chk("a", "d.x", "lt", "3", `transform "abs"`), chk("b", "d.x", "gt", "3")), false},
		{"abs gt", allOf(chk("a", "d.x", "gt", "3", `transform "abs"`), chk("b", "d.x", "gt", "-3"), chk("c", "d.x", "lt", "3")), false},
	}
	for _, tc := range cases {
		cond := mustCond(t, tc.root, wireSchema)
		s := Satisfiable(cond)
		if s.Satisfiable != tc.sat {
			t.Errorf("%s: sat=%v (exact %v, model %v), want %v", tc.name, s.Satisfiable, s.Exact, s.Model, tc.sat)
			continue
		}
		if !s.Satisfiable {
			if !s.Exact {
				t.Errorf("%s: an unsatisfiable answer must be exact", tc.name)
			}
			continue
		}
		if !s.Exact {
			t.Errorf("%s: want an exact answer, model %v", tc.name, s.Model)
			continue
		}
		vars := map[string]any{}
		for path, v := range s.Values {
			setPath(vars, path, v)
		}
		if r := evalVars(cond, vars); r.Status != StPass {
			t.Errorf("%s: witness %v does not satisfy the condition: %s (%s)", tc.name, s.Model, r.Status, r.Node.Detail)
		}
	}
}

func TestTheoryImplication(t *testing.T) {
	m := func(kids ...string) Cond { return mustCond(t, allOf(kids...), wireSchema) }
	if !Implies(m(chk("a", "d.s", "matches", `"^ab"`)), m(chk("b", "d.s", "starts_with", `"a"`))) {
		t.Error("^ab implies starts_with a")
	}
	if Implies(m(chk("a", "d.s", "starts_with", `"a"`)), m(chk("b", "d.s", "matches", `"^ab"`))) {
		t.Error("starts_with a does not imply ^ab")
	}
	if !Implies(m(chk("a", "d.x", "gt", "", `to "d.y"`), chk("b", "d.y", "gt", "3")), m(chk("c", "d.x", "gt", "3"))) {
		t.Error("x>y and y>3 imply x>3")
	}
	if !Implies(m(chk("a", "d.s", "eq", `"Bob"`)), m(chk("b", "d.s", "eq", `"bob"`, `transform "lower"`))) {
		t.Error("s == Bob implies lower(s) == bob")
	}
	if !Tautology(mustCond(t, "any \"g\" {\n"+chk("a", "d.x", "le", "", `to "d.y"`)+"\n"+chk("b", "d.x", "gt", "", `to "d.y"`)+"\n}", wireSchema)) {
		t.Error("x<=y or x>y is a tautology")
	}
}
