package fabric

import "testing"

func TestQuantifierReasoning(t *testing.T) {
	schema := `fact_schema "subject" {
  roles string_list
}`
	q := func(kind, extra string, checks ...string) string {
		body := ""
		for _, c := range checks {
			body += c + "\n"
		}
		return kind + ` "q" {
  over "subject.roles"
  as "r"
` + extra + `  all "body" {
` + body + `  }
}`
	}
	pa := chk("a", "r", "starts_with", `"a"`)
	pb := chk("b", "r", "starts_with", `"b"`)
	cases := []struct {
		name string
		src  string
		sat  bool
	}{
		{"some, impossible body", q("some", "", pa, pb), false},
		{"some, possible body", q("some", "", pa), true},
		{"every, impossible body (empty list passes)", q("every", "", pa, pb), true},
		{"atleast 1, impossible body", q("atleast", "  count 1\n", pa, pb), false},
		{"one, impossible body", q("one", "", pa, pb), false},
		{"majority, impossible body", q("majority", "", pa, pb), false},
		{"none, possible body", q("none", "", pa), true},
		{"exactly 0, impossible body", q("exactly", "  count 0\n", pa, pb), true},
	}
	for _, tc := range cases {
		cond, err := buildCond(t, tc.src, schema)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if s := Satisfiable(cond); s.Satisfiable != tc.sat {
			t.Errorf("%s: sat=%v exact=%v, want %v", tc.name, s.Satisfiable, s.Exact, tc.sat)
		}
	}
	// a quantifier that can never fail is a tautology only when the list exists;
	// it is never proven true of a missing list
	never := mustCond(t, q("some", "", pa, pb), schema)
	if !Tautology(mustCond(t, "none \"n\" {\n"+q("some", "", pa, pb)+"\n}", schema)) {
		t.Error("no element can satisfy an impossible body, so none-of(some ...) holds")
	}
	_ = never
}

// A `kind expr` rule that quantifies over a declared list of objects used to
// panic while loading (an unset map of element fields).
func TestExprRuleQuantifiesOverObjectList(t *testing.T) {
	load(t, map[string]string{"s.bcl": `fact_schema "resource" {
  certs {
    list true
    name string
    level number
  }
}`, "p.bcl": `
policy "p" {
  actions ["read"]
  resources ["item:*"]
  rule "r" {
    kind expr
    expr ` + "`some c in resource.certs (c.level >= 3)`" + `
  }
  clause "go" {
    effect allow
    require {
      rules [r]
    }
  }
}`}, nil)
}
