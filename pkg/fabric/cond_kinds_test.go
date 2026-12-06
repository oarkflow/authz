package fabric

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// ruleRoot compiles a string expression through a `kind expr` rule and returns
// the condition tree it became.
func ruleRoot(t *testing.T, src string, extra ...string) (Cond, error) {
	t.Helper()
	files := map[string]string{"00-engine.bcl": baseEngine, "p.bcl": fmt.Sprintf(`
policy "p" {
  rule "r" {
    kind expr
    expr `+"`%s`"+`
  }
  clause "c" {
    effect allow
    require {
      rules [r]
    }
  }
}`, src)}
	for i, e := range extra {
		files[fmt.Sprintf("01-%d.bcl", i)] = e
	}
	sys, err := LoadSources(files)
	if err != nil {
		return nil, err
	}
	return sys.Engine.Policy("p").Rule("r").impl.(*condEval).root, nil
}

func mustRoot(t *testing.T, src string, extra ...string) Cond {
	t.Helper()
	c, err := ruleRoot(t, src, extra...)
	if err != nil {
		t.Fatalf("%s: %v", src, err)
	}
	return c
}

// vm builds nested variables from flat dotted keys.
func vm(flat map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range flat {
		setPath(out, k, v)
	}
	return out
}

func hasOpaque2(c Cond) bool {
	opaque := false
	walkCond(c, func(n Cond) {
		if _, ok := n.(*CExpr); ok {
			opaque = true
		}
	})
	return opaque
}

// ---- string expressions -----------------------------------------------------------

func TestStringExpressionsAreTypedTrees(t *testing.T) {
	now := fixedNow
	base := map[string]any{
		"subject.level": int64(5), "subject.status": "active", "subject.banned": false,
		"subject.roles": []any{"admin", "ops"}, "subject.name": "Bob", "subject.tags": []any{},
		"env.time": now.Format(time.RFC3339), "env.ip": "10.1.2.3",
		"session.login": now.Add(-2 * time.Hour).Format(time.RFC3339),
	}
	cases := []struct {
		expr string
		vars map[string]any
		want Status
	}{
		{`subject.level >= 3`, base, StPass},
		{`subject.level > 5`, base, StFail},
		{`subject.level >= 3 and subject.status == "active"`, base, StPass},
		{`subject.level >= 9 or subject.status == "active"`, base, StPass},
		{`subject.level >= 9 or subject.status != "active"`, base, StFail},
		{`subject.status in ["active", "vip"]`, base, StPass},
		{`subject.status not in ["active"]`, base, StFail},
		{`subject.status not_in ["idle"]`, base, StPass},
		{`not subject.banned`, base, StPass},
		{`!subject.banned && subject.level > 1`, base, StPass},
		{`subject.banned`, base, StFail},
		{`"admin" in subject.roles`, base, StPass},
		{`"root" in subject.roles`, base, StFail},
		{`"root" not in subject.roles`, base, StPass},
		{`3 < subject.level`, base, StPass},
		{`9 <= subject.level`, base, StFail},
		{`subject.roles has_any ["ops", "x"]`, base, StPass},
		{`subject.roles has_all ["ops", "admin"]`, base, StPass},
		{`subject.roles has_none ["x"]`, base, StPass},
		{`subject.roles subset_of ["admin", "ops", "dev"]`, base, StPass},
		{`subject.roles subset_of ["admin"]`, base, StFail},
		{`subject.roles contains "ops"`, base, StPass},
		{`subject.name starts_with "B" and subject.name ends_with "b"`, base, StPass},
		{`subject.name matches regex("^B.b$")`, base, StPass},
		{`subject.name matches "^x"`, base, StFail},
		{`subject.name glob "B?b"`, base, StPass},
		{`len(subject.roles) >= 2`, base, StPass},
		{`len(subject.roles) > 2`, base, StFail},
		{`lower(subject.name) == "bob"`, base, StPass},
		{`upper(subject.name) == "BOB"`, base, StPass},
		{`len(subject.name) == 3`, base, StPass},
		{`hour(env.time) between 8 and 18`, base, StPass},
		{`weekday(env.time) in ["mon", "tue"]`, base, StPass},
		{`date(env.time) == "2026-12-07"`, base, StPass},
		{`env.ip in_cidr ["10.0.0.0/8", "192.168.1.0/24"]`, base, StPass},
		{`env.ip in_cidr "10.0.0.0/8"`, base, StPass},
		{`env.ip not_in_cidr ["172.16.0.0/12"]`, base, StPass},
		{`env.ip in_cidr ["10.1.2.3"]`, base, StPass},
		{`subject.name exists`, base, StPass},
		{`subject.nick missing`, base, StPass},
		{`subject.tags empty`, base, StPass},
		{`subject.roles not_empty`, base, StPass},
		{`subject.level between 1 and 5`, base, StPass},
		{`subject.level between 6 and 9`, base, StFail},
		{`(subject.level > 1 and (subject.status == "x" or subject.level < 9)) and not subject.banned`, base, StPass},
		{`1 == 1`, base, StPass},
		{`"a" == "b"`, base, StFail},
		{`2 < 1 or 3 > 2`, base, StPass},
		{`true`, base, StPass},
		{`not false`, base, StPass},
		// absent data is unknown, never a quiet false
		{`subject.missing_field > 3`, base, StUnknown},
		{`subject.missing_field == "x" and subject.level > 1`, base, StUnknown},
		{`subject.missing_field == "x" or subject.level > 1`, base, StPass},
	}
	for _, c := range cases {
		root, err := ruleRoot(t, c.expr)
		if err != nil {
			t.Errorf("%s: %v", c.expr, err)
			continue
		}
		if hasOpaque2(root) {
			t.Errorf("%s: should compile to typed checks, got an opaque expression", c.expr)
		}
		if got := evalVars(root, vm(c.vars)).Status; got != c.want {
			t.Errorf("%s = %s, want %s", c.expr, got, c.want)
		}
	}
}

func TestStringAndBlockSyntaxAgree(t *testing.T) {
	str := mustRoot(t, `subject.level >= 3 and (subject.status in ["active", "vip"] or "admin" in subject.roles) and not subject.banned`)
	blocks := mustCond(t, `all "g" {
  check "level" {
    path "subject.level"
    op "ge"
    value 3
  }
  any "who" {
    check "status" {
      path "subject.status"
      op "in"
      value ["active", "vip"]
    }
    check "admin" {
      path "subject.roles"
      op "contains"
      value "admin"
    }
  }
  none "banned" {
    check "b" {
      path "subject.banned"
      op "is_true"
    }
  }
}`)
	levels := []any{int64(1), int64(3), int64(7), nil}
	statuses := []any{"active", "idle", nil}
	roles := []any{[]any{"admin"}, []any{"dev"}, nil}
	banned := []any{true, false, nil}
	n := 0
	for _, l := range levels {
		for _, s := range statuses {
			for _, r := range roles {
				for _, b := range banned {
					flat := map[string]any{}
					for k, v := range map[string]any{"subject.level": l, "subject.status": s, "subject.roles": r, "subject.banned": b} {
						if v != nil {
							flat[k] = v
						}
					}
					vars := vm(flat)
					a, c := evalVars(str, vars).Status, evalVars(blocks, vars).Status
					if a != c {
						t.Fatalf("%v: string says %s, blocks say %s", flat, a, c)
					}
					n++
				}
			}
		}
	}
	if n != 108 {
		t.Fatal(n)
	}
}

func TestStringExpressionLeavesExplainThemselves(t *testing.T) {
	root := mustRoot(t, `subject.level >= 3 and subject.status == "active"`)
	r := evalVars(root, vm(map[string]any{"subject.level": int64(1), "subject.status": "active"}))
	if r.Status != StFail {
		t.Fatal(r.Status)
	}
	var detail, hint string
	walkProof(r.Node, func(n *ProofNode) {
		if n.Kind == "check" && n.Status == StFail {
			detail, hint = n.Detail, n.Hint
		}
	})
	if detail != "subject.level = 1, but needs >= 3" || hint != "needs subject.level >= 3 (is 1)" {
		t.Fatalf("%q / %q", detail, hint)
	}
}

func TestOpaqueFallbackStillWorks(t *testing.T) {
	root := mustRoot(t, `subject.age + subject.bonus > 2`)
	if !hasOpaque2(root) {
		t.Fatal("arithmetic between two fields is outside the typed grammar; expected the BCL fallback")
	}
	for _, c := range []struct {
		age  any
		want Status
	}{{int64(5), StPass}, {int64(1), StFail}, {nil, StUnknown}} {
		flat := map[string]any{"subject.bonus": int64(1)}
		if c.age != nil {
			flat["subject.age"] = c.age
		}
		if got := evalVars(root, vm(flat)).Status; got != c.want {
			t.Errorf("age %v: %s, want %s", c.age, got, c.want)
		}
	}
	// syntax errors are still errors, not silent fallbacks
	for _, bad := range []string{`subject.a ==`, `(subject.a == 1`, `subject.a == 1 and`, `"unterminated`} {
		if _, err := ruleRoot(t, bad); err == nil {
			t.Errorf("%q should fail to load", bad)
		}
	}
	// a fallback expression participates in lint
	sys := load(t, map[string]string{"p.bcl": `
policy "p" {
  rule "r" {
    kind expr
    expr ` + "`subject.age + subject.bonus > 2`" + `
  }
  clause "c" {
    effect allow
    require {
      rules [r]
    }
  }
}`}, nil)
	var found bool
	for _, f := range Lint(sys.Engine.Policy("p")) {
		if f.Code == "opaque-expression" {
			found = true
		}
	}
	if !found {
		t.Fatal("lint should flag the opaque expression")
	}
}

func TestStringExpressionsAreTypeChecked(t *testing.T) {
	schema := `fact_schema "subject" {
  level number
  status string
  roles string_list
  logged_in time
}`
	for src, want := range map[string]string{
		`subject.level < "high"`:          "string value is given where number",
		`subject.statuss == "x"`:          "", // warn mode: loads, warning recorded below
		`len(subject.level) > 1`:          "needs a list, string or object",
		`lower(subject.level) == "x"`:     "needs a string field",
		`hour(subject.status) > 1`:        "needs a time field",
		`subject.roles == "a"`:            "cannot be applied",
		`subject.status in "a"`:           "string value is given where string_list",
		`subject.level between 5 and 1`:   "above max",
		`subject.status matches "("`:      "invalid regular expression",
		`subject.status in_cidr ["nope"]`: "not a CIDR block",
		`sum(subject.level) > 1`:          "needs a number_list field",
	} {
		_, err := ruleRoot(t, src, schema)
		if want == "" {
			if err != nil {
				t.Errorf("%s: %v", src, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v does not contain %q", src, err, want)
		}
	}
	strict := strings.Replace(baseEngine, "clock 2026-12-07T14:05:00Z", "clock 2026-12-07T14:05:00Z\n  types strict", 1)
	files := map[string]string{"00-engine.bcl": strict, "s.bcl": schema, "p.bcl": "policy \"p\" {\n rule \"r\" {\n kind expr\n expr `subject.statuss == \"x\"`\n }\n clause \"c\" {\n effect allow\n require {\n rules [r]\n }\n }\n}"}
	if _, err := LoadSources(files); err == nil || !strings.Contains(err.Error(), `did you mean "subject.status"`) {
		t.Fatalf("strict mode should suggest the right field: %v", err)
	}
}

func TestExprNodeInsideTrees(t *testing.T) {
	root := mustCond(t, "all \"mixed\" {\n"+check("block", "d.a", "gt", "1")+"\n"+"expr \"text\" {\n source `d.b == \"x\" or d.c < 3`\n hint \"b must be x or c small\"\n}\n}")
	vars := func(a, b, c any) map[string]any {
		return vm(map[string]any{"d.a": a, "d.b": b, "d.c": c})
	}
	if got := evalVars(root, vars(int64(2), "x", int64(9))).Status; got != StPass {
		t.Errorf("%s", got)
	}
	r := evalVars(root, vars(int64(2), "y", int64(9)))
	if r.Status != StFail || !strings.Contains(r.Node.Hint, "b must be x or c small") {
		t.Errorf("%s %q", r.Status, r.Node.Hint)
	}
	if _, err := buildCond(t, "expr \"x\" {\n}"); err == nil || !strings.Contains(err.Error(), "needs `source`") {
		t.Errorf("%v", err)
	}
	if _, err := buildCond(t, "expr \"x\" {\n source `a ==`\n}"); err == nil {
		t.Error("a broken expression inside a node must fail")
	}
}

func TestLegacyWhenBlockAndOnMissing(t *testing.T) {
	sys := load(t, map[string]string{"p.bcl": `
policy "p" {
  rule "r" {
    kind expr
    when {
      all {
        subject.level >= 3
        any {
          subject.status == "active"
          subject.vip == true
        }
      }
    }
  }
  clause "c" {
    effect allow
    require {
      rules [r]
    }
  }
}`}, nil)
	r := req("u", "read", "doc:1")
	r.Subject.Attrs = map[string]any{"level": int64(4), "status": "active"}
	if d, _ := sys.Engine.Check(bg, r); !d.Allowed() {
		t.Fatalf("%s", d.Reason)
	}
	r.Subject.Attrs = map[string]any{"level": int64(4), "status": "idle", "vip": true}
	if d, _ := sys.Engine.Check(bg, r); !d.Allowed() {
		t.Fatalf("%s", d.Reason)
	}
	r.Subject.Attrs = map[string]any{"level": int64(1), "status": "active"}
	if d, _ := sys.Engine.Check(bg, r); d.Allowed() {
		t.Fatal("level too low")
	}

	for _, c := range []struct {
		attr string
		want Status
	}{{"", StUnknown}, {"on_missing unknown", StUnknown}, {"on_missing ignore", StFail}, {"missing \"fail\"", StFail}, {"missing \"pass\"", StPass}} {
		root, err := ruleRoot2(t, "subject.nope == 1", c.attr)
		if err != nil {
			t.Fatal(err)
		}
		if got := evalVars(root, vm(map[string]any{"subject.x": 1})).Status; got != c.want {
			t.Errorf("%q: %s, want %s", c.attr, got, c.want)
		}
	}
}

func ruleRoot2(t *testing.T, expr, attr string) (Cond, error) {
	t.Helper()
	sys, err := LoadSources(map[string]string{"00-engine.bcl": baseEngine, "p.bcl": fmt.Sprintf("policy \"p\" {\n rule \"r\" {\n kind expr\n expr `%s`\n %s\n }\n clause \"c\" {\n effect allow\n require {\n rules [r]\n }\n }\n}", expr, attr)})
	if err != nil {
		return nil, err
	}
	return sys.Engine.Policy("p").Rule("r").impl.(*condEval).root, nil
}

func TestStringFormsInConditionalsAndInvariants(t *testing.T) {
	sys := load(t, map[string]string{"p.bcl": `
policy "p" {
  rule "banned" {
    kind expr
    expr ` + "`subject.status == \"banned\"`" + `
  }
  rule "ok" {
    kind expr
    expr "1 == 1"
  }
  clause "block" {
    effect deny
    require {
      rules [banned]
    }
  }
  clause "go" {
    effect allow
    require {
      rules [ok]
    }
  }
  conditional "big" {
    when ` + "`resource.amount > 1000 and subject.tier in [\"gold\", \"platinum\"]`" + `
    apply ["audit"]
  }
  invariant "banned-never-allowed" {
    assume ` + "`subject.status == \"banned\"`" + `
    never allow
  }
}`}, nil)
	r := req("u", "read", "doc:1")
	r.Subject.Attrs = map[string]any{"tier": "gold", "status": "ok"}
	r.Resource.Attrs = map[string]any{"amount": int64(5000)}
	if d, _ := sys.Engine.Check(bg, r); !d.Allowed() || !d.HasObligation("audit") {
		t.Fatalf("%v %v", d.Effect, d.ObligationNames())
	}
	r.Resource.Attrs["amount"] = int64(5)
	if d, _ := sys.Engine.Check(bg, r); d.HasObligation("audit") {
		t.Fatal("amount too small")
	}
	if res := sys.Engine.Verify(sys.Engine.Policy("p")); len(res) != 1 || !res[0].Holds {
		t.Fatalf("string assume invariant should be proved: %+v", res)
	}
}

// ---- more kinds of leaf ------------------------------------------------------------

func TestTransformsIgnoreCaseAndArithmetic(t *testing.T) {
	schema := `fact_schema "d" {
  s string
  tags string_list
  nums number_list
  at time
  n number
  limit number
  open true
}`
	now := fixedNow
	vars := vm(map[string]any{
		"d.s": "Hello", "d.tags": []any{"Alpha", "Beta"}, "d.nums": []any{int64(1), int64(2), int64(6)},
		"d.at": now.Add(-3 * time.Hour).Format(time.RFC3339), "d.n": int64(40), "d.limit": int64(100),
		"env.time": now.Format(time.RFC3339), "d.later": now.Add(time.Hour).Format(time.RFC3339),
	})
	ck := func(extra string) string {
		return "check \"c\" {\n" + extra + "\n}"
	}
	cases := []struct {
		name, body string
		want       Status
	}{
		{"len transform", `path "d.tags"
transform "len"
op "eq"
value 2`, StPass},
		{"sum", `path "d.nums"
transform "sum"
op "eq"
value 9`, StPass},
		{"max", `path "d.nums"
transform "max"
op "eq"
value 6`, StPass},
		{"min", `path "d.nums"
transform "min"
op "lt"
value 2`, StPass},
		{"avg", `path "d.nums"
transform "avg"
op "eq"
value 3`, StPass},
		{"age", `path "d.at"
transform "age"
op "gt"
value "2h"`, StPass},
		{"age short", `path "d.at"
transform "age"
op "lt"
value "2h"`, StFail},
		{"hour", `path "d.at"
transform "hour"
op "between"
min 0
max 23`, StPass},
		{"lower", `path "d.s"
transform "lower"
op "eq"
value "hello"`, StPass},
		{"ignore_case eq", `path "d.s"
op "eq"
value "HELLO"
ignore_case true`, StPass},
		{"case sensitive eq", `path "d.s"
op "eq"
value "HELLO"`, StFail},
		{"ignore_case in", `path "d.s"
op "in"
value ["hi", "HELLO"]
ignore_case true`, StPass},
		{"ignore_case contains list", `path "d.tags"
op "contains"
value "alpha"
ignore_case true`, StPass},
		{"ignore_case has_any", `path "d.tags"
op "has_any"
value ["BETA", "zzz"]
ignore_case true`, StPass},
		{"ignore_case starts_with", `path "d.s"
op "starts_with"
value "HEL"
ignore_case true`, StPass},
		{"ignore_case matches", `path "d.s"
op "matches"
value "^hello$"
ignore_case true`, StPass},
		{"scale", `path "d.n"
op "le"
to "d.limit"
scale 0.5`, StPass},
		{"scale fails", `path "d.n"
op "le"
to "d.limit"
scale 0.3`, StFail},
		{"offset number", `path "d.n"
op "eq"
to "d.limit"
offset -60`, StPass},
		{"scale and offset", `path "d.n"
op "eq"
to "d.limit"
scale 0.5
offset -10`, StPass},
		{"time offset", `path "d.at"
op "before"
to "env.time"
offset "-2h"`, StPass},
		{"time offset too tight", `path "d.at"
op "before"
to "env.time"
offset "-4h"`, StFail},
		{"subset_of", `path "d.tags"
op "subset_of"
value ["Alpha", "Beta", "Gamma"]`, StPass},
	}
	for _, c := range cases {
		got := statusOf(t, ck(c.body), vars, schema)
		if got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	bad := map[string]string{
		"unknown transform":   "path \"d.s\"\ntransform \"rot13\"\nop \"eq\"\nvalue \"x\"",
		"transform type":      "path \"d.s\"\ntransform \"sum\"\nop \"eq\"\nvalue 1",
		"ignore_case number":  "path \"d.n\"\nop \"eq\"\nvalue 1\nignore_case true",
		"ignore_case op":      "path \"d.s\"\nop \"exists\"\nignore_case true",
		"scale on literal":    "path \"d.n\"\nop \"eq\"\nvalue 1\nscale 2",
		"scale on text":       "path \"d.s\"\nop \"eq\"\nto \"d.s\"\nscale 2",
		"bad cidr":            "path \"d.s\"\nop \"in_cidr\"\nvalue [\"not-a-network\"]",
		"transform on exists": "path \"d.s\"\ntransform \"len\"\nop \"exists\"",
	}
	for name, body := range bad {
		if _, err := buildCond(t, ck(body), schema); err == nil {
			t.Errorf("%s: expected a build error", name)
		}
	}
}

func TestCountingGroupsAndQuantifiers(t *testing.T) {
	yes := func(n string) string { return check(n, "d.a", "eq", "1") }
	no := func(n string) string { return check(n, "d.b", "eq", "1") }
	unk := func(n string) string { return check(n, "d.zz", "eq", "1") }
	vars := vm(map[string]any{"d.a": int64(1), "d.b": int64(2)})
	grp := func(kind string, count int, kids ...string) string {
		return fmt.Sprintf("%s \"g\" {\n count %d\n%s\n}", kind, count, strings.Join(kids, "\n"))
	}
	cases := []struct {
		name string
		root string
		want Status
	}{
		{"exactly 1 of 3 holds", grp("exactly", 1, yes("a"), no("b"), no("c")), StPass},
		{"exactly 1 but 2 pass", grp("exactly", 1, yes("a"), yes("b"), no("c")), StFail},
		{"exactly 0 of failing", grp("exactly", 0, no("a"), no("b")), StPass},
		{"atmost 1 with 1", grp("atmost", 1, yes("a"), no("b")), StPass},
		{"atmost 1 with 2", grp("atmost", 1, yes("a"), yes("b")), StFail},
		{"atmost 0", grp("atmost", 0, no("a"), no("b")), StPass},
		{"atmost with unknown", grp("atmost", 1, yes("a"), unk("b")), StUnknown},
		{"exactly with unknown", grp("exactly", 1, yes("a"), no("b"), unk("c")), StUnknown},
	}
	for _, c := range cases {
		if got := statusOf(t, c.root, vars); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	for name, root := range map[string]string{
		"atleast 0":     grp("atleast", 0, yes("a")),
		"exactly > n":   grp("exactly", 3, yes("a"), no("b")),
		"atmost needs":  "atmost \"g\" {\n" + yes("a") + "\n}",
		"count on some": "every \"e\" {\n count 2\n over \"d.l\"\n as \"x\"\n" + check("a", "x", "exists", "") + "\n}",
	} {
		if _, err := buildCond(t, root); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}

	schema := `fact_schema "d" {
  l string_list
}`
	counted := func(n int) string {
		return fmt.Sprintf("some \"s\" {\n over \"d.l\"\n as \"x\"\n count %d\n%s\n}", n, check("is-a", "x", "starts_with", `"a"`))
	}
	list := func(items ...string) map[string]any { return vm(map[string]any{"d.l": toAnySlice(items)}) }
	for _, c := range []struct {
		n     int
		items []string
		want  Status
	}{{2, []string{"ab", "ac", "b"}, StPass}, {2, []string{"ab", "b", "c"}, StFail}, {1, []string{"ab"}, StPass}, {3, []string{"ab", "ac"}, StFail}} {
		if got := statusOf(t, counted(c.n), list(c.items...), schema); got != c.want {
			t.Errorf("some count %d over %v: %s, want %s", c.n, c.items, got, c.want)
		}
	}
	r := evalVars(mustCond(t, counted(2), schema), list("ab", "b"))
	if !strings.Contains(r.Node.Hint, "at least 2 of the 2 elements") || !strings.Contains(r.Node.Hint, "(1 do)") {
		t.Errorf("%q", r.Node.Hint)
	}
}

// ---- filters for strings and the new kinds ---------------------------------------------

func TestFilterFromStringExpressions(t *testing.T) {
	mk := func(src string) *System {
		return load(t, map[string]string{"p.bcl": fmt.Sprintf(`
policy "p" {
  actions ["read"]
  resources ["item:*"]
  rule "r" {
    kind expr
    expr `+"`%s`"+`
  }
  clause "go" {
    effect allow
    require {
      rules [r]
    }
  }
}
subject "u:a" {
  attrs {
    limit 100
    team "ops"
  }
}`, src)}, nil)
	}
	fr := &FilterRequest{Subject: Subject{ID: "u:a"}, Action: "read", ResourceType: "item"}
	cases := []struct {
		expr, sql string
		complete  bool
	}{
		{`resource.region == "eu" and resource.size < 10`, "(region = ?) AND (size < ?)", true},
		{`resource.region in ["eu", "us"] or resource.owner == subject.id`, "(region IN (?, ?)) OR (owner = ?)", true},
		{`resource.size <= subject.limit`, "size <= ?", true},
		{`subject.team == "ops" and resource.name starts_with "inv-"`, "name LIKE ? ESCAPE", true},
		{`subject.team == "dev" and resource.region == "eu"`, "FALSE", true},
		{`not (resource.region == "eu")`, "NOT (region = ?)", true},
		{`resource.owner == resource.region`, "owner = region", true},
		{`len(resource.name) > 3`, "TRUE", false},
		{`lower(resource.name) == "x"`, "LOWER(name) = ?", true},
		{`resource.age + 1 > 2`, "age > ?", true},
		{`resource.age + resource.bonus > 2`, "TRUE", false},
	}
	for _, c := range cases {
		res, err := mk(c.expr).Engine.Filter(bg, fr)
		if err != nil {
			t.Fatalf("%s: %v", c.expr, err)
		}
		if res.Complete != c.complete || !strings.Contains(res.SQL.Text, c.sql) {
			t.Errorf("%s: complete=%v sql=%q, want complete=%v containing %q", c.expr, res.Complete, res.SQL.Text, c.complete, c.sql)
		}
	}
	// a subject-side scale folds into the constant
	res, _ := mk(`resource.size <= subject.limit`).Engine.Filter(bg, fr)
	if len(res.SQL.Args) != 1 || fmt.Sprint(res.SQL.Args[0]) != "100" {
		t.Errorf("%v", res.SQL.Args)
	}
}

// ---- applies ----------------------------------------------------------------------

func TestPolicyAppliesCondition(t *testing.T) {
	files := func(applies string) map[string]string {
		return map[string]string{"p.bcl": `
policy "premium-only" {
  ` + applies + `
  rule "ok" {
    kind expr
    expr "1 == 1"
  }
  clause "go" {
    effect allow
    require {
      rules [ok]
    }
  }
}
policy "lockout" {
  applies ` + "`env.lockout == true`" + `
  applies_missing "fail"
  rule "always" {
    kind expr
    expr "1 == 1"
  }
  clause "block" {
    effect deny
    require {
      rules [always]
    }
  }
}`}
	}
	asString := files("applies `subject.tier == \"premium\"`")
	asBlock := files(`applies {
    check "tier" {
      path "subject.tier"
      op "eq"
      value "premium"
    }
  }`)
	for name, f := range map[string]map[string]string{"string": asString, "block": asBlock} {
		sys := load(t, f, nil)
		r := req("u", "read", "doc:1")
		r.Subject.Attrs = map[string]any{"tier": "premium"}
		if d, _ := sys.Engine.Check(bg, r); !d.Allowed() {
			t.Fatalf("%s: premium should be allowed: %s", name, d.Reason)
		}
		r.Subject.Attrs = map[string]any{"tier": "free"}
		d, _ := sys.Engine.Check(bg, r)
		if d.Allowed() || len(d.Considered) != 0 && d.Considered[0].Policy == "premium-only" {
			t.Fatalf("%s: a policy that does not apply must not take part: %+v", name, d.Considered)
		}
		// unknown applicability: the policy cannot grant
		r.Subject.Attrs = nil
		d, _ = sys.Engine.Check(bg, r)
		if d.Allowed() || !strings.Contains(d.Considered[0].Reason, "applicability unknown") {
			t.Fatalf("%s: unknown applicability must not grant: %+v", name, d.Considered)
		}
		// but a deny policy whose applicability is unknown still denies
		r.Subject.Attrs = map[string]any{"tier": "premium"}
		r.Env = map[string]any{"lockout": true}
		if d, _ := sys.Engine.Check(bg, r); d.Allowed() {
			t.Fatalf("%s: lockout applies and denies", name)
		}
	}
}

func TestPolicyAppliesInFilterMode(t *testing.T) {
	sys := load(t, map[string]string{"p.bcl": `
policy "scoped" {
  actions ["read"]
  resources ["item:*"]
  applies ` + "`subject.tier == \"premium\"`" + `
  rule "mine" {
    kind expr
    expr ` + "`resource.owner == subject.id`" + `
  }
  clause "go" {
    effect allow
    require {
      rules [mine]
    }
  }
}
subject "u:p" {
  attrs {
    tier "premium"
  }
}
subject "u:f" {
  attrs {
    tier "free"
  }
}`}, nil)
	p, _ := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u:p"}, Action: "read", ResourceType: "item"})
	if p.Pred.String() != "resource.owner = 'u:p'" {
		t.Fatalf("%s", p.Pred)
	}
	f, _ := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u:f"}, Action: "read", ResourceType: "item"})
	if f.Pred.String() != "FALSE" {
		t.Fatalf("a policy that does not apply grants nothing: %s", f.Pred)
	}
}

func TestStringExpressionsRoundTripThroughRender(t *testing.T) {
	root := mustRoot(t, `subject.level >= 3 and len(subject.roles) > 1 and env.ip in_cidr ["10.0.0.0/8"]`)
	s := root.String()
	for _, want := range []string{"subject.level >= 3", "len(subject.roles) >", "10.0.0.0/8"} {
		if !strings.Contains(s, want) {
			t.Errorf("%q missing from %q", want, s)
		}
	}
}

// ---- arithmetic and durations in text -----------------------------------------------

func TestTextArithmeticIsFoldedIntoTypedChecks(t *testing.T) {
	now := fixedNow
	base := map[string]any{
		"subject.age": int64(5), "subject.level": int64(4), "subject.limit": int64(100),
		"resource.size": int64(40), "env.time": now.Format(time.RFC3339),
		"session.login": now.Add(-3 * time.Hour).Format(time.RFC3339),
	}
	cases := []struct {
		expr string
		want Status
	}{
		{`subject.age + 1 > 2`, StPass},
		{`subject.age + 1 > 6`, StFail},
		{`subject.age - 1 == 4`, StPass},
		{`subject.level * 2 >= 8`, StPass},
		{`subject.level * 2 > 8`, StFail},
		{`subject.level / 2 < 3`, StPass},
		{`2 * subject.level == 8`, StPass},
		{`subject.level + 2 * 3 > 9`, StPass}, // precedence: level + 6
		{`subject.level + 2 * 3 > 10`, StFail},
		{`(subject.level + 2) * 3 == 18`, StPass},
		{`10 - subject.level < 7`, StPass},  // -level + 10 < 7  =>  level > 3
		{`10 - subject.level < 6`, StFail},  // level > 4 is false for 4
		{`subject.level * -1 > -5`, StPass}, // negative scale flips the comparison
		{`subject.level * -1 > -4`, StFail},
		{`1 + 2 == 3`, StPass}, // constants fold
		{`2 * 3 > 7`, StFail},
		{`resource.size <= subject.limit * 0.5`, StPass},
		{`resource.size <= subject.limit * 0.3`, StFail},
		{`resource.size + 10 <= subject.limit * 0.5`, StPass},
		{`resource.size == subject.limit / 2 - 10`, StPass},
		{`session.login < env.time - 2h`, StPass},
		{`session.login < env.time - 4h`, StFail},
		{`session.login + 1h < env.time`, StPass},
		{`session.login + 4h < env.time`, StFail},
		{`age(session.login) > 2h`, StPass},
		{`age(session.login) < 2h`, StFail},
		{`age(session.login) >= 3h and age(session.login) <= 3h`, StPass},
		{`session.login within_last 4h`, StPass},
		{`session.login within_last 1h`, StFail},
		{`session.login older_than 2h`, StPass},
		{`session.login before env.time`, StPass},
		{`session.login after "2026-12-07T00:00:00Z"`, StPass},
		{`session.login + 1h after "2026-12-07T10:00:00Z"`, StPass},
		{`age(session.login) > 90m`, StPass},
		{`age(session.login) * 2 > 5h`, StPass},
	}
	for _, c := range cases {
		root, err := ruleRoot(t, c.expr)
		if err != nil {
			t.Errorf("%s: %v", c.expr, err)
			continue
		}
		if hasOpaque2(root) {
			t.Errorf("%s: arithmetic should fold into a typed check, got an opaque expression", c.expr)
		}
		if got := evalVars(root, vm(base)).Status; got != c.want {
			t.Errorf("%s = %s, want %s", c.expr, got, c.want)
		}
	}
	// what still needs the BCL engine: arithmetic between two fields
	for _, src := range []string{`subject.age + subject.level > 2`, `subject.age * subject.level > 2`, `subject.limit / subject.age > 2`} {
		if root := mustRoot(t, src); !hasOpaque2(root) {
			t.Errorf("%s: two-field arithmetic should stay opaque", src)
		}
	}
	// the folded check reads like the written one
	c := mustRoot(t, `subject.age + 1 > 2`).(*CCheck)
	if c.String() != "subject.age > 1" {
		t.Errorf("shifted check: %q", c.String())
	}
	c2 := mustRoot(t, `resource.size <= subject.limit * 0.5 + 10`).(*CCheck)
	if c2.To != "subject.limit" || !c2.HasScale || c2.Scale != 0.5 || c2.OffN != 10 {
		t.Errorf("to/scale/offset: %+v", c2)
	}
	for _, bad := range []string{`subject.age * 0 > 2`, `subject.age / 0 > 2`, `subject.age + "x" > 2`} {
		root, err := ruleRoot(t, bad)
		if err == nil && !hasOpaque2(root) {
			t.Errorf("%s should be rejected or fall back, not silently typed", bad)
		}
	}
}
