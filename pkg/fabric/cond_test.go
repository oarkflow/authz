package fabric

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- helpers ----------------------------------------------------------------

var fixedNow = time.Date(2026, 12, 7, 14, 5, 0, 0, time.UTC)

// buildCond compiles one condition from BCL (extra files may add schemas).
func buildCond(t *testing.T, root string, extra ...string) (Cond, error) {
	t.Helper()
	files := map[string]string{"00-engine.bcl": baseEngine, "c.bcl": "condition \"x\" {\n" + root + "\n}"}
	for i, e := range extra {
		files[fmt.Sprintf("01-extra%d.bcl", i)] = e
	}
	sys, err := LoadSources(files)
	if err != nil {
		return nil, err
	}
	c, _ := sys.Engine.Condition("x")
	return c, nil
}

func mustCond(t *testing.T, root string, extra ...string) Cond {
	t.Helper()
	c, err := buildCond(t, root, extra...)
	if err != nil {
		t.Fatalf("%v\n%s", err, root)
	}
	return c
}

func evalVars(c Cond, vars map[string]any) condResult {
	return evalCond(c, &condEnv{s: &Session{now: fixedNow}, vars: vars})
}

func check(name, path, op, value string) string {
	v := ""
	if value != "" {
		v = "\n  value " + value
	}
	return fmt.Sprintf("check %q {\n  path %q\n  op %q%s\n}", name, path, op, v)
}

func statusOf(t *testing.T, root string, vars map[string]any, extra ...string) Status {
	t.Helper()
	return evalVars(mustCond(t, root, extra...), vars).Status
}

// ---- type checking and syntax -----------------------------------------------

func TestConditionBuildErrors(t *testing.T) {
	schema := `fact_schema "subject" {
  level number
  status string
  roles string_list
  logged_in time
  active bool
}`
	cases := map[string]struct{ root, want string }{
		"unnamed node":          {"check {\n path \"subject.level\"\n op \"eq\"\n value 1\n}", "needs a name"},
		"unknown op":            {check("a", "subject.level", "approx", "1"), `unknown op "approx"`},
		"unknown key":           {"check \"a\" {\n path \"subject.level\"\n op \"eq\"\n value 1\n colour \"red\"\n}", `unknown key(s) [colour]`},
		"typo in node type":     {"chek \"a\" {\n path \"subject.level\"\n op \"eq\"\n value 1\n}", "exactly one root"},
		"missing path":          {"check \"a\" {\n op \"eq\"\n value 1\n}", "`path` must be a dotted path"},
		"missing operand":       {"check \"a\" {\n path \"subject.level\"\n op \"gt\"\n}", "needs a `value` or a `to`"},
		"both operands":         {"check \"a\" {\n path \"subject.level\"\n op \"gt\"\n value 1\n to \"subject.level\"\n}", "either `value` or `to`"},
		"unary with operand":    {check("a", "subject.status", "exists", "1"), "takes no operand"},
		"number vs string":      {check("a", "subject.level", "lt", `"high"`), "string value is given where number"},
		"order on bool":         {check("a", "subject.active", "gt", "true"), "cannot be applied to subject.active, a bool"},
		"in needs a list":       {check("a", "subject.status", "in", `"x"`), "string value is given where string_list"},
		"mixed list":            {check("a", "subject.status", "in", `["a", 1]`), "mixes string and number"},
		"contains on number":    {check("a", "subject.level", "contains", "1"), "cannot be applied"},
		"bad time literal":      {check("a", "subject.logged_in", "before", `"yesterday"`), "not a time"},
		"bad duration":          {check("a", "subject.logged_in", "within_last", `"soon"`), "not a duration"},
		"bad regex":             {check("a", "subject.status", "matches", `"("`), "invalid regular expression"},
		"between without bound": {"check \"a\" {\n path \"subject.level\"\n op \"between\"\n min 1\n}", "takes `min` and `max`"},
		"between inverted":      {"check \"a\" {\n path \"subject.level\"\n op \"between\"\n min 9\n max 1\n}", "min 9 is above max 1"},
		"bad missing":           {"check \"a\" {\n path \"subject.level\"\n op \"exists\"\n missing \"maybe\"\n}", "`missing` must be"},
		"empty group":           {"all \"g\" {\n}", "at least one child"},
		"atleast count":         {"atleast \"g\" {\n count 3\n" + check("a", "subject.level", "exists", "") + "\n" + check("b", "subject.status", "exists", "") + "\n}", "count must be between 1 and the number of children, got 3"},
		"count on all":          {"all \"g\" {\n count 1\n" + check("a", "subject.level", "exists", "") + "\n}", "belong to atleast, atmost, exactly and bounded"},
		"duplicate sibling":     {"all \"g\" {\n" + check("a", "subject.level", "exists", "") + "\n" + check("a", "subject.status", "exists", "") + "\n}", `both named "a"`},
		"unknown use":           {"use \"nope\" {\n}", `unknown condition "nope"`},
		"quant over scalar":     {"some \"s\" {\n over \"subject.level\"\n as \"x\"\n" + check("a", "x", "exists", "") + "\n}", "not a list"},
		"quant bad var":         {"some \"s\" {\n over \"subject.roles\"\n as \"a.b\"\n" + check("a", "x", "exists", "") + "\n}", "plain variable name"},
		"quant shadows root":    {"some \"s\" {\n over \"subject.roles\"\n as \"subject\"\n" + check("a", "subject", "exists", "") + "\n}", "shadows"},
		"to type mismatch":      {"check \"a\" {\n path \"subject.level\"\n op \"eq\"\n to \"subject.status\"\n}", "is a string but"},
		"bad path":              {check("a", "subject..level", "exists", ""), "dotted path"},
	}
	for name, c := range cases {
		_, err := buildCond(t, c.root, schema)
		if err == nil {
			t.Errorf("%s: expected an error containing %q", name, c.want)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not contain %q", name, err, c.want)
		}
	}
}

func TestConditionUseAndCycles(t *testing.T) {
	files := map[string]string{"00-engine.bcl": baseEngine, "c.bcl": `
condition "adult" {
  check "age" {
    path "subject.age"
    op "ge"
    value 18
  }
}
condition "eligible" {
  all "both" {
    use "adult" {
    }
    check "active" {
      path "subject.status"
      op "eq"
      value "active"
    }
  }
}`}
	sys, err := LoadSources(files)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := sys.Engine.Condition("eligible")
	if !ok {
		t.Fatal("eligible not built")
	}
	vars := map[string]any{"subject": map[string]any{"age": int64(20), "status": "active"}}
	if r := evalVars(c, vars); r.Status != StPass {
		t.Fatalf("%v", r.Node.Detail)
	}
	vars["subject"].(map[string]any)["age"] = int64(16)
	r := evalVars(c, vars)
	if r.Status != StFail || !strings.Contains(r.Node.Hint, "subject.age >= 18") {
		t.Fatalf("the hint should come from the reused condition: %q", r.Node.Hint)
	}

	files["c.bcl"] = `
condition "a" {
  use "b" {
  }
}
condition "b" {
  use "a" {
  }
}`
	if _, err := LoadSources(files); err == nil || !strings.Contains(err.Error(), "refers to itself") {
		t.Fatalf("cycle: %v", err)
	}
	files["c.bcl"] = "condition \"x\" {\n" + check("a", "subject.age", "exists", "") + "\n}\ncondition \"x\" {\n" + check("a", "subject.age", "exists", "") + "\n}"
	if _, err := LoadSources(files); err == nil {
		t.Fatal("two conditions with one name must fail (BCL rejects duplicate blocks)")
	}
}

// ---- evaluation -------------------------------------------------------------

func TestOperatorMatrix(t *testing.T) {
	schema := `fact_schema "d" {
  n number
  s string
  b bool
  t time
  tags string_list
  nums number_list
  obj {
    inner string
  }
}`
	now := fixedNow
	vars := map[string]any{"d": map[string]any{
		"n": int64(5), "s": "hello world", "b": true,
		"t":    now.Add(-10 * time.Minute).Format(time.RFC3339),
		"tags": []any{"a", "b", "c"}, "nums": []any{int64(1), int64(2)},
		"obj": map[string]any{"inner": "x"},
		"e":   "", "el": []any{},
	}, "other": map[string]any{"n": int64(5), "s": "hello world", "later": now.Add(time.Hour).Format(time.RFC3339)}}
	cases := []struct {
		path, op, value string
		want            Status
	}{
		{"d.n", "eq", "5", StPass}, {"d.n", "eq", "6", StFail}, {"d.n", "ne", "6", StPass},
		{"d.n", "lt", "6", StPass}, {"d.n", "lt", "5", StFail}, {"d.n", "le", "5", StPass},
		{"d.n", "gt", "4", StPass}, {"d.n", "ge", "5", StPass}, {"d.n", "ge", "6", StFail},
		{"d.n", "in", "[1, 5, 9]", StPass}, {"d.n", "in", "[1, 9]", StFail}, {"d.n", "not_in", "[1, 9]", StPass},
		{"d.s", "eq", `"hello world"`, StPass}, {"d.s", "starts_with", `"hello"`, StPass},
		{"d.s", "ends_with", `"world"`, StPass}, {"d.s", "ends_with", `"hello"`, StFail},
		{"d.s", "contains", `"o w"`, StPass}, {"d.s", "not_contains", `"zzz"`, StPass},
		{"d.s", "matches", `"^hel+o"`, StPass}, {"d.s", "matches", `"^world"`, StFail},
		{"d.s", "glob", `"hello*"`, StPass}, {"d.s", "glob", `"h?llo*d"`, StPass},
		{"d.s", "lt", `"zebra"`, StPass}, {"d.s", "in", `["x", "hello world"]`, StPass},
		{"d.b", "is_true", "", StPass}, {"d.b", "is_false", "", StFail}, {"d.b", "eq", "true", StPass},
		{"d.tags", "contains", `"b"`, StPass}, {"d.tags", "contains", `"z"`, StFail},
		{"d.tags", "has_any", `["z", "c"]`, StPass}, {"d.tags", "has_any", `["y", "z"]`, StFail},
		{"d.tags", "has_all", `["a", "c"]`, StPass}, {"d.tags", "has_all", `["a", "z"]`, StFail},
		{"d.tags", "has_none", `["y", "z"]`, StPass}, {"d.tags", "has_none", `["a"]`, StFail},
		{"d.tags", "not_empty", "", StPass}, {"d.tags", "empty", "", StFail},
		{"d.nums", "contains", "2", StPass}, {"d.nums", "has_any", "[7, 2]", StPass},
		{"d.e", "empty", "", StPass}, {"d.el", "empty", "", StPass}, {"d.s", "not_empty", "", StPass},
		{"d.t", "before", `"2026-12-07T15:00:00Z"`, StPass}, {"d.t", "after", `"2026-12-07T15:00:00Z"`, StFail},
		{"d.t", "within_last", `"30m"`, StPass}, {"d.t", "within_last", `"5m"`, StFail},
		{"d.t", "older_than", `"5m"`, StPass}, {"d.t", "older_than", `"30m"`, StFail},
		{"d.n", "exists", "", StPass}, {"d.zzz", "exists", "", StFail}, {"d.zzz", "missing", "", StPass},
		{"d.n", "missing", "", StFail},
		{"d.obj.inner", "eq", `"x"`, StPass},
		// missing fields are unknown, never a quiet false
		{"d.zzz", "eq", "1", StUnknown}, {"d.zzz", "lt", "1", StUnknown}, {"d.zzz", "contains", `"a"`, StUnknown},
	}
	for _, c := range cases {
		got := statusOf(t, check("t", c.path, c.op, c.value), vars, schema)
		if got != c.want {
			t.Errorf("%s %s %s = %s, want %s", c.path, c.op, c.value, got, c.want)
		}
	}
	// field-to-field
	sameN := "check \"t\" {\n path \"d.n\"\n op \"eq\"\n to \"other.n\"\n}"
	if got := statusOf(t, sameN, vars, schema); got != StPass {
		t.Errorf("to: %s", got)
	}
	later := "check \"t\" {\n path \"d.t\"\n op \"before\"\n to \"other.later\"\n}"
	if got := statusOf(t, later, vars, schema); got != StPass {
		t.Errorf("time to: %s", got)
	}
	between := "check \"t\" {\n path \"d.n\"\n op \"between\"\n min 5\n max 6\n}"
	if got := statusOf(t, between, vars, schema); got != StPass {
		t.Errorf("between inclusive lower bound: %s", got)
	}
}

func TestMissingAndTypeMismatchSemantics(t *testing.T) {
	cases := []struct {
		missing string
		want    Status
	}{{"", StUnknown}, {"unknown", StUnknown}, {"fail", StFail}, {"pass", StPass}}
	for _, c := range cases {
		extra := ""
		if c.missing != "" {
			extra = fmt.Sprintf("\n  missing %q", c.missing)
		}
		root := fmt.Sprintf("check \"a\" {\n  path \"subject.flag\"\n  op \"is_true\"%s\n}", extra)
		if got := statusOf(t, root, map[string]any{"subject": map[string]any{}}); got != c.want {
			t.Errorf("missing %q: %s, want %s", c.missing, got, c.want)
		}
	}
	// a wrong runtime type is unknown, with a reason, not a quiet false
	typed := `fact_schema "subject" {
  level number
}`
	r := evalVars(mustCond(t, check("a", "subject.level", "gt", "3"), typed), map[string]any{"subject": map[string]any{"level": "high"}})
	if r.Status != StUnknown || !strings.Contains(r.Node.Detail, "is a string, expected number") {
		t.Fatalf("%s %q", r.Status, r.Node.Detail)
	}
	// null is the same as missing
	if got := statusOf(t, check("a", "subject.level", "gt", "3"), map[string]any{"subject": map[string]any{"level": nil}}); got != StUnknown {
		t.Fatalf("null: %s", got)
	}
}

func TestGroupLogic(t *testing.T) {
	yes, no, unk := check("yes", "d.a", "eq", "1"), check("no", "d.b", "eq", "1"), check("unk", "d.zz", "eq", "1")
	vars := map[string]any{"d": map[string]any{"a": int64(1), "b": int64(2)}}
	group := func(kind string, count int, kids ...string) string {
		c := ""
		if count > 0 {
			c = fmt.Sprintf(" count %d\n", count)
		}
		return fmt.Sprintf("%s \"g\" {\n%s%s\n}", kind, c, strings.Join(kids, "\n"))
	}
	cases := []struct {
		name string
		root string
		want Status
	}{
		{"all pass", group("all", 0, yes, yes2()), StPass},
		{"all fail", group("all", 0, yes, no), StFail},
		{"all unknown", group("all", 0, yes, unk), StUnknown},
		{"all fail beats unknown", group("all", 0, no, unk), StFail},
		{"any pass beats unknown", group("any", 0, unk, yes), StPass},
		{"any unknown", group("any", 0, no, unk), StUnknown},
		{"any fail", group("any", 0, no, no2()), StFail},
		{"none of failing", group("none", 0, no, no2()), StPass},
		{"none with a pass", group("none", 0, no, yes), StFail},
		{"none of unknown stays unknown", group("none", 0, unk), StUnknown},
		{"none of one is a negation", group("none", 0, no), StPass},
		{"atleast 2 of 3", group("atleast", 2, yes, yes2(), no), StPass},
		{"atleast 2, one pass", group("atleast", 2, yes, no, no2()), StFail},
		{"atleast 2 with unknown", group("atleast", 2, yes, unk, no), StUnknown},
	}
	for _, c := range cases {
		if got := statusOf(t, c.root, vars); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func yes2() string { return check("yes2", "d.a", "ge", "1") }
func no2() string  { return check("no2", "d.b", "eq", "3") }

func TestQuantifiers(t *testing.T) {
	schema := `fact_schema "subject" {
  roles string_list
}`
	vars := func(certs ...map[string]any) map[string]any {
		items := make([]any, len(certs))
		for i, c := range certs {
			items[i] = c
		}
		return map[string]any{"subject": map[string]any{"certs": items, "roles": []any{"a", "b"}}}
	}
	some := `some "has-acls" {
  over "subject.certs"
  as "c"
  all "valid-acls" {
    check "name" {
      path "c.name"
      op "eq"
      value "ACLS"
    }
    check "unexpired" {
      path "c.expires"
      op "after"
      value "2027-01-01T00:00:00Z"
    }
  }
}`
	every := strings.Replace(strings.Replace(some, `some "has-acls"`, `every "all-acls"`, 1), "ACLS", "ACLS", 1)
	good := map[string]any{"name": "ACLS", "expires": "2027-06-01T00:00:00Z"}
	old := map[string]any{"name": "ACLS", "expires": "2025-06-01T00:00:00Z"}
	other := map[string]any{"name": "BLS", "expires": "2027-06-01T00:00:00Z"}
	cases := []struct {
		name string
		root string
		vars map[string]any
		want Status
	}{
		{"some: one valid", some, vars(other, good), StPass},
		{"some: none valid", some, vars(other, old), StFail},
		{"some: empty list fails", some, vars(), StFail},
		{"every: all valid", every, vars(good, good), StPass},
		{"every: one invalid", every, vars(good, old), StFail},
		{"every: empty list holds vacuously", every, vars(), StPass},
		{"some: missing list is unknown", some, map[string]any{"subject": map[string]any{}}, StUnknown},
	}
	for _, c := range cases {
		if got := statusOf(t, c.root, c.vars, schema); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	// proof shows the element that satisfied the body
	r := evalVars(mustCond(t, some, schema), vars(other, good))
	if len(r.Node.Children) != 2 || r.Node.Children[1].Status != StPass || !strings.Contains(r.Node.Detail, "1 of 2 elements") {
		t.Fatalf("%+v", r.Node)
	}
	// scalar lists: variable is the element itself
	scalar := "some \"s\" {\n over \"subject.roles\"\n as \"r\"\n" + check("is-b", "r", "eq", `"b"`) + "\n}"
	if got := statusOf(t, scalar, vars(), schema); got != StPass {
		t.Errorf("scalar element: %s", got)
	}
}

func TestLeafLevelProofsAndHints(t *testing.T) {
	root := `all "gate" {
  check "level" {
    path "subject.level"
    op "ge"
    value 3
  }
  check "status" {
    path "subject.status"
    op "in"
    value ["active", "vip"]
    hint "ask an admin to activate the account"
  }
  none "banned" {
    check "is-banned" {
      path "subject.status"
      op "eq"
      value "banned"
    }
  }
}`
	c := mustCond(t, root)
	r := evalVars(c, map[string]any{"subject": map[string]any{"level": int64(1), "status": "banned"}})
	if r.Status != StFail {
		t.Fatal(r.Status)
	}
	byName := map[string]*ProofNode{}
	walkProof(r.Node, func(n *ProofNode) { byName[n.Name] = n })
	if got := byName["level"].Detail; got != `subject.level = 1, but needs >= 3` {
		t.Errorf("level detail: %q", got)
	}
	if got := byName["level"].Hint; got != "needs subject.level >= 3 (is 1)" {
		t.Errorf("level hint: %q", got)
	}
	if got := byName["status"].Hint; got != "ask an admin to activate the account" {
		t.Errorf("a hint on the check overrides the generated one: %q", got)
	}
	if got := byName["banned"].Hint; !strings.Contains(got, "is-banned must not hold") {
		t.Errorf("a failing none names what must not hold: %q", got)
	}
	if !strings.Contains(r.Node.Hint, "needs subject.level >= 3 (is 1)") || !strings.Contains(r.Node.Hint, "ask an admin") {
		t.Errorf("group hint should join its children's: %q", r.Node.Hint)
	}
	if byName["gate"].Detail != "0 of 3 pass" && byName["gate"].Detail != "1 of 3 pass" {
		t.Errorf("group detail %q", byName["gate"].Detail)
	}
}

func walkProof(n *ProofNode, fn func(*ProofNode)) {
	if n == nil {
		return
	}
	fn(n)
	for _, c := range n.Children {
		walkProof(c, fn)
	}
}

// ---- schemas ------------------------------------------------------------------

func TestSchemaTyping(t *testing.T) {
	schema := `fact_schema "subject" {
  level number
  status string
}`
	root := check("a", "subject.statuss", "eq", `"x"`)

	// default (warn): loads, remembers a warning with a suggestion
	files := map[string]string{"00-engine.bcl": baseEngine, "s.bcl": schema, "c.bcl": "condition \"x\" {\n" + root + "\n}"}
	sys, err := LoadSources(files)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, w := range sys.Engine.Warnings() {
		if w.Code == "unknown-field" && strings.Contains(w.Message, `did you mean "subject.status"`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected an unknown-field warning with a suggestion, got %+v", sys.Engine.Warnings())
	}
	if f := sys.Engine.LintAll(); len(f) == 0 {
		t.Fatal("LintAll must include load warnings")
	}

	// strict: refuses to load
	strict := strings.Replace(baseEngine, `clock 2026-12-07T14:05:00Z`, "clock 2026-12-07T14:05:00Z\n  types strict", 1)
	files["00-engine.bcl"] = strict
	if _, err := LoadSources(files); err == nil || !strings.Contains(err.Error(), "did you mean") {
		t.Fatalf("strict mode: %v", err)
	}
	// off: silent
	files["00-engine.bcl"] = strings.Replace(baseEngine, `clock 2026-12-07T14:05:00Z`, "clock 2026-12-07T14:05:00Z\n  types off", 1)
	sys, err = LoadSources(files)
	if err != nil || len(sys.Engine.Warnings()) != 0 {
		t.Fatalf("types off: %v %v", err, sys.Engine.Warnings())
	}
	// a root without a schema is open and untyped
	delete(files, "s.bcl")
	files["00-engine.bcl"] = strict
	if _, err := LoadSources(files); err != nil {
		t.Fatalf("no schema means no complaints: %v", err)
	}
	// open schemas allow extra fields
	files["s.bcl"] = strings.Replace(schema, "status string", "status string\n  open true", 1)
	if _, err := LoadSources(files); err != nil {
		t.Fatalf("open schema: %v", err)
	}
	// an unknown schema type is an error
	files["s.bcl"] = "fact_schema \"subject\" {\n  level numbre\n}"
	if _, err := LoadSources(files); err == nil || !strings.Contains(err.Error(), "unknown type") {
		t.Fatalf("%v", err)
	}
	// built-in fields are known, and env.time is a time
	files["s.bcl"] = schema
	files["c.bcl"] = "condition \"x\" {\n" + check("a", "env.time", "after", `"2026-01-01T00:00:00Z"`) + "\n}"
	if _, err := LoadSources(files); err != nil {
		t.Fatalf("builtin env.time: %v", err)
	}
	files["c.bcl"] = "condition \"x\" {\n" + check("a", "subject.roles", "has_any", `["a"]`) + "\n}"
	if _, err := LoadSources(files); err != nil {
		t.Fatalf("builtin subject.roles: %v", err)
	}
	files["c.bcl"] = "condition \"x\" {\n" + check("a", "subject.roles", "eq", `"a"`) + "\n}"
	if _, err := LoadSources(files); err == nil {
		t.Fatal("eq on a list field must be a type error")
	}
}

// ---- policies that use conditions -------------------------------------------

func condPolicy(rules, clauses string, extra ...string) map[string]string {
	f := map[string]string{"00-engine.bcl": baseEngine, "p.bcl": "policy \"p\" {\n" + rules + "\n" + clauses + "\n}"}
	for i, e := range extra {
		f[fmt.Sprintf("01-%d.bcl", i)] = e
	}
	return f
}

func TestConditionRulesInPolicies(t *testing.T) {
	rules := `
rule "adult" {
  kind condition
  check "age" {
    path "subject.age"
    op "ge"
    value 18
    hint "only adults"
  }
}
rule "region" {
  kind condition
  check "eu" {
    path "env.region"
    op "in"
    value ["de", "fr"]
  }
}`
	clauses := `
clause "go" {
  effect allow
  require {
    all "both" {
      rules [adult, region]
    }
  }
}`
	sys, err := LoadSources(condPolicy(rules, clauses))
	if err != nil {
		t.Fatal(err)
	}
	r := req("u", "read", "doc:1")
	r.Subject.Attrs = map[string]any{"age": int64(30)}
	r.Env = map[string]any{"region": "de"}
	if d, _ := sys.Engine.Check(bg, r); !d.Allowed() {
		t.Fatalf("%s", d.Reason)
	}
	r.Subject.Attrs["age"] = int64(12)
	d, _ := sys.Engine.Check(bg, r)
	if d.Allowed() || !strings.Contains(d.Counter[0].Note, "only adults") {
		t.Fatalf("%+v", d.Counter)
	}
	// the counterfactual names the check, with the actual value
	r.Subject.Attrs["age"] = int64(30)
	r.Env["region"] = "us"
	d, _ = sys.Engine.Check(bg, r)
	if d.Allowed() || !strings.Contains(d.Counter[0].Note, `env.region in ["de", "fr"] (is "us")`) {
		t.Fatalf("%+v", d.Counter)
	}
	// missing data is unknown, so it fails closed and says why
	delete(r.Env, "region")
	d, _ = sys.Engine.Check(bg, r)
	if d.Allowed() || !strings.Contains(d.Reason, "env.region is missing") {
		t.Fatalf("%s", d.Reason)
	}
	// the proof carries the check nodes with their facts
	var checks int
	walkProof(d.Proof, func(n *ProofNode) {
		if n.Kind == "check" {
			checks++
		}
	})
	if checks == 0 {
		t.Fatal("the proof must contain the individual checks")
	}
	mustBCL(t, "decision with checks", RenderDecision(d))
}

func TestConditionRuleKeyValidation(t *testing.T) {
	_, err := LoadSources(condPolicy(`
rule "r" {
  kind condition
  colour "red"
  check "a" {
    path "subject.x"
    op "exists"
  }
}`, `
clause "c" {
  effect allow
  require {
    rules [r]
  }
}`))
	if err == nil || !strings.Contains(err.Error(), `unknown key(s) [colour]`) {
		t.Fatalf("%v", err)
	}
}

func TestStructuredRequireMatchesStringAlgebra(t *testing.T) {
	rules := ""
	names := []string{"a", "b", "c", "d"}
	for _, n := range names {
		rules += fmt.Sprintf("rule %q {\n  kind condition\n  check \"x\" {\n    path \"env.%s\"\n    op \"is_true\"\n    missing \"fail\"\n  }\n}\n", n, n)
	}
	structured := `
clause "go" {
  effect allow
  require {
    all "top" {
      rules [a]
      any "either" {
        rules [b, c]
      }
      none "not-d" {
        rules [d]
      }
    }
  }
}`
	legacy := "clause \"go\" {\n  effect allow\n  require `a and (b or c) and not d`\n}"
	s1, err := LoadSources(condPolicy(rules, structured))
	if err != nil {
		t.Fatal(err)
	}
	s2, err := LoadSources(condPolicy(rules, legacy))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := s1.Engine.Policy("p").Clauses[0].RequireSrc, s2.Engine.Policy("p").Clauses[0].RequireSrc; got != want {
		t.Fatalf("structured %q vs string %q", got, want)
	}
	for mask := 0; mask < 16; mask++ {
		r := req("u", "read", "doc:1")
		r.Env = map[string]any{}
		for i, n := range names {
			r.Env[n] = mask&(1<<i) != 0
		}
		d1, _ := s1.Engine.Check(bg, r)
		d2, _ := s2.Engine.Check(bg, r)
		want := mask&1 != 0 && (mask&2 != 0 || mask&4 != 0) && mask&8 == 0
		if d1.Allowed() != want || d2.Allowed() != want {
			t.Fatalf("mask %04b: structured %v, string %v, want %v", mask, d1.Allowed(), d2.Allowed(), want)
		}
	}
}

func TestRequireBlockErrors(t *testing.T) {
	rules := "rule \"a\" {\n  kind condition\n  check \"x\" {\n    path \"env.a\"\n    op \"exists\"\n  }\n}"
	cases := map[string]string{
		"unnamed group":   "require {\n all {\n rules [a]\n }\n any {\n rules [a]\n }\n }",
		"unknown rule":    "require {\n rules [ghost]\n }",
		"unknown key":     "require {\n rulez [a]\n }",
		"empty":           "require {\n }",
		"atleast count":   "require {\n atleast \"g\" {\n count 5\n rules [a]\n }\n }",
		"unknown nested":  "require {\n all \"g\" {\n rules [a]\n colour \"red\"\n }\n }",
		"missing require": "reason \"x\"",
	}
	for name, body := range cases {
		clauses := "clause \"c\" {\n  effect allow\n  " + body + "\n}"
		if name == "unnamed group" {
			clauses = "clause \"c\" {\n  effect allow\n  " + body + "\n}"
		}
		if _, err := LoadSources(condPolicy(rules, clauses)); err == nil {
			t.Errorf("%s: expected a load error", name)
		}
	}
}

func TestStructuredConditionalObligations(t *testing.T) {
	rules := `
rule "ok" {
  kind condition
  check "x" {
    path "env.ok"
    op "is_true"
  }
}`
	clauses := `
clause "go" {
  effect allow
  require {
    rules [ok]
  }
}
conditional "vip-audit" {
  condition {
    all "vip" {
      check "level" {
        path "subject.tier"
        op "in"
        value ["gold", "platinum"]
      }
      check "big" {
        path "resource.amount"
        op "gt"
        value 1000
      }
    }
  }
  apply ["audit"]
}`
	sys, err := LoadSources(condPolicy(rules, clauses))
	if err != nil {
		t.Fatal(err)
	}
	r := req("u", "read", "doc:1")
	r.Env = map[string]any{"ok": true}
	r.Subject.Attrs = map[string]any{"tier": "gold"}
	r.Resource.Attrs = map[string]any{"amount": int64(5000)}
	if d, _ := sys.Engine.Check(bg, r); !d.HasObligation("audit") {
		t.Fatalf("%v", d.ObligationNames())
	}
	r.Resource.Attrs["amount"] = int64(10)
	if d, _ := sys.Engine.Check(bg, r); d.HasObligation("audit") {
		t.Fatal("the condition does not hold, so no obligation")
	}
	delete(r.Resource.Attrs, "amount")
	if d, _ := sys.Engine.Check(bg, r); !d.HasObligation("audit") {
		t.Fatal("an unknown condition applies the obligation: restrictions fail safe")
	}
}

func TestUnnamedSiblingsCannotSilentlyDropNodes(t *testing.T) {
	// BCL merges unnamed sibling blocks; the loader refuses them instead.
	two := "all \"g\" {\n check {\n path \"d.a\"\n op \"eq\"\n value 1\n }\n check {\n path \"d.b\"\n op \"eq\"\n value 2\n }\n}"
	if _, err := buildCond(t, two); err == nil || !strings.Contains(err.Error(), "needs a name") {
		t.Fatalf("%v", err)
	}
}

// ---- solver ---------------------------------------------------------------------

func TestSolverDecisions(t *testing.T) {
	schema := `fact_schema "d" {
  x number
  s string
  b bool
}`
	c := func(kind string, kids ...string) string {
		return fmt.Sprintf("%s \"g\" {\n%s\n}", kind, strings.Join(kids, "\n"))
	}
	n := func(name, op, v string) string { return check(name, "d.x", op, v) }
	str := func(name, op, v string) string { return check(name, "d.s", op, v) }
	cases := []struct {
		name  string
		root  string
		sat   bool
		exact bool
	}{
		{"consistent range", c("all", n("a", "gt", "3"), n("b", "lt", "9")), true, true},
		{"empty range", c("all", n("a", "gt", "5"), n("b", "lt", "3")), false, true},
		{"point range ok", c("all", n("a", "ge", "5"), n("b", "le", "5")), true, true},
		{"point range open", c("all", n("a", "gt", "5"), n("b", "le", "5")), false, true},
		{"point excluded", c("all", n("a", "ge", "5"), n("b", "le", "5"), n("c", "ne", "5")), false, true},
		{"dense interval survives ne", c("all", n("a", "gt", "5"), n("b", "lt", "6"), n("c", "ne", "5.5")), true, true},
		{"eq vs ne", c("all", n("a", "eq", "4"), n("b", "ne", "4")), false, true},
		{"eq vs eq", c("all", n("a", "eq", "4"), n("b", "eq", "5")), false, true},
		{"eq inside range", c("all", n("a", "eq", "4"), n("b", "gt", "3")), true, true},
		{"eq outside range", c("all", n("a", "eq", "4"), n("b", "gt", "4")), false, true},
		{"in intersect", c("all", n("a", "in", "[1, 2, 3]"), n("b", "in", "[3, 4]")), true, true},
		{"in disjoint", c("all", n("a", "in", "[1, 2]"), n("b", "in", "[3, 4]")), false, true},
		{"in minus not_in", c("all", n("a", "in", "[1, 2]"), n("b", "not_in", "[1, 2]")), false, true},
		{"between", c("all", n("a", "between", ""), n("b", "gt", "0")), true, true},
		{"string conflict", c("all", str("a", "eq", `"x"`), str("b", "eq", `"y"`)), false, true},
		{"string range", c("all", str("a", "gt", `"b"`), str("b", "lt", `"c"`)), true, true},
		{"or rescues", c("any", c2("all", n("a", "gt", "5"), n("b", "lt", "3")), n("z", "eq", "1")), true, true},
		{"none of negates", c("none", n("a", "gt", "5")), true, true},
		{"none contradiction", c("all", n("a", "gt", "5"), c2("none", n("b", "gt", "3"))), false, true},
		{"exists vs missing", c("all", check("a", "d.x", "exists", ""), check("b", "d.x", "missing", "")), false, true},
		{"missing vs value", c("all", check("a", "d.x", "missing", ""), n("b", "eq", "1")), false, true},
		{"bool conflict", c("all", check("a", "d.b", "is_true", ""), check("b", "d.b", "is_false", "")), false, true},
		{"bool ne", c("all", check("a", "d.b", "is_true", ""), check("b", "d.b", "ne", "true")), false, true},
		{"regex is decided", c("all", str("a", "matches", `"^a"`), n("b", "gt", "1")), true, true},
		{"opaque pair contradicts", c("all", str("a", "matches", `"^a"`), c2("none", str("b", "matches", `"^a"`))), false, true},
		{"atleast 1 is any", c("atleast", n("a", "gt", "5"), n("b", "lt", "3")), true, true},
	}
	for _, tc := range cases {
		root := tc.root
		if tc.name == "between" {
			root = c("all", "check \"a\" {\n path \"d.x\"\n op \"between\"\n min 1\n max 5\n}", n("b", "gt", "0"))
		}
		if tc.name == "atleast 1 is any" {
			root = "atleast \"g\" {\n count 1\n" + n("a", "gt", "5") + "\n" + n("b", "lt", "3") + "\n}"
		}
		cond := mustCond(t, root, schema)
		s := Satisfiable(cond)
		if s.Satisfiable != tc.sat || (s.Exact != tc.exact && tc.sat) {
			t.Errorf("%s: sat=%v exact=%v, want sat=%v exact=%v", tc.name, s.Satisfiable, s.Exact, tc.sat, tc.exact)
		}
		// every exact model is a real one: it makes the condition pass
		if s.Satisfiable && s.Exact {
			vars := map[string]any{}
			for path, v := range s.Values {
				setPath(vars, path, v)
			}
			if r := evalVars(cond, vars); r.Status != StPass {
				t.Errorf("%s: witness %v does not satisfy the condition: %s (%s)", tc.name, s.Model, r.Status, r.Node.Detail)
			}
		}
	}
}

func c2(kind string, kids ...string) string {
	return fmt.Sprintf("%s \"inner-%s\" {\n%s\n}", kind, kind, strings.Join(kids, "\n"))
}

func TestTautologyAndImplication(t *testing.T) {
	x := func(name, op, v string) string { return check(name, "d.x", op, v) }
	all := func(kids ...string) Cond {
		return mustCond(t, fmt.Sprintf("all \"g\" {\n%s\n}", strings.Join(kids, "\n")))
	}
	any := func(kids ...string) Cond {
		return mustCond(t, fmt.Sprintf("any \"g\" {\n%s\n}", strings.Join(kids, "\n")))
	}
	if !Tautology(any(x("a", "lt", "5"), x("b", "ge", "5"))) {
		t.Error("x<5 or x>=5 is a tautology over present values")
	}
	if Tautology(any(x("a", "lt", "5"), x("b", "gt", "5"))) {
		t.Error("x<5 or x>5 misses x==5")
	}
	if !Implies(all(x("a", "gt", "5")), all(x("b", "gt", "3"))) {
		t.Error("x>5 implies x>3")
	}
	if Implies(all(x("a", "gt", "3")), all(x("b", "gt", "5"))) {
		t.Error("x>3 does not imply x>5")
	}
	if !Implies(all(x("a", "eq", "4")), all(x("b", "in", "[3, 4, 5]"))) {
		t.Error("x==4 implies x in [3,4,5]")
	}
}

func TestSolverAgreesWithEvaluator(t *testing.T) {
	// Exhaustively compare the solver with the evaluator on small conditions
	// over a grid of values: whenever some grid value passes, the solver must
	// say satisfiable; whenever the solver says unsatisfiable, nothing passes.
	ops := []struct{ op, v string }{
		{"eq", "2"}, {"ne", "2"}, {"lt", "3"}, {"le", "3"}, {"gt", "1"}, {"ge", "1"},
		{"in", "[1, 3]"}, {"not_in", "[2]"},
	}
	grid := []any{int64(0), int64(1), int64(2), int64(3), int64(4), 1.5, 2.5}
	count := 0
	for i, a := range ops {
		for j, b := range ops {
			for _, kind := range []string{"all", "any"} {
				for _, negate := range []bool{false, true} {
					body := fmt.Sprintf("%s \"g\" {\n%s\n%s\n}", kind, check("a", "d.x", a.op, a.v), check("b", "d.x", b.op, b.v))
					if negate {
						body = fmt.Sprintf("none \"n\" {\n%s\n}", body)
					}
					cond := mustCond(t, body)
					s := Satisfiable(cond)
					anyPass := false
					for _, g := range grid {
						if evalVars(cond, map[string]any{"d": map[string]any{"x": g}}).Status == StPass {
							anyPass = true
						}
					}
					if anyPass && !s.Satisfiable {
						t.Fatalf("op %d,%d %s negate=%v: solver says unsatisfiable but the grid passes", i, j, kind, negate)
					}
					if s.Satisfiable && s.Exact {
						vars := map[string]any{}
						for p, v := range s.Values {
							setPath(vars, p, v)
						}
						if r := evalVars(cond, vars); r.Status != StPass {
							t.Fatalf("op %d,%d %s negate=%v: witness %v fails", i, j, kind, negate, s.Model)
						}
					}
					count++
				}
			}
		}
	}
	if count < 200 {
		t.Fatalf("only %d combinations ran", count)
	}
}

func TestLintFindsConditionSmells(t *testing.T) {
	rules := `
rule "contradiction" {
  kind condition
  all "g" {
    check "high" {
      path "env.x"
      op "gt"
      value 10
    }
    check "low" {
      path "env.x"
      op "lt"
      value 5
    }
  }
}
rule "always" {
  kind condition
  any "g" {
    check "small" {
      path "env.x"
      op "lt"
      value 5
    }
    check "big" {
      path "env.x"
      op "ge"
      value 5
    }
  }
}
rule "redundant" {
  kind condition
  all "g" {
    check "over-ten" {
      path "env.x"
      op "gt"
      value 10
    }
    check "over-three" {
      path "env.x"
      op "gt"
      value 3
    }
  }
}
rule "legacy" {
  kind expr
  expr "subject.age + subject.bonus > 2"
}
rule "fine" {
  kind condition
  check "ok" {
    path "env.y"
    op "is_true"
  }
}`
	clauses := `
clause "dead" {
  effect allow
  require {
    all "d" {
      rules [contradiction, fine]
    }
  }
}
clause "live" {
  effect allow
  require {
    rules [redundant, always, legacy, fine]
  }
}`
	sys, err := LoadSources(condPolicy(rules, clauses))
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]string{}
	for _, f := range Lint(sys.Engine.Policy("p")) {
		codes[f.Code] += f.Message + "|"
	}
	for _, want := range []struct{ code, sub string }{
		{"unsatisfiable-condition", `"contradiction"`},
		{"tautological-condition", `"always"`},
		{"redundant-check", `"over-three" is implied by "over-ten"`},
		{"dead-clause", `"dead"`},
		{"opaque-expression", `"legacy"`},
	} {
		if !strings.Contains(codes[want.code], want.sub) {
			t.Errorf("missing %s mentioning %s; got %v", want.code, want.sub, codes)
		}
	}
	if strings.Contains(codes["unsatisfiable-condition"], `"fine"`) || strings.Contains(codes["redundant-check"], `"ok"`) {
		t.Error("clean rules must not be flagged")
	}
}

// ---- assume invariants -----------------------------------------------------------

const assumeRules = `
rule "banned" {
  kind condition
  check "is-banned" {
    path "subject.status"
    op "eq"
    value "banned"
  }
}
rule "adult" {
  kind condition
  check "age" {
    path "subject.age"
    op "ge"
    value 18
  }
}
rule "approved" {
  kind approval
  quorum 1
}
`

func assumeBanned() string {
	return `
invariant "banned-never-allowed" {
  assume {
    check "is-banned" {
      path "subject.status"
      op "eq"
      value "banned"
    }
  }
  never allow
}`
}

func TestAssumeInvariantHolds(t *testing.T) {
	clauses := `
clause "block" {
  effect deny
  require {
    rules [banned]
  }
}
clause "go" {
  effect allow
  require {
    all "g" {
      rules [adult, approved]
    }
  }
}` + assumeBanned()
	sys, err := LoadSources(condPolicy(assumeRules, clauses))
	if err != nil {
		t.Fatal(err)
	}
	res := sys.Engine.Verify(sys.Engine.Policy("p"))
	if len(res) != 1 || !res[0].Holds || !strings.Contains(res[0].Note, "proved") {
		t.Fatalf("%+v", res)
	}
}

func TestAssumeInvariantFindsCounterexample(t *testing.T) {
	// the deny clause forgets about the "banned" status, so an adult with an
	// approval is allowed while banned
	clauses := `
clause "block" {
  effect deny
  require {
    all "g" {
      rules [banned]
      none "young" {
        rules [adult]
      }
    }
  }
}
clause "go" {
  effect allow
  require {
    all "g" {
      rules [adult, approved]
    }
  }
}` + assumeBanned()
	sys, err := LoadSources(condPolicy(assumeRules, clauses))
	if err != nil {
		t.Fatal(err)
	}
	res := sys.Engine.Verify(sys.Engine.Policy("p"))[0]
	if res.Holds || res.Clause != "go" {
		t.Fatalf("expected a counterexample through clause go: %+v", res)
	}
	joined := strings.Join(res.Witness, "; ")
	if !strings.Contains(joined, `subject.status = "banned"`) || !strings.Contains(joined, "subject.age = ") {
		t.Fatalf("the witness should name the field values: %s", joined)
	}
	mustBCL(t, "verification with witness", RenderVerify([]VerifyResult{res}))
}

func TestAssumeInvariantRespectsCombineAndIndeterminate(t *testing.T) {
	clauses := `
clause "block" {
  effect deny
  require {
    rules [banned]
  }
}
clause "go" {
  effect allow
  require {
    all "g" {
      rules [adult]
    }
  }
}` + assumeBanned()
	sys, err := LoadSources(condPolicy(assumeRules, clauses))
	if err != nil {
		t.Fatal(err)
	}
	p := sys.Engine.Policy("p")
	if !sys.Engine.Verify(p)[0].Holds {
		t.Fatal("deny_overrides: holds")
	}
	p.Combine = PermitOverrides
	if sys.Engine.Verify(p)[0].Holds {
		t.Fatal("permit_overrides lets the allow clause win over the deny")
	}
	p.Combine = FirstApplicable // deny clause is first, so it outranks
	if !sys.Engine.Verify(p)[0].Holds {
		t.Fatal("first_applicable with the deny first: holds")
	}
	p.Clauses[0], p.Clauses[1] = p.Clauses[1], p.Clauses[0] // allow first now wins
	if sys.Engine.Verify(p)[0].Holds {
		t.Fatal("first_applicable with the allow first: violated")
	}
	p.Clauses[0], p.Clauses[1] = p.Clauses[1], p.Clauses[0]
	p.Combine = DenyOverrides
	sys.Engine.SetConfig(EngineConfig{OnIndeterminate: "ignore"})
	if r := sys.Engine.Verify(p)[0]; r.Holds || !strings.Contains(r.Note, "on_indeterminate deny") {
		t.Fatalf("assume proofs require fail-closed: %+v", r)
	}
}

func TestAssumeMustSayNeverAllow(t *testing.T) {
	bad := strings.Replace(assumeBanned(), "never allow", `never ["deny"]`, 1)
	clauses := "clause \"go\" {\n  effect allow\n  require {\n    rules [adult]\n  }\n}" + bad
	if _, err := LoadSources(condPolicy(assumeRules, clauses)); err == nil || !strings.Contains(err.Error(), "never allow") {
		t.Fatalf("%v", err)
	}
}

// ---- partial evaluation ----------------------------------------------------------

// tri is SQL's three-valued truth.
type tri int

const (
	triFalse tri = iota
	triNull
	triTrue
)

func triNot(a tri) tri {
	switch a {
	case triTrue:
		return triFalse
	case triFalse:
		return triTrue
	}
	return triNull
}

func triFromBool(b bool) tri {
	if b {
		return triTrue
	}
	return triFalse
}

// evalPred evaluates a predicate over one row with SQL NULL semantics.
func evalPred(t *testing.T, p Pred, row map[string]any) tri {
	get := func(field string) (any, bool) {
		v, ok := row[strings.TrimPrefix(field, "resource.")]
		return v, ok && v != nil
	}
	switch q := p.(type) {
	case PTrue:
		return triTrue
	case PFalse:
		return triFalse
	case PNot:
		return triNot(evalPred(t, q.Kid, row))
	case PAnd:
		out := triTrue
		for _, k := range q.Kids {
			v := evalPred(t, k, row)
			if v == triFalse {
				return triFalse
			}
			if v == triNull {
				out = triNull
			}
		}
		return out
	case POr:
		out := triFalse
		for _, k := range q.Kids {
			v := evalPred(t, k, row)
			if v == triTrue {
				return triTrue
			}
			if v == triNull {
				out = triNull
			}
		}
		return out
	case PNull:
		_, present := get(q.Field)
		return triFromBool(present != q.IsNull)
	case PCmp:
		v, ok := get(q.Field)
		if !ok {
			return triNull
		}
		eq := fmt.Sprint(v) == fmt.Sprint(q.Value)
		if q.Op == "eq" {
			return triFromBool(eq)
		}
		if q.Op == "ne" {
			return triFromBool(!eq)
		}
		t.Fatalf("ordering comparison %s is not exercised here", q.Op)
	case PColCmp:
		l, ok1 := get(q.Left)
		r, ok2 := get(q.Right)
		if !ok1 || !ok2 {
			return triNull
		}
		eq := fmt.Sprint(l) == fmt.Sprint(r)
		if q.Op == "ne" {
			return triFromBool(!eq)
		}
		return triFromBool(eq)
	case PIn:
		v, ok := get(q.Field)
		if !ok {
			return triNull
		}
		for _, x := range q.Values {
			if fmt.Sprint(x) == fmt.Sprint(v) {
				return triTrue
			}
		}
		return triFalse
	case PLike:
		v, ok := get(q.Field)
		if !ok {
			return triNull
		}
		pat := strings.ReplaceAll(strings.ReplaceAll(q.Pattern, `\%`, "\x00"), `\_`, "\x01")
		pat = strings.ReplaceAll(strings.ReplaceAll(pat, "%", "*"), "_", "?")
		pat = strings.ReplaceAll(strings.ReplaceAll(pat, "\x00", "%"), "\x01", "_")
		return triFromBool(glob(pat, fmt.Sprint(v)))
	case POpaque:
		t.Fatalf("an exact filter must not contain opaque terms: %s", q.Expr)
	}
	t.Fatalf("unhandled predicate %T", p)
	return triFalse
}

func TestFilterIsExactAndAgreesWithCheck(t *testing.T) {
	sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", "documents"))
	depts := []any{"finance", "engineering", nil}
	owners := []any{"u:ann", "u:zed", nil}
	classes := []any{"internal", "secret", nil}
	ids := []string{"d9", "d8"} // u:bob gets an ACL grant on d9 below
	sys.Store.AddACL(ACLEntry{ID: "t1", Subject: "u:bob", Action: "read", Resource: "document:d9"})
	users := []string{"u:ann", "u:bob", "u:cat", "u:ghost"}
	rows := 0
	for _, user := range users {
		res, err := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: user}, Action: "read", ResourceType: "document"})
		if err != nil {
			t.Fatal(err)
		}
		if !res.Complete {
			t.Fatalf("%s: the documents policy is fully reducible, got %s", user, res.Note)
		}
		for _, id := range ids {
			for _, dep := range depts {
				for _, own := range owners {
					for _, cls := range classes {
						row := map[string]any{"id": id, "department": dep, "owner": own, "classification": cls}
						attrs := map[string]any{}
						for k, v := range row {
							if v != nil && k != "id" {
								attrs[k] = v
							}
						}
						// subject attributes come from the store; the row's id is real
						d, err := sys.Engine.Check(bg, &Request{Subject: Subject{ID: user}, Action: "read",
							Resource: Resource{Type: "document", ID: id, Attrs: attrs}})
						if err != nil {
							t.Fatal(err)
						}
						got := evalPred(t, res.Pred, row) == triTrue
						if got != d.Allowed() {
							t.Fatalf("%s on %v: Check says %v but the filter %q says %v", user, row, d.Allowed(), res.Pred, got)
						}
						rows++
					}
				}
			}
		}
	}
	if rows < 200 {
		t.Fatalf("only %d rows compared", rows)
	}
}

func TestFilterOperatorsReduceToSQL(t *testing.T) {
	schema := `fact_schema "resource" {
  name string
  region string
  size number
  tags string_list
  archived bool
  owner string
  open true
}`
	mk := func(root string) *System {
		return load(t, map[string]string{
			"s.bcl": schema,
			"p.bcl": fmt.Sprintf(`
policy "p" {
  actions ["read"]
  resources ["item:*"]
  rule "r" {
    kind condition
    %s
  }
  clause "go" {
    effect allow
    require {
      rules [r]
    }
  }
}`, root),
		}, nil)
	}
	cases := []struct {
		name, root, sql string
		complete        bool
	}{
		{"eq", check("c", "resource.region", "eq", `"eu"`), "region = ?", true},
		{"ne", check("c", "resource.region", "ne", `"eu"`), "region <> ?", true},
		{"lt", check("c", "resource.size", "lt", "10"), "size < ?", true},
		{"in", check("c", "resource.region", "in", `["eu", "us"]`), "region IN (?, ?)", true},
		{"not_in", check("c", "resource.region", "not_in", `["eu"]`), "NOT (region IN (?))", true},
		{"starts_with", check("c", "resource.name", "starts_with", `"inv-"`), "name LIKE ? ESCAPE", true},
		{"contains", check("c", "resource.name", "contains", `"50%_off"`), "name LIKE ? ESCAPE", true},
		{"glob", check("c", "resource.name", "glob", `"a*b?"`), "name LIKE ? ESCAPE", true},
		{"between", "check \"c\" {\n path \"resource.size\"\n op \"between\"\n min 1\n max 9\n}", "size >= ?", true},
		{"is_true", check("c", "resource.archived", "is_true", ""), "archived = ?", true},
		{"exists", check("c", "resource.region", "exists", ""), "region IS NOT NULL", true},
		{"missing", check("c", "resource.region", "missing", ""), "region IS NULL", true},
		{"column to column", "check \"c\" {\n path \"resource.owner\"\n op \"eq\"\n to \"resource.name\"\n}", "owner = name", true},
		{"has_any is opaque", check("c", "resource.tags", "has_any", `["x"]`), "TRUE", false},
		{"matches is opaque", check("c", "resource.name", "matches", `"^a"`), "TRUE", false},
		{"missing pass keeps NULL rows", "check \"c\" {\n path \"resource.region\"\n op \"eq\"\n value \"eu\"\n missing \"pass\"\n}", "region IS NULL", true},
	}
	for _, c := range cases {
		sys := mk(c.root)
		res, err := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item"})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if res.Complete != c.complete || !strings.Contains(res.SQL.Text, c.sql) {
			t.Errorf("%s: complete=%v sql=%q (pred %s), want complete=%v containing %q", c.name, res.Complete, res.SQL.Text, res.Pred, c.complete, c.sql)
		}
	}
	// literal LIKE metacharacters are escaped
	res, _ := mk(check("c", "resource.name", "contains", `"50%_off"`)).Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item"})
	if len(res.SQL.Args) != 1 || res.SQL.Args[0] != `%50\%\_off%` {
		t.Errorf("escaping: %v", res.SQL.Args)
	}
}

func TestFilterSubjectSideChecksFoldToConstants(t *testing.T) {
	sys := load(t, map[string]string{"p.bcl": `
policy "p" {
  actions ["read"]
  resources ["item:*"]
  rule "r" {
    kind condition
    all "g" {
      check "staff" {
        path "subject.team"
        op "eq"
        value "ops"
      }
      check "mine" {
        path "resource.owner"
        op "eq"
        to "subject.id"
      }
    }
  }
  clause "go" {
    effect allow
    require {
      rules [r]
    }
  }
}
subject "u:ops" {
  attrs {
    team "ops"
  }
}
subject "u:dev" {
  attrs {
    team "dev"
  }
}`}, nil)
	ops, _ := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u:ops"}, Action: "read", ResourceType: "item"})
	if ops.Pred.String() != "resource.owner = 'u:ops'" || !ops.Complete {
		t.Fatalf("subject-side check should fold away: %s", ops.Pred)
	}
	dev, _ := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u:dev"}, Action: "read", ResourceType: "item"})
	if dev.Pred.String() != "FALSE" {
		t.Fatalf("a failing subject-side check empties the filter: %s", dev.Pred)
	}
}

func TestExamplesAreFullyTypedAndWarningFree(t *testing.T) {
	for _, dir := range []string{"hospital", "documents"} {
		sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", dir))
		for _, p := range sys.Engine.Policies() {
			for _, r := range p.Rules {
				ce, ok := r.impl.(*condEval)
				if !ok {
					continue
				}
				walkCond(ce.root, func(c Cond) {
					if _, opaque := c.(*CExpr); opaque {
						t.Errorf("%s/%s: rule %q has an opaque expression", dir, p.ID, r.Name)
					}
				})
			}
		}
		for _, w := range sys.Engine.Warnings() {
			t.Errorf("%s: %s: %s", dir, w.Code, w.Message)
		}
	}
}
