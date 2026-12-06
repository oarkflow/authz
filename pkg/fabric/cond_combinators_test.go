package fabric

import (
	"fmt"
	"strings"
	"testing"
)

// kindCase is one combinator with its arguments.
type kindCase struct {
	name  string
	kind  GroupKind
	k, k2 int
}

func allKinds(n int) []kindCase {
	out := []kindCase{
		{"all", GAll, 0, 0}, {"any", GAny, 0, 0}, {"none", GNone, 0, 0}, {"nand", GNand, 0, 0},
		{"one", GOne, 0, 0}, {"majority", GMajority, 0, 0},
	}
	for k := 1; k <= n; k++ {
		out = append(out, kindCase{fmt.Sprintf("atleast %d", k), GAtLeast, k, 0})
	}
	for k := 0; k <= n; k++ {
		out = append(out, kindCase{fmt.Sprintf("atmost %d", k), GAtMost, k, 0}, kindCase{fmt.Sprintf("exactly %d", k), GExactly, k, 0})
	}
	for lo := 0; lo <= n; lo++ {
		for hi := lo; hi <= n; hi++ {
			out = append(out, kindCase{fmt.Sprintf("bounded %d..%d", lo, hi), GBounded, lo, hi})
		}
	}
	return out
}

// completions enumerates every way the unknown children could turn out.
func completions(st []Status, fn func(passing int)) {
	var unknown []int
	base := 0
	for i, s := range st {
		switch s {
		case StPass:
			base++
		case StUnknown:
			unknown = append(unknown, i)
		}
	}
	for mask := 0; mask < 1<<len(unknown); mask++ {
		n := base
		for j := range unknown {
			if mask&(1<<j) != 0 {
				n++
			}
		}
		fn(n)
	}
}

// TestCombinatorsAreKleeneCorrect checks every counting combinator against the
// definition: the result is Pass when the count is in range under every way the
// unknown children could resolve, Fail when it is out of range under every one,
// and Unknown otherwise.
func TestCombinatorsAreKleeneCorrect(t *testing.T) {
	vals := []Status{StFail, StUnknown, StPass}
	checked := 0
	for n := 1; n <= 5; n++ {
		for _, kc := range allKinds(n) {
			lo, hi, ok := countRange(kc.kind, kc.k, kc.k2, n)
			if !ok {
				t.Fatalf("%s has no range", kc.name)
			}
			assign := make([]Status, n)
			var rec func(i int)
			rec = func(i int) {
				if i == n {
					allIn, allOut := true, true
					completions(assign, func(c int) {
						if c >= lo && c <= hi {
							allOut = false
						} else {
							allIn = false
						}
					})
					want := StUnknown
					switch {
					case allIn:
						want = StPass
					case allOut:
						want = StFail
					}
					if got := aggregate(kc.kind, kc.k, kc.k2, assign); got != want {
						t.Fatalf("n=%d %s over %v: got %s, want %s", n, kc.name, assign, got, want)
					}
					checked++
					return
				}
				for _, v := range vals {
					assign[i] = v
					rec(i + 1)
				}
			}
			rec(0)
		}
	}
	if checked < 2000 {
		t.Fatalf("only %d cases", checked)
	}
	// implies and iff
	for _, a := range vals {
		for _, b := range vals {
			imp := aggregate(GImplies, 0, 0, []Status{a, b})
			iff := aggregate(GIff, 0, 0, []Status{a, b})
			var impWant, iffWant Status
			impAll, impNone, iffAll, iffNone := true, true, true, true
			for _, x := range resolve(a) {
				for _, y := range resolve(b) {
					i := !x || y
					f := x == y
					impAll, impNone = impAll && i, impNone && !i
					iffAll, iffNone = iffAll && f, iffNone && !f
				}
			}
			impWant, iffWant = pick(impAll, impNone), pick(iffAll, iffNone)
			if imp != impWant || iff != iffWant {
				t.Fatalf("(%s, %s): implies %s want %s, iff %s want %s", a, b, imp, impWant, iff, iffWant)
			}
		}
	}
}

func resolve(s Status) []bool {
	switch s {
	case StPass:
		return []bool{true}
	case StFail:
		return []bool{false}
	}
	return []bool{true, false}
}

func pick(all, none bool) Status {
	switch {
	case all:
		return StPass
	case none:
		return StFail
	}
	return StUnknown
}

// ---- blocks ------------------------------------------------------------------------

func flag(name string) string { return check(name, "d."+name, "is_true", "") + "\n" }

func flags(names ...string) string {
	var b strings.Builder
	for _, n := range names {
		b.WriteString(flag(n))
	}
	return b.String()
}

func mask(bits string) map[string]any {
	flat := map[string]any{}
	for i, c := range bits {
		name := string(rune('a' + i))
		switch c {
		case '1':
			flat["d."+name] = true
		case '0':
			flat["d."+name] = false
		}
	}
	return vm(flat)
}

func TestEveryKeywordBuildsAndEvaluates(t *testing.T) {
	cases := []struct {
		node string // block header attributes
		bits string // a b c d: 1 true, 0 false, - missing
		want Status
	}{
		{`all`, "1111", StPass}, {`all`, "1101", StFail}, {`all`, "11-1", StUnknown},
		{`every`, "1111", StPass}, {`every`, "1011", StFail},
		{`any`, "0010", StPass}, {`any`, "0000", StFail}, {`any`, "00-0", StUnknown},
		{`some`, "0001", StPass}, {`some`, "0000", StFail},
		{`none`, "0000", StPass}, {`none`, "0100", StFail}, {`none`, "0-00", StUnknown},
		{`nor`, "0000", StPass}, {`nor`, "1000", StFail},
		{`nand`, "1101", StPass}, {`nand`, "1111", StFail},
		{`one`, "0100", StPass}, {`one`, "1100", StFail}, {`one`, "0000", StFail},
		{`xor`, "0010", StPass}, {`xor`, "0011", StFail},
		{`majority`, "1101", StPass}, {`majority`, "1100", StFail}, {`majority`, "11--", StUnknown},
		{"atleast\n count 2", "0101", StPass}, {"atleast\n count 2", "0100", StFail},
		{"atmost\n count 1", "0100", StPass}, {"atmost\n count 1", "1100", StFail},
		{"exactly\n count 3", "1110", StPass}, {"exactly\n count 3", "1111", StFail},
		{"exactly\n count 0", "0000", StPass},
		{"bounded\n min 2\n max 3", "1100", StPass}, {"bounded\n min 2\n max 3", "1000", StFail}, {"bounded\n min 2\n max 3", "1111", StFail},
	}
	for _, c := range cases {
		kind := strings.Fields(c.node)[0]
		attrs := strings.TrimPrefix(c.node, kind)
		root := fmt.Sprintf("%s \"g\" {%s\n%s}", kind, attrs, flags("a", "b", "c", "d"))
		cond, err := buildCond(t, root)
		if err != nil {
			t.Errorf("%s: %v", c.node, err)
			continue
		}
		if got := evalVars(cond, mask(c.bits)).Status; got != c.want {
			t.Errorf("%s over %s = %s, want %s", strings.ReplaceAll(c.node, "\n", ""), c.bits, got, c.want)
		}
	}
}

func TestImpliesAndIffBlocks(t *testing.T) {
	implies := "implies \"rule\" {\n premise \"p\" {\n" + flag("a") + " }\n conclusion \"c\" {\n" + flag("b") + " }\n}"
	iff := "iff \"same\" {\n" + flags("a", "b") + "}"
	for _, c := range []struct {
		root, bits string
		want       Status
	}{
		{implies, "11", StPass}, {implies, "10", StFail}, {implies, "01", StPass}, {implies, "00", StPass},
		{implies, "-1", StPass}, {implies, "-0", StUnknown}, {implies, "1-", StUnknown},
		{iff, "11", StPass}, {iff, "00", StPass}, {iff, "10", StFail}, {iff, "01", StFail}, {iff, "1-", StUnknown},
	} {
		if got := statusOf(t, c.root, mask(c.bits)); got != c.want {
			t.Errorf("%.12s over %s = %s, want %s", c.root, c.bits, got, c.want)
		}
	}
	for name, root := range map[string]string{
		"implies needs both": "implies \"x\" {\n premise \"p\" {\n" + flag("a") + " }\n}",
		"implies two roots":  "implies \"x\" {\n premise \"p\" {\n" + flags("a", "b") + " }\n conclusion \"c\" {\n" + flag("c") + " }\n}",
		"iff needs two":      "iff \"x\" {\n" + flags("a", "b", "c") + "}",
		"bounded needs both": "bounded \"x\" {\n min 1\n" + flags("a") + "}",
		"bounded inverted":   "bounded \"x\" {\n min 2\n max 1\n" + flags("a", "b") + "}",
		"count on majority":  "majority \"x\" {\n count 2\n" + flags("a", "b", "c") + "}",
		"count too big":      "atmost \"x\" {\n count 5\n" + flags("a", "b") + "}",
		"iff over a list":    "iff \"x\" {\n over \"d.l\"\n as \"e\"\n" + flag("a") + "}",
	} {
		if _, err := buildCond(t, root); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// ---- quantifiers with every combinator ---------------------------------------------

func TestQuantifiersAcceptEveryCombinator(t *testing.T) {
	schema := `fact_schema "d" {
  l number_list
}`
	body := check("big", "x", "gt", "10")
	quant := func(kind string, attrs string) string {
		return fmt.Sprintf("%s \"q\" {\n over \"d.l\"\n as \"x\"\n%s\n%s\n}", kind, attrs, body)
	}
	list := func(vals ...int64) map[string]any {
		items := make([]any, len(vals))
		for i, v := range vals {
			items[i] = v
		}
		return vm(map[string]any{"d.l": items})
	}
	cases := []struct {
		name, kind, attrs string
		vals              []int64
		want              Status
	}{
		{"some hit", "some", "", []int64{1, 20}, StPass},
		{"some miss", "some", "", []int64{1, 2}, StFail},
		{"any hit", "any", "", []int64{20}, StPass},
		{"every", "every", "", []int64{11, 12}, StPass},
		{"every miss", "every", "", []int64{11, 2}, StFail},
		{"all", "all", "", []int64{11}, StPass},
		{"none", "none", "", []int64{1, 2}, StPass},
		{"none violated", "none", "", []int64{1, 20}, StFail},
		{"one", "one", "", []int64{1, 20}, StPass},
		{"one too many", "one", "", []int64{20, 30}, StFail},
		{"majority", "majority", "", []int64{20, 30, 1}, StPass},
		{"majority miss", "majority", "", []int64{20, 1, 2}, StFail},
		{"atleast", "atleast", "count 2", []int64{20, 30, 1}, StPass},
		{"atleast miss", "atleast", "count 2", []int64{20, 1}, StFail},
		{"atmost", "atmost", "count 1", []int64{20, 1, 2}, StPass},
		{"atmost miss", "atmost", "count 1", []int64{20, 30}, StFail},
		{"exactly", "exactly", "count 2", []int64{20, 30, 1}, StPass},
		{"bounded", "bounded", "min 1\n max 2", []int64{20, 1, 2}, StPass},
		{"bounded miss", "bounded", "min 1\n max 2", []int64{20, 30, 40}, StFail},
		{"nand", "nand", "", []int64{20, 1}, StPass},
		{"nand all hold", "nand", "", []int64{20, 30}, StFail},
		// empty lists
		{"some of nothing", "some", "", nil, StFail},
		{"every of nothing", "every", "", nil, StPass},
		{"none of nothing", "none", "", nil, StPass},
		{"one of nothing", "one", "", nil, StFail},
		{"atmost of nothing", "atmost", "count 2", nil, StPass},
		{"exactly 0 of nothing", "exactly", "count 0", nil, StPass},
		{"majority of nothing", "majority", "", nil, StFail},
	}
	for _, c := range cases {
		cond, err := buildCond(t, quant(c.kind, c.attrs), schema)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := evalVars(cond, list(c.vals...)).Status; got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	// the hint says how many elements pass
	r := evalVars(mustCond(t, quant("atleast", "count 3"), schema), list(20, 30, 1, 2))
	if !strings.Contains(r.Node.Hint, "at least 3 of the 4 elements") || !strings.Contains(r.Node.Hint, "(2 do)") {
		t.Errorf("%q", r.Node.Hint)
	}
}

// ---- text syntax ----------------------------------------------------------------------

func TestTextCombinatorsMatchBlocks(t *testing.T) {
	flagsText := func(sep string) string { return strings.Join([]string{"d.a", "d.b", "d.c", "d.d"}, sep) }
	cases := []struct {
		text, block string
	}{
		{"all(" + flagsText(", ") + ")", "all"},
		{"every(" + flagsText(", ") + ")", "every"},
		{"any(" + flagsText(", ") + ")", "any"},
		{"some(" + flagsText(", ") + ")", "some"},
		{"none(" + flagsText(", ") + ")", "none"},
		{"nor(" + flagsText(", ") + ")", "nor"},
		{"nand(" + flagsText(", ") + ")", "nand"},
		{"one(" + flagsText(", ") + ")", "one"},
		{"xor(" + flagsText(", ") + ")", "xor"},
		{"majority(" + flagsText(", ") + ")", "majority"},
		{"atleast(2, " + flagsText(", ") + ")", "atleast\n count 2"},
		{"atmost(1, " + flagsText(", ") + ")", "atmost\n count 1"},
		{"exactly(2, " + flagsText(", ") + ")", "exactly\n count 2"},
		{"bounded(1, 3, " + flagsText(", ") + ")", "bounded\n min 1\n max 3"},
	}
	bitsList := []string{}
	for _, c := range []string{"1", "0", "-"} {
		for _, d := range []string{"1", "0", "-"} {
			for _, e := range []string{"1", "0", "-"} {
				for _, f := range []string{"1", "0", "-"} {
					bitsList = append(bitsList, c+d+e+f)
				}
			}
		}
	}
	for _, c := range cases {
		txt := mustRoot(t, c.text)
		if hasOpaque2(txt) {
			t.Errorf("%s: should be typed", c.text)
		}
		kind := strings.Fields(c.block)[0]
		attrs := strings.TrimPrefix(c.block, kind)
		blk := mustCond(t, fmt.Sprintf("%s \"g\" {%s\n%s}", kind, attrs, flags("a", "b", "c", "d")))
		for _, bits := range bitsList {
			if a, b := evalVars(txt, mask(bits)).Status, evalVars(blk, mask(bits)).Status; a != b {
				t.Fatalf("%s over %s: text %s, block %s", c.text, bits, a, b)
			}
		}
	}
	// nesting and mixing with operators
	nested := mustRoot(t, `atleast(2, d.a and d.b, any(d.c, not d.d), d.a or d.d) and not none(d.a, d.b)`)
	if got := evalVars(nested, mask("1110")).Status; got != StPass {
		t.Errorf("nested: %s", got)
	}
	imp := mustRoot(t, `implies(d.a, d.b)`)
	iff := mustRoot(t, `iff(d.a, d.b)`)
	if evalVars(imp, mask("10--")).Status != StFail || evalVars(imp, mask("00--")).Status != StPass ||
		evalVars(iff, mask("11--")).Status != StPass || evalVars(iff, mask("10--")).Status != StFail {
		t.Error("implies/iff in text")
	}
	for _, bad := range []string{`atleast(d.a, d.b)`, `atleast(5, d.a, d.b)`, `exactly(-1, d.a)`, `bounded(3, 1, d.a, d.b, d.c)`, `implies(d.a)`, `iff(d.a, d.b, d.c)`, `all(`, `any(d.a,)`} {
		if _, err := ruleRoot(t, bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func TestTextQuantifiers(t *testing.T) {
	schema := `fact_schema "subject" {
  certs {
    name string
  }
  roles string_list
  scores number_list
}`
	vars := func(roles []any, scores ...any) map[string]any {
		return vm(map[string]any{"subject.roles": roles, "subject.scores": scores})
	}
	cases := []struct {
		expr string
		v    map[string]any
		want Status
	}{
		{`some r in subject.roles (r == "admin")`, vars([]any{"dev", "admin"}), StPass},
		{`some r in subject.roles (r == "admin")`, vars([]any{"dev"}), StFail},
		{`any r in subject.roles (lower(r) == "x")`, vars([]any{"X"}), StPass},
		{`every s in subject.scores (s >= 50)`, vars(nil, int64(60), int64(70)), StPass},
		{`every s in subject.scores (s >= 50)`, vars(nil, int64(60), int64(40)), StFail},
		{`all s in subject.scores (s >= 50 and s < 100)`, vars(nil, int64(60)), StPass},
		{`none s in subject.scores (s > 90)`, vars(nil, int64(60), int64(70)), StPass},
		{`one s in subject.scores (s > 50)`, vars(nil, int64(60), int64(40)), StPass},
		{`majority s in subject.scores (s > 50)`, vars(nil, int64(60), int64(70), int64(10)), StPass},
		{`atleast 2 s in subject.scores (s > 50)`, vars(nil, int64(60), int64(70), int64(10)), StPass},
		{`atleast 2 s in subject.scores (s > 50)`, vars(nil, int64(60), int64(10)), StFail},
		{`atmost 1 s in subject.scores (s > 50)`, vars(nil, int64(60), int64(10)), StPass},
		{`exactly 2 s in subject.scores (s > 50)`, vars(nil, int64(60), int64(70)), StPass},
		{`bounded 1 2 s in subject.scores (s > 50)`, vars(nil, int64(60), int64(70), int64(80)), StFail},
		{`every s in subject.scores (s > 0) and some r in subject.roles (r == "a")`, vars([]any{"a"}, int64(1)), StPass},
		{`some s in subject.scores (s > 5 and not (s > 10))`, vars(nil, int64(7)), StPass},
	}
	for _, c := range cases {
		root, err := ruleRoot(t, c.expr, schema)
		if err != nil {
			t.Errorf("%s: %v", c.expr, err)
			continue
		}
		if hasOpaque2(root) {
			t.Errorf("%s: should be typed", c.expr)
		}
		if got := evalVars(root, c.v).Status; got != c.want {
			t.Errorf("%s = %s, want %s", c.expr, got, c.want)
		}
	}
	for src, want := range map[string]string{
		`some s in subject.level (s > 1)`:                "", // unknown path in warn mode loads
		`some roles in subject.roles (roles == "a")`:     "", // variable named like a field is fine
		`some subject in subject.roles (subject == "a")`: "shadows",
		`some s in subject.scores (s == "x")`:            "string value is given where number",
		`some s in subject.scores s > 1`:                 "", // not a quantifier: no parentheses
	} {
		_, err := ruleRoot(t, src, schema)
		if want == "" {
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", src, err, want)
		}
	}
}

// ---- clause require groups --------------------------------------------------------------

func TestRequireSupportsEveryGroup(t *testing.T) {
	names := []string{"a", "b", "c", "d"}
	rules := ""
	for _, n := range names {
		rules += fmt.Sprintf("rule %q {\n  kind condition\n  check \"x\" {\n    path \"env.%s\"\n    op \"is_true\"\n    missing \"fail\"\n  }\n}\n", n, n)
	}
	cases := []struct {
		group string
		attrs string
		want  func(n int) bool
	}{
		{"all", "", func(n int) bool { return n == 4 }},
		{"every", "", func(n int) bool { return n == 4 }},
		{"any", "", func(n int) bool { return n >= 1 }},
		{"some", "", func(n int) bool { return n >= 1 }},
		{"none", "", func(n int) bool { return n == 0 }},
		{"nor", "", func(n int) bool { return n == 0 }},
		{"nand", "", func(n int) bool { return n < 4 }},
		{"one", "", func(n int) bool { return n == 1 }},
		{"xor", "", func(n int) bool { return n == 1 }},
		{"majority", "", func(n int) bool { return n >= 3 }},
		{"atleast", "count 2", func(n int) bool { return n >= 2 }},
		{"atmost", "count 1", func(n int) bool { return n <= 1 }},
		{"exactly", "count 2", func(n int) bool { return n == 2 }},
		{"bounded", "min 1\n    max 3", func(n int) bool { return n >= 1 && n <= 3 }},
	}
	for _, c := range cases {
		clauses := fmt.Sprintf(`
clause "go" {
  effect allow
  require {
    %s "g" {
      %s
      rules [a, b, c, d]
    }
  }
}`, c.group, c.attrs)
		sys, err := LoadSources(condPolicy(rules, clauses))
		if err != nil {
			t.Errorf("%s: %v", c.group, err)
			continue
		}
		for m := 0; m < 16; m++ {
			r := req("u", "read", "doc:1")
			r.Env = map[string]any{}
			n := 0
			for i, name := range names {
				on := m&(1<<i) != 0
				r.Env[name] = on
				if on {
					n++
				}
			}
			d, _ := sys.Engine.Check(bg, r)
			if d.Allowed() != c.want(n) {
				t.Fatalf("require %s over mask %04b (%d passing): allowed=%v", c.group, m, n, d.Allowed())
			}
		}
	}
	// implies and iff as requirements, with nested rule lists
	impl := `
clause "go" {
  effect allow
  require {
    all "both" {
      rules [d]
      implies "a-then-b" {
        premise "p" {
          rules [a]
        }
        conclusion "c" {
          rules [b]
        }
      }
    }
  }
}`
	sys, err := LoadSources(condPolicy(rules, impl))
	if err != nil {
		t.Fatal(err)
	}
	for m := 0; m < 16; m++ {
		a, b, d := m&1 != 0, m&2 != 0, m&8 != 0
		r := req("u", "read", "doc:1")
		r.Env = map[string]any{"a": a, "b": b, "c": false, "d": d}
		dec, _ := sys.Engine.Check(bg, r)
		if want := d && (!a || b); dec.Allowed() != want {
			t.Fatalf("implies mask %04b: %v, want %v", m, dec.Allowed(), want)
		}
	}
	// the string algebra gained the same words as calls
	for _, bad := range []string{
		"require {\n bounded \"g\" {\n min 3\n max 1\n rules [a, b, c]\n }\n }",
		"require {\n atleast \"g\" {\n rules [a]\n }\n }",
		"require {\n iff \"g\" {\n rules [a, b, c]\n }\n }",
		"require {\n implies \"g\" {\n premise \"p\" {\n rules [a]\n }\n }\n }",
	} {
		clauses := "clause \"go\" {\n  effect allow\n  " + bad + "\n}"
		if _, err := LoadSources(condPolicy(rules, clauses)); err == nil {
			t.Errorf("expected an error for %q", bad)
		}
	}
}

// ---- reduction to queries and static analysis -----------------------------------------------

func TestFilterReducesEveryCombinatorExactly(t *testing.T) {
	kinds := []struct{ name, node string }{
		{"all", "all"}, {"any", "any"}, {"some", "some"}, {"none", "none"}, {"nand", "nand"},
		{"one", "one"}, {"majority", "majority"}, {"atleast2", "atleast\n count 2"},
		{"atmost1", "atmost\n count 1"}, {"exactly2", "exactly\n count 2"}, {"bounded", "bounded\n min 1\n max 2"},
	}
	cell := func(name string) string {
		return check(name, "resource."+name, "eq", "1")
	}
	schema := `fact_schema "resource" {
  a number
  b number
  c number
  open true
}`
	for _, k := range kinds {
		kind := strings.Fields(k.node)[0]
		attrs := strings.TrimPrefix(k.node, kind)
		root := fmt.Sprintf("%s \"g\" {%s\n%s\n%s\n%s\n}", kind, attrs, cell("a"), cell("b"), cell("c"))
		sys := load(t, map[string]string{"s.bcl": schema, "p.bcl": fmt.Sprintf(`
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
}`, root)}, nil)
		res, err := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item"})
		if err != nil {
			t.Fatalf("%s: %v", k.name, err)
		}
		if !res.Complete {
			t.Fatalf("%s: should reduce exactly, got %s", k.name, res.Note)
		}
		// every combination of present and missing values for a, b, c
		vals := []any{int64(1), int64(2), nil}
		for _, a := range vals {
			for _, b := range vals {
				for _, c := range vals {
					row := map[string]any{"a": a, "b": b, "c": c}
					attrs := map[string]any{}
					for key, v := range row {
						if v != nil {
							attrs[key] = v
						}
					}
					d, _ := sys.Engine.Check(bg, &Request{Subject: Subject{ID: "u"}, Action: "read", Resource: Resource{Type: "item", ID: "x", Attrs: attrs}})
					got := evalPred(t, res.Pred, row) == triTrue
					if got != d.Allowed() {
						t.Fatalf("%s on %v: Check says %v, filter %q says %v", k.name, row, d.Allowed(), res.Pred, got)
					}
				}
			}
		}
	}
}

func TestFilterReducesImpliesAndIff(t *testing.T) {
	for name, root := range map[string]string{
		"implies": "implies \"i\" {\n premise \"p\" {\n" + check("a1", "resource.a", "eq", "1") + "\n }\n conclusion \"c\" {\n" + check("b1", "resource.b", "eq", "1") + "\n }\n}",
		"iff":     "iff \"i\" {\n" + check("a1", "resource.a", "eq", "1") + "\n" + check("b1", "resource.b", "eq", "1") + "\n}",
	} {
		sys := load(t, map[string]string{"p.bcl": fmt.Sprintf(`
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
}`, root)}, nil)
		res, _ := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item"})
		if !res.Complete {
			t.Fatalf("%s: %s", name, res.Note)
		}
		vals := []any{int64(1), int64(2), nil}
		for _, a := range vals {
			for _, b := range vals {
				row := map[string]any{"a": a, "b": b}
				attrs := map[string]any{}
				for k, v := range row {
					if v != nil {
						attrs[k] = v
					}
				}
				d, _ := sys.Engine.Check(bg, &Request{Subject: Subject{ID: "u"}, Action: "read", Resource: Resource{Type: "item", ID: "x", Attrs: attrs}})
				if got := evalPred(t, res.Pred, row) == triTrue; got != d.Allowed() {
					t.Fatalf("%s on %v: Check %v, filter %v (%s)", name, row, d.Allowed(), got, res.Pred)
				}
			}
		}
	}
}

func TestSolverUnderstandsMoreCombinators(t *testing.T) {
	x := func(name, op, v string) string { return check(name, "d.x", op, v) }
	contradiction := func(kind string) string {
		return fmt.Sprintf("%s \"g\" {\n%s\n%s\n}", kind, x("a", "gt", "5"), x("b", "lt", "3"))
	}
	for kind, wantSat := range map[string]bool{"all": false, "any": true, "nand": true, "none": true, "nor": true, "every": false, "some": true} {
		s := Satisfiable(mustCond(t, contradiction(kind)))
		if s.Satisfiable != wantSat {
			t.Errorf("%s of (x>5, x<3): satisfiable=%v, want %v", kind, s.Satisfiable, wantSat)
		}
	}
	imp := "implies \"i\" {\n premise \"p\" {\n" + x("a", "gt", "5") + "\n }\n conclusion \"c\" {\n" + x("b", "gt", "3") + "\n }\n}"
	if !Tautology(mustCond(t, imp)) {
		t.Error("x>5 implies x>3 holds for every x that exists")
	}
	imp2 := "implies \"i\" {\n premise \"p\" {\n" + x("a", "gt", "3") + "\n }\n conclusion \"c\" {\n" + x("b", "gt", "5") + "\n }\n}"
	if Tautology(mustCond(t, imp2)) {
		t.Error("x>3 does not imply x>5")
	}
	iffBad := "iff \"i\" {\n" + x("a", "gt", "5") + "\n" + x("b", "lt", "3") + "\n}"
	// x>5 and x<3 are never both true; both false is possible (x=4), so iff is satisfiable
	if s := Satisfiable(mustCond(t, iffBad)); !s.Satisfiable {
		t.Error("iff of contradictory checks is satisfiable when both are false")
	}
	// the solver agrees with the evaluator on every combinator over a value grid
	grid := []any{int64(0), int64(2), int64(4), int64(6), 4.5}
	for _, kind := range []string{"all", "any", "none", "nand", "one", "majority"} {
		cond := mustCond(t, fmt.Sprintf("%s \"g\" {\n%s\n%s\n%s\n}", kind, x("a", "gt", "3"), x("b", "lt", "5"), x("c", "ne", "4")))
		s := Satisfiable(cond)
		anyPass := false
		for _, g := range grid {
			if evalVars(cond, vm(map[string]any{"d.x": g})).Status == StPass {
				anyPass = true
			}
		}
		if anyPass && !s.Satisfiable {
			t.Errorf("%s: solver says unsatisfiable but the grid passes", kind)
		}
		if s.Satisfiable && s.Exact {
			vars := map[string]any{}
			for p, v := range s.Values {
				setPath(vars, p, v)
			}
			if evalVars(cond, vars).Status != StPass {
				t.Errorf("%s: witness %v fails", kind, s.Model)
			}
		}
	}
}

// TestSolverIsExactForCountedGroups checks the exact expansion of every counted
// combinator: satisfiability must match brute force over a value grid, with no
// "possibly" answers, and every witness must satisfy the condition.
func TestSolverIsExactForCountedGroups(t *testing.T) {
	x := func(name, op, v string) string { return check(name, "d.x", op, v) }
	kids := []string{x("a", "gt", "2"), x("b", "lt", "6"), x("c", "ne", "4"), x("d", "ge", "5")}
	nodes := []string{"one", "majority", "atleast\n count 2", "atleast\n count 3", "atmost\n count 1", "exactly\n count 2", "bounded\n min 1\n max 2", "nand", "none", "any", "all"}
	var grid []any
	for v := -1.0; v <= 9; v += 0.5 {
		grid = append(grid, v)
	}
	for _, node := range nodes {
		kind := strings.Fields(node)[0]
		attrs := strings.TrimPrefix(node, kind)
		cond := mustCond(t, fmt.Sprintf("%s \"g\" {%s\n%s\n}", kind, attrs, strings.Join(kids, "\n")))
		s := Satisfiable(cond)
		if !s.Exact || s.Unknown {
			t.Errorf("%s: expected an exact answer, got exact=%v unknown=%v", node, s.Exact, s.Unknown)
		}
		anyPass := false
		for _, g := range grid {
			if evalVars(cond, vm(map[string]any{"d.x": g})).Status == StPass {
				anyPass = true
			}
		}
		if anyPass != s.Satisfiable {
			t.Errorf("%s: solver says %v, the grid says %v", node, s.Satisfiable, anyPass)
		}
		if s.Satisfiable {
			vars := map[string]any{}
			for p, v := range s.Values {
				setPath(vars, p, v)
			}
			if r := evalVars(cond, vars); r.Status != StPass {
				t.Errorf("%s: witness %v does not satisfy the condition", node, s.Model)
			}
		}
		// the negation is exact too, which makes tautology checks decisive
		neg := mustCond(t, fmt.Sprintf("none \"n\" {\n%s \"g\" {%s\n%s\n}\n}", kind, attrs, strings.Join(kids, "\n")))
		ns := Satisfiable(neg)
		allPass := true
		for _, g := range grid {
			if evalVars(cond, vm(map[string]any{"d.x": g})).Status != StPass {
				allPass = false
			}
		}
		if (!ns.Satisfiable) && !allPass {
			t.Errorf("%s: negation unsatisfiable but the condition fails somewhere on the grid", node)
		}
	}
	// a counted group that can never hold, and one that always does
	never := mustCond(t, "exactly \"e\" {\n count 2\n"+x("a", "gt", "5")+"\n"+x("b", "lt", "3")+"\n"+x("c", "gt", "7")+"\n}")
	// a: x>5, b: x<3, c: x>7 : exactly two means a and c (x>7) with b false: x>7 passes a,c; b false: that works
	if s := Satisfiable(never); !s.Satisfiable {
		t.Error("x>7 passes exactly a and c")
	}
	impossible := mustCond(t, "exactly \"e\" {\n count 3\n"+x("a", "gt", "5")+"\n"+x("b", "lt", "3")+"\n"+x("c", "gt", "7")+"\n}")
	if s := Satisfiable(impossible); s.Satisfiable || !s.Exact {
		t.Errorf("x>5, x<3 and x>7 cannot all hold: %+v", s)
	}
	taut := mustCond(t, "atleast \"e\" {\n count 1\n"+x("a", "lt", "5")+"\n"+x("b", "ge", "5")+"\n}")
	if !Tautology(taut) {
		t.Error("at least one of x<5, x>=5 always holds")
	}
}

// TestStringRequireSupportsEveryCombinator checks the compact text form of a
// clause's `require` against the same counting definitions as the blocks.
func TestStringRequireSupportsEveryCombinator(t *testing.T) {
	names := []string{"a", "b", "c", "d"}
	rules := ""
	for _, n := range names {
		rules += fmt.Sprintf("rule %q {\n  kind condition\n  check \"x\" {\n    path \"env.%s\"\n    op \"is_true\"\n    missing \"fail\"\n  }\n}\n", n, n)
	}
	cases := []struct {
		text string
		want func(n int) bool
	}{
		{"all(a, b, c, d)", func(n int) bool { return n == 4 }},
		{"every(a, b, c, d)", func(n int) bool { return n == 4 }},
		{"any(a, b, c, d)", func(n int) bool { return n >= 1 }},
		{"some(a, b, c, d)", func(n int) bool { return n >= 1 }},
		{"none(a, b, c, d)", func(n int) bool { return n == 0 }},
		{"nor(a, b, c, d)", func(n int) bool { return n == 0 }},
		{"nand(a, b, c, d)", func(n int) bool { return n < 4 }},
		{"one(a, b, c, d)", func(n int) bool { return n == 1 }},
		{"xor(a, b, c, d)", func(n int) bool { return n == 1 }},
		{"majority(a, b, c, d)", func(n int) bool { return n >= 3 }},
		{"atleast(2, a, b, c, d)", func(n int) bool { return n >= 2 }},
		{"atmost(1, a, b, c, d)", func(n int) bool { return n <= 1 }},
		{"exactly(2, a, b, c, d)", func(n int) bool { return n == 2 }},
		{"bounded(1, 3, a, b, c, d)", func(n int) bool { return n >= 1 && n <= 3 }},
	}
	for _, c := range cases {
		clauses := "clause \"go\" {\n  effect allow\n  require `" + c.text + "`\n}"
		sys, err := LoadSources(condPolicy(rules, clauses))
		if err != nil {
			t.Errorf("%s: %v", c.text, err)
			continue
		}
		for m := 0; m < 16; m++ {
			r := req("u", "read", "doc:1")
			r.Env = map[string]any{}
			n := 0
			for i, name := range names {
				on := m&(1<<i) != 0
				r.Env[name] = on
				if on {
					n++
				}
			}
			if d, _ := sys.Engine.Check(bg, r); d.Allowed() != c.want(n) {
				t.Fatalf("%s over mask %04b: allowed=%v", c.text, m, d.Allowed())
			}
		}
	}
	// nesting, implies and iff in the text form
	sys, err := LoadSources(condPolicy(rules, "clause \"go\" {\n  effect allow\n  require `implies(a, b) and iff(c, d) and some(a, majority(b, c, d))`\n}"))
	if err != nil {
		t.Fatal(err)
	}
	for m := 0; m < 16; m++ {
		a, b, c, d := m&1 != 0, m&2 != 0, m&4 != 0, m&8 != 0
		r := req("u", "read", "doc:1")
		r.Env = map[string]any{"a": a, "b": b, "c": c, "d": d}
		cnt := 0
		for _, v := range []bool{b, c, d} {
			if v {
				cnt++
			}
		}
		want := (!a || b) && (c == d) && (a || cnt >= 2)
		if dec, _ := sys.Engine.Check(bg, r); dec.Allowed() != want {
			t.Fatalf("nested mask %04b: %v, want %v", m, dec.Allowed(), want)
		}
	}
	for _, bad := range []string{"atleast(a, b)", "atleast(9, a, b)", "bounded(2, 1, a, b)", "iff(a)", "implies(a, b, c)", "nonsense(a)"} {
		clauses := "clause \"go\" {\n  effect allow\n  require `" + bad + "`\n}"
		if _, err := LoadSources(condPolicy(rules, clauses)); err == nil {
			t.Errorf("%q should fail to load", bad)
		}
	}
}
