package fabric

import (
	"fmt"
	"math"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"
)

// predEval evaluates generated predicates over a row in Go, with SQL's
// three-valued NULL semantics, including the postgres list operators and
// quantifiers. It lets the reduction of arrays and quantifiers be verified
// against Check without a postgres server.
type predEval struct {
	t *testing.T
}

func (e predEval) value(field string, row map[string]any) (any, bool) {
	if m := fnPattern.FindStringSubmatch(field); m != nil {
		inner, ok := e.value(m[2], row)
		if !ok {
			return nil, false
		}
		return e.apply(m[1], inner)
	}
	v, ok := row[strings.TrimPrefix(field, "resource.")]
	return v, ok && v != nil
}

func (e predEval) apply(fn string, v any) (any, bool) {
	switch fn {
	case "lower":
		return strings.ToLower(fmt.Sprint(v)), true
	case "upper":
		return strings.ToUpper(fmt.Sprint(v)), true
	case "trim":
		return strings.TrimSpace(fmt.Sprint(v)), true
	case "len":
		return float64(len([]rune(fmt.Sprint(v)))), true
	case "cardinality":
		return float64(len(v.([]any))), true
	case "abs":
		f, _ := asFloat(v)
		return math.Abs(f), true
	case "sum", "min", "max", "avg":
		l := v.([]any)
		if len(l) == 0 {
			if fn == "sum" {
				return 0.0, true
			}
			return nil, false // SQL aggregates over no rows are NULL
		}
		acc, sum := 0.0, 0.0
		for i, x := range l {
			f, _ := asFloat(x)
			sum += f
			switch {
			case i == 0:
				acc = f
			case fn == "min":
				acc = math.Min(acc, f)
			case fn == "max":
				acc = math.Max(acc, f)
			}
		}
		switch fn {
		case "sum":
			return sum, true
		case "avg":
			return sum / float64(len(l)), true
		}
		return acc, true
	}
	e.t.Fatalf("test evaluator does not know %s", fn)
	return nil, false
}

func cmpAny(a, b any) int {
	if ta, ok := a.(time.Time); ok {
		tb, _ := b.(time.Time)
		switch {
		case ta.Before(tb):
			return -1
		case ta.After(tb):
			return 1
		}
		return 0
	}
	if fa, ok := asFloat(a); ok {
		if _, isStr := a.(string); !isStr {
			fb, _ := asFloat(b)
			switch {
			case fa < fb:
				return -1
			case fa > fb:
				return 1
			}
			return 0
		}
	}
	return strings.Compare(fmt.Sprint(a), fmt.Sprint(b))
}

func asTimeAny(v any) any {
	if s, ok := v.(string); ok {
		if t, ok := asTime(s); ok {
			return t
		}
	}
	return v
}

func (e predEval) eval(p Pred, row map[string]any) tri {
	switch q := p.(type) {
	case PTrue:
		return triTrue
	case PFalse:
		return triFalse
	case PNot:
		return triNot(e.eval(q.Kid, row))
	case PAnd:
		out := triTrue
		for _, k := range q.Kids {
			v := e.eval(k, row)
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
			v := e.eval(k, row)
			if v == triTrue {
				return triTrue
			}
			if v == triNull {
				out = triNull
			}
		}
		return out
	case PNull:
		_, present := e.value(q.Field, row)
		return triFromBool(present != q.IsNull)
	case PCmp:
		v, ok := e.value(q.Field, row)
		if !ok {
			return triNull
		}
		c := cmpAny(asTimeAny(v), asTimeAny(q.Value))
		return triFromBool(map[string]bool{"eq": c == 0, "ne": c != 0, "lt": c < 0, "le": c <= 0, "gt": c > 0, "ge": c >= 0}[q.Op])
	case PColCmp:
		l, ok1 := e.value(q.Left, row)
		r, ok2 := e.value(q.Right, row)
		if !ok1 || !ok2 {
			return triNull
		}
		c := cmpAny(asTimeAny(l), asTimeAny(r))
		return triFromBool(map[string]bool{"eq": c == 0, "ne": c != 0, "lt": c < 0, "le": c <= 0, "gt": c > 0, "ge": c >= 0}[q.Op])
	case PIn:
		v, ok := e.value(q.Field, row)
		if !ok {
			return triNull
		}
		for _, x := range q.Values {
			if cmpAny(v, x) == 0 {
				return triTrue
			}
		}
		return triFalse
	case PLike:
		v, ok := e.value(q.Field, row)
		if !ok {
			return triNull
		}
		pat := strings.ReplaceAll(strings.ReplaceAll(q.Pattern, `\%`, "\x00"), `\_`, "\x01")
		pat = strings.ReplaceAll(strings.ReplaceAll(pat, "%", "*"), "_", "?")
		pat = strings.ReplaceAll(strings.ReplaceAll(pat, "\x00", "%"), "\x01", "_")
		return triFromBool(glob(pat, fmt.Sprint(v)))
	case PRegex:
		v, ok := e.value(q.Field, row)
		if !ok {
			return triNull
		}
		pat := q.Pattern
		if q.IgnoreCase {
			pat = "(?i)" + pat
		}
		return triFromBool(regexp.MustCompile(pat).MatchString(fmt.Sprint(v)))
	case PCIDR:
		v, ok := e.value(q.Field, row)
		if !ok {
			return triNull
		}
		ip := net.ParseIP(fmt.Sprint(v))
		for _, n := range q.Nets {
			nn, err := parseNetwork(n)
			if err == nil && nn.Contains(ip) {
				return triTrue
			}
		}
		return triFalse
	case PArr:
		v, ok := e.value(q.Field, row)
		if !ok {
			return triNull
		}
		list := v.([]any)
		has := func(x any) bool {
			for _, y := range list {
				if cmpAny(x, y) == 0 {
					return true
				}
			}
			return false
		}
		switch q.Op {
		case "empty":
			return triFromBool(len(list) == 0)
		case "nonempty":
			return triFromBool(len(list) > 0)
		case "has_elem":
			return triFromBool(has(q.Values[0]))
		case "overlap":
			for _, x := range q.Values {
				if has(x) {
					return triTrue
				}
			}
			return triFalse
		case "contains_all":
			for _, x := range q.Values {
				if !has(x) {
					return triFalse
				}
			}
			return triTrue
		case "contained_by":
			for _, y := range list {
				found := false
				for _, x := range q.Values {
					if cmpAny(x, y) == 0 {
						found = true
					}
				}
				if !found {
					return triFalse
				}
			}
			return triTrue
		}
	case PQuant:
		v, ok := e.value(q.Field, row)
		if !ok {
			return triNull
		}
		list := v.([]any)
		passCnt, failCnt := 0, 0
		for _, el := range list {
			inner := map[string]any{}
			for k, x := range row {
				inner[k] = x
			}
			inner["@"+q.Var] = el
			if e.eval(q.Pass, inner) == triTrue {
				passCnt++
			}
			if e.eval(q.Fail, inner) == triTrue {
				failCnt++
			}
		}
		n := len(list)
		lo, hi := e.bounds(q, n)
		if q.Mode == "fail" {
			return triFromBool((n-failCnt) < lo || passCnt > hi)
		}
		return triFromBool(passCnt >= lo && (n-failCnt) <= hi)
	case POpaque:
		e.t.Fatalf("an exact filter must not contain opaque terms: %s", q.Expr)
	}
	e.t.Fatalf("unhandled predicate %T", p)
	return triFalse
}

// bounds mirrors the SQL the generator emits for a quantifier.
func (e predEval) bounds(q PQuant, n int) (int, int) {
	switch q.Kind {
	case GAll:
		return n, n
	case GAny:
		return 1, n
	case GNone:
		return 0, 0
	case GNot, GNand:
		return 0, n - 1
	case GOne:
		return 1, 1
	case GMajority:
		return n/2 + 1, n
	case GAtLeast:
		return q.K, n
	case GAtMost:
		return 0, q.K
	case GExactly:
		return q.K, q.K
	case GBounded:
		return q.K, q.K2
	}
	return 0, n
}

type listRow struct {
	tags   any // []any or nil
	scores any
	ip     any
	size   any
}

func listRows() []listRow {
	tags := []any{nil, []any{}, []any{"a"}, []any{"a", "b"}, []any{"ab", "b", "c"}, []any{"B", "Apple"}, []any{"zz"}}
	scores := []any{nil, []any{}, []any{1.0}, []any{1.0, 20.0}, []any{20.0, 30.0, 40.0}, []any{-5.0, 0.0, 5.0}, []any{7.0, 7.0}}
	ips := []any{"10.1.2.3", "192.168.9.9", "8.8.8.8", nil}
	sizes := []any{nil, 0.0, 10.0}
	var rows []listRow
	i := 0
	for _, t := range tags {
		for _, s := range scores {
			rows = append(rows, listRow{tags: t, scores: s, ip: ips[i%len(ips)], size: sizes[i%len(sizes)]})
			i++
		}
	}
	return rows
}

func (r listRow) row() map[string]any {
	m := map[string]any{}
	for k, v := range map[string]any{"tags": r.tags, "scores": r.scores, "ip": r.ip, "size": r.size} {
		if v != nil {
			m[k] = v
		}
	}
	return m
}

func TestPostgresListReductionsAgreeWithCheck(t *testing.T) {
	schema := `fact_schema "resource" {
  tags string_list
  scores number_list
  ip string
  size number
}`
	srcs := pgListSrcs
	ev := predEval{t: t}
	rows := listRows()
	for _, src := range srcs {
		sys := load(t, map[string]string{"s.bcl": schema, "p.bcl": `
policy "p" {
  actions ["read"]
  resources ["item:*"]
  rule "r" {
    kind condition
    ` + textRule(src) + `
  }
  clause "go" {
    effect allow
    require {
      rules [r]
    }
  }
}`}, nil)
		res, err := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: "postgres"})
		if err != nil {
			t.Errorf("%s: %v", src, err)
			continue
		}
		if !res.Complete {
			t.Errorf("%s: should push down on postgres, got %s", src, res.Note)
			continue
		}
		allowed := 0
		for i, r := range rows {
			d, err := sys.Engine.Check(bg, &Request{Subject: Subject{ID: "u"}, Action: "read", Resource: Resource{Type: "item", ID: fmt.Sprint(i), Attrs: r.row()}})
			if err != nil {
				t.Fatal(err)
			}
			got := ev.eval(res.Pred, r.row()) == triTrue
			if got != d.Allowed() {
				t.Fatalf("%s on %v: Check says %v, the predicate says %v\n  predicate: %s\n  sql: %s", src, r.row(), d.Allowed(), got, res.Pred, res.SQL.Text)
			}
			if d.Allowed() {
				allowed++
			}
		}
		if allowed == 0 || allowed == len(rows) {
			t.Logf("%s: degenerate (%d of %d rows)", src, allowed, len(rows))
		}
		if strings.Contains(src, "in resource.") && !strings.Contains(res.SQL.Text, "unnest(") {
			t.Errorf("%s: a quantifier should render as a subquery: %s", src, res.SQL.Text)
		}
	}
}

func TestQuantifierSQLShape(t *testing.T) {
	res := dialectSQL(t, textRule(`every s in resource.scores (s > resource.size)`), "postgres", false)
	for _, want := range []string{
		"scores IS NOT NULL",
		"(SELECT COUNT(*) FROM unnest(scores) AS el_s)",
		"WHERE el_s > size)", // the body reads the element and the outer row
	} {
		if !strings.Contains(res.SQL.Text, want) {
			t.Errorf("%q missing from\n%s", want, res.SQL.Text)
		}
	}
	// placeholders appear in the same order as their arguments
	res = dialectSQL(t, textRule(`some s in resource.scores (s > 3 and s < 9)`), "postgres", false)
	if res.SQL.Text == "" || len(res.SQL.Args) == 0 {
		t.Fatal("no sql")
	}
	pos := func(n int) int { return strings.Index(res.SQL.Text, fmt.Sprintf("$%d", n)) }
	for i := 1; i < len(res.SQL.Args); i++ {
		if pos(i) < 0 || pos(i+1) < 0 || pos(i) > pos(i+1) {
			t.Errorf("placeholder $%d must come before $%d in\n%s", i, i+1, res.SQL.Text)
		}
	}
	// an element variable cannot smuggle SQL
	if _, err := ToSQLWith(PCmp{Field: "@x; DROP TABLE t", Op: "eq", Value: 1}, SQLOptions{Dialect: "postgres"}); err == nil {
		t.Error("a hostile variable name must be refused")
	}
	// a field of a list element (an object) cannot be expressed: it stays opaque
	res = dialectSQL(t, textRule(`some c in resource.certs (c.name == "x")`), "postgres", false)
	if res.Complete {
		t.Errorf("object elements are not pushed down: %s", res.SQL.Text)
	}
}

var pgListSrcs = []string{
	// array operators and functions
	`resource.tags has_any ["a", "zz"]`,
	`resource.tags has_all ["a", "b"]`,
	`resource.tags has_none ["a"]`,
	`resource.tags subset_of ["a", "b", "c"]`,
	`resource.tags contains "b"`,
	`resource.tags not_contains "b"`,
	`resource.tags empty`,
	`resource.tags not_empty`,
	`len(resource.tags) >= 2`,
	`len(resource.tags) == 0`,
	`sum(resource.scores) > 20`,
	`min(resource.scores) < 0`,
	`max(resource.scores) >= 30`,
	`avg(resource.scores) > 10`,
	`resource.scores has_any [1, 7]`,
	`resource.scores subset_of [1, 20]`,
	`resource.ip in_cidr ["10.0.0.0/8", "192.168.0.0/16"]`,
	`resource.ip not_in_cidr ["10.0.0.0/8"]`,
	`resource.tags has_any ["a"] and len(resource.scores) > 1`,
	// quantifiers, every combinator, over strings and numbers
	`some t in resource.tags (t starts_with "a")`,
	`every t in resource.tags (t starts_with "a")`,
	`none t in resource.tags (t starts_with "a")`,
	`one t in resource.tags (t starts_with "a")`,
	`majority t in resource.tags (len(t) > 1 or t == "b")`,
	`atleast 2 s in resource.scores (s > 0)`,
	`atmost 1 s in resource.scores (s > 0)`,
	`exactly 2 s in resource.scores (s > 0)`,
	`bounded 1 2 s in resource.scores (s > 0)`,
	`every s in resource.scores (s > 0 and s < 45)`,
	`some s in resource.scores (s > 25 or s < 0)`,
	`every s in resource.scores (s != 7)`,
	// a body that reads the outer row (correlated) and one that does not
	`some s in resource.scores (s > resource.size)`,
	`every s in resource.scores (s >= resource.size)`,
	`some t in resource.tags (lower(t) == "apple")`,
	`some t in resource.tags (t in ["a", "zz"]) and every s in resource.scores (s >= 0)`,
	`not (some t in resource.tags (t == "a"))`,
}
