package fabric

import (
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// These tests run the SQL the filter generates in a real database (the sqlite3
// command-line shell, when present) over a table of rows and compare the rows it
// returns with what Check decides for each row. The postgres and mysql output is
// checked as text, and the postgres list quantifiers by evaluating their
// predicates in Go, because no server for them is available here.

var rowNow = time.Date(2026, 12, 7, 14, 5, 0, 0, time.UTC)

type itemRow struct {
	id       string
	name     any // string or nil
	region   any
	size     any // float64 or nil
	archived any // bool or nil
	owner    any
	created  any // time.Time or nil
}

func itemRows() []itemRow {
	names := []any{"Alpha", "alpha", " alpha ", "beta", "50%_off", nil, "a_b"}
	regions := []any{"eu", "us", nil}
	sizes := []any{-3.0, 0.0, 5.0, 12.5, nil}
	createds := []any{rowNow.Add(-30 * time.Minute), rowNow.Add(-5 * time.Hour), rowNow.Add(-75 * time.Hour), rowNow.Add(time.Hour),
		time.Date(2026, 12, 4, 9, 30, 0, 0, time.UTC), nil}
	archived := []any{false, true, nil}
	owners := []any{"u:a", "u:b", nil, "eu"}
	var rows []itemRow
	i := 0
	for _, n := range names {
		for _, r := range regions {
			for _, s := range sizes {
				rows = append(rows, itemRow{
					id: fmt.Sprintf("r%03d", i), name: n, region: r, size: s,
					created: createds[i%len(createds)], archived: archived[(i/3)%len(archived)], owner: owners[(i/2)%len(owners)],
				})
				i++
			}
		}
	}
	return rows
}

func (r itemRow) attrs() map[string]any {
	m := map[string]any{}
	set := func(k string, v any) {
		switch t := v.(type) {
		case nil:
		case time.Time:
			m[k] = t.Format(time.RFC3339)
		default:
			m[k] = v
		}
	}
	set("name", r.name)
	set("region", r.region)
	set("size", r.size)
	set("archived", r.archived)
	set("owner", r.owner)
	set("created", r.created)
	return m
}

func sqlLit(v any) string {
	switch t := v.(type) {
	case nil:
		return "NULL"
	case string:
		return "'" + strings.ReplaceAll(t, "'", "''") + "'"
	case bool:
		if t {
			return "1"
		}
		return "0"
	case time.Time:
		return "'" + t.UTC().Format(time.RFC3339) + "'"
	case float64:
		return strconv.FormatFloat(t, 'g', -1, 64)
	}
	return fmt.Sprint(v)
}

// inlineArgs substitutes ? placeholders (outside string literals) with literals.
func inlineArgs(sql string, args []any) (string, error) {
	var b strings.Builder
	in := false
	n := 0
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		switch {
		case c == '\'':
			in = !in
			b.WriteByte(c)
		case c == '?' && !in:
			if n >= len(args) {
				return "", fmt.Errorf("more placeholders than arguments in %q", sql)
			}
			b.WriteString(sqlLit(args[n]))
			n++
		default:
			b.WriteByte(c)
		}
	}
	if n != len(args) {
		return "", fmt.Errorf("%d arguments but %d placeholders in %q", len(args), n, sql)
	}
	return b.String(), nil
}

// sqlitePrelude is run before each script; the ansi test sets case-sensitive LIKE,
// which is what standard SQL means (sqlite's default is not).
var sqlitePrelude = ""

func sqliteRun(t *testing.T, rows []itemRow, where string, args []any) []string {
	t.Helper()
	stmt, err := inlineArgs(where, args)
	if err != nil {
		t.Fatal(err)
	}
	var script strings.Builder
	script.WriteString(sqlitePrelude)
	script.WriteString("CREATE TABLE items(id TEXT, name TEXT, region TEXT, size REAL, archived INTEGER, owner TEXT, created TEXT);\n")
	for _, r := range rows {
		fmt.Fprintf(&script, "INSERT INTO items VALUES(%s,%s,%s,%s,%s,%s,%s);\n",
			sqlLit(r.id), sqlLit(r.name), sqlLit(r.region), sqlLit(r.size), sqlLit(r.archived), sqlLit(r.owner), sqlLit(r.created))
	}
	fmt.Fprintf(&script, "SELECT id FROM items WHERE %s ORDER BY id;\n", stmt)
	cmd := exec.Command("sqlite3", "-batch", "-noheader", ":memory:")
	cmd.Stdin = strings.NewReader(script.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sqlite3 failed: %v\n%s\nWHERE %s", err, out, stmt)
	}
	var ids []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line != "" {
			ids = append(ids, line)
		}
	}
	return ids
}

const itemSchema = `fact_schema "resource" {
  name string
  region string
  size number
  archived bool
  owner string
  created time
}`

func itemSystem(t *testing.T, rule string) *System {
	t.Helper()
	return load(t, map[string]string{"s.bcl": itemSchema, "p.bcl": `
policy "p" {
  actions ["read"]
  resources ["item:*"]
  rule "r" {
    kind condition
    ` + rule + `
  }
  clause "go" {
    effect allow
    require {
      rules [r]
    }
  }
}`}, nil)
}

func textRule(src string) string {
	return "all \"t\" {\n expr \"e\" {\n source `" + src + "`\n }\n }"
}

func allowedByCheck(t *testing.T, sys *System, rows []itemRow) []string {
	t.Helper()
	var ids []string
	for _, r := range rows {
		d, err := sys.Engine.Check(bg, &Request{Subject: Subject{ID: "u"}, Action: "read", Resource: Resource{Type: "item", ID: r.id, Attrs: r.attrs()}})
		if err != nil {
			t.Fatal(err)
		}
		if d.Allowed() {
			ids = append(ids, r.id)
		}
	}
	sort.Strings(ids)
	return ids
}

type sqlCase struct {
	name  string
	rule  string
	exact bool // expected to be fully pushed down
}

// sqlAgreementCases are the conditions every dialect is checked against.
func sqlAgreementCases() []sqlCase {
	c := func(name, path, op, extra string) string {
		return fmt.Sprintf("check %q {\n path %q\n op %q\n %s\n}", name, path, op, extra)
	}
	return []sqlCase{
		// comparisons and sets
		{"eq", textRule(`resource.region == "eu"`), true},
		{"ne", textRule(`resource.region != "eu"`), true},
		{"in", textRule(`resource.region in ["eu", "us"]`), true},
		{"not in", textRule(`resource.region not in ["eu"]`), true},
		{"range", textRule(`resource.size >= 0 and resource.size < 12.5`), true},
		{"between", textRule(`resource.size between 0 and 6`), true},
		{"exists", textRule(`resource.region exists`), true},
		{"missing", textRule(`resource.region missing`), true},
		{"is_true", textRule(`resource.archived`), true},
		{"not is_true", textRule(`not resource.archived`), true},
		{"column vs column", textRule(`resource.owner == resource.region`), true},
		{"shifted literal", textRule(`resource.size * 2 > 10`), true},
		{"negative scale", textRule(`resource.size * -1 > 2`), true},
		// text
		{"starts_with", textRule(`resource.name starts_with "al"`), true},
		{"ends_with", textRule(`resource.name ends_with "ha"`), true},
		{"contains metacharacters", textRule(`resource.name contains "%_"`), true},
		{"glob", textRule(`resource.name glob "a?pha"`), true},
		{"case matters for LIKE", textRule(`resource.name starts_with "A"`), true},
		// transforms
		{"lower", textRule(`lower(resource.name) == "alpha"`), true},
		{"upper", textRule(`upper(resource.name) == "ALPHA"`), true},
		{"trim", textRule(`trim(resource.name) == "alpha"`), true},
		{"len", textRule(`len(resource.name) > 4`), true},
		{"len eq", textRule(`len(resource.name) == 3`), true},
		{"abs", textRule(`abs(resource.size) >= 5`), true},
		{"ignore_case eq", c("ci", "resource.name", "eq", `value "ALPHA"
 ignore_case true`), true},
		{"ignore_case in", c("ci", "resource.name", "in", `value ["BETA", "ALPHA"]
 ignore_case true`), true},
		{"ignore_case starts_with", c("ci", "resource.name", "starts_with", `value "AL"
 ignore_case true`), true},
		{"ignore_case contains", c("ci", "resource.name", "contains", `value "LPH"
 ignore_case true`), true},
		// time
		{"hour", textRule(`hour(resource.created) between 8 and 15`), true},
		{"weekday", textRule(`weekday(resource.created) in ["mon", "thu"]`), true},
		{"date", textRule(`date(resource.created) == "2026-12-07"`), true},
		{"minute_of_day", textRule(`minute_of_day(resource.created) > 600`), true},
		{"within_last", textRule(`resource.created within_last 1h`), true},
		{"older_than", textRule(`resource.created older_than 2h`), true},
		{"age gt", textRule(`age(resource.created) > 4h`), true},
		{"age lt", textRule(`age(resource.created) < 4h`), true},
		{"age between", c("age", "resource.created", "between", `transform "age"
 min "1h"
 max "100h"`), true},
		{"before literal", textRule(`resource.created before "2026-12-07T13:00:00Z"`), true},
		{"after literal", textRule(`resource.created after "2026-12-07T13:00:00Z"`), true},
		{"time compare", textRule(`resource.created <= "2026-12-05T00:00:00Z"`), true},
		// regex (opt-in)
		{"regex", textRule(`resource.name matches "^al.*a$"`), true},
		// missing semantics
		{"missing pass", c("m", "resource.region", "eq", `value "eu"
 missing "pass"`), true},
		{"missing fail", c("m", "resource.region", "ne", `value "eu"
 missing "fail"`), true},
		// combinators
		{"or", textRule(`resource.region == "eu" or resource.size > 10`), true},
		{"none", textRule(`none(resource.region == "eu", resource.size > 10)`), true},
		{"one", textRule(`one(resource.region == "eu", resource.size > 0, resource.archived)`), true},
		{"majority", textRule(`majority(resource.region == "eu", resource.size > 0, resource.archived)`), true},
		{"atleast", textRule(`atleast(2, resource.region == "eu", resource.size > 0, resource.name starts_with "a")`), true},
		{"atmost", textRule(`atmost(1, resource.region == "eu", resource.size > 0, resource.archived)`), true},
		{"exactly", textRule(`exactly(2, resource.region == "eu", resource.size > 0, resource.archived)`), true},
		{"bounded", textRule(`bounded(1, 2, resource.region == "eu", resource.size > 0, resource.archived)`), true},
		{"nand", textRule(`nand(resource.region == "eu", resource.size > 0)`), true},
		{"implies", textRule(`implies(resource.region == "eu", resource.size > 0)`), true},
		{"iff", textRule(`iff(resource.region == "eu", resource.size > 0)`), true},
		{"deep nesting", textRule(`not (resource.region == "eu" and (resource.size > 0 or lower(resource.name) == "beta"))`), true},
		// things sqlite cannot express exactly stay opaque
		{"opaque two-field arithmetic", textRule(`resource.size + resource.size > 4`), false},
	}
}

func TestSQLiteAgreesWithCheck(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("the sqlite3 shell is not installed")
	}
	rows := itemRows()
	cases := sqlAgreementCases()
	for _, tc := range cases {
		sys := itemSystem(t, tc.rule)
		res, err := sys.Engine.Filter(bg, &FilterRequest{
			Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: "sqlite", AllowRegex: true,
		})
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if res.Complete != tc.exact {
			t.Errorf("%s: complete=%v, want %v (sql %s)", tc.name, res.Complete, tc.exact, res.SQL.Text)
			continue
		}
		want := allowedByCheck(t, sys, rows)
		got := sqliteRun(t, rows, res.SQL.Text, res.SQL.Args)
		if tc.exact {
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("%s: the database returned %d rows, Check allows %d\nsql: %s\nargs: %v\nonly in SQL: %v\nonly in Check: %v",
					tc.name, len(got), len(want), res.SQL.Text, res.SQL.Args, minus(got, want), minus(want, got))
			}
			if len(want) == 0 || len(want) == len(rows) {
				t.Logf("%s: degenerate result (%d of %d rows)", tc.name, len(want), len(rows))
			}
		} else {
			// an incomplete filter must over-approximate: every allowed row is returned
			if m := minus(want, got); len(m) > 0 {
				t.Errorf("%s: an incomplete filter dropped allowed rows %v", tc.name, m)
			}
		}
	}
}

func minus(a, b []string) []string {
	in := map[string]bool{}
	for _, x := range b {
		in[x] = true
	}
	var out []string
	for _, x := range a {
		if !in[x] {
			out = append(out, x)
		}
	}
	return out
}

// ---- the other dialects, as text ------------------------------------------------------

func dialectSQL(t *testing.T, rule, dialect string, regex bool) *FilterResult {
	t.Helper()
	sys := load(t, map[string]string{"s.bcl": `fact_schema "resource" {
  name string
  tags string_list
  scores number_list
  ip string
  created time
  size number
  open true
}`, "p.bcl": `
policy "p" {
  actions ["read"]
  resources ["item:*"]
  rule "r" {
    kind condition
    ` + rule + `
  }
  clause "go" {
    effect allow
    require {
      rules [r]
    }
  }
}`}, nil)
	res, err := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: dialect, AllowRegex: regex})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestPostgresDialect(t *testing.T) {
	cases := []struct {
		src      string
		contains []string
		complete bool
	}{
		{`lower(resource.name) == "x"`, []string{"LOWER(name) = $1"}, true},
		{`len(resource.name) > 3`, []string{"CHAR_LENGTH(name) > $1"}, true},
		{`len(resource.tags) > 2`, []string{"cardinality(tags) > $1"}, true},
		{`sum(resource.scores) >= 10`, []string{"SELECT SUM(e) FROM unnest(scores)"}, true},
		{`resource.tags has_any ["a", "b"]`, []string{"tags && $1::text[]"}, true},
		{`resource.tags has_all ["a", "b"]`, []string{"tags @> $1::text[]"}, true},
		{`resource.tags has_none ["a"]`, []string{"NOT (tags && $1::text[])"}, true},
		{`resource.tags subset_of ["a", "b"]`, []string{"tags <@ $1::text[]"}, true},
		{`resource.scores has_any [1, 2]`, []string{"scores && $1::numeric[]"}, true},
		{`resource.tags contains "a"`, []string{"$1 = ANY(tags)"}, true},
		{`resource.tags empty`, []string{"cardinality(tags) = 0"}, true},
		{`resource.tags not_empty`, []string{"cardinality(tags) > 0"}, true},
		{`resource.ip in_cidr ["10.0.0.0/8", "192.168.0.0/16"]`, []string{"(ip)::inet <<= ANY($1::inet[])"}, true},
		{`resource.ip not_in_cidr ["10.0.0.0/8"]`, []string{"NOT ((ip)::inet <<= ANY($1::inet[]))"}, true},
		{`hour(resource.created) between 8 and 18`, []string{"EXTRACT(HOUR FROM created) >= $1"}, true},
		{`weekday(resource.created) == "mon"`, []string{"to_char(created, 'Dy')"}, true},
		{`date(resource.created) == "2026-12-07"`, []string{"to_char(created, 'YYYY-MM-DD') = $1"}, true},
		{`resource.created within_last 1h`, []string{"created >= $1", "created <= $2"}, true},
		{`some t in resource.tags (t starts_with "a")`, []string{"unnest(tags) AS el_t", "el_t LIKE", "tags IS NOT NULL"}, true},
		{`every s in resource.scores (s > 0)`, []string{"unnest(scores) AS el_s", "el_s > "}, true},
		{`atleast 2 s in resource.scores (s > 0)`, []string{"unnest(scores)", ">= 2"}, true},
		{`resource.name matches "^a"`, nil, false}, // regex is opt-in
	}
	for _, c := range cases {
		res := dialectSQL(t, textRule(c.src), "postgres", false)
		if res.Complete != c.complete {
			t.Errorf("%s: complete=%v, want %v (%s)", c.src, res.Complete, c.complete, res.SQL.Text)
		}
		for _, want := range c.contains {
			if !strings.Contains(res.SQL.Text, want) {
				t.Errorf("%s: %q not in\n  %s", c.src, want, res.SQL.Text)
			}
		}
		if strings.Contains(res.SQL.Text, "?") {
			t.Errorf("%s: postgres uses $n placeholders: %s", c.src, res.SQL.Text)
		}
	}
	// array arguments are typed slices
	res := dialectSQL(t, textRule(`resource.tags has_any ["a", "b"]`), "postgres", false)
	if got, ok := res.SQL.Args[0].([]string); !ok || len(got) != 2 {
		t.Errorf("args %#v", res.SQL.Args)
	}
	res = dialectSQL(t, textRule(`resource.scores has_any [1, 2]`), "postgres", false)
	if got, ok := res.SQL.Args[0].([]float64); !ok || len(got) != 2 {
		t.Errorf("args %#v", res.SQL.Args)
	}
	// times are bound as times
	res = dialectSQL(t, textRule(`resource.created within_last 1h`), "postgres", false)
	if _, ok := res.SQL.Args[0].(time.Time); !ok {
		t.Errorf("time args must be time.Time, got %#v", res.SQL.Args)
	}
	// regex pushes down only when asked
	res = dialectSQL(t, textRule(`resource.name matches "^a"`), "postgres", true)
	if !res.Complete || !strings.Contains(res.SQL.Text, "name ~ $1") {
		t.Errorf("regex: %s", res.SQL.Text)
	}
	res = dialectSQL(t, c("ci", "resource.name", "matches", "value \"^a\"\n ignore_case true"), "postgres", true)
	if !strings.Contains(res.SQL.Text, "name ~* $1") {
		t.Errorf("case-insensitive regex: %s", res.SQL.Text)
	}
}

func c(name, path, op, extra string) string {
	return fmt.Sprintf("check %q {\n path %q\n op %q\n %s\n}", name, path, op, extra)
}

func TestMySQLDialect(t *testing.T) {
	cases := []struct {
		src      string
		contains string
		complete bool
	}{
		{`resource.name == "x"`, "BINARY name = ?", true},
		{`resource.name in ["a", "b"]`, "BINARY name IN (?, ?)", true},
		{`resource.name starts_with "a"`, "name LIKE BINARY ? ESCAPE", true},
		{`len(resource.name) > 3`, "CHAR_LENGTH(name) > ?", true},
		{`hour(resource.created) > 9`, "HOUR(created) > ?", true},
		{`minute_of_day(resource.created) > 9`, "HOUR(created) * 60 + MINUTE(created)", true},
		{`weekday(resource.created) == "mon"`, "LOWER(DATE_FORMAT(created, '%a'))", true},
		{`resource.size > 3`, "size > ?", true},
		{`resource.tags has_any ["a"]`, "TRUE", false}, // arrays are postgres only
		{`resource.ip in_cidr ["10.0.0.0/8"]`, "TRUE", false},
		{`some t in resource.tags (t == "a")`, "TRUE", false},
	}
	for _, c := range cases {
		res := dialectSQL(t, textRule(c.src), "mysql", false)
		if res.Complete != c.complete || !strings.Contains(res.SQL.Text, c.contains) {
			t.Errorf("%s: complete=%v sql=%s, want complete=%v containing %q", c.src, res.Complete, res.SQL.Text, c.complete, c.contains)
		}
	}
	res := dialectSQL(t, textRule(`resource.name matches "^a"`), "mysql", true)
	if !strings.Contains(res.SQL.Text, "REGEXP_LIKE(name, ?, 'c')") {
		t.Errorf("%s", res.SQL.Text)
	}
}

func TestANSIDialectStaysPortable(t *testing.T) {
	for src, wantComplete := range map[string]bool{
		`lower(resource.name) == "x"`:                    true,
		`upper(resource.name) == "X"`:                    true,
		`abs(resource.size) > 1`:                         true,
		`len(resource.name) > 3`:                         false,
		`hour(resource.created) > 9`:                     false,
		`resource.created before "2026-01-01T00:00:00Z"`: true,
		`resource.tags has_any ["a"]`:                    false,
		`resource.name matches "^a"`:                     false,
	} {
		res := dialectSQL(t, textRule(src), "", true)
		if res.Complete != wantComplete {
			t.Errorf("%s: complete=%v, want %v (%s)", src, res.Complete, wantComplete, res.SQL.Text)
		}
	}
	// the default dialect and an unknown one
	sys := itemSystem(t, textRule(`resource.region == "eu"`))
	if _, err := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: "oracle"}); err == nil || !strings.Contains(err.Error(), "unknown SQL dialect") {
		t.Errorf("%v", err)
	}
	for _, alias := range []string{"pg", "postgresql", "mariadb", "SQLite"} {
		if _, err := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: alias}); err != nil {
			t.Errorf("%s: %v", alias, err)
		}
	}
}

func TestLikeToGlob(t *testing.T) {
	for like, want := range map[string]string{
		`abc%`:      `abc*`,
		`%abc`:      `*abc`,
		`a_c`:       `a?c`,
		`50\%\_off`: `50%_off`,
		`a*b`:       `a[*]b`,
		`a?b`:       `a[?]b`,
		`a[b`:       `a[[]b`,
		`%\%%`:      `*%*`,
	} {
		if got := likeToGlob(like); got != want {
			t.Errorf("likeToGlob(%q) = %q, want %q", like, got, want)
		}
	}
}

// The portable ansi text must also run (here on sqlite) and agree with Check
// whenever it claims to be complete; an incomplete filter must over-approximate.
func TestANSIDialectAgreesWithCheckOnSQLite(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("the sqlite3 shell is not installed")
	}
	sqlitePrelude = "PRAGMA case_sensitive_like = ON;\n"
	defer func() { sqlitePrelude = "" }()
	rows := itemRows()
	complete := 0
	for _, tc := range sqlAgreementCases() {
		sys := itemSystem(t, tc.rule)
		res, err := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: "ansi"})
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		want := allowedByCheck(t, sys, rows)
		got := sqliteRun(t, rows, res.SQL.Text, res.SQL.Args)
		if res.Complete {
			complete++
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("%s: ansi sql returned %d rows, Check allows %d\nsql: %s\nonly sql: %v\nonly Check: %v", tc.name, len(got), len(want), res.SQL.Text, minus(got, want), minus(want, got))
			}
		} else if m := minus(want, got); len(m) > 0 {
			t.Errorf("%s: an incomplete ansi filter dropped allowed rows %v", tc.name, m)
		}
	}
	t.Logf("%d of %d conditions push down completely in ansi", complete, len(sqlAgreementCases()))
}
