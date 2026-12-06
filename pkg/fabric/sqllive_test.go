package fabric

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// These tests run the generated postgres and mysql text on real servers and
// compare each result with Check, row by row, exactly as the sqlite test does.
// They start a throwaway container with docker, so they run only when
// FABRIC_LIVE_SQL=1 is set (the images are pulled on first use).

type liveDB struct {
	dialect string
	name    string
	create  string
	exec    func(script string) (string, error)
	lit     func(v any) string
	table   string // queried table, items unless a test says otherwise
}

func dockerRun(t *testing.T, image string, env []string, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not installed")
	}
	name := fmt.Sprintf("fabric-live-%d", time.Now().UnixNano())
	a := []string{"run", "-d", "--rm", "--name", name}
	for _, e := range env {
		a = append(a, "-e", e)
	}
	a = append(a, image)
	a = append(a, args...)
	if out, err := exec.Command("docker", a...).CombinedOutput(); err != nil {
		t.Skipf("cannot start %s: %v\n%s", image, err, out)
	}
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", name).Run() })
	return name
}

func waitFor(t *testing.T, what string, tries int, f func() error) {
	t.Helper()
	var err error
	for i := 0; i < tries; i++ {
		if err = f(); err == nil {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("%s did not become ready: %v", what, err)
}

func imageEnv(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func pgLit(v any) string {
	switch t := v.(type) {
	case nil:
		return "NULL"
	case string:
		return "'" + strings.ReplaceAll(t, "'", "''") + "'"
	case bool:
		if t {
			return "TRUE"
		}
		return "FALSE"
	case time.Time:
		return "'" + t.UTC().Format(time.RFC3339Nano) + "'::timestamptz"
	case float64:
		return strconv.FormatFloat(t, 'g', -1, 64) + "::float8"
	}
	return fmt.Sprint(v)
}

func myLit(v any) string {
	switch t := v.(type) {
	case nil:
		return "NULL"
	case string:
		r := strings.NewReplacer(`\`, `\\`, `'`, `''`)
		return "'" + r.Replace(t) + "'"
	case bool:
		if t {
			return "1"
		}
		return "0"
	case time.Time:
		return "'" + t.UTC().Format("2006-01-02 15:04:05.000000") + "'"
	case float64:
		return strconv.FormatFloat(t, 'g', -1, 64)
	}
	return fmt.Sprint(v)
}

var dollarArg = regexp.MustCompile(`\$(\d+)`)

// inlineWith substitutes placeholders with literals. Postgres uses $n, mysql ?.
func inlineWith(sql string, args []any, lit func(any) string, dollar bool) (string, error) {
	if dollar {
		var bad error
		out := dollarArg.ReplaceAllStringFunc(sql, func(m string) string {
			i, _ := strconv.Atoi(m[1:])
			if i < 1 || i > len(args) {
				bad = fmt.Errorf("placeholder %s has no argument in %q", m, sql)
				return m
			}
			return lit(args[i-1])
		})
		return out, bad
	}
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
			b.WriteString(lit(args[n]))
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

func startPostgres(t *testing.T) *liveDB {
	c := dockerRun(t, imageEnv("FABRIC_PG_IMAGE", "postgres:16-alpine"), []string{"POSTGRES_PASSWORD=pw"})
	run := func(script string) (string, error) {
		cmd := exec.Command("docker", "exec", "-i", c, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-At", "-q")
		cmd.Stdin = strings.NewReader(script)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// the server restarts once after initializing; wait for it to stay up
	ok := 0
	waitFor(t, "postgres", 60, func() error {
		if _, err := run("SELECT 1;"); err != nil {
			ok = 0
			return err
		}
		if ok++; ok < 3 {
			return fmt.Errorf("settling")
		}
		return nil
	})
	return &liveDB{dialect: "postgres", name: "postgres", exec: run, lit: pgLit,
		create: "CREATE TABLE items(id TEXT, name TEXT, region TEXT, size DOUBLE PRECISION, archived BOOLEAN, owner TEXT, created TIMESTAMPTZ);\n"}
}

func startMySQL(t *testing.T) *liveDB {
	c := dockerRun(t, imageEnv("FABRIC_MYSQL_IMAGE", "mysql:8.4"), []string{"MYSQL_ROOT_PASSWORD=pw", "MYSQL_DATABASE=f"})
	run := func(script string) (string, error) {
		cmd := exec.Command("docker", "exec", "-i", "-e", "MYSQL_PWD=pw", c, "mysql", "-uroot", "-N", "-B", "--default-character-set=utf8mb4", "f")
		cmd.Stdin = strings.NewReader(script)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// the server restarts once while initializing; wait for it to stay up
	ok := 0
	waitFor(t, "mysql", 120, func() error {
		if _, err := run("SELECT 1;"); err != nil {
			ok = 0
			return err
		}
		if ok++; ok < 3 {
			return fmt.Errorf("settling")
		}
		return nil
	})
	return &liveDB{dialect: "mysql", name: "mysql", exec: run, lit: myLit,
		create: "SET time_zone = '+00:00';\nCREATE TABLE items(id VARCHAR(16), name VARCHAR(64), region VARCHAR(16), size DOUBLE, archived TINYINT(1), owner VARCHAR(16), created DATETIME(6)) DEFAULT CHARSET utf8mb4;\n"}
}

func (db *liveDB) load(t *testing.T, rows []itemRow) {
	t.Helper()
	var s strings.Builder
	s.WriteString(db.create)
	for _, r := range rows {
		fmt.Fprintf(&s, "INSERT INTO items VALUES(%s,%s,%s,%s,%s,%s,%s);\n",
			db.lit(r.id), db.lit(r.name), db.lit(r.region), db.lit(r.size), db.lit(r.archived), db.lit(r.owner), db.lit(r.created))
	}
	if out, err := db.exec(s.String()); err != nil {
		t.Fatalf("loading rows: %v\n%s", err, out)
	}
}

func (db *liveDB) query(where string, args []any) ([]string, error) {
	stmt, err := inlineWith(where, args, db.lit, db.dialect == "postgres")
	if err != nil {
		return nil, err
	}
	prefix := ""
	if db.dialect == "mysql" {
		prefix = "SET time_zone = '+00:00';\n"
	}
	tbl := db.table
	if tbl == "" {
		tbl = "items"
	}
	out, err := db.exec(fmt.Sprintf("%sSELECT id FROM %s WHERE %s ORDER BY id;\n", prefix, tbl, stmt))
	if err != nil {
		return nil, fmt.Errorf("%v\n%s\nWHERE %s", err, out, stmt)
	}
	var ids []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			ids = append(ids, line)
		}
	}
	return ids, nil
}

func liveAgreement(t *testing.T, db *liveDB) {
	rows := itemRows()
	db.load(t, rows)
	for _, tc := range sqlAgreementCases() {
		sys := itemSystem(t, tc.rule)
		res, err := sys.Engine.Filter(bg, &FilterRequest{
			Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: db.dialect, AllowRegex: true,
		})
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if res.Complete != tc.exact {
			// a dialect may push down less than sqlite; it must then over-approximate
			if tc.exact && !res.Complete {
				t.Logf("%s: not fully pushed down on %s", tc.name, db.name)
			}
		}
		want := allowedByCheck(t, sys, rows)
		got, err := db.query(res.SQL.Text, res.SQL.Args)
		if err != nil {
			t.Errorf("%s: the %s server rejected the filter: %v", tc.name, db.name, err)
			continue
		}
		if res.Complete {
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("%s: %s returned %d rows, Check allows %d\nsql: %s\nargs: %v\nonly in SQL: %v\nonly in Check: %v",
					tc.name, db.name, len(got), len(want), res.SQL.Text, res.SQL.Args, minus(got, want), minus(want, got))
			}
		} else if m := minus(want, got); len(m) > 0 {
			t.Errorf("%s: an incomplete filter dropped allowed rows %v", tc.name, m)
		}
	}
}

func TestPostgresAgreesWithCheck(t *testing.T) {
	if os.Getenv("FABRIC_LIVE_SQL") == "" {
		t.Skip("set FABRIC_LIVE_SQL=1 to run against a postgres container")
	}
	liveAgreement(t, startPostgres(t))
}

func TestMySQLAgreesWithCheck(t *testing.T) {
	if os.Getenv("FABRIC_LIVE_SQL") == "" {
		t.Skip("set FABRIC_LIVE_SQL=1 to run against a mysql container")
	}
	liveAgreement(t, startMySQL(t))
}

// ---- arrays, unnest quantifiers and CIDR (postgres) -----------------------------------

func pgArray(v any, elem string) string {
	l, ok := v.([]any)
	if !ok {
		return "NULL"
	}
	parts := make([]string, len(l))
	for i, e := range l {
		parts[i] = pgLit(e)
		if f, ok := e.(float64); ok {
			parts[i] = strconv.FormatFloat(f, 'g', -1, 64)
		}
	}
	return "ARRAY[" + strings.Join(parts, ",") + "]::" + elem + "[]"
}

// pgArg renders a bound argument; slices bind as arrays, as a driver would.
func pgArg(v any) string {
	switch t := v.(type) {
	case []string:
		a := make([]any, len(t))
		for i, s := range t {
			a[i] = s
		}
		return pgArray(a, "text")
	case []float64:
		a := make([]any, len(t))
		for i, f := range t {
			a[i] = f
		}
		return pgArray(a, "numeric")
	}
	return pgLit(v)
}

func TestPostgresArraysAgreeWithCheckLive(t *testing.T) {
	if os.Getenv("FABRIC_LIVE_SQL") == "" {
		t.Skip("set FABRIC_LIVE_SQL=1 to run against a postgres container")
	}
	db := startPostgres(t)
	rows := listRows()
	var s strings.Builder
	s.WriteString("CREATE TABLE items(id TEXT, tags TEXT[], scores NUMERIC[], ip TEXT, size DOUBLE PRECISION);\n")
	for i, r := range rows {
		fmt.Fprintf(&s, "INSERT INTO items VALUES('%d',%s,%s,%s,%s);\n", i, pgArray(r.tags, "text"), pgArray(r.scores, "numeric"), pgLit(r.ip), pgLit(r.size))
	}
	if out, err := db.exec(s.String()); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	schema := `fact_schema "resource" {
  tags string_list
  scores number_list
  ip string
  size number
}`
	for _, src := range pgListSrcs {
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
		res, err := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: "postgres", Table: "items"})
		if err != nil || !res.Complete {
			t.Errorf("%s: %v complete=%v", src, err, res != nil && res.Complete)
			continue
		}
		stmt := dollarArg.ReplaceAllStringFunc(res.SQL.Text, func(m string) string {
			i, _ := strconv.Atoi(m[1:])
			return pgArg(res.SQL.Args[i-1])
		})
		out, err := db.exec("SELECT id FROM items WHERE " + stmt + ";\n")
		if err != nil {
			t.Errorf("%s: the server rejected %s\n%s", src, stmt, out)
			continue
		}
		got := map[string]bool{}
		for _, l := range strings.Fields(out) {
			got[l] = true
		}
		for i, r := range rows {
			d, err := sys.Engine.Check(bg, &Request{Subject: Subject{ID: "u"}, Action: "read",
				Resource: Resource{Type: "item", ID: fmt.Sprint(i), Attrs: r.row()}})
			if err != nil {
				t.Fatal(err)
			}
			if got[fmt.Sprint(i)] != d.Allowed() {
				t.Errorf("%s on row %d %v: Check says %v, postgres says %v\nsql: %s", src, i, r.row(), d.Allowed(), got[fmt.Sprint(i)], stmt)
				break
			}
		}
	}
}

// ---- child-table quantifiers (postgres and mysql) --------------------------------------

func TestChildTableQuantifiersLive(t *testing.T) {
	if os.Getenv("FABRIC_LIVE_SQL") == "" {
		t.Skip("set FABRIC_LIVE_SQL=1 to run against postgres and mysql containers")
	}
	items := listItems()
	for _, start := range []func(*testing.T) *liveDB{startPostgres, startMySQL} {
		db := start(t)
		var s strings.Builder
		if db.dialect == "postgres" {
			s.WriteString("CREATE TABLE items(id TEXT, size DOUBLE PRECISION);\nCREATE TABLE certs(item_id TEXT, name TEXT, level DOUBLE PRECISION, expires TIMESTAMPTZ);\nCREATE TABLE tags(item_id TEXT, tag TEXT);\n")
		} else {
			s.WriteString("CREATE TABLE items(id VARCHAR(16), size DOUBLE);\nCREATE TABLE certs(item_id VARCHAR(16), name VARCHAR(32), level DOUBLE, expires DATETIME(6));\nCREATE TABLE tags(item_id VARCHAR(16), tag VARCHAR(32));\n")
		}
		ts := func(v any) any {
			if str, ok := v.(string); ok {
				tm, _ := time.Parse(time.RFC3339, str)
				return tm
			}
			return nil
		}
		for _, it := range items {
			fmt.Fprintf(&s, "INSERT INTO items VALUES(%s,%s);\n", db.lit(it.id), db.lit(it.size))
			for _, c := range it.certs {
				fmt.Fprintf(&s, "INSERT INTO certs VALUES(%s,%s,%s,%s);\n", db.lit(it.id), db.lit(c.name), db.lit(c.level), db.lit(ts(c.expires)))
			}
			for _, tg := range it.tags {
				fmt.Fprintf(&s, "INSERT INTO tags VALUES(%s,%s);\n", db.lit(it.id), db.lit(tg))
			}
		}
		if out, err := db.exec(s.String()); err != nil {
			t.Fatalf("%s: %v\n%s", db.name, err, out)
		}
		for _, src := range collectionSrcs {
			sys := listSystem(t, src)
			res, err := sys.Engine.Filter(bg, &FilterRequest{
				Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: db.dialect,
				Table: "items", Collections: listCollections, Time: rowNow,
			})
			if err != nil || !res.Complete {
				t.Errorf("%s [%s]: %v", src, db.name, err)
				continue
			}
			stmt, err := inlineWith(res.SQL.Text, res.SQL.Args, db.lit, db.dialect == "postgres")
			if err != nil {
				t.Fatal(err)
			}
			prefix := ""
			if db.dialect == "mysql" {
				prefix = "SET time_zone = '+00:00';\n"
			}
			out, err := db.exec(prefix + "SELECT id FROM items WHERE " + stmt + " ORDER BY id;\n")
			if err != nil {
				t.Errorf("%s [%s]: server rejected the filter: %v\n%s\n%s", src, db.name, err, out, stmt)
				continue
			}
			var got, want []string
			for _, l := range strings.Fields(out) {
				got = append(got, l)
			}
			for _, it := range items {
				d, err := sys.Engine.Check(bg, &Request{Subject: Subject{ID: "u"}, Action: "read", Time: rowNow,
					Resource: Resource{Type: "item", ID: it.id, Attrs: it.attrs()}})
				if err != nil {
					t.Fatal(err)
				}
				if d.Allowed() {
					want = append(want, it.id)
				}
			}
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("%s [%s]: database %d rows, Check %d\n only db: %v\n only Check: %v\n%s", src, db.name, len(got), len(want), minus(got, want), minus(want, got), stmt)
			}
		}
	}
}

// ---- lists stored as a JSON column -------------------------------------------------------

var jsonCollections = map[string]Collection{
	"resource.certs": {JSONColumn: "certs_json", Types: map[string]string{"name": "text", "level": "number", "expires": "time"}},
	"resource.tags":  {JSONColumn: "tags_json", ValueType: "text"},
}

func (it listItem) jsonCols() (certs, tags string) {
	var cs []string
	for _, c := range it.certs {
		var f []string
		if c.name != nil {
			f = append(f, fmt.Sprintf("%q:%q", "name", c.name))
		}
		if c.level != nil {
			f = append(f, fmt.Sprintf("%q:%s", "level", strconv.FormatFloat(c.level.(float64), 'g', -1, 64)))
		}
		if c.expires != nil {
			f = append(f, fmt.Sprintf("%q:%q", "expires", c.expires))
		}
		cs = append(cs, "{"+strings.Join(f, ",")+"}")
	}
	var ts []string
	for _, g := range it.tags {
		ts = append(ts, strconv.Quote(g))
	}
	return "[" + strings.Join(cs, ",") + "]", "[" + strings.Join(ts, ",") + "]"
}

func checkJSONLists(t *testing.T, dialect string, run func(where string, args []any) ([]string, error)) {
	t.Helper()
	items := listItems()
	for _, src := range collectionSrcs {
		sys := listSystem(t, src)
		res, err := sys.Engine.Filter(bg, &FilterRequest{
			Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: dialect,
			Table: "items", Collections: jsonCollections, Time: rowNow,
		})
		if err != nil || !res.Complete {
			t.Errorf("%s [%s]: %v complete=%v %s", src, dialect, err, res != nil && res.Complete, res.Note)
			continue
		}
		got, err := run(res.SQL.Text, res.SQL.Args)
		if err != nil {
			t.Errorf("%s [%s]: server rejected the filter: %v", src, dialect, err)
			continue
		}
		var want []string
		for _, it := range items {
			d, err := sys.Engine.Check(bg, &Request{Subject: Subject{ID: "u"}, Action: "read", Time: rowNow,
				Resource: Resource{Type: "item", ID: it.id, Attrs: it.attrs()}})
			if err != nil {
				t.Fatal(err)
			}
			if d.Allowed() {
				want = append(want, it.id)
			}
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s [%s]: database %d rows, Check %d\n only db: %v\n only Check: %v\n%s", src, dialect, len(got), len(want), minus(got, want), minus(want, got), res.SQL.Text)
		}
	}
}

func TestJSONListQuantifiersSQLite(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("the sqlite3 shell is not installed")
	}
	var s strings.Builder
	s.WriteString("CREATE TABLE items(id TEXT, size REAL, certs_json TEXT, tags_json TEXT);\n")
	for _, it := range listItems() {
		c, g := it.jsonCols()
		fmt.Fprintf(&s, "INSERT INTO items VALUES(%s,%s,%s,%s);\n", sqlLit(it.id), sqlLit(it.size), sqlLit(c), sqlLit(g))
	}
	checkJSONLists(t, "sqlite", func(where string, args []any) ([]string, error) {
		stmt, err := inlineArgs(where, args)
		if err != nil {
			return nil, err
		}
		cmd := exec.Command("sqlite3", "-batch", "-noheader", ":memory:")
		cmd.Stdin = strings.NewReader(s.String() + "SELECT id FROM items WHERE " + stmt + " ORDER BY id;\n")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("%v\n%s\n%s", err, out, stmt)
		}
		return strings.Fields(string(out)), nil
	})
}

func TestJSONListQuantifiersLive(t *testing.T) {
	if os.Getenv("FABRIC_LIVE_SQL") == "" {
		t.Skip("set FABRIC_LIVE_SQL=1 to run against postgres and mysql containers")
	}
	for _, start := range []func(*testing.T) *liveDB{startPostgres, startMySQL} {
		db := start(t)
		var s strings.Builder
		if db.dialect == "postgres" {
			s.WriteString("CREATE TABLE items(id TEXT, size DOUBLE PRECISION, certs_json JSONB, tags_json JSON);\n")
		} else {
			s.WriteString("CREATE TABLE items(id VARCHAR(16), size DOUBLE, certs_json JSON, tags_json JSON);\n")
		}
		for _, it := range listItems() {
			c, g := it.jsonCols()
			fmt.Fprintf(&s, "INSERT INTO items VALUES(%s,%s,%s,%s);\n", db.lit(it.id), db.lit(it.size), db.lit(c), db.lit(g))
		}
		if out, err := db.exec(s.String()); err != nil {
			t.Fatalf("%s: %v\n%s", db.name, err, out)
		}
		checkJSONLists(t, db.dialect, func(where string, args []any) ([]string, error) {
			return db.query(where, args)
		})
	}
}

// ---- the docshare example, end to end on real servers ------------------------------------

func TestDocshareExampleLive(t *testing.T) {
	if os.Getenv("FABRIC_LIVE_SQL") == "" {
		t.Skip("set FABRIC_LIVE_SQL=1 to run against postgres and mysql containers")
	}
	sys, err := LoadDir("../../examples/fabric/docshare")
	if err != nil {
		t.Fatal(err)
	}
	docs := sys.Engine.Store().Resources("document")
	users := sys.Engine.Store().Subjects()
	coll := map[string]Collection{
		"resource.shares": {JSONColumn: "shares_json", Types: map[string]string{"principal": "text", "role": "text", "expires": "time"}},
		"resource.labels": {JSONColumn: "labels_json", ValueType: "text"},
	}
	js := func(v any) string {
		b, _ := json.Marshal(v)
		return string(b)
	}
	for _, start := range []func(*testing.T) *liveDB{startPostgres, startMySQL} {
		db := start(t)
		db.table = "documents"
		var s strings.Builder
		if db.dialect == "postgres" {
			s.WriteString("CREATE TABLE documents(id TEXT, owner TEXT, workspace TEXT, classification TEXT, legal_hold BOOLEAN, shares_json JSONB, labels_json JSON);\n")
		} else {
			s.WriteString("CREATE TABLE documents(id VARCHAR(16), owner VARCHAR(32), workspace VARCHAR(32), classification VARCHAR(32), legal_hold TINYINT(1), shares_json JSON, labels_json JSON);\n")
		}
		for _, d := range docs {
			a := d.Attrs
			hold, _ := a["legal_hold"].(bool)
			fmt.Fprintf(&s, "INSERT INTO documents VALUES(%s,%s,%s,%s,%s,%s,%s);\n", db.lit(d.ID), db.lit(a["owner"]), db.lit(a["workspace"]),
				db.lit(a["classification"]), db.lit(hold), db.lit(js(a["shares"])), db.lit(js(a["labels"])))
		}
		if out, err := db.exec(s.String()); err != nil {
			t.Fatalf("%s: %v\n%s", db.name, err, out)
		}
		for _, now := range []time.Time{time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC), time.Date(2027, 3, 2, 0, 0, 0, 0, time.UTC)} {
			for _, u := range users {
				res, err := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: u.ID}, Action: "read", ResourceType: "document",
					Dialect: db.dialect, Table: "documents", Collections: coll, Time: now, Env: map[string]any{"now": now}})
				if err != nil || !res.Complete {
					t.Errorf("%s %s: %v complete=%v", db.name, u.ID, err, res != nil && res.Complete)
					continue
				}
				got, err := db.query(res.SQL.Text, res.SQL.Args)
				if err != nil {
					t.Errorf("%s %s at %s: %v", db.name, u.ID, now.Format("2006-01-02"), err)
					continue
				}
				var want []string
				for _, d := range docs {
					dec, err := sys.Engine.Check(bg, &Request{Subject: Subject{ID: u.ID}, Action: "read", Time: now,
						Env: map[string]any{"now": now}, Resource: Resource{Type: d.Type, ID: d.ID}})
					if err != nil {
						t.Fatal(err)
					}
					if dec.Allowed() {
						want = append(want, d.ID)
					}
				}
				if strings.Join(got, ",") != strings.Join(want, ",") {
					t.Errorf("%s %s at %s: database %v, Check %v", db.name, u.ID, now.Format("2006-01-02"), got, want)
				}
			}
		}
	}
}
