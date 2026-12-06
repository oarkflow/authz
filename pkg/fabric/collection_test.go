package fabric

import (
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"testing"
)

// Lists stored as rows of a child table are counted by correlated subqueries.
// These tests build real tables in sqlite, run the generated SQL, and compare
// the rows it returns with what Check decides for the same data.

type certElem struct {
	name    any // string or nil
	level   any // float64 or nil
	expires any // string (RFC 3339) or nil
}

type listItem struct {
	id    string
	size  any // float64 or nil
	certs []certElem
	tags  []string
}

func (it listItem) attrs() map[string]any {
	m := map[string]any{}
	if it.size != nil {
		m["size"] = it.size
	}
	certs := []any{}
	for _, c := range it.certs {
		e := map[string]any{}
		if c.name != nil {
			e["name"] = c.name
		}
		if c.level != nil {
			e["level"] = c.level
		}
		if c.expires != nil {
			e["expires"] = c.expires
		}
		certs = append(certs, e)
	}
	m["certs"] = certs
	tags := []any{}
	for _, s := range it.tags {
		tags = append(tags, s)
	}
	m["tags"] = tags
	return m
}

func listItems() []listItem {
	soon, later := "2026-12-09T00:00:00Z", "2027-03-01T00:00:00Z"
	past := "2026-11-01T00:00:00Z"
	certLists := [][]certElem{
		nil,
		{{"iso", 3.0, later}},
		{{"iso", 1.0, past}},
		{{"soc2", 2.0, soon}, {"iso", 3.0, later}},
		{{"soc2", 2.0, past}, {"hipaa", 1.0, past}},
		{{"iso", nil, later}},
		{{nil, 4.0, soon}, {"iso", 2.0, nil}},
		{{"iso", 3.0, later}, {"soc2", 3.0, later}, {"hipaa", 3.0, later}},
		{{"iso", 0.0, soon}, {"soc2", 5.0, past}, {"x", 2.0, later}},
	}
	tagLists := [][]string{nil, {"a"}, {"a", "b"}, {"b", "c"}, {"apple", "a", "zz"}}
	sizes := []any{1.0, 2.0, 3.0, nil}
	var out []listItem
	i := 0
	for _, cl := range certLists {
		for _, tl := range tagLists {
			out = append(out, listItem{id: fmt.Sprintf("i%03d", i), size: sizes[i%len(sizes)], certs: cl, tags: tl})
			i++
		}
	}
	return out
}

func sqliteLists(t *testing.T, items []listItem, where string, args []any) []string {
	t.Helper()
	stmt, err := inlineArgs(where, args)
	if err != nil {
		t.Fatal(err)
	}
	var script strings.Builder
	script.WriteString("CREATE TABLE items(id TEXT, size REAL);\n")
	script.WriteString("CREATE TABLE certs(item_id TEXT, name TEXT, level REAL, expires TEXT);\n")
	script.WriteString("CREATE TABLE tags(item_id TEXT, tag TEXT);\n")
	for _, it := range items {
		fmt.Fprintf(&script, "INSERT INTO items VALUES(%s,%s);\n", sqlLit(it.id), sqlLit(it.size))
		for _, c := range it.certs {
			fmt.Fprintf(&script, "INSERT INTO certs VALUES(%s,%s,%s,%s);\n", sqlLit(it.id), sqlLit(c.name), sqlLit(c.level), sqlLit(c.expires))
		}
		for _, tg := range it.tags {
			fmt.Fprintf(&script, "INSERT INTO tags VALUES(%s,%s);\n", sqlLit(it.id), sqlLit(tg))
		}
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

const listSchema = `fact_schema "resource" {
  size number
  tags string_list
  certs {
    list true
    name string
    level number
    expires time
  }
}`

var listCollections = map[string]Collection{
	"resource.certs": {Table: "certs", Parent: "item_id", Columns: nil},
	"resource.tags":  {Table: "tags", Parent: "item_id", ValueColumn: "tag"},
}

func listSystem(t *testing.T, src string) *System {
	t.Helper()
	return load(t, map[string]string{"s.bcl": listSchema, "p.bcl": `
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
}

func TestObjectListQuantifiersPushIntoSQL(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("the sqlite3 shell is not installed")
	}
	srcs := collectionSrcs
	items := listItems()
	for _, src := range srcs {
		sys := listSystem(t, src)
		for _, dialect := range []string{"sqlite", "mysql", "postgres", "ansi"} {
			res, err := sys.Engine.Filter(bg, &FilterRequest{
				Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: dialect,
				Table: "items", Collections: listCollections, Time: rowNow,
			})
			if err != nil {
				t.Errorf("%s [%s]: %v", src, dialect, err)
				continue
			}
			if dialect == "ansi" && strings.Contains(src, "len(") {
				continue // the portable subset has no LENGTH
			}
			if !res.Complete || !res.SQL.Exact {
				t.Errorf("%s [%s]: should push down completely: %s", src, dialect, res.Note)
				continue
			}
			if !strings.Contains(res.SQL.Text, "FROM certs AS el_") && !strings.Contains(res.SQL.Text, "FROM tags AS el_") {
				t.Errorf("%s [%s]: expected a child-table subquery, got %s", src, dialect, res.SQL.Text)
			}
			if dialect != "sqlite" {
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
			sort.Strings(want)
			got := sqliteLists(t, items, res.SQL.Text, res.SQL.Args)
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("%s\n  sql: %s\n  args: %v\n  database returned %d rows, Check allows %d\n  only database: %v\n  only Check:    %v",
					src, res.SQL.Text, res.SQL.Args, len(got), len(want), minus(got, want), minus(want, got))
			}
			if len(want) == 0 || len(want) == len(items) {
				t.Logf("%s: degenerate (%d of %d rows)", src, len(want), len(items))
			}
		}
	}
}

func TestObjectListSQLShape(t *testing.T) {
	sys := listSystem(t, `every c in resource.certs (c.level > resource.size)`)
	res, err := sys.Engine.Filter(bg, &FilterRequest{
		Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: "postgres",
		Table: "items", Collections: map[string]Collection{
			"resource.certs": {Table: "certs", Parent: "item_id", Key: "id", Columns: map[string]string{"level": "lvl"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"FROM certs AS el_c WHERE el_c.item_id = items.id",
		"el_c.lvl > items.size", // element column on the left, the outer row qualified
	} {
		if !strings.Contains(res.SQL.Text, want) {
			t.Errorf("%q missing from\n%s", want, res.SQL.Text)
		}
	}
	// without the queried table's name the subquery would bind to the wrong row
	_, err = sys.Engine.Filter(bg, &FilterRequest{
		Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: "postgres",
		Collections: map[string]Collection{"resource.certs": {Table: "certs", Parent: "item_id"}},
	})
	if err == nil || !strings.Contains(err.Error(), "queried table") {
		t.Errorf("a collection without a table name should be refused, got %v", err)
	}
	// identifiers are never interpolated unchecked
	_, err = sys.Engine.Filter(bg, &FilterRequest{
		Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: "sqlite", Table: "items",
		Collections: map[string]Collection{"resource.certs": {Table: "certs; DROP TABLE items", Parent: "item_id"}},
	})
	if err == nil {
		t.Error("a table name that is not an identifier should be refused")
	}
	// without a mapping an object list stays opaque (rows are re-checked)
	res, err = sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: "postgres"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Complete {
		t.Error("an unmapped object list cannot be pushed down")
	}
}

func TestMySQLMajorityUsesIntegerDivision(t *testing.T) {
	sys := listSystem(t, `majority t in resource.tags (t == "a")`)
	res, err := sys.Engine.Filter(bg, &FilterRequest{
		Subject: Subject{ID: "u"}, Action: "read", ResourceType: "item", Dialect: "mysql",
		Table: "items", Collections: listCollections,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.SQL.Text, " DIV 2") || strings.Contains(res.SQL.Text, " / 2") {
		t.Errorf("MySQL's / is not integer division; want DIV:\n%s", res.SQL.Text)
	}
}

func TestListSchemaValidatesElementFields(t *testing.T) {
	strict := strings.Replace(baseEngine, "clock 2026-12-07T14:05:00Z", "clock 2026-12-07T14:05:00Z\n  types strict", 1)
	_, err := LoadSources(map[string]string{"00-engine.bcl": strict, "s.bcl": listSchema, "p.bcl": `
policy "p" {
  actions ["read"]
  resources ["item:*"]
  rule "r" {
    kind condition
    ` + textRule(`some c in resource.certs (c.levl >= 2)`) + `
  }
  clause "go" {
    effect allow
    require {
      rules [r]
    }
  }
}`})
	if err == nil || !strings.Contains(err.Error(), "levl") {
		t.Errorf("a mistyped element field should be reported under strict types, got %v", err)
	}
}

var collectionSrcs = []string{
	// every combinator over a list of objects
	`some c in resource.certs (c.level >= 2)`,
	`every c in resource.certs (c.level >= 2)`,
	`none c in resource.certs (c.level >= 2)`,
	`one c in resource.certs (c.level >= 2)`,
	`majority c in resource.certs (c.level >= 2)`,
	`atleast 2 c in resource.certs (c.level >= 2)`,
	`atmost 1 c in resource.certs (c.level >= 2)`,
	`exactly 2 c in resource.certs (c.level >= 2)`,
	`bounded 1 2 c in resource.certs (c.level >= 2)`,
	// conjunctions and strings inside the body
	`every c in resource.certs (c.name == "iso" or c.name == "soc2")`,
	`some c in resource.certs (c.name == "iso" and c.level >= 3)`,
	`every c in resource.certs (c.name in ["iso", "soc2", "hipaa"])`,
	`some c in resource.certs (c.name starts_with "so")`,
	// times
	`every c in resource.certs (c.expires > "2026-12-07T00:00:00Z")`,
	`some c in resource.certs (c.expires > "2026-12-07T00:00:00Z" and c.level >= 3)`,
	`none c in resource.certs (c.expires < "2026-12-01T00:00:00Z")`,
	// the body reads the outer row (correlated through the queried table)
	`some c in resource.certs (c.level > resource.size)`,
	`every c in resource.certs (c.level >= resource.size)`,
	// negation uses the fail region of the quantifier
	`not (some c in resource.certs (c.level >= 3))`,
	`not (every c in resource.certs (c.level >= 2))`,
	`not (atleast 2 c in resource.certs (c.level >= 2))`,
	// lists of scalars, stored as one row per value
	`some t in resource.tags (t == "a")`,
	`every t in resource.tags (t starts_with "a")`,
	`none t in resource.tags (t == "b")`,
	`majority t in resource.tags (len(t) > 1 or t == "b")`,
	`not (some t in resource.tags (t == "a"))`,
	// two lists, and a plain column
	`some c in resource.certs (c.level >= 3) and every t in resource.tags (t != "b")`,
	`some c in resource.certs (c.level >= 3) or resource.size > 2`,
	`resource.size > 1 and not (none c in resource.certs (c.name == "soc2"))`,
}
