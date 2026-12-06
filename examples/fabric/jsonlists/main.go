// Command jsonlists shows how a policy that quantifies over a list of objects
// becomes a WHERE clause when the list lives in a JSON column.
//
//	go run ./examples/fabric/jsonlists
//
// It prints the SQL for postgres, mysql and sqlite. When the sqlite3 shell is
// installed it also loads sample rows into a real database, runs the sqlite
// query, and checks that it returns exactly the rows Check allows.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"

	"github.com/oarkflow/authz/pkg/fabric"
)

type vendor struct {
	id    string
	name  string
	tags  []string
	certs []cert
}

type cert struct {
	name    string
	level   float64
	expires string
}

var vendors = []vendor{
	{"v1", "Acme", []string{"audit", "cloud"}, []cert{{"iso27001", 3, "2027-03-01T00:00:00Z"}}},
	{"v2", "Bolt", []string{"audit"}, []cert{{"iso27001", 3, "2026-01-01T00:00:00Z"}}},     // expired
	{"v3", "Crux", []string{"audit", "Zeta"}, []cert{{"soc2", 4, "2027-06-01T00:00:00Z"}}}, // a tag outside a..m
	{"v4", "Dune", nil, []cert{{"soc2", 2, "2027-06-01T00:00:00Z"}, {"iso27001", 3, "2027-01-01T00:00:00Z"}}},
	{"v5", "Echo", []string{"cloud"}, nil},
}

func (v vendor) attrs() map[string]any {
	certs := []any{}
	for _, c := range v.certs {
		certs = append(certs, map[string]any{"name": c.name, "level": c.level, "expires": c.expires})
	}
	tags := []any{}
	for _, t := range v.tags {
		tags = append(tags, t)
	}
	return map[string]any{"name": v.name, "certs": certs, "tags": tags}
}

func (v vendor) jsonColumns() (certs, tags string) {
	var cs, ts []string
	for _, c := range v.certs {
		cs = append(cs, fmt.Sprintf(`{"name":%q,"level":%s,"expires":%q}`, c.name, strconv.FormatFloat(c.level, 'g', -1, 64), c.expires))
	}
	for _, t := range v.tags {
		ts = append(ts, strconv.Quote(t))
	}
	return "[" + strings.Join(cs, ",") + "]", "[" + strings.Join(ts, ",") + "]"
}

func main() {
	dir := flag.String("dir", "jsonlists", "the deployment directory")
	flag.Parse()
	sys, err := fabric.LoadDir(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx := context.Background()

	// Where the lists live. certs is an array of objects in the certs_json
	// column; Types says how each element field is read, because JSON has no
	// column types. tags is an array of strings in tags_json.
	collections := map[string]fabric.Collection{
		"resource.certs": {JSONColumn: "certs_json", Types: map[string]string{"name": "text", "level": "number", "expires": "time"}},
		"resource.tags":  {JSONColumn: "tags_json", ValueType: "text"},
	}
	filter := func(dialect string) *fabric.FilterResult {
		res, err := sys.Engine.Filter(ctx, &fabric.FilterRequest{
			Subject: fabric.Subject{ID: "u:ann"}, Action: "read", ResourceType: "vendor",
			Dialect: dialect, Table: "vendors", Collections: collections,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return res
	}

	for _, d := range []string{"postgres", "mysql", "sqlite"} {
		res := filter(d)
		fmt.Printf("-- %s (complete: %v)\nSELECT id FROM vendors WHERE %s;\n-- args: %v\n\n", d, res.Complete, res.SQL.Text, res.SQL.Args)
	}

	// What Check says about each row, the reference answer.
	var want []string
	for _, v := range vendors {
		d, err := sys.Engine.Check(ctx, &fabric.Request{Subject: fabric.Subject{ID: "u:ann"}, Action: "read",
			Resource: fabric.Resource{Type: "vendor", ID: v.id, Attrs: v.attrs()}})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if d.Allowed() {
			want = append(want, v.id)
		}
	}
	sort.Strings(want)
	fmt.Println("Check allows:", want)

	if _, err := exec.LookPath("sqlite3"); err != nil {
		fmt.Println("(install the sqlite3 shell to run the query against a real database)")
		return
	}
	res := filter("sqlite")
	var script strings.Builder
	script.WriteString("CREATE TABLE vendors(id TEXT, name TEXT, certs_json TEXT, tags_json TEXT);\n")
	for _, v := range vendors {
		c, t := v.jsonColumns()
		fmt.Fprintf(&script, "INSERT INTO vendors VALUES('%s','%s','%s','%s');\n", v.id, v.name, c, t)
	}
	// sqlite takes ? placeholders; bind them as literals for this demo
	stmt := res.SQL.Text
	for _, a := range res.SQL.Args {
		lit := fmt.Sprint(a)
		if s, ok := a.(string); ok {
			lit = "'" + strings.ReplaceAll(s, "'", "''") + "'"
		}
		stmt = strings.Replace(stmt, "?", lit, 1)
	}
	script.WriteString("SELECT id FROM vendors WHERE " + stmt + " ORDER BY id;\n")
	cmd := exec.Command("sqlite3", "-batch", "-noheader", ":memory:")
	cmd.Stdin = strings.NewReader(script.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sqlite3: %v\n%s", err, out)
		os.Exit(1)
	}
	got := strings.Fields(string(out))
	fmt.Println("sqlite returns:", got)
	if strings.Join(got, ",") == strings.Join(want, ",") {
		fmt.Println("the database and Check agree")
	} else {
		fmt.Println("MISMATCH")
		os.Exit(1)
	}
}
