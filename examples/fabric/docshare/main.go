// Command docshare lists the documents each user may read, by compiling the
// policy into a WHERE clause, and checks the answer against the policy's
// single-document decision (Check) for every row.
//
//	cd examples && go run ./fabric/docshare -dir fabric/docshare
//
// The documents live in a database table (sqlite here; the sqlite3 shell must
// be installed). Lists of objects (the share entries) and of strings (the
// labels) are stored as JSON columns, which the filter reads with the
// database's own JSON functions.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/oarkflow/authz/pkg/fabric"
)

func main() {
	dir := flag.String("dir", "fabric/docshare", "the deployment directory")
	flag.Parse()
	sys, err := fabric.LoadDir(*dir)
	if err != nil {
		die(err)
	}
	ctx := context.Background()
	store := sys.Engine.Store()
	docs := store.Resources("document")
	users := store.Subjects()

	// Where the lists live in the table.
	collections := map[string]fabric.Collection{
		"resource.shares": {JSONColumn: "shares_json", Types: map[string]string{"principal": "text", "role": "text", "expires": "time"}},
		"resource.labels": {JSONColumn: "labels_json", ValueType: "text"},
	}

	db := newDB(docs)
	fmt.Printf("%d documents, %d users\n\n", len(docs), len(users))

	// 1. The query for one user, in the dialect the application uses.
	res := filter(ctx, sys, "u:alice", "postgres", collections, at("2026-12-07T10:00:00Z"))
	fmt.Println("-- what the application sends to Postgres for u:alice (complete:", res.Complete, ")")
	fmt.Printf("SELECT id, title FROM documents WHERE workspace_id = $1 AND (%s) ORDER BY updated_at DESC LIMIT 20;\n", renumber(res.SQL.Text, 1))
	fmt.Printf("-- $1 is the application's own workspace filter; $2..$%d are the policy's (%d values: the user's principals and workspaces, the clock, the literals)\n\n", len(res.SQL.Args)+1, len(res.SQL.Args))

	// 2. Every user, now: the database against Check, document by document.
	now := at("2026-12-07T10:00:00Z")
	fmt.Println("== 2026-12-07: who sees what")
	mismatches := 0
	for _, u := range users {
		got := db.allowed(ctx, sys, u.ID, collections, now)
		want := checkAll(ctx, sys, u.ID, docs, now)
		verdict := "agrees with Check"
		if strings.Join(got, ",") != strings.Join(want, ",") {
			verdict = fmt.Sprintf("MISMATCH, Check says %v", want)
			mismatches++
		}
		fmt.Printf("  %-8s %2d docs %v  (%s)\n", u.ID, len(got), got, verdict)
	}

	// 3. Time is an input: shares expire without anything being edited.
	later := at("2027-03-02T00:00:00Z")
	fmt.Println("\n== 2027-03-02: the same data, three months on")
	for _, id := range []string{"u:alice", "u:bob", "u:carol"} {
		got := db.allowed(ctx, sys, id, collections, later)
		want := checkAll(ctx, sys, id, docs, later)
		verdict := "agrees with Check"
		if strings.Join(got, ",") != strings.Join(want, ",") {
			verdict = fmt.Sprintf("MISMATCH, Check says %v", want)
			mismatches++
		}
		fmt.Printf("  %-8s %2d docs %v  (%s)\n", id, len(got), got, verdict)
	}
	if mismatches > 0 {
		os.Exit(1)
	}
}

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		die(err)
	}
	return t
}

func filter(ctx context.Context, sys *fabric.System, user, dialect string, coll map[string]fabric.Collection, now time.Time) *fabric.FilterResult {
	res, err := sys.Engine.Filter(ctx, &fabric.FilterRequest{
		Subject: fabric.Subject{ID: user}, Action: "read", ResourceType: "document",
		Dialect: dialect, Table: "documents", Collections: coll, Time: now,
		Env: map[string]any{"now": now},
	})
	if err != nil {
		die(err)
	}
	return res
}

// checkAll asks the policy about each document one at a time.
func checkAll(ctx context.Context, sys *fabric.System, user string, docs []fabric.ResourceRecord, now time.Time) []string {
	var out []string
	for _, d := range docs {
		dec, err := sys.Engine.Check(ctx, &fabric.Request{
			Subject: fabric.Subject{ID: user}, Action: "read", Time: now,
			Env:      map[string]any{"now": now},
			Resource: fabric.Resource{Type: d.Type, ID: d.ID},
		})
		if err != nil {
			die(err)
		}
		if dec.Allowed() {
			out = append(out, d.ID)
		}
	}
	sort.Strings(out)
	return out
}

// ---- the database ----------------------------------------------------------------

type database struct{ setup string }

func newDB(docs []fabric.ResourceRecord) *database {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		die(fmt.Errorf("this demo needs the sqlite3 shell on the PATH"))
	}
	var s strings.Builder
	s.WriteString("CREATE TABLE documents(id TEXT, owner TEXT, workspace TEXT, classification TEXT, legal_hold INTEGER, shares_json TEXT, labels_json TEXT);\n")
	for _, d := range docs {
		a := d.Attrs
		hold := 0
		if b, _ := a["legal_hold"].(bool); b {
			hold = 1
		}
		fmt.Fprintf(&s, "INSERT INTO documents VALUES(%s,%s,%s,%s,%d,%s,%s);\n",
			lit(d.ID), lit(a["owner"]), lit(a["workspace"]), lit(a["classification"]), hold,
			lit(toJSON(a["shares"])), lit(toJSON(a["labels"])))
	}
	return &database{setup: s.String()}
}

// toJSON writes a list attribute the way an application would store it.
func toJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		die(err)
	}
	return string(b)
}

func lit(v any) string {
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
	}
	return fmt.Sprint(v)
}

// allowed runs the compiled policy for a user and returns the document ids.
func (d *database) allowed(ctx context.Context, sys *fabric.System, user string, coll map[string]fabric.Collection, now time.Time) []string {
	res := filter(ctx, sys, user, "sqlite", coll, now)
	if !res.Complete {
		die(fmt.Errorf("the filter for %s is not complete: %s (the application would re-check rows with Check)", user, res.Note))
	}
	stmt := res.SQL.Text
	for _, a := range res.SQL.Args {
		stmt = strings.Replace(stmt, "?", lit(a), 1)
	}
	cmd := exec.Command("sqlite3", "-batch", "-noheader", ":memory:")
	cmd.Stdin = strings.NewReader(d.setup + "SELECT id FROM documents WHERE " + stmt + " ORDER BY id;\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		die(fmt.Errorf("sqlite3: %v\n%s\n%s", err, out, stmt))
	}
	return strings.Fields(string(out))
}

// renumber shifts $1.. placeholders so the policy's come after the
// application's own (here: one).
func renumber(sql string, by int) string {
	var b strings.Builder
	for i := 0; i < len(sql); i++ {
		if sql[i] == '$' {
			j := i + 1
			n := 0
			for j < len(sql) && sql[j] >= '0' && sql[j] <= '9' {
				n = n*10 + int(sql[j]-'0')
				j++
			}
			if j > i+1 {
				fmt.Fprintf(&b, "$%d", n+by)
				i = j - 1
				continue
			}
		}
		b.WriteByte(sql[i])
	}
	return b.String()
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
