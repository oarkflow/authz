// Command expenses is a small approval service: for every pending expense it
// asks the policy, per approver, and prints the worklist an approver would see,
// with the reason and the way forward for each refusal.
//
//	cd examples && go run ./fabric/expenses -dir fabric/expenses
//
// It also shows WhoCan, the reverse question ("who may approve this?"), and
// proves the promises finance cares about with the verifier, the same call the
// CI gate in ../expenses-draft makes.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"

	"github.com/oarkflow/authz/pkg/fabric"
)

func main() {
	dir := flag.String("dir", "fabric/expenses", "the deployment directory")
	flag.Parse()
	sys, err := fabric.LoadDir(*dir)
	if err != nil {
		die(err)
	}
	ctx := context.Background()
	store := sys.Engine.Store()

	var approvers []fabric.SubjectRecord
	for _, s := range store.Subjects() {
		if len(s.Roles) > 0 && s.Roles[0] != "employee" {
			approvers = append(approvers, s)
		}
	}
	expenses := store.Resources("expense")

	// 1. Each approver's worklist: what they may approve, and why not the rest.
	for _, a := range approvers {
		fmt.Printf("== %s (%v, limit %v)\n", a.ID, a.Roles, a.Attrs["approval_limit"])
		for _, e := range expenses {
			d, err := sys.Engine.Check(ctx, &fabric.Request{
				Subject:  fabric.Subject{ID: a.ID},
				Action:   "approve",
				Resource: fabric.Resource{Type: e.Type, ID: e.ID},
			})
			if err != nil {
				die(err)
			}
			line := fmt.Sprintf("  expense %-5s %8v %-9v", e.ID, e.Attrs["amount"], e.Attrs["category"])
			if d.Allowed() {
				fmt.Printf("%s approve%s\n", line, notify(d))
				continue
			}
			fmt.Printf("%s %s\n", line, short(d))
		}
	}

	// 2. The reverse question, for one expense.
	fmt.Println("\n== who may approve expense 1010 (18000 with a purchase order)?")
	cands, err := sys.Engine.WhoCan(ctx, &fabric.Request{
		Action:   "approve",
		Resource: fabric.Resource{Type: "expense", ID: "1010"},
	})
	if err != nil {
		die(err)
	}
	var who []string
	for _, c := range cands {
		if c.Effect == fabric.Allow {
			who = append(who, c.Subject)
		}
	}
	sort.Strings(who)
	fmt.Println("  ", who)

	// 3. The promises, proved for every possible expense.
	fmt.Println("\n== promises (fabric verify)")
	failed := 0
	for _, p := range sys.Engine.Policies() {
		for _, r := range sys.Engine.Verify(p) {
			status := "proved"
			if !r.Holds {
				status = "BROKEN: " + r.Note
				failed++
			}
			fmt.Printf("  %-40s %s\n", r.Invariant, status)
		}
	}
	if failed > 0 {
		os.Exit(1)
	}
}

func notify(d *fabric.Decision) string {
	if d.HasObligation("notify_finance") {
		return " (finance is notified)"
	}
	return ""
}

// short is the one-line refusal an approver sees.
func short(d *fabric.Decision) string {
	if d.Clause == "no-self-approval" {
		return "refused: your own expense"
	}
	for _, c := range d.Counter {
		for _, n := range c.Needs {
			return "refused: " + n.Rule + " (" + n.Hint + ")"
		}
	}
	return "refused"
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
