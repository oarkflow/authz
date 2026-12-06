// Command expenses-draft is the CI gate for a policy change. It loads the
// deployed policy and the candidate and refuses the candidate when
//
//   - a promise (invariant) that holds today no longer holds, or
//
//   - replaying the known scenarios through both shows a request that used to
//     be refused and is now allowed (a "widened" decision).
//
//     cd examples
//     go run ./fabric/expenses-draft -old fabric/expenses -new fabric/expenses-draft
//
// The exit status is 1 when the candidate is refused, so the command drops into
// any CI pipeline. Run against itself (-new fabric/expenses) it passes.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/oarkflow/authz/pkg/fabric"
)

func main() {
	oldDir := flag.String("old", "fabric/expenses", "the deployed policy")
	newDir := flag.String("new", "fabric/expenses-draft", "the candidate")
	flag.Parse()

	oldSys, err := fabric.LoadDir(*oldDir)
	if err != nil {
		die(err)
	}
	newSys, err := fabric.LoadDir(*newDir)
	if err != nil {
		die(err)
	}
	ctx := context.Background()
	refused := false

	// 1. Promises: proved over every possible fact, not sampled.
	fmt.Printf("== promises in %s\n", *newDir)
	before := map[string]bool{}
	for _, p := range oldSys.Engine.Policies() {
		for _, r := range oldSys.Engine.Verify(p) {
			before[r.Policy+"/"+r.Invariant] = r.Holds
		}
	}
	for _, p := range newSys.Engine.Policies() {
		for _, r := range newSys.Engine.Verify(p) {
			key := r.Policy + "/" + r.Invariant
			switch {
			case r.Holds:
				fmt.Printf("  ok      %s\n", r.Invariant)
			case before[key]:
				fmt.Printf("  BROKEN  %s: %s\n", r.Invariant, r.Note)
				for _, w := range r.Witness {
					fmt.Printf("            e.g. %s\n", w)
				}
				refused = true
			default:
				fmt.Printf("  failing %s (it already failed before this change)\n", r.Invariant)
			}
		}
	}

	// 2. Behaviour: the deployed scenarios, replayed through both.
	fmt.Printf("\n== behaviour: %s against %s\n", *oldDir, *newDir)
	scs, err := oldSys.Scenarios()
	if err != nil {
		die(err)
	}
	var reqs []*fabric.Request
	for _, sc := range scs {
		if sc.Request != nil {
			reqs = append(reqs, sc.Request)
		}
	}
	rep, err := fabric.Compare(ctx, oldSys.Engine, newSys.Engine, reqs)
	if err != nil {
		die(err)
	}
	fmt.Printf("  %d requests replayed: %d changed, %d widened, %d narrowed\n", len(reqs), rep.Changed, rep.Widened, rep.Narrowed)
	for _, e := range rep.Entries {
		if e.Direction == "widened" {
			fmt.Printf("  WIDENED %q: %s -> %s\n", e.Request, e.Old, e.New)
			refused = true
		}
	}

	if refused {
		fmt.Println("\nrefused: this change weakens the policy.")
		os.Exit(1)
	}
	fmt.Println("\naccepted.")
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
