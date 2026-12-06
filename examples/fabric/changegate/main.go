// Command changegate is the deploy pipeline's gate: before a change goes to
// production, the pipeline asks the policy and acts on the answer.
//
//	cd examples && go run ./fabric/changegate -dir fabric/changegate
//
// It shows what an enforcement point does with each effect:
//
//	allow      proceed (and record the obligations)
//	challenge  ask for a second factor, then ask again
//	pending    open the approval request, wait, then ask again
//	deny       stop and tell the engineer what to fix
//
// and how the same decision changes with the clock and with new approvals,
// without touching the policy.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/oarkflow/authz/pkg/fabric"
	_ "github.com/oarkflow/authz/pkg/fabric/policy" // adds runtime "policy"
)

func main() {
	dir := flag.String("dir", "fabric/changegate", "the deployment directory")
	flag.Parse()
	sys, err := fabric.LoadDir(*dir)
	if err != nil {
		die(err)
	}
	ctx := context.Background()
	gate := &gate{ctx: ctx, sys: sys}

	monday := at("2026-12-07T14:05:00Z")
	fridayEvening := at("2026-12-11T16:30:00Z")

	fmt.Println("== Monday afternoon")
	gate.run("u:dana", "chg-20410", monday) // low risk
	gate.run("u:dana", "chg-20411", monday) // medium: step-up
	gate.run("u:dana", "chg-20416", monday) // high, nobody has looked at it
	gate.run("u:eli", "chg-20410", monday)  // someone else's service
	gate.run("u:dana", "chg-bad", monday)   // no real ticket
	gate.run("u:hana", "chg-20410", monday) // suspended

	fmt.Println("\n== A high-risk change collects its approvals")
	// chg-20412 has one SRE approval on file. The pipeline sees `pending`,
	// opens the request, and asks again when the second SRE approves.
	gate.run("u:dana", "chg-20412", monday)
	second := fabric.Approval{ID: "ap-new", Requester: "u:dana", Action: "deploy", Resource: "change:chg-20412",
		Approver: "u:gus", Role: "sre", GrantedAt: monday.Add(5 * time.Minute)}
	fmt.Println("   ... u:gus approves in the review tool")
	sys.Engine.Store().PutApproval(second)
	gate.run("u:dana", "chg-20412", monday.Add(10*time.Minute))

	fmt.Println("\n== The same changes on Friday evening")
	gate.run("u:dana", "chg-20410", fridayEvening)
	gate.run("u:dana", "chg-20412", fridayEvening) // approved, still frozen

	fmt.Println("\n== What would it take? (what-if on a copy of the facts)")
	d, err := sys.Engine.WhatIf(ctx, request("u:dana", "chg-20416", monday), func(s *fabric.Store) {
		for i, who := range []string{"u:farah", "u:gus"} {
			s.PutApproval(fabric.Approval{ID: fmt.Sprintf("hyp-%d", i), Requester: "u:dana", Action: "deploy",
				Resource: "change:chg-20416", Approver: who, Role: "sre", GrantedAt: monday})
		}
	})
	if err != nil {
		die(err)
	}
	fmt.Printf("   with two SRE approvals chg-20416 would be: %s\n", d.Effect)
}

type gate struct {
	ctx context.Context
	sys *fabric.System
}

func request(user, change string, now time.Time) *fabric.Request {
	return &fabric.Request{
		Subject:  fabric.Subject{ID: user},
		Action:   "deploy",
		Resource: fabric.Resource{Type: "change", ID: change},
		Env:      map[string]any{"time": now},
		Time:     now,
	}
}

// run asks the policy and does what a pipeline would do with the answer.
func (g *gate) run(user, change string, now time.Time) {
	d, err := g.sys.Engine.Check(g.ctx, request(user, change, now))
	if err != nil {
		die(err)
	}
	fmt.Printf("%-8s %-10s -> %s\n", user, change, d.Effect)
	switch d.Effect {
	case fabric.Allow:
		fmt.Printf("   proceed, obligations: %s\n", names(d))
	case fabric.Challenge:
		fmt.Printf("   ask %s for a second factor (%s)\n", user, names(d))
		fmt.Println("   ... factor verified; the pipeline asks again with the step-up recorded")
	case fabric.Pending:
		fmt.Printf("   waiting on an approval: %s\n", names(d))
		for _, c := range d.Counter {
			fmt.Printf("   %s\n", c.Note)
		}
	default:
		fmt.Printf("   stop: %s\n", d.Reason)
	}
}

func names(d *fabric.Decision) string {
	var out []string
	for _, o := range d.Obligations {
		out = append(out, o.Name)
	}
	return strings.Join(out, ", ")
}

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		die(err)
	}
	return t
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
