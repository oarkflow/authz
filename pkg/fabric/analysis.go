package fabric

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// ---- static verification ---------------------------------------------------

// VerifyResult is the verdict for one invariant.
type VerifyResult struct {
	Policy         string
	Invariant      string
	Holds          bool
	Checked        int               // rule-outcome assignments examined
	Counterexample map[string]Status // set when Holds is false
	Effect         Effect            // the offending effect
	Note           string
	// For assume invariants: the clause that can still allow, and a model of
	// field values (and opaque rule outcomes) under which it does.
	Clause  string
	Witness []string
}

const maxAssignments = 3_000_000

// domain lists the statuses a rule can take, by kind. Every rule can fail, be
// indeterminate or pass; signal rules can also challenge and approval rules can
// also be pending.
func domain(r *Rule) []Status {
	switch r.Kind {
	case "signal":
		return []Status{StFail, StUnknown, StChallenge, StPass}
	case "approval":
		return []Status{StFail, StUnknown, StPending, StPass}
	}
	return []Status{StFail, StUnknown, StPass}
}

// Verify checks a policy's invariants by exhaustive enumeration of rule
// outcomes. The abstraction treats each rule as an independent input, so a
// reported counterexample may involve a combination the facts could never
// produce (it is then a policy smell worth reviewing), but a "holds" is a real
// guarantee: no combination of rule outcomes, whatever the facts are, violates
// the invariant. The verifier calls the same combineClauses the runtime uses.
func (e *Engine) Verify(p *Policy) []VerifyResult {
	var out []VerifyResult
	ind := e.Config().OnIndeterminate != "ignore"
	for _, inv := range p.Invariants {
		if inv.Assume != nil {
			out = append(out, e.verifyAssume(p, inv))
			continue
		}
		out = append(out, verifyInvariant(p, inv, ind))
	}
	return out
}

func verifyInvariant(p *Policy, inv Invariant, ind bool) VerifyResult {
	res := VerifyResult{Policy: p.ID, Invariant: inv.ID, Holds: true}
	var free []*Rule
	total := 1
	for _, r := range p.Rules {
		if _, pinned := inv.Given[r.Name]; pinned {
			continue
		}
		free = append(free, r)
		total *= len(domain(r))
		if total > maxAssignments {
			res.Holds = false
			res.Note = fmt.Sprintf("too many free rules (%d); pin more rules with `given`", len(free))
			return res
		}
	}
	assign := map[string]Status{}
	for k, v := range inv.Given {
		assign[k] = v
	}
	leaf := func(n string) Status { return assign[n] }
	var rec func(i int) bool
	rec = func(i int) bool {
		if i == len(free) {
			res.Checked++
			outs := make([]clauseOutcome, len(p.Clauses))
			for j, c := range p.Clauses {
				outs[j] = clauseOutcome{c, c.Require.status(leaf)}
			}
			eff, _, _ := combineClauses(p, outs, ind)
			bad := inv.Always != nil && eff != *inv.Always
			for _, n := range inv.Never {
				if eff == n {
					bad = true
				}
			}
			if bad {
				res.Holds, res.Effect = false, eff
				res.Counterexample = map[string]Status{}
				for k, v := range assign {
					res.Counterexample[k] = v
				}
				return false
			}
			return true
		}
		r := free[i]
		for _, st := range domain(r) {
			assign[r.Name] = st
			if !rec(i + 1) {
				return false
			}
		}
		delete(assign, r.Name)
		return true
	}
	rec(0)
	if res.Holds {
		res.Note = fmt.Sprintf("holds for all %d rule-outcome combinations", res.Checked)
	}
	return res
}

// ---- lint ------------------------------------------------------------------

// Finding is one lint result.
type Finding struct {
	Severity string // info, warn
	Policy   string
	Code     string
	Message  string
}

// Lint reviews a policy for smells that are legal but suspicious.
func Lint(p *Policy) []Finding {
	var out []Finding
	add := func(sev, code, format string, args ...any) {
		out = append(out, Finding{Severity: sev, Policy: p.ID, Code: code, Message: fmt.Sprintf(format, args...)})
	}
	used := map[string]bool{}
	hasAllow, hasDeny := false, false
	for _, c := range p.Clauses {
		for _, n := range RulesIn(c.Require) {
			used[n] = true
		}
		if c.Effect == "allow" {
			hasAllow = true
		} else {
			hasDeny = true
		}
	}
	for _, r := range p.Rules {
		if !used[r.Name] {
			add("warn", "unused-rule", "rule %q is not used by any clause", r.Name)
		}
		if r.Kind == "signal" && r.Fresh == 0 {
			add("warn", "unbounded-freshness", "signal rule %q has no `fresh` bound, so an old reading is trusted", r.Name)
		}
	}
	if hasAllow && !hasDeny {
		add("info", "no-prohibition", "no deny clause: consider a hard-stop for suspended or blocked principals")
	}
	if hasAllow && p.Lease.TTL == 0 && len(p.Lease.RevokeOn) == 0 {
		add("info", "no-lease", "allow decisions carry only the engine's default lease and no revocation triggers")
	}
	if hasAllow && len(p.AlwaysObl) == 0 {
		add("info", "no-obligations", "allow decisions carry no always-obligations (audit, watermark)")
	}
	if hasAllow && globAny(p.Actions, "anything") && globAny(p.Resources, "anything:else") {
		add("warn", "broad-scope", "policy applies to every action and resource")
	}
	if p.Combine == FirstApplicable {
		seen := map[string]string{}
		for _, c := range p.Clauses {
			if prev, ok := seen[c.RequireSrc]; ok {
				add("warn", "shadowed-clause", "clause %q repeats the expression of earlier clause %q and can never decide", c.ID, prev)
			} else {
				seen[c.RequireSrc] = c.ID
			}
		}
	}
	out = append(out, lintConditions(p)...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity // warn before info
		}
		return out[i].Code < out[j].Code
	})
	return out
}

// LintAll lints every installed policy and adds what the engine noticed while
// loading (such as conditions reading fields their schema does not declare).
func (e *Engine) LintAll() []Finding {
	out := e.Warnings()
	for _, p := range e.Policies() {
		out = append(out, Lint(p)...)
	}
	return out
}

// ---- differential testing --------------------------------------------------

// DiffEntry compares one request under two policy sets.
type DiffEntry struct {
	Request   string
	Old, New  Effect
	OldClause string
	NewClause string
	Changed   bool
	Direction string // widened, narrowed or same
}

// DiffReport is the outcome of Compare.
type DiffReport struct {
	Entries  []DiffEntry
	Changed  int
	Widened  int
	Narrowed int
}

// Compare runs the same requests through two engines (typically the deployed
// bundle and a candidate) and reports every request whose effect changed. A
// widened result (a deny that became an allow, say) is the risky direction.
func Compare(ctx context.Context, oldE, newE *Engine, reqs []*Request) (*DiffReport, error) {
	rep := &DiffReport{}
	for _, r := range reqs {
		a, err := oldE.Check(ctx, r)
		if err != nil {
			return nil, fmt.Errorf("old: %s: %w", r.Name, err)
		}
		b, err := newE.Check(ctx, r)
		if err != nil {
			return nil, fmt.Errorf("new: %s: %w", r.Name, err)
		}
		en := DiffEntry{Request: r.Name, Old: a.Effect, New: b.Effect, OldClause: a.Clause, NewClause: b.Clause, Direction: "same"}
		if a.Effect != b.Effect || a.Clause != b.Clause {
			en.Changed = true
			rep.Changed++
			switch {
			case b.Effect > a.Effect:
				en.Direction = "widened"
				rep.Widened++
			case b.Effect < a.Effect:
				en.Direction = "narrowed"
				rep.Narrowed++
			default:
				en.Direction = "rerouted"
			}
		}
		rep.Entries = append(rep.Entries, en)
	}
	return rep, nil
}

func joinNames(ss []string) string { return strings.Join(ss, ", ") }
