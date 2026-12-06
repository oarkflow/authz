package fabric

import (
	"fmt"
	"sort"
	"strings"
)

// Everything below renders results as BCL. The output is itself a valid BCL
// document, so it can be stored, diffed, reloaded and queried with the same
// tooling as the policies.

// RenderOptions tunes how much of a decision is printed.
type RenderOptions struct {
	// Proof is "full" (default), "compact" (only the rules that were actually
	// evaluated, flattened under their clause) or "none".
	Proof string
}

// RenderDecision renders a decision contract with the full proof.
func RenderDecision(d *Decision) string { return RenderDecisionWith(d, RenderOptions{}) }

// RenderDecisionWith renders a decision contract.
func RenderDecisionWith(d *Decision, opts RenderOptions) string {
	w := &writer{}
	w.open("decision", d.ID)
	w.attr("time", d.Time)
	w.attr("effect", ident(d.Effect.String()))
	w.attr("allowed", d.Allowed())
	w.attrIf("policy", d.Policy)
	w.attrIf("clause", d.Clause)
	w.attr("reason", d.Reason)
	w.attr("token", d.Token)
	w.attr("revision", d.Revision)

	w.open("request", "")
	w.attrIf("name", d.Request.Name)
	w.attrIf("tenant", d.Request.Tenant)
	w.attr("subject", d.Request.Subject.ID)
	w.attr("action", d.Request.Action)
	w.attr("resource", d.Request.Resource.Key())
	w.close()

	if len(d.Obligations) > 0 {
		w.open("obligations", "")
		for _, o := range d.Obligations {
			w.open("obligation", o.Name)
			w.attr("type", o.Type)
			w.attr("origin", o.Origin)
			if len(o.Params) > 0 {
				w.mapBody(o.Params)
			}
			w.close()
		}
		w.close()
	}

	if len(d.Considered) > 0 {
		w.open("considered", "")
		for _, c := range d.Considered {
			w.open("policy", c.Policy)
			w.attrIf("version", c.Version)
			w.attr("effect", ident(c.Effect.String()))
			w.attr("explicit", c.Explicit)
			w.attrIf("clause", c.Clause)
			w.attr("reason", c.Reason)
			w.close()
		}
		w.close()
	}

	if d.Proof != nil && opts.Proof != "none" {
		w.open("proof", "")
		if opts.Proof == "compact" {
			writeCompactProof(w, d.Proof)
		} else {
			writeProof(w, d.Proof)
		}
		w.close()
	}

	if len(d.Counter) > 0 {
		w.open("counterfactuals", "")
		for i, c := range d.Counter {
			w.open("alternative", fmt.Sprint(i+1))
			w.attr("policy", c.Policy)
			w.attr("clause", c.Clause)
			w.attr("blocked", c.Blocked)
			w.attr("note", c.Note)
			if len(c.Needs) > 0 {
				w.open("needs", "")
				for _, n := range c.Needs {
					w.open("need", n.Rule)
					w.attr("status", n.Status)
					w.attr("hint", n.Hint)
					w.close()
				}
				w.close()
			}
			w.close()
		}
		w.close()
	}

	if d.Lease != nil {
		writeLease(w, d.Lease)
	}
	w.close()
	return w.String()
}

func writeProof(w *writer, n *ProofNode) {
	w.open("node", n.Name)
	w.attr("kind", n.Kind)
	if n.Skipped {
		w.attr("status", ident("skipped"))
	} else {
		w.attr("status", n.Status)
	}
	w.attrIf("detail", n.Detail)
	w.attrIf("hint", n.Hint)
	if len(n.Facts) > 0 {
		w.open("facts", "")
		for _, f := range n.Facts {
			w.open("fact", f.Path+"["+f.Key+"]")
			w.attrIf("source", f.Source)
			w.attr("rev", f.Rev)
			w.attr("age", f.Age)
			w.attr("confidence", f.Confidence)
			w.close()
		}
		w.close()
	}
	for _, c := range n.Children {
		writeProof(w, c)
	}
	w.close()
}

// writeCompactProof flattens a proof to policy > clause > rules, dropping
// short-circuited rules and the algebra nodes between them.
func writeCompactProof(w *writer, n *ProofNode) {
	switch n.Kind {
	case "rule":
		if n.Skipped {
			return
		}
		w.open("rule", n.Name)
		w.attr("status", n.Status)
		w.attrIf("detail", n.Detail)
		for _, f := range n.Facts {
			w.attr("fact", fmt.Sprintf("%s[%s] rev %d age %s", f.Path, f.Key, f.Rev, f.Age))
		}
		w.close()
		return
	case "policy", "clause", "decision":
		w.open(n.Kind, n.Name)
		w.attr("status", n.Status)
		w.attrIf("detail", n.Detail)
		for _, c := range n.Children {
			writeCompactProof(w, c)
		}
		w.close()
		return
	}
	for _, c := range n.Children { // and / or / not / atleast: look through
		writeCompactProof(w, c)
	}
}

func writeLease(w *writer, l *Lease) {
	w.open("lease", l.ID)
	w.attr("subject", l.Subject)
	w.attr("action", l.Action)
	w.attr("resource", l.Resource)
	w.attrIf("policy", l.Policy)
	w.attrIf("clause", l.Clause)
	w.attr("issued", l.IssuedAt)
	w.attr("expires", l.ExpiresAt)
	w.attrIf("revoke_on", l.RevokeOn)
	w.attrIf("entities", l.Entities)
	w.attr("token", l.Token)
	if l.Revoked {
		w.attr("revoked", true)
		w.attr("revoked_reason", l.RevokedReason)
	}
	w.close()
}

// RenderLease renders a lease.
func RenderLease(l Lease) string {
	w := &writer{}
	writeLease(w, &l)
	return w.String()
}

// RenderFilter renders a partially evaluated policy.
func RenderFilter(fr *FilterResult) string {
	w := &writer{}
	w.open("filter", "")
	w.attr("complete", fr.Complete)
	w.attr("exact", fr.SQL.Exact)
	w.attrIf("policies", fr.Policies)
	w.attr("predicate", fr.Pred.String())
	w.attr("sql", fr.SQL.Text)
	args := make([]any, len(fr.SQL.Args))
	copy(args, fr.SQL.Args)
	if len(args) > 0 {
		w.attr("args", args)
	}
	w.attrIf("note", fr.Note)
	w.close()
	return w.String()
}

// RenderEnforcement renders what the enforcement point did.
func RenderEnforcement(enf *Enforcement) string {
	w := &writer{}
	w.open("enforcement", "")
	w.attr("allowed", enf.Allowed)
	w.attr("reason", enf.Reason)
	w.attrIf("discharged", enf.Discharged)
	w.attrIf("notes", enf.Notes)
	if enf.Record != nil {
		w.mapBlock("record", enf.Record)
	}
	w.close()
	return w.String()
}

// RenderWhoCan renders a reverse query result.
func RenderWhoCan(c []Candidate) string {
	w := &writer{}
	w.open("who_can", "")
	for _, x := range c {
		w.open("subject", x.Subject)
		w.attr("effect", ident(x.Effect.String()))
		w.attrIf("clause", x.Clause)
		w.close()
	}
	w.close()
	return w.String()
}

// RenderReport renders scenario results.
func RenderReport(rs []ScenarioResult) string {
	w := &writer{}
	passed := 0
	for _, r := range rs {
		if r.Passed {
			passed++
		}
	}
	w.open("report", "")
	w.attr("total", len(rs))
	w.attr("passed", passed)
	w.attr("failed", len(rs)-passed)
	for _, r := range rs {
		w.open("scenario", r.Name)
		w.attr("passed", r.Passed)
		switch {
		case r.Decision != nil:
			w.attr("effect", ident(r.Decision.Effect.String()))
			w.attrIf("clause", r.Decision.Clause)
			w.attr("reason", r.Decision.Reason)
			if names := r.Decision.ObligationNames(); len(names) > 0 {
				w.attr("obligations", names)
			}
		case r.Filter != nil:
			w.attr("complete", r.Filter.Complete)
			w.attr("sql", r.Filter.SQL.Text)
		case r.WhoCan != nil:
			var ids []string
			for _, c := range r.WhoCan {
				ids = append(ids, c.Subject)
			}
			w.attr("subjects", ids)
		}
		w.attrIf("failures", r.Failures)
		w.close()
	}
	w.close()
	return w.String()
}

// RenderLint renders lint findings.
func RenderLint(fs []Finding) string {
	w := &writer{}
	w.open("lint", "")
	w.attr("findings", len(fs))
	for i, f := range fs {
		w.open("finding", fmt.Sprint(i+1))
		w.attr("severity", ident(f.Severity))
		w.attr("policy", f.Policy)
		w.attr("code", f.Code)
		w.attr("message", f.Message)
		w.close()
	}
	w.close()
	return w.String()
}

// RenderVerify renders static verification results.
func RenderVerify(rs []VerifyResult) string {
	w := &writer{}
	w.open("verification", "")
	for _, r := range rs {
		w.open("invariant", r.Policy+"/"+r.Invariant)
		w.attr("holds", r.Holds)
		w.attr("checked", r.Checked)
		w.attrIf("note", r.Note)
		w.attrIf("clause", r.Clause)
		w.attrIf("witness", r.Witness)
		if !r.Holds && r.Counterexample != nil {
			w.attr("violating_effect", ident(r.Effect.String()))
			w.open("counterexample", "")
			names := make([]string, 0, len(r.Counterexample))
			for n := range r.Counterexample {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				w.attr(n, r.Counterexample[n])
			}
			w.close()
		}
		w.close()
	}
	w.close()
	return w.String()
}

// RenderDiff renders a differential report.
func RenderDiff(r *DiffReport) string {
	w := &writer{}
	w.open("diff", "")
	w.attr("requests", len(r.Entries))
	w.attr("changed", r.Changed)
	w.attr("widened", r.Widened)
	w.attr("narrowed", r.Narrowed)
	for _, e := range r.Entries {
		w.open("request", e.Request)
		w.attr("direction", ident(e.Direction))
		w.attr("old", ident(e.Old.String()))
		w.attr("new", ident(e.New.String()))
		w.attrIf("old_clause", e.OldClause)
		w.attrIf("new_clause", e.NewClause)
		w.close()
	}
	w.close()
	return w.String()
}

// RenderPolicySummary renders a one-screen overview of loaded policies.
func RenderPolicySummary(e *Engine) string {
	w := &writer{}
	w.open("policies", "")
	for _, p := range e.Policies() {
		w.open("policy", p.ID)
		w.attrIf("version", p.Version)
		w.attr("tenant", p.Tenant)
		w.attr("priority", p.Priority)
		w.attr("combine", ident(string(p.Combine)))
		w.attr("rules", len(p.Rules))
		w.attr("clauses", len(p.Clauses))
		kinds := map[string]bool{}
		for _, r := range p.Rules {
			kinds[r.Kind] = true
		}
		w.attr("kinds", sortedKeys(kinds))
		w.close()
	}
	w.close()
	return strings.TrimRight(w.String(), "\n") + "\n"
}

// RenderParams renders the inputs a deployment accepts.
func RenderParams(ps []ParamInfo) string {
	w := &writer{}
	w.open("params", "")
	for _, p := range ps {
		w.open("param", p.Name)
		w.attr("type", ident(orDefault(p.Type, "string")))
		w.attr("required", p.Required)
		if p.HasDefault {
			w.attr("default", p.Default)
		}
		w.attrIf("description", p.Description)
		w.attr("file", p.File)
		w.close()
	}
	w.close()
	return w.String()
}
