package fabric

import (
	"fmt"
	"sort"
	"strings"
)

// counterfactuals answers "what would turn this into an allow?" for a decision
// that is not one. For each applicable policy it evaluates every rule of each
// allow clause (not just the ones the lazy pass reached) and searches for the
// smallest sets of rules whose change would make the clause pass.
func (e *Engine) counterfactuals(evals []*polEval, eff Effect) []Counterfactual {
	max := e.Config().MaxCounterfactuals
	var out []Counterfactual
	seen := map[string]bool{}
	for _, pe := range evals {
		if pe.effect == Deny && pe.winner != nil && pe.winner.Effect == "deny" {
			res := pe.results[pe.winner.ID]
			why := passingRules(res.Node)
			out = append(out, Counterfactual{
				Policy: pe.p.ID, Clause: pe.winner.ID, Blocked: true,
				Note: fmt.Sprintf("denied outright by clause %q (%s); this is a prohibition, not a missing grant", pe.winner.ID, strings.Join(why, ", ")),
			})
			continue
		}
		for _, c := range pe.p.Clauses {
			if c.Effect != "allow" {
				continue
			}
			res := evalAlg(c.Require, pe.outcome, false) // full pass; rule results are memoized
			if res.Status == StPass {
				continue
			}
			for _, flips := range minimalFlips(c.Require, res.Leaves, 3) {
				var needs []Need
				var hints []string
				for _, name := range flips {
					o := pe.outcome(name)
					hint := o.Hint
					if o.Status == StPass {
						hint = fmt.Sprintf("%s must not hold (%s)", name, o.Detail)
					} else if hint == "" {
						hint = fmt.Sprintf("rule %s must pass (%s)", name, o.Detail)
					}
					needs = append(needs, Need{Rule: name, Status: o.Status, Hint: hint})
					hints = append(hints, hint)
				}
				key := pe.p.ID + "/" + c.ID + "/" + strings.Join(flips, ",")
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, Counterfactual{
					Policy: pe.p.ID, Clause: c.ID, Needs: needs,
					Note: fmt.Sprintf("clause %q would grant access if: %s", c.ID, strings.Join(hints, "; ")),
				})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Blocked != out[j].Blocked {
			return out[i].Blocked
		}
		return len(out[i].Needs) < len(out[j].Needs)
	})
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// passingRules lists the rule nodes that passed in a proof (the causes of a
// deny clause firing).
func passingRules(n *ProofNode) []string {
	var out []string
	var walk func(*ProofNode)
	walk = func(n *ProofNode) {
		if n == nil || n.Skipped {
			return
		}
		if n.Kind == "rule" && n.Status == StPass {
			out = append(out, n.Name)
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(n)
	return out
}

// minimalFlips finds the smallest sets of rules whose outcome would have to
// change for the expression to pass. A rule that currently fails is flipped to
// Pass; a rule that currently passes is flipped to Fail (it matters only under
// "not"). Sets larger than maxSize are not searched.
func minimalFlips(a Alg, leaves map[string]Status, maxSize int) [][]string {
	names := make([]string, 0, len(leaves))
	for n := range leaves {
		names = append(names, n)
	}
	sort.Strings(names)
	passes := func(flip map[string]bool) bool {
		return a.status(func(n string) Status {
			s := leaves[n]
			if flip[n] {
				if s == StPass {
					return StFail
				}
				return StPass
			}
			return s
		}) == StPass
	}
	var found [][]string
	isSuperset := func(set []string) bool {
		for _, f := range found {
			all := true
			for _, x := range f {
				ok := false
				for _, y := range set {
					if x == y {
						ok = true
					}
				}
				if !ok {
					all = false
					break
				}
			}
			if all {
				return true
			}
		}
		return false
	}
	var rec func(start, size int, cur []string)
	rec = func(start, size int, cur []string) {
		if len(cur) == size {
			if isSuperset(cur) {
				return
			}
			flip := map[string]bool{}
			for _, n := range cur {
				flip[n] = true
			}
			if passes(flip) {
				found = append(found, append([]string(nil), cur...))
			}
			return
		}
		for i := start; i < len(names); i++ {
			rec(i+1, size, append(cur, names[i]))
		}
	}
	for size := 1; size <= maxSize && size <= len(names); size++ {
		rec(0, size, nil)
	}
	return found
}
