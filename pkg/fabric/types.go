// Package fabric is a policy-algebra authorization engine.
//
// The model, in short:
//
//   - Everything an authorization decision can depend on is a fact: an
//     attribute, a role, a graph edge, an ACL entry, a consent record, a risk
//     signal, an approval, a counter. RBAC, ABAC, ReBAC and ACLs are therefore
//     just different fact shapes read by different rule evaluators.
//   - A policy is a set of typed rules plus clauses that combine rule outcomes
//     with a small algebra (and / or / not / atleast). Rule outcomes live in a
//     lattice (see Status), not in a boolean.
//   - A decision is a contract: an effect, the obligations the enforcement
//     point must discharge, a proof of how it was derived, counterfactuals when
//     it is not an allow, and a lease that is revoked when the facts it leaned
//     on change.
//
// Policies, configuration, facts, requests, scenarios and every result are
// written in BCL (github.com/oarkflow/bcl). Nothing in this package reads or
// writes JSON, YAML, TOML or XML; a test enforces that.
package fabric

import (
	"fmt"
	"strings"
	"time"
)

// Status is the outcome of a rule, or of an algebra expression over rules.
//
// Statuses form a total order, worst to best:
//
//	Fail < Unknown < Pending < Challenge < Pass
//
// "all" takes the minimum (the weakest link), "any" takes the maximum, and
// "atleast(k, ...)" takes the k-th largest. Because Unknown sits between Fail
// and Pending this is a three-valued (Kleene-style) logic extended with two
// conditional-pass states: Challenge (satisfied once the subject steps up) and
// Pending (satisfied once an approval arrives).
type Status int8

const (
	StFail Status = iota
	StUnknown
	StPending
	StChallenge
	StPass
)

func (s Status) String() string {
	switch s {
	case StFail:
		return "fail"
	case StUnknown:
		return "unknown"
	case StPending:
		return "pending"
	case StChallenge:
		return "challenge"
	case StPass:
		return "pass"
	}
	return fmt.Sprintf("status(%d)", int8(s))
}

// ParseStatus parses the BCL spelling of a status.
func ParseStatus(s string) (Status, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "fail", "deny", "false":
		return StFail, true
	case "unknown", "indeterminate":
		return StUnknown, true
	case "pending":
		return StPending, true
	case "challenge", "step_up", "stepup":
		return StChallenge, true
	case "pass", "allow", "true":
		return StPass, true
	}
	return StFail, false
}

// Meet is the lattice meet ("all").
func Meet(a, b Status) Status {
	if a < b {
		return a
	}
	return b
}

// Join is the lattice join ("any").
func Join(a, b Status) Status {
	if a > b {
		return a
	}
	return b
}

// Negate is logical negation. Only the two decided states flip; anything
// conditional or unknown stays unknown, because "not pending" has no meaning.
func Negate(s Status) Status {
	switch s {
	case StPass:
		return StFail
	case StFail:
		return StPass
	}
	return StUnknown
}

// Effect is the verdict of a decision.
//
//	Deny < Pending < Challenge < Allow
type Effect int8

const (
	Deny Effect = iota
	Pending
	Challenge
	Allow
)

func (e Effect) String() string {
	switch e {
	case Deny:
		return "deny"
	case Pending:
		return "pending"
	case Challenge:
		return "challenge"
	case Allow:
		return "allow"
	}
	return fmt.Sprintf("effect(%d)", int8(e))
}

// ParseEffect parses an effect name.
func ParseEffect(s string) (Effect, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "deny":
		return Deny, true
	case "pending":
		return Pending, true
	case "challenge":
		return Challenge, true
	case "allow", "permit":
		return Allow, true
	}
	return Deny, false
}

// effectOf maps the status of an allow clause to the effect it grants.
func effectOf(s Status) (Effect, bool) {
	switch s {
	case StPass:
		return Allow, true
	case StChallenge:
		return Challenge, true
	case StPending:
		return Pending, true
	}
	return Deny, false
}

// Subject is who is asking.
type Subject struct {
	ID    string
	Type  string
	Roles []string
	Attrs map[string]any
}

// Resource is what is being asked about.
type Resource struct {
	Type  string
	ID    string
	Attrs map[string]any
}

// Key is the canonical "type:id" name of a resource.
func (r Resource) Key() string {
	if r.ID == "" {
		return r.Type
	}
	return r.Type + ":" + r.ID
}

// Request is one authorization question.
type Request struct {
	Name     string
	Tenant   string
	Subject  Subject
	Action   string
	Resource Resource
	// Env carries free-form environment attributes (purpose, ip, ...).
	Env map[string]any
	// Context carries caller-supplied fact namespaces, for example the device
	// posture the gateway already knows. They win over fact sources.
	Context map[string]map[string]any
	// Time overrides the engine clock for this request.
	Time time.Time
	// MinRevision demands facts at least this fresh (a consistency token).
	MinRevision uint64
}

// FactRef points at a fact a decision relied on.
type FactRef struct {
	Path       string
	Key        string
	Source     string
	Rev        uint64
	ObservedAt time.Time
	Age        time.Duration
	Confidence float64
}

// Obligation is something the enforcement point must do for an allow to hold.
type Obligation struct {
	Name   string
	Type   string
	Params map[string]any
	Origin string
}

// ProofNode is one node of the derivation tree behind a decision.
type ProofNode struct {
	Kind     string // policy, clause, rule, and, or, not, atleast
	Name     string
	Status   Status
	Detail   string
	Hint     string
	Facts    []FactRef
	Skipped  bool
	Children []*ProofNode
}

// Need is one rule that would have to change for a counterfactual to hold.
type Need struct {
	Rule   string
	Status Status
	Hint   string
}

// Counterfactual explains how a non-allow decision could become an allow.
type Counterfactual struct {
	Policy  string
	Clause  string
	Needs   []Need
	Blocked bool   // true when an explicit deny clause fired and cannot be satisfied
	Note    string // human-readable summary
}

// PolicyOutcome is what one policy concluded.
type PolicyOutcome struct {
	Policy     string
	Version    string
	Applicable bool
	Effect     Effect
	Explicit   bool // true when a clause (not the default) produced the effect
	Clause     string
	Reason     string
}

// Decision is the contract an authorization check returns.
type Decision struct {
	ID          string
	Time        time.Time
	Request     Request
	Effect      Effect
	Policy      string
	Clause      string
	Reason      string
	Obligations []Obligation
	Proof       *ProofNode
	Considered  []PolicyOutcome
	Counter     []Counterfactual
	Lease       *Lease
	Token       string
	Revision    uint64
	Latency     time.Duration
}

// Allowed reports whether the effect is a plain allow.
func (d *Decision) Allowed() bool { return d != nil && d.Effect == Allow }

// HasObligation reports whether the decision carries the named obligation.
func (d *Decision) HasObligation(name string) bool {
	for _, o := range d.Obligations {
		if o.Name == name {
			return true
		}
	}
	return false
}

// ObligationNames lists obligation names in order.
func (d *Decision) ObligationNames() []string {
	out := make([]string, 0, len(d.Obligations))
	for _, o := range d.Obligations {
		out = append(out, o.Name)
	}
	return out
}
