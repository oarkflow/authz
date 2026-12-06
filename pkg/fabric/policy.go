package fabric

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Combine names how a policy folds its clauses into one effect.
type Combine string

const (
	DenyOverrides   Combine = "deny_overrides"
	PermitOverrides Combine = "permit_overrides"
	FirstApplicable Combine = "first_applicable"
)

// Clause turns the outcome of a rule-algebra expression into an effect.
//
// An allow clause grants Allow when its expression passes, Challenge when it
// conditionally passes with a step-up, and Pending when it waits on approval.
// A deny clause denies when its expression passes (or, fail-closed, when it is
// indeterminate).
type Clause struct {
	ID          string
	Effect      string // "allow" or "deny"
	Require     Alg
	RequireSrc  string
	Obligations []string
	Reason      string
}

// Conditional attaches obligations when an expression over the request holds.
type Conditional struct {
	ID    string
	When  string // legacy string expression
	Cond  Cond   // structured condition (preferred)
	Apply []string
}

// LeaseSpec describes the lease an allow decision carries.
type LeaseSpec struct {
	TTL      time.Duration
	RevokeOn []string
}

// Invariant is a property the static verifier checks over all rule outcomes.
type Invariant struct {
	ID     string
	Given  map[string]Status // rules pinned to an outcome
	Assume Cond              // a condition assumed to hold (proved over the condition rules)
	Never  []Effect          // effects that must be impossible under Given
	Always *Effect           // effect that must be the only possible one
}

// Policy is a compiled policy.
type Policy struct {
	ID           string
	Tenant       string
	Version      string
	Priority     int
	Actions      []string
	Resources    []string
	Combine      Combine
	Default      Effect
	Rules        []*Rule
	Clauses      []*Clause
	AlwaysObl    []string
	Conditionals []Conditional
	Lease        LeaseSpec
	Invariants   []Invariant
	// Applies is an optional condition that must pass for the policy to take
	// part in a decision (for example "only for premium tenants" or "only
	// outside business hours").
	Applies Cond

	ruleIdx map[string]*Rule
	eng     *Engine
}

// Rule returns a rule by name.
func (p *Policy) Rule(name string) *Rule { return p.ruleIdx[name] }

// ObligationDef is a reusable obligation, defined once and referenced by name.
type ObligationDef struct {
	Name   string
	Type   string
	Params map[string]any
}

// RoleDef defines a role's inheritance and permissions.
type RoleDef struct {
	Name     string
	Inherits []string
	Permits  []string // "action:resource_type" globs
}

func (e *Engine) compilePolicy(b typedBlock) (*Policy, error) {
	if b.ID == "" {
		return nil, fmt.Errorf("policy needs a name")
	}
	body := b.Body
	p := &Policy{
		ID:        b.ID,
		Tenant:    orDefault(str(body, "tenant"), "*"),
		Version:   str(body, "version"),
		Priority:  integer(body, "priority", 0),
		Actions:   strs(body, "actions"),
		Resources: strs(body, "resources"),
		Combine:   Combine(orDefault(str(body, "combine"), string(DenyOverrides))),
		Default:   Deny,
		ruleIdx:   map[string]*Rule{},
		eng:       e,
	}
	wrap := func(err error) error { return fmt.Errorf("policy %q: %w", p.ID, err) }
	if len(p.Actions) == 0 {
		p.Actions = []string{"*"}
	}
	if len(p.Resources) == 0 {
		p.Resources = []string{"*"}
	}
	switch p.Combine {
	case DenyOverrides, PermitOverrides, FirstApplicable:
	default:
		return nil, wrap(fmt.Errorf("unknown combine %q", p.Combine))
	}
	if d := str(body, "default"); d != "" {
		eff, ok := ParseEffect(d)
		if !ok {
			return nil, wrap(fmt.Errorf("unknown default effect %q", d))
		}
		p.Default = eff
	}

	switch v := body["applies"].(type) {
	case nil:
	case string:
		missing := StUnknown
		if m := str(body, "applies_missing"); m != "" {
			st, ok := ParseStatus(m)
			if !ok || (st != StUnknown && st != StFail && st != StPass) {
				return nil, wrap(fmt.Errorf("applies_missing must be unknown, fail or pass, got %q", m))
			}
			missing = st
		}
		root, err := e.buildExpressionRoot(v, "policy "+p.ID+" applies", missing)
		if err != nil {
			return nil, wrap(err)
		}
		p.Applies = root
	default:
		root, err := e.buildConditionTree(bodyMap(v), "policy "+p.ID+" applies", nil)
		if err != nil {
			return nil, wrap(err)
		}
		p.Applies = root
	}

	for _, rb := range nested(body, "rule") {
		if rb.ID == "" {
			return nil, wrap(fmt.Errorf("rule needs a name"))
		}
		if _, dup := p.ruleIdx[rb.ID]; dup {
			return nil, wrap(fmt.Errorf("duplicate rule %q", rb.ID))
		}
		r, err := e.compileRule(rb)
		if err != nil {
			return nil, wrap(fmt.Errorf("rule %q: %w", rb.ID, err))
		}
		p.Rules = append(p.Rules, r)
		p.ruleIdx[r.Name] = r
	}

	seen := map[string]bool{}
	for _, cb := range nested(body, "clause") {
		if cb.ID == "" {
			return nil, wrap(fmt.Errorf("clause needs a name"))
		}
		if seen[cb.ID] {
			return nil, wrap(fmt.Errorf("duplicate clause %q", cb.ID))
		}
		seen[cb.ID] = true
		c := &Clause{
			ID: cb.ID, Effect: strings.ToLower(str(cb.Body, "effect")),
			Obligations: strs(cb.Body, "obligations"), Reason: str(cb.Body, "reason"),
		}
		if c.Effect != "allow" && c.Effect != "deny" {
			return nil, wrap(fmt.Errorf("clause %q: effect must be allow or deny", c.ID))
		}
		alg, err := requireAlg(cb.Body["require"])
		if err != nil {
			return nil, wrap(fmt.Errorf("clause %q: require: %w", c.ID, err))
		}
		c.RequireSrc = alg.String()
		for _, name := range RulesIn(alg) {
			if p.ruleIdx[name] == nil {
				return nil, wrap(fmt.Errorf("clause %q references unknown rule %q", c.ID, name))
			}
		}
		c.Require = alg
		for _, o := range c.Obligations {
			if e.obligs[o] == nil {
				return nil, wrap(fmt.Errorf("clause %q: unknown obligation %q", c.ID, o))
			}
		}
		p.Clauses = append(p.Clauses, c)
	}
	if len(p.Clauses) == 0 {
		return nil, wrap(fmt.Errorf("policy has no clauses"))
	}

	p.AlwaysObl = strs(body, "always")
	for _, o := range p.AlwaysObl {
		if e.obligs[o] == nil {
			return nil, wrap(fmt.Errorf("unknown obligation %q in always", o))
		}
	}
	for _, cb := range nested(body, "conditional") {
		cd := Conditional{ID: cb.ID, When: str(cb.Body, "when"), Apply: strs(cb.Body, "apply")}
		where := fmt.Sprintf("policy %s conditional %s", p.ID, cd.ID)
		switch cm := sub(cb.Body, "condition"); {
		case cm != nil:
			root, err := e.buildConditionTree(cm, where, nil)
			if err != nil {
				return nil, wrap(err)
			}
			cd.Cond = root
		case cd.When != "":
			root, err := e.buildExpressionRoot(cd.When, where, StUnknown)
			if err != nil {
				return nil, wrap(err)
			}
			cd.Cond = root
		default:
			return nil, wrap(fmt.Errorf("conditional %q needs a `condition { ... }` block or a `when` expression", cd.ID))
		}
		for _, o := range cd.Apply {
			if e.obligs[o] == nil {
				return nil, wrap(fmt.Errorf("conditional %q: unknown obligation %q", cd.ID, o))
			}
		}
		p.Conditionals = append(p.Conditionals, cd)
	}
	if l := sub(body, "lease"); l != nil {
		p.Lease = LeaseSpec{TTL: dur(l, "ttl"), RevokeOn: strs(l, "revoke_on")}
	}
	for _, ib := range nested(body, "invariant") {
		inv, err := parseInvariant(p, ib)
		if err != nil {
			return nil, wrap(fmt.Errorf("invariant %q: %w", ib.ID, err))
		}
		p.Invariants = append(p.Invariants, inv)
	}
	return p, nil
}

func parseInvariant(p *Policy, b typedBlock) (Invariant, error) {
	inv := Invariant{ID: b.ID, Given: map[string]Status{}}
	for name, v := range sub(b.Body, "given") {
		if p.ruleIdx[name] == nil {
			return inv, fmt.Errorf("given references unknown rule %q", name)
		}
		str, _ := asString(v)
		s, ok := ParseStatus(str)
		if !ok {
			return inv, fmt.Errorf("unknown status %q for rule %q", str, name)
		}
		inv.Given[name] = s
	}
	if src, ok := b.Body["assume"].(string); ok {
		root, err := p.eng.buildExpressionRoot(src, "invariant "+b.ID+" assume", StUnknown)
		if err != nil {
			return inv, err
		}
		inv.Assume = root
	} else if am := sub(b.Body, "assume"); am != nil {
		root, err := p.eng.buildConditionTree(am, "invariant "+b.ID+" assume", nil)
		if err != nil {
			return inv, err
		}
		inv.Assume = root
	}
	for _, n := range strs(b.Body, "never") {
		eff, ok := ParseEffect(n)
		if !ok {
			return inv, fmt.Errorf("unknown effect %q", n)
		}
		inv.Never = append(inv.Never, eff)
	}
	if a := str(b.Body, "always"); a != "" {
		eff, ok := ParseEffect(a)
		if !ok {
			return inv, fmt.Errorf("unknown effect %q", a)
		}
		inv.Always = &eff
	}
	if len(inv.Never) == 0 && inv.Always == nil {
		return inv, fmt.Errorf("needs `never` or `always`")
	}
	if inv.Assume != nil {
		if inv.Always != nil || len(inv.Never) != 1 || inv.Never[0] != Allow {
			return inv, fmt.Errorf("an `assume` invariant must say `never allow`")
		}
	}
	return inv, nil
}

func (e *Engine) compileRule(b typedBlock) (*Rule, error) {
	r := &Rule{
		eng: e, Name: b.ID, Kind: strings.ToLower(str(b.Body, "kind")), Raw: b.Body,
		Fresh: dur(b.Body, "fresh"), MinConf: num(b.Body, "min_confidence", 0),
		Obligations: strs(b.Body, "obligations"), Hint: str(b.Body, "hint"),
		OnPending: strs(b.Body, "on_pending"), OnChallenge: strs(b.Body, "on_challenge"),
		Needs: strs(b.Body, "needs"),
	}
	if r.Kind == "" {
		return nil, fmt.Errorf("missing `kind`")
	}
	ev, ok := e.evaluators[r.Kind]
	if !ok {
		return nil, fmt.Errorf("unknown rule kind %q (known: %s)", r.Kind, strings.Join(e.evaluatorKinds(), ", "))
	}
	impl, err := ev.Compile(r)
	if err != nil {
		return nil, err
	}
	r.impl = impl
	if n, ok := impl.(Needer); ok {
		r.Needs = dedupe(append(r.Needs, n.Needs()...))
	}
	for _, list := range [][]string{r.Obligations, r.OnPending, r.OnChallenge} {
		for _, o := range list {
			if e.obligs[o] == nil {
				return nil, fmt.Errorf("unknown obligation %q", o)
			}
		}
	}
	return r, nil
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// clauseOutcome pairs a clause with the status its expression produced.
type clauseOutcome struct {
	Clause *Clause
	Status Status
}

// clauseEffect is the effect a clause contributes, if it applies at all. A deny
// clause whose expression is indeterminate applies when indeterminateDeny is
// set, so an unreadable fact cannot silently lift a prohibition.
func clauseEffect(c *Clause, s Status, indeterminateDeny bool) (Effect, bool) {
	if c.Effect == "deny" {
		if s == StPass || (s == StUnknown && indeterminateDeny) {
			return Deny, true
		}
		return Deny, false
	}
	return effectOf(s)
}

// combineClauses folds clause outcomes into one effect. The runtime and the
// static verifier both call it, so what is verified is what runs.
func combineClauses(p *Policy, outs []clauseOutcome, indeterminateDeny bool) (eff Effect, winner *Clause, explicit bool) {
	type app struct {
		c *Clause
		e Effect
	}
	var applicable []app
	for _, o := range outs {
		if e, ok := clauseEffect(o.Clause, o.Status, indeterminateDeny); ok {
			applicable = append(applicable, app{o.Clause, e})
		}
	}
	if len(applicable) == 0 {
		return p.Default, nil, false
	}
	switch p.Combine {
	case FirstApplicable:
		return applicable[0].e, applicable[0].c, true
	case PermitOverrides:
		for _, a := range applicable {
			if a.e == Allow {
				return Allow, a.c, true
			}
		}
		for _, a := range applicable {
			if a.e == Deny {
				return Deny, a.c, true
			}
		}
	default: // deny_overrides
		for _, a := range applicable {
			if a.e == Deny {
				return Deny, a.c, true
			}
		}
	}
	best := applicable[0]
	for _, a := range applicable[1:] {
		if a.e > best.e {
			best = a
		}
	}
	return best.e, best.c, true
}

func (e *Engine) evaluatorKinds() []string {
	kinds := make([]string, 0, len(e.evaluators))
	for k := range e.evaluators {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return kinds
}

// appliesTo reports whether a policy covers the request's tenant, action and
// resource.
func (e *Engine) appliesTo(p *Policy, tenant, action string, res Resource) bool {
	if !e.tenantCovers(p.Tenant, tenant) {
		return false
	}
	if !globAny(p.Actions, action) {
		return false
	}
	return globAny(p.Resources, res.Key()) || globAny(p.Resources, res.Type+":*") && res.ID == ""
}

// tenantCovers reports whether policy tenant pt applies to request tenant rt:
// the same tenant, "*", or an ancestor in the tenant hierarchy.
func (e *Engine) tenantCovers(pt, rt string) bool {
	if pt == "*" || pt == "" || pt == rt {
		return true
	}
	seen := map[string]bool{}
	for cur := rt; cur != "" && !seen[cur]; cur = e.tenants[cur] {
		if cur == pt {
			return true
		}
		seen[cur] = true
	}
	return false
}
