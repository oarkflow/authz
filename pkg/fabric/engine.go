package fabric

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrStale is returned when a request demands a fact revision the store has
// not reached yet.
var ErrStale = errors.New("fabric: facts are older than the requested revision")

// EngineConfig is the engine-level configuration (the `engine` block).
type EngineConfig struct {
	Name string
	// Combine folds the outcomes of several applicable policies.
	Combine Combine
	// OnIndeterminate says what an unreadable deny clause does: "deny"
	// (default, fail-closed) or "ignore".
	OnIndeterminate string
	// Parallel evaluates a policy's rules concurrently.
	Parallel bool
	// Counterfactuals computes "what would make this allow" for non-allows.
	Counterfactuals bool
	// MaxCounterfactuals caps how many alternatives are returned.
	MaxCounterfactuals int
	// MaxLease caps every lease's lifetime. Zero means 10 minutes.
	MaxLease time.Duration
	// Clock fixes the decision clock (useful for demos and tests).
	Clock time.Time
	// Types says what happens when a condition reads a field its fact_schema
	// does not declare: "warn" (default, reported by lint), "strict" (refuse
	// to load) or "off".
	Types string
}

// Engine decides authorization requests against a fact store.
type Engine struct {
	mu         sync.RWMutex
	cfg        EngineConfig
	store      *Store
	policies   []*Policy
	evaluators map[string]Evaluator
	bindings   []*binding
	sources    map[string]Source
	obligs     map[string]*ObligationDef
	roles      map[string]*RoleDef
	tenants    map[string]string
	conds      map[string]*namedCond
	schemas    *SchemaSet
	warnings   []Finding
	cache      *ttlCache
	leases     *LeaseManager
	audit      *AuditChain
	plugins    map[string]*plugin
	pluginOpts PluginOptions
	clock      func() time.Time
	seq        atomic.Uint64
}

// Option customizes a new Engine.
type Option func(*Engine)

// WithClock overrides the engine clock.
func WithClock(fn func() time.Time) Option { return func(e *Engine) { e.clock = fn } }

// WithAudit attaches a hash-chained audit log; Authorize appends to it.
func WithAudit(c *AuditChain) Option { return func(e *Engine) { e.audit = c } }

// WithConfig sets the engine configuration.
func WithConfig(c EngineConfig) Option { return func(e *Engine) { e.SetConfig(c) } }

// NewEngine builds an engine over a store.
func NewEngine(store *Store, opts ...Option) *Engine {
	if store == nil {
		store = NewStore()
	}
	e := &Engine{
		store:      store,
		evaluators: map[string]Evaluator{},
		sources:    map[string]Source{},
		obligs:     map[string]*ObligationDef{},
		roles:      map[string]*RoleDef{},
		tenants:    map[string]string{},
		conds:      map[string]*namedCond{},
		schemas:    builtinSchemas(),
		cache:      newTTLCache(),
		clock:      time.Now,
	}
	e.cfg = defaultConfig()
	for _, ev := range builtinEvaluators() {
		e.evaluators[ev.Kind()] = ev
	}
	e.leases = newLeaseManager(e)
	store.Subscribe(e.leases.onChange)
	for _, o := range opts {
		o(e)
	}
	return e
}

func defaultConfig() EngineConfig {
	return EngineConfig{
		Combine: DenyOverrides, OnIndeterminate: "deny", Counterfactuals: true, Types: "warn",
		MaxCounterfactuals: 4, MaxLease: 10 * time.Minute,
	}
}

// SetConfig replaces the engine configuration, filling in defaults.
func (e *Engine) SetConfig(c EngineConfig) {
	d := defaultConfig()
	if c.Combine == "" {
		c.Combine = d.Combine
	}
	if c.OnIndeterminate == "" {
		c.OnIndeterminate = d.OnIndeterminate
	}
	if c.MaxCounterfactuals == 0 {
		c.MaxCounterfactuals = d.MaxCounterfactuals
	}
	if c.MaxLease == 0 {
		c.MaxLease = d.MaxLease
	}
	if c.Types == "" {
		c.Types = d.Types
	}
	e.mu.Lock()
	e.cfg = c
	if !c.Clock.IsZero() {
		fixed := c.Clock
		e.clock = func() time.Time { return fixed }
	}
	e.mu.Unlock()
}

// Config returns the engine configuration.
func (e *Engine) Config() EngineConfig {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg
}

// Store returns the engine's fact store.
func (e *Engine) Store() *Store { return e.store }

// Leases returns the lease manager.
func (e *Engine) Leases() *LeaseManager { return e.leases }

// DefineSchema declares the shape of a data root (subject, resource, env, or a
// fact namespace such as session). Conditions are type-checked against it.
func (e *Engine) DefineSchema(root string, fields map[string]*fieldSchema, open bool) {
	e.mu.Lock()
	e.schemas.declare(root, fields, open)
	e.mu.Unlock()
}

func (e *Engine) warn(f Finding) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, w := range e.warnings {
		if w == f {
			return
		}
	}
	e.warnings = append(e.warnings, f)
}

// Warnings lists the problems found while loading that did not stop it, such
// as conditions reading fields their schema does not declare.
func (e *Engine) Warnings() []Finding {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return append([]Finding(nil), e.warnings...)
}

// SetAudit attaches (or replaces) the audit chain.
func (e *Engine) SetAudit(c *AuditChain) {
	e.mu.Lock()
	e.audit = c
	e.mu.Unlock()
}

// Audit returns the audit chain, if one is attached.
func (e *Engine) Audit() *AuditChain { return e.audit }

func (e *Engine) now() time.Time { return e.clock() }

// RegisterEvaluator teaches the engine a new rule kind.
func (e *Engine) RegisterEvaluator(ev Evaluator) {
	e.mu.Lock()
	e.evaluators[strings.ToLower(ev.Kind())] = ev
	e.mu.Unlock()
}

// RegisterSource registers an external fact source under a name that a
// `fact_source` block of kind "external" refers to.
func (e *Engine) RegisterSource(name string, src Source) {
	e.mu.Lock()
	e.sources[name] = src
	for _, b := range e.bindings {
		if b.spec.Name == name {
			b.ext = src
		}
	}
	e.mu.Unlock()
}

// AddSource binds a source spec to fact paths.
func (e *Engine) AddSource(spec SourceSpec) error {
	if spec.Name == "" {
		return fmt.Errorf("fabric: fact source needs a name")
	}
	if spec.Kind == "" {
		spec.Kind = "store"
	}
	if spec.Kind != "store" && spec.Kind != "external" {
		return fmt.Errorf("fabric: fact source %q: unknown kind %q", spec.Name, spec.Kind)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.bindings = append(e.bindings, &binding{spec: spec, ext: e.sources[spec.Name]})
	return nil
}

func (e *Engine) bindingFor(path string) *binding {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, b := range e.bindings {
		if b.provides(path) {
			return b
		}
	}
	return nil
}

// DefineObligation registers a reusable obligation.
func (e *Engine) DefineObligation(d ObligationDef) {
	e.mu.Lock()
	e.obligs[d.Name] = &d
	e.mu.Unlock()
}

// DefineRole registers a role.
func (e *Engine) DefineRole(r RoleDef) {
	e.mu.Lock()
	e.roles[r.Name] = &r
	e.mu.Unlock()
}

// SetTenantParent records a tenant's parent for hierarchical policies.
func (e *Engine) SetTenantParent(tenant, parent string) {
	e.mu.Lock()
	e.tenants[tenant] = parent
	e.mu.Unlock()
}

// expandRoles returns the roles plus everything they inherit.
func (e *Engine) expandRoles(roles []string) map[string]bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := map[string]bool{}
	var visit func(string)
	visit = func(r string) {
		if out[r] {
			return
		}
		out[r] = true
		if def := e.roles[r]; def != nil {
			for _, p := range def.Inherits {
				visit(p)
			}
		}
	}
	for _, r := range roles {
		visit(r)
	}
	return out
}

// AddPolicy installs a compiled policy, replacing one with the same id.
func (e *Engine) AddPolicy(p *Policy) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, ex := range e.policies {
		if ex.ID == p.ID {
			e.policies[i] = p
			e.sortPolicies()
			return
		}
	}
	e.policies = append(e.policies, p)
	e.sortPolicies()
}

func (e *Engine) sortPolicies() {
	sort.SliceStable(e.policies, func(i, j int) bool {
		if e.policies[i].Priority != e.policies[j].Priority {
			return e.policies[i].Priority > e.policies[j].Priority
		}
		return e.policies[i].ID < e.policies[j].ID
	})
}

// Policies returns the installed policies in evaluation order.
func (e *Engine) Policies() []*Policy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return append([]*Policy(nil), e.policies...)
}

// Policy returns one installed policy by id.
func (e *Engine) Policy(id string) *Policy {
	for _, p := range e.Policies() {
		if p.ID == id {
			return p
		}
	}
	return nil
}

func (e *Engine) applicable(tenant, action string, res Resource) []*Policy {
	var out []*Policy
	for _, p := range e.Policies() {
		if e.appliesTo(p, tenant, action, res) {
			out = append(out, p)
		}
	}
	return out
}

// Check decides a request without side effects: no counters advance, no lease
// is registered, nothing is audited. Use it for dry runs and simulation.
func (e *Engine) Check(ctx context.Context, req *Request) (*Decision, error) {
	return e.decide(ctx, e.store, req, false)
}

// Authorize decides a request and, on an allow, commits its side effects: rate
// counters advance, the lease is registered with the revocation watcher and the
// decision is appended to the audit chain.
func (e *Engine) Authorize(ctx context.Context, req *Request) (*Decision, error) {
	return e.decide(ctx, e.store, req, true)
}

// polEval is the working state for evaluating one policy in one session.
type polEval struct {
	sess    *Session
	p       *Policy
	mu      sync.Mutex
	memo    map[string]*memoEntry
	results map[string]algResult // clause id -> result (lazy pass)
	effect  Effect
	winner  *Clause
	explict bool
	proof   *ProofNode
	unsure  string
}

type memoEntry struct {
	once sync.Once
	out  *ruleOutcome
}

func (pe *polEval) outcome(name string) *ruleOutcome {
	pe.mu.Lock()
	m := pe.memo[name]
	if m == nil {
		m = &memoEntry{}
		pe.memo[name] = m
	}
	pe.mu.Unlock()
	m.once.Do(func() { m.out = runRule(pe.sess, pe.p.ruleIdx[name]) })
	return m.out
}

func (pe *polEval) prefetch() {
	seen := map[string]bool{}
	var names []string
	for _, c := range pe.p.Clauses {
		for _, n := range RulesIn(c.Require) {
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	var wg sync.WaitGroup
	for _, n := range names {
		wg.Add(1)
		go func(n string) {
			defer wg.Done()
			pe.outcome(n)
		}(n)
	}
	wg.Wait()
}

func effectStatus(e Effect) Status {
	switch e {
	case Allow:
		return StPass
	case Challenge:
		return StChallenge
	case Pending:
		return StPending
	}
	return StFail
}

func (e *Engine) evalPolicy(sess *Session, p *Policy) *polEval {
	cfg := e.Config()
	pe := &polEval{sess: sess, p: p, memo: map[string]*memoEntry{}, results: map[string]algResult{}}
	if cfg.Parallel && len(p.Rules) > 1 {
		pe.prefetch()
	}
	indeterminateDeny := cfg.OnIndeterminate != "ignore"

	order := orderedClauses(p)
	var outs []clauseOutcome
	for _, c := range order {
		res := evalAlg(c.Require, pe.outcome, true)
		pe.results[c.ID] = res
		outs = append(outs, clauseOutcome{c, res.Status})
		eff, ok := clauseEffect(c, res.Status, indeterminateDeny)
		if !ok {
			continue
		}
		stop := false
		switch p.Combine {
		case FirstApplicable:
			stop = true
		case DenyOverrides:
			stop = eff == Deny || eff == Allow
		case PermitOverrides:
			stop = eff == Allow
		}
		if stop {
			break
		}
	}
	pe.effect, pe.winner, pe.explict = combineClauses(p, outs, indeterminateDeny)
	pe.proof = &ProofNode{Kind: "policy", Name: p.ID, Status: effectStatus(pe.effect)}
	for _, c := range order {
		res, ok := pe.results[c.ID]
		if !ok {
			continue
		}
		pe.proof.Children = append(pe.proof.Children, &ProofNode{
			Kind: "clause", Name: c.ID, Status: res.Status,
			Detail:   fmt.Sprintf("%s clause: %s", c.Effect, c.RequireSrc),
			Children: []*ProofNode{res.Node},
		})
	}
	if pe.winner != nil {
		pe.proof.Detail = fmt.Sprintf("%s via clause %s", pe.effect, pe.winner.ID)
	} else {
		pe.proof.Detail = fmt.Sprintf("%s (default)", pe.effect)
	}
	return pe
}

// orderedClauses puts clauses in the order that lets evaluation stop early:
// deny clauses first under deny_overrides, allow clauses first under
// permit_overrides, declaration order under first_applicable.
func orderedClauses(p *Policy) []*Clause {
	if p.Combine == FirstApplicable {
		return p.Clauses
	}
	var deny, allow []*Clause
	for _, c := range p.Clauses {
		if c.Effect == "deny" {
			deny = append(deny, c)
		} else {
			allow = append(allow, c)
		}
	}
	if p.Combine == PermitOverrides {
		return append(allow, deny...)
	}
	return append(deny, allow...)
}

func (e *Engine) decide(ctx context.Context, store *Store, req *Request, commit bool) (*Decision, error) {
	start := time.Now()
	if req == nil || req.Subject.ID == "" || req.Action == "" || req.Resource.Type == "" {
		return nil, errors.New("fabric: request needs a subject id, an action and a resource type")
	}
	if req.MinRevision > 0 && store.Rev() < req.MinRevision {
		return nil, ErrStale
	}
	rev := store.Rev()
	sess := e.newSession(ctx, store, req)

	var evals []*polEval
	for _, p := range e.applicable(req.Tenant, req.Action, req.Resource) {
		applies, why := StPass, ""
		if p.Applies != nil {
			vars, _ := sess.Vars(condFields(p.Applies))
			r := evalCond(p.Applies, &condEnv{s: sess, vars: vars})
			applies, why = r.Status, firstLeafDetail(r.Node)
		}
		if applies == StFail {
			continue // the policy does not apply to this request
		}
		pe := e.evalPolicy(sess, p)
		if applies != StPass && pe.effect != Deny {
			// Applicability could not be established. Fail closed: such a policy
			// may still deny, but it can never grant.
			pe.effect, pe.winner, pe.explict = Deny, nil, false
			pe.proof.Detail = "applicability unknown (" + why + "): the policy cannot grant"
			pe.unsure = "applicability unknown (" + why + ")"
		}
		evals = append(evals, pe)
	}

	d := &Decision{
		ID:       fmt.Sprintf("d-%06d", e.seq.Add(1)),
		Time:     sess.now,
		Request:  *req,
		Revision: rev,
	}
	for _, pe := range evals {
		d.Considered = append(d.Considered, PolicyOutcome{
			Policy: pe.p.ID, Version: pe.p.Version, Applicable: true, Effect: pe.effect,
			Explicit: pe.explict, Clause: clauseID(pe.winner), Reason: e.reasonFor(pe),
		})
	}
	win := e.pickWinner(evals)
	switch {
	case win == nil && len(evals) == 0:
		d.Effect, d.Reason = Deny, "no policy applies to this request"
		d.Proof = &ProofNode{Kind: "decision", Name: "no-policy", Status: StFail, Detail: d.Reason}
	case win == nil:
		d.Effect = Deny
		d.Reason = "no policy granted access"
		for _, c := range d.Considered {
			if strings.Contains(c.Reason, "closest clause") {
				d.Reason = c.Reason
				break
			}
		}
		d.Proof = &ProofNode{Kind: "decision", Name: "default-deny", Status: StFail, Detail: d.Reason}
		for _, pe := range evals {
			d.Proof.Children = append(d.Proof.Children, pe.proof)
		}
	default:
		d.Effect = win.effect
		d.Policy = win.p.ID
		d.Clause = clauseID(win.winner)
		d.Reason = e.reasonFor(win)
		d.Proof = win.proof
	}

	if d.Effect != Deny {
		d.Obligations = e.collectObligations(sess, evals, win)
	}
	if d.Effect != Allow && e.Config().Counterfactuals {
		d.Counter = e.counterfactuals(evals, d.Effect)
	}
	d.Token = makeToken(rev, sess.depsList())
	if d.Effect == Allow && win != nil {
		d.Lease = e.leases.terms(d, win.p, sess)
	}
	d.Latency = time.Since(start)

	if commit {
		e.commit(d, sess, win)
	}
	return d, nil
}

func clauseID(c *Clause) string {
	if c == nil {
		return ""
	}
	return c.ID
}

// pickWinner chooses which policy speaks for the decision.
func (e *Engine) pickWinner(evals []*polEval) *polEval {
	var cands []*polEval
	for _, pe := range evals {
		if pe.explict || pe.effect != Deny {
			cands = append(cands, pe)
		}
	}
	if len(cands) == 0 {
		return nil
	}
	if e.Config().Combine == FirstApplicable {
		return cands[0]
	}
	for _, pe := range cands { // deny overrides across policies
		if pe.effect == Deny {
			return pe
		}
	}
	best := cands[0]
	for _, pe := range cands[1:] {
		if pe.effect > best.effect {
			best = pe
		}
	}
	return best
}

// reasonFor writes a one-line explanation of a policy's outcome.
func (e *Engine) reasonFor(pe *polEval) string {
	if pe.unsure != "" {
		return pe.unsure + ": the policy cannot grant"
	}
	if pe.winner != nil {
		if pe.winner.Reason != "" {
			return pe.winner.Reason
		}
		res := pe.results[pe.winner.ID]
		switch pe.effect {
		case Allow:
			return fmt.Sprintf("granted by clause %q", pe.winner.ID)
		case Challenge:
			return fmt.Sprintf("clause %q holds once the subject steps up", pe.winner.ID)
		case Pending:
			return fmt.Sprintf("clause %q holds once approval is granted", pe.winner.ID)
		case Deny:
			return fmt.Sprintf("denied by clause %q: %s", pe.winner.ID, firstDetail(res.Node, StPass))
		}
	}
	// default deny: name what blocked the closest allow clause
	var best *Clause
	bestFails := 1 << 30
	var bestWhy string
	for _, c := range pe.p.Clauses {
		if c.Effect != "allow" {
			continue
		}
		res, ok := pe.results[c.ID]
		if !ok {
			continue
		}
		fails, why := failingLeaves(res.Node)
		if fails < bestFails {
			best, bestFails, bestWhy = c, fails, why
		}
	}
	if best != nil {
		return fmt.Sprintf("no clause granted access; closest clause %q is blocked by %s", best.ID, bestWhy)
	}
	return "no clause granted access"
}

// firstDetail finds the detail of the first rule node with the given status.
func firstDetail(n *ProofNode, st Status) string {
	if n == nil {
		return ""
	}
	if n.Kind == "rule" && n.Status == st && !n.Skipped {
		return n.Name + " (" + n.Detail + ")"
	}
	for _, c := range n.Children {
		if d := firstDetail(c, st); d != "" {
			return d
		}
	}
	return ""
}

// failingLeaves counts rule nodes that failed or were indeterminate and names
// the first.
func failingLeaves(n *ProofNode) (int, string) {
	count, first := 0, ""
	var walk func(*ProofNode)
	walk = func(n *ProofNode) {
		if n == nil || n.Skipped {
			return
		}
		if n.Kind == "rule" && n.Status < StPass {
			count++
			if first == "" {
				first = fmt.Sprintf("%s (%s)", n.Name, n.Detail)
			}
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(n)
	if count == 0 {
		return 1 << 20, "no failing rule recorded"
	}
	return count, first
}

// collectObligations gathers obligations for a non-deny decision: the
// policy's always-list, conditional ones whose expression holds, the winning
// clause's and those attached to the rules that carried the verdict.
func (e *Engine) collectObligations(sess *Session, evals []*polEval, win *polEval) []Obligation {
	if win == nil {
		return nil
	}
	var out []Obligation
	seen := map[string]bool{}
	add := func(name, origin string) {
		if name == "" || seen[name] {
			return
		}
		e.mu.RLock()
		def := e.obligs[name]
		e.mu.RUnlock()
		if def == nil {
			return
		}
		seen[name] = true
		out = append(out, Obligation{Name: def.Name, Type: def.Type, Params: copyMap(def.Params), Origin: origin})
	}
	for _, pe := range evals {
		// every policy that reached the same effect contributes
		if pe != win && !(pe.effect == win.effect && (pe.explict || pe.effect != Deny)) {
			continue
		}
		for _, n := range pe.p.AlwaysObl {
			add(n, "policy:"+pe.p.ID)
		}
		for _, cd := range pe.p.Conditionals {
			vars, _ := sess.Vars(condFields(cd.Cond))
			// Obligations are restrictions, so the safe default is to apply
			// them unless the condition definitely fails: an unknown condition
			// (missing data) still applies the obligation.
			if st := evalCond(cd.Cond, &condEnv{s: sess, vars: vars}).Status; st == StPass || st == StUnknown {
				for _, n := range cd.Apply {
					add(n, fmt.Sprintf("policy:%s/conditional:%s", pe.p.ID, cd.ID))
				}
			}
		}
		if pe.winner != nil {
			for _, n := range pe.winner.Obligations {
				add(n, fmt.Sprintf("policy:%s/clause:%s", pe.p.ID, pe.winner.ID))
			}
			for _, n := range pe.results[pe.winner.ID].Obligs {
				add(n, fmt.Sprintf("policy:%s/rule", pe.p.ID))
			}
		}
	}
	return out
}

func makeToken(rev uint64, deps []FactRef) string {
	h := sha256.New()
	for _, d := range deps {
		fmt.Fprintf(h, "%s|%s|%d\n", d.Path, d.Key, d.Rev)
	}
	return fmt.Sprintf("ft_%d_%s", rev, hex.EncodeToString(h.Sum(nil))[:8])
}

// commit applies the side effects of an enforced decision.
func (e *Engine) commit(d *Decision, sess *Session, win *polEval) {
	if d.Effect == Allow && win != nil && win.winner != nil {
		for _, name := range RulesIn(win.winner.Require) {
			if c, ok := win.p.ruleIdx[name].impl.(Committer); ok {
				c.Commit(sess, win.p.ruleIdx[name])
			}
		}
	}
	if d.Lease != nil {
		e.leases.register(d.Lease)
	}
	if e.audit != nil {
		e.audit.Append(d)
	}
}

// WhatIf decides a request against a copy of the store with mutations applied,
// leaving live state untouched.
func (e *Engine) WhatIf(ctx context.Context, req *Request, mutate func(*Store)) (*Decision, error) {
	clone := e.store.Clone()
	if mutate != nil {
		mutate(clone)
	}
	return e.decide(ctx, clone, req, false)
}

// Candidate is one subject WhoCan found.
type Candidate struct {
	Subject string
	Effect  Effect
	Clause  string
}

// WhoCanStats says how much work a WhoCan did.
type WhoCanStats struct {
	Subjects int // subjects the store knows
	Checked  int // subjects actually checked after pruning
	Pruned   bool
}

// WhoCan answers the reverse question: which known subjects could perform the
// action on the resource right now? Candidates are checked in parallel, and when
// every policy that could allow the request requires a relationship path to the
// resource (a `graph` rule from subject.id), only subjects that can reach it are
// checked at all.
func (e *Engine) WhoCan(ctx context.Context, base *Request) ([]Candidate, error) {
	c, _, err := e.WhoCanWithStats(ctx, base)
	return c, err
}

// WhoCanWithStats is WhoCan plus a report of how much it pruned.
func (e *Engine) WhoCanWithStats(ctx context.Context, base *Request) ([]Candidate, WhoCanStats, error) {
	ids := map[string]bool{}
	for _, s := range e.store.Subjects() {
		ids[s.ID] = true
	}
	for _, ed := range e.store.Edges(e.now()) {
		ids[ed.From] = true
	}
	stats := WhoCanStats{Subjects: len(ids)}
	if allowed, ok := e.reachableSubjects(ctx, base); ok {
		for id := range ids {
			if !allowed[id] {
				delete(ids, id)
			}
		}
		stats.Pruned = true
	}
	list := make([]string, 0, len(ids))
	for id := range ids {
		list = append(list, id)
	}
	sort.Strings(list)
	stats.Checked = len(list)

	type result struct {
		c   *Candidate
		err error
	}
	results := make([]result, len(list))
	workers := runtime.GOMAXPROCS(0)
	if workers > len(list) {
		workers = len(list)
	}
	var wg sync.WaitGroup
	next := atomic.Int64{}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= len(list) {
					return
				}
				r := *base
				r.Subject = Subject{ID: list[i]}
				d, err := e.Check(ctx, &r)
				if err != nil {
					results[i].err = err
					continue
				}
				if d.Effect != Deny {
					results[i].c = &Candidate{Subject: list[i], Effect: d.Effect, Clause: d.Clause}
				}
			}
		}()
	}
	wg.Wait()
	var out []Candidate
	for _, r := range results {
		if r.err != nil {
			return nil, stats, r.err
		}
		if r.c != nil {
			out = append(out, *r.c)
		}
	}
	return out, stats, nil
}

// requiredRules lists the rules that must pass for an algebra expression to
// pass: everything on an "and" spine, and what every branch of an "or" needs.
func requiredRules(a Alg) map[string]bool {
	out := map[string]bool{}
	switch t := a.(type) {
	case *algLeaf:
		out[t.Name] = true
	case *algAnd:
		for _, k := range t.Kids {
			for n := range requiredRules(k) {
				out[n] = true
			}
		}
	case *algOr:
		for i, k := range t.Kids {
			r := requiredRules(k)
			if i == 0 {
				out = r
				continue
			}
			for n := range out {
				if !r[n] {
					delete(out, n)
				}
			}
		}
	}
	return out
}

// reverseSteps turns a path pattern around: the nodes that reach a target by
// the pattern are the nodes the reversed pattern reaches from it, walking edges
// backwards.
func reverseSteps(steps []relStep) []relStep {
	out := make([]relStep, len(steps))
	for i, st := range steps {
		st.inverse = !st.inverse
		out[len(steps)-1-i] = st
	}
	return out
}

// reachableSubjects returns the subjects that could possibly be allowed, when
// that can be decided from relationships alone. ok is false when it cannot.
func (e *Engine) reachableSubjects(ctx context.Context, base *Request) (map[string]bool, bool) {
	probe := *base
	probe.Subject = Subject{ID: "?"}
	sess := e.newSession(ctx, e.store, &probe)
	union := map[string]bool{}
	pruned := false
	for _, p := range e.applicable(base.Tenant, base.Action, base.Resource) {
		var allows []*Clause
		for _, c := range p.Clauses {
			if c.Effect == "allow" {
				allows = append(allows, c)
			}
		}
		if len(allows) == 0 {
			continue // a deny-only policy never grants
		}
		var need map[string]bool
		for i, c := range allows {
			r := requiredRules(c.Require)
			if i == 0 {
				need = r
				continue
			}
			for n := range need {
				if !r[n] {
					delete(need, n)
				}
			}
		}
		var found map[string]bool
		for name := range need {
			ge, ok := p.ruleIdx[name].impl.(*graphEval)
			if !ok || ge.from != "subject.id" {
				continue
			}
			target, ok := sess.ValueString(ge.to)
			if !ok {
				continue
			}
			nodes := newGraphIndex(e.store.Edges(sess.now)).reachable(reverseSteps(ge.steps), target, ge.maxHops)
			set := map[string]bool{}
			for _, n := range nodes {
				set[n] = true
			}
			if found == nil {
				found = set
			} else {
				for n := range found { // several required paths: a subject needs all of them
					if !set[n] {
						delete(found, n)
					}
				}
			}
		}
		if found == nil {
			return nil, false // this policy could allow anyone: no pruning
		}
		pruned = true
		for n := range found {
			union[n] = true
		}
	}
	return union, pruned
}
