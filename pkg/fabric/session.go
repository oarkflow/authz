package fabric

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Source supplies facts the in-memory store does not hold itself: an HR API, a
// risk service, a device-management system. Register one with
// Engine.RegisterSource and bind it to fact paths with a `fact_source` block of
// kind "external".
type Source interface {
	Fetch(ctx context.Context, path, key string) (Fact, bool, error)
}

// SourceFunc adapts a function to Source.
type SourceFunc func(ctx context.Context, path, key string) (Fact, bool, error)

// Fetch implements Source.
func (f SourceFunc) Fetch(ctx context.Context, path, key string) (Fact, bool, error) {
	return f(ctx, path, key)
}

// SourceSpec is the configuration of one fact source.
type SourceSpec struct {
	Name     string
	Kind     string   // "store" (default) or "external"
	Provides []string // fact paths, matched exactly, as a prefix, or as a glob
	KeyExpr  string   // expression yielding the entity key, e.g. "session.id"
	TTL      time.Duration
	MaxAge   time.Duration // facts older than this are stale; 0 disables
}

type binding struct {
	spec SourceSpec
	ext  Source
}

func (b *binding) provides(path string) bool {
	for _, p := range b.spec.Provides {
		if p == path || strings.HasPrefix(path, p+".") || glob(p, path) {
			return true
		}
	}
	return false
}

// ttlCache caches external fetches between decisions.
type ttlCache struct {
	mu sync.Mutex
	m  map[string]cacheEntry
}

type cacheEntry struct {
	fact    Fact
	found   bool
	expires time.Time
}

func newTTLCache() *ttlCache { return &ttlCache{m: map[string]cacheEntry{}} }

func (c *ttlCache) get(k string, now time.Time) (cacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if !ok || !now.Before(e.expires) {
		return cacheEntry{}, false
	}
	return e, true
}

func (c *ttlCache) put(k string, e cacheEntry) {
	c.mu.Lock()
	c.m[k] = e
	c.mu.Unlock()
}

// FactResult is a fetched fact together with its freshness.
type FactResult struct {
	Fact  Fact
	Found bool
	Age   time.Duration
	Stale bool // older than the source's max_age
}

type factMemo struct {
	once sync.Once
	res  FactResult
	err  error
}

// Session is the per-decision context rules evaluate in. It owns the request
// variables, memoizes fact fetches so a fact is read once per decision, and
// records which facts the decision relied on.
type Session struct {
	eng   *Engine
	ctx   context.Context
	store *Store
	req   *Request
	now   time.Time
	base  map[string]any

	mu       sync.Mutex
	memo     map[string]*factMemo
	resolved map[string]any
	deps     map[string]FactRef
	entities map[string]struct{}
	graph    *graphIndex

	// set by Filter: the SQL dialect being targeted and whether regular
	// expressions may be pushed down
	dialect    string
	allowRegex bool
	// collections maps list fields to child tables (see Collection).
	collections map[string]Collection
}

func (e *Engine) newSession(ctx context.Context, store *Store, req *Request) *Session {
	now := req.Time
	if now.IsZero() {
		now = e.now()
	}
	s := &Session{
		eng:      e,
		ctx:      ctx,
		store:    store,
		req:      req,
		now:      now.UTC(),
		memo:     map[string]*factMemo{},
		resolved: map[string]any{},
		deps:     map[string]FactRef{},
		entities: map[string]struct{}{},
	}
	s.base = s.buildBase()
	return s
}

var weekdays = [...]string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

func (s *Session) buildBase() map[string]any {
	r := s.req
	subj := map[string]any{}
	roles := append([]string(nil), r.Subject.Roles...)
	if rec, ok := s.store.Subject(r.Subject.ID); ok {
		for k, v := range rec.Attrs {
			subj[k] = v
		}
		roles = append(roles, rec.Roles...)
		if r.Subject.Type == "" {
			subj["type"] = rec.Type
		}
	}
	for k, v := range r.Subject.Attrs {
		subj[k] = v
	}
	subj["id"] = r.Subject.ID
	if r.Subject.Type != "" {
		subj["type"] = r.Subject.Type
	}
	subj["roles"] = toAnySlice(dedupe(roles))

	res := map[string]any{}
	if rec, ok := s.store.Resource(r.Resource.Type, r.Resource.ID); ok {
		for k, v := range rec.Attrs {
			res[k] = v
		}
	}
	for k, v := range r.Resource.Attrs {
		res[k] = v
	}
	res["type"] = r.Resource.Type
	res["id"] = r.Resource.ID
	res["key"] = r.Resource.Key()

	env := map[string]any{}
	for k, v := range r.Env {
		env[k] = v
	}
	env["time"] = s.now.Format(time.RFC3339)
	env["date"] = s.now.Format("2006-01-02")
	env["hour"] = int64(s.now.Hour())
	env["minute_of_day"] = int64(s.now.Hour()*60 + s.now.Minute())
	env["weekday"] = weekdays[s.now.Weekday()]

	base := map[string]any{
		"subject":  subj,
		"resource": res,
		"env":      env,
		"action":   r.Action,
		"tenant":   r.Tenant,
	}
	for ns, vals := range r.Context {
		base[ns] = copyMap(vals)
	}
	return base
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Now is the decision clock.
func (s *Session) Now() time.Time { return s.now }

// Request returns the request being decided.
func (s *Session) Request() *Request { return s.req }

// Store returns the fact store the session reads.
func (s *Session) Store() *Store { return s.store }

// Context returns the request context.
func (s *Session) Context() context.Context { return s.ctx }

// lookupPath walks a dotted path through nested maps.
func lookupPath(vars map[string]any, path string) (any, bool) {
	var cur any = vars
	for _, p := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[p]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func setPath(vars map[string]any, path string, v any) {
	parts := strings.Split(path, ".")
	cur := vars
	for i, p := range parts {
		if i == len(parts)-1 {
			cur[p] = v
			return
		}
		next, ok := cur[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[p] = next
		}
		cur = next
	}
}

// Lookup resolves a dotted path (or a quoted literal) against the request
// variables and any facts resolved so far.
func (s *Session) Lookup(expr string) (any, bool) {
	expr = strings.TrimSpace(expr)
	if len(expr) >= 2 && (expr[0] == '"' || expr[0] == '\'') && expr[len(expr)-1] == expr[0] {
		return expr[1 : len(expr)-1], true
	}
	if v, ok := lookupPath(s.base, expr); ok {
		return v, true
	}
	s.mu.Lock()
	v, ok := s.resolved[expr]
	s.mu.Unlock()
	return v, ok
}

// LookupString is Lookup coerced to a string.
func (s *Session) LookupString(expr string) (string, bool) {
	v, ok := s.Lookup(expr)
	if !ok {
		return "", false
	}
	return fmt.Sprint(v), true
}

var refPattern = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+`)

// refsIn returns the dotted references mentioned in an expression.
func refsIn(expr string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range refPattern.FindAllString(stripQuoted(expr), -1) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

func stripQuoted(s string) string {
	var b strings.Builder
	var q rune
	for _, r := range s {
		switch {
		case q != 0:
			if r == q {
				q = 0
			}
		case r == '"' || r == '\'' || r == '`':
			q = r
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Resolve makes sure each fact path is present in the session variables,
// fetching it from the source that provides it. Paths the request already
// carries are left alone. It returns the paths that could not be found.
func (s *Session) Resolve(paths []string) []string {
	var missing []string
	for _, p := range paths {
		if _, ok := lookupPath(s.base, p); ok {
			continue
		}
		s.mu.Lock()
		_, done := s.resolved[p]
		s.mu.Unlock()
		if done {
			continue
		}
		if !s.resolveOne(p) {
			missing = append(missing, p)
		}
	}
	return missing
}

func (s *Session) resolveOne(path string) bool {
	// Try the path itself, then progressively shorter prefixes: a source that
	// provides "subject.shift" also answers "subject.shift.start".
	parts := strings.Split(path, ".")
	for n := len(parts); n >= 2; n-- {
		cand := strings.Join(parts[:n], ".")
		b := s.eng.bindingFor(cand)
		keyExpr := parts[0] + ".id"
		if b != nil && b.spec.KeyExpr != "" {
			keyExpr = b.spec.KeyExpr
		}
		key, ok := s.LookupString(keyExpr)
		if !ok {
			continue
		}
		res, err := s.fetch(cand, key, b)
		if err != nil || !res.Found || res.Stale {
			continue
		}
		s.mu.Lock()
		s.resolved[cand] = res.Fact.Value
		if cand != path {
			if v, ok := lookupPath(map[string]any{"v": res.Fact.Value}, "v."+strings.Join(parts[n:], ".")); ok {
				s.resolved[path] = v
			}
		}
		s.mu.Unlock()
		return true
	}
	return false
}

// Vars returns the variables for evaluating an expression that needs the given
// fact paths. The result is private to the caller.
func (s *Session) Vars(needs []string) (map[string]any, []string) {
	missing := s.Resolve(needs)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.resolved) == 0 {
		return copyMap(s.base), missing
	}
	vars := copyMap(s.base)
	keys := make([]string, 0, len(s.resolved))
	for k := range s.resolved {
		keys = append(keys, k)
	}
	sort.Strings(keys) // shorter paths first so nested values layer correctly
	for _, k := range keys {
		setPath(vars, k, s.resolved[k])
	}
	return vars, missing
}

// Fetch reads one fact (memoized for the decision) and records it as a
// dependency.
func (s *Session) Fetch(path, key string) (FactResult, error) {
	return s.fetch(path, key, s.eng.bindingFor(path))
}

func (s *Session) fetch(path, key string, b *binding) (FactResult, error) {
	mk := factKey(path, key)
	s.mu.Lock()
	m := s.memo[mk]
	if m == nil {
		m = &factMemo{}
		s.memo[mk] = m
	}
	s.mu.Unlock()
	m.once.Do(func() { m.res, m.err = s.fetchUncached(path, key, b) })
	if m.err == nil && m.res.Found {
		s.recordDep(m.res)
	}
	return m.res, m.err
}

func (s *Session) fetchUncached(path, key string, b *binding) (FactResult, error) {
	var (
		f     Fact
		found bool
		err   error
	)
	if ctxVal, ok := s.contextFact(path); ok {
		f, found = Fact{Path: path, Key: key, Value: ctxVal, Source: "request", ObservedAt: s.now}, true
	} else if b != nil && b.spec.Kind == "external" && b.ext != nil {
		ck := b.spec.Name + "\x00" + factKey(path, key)
		if b.spec.TTL > 0 {
			if e, ok := s.eng.cache.get(ck, s.now); ok {
				f, found = e.fact, e.found
				goto done
			}
		}
		f, found, err = b.ext.Fetch(s.ctx, path, key)
		if err != nil {
			return FactResult{}, fmt.Errorf("source %s: %w", b.spec.Name, err)
		}
		if f.Source == "" {
			f.Source = b.spec.Name
		}
		if b.spec.TTL > 0 {
			s.eng.cache.put(ck, cacheEntry{fact: f, found: found, expires: s.now.Add(b.spec.TTL)})
		}
	} else {
		f, found = s.store.Fact(path, key)
		if found && f.Source == "" && b != nil {
			f.Source = b.spec.Name
		}
	}
done:
	res := FactResult{Fact: f, Found: found}
	if found {
		if !f.ObservedAt.IsZero() {
			res.Age = s.now.Sub(f.ObservedAt)
			if res.Age < 0 {
				res.Age = 0
			}
		}
		if b != nil && b.spec.MaxAge > 0 && res.Age > b.spec.MaxAge {
			res.Stale = true
		}
	}
	return res, nil
}

// contextFact answers from request-supplied namespaces, which win over sources.
func (s *Session) contextFact(path string) (any, bool) {
	parts := strings.SplitN(path, ".", 2)
	if len(parts) != 2 {
		return nil, false
	}
	ns, ok := s.req.Context[parts[0]]
	if !ok {
		return nil, false
	}
	return lookupPath(ns, parts[1])
}

func (s *Session) recordDep(r FactResult) {
	conf := r.Fact.Confidence
	if conf == 0 {
		conf = 1
	}
	ref := FactRef{
		Path: r.Fact.Path, Key: r.Fact.Key, Source: r.Fact.Source, Rev: r.Fact.Rev,
		ObservedAt: r.Fact.ObservedAt, Age: r.Age, Confidence: conf,
	}
	s.mu.Lock()
	s.deps[factKey(ref.Path, ref.Key)] = ref
	s.entities[ref.Key] = struct{}{}
	s.mu.Unlock()
}

// Touch records entity ids a decision depends on, so leases can be revoked
// when something about them changes.
func (s *Session) Touch(ids ...string) {
	s.mu.Lock()
	for _, id := range ids {
		if id != "" {
			s.entities[id] = struct{}{}
		}
	}
	s.mu.Unlock()
}

func (s *Session) depsList() []FactRef {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]FactRef, 0, len(s.deps))
	for _, d := range s.deps {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func (s *Session) entityList() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.entities)+2)
	for e := range s.entities {
		out = append(out, e)
	}
	out = append(out, s.req.Subject.ID, s.req.Resource.ID)
	sort.Strings(out)
	return dedupe(out)
}

// usable applies a rule's freshness and confidence requirements to a fetched
// fact. A fact that is missing, stale or too uncertain yields StUnknown, which
// the algebra treats fail-closed.
func (s *Session) usable(rule *Rule, res FactResult, path string) (Status, string) {
	if !res.Found {
		return StUnknown, "no fact " + path
	}
	if res.Stale {
		return StUnknown, fmt.Sprintf("stale fact %s: age %s exceeds source max_age", path, res.Age.Round(time.Second))
	}
	if rule != nil && rule.Fresh > 0 && !res.Fact.ObservedAt.IsZero() && res.Age > rule.Fresh {
		return StUnknown, fmt.Sprintf("stale fact %s: age %s exceeds fresh %s", path, res.Age.Round(time.Second), rule.Fresh)
	}
	conf := res.Fact.Confidence
	if conf == 0 {
		conf = 1
	}
	if rule != nil && rule.MinConf > 0 && conf < rule.MinConf {
		return StUnknown, fmt.Sprintf("low-confidence fact %s: %.2f below %.2f", path, conf, rule.MinConf)
	}
	return StPass, ""
}

func refOf(r FactResult) FactRef {
	conf := r.Fact.Confidence
	if conf == 0 {
		conf = 1
	}
	return FactRef{Path: r.Fact.Path, Key: r.Fact.Key, Source: r.Fact.Source, Rev: r.Fact.Rev,
		ObservedAt: r.Fact.ObservedAt, Age: r.Age, Confidence: conf}
}
