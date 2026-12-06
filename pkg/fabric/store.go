package fabric

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Fact is one observation the engine may reason over. Facts are typed by Path
// (for example "session.risk" or "consent"), scoped to an entity by Key (a
// session id, a patient id, a user id) and carry provenance so a decision can
// say exactly what it relied on and how fresh it was.
type Fact struct {
	Path       string
	Key        string
	Value      any
	Source     string
	ObservedAt time.Time // zero means "observed whenever it is read"
	Confidence float64   // 0 is treated as 1
	Rev        uint64
}

// Edge is a typed relationship between two entities (the ReBAC shape).
type Edge struct {
	From    string
	Rel     string
	To      string
	Expires time.Time
	Rev     uint64
}

// ACLEntry is a direct grant or denial on a resource (the ACL shape).
type ACLEntry struct {
	ID       string
	Subject  string // user id, or "*"
	Action   string // action name or "*"
	Resource string // resource key glob
	Deny     bool
	Expires  time.Time
}

// Approval is one approver's sign-off for a requester doing an action on a
// resource (the human-in-the-loop shape).
type Approval struct {
	ID        string
	Requester string
	Action    string
	Resource  string
	Approver  string
	Role      string
	GrantedAt time.Time
	Expires   time.Time
	Revoked   bool
}

// SubjectRecord is the attribute record for a principal.
type SubjectRecord struct {
	ID    string
	Type  string
	Roles []string
	Attrs map[string]any
}

// ResourceRecord is the attribute record for a resource.
type ResourceRecord struct {
	Type  string
	ID    string
	Attrs map[string]any
}

// Change describes a mutation of the store. Lease revocation is driven by it.
type Change struct {
	Kind     string
	Names    []string       // event names this change answers to, e.g. "consent.changed"
	Entities []string       // entity ids touched by the change
	Vars     map[string]any // values, shaped like expression variables, for revoke_on conditions
}

// Store is the in-memory fact store. It is safe for concurrent use. Every
// mutation advances a monotonic revision that decisions carry as a
// consistency token.
type Store struct {
	mu        sync.RWMutex
	rev       uint64
	subjects  map[string]SubjectRecord
	resources map[string]ResourceRecord
	facts     map[string]Fact
	edges     []Edge
	acls      []ACLEntry
	approvals map[string]Approval
	counters  map[string][]time.Time
	subs      []func(Change)
	dur       *durable
	jr        *journal
}

// NewStore returns an empty store.
func NewStore() *Store {
	return &Store{
		subjects:  map[string]SubjectRecord{},
		resources: map[string]ResourceRecord{},
		facts:     map[string]Fact{},
		approvals: map[string]Approval{},
		counters:  map[string][]time.Time{},
	}
}

// Rev returns the current revision.
func (s *Store) Rev() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rev
}

// Subscribe registers a callback invoked synchronously after every mutation.
func (s *Store) Subscribe(fn func(Change)) {
	s.mu.Lock()
	s.subs = append(s.subs, fn)
	s.mu.Unlock()
}

func (s *Store) emit(c Change) {
	s.mu.RLock()
	subs := append([]func(Change){}, s.subs...)
	s.mu.RUnlock()
	for _, fn := range subs {
		fn(c)
	}
}

func factKey(path, key string) string { return path + "\x00" + key }

// nestPath builds {"a": {"b": v}} from "a.b".
func nestPath(path string, v any) map[string]any {
	parts := strings.Split(path, ".")
	out := map[string]any{}
	cur := out
	for i, p := range parts {
		if i == len(parts)-1 {
			cur[p] = v
			break
		}
		next := map[string]any{}
		cur[p] = next
		cur = next
	}
	return out
}

// PutSubject creates or replaces a subject record.
func (s *Store) PutSubject(r SubjectRecord) {
	s.mu.Lock()
	s.rev++
	s.subjects[r.ID] = r
	s.logLocked(func(w *writer) { writeSubject(w, r) })
	s.mu.Unlock()
	vars := map[string]any{"subject": mergeMaps(map[string]any{"id": r.ID, "roles": toAnySlice(r.Roles)}, r.Attrs)}
	s.emit(Change{Kind: "subject", Names: []string{"subject.changed"}, Entities: []string{r.ID}, Vars: vars})
}

// Subject returns a subject record.
func (s *Store) Subject(id string) (SubjectRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.subjects[id]
	return r, ok
}

// Subjects lists subject records sorted by id.
func (s *Store) Subjects() []SubjectRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SubjectRecord, 0, len(s.subjects))
	for _, r := range s.subjects {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// PutResource creates or replaces a resource record.
func (s *Store) PutResource(r ResourceRecord) {
	s.mu.Lock()
	s.rev++
	s.resources[r.Type+":"+r.ID] = r
	s.logLocked(func(w *writer) { writeResource(w, r) })
	s.mu.Unlock()
	s.emit(Change{Kind: "resource", Names: []string{"resource.changed"}, Entities: []string{r.ID, r.Type + ":" + r.ID}})
}

// Resources lists the resource records of a type (all types when typ is empty),
// sorted by type and id.
func (s *Store) Resources(typ string) []ResourceRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ResourceRecord, 0, len(s.resources))
	for _, r := range s.resources {
		if typ == "" || r.Type == typ {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Resource returns a resource record.
func (s *Store) Resource(typ, id string) (ResourceRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.resources[typ+":"+id]
	return r, ok
}

// PutFact stores a fact and returns it with its revision assigned.
func (s *Store) PutFact(f Fact) Fact {
	s.mu.Lock()
	s.rev++
	f.Rev = s.rev
	s.facts[factKey(f.Path, f.Key)] = f
	s.logLocked(func(w *writer) { writeFact(w, f) })
	s.mu.Unlock()
	vars := nestPath(f.Path, f.Value)
	vars["value"] = f.Value
	s.emit(Change{Kind: "fact", Names: []string{f.Path + ".changed", f.Path}, Entities: []string{f.Key}, Vars: vars})
	return f
}

// DeleteFact removes a fact.
func (s *Store) DeleteFact(path, key string) bool {
	s.mu.Lock()
	_, ok := s.facts[factKey(path, key)]
	if ok {
		s.rev++
		delete(s.facts, factKey(path, key))
		s.logLocked(func(w *writer) {
			w.open("delete_fact", path+"|"+key)
			w.attr("path", path)
			w.attr("key", key)
			w.close()
		})
	}
	s.mu.Unlock()
	if ok {
		s.emit(Change{Kind: "fact", Names: []string{path + ".changed", path, path + ".deleted"}, Entities: []string{key}, Vars: map[string]any{"deleted": true}})
	}
	return ok
}

// Fact returns one fact.
func (s *Store) Fact(path, key string) (Fact, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.facts[factKey(path, key)]
	return f, ok
}

// FactsByPath lists every fact under a path, sorted by key.
func (s *Store) FactsByPath(path string) []Fact {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Fact
	for _, f := range s.facts {
		if f.Path == path {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// AddEdge adds a relationship edge.
func (s *Store) AddEdge(e Edge) {
	s.mu.Lock()
	s.rev++
	e.Rev = s.rev
	s.logLocked(func(w *writer) { writeEdge(w, e) })
	for i, ex := range s.edges {
		if ex.From == e.From && ex.Rel == e.Rel && ex.To == e.To {
			s.edges[i] = e
			s.mu.Unlock()
			s.emit(edgeChange(e))
			return
		}
	}
	s.edges = append(s.edges, e)
	s.mu.Unlock()
	s.emit(edgeChange(e))
}

// RemoveEdge removes a relationship edge.
func (s *Store) RemoveEdge(from, rel, to string) bool {
	s.mu.Lock()
	removed := false
	for i, ex := range s.edges {
		if ex.From == from && ex.Rel == rel && ex.To == to {
			s.edges = append(s.edges[:i], s.edges[i+1:]...)
			s.rev++
			s.logLocked(func(w *writer) {
				w.open("remove_edge", from+"|"+rel+"|"+to)
				w.attr("from", from)
				w.attr("rel", rel)
				w.attr("to", to)
				w.close()
			})
			removed = true
			break
		}
	}
	s.mu.Unlock()
	if removed {
		s.emit(edgeChange(Edge{From: from, Rel: rel, To: to}))
	}
	return removed
}

func edgeChange(e Edge) Change {
	return Change{
		Kind:     "edge",
		Names:    []string{e.Rel + ".changed", "edge.changed"},
		Entities: []string{e.From, e.To},
		Vars:     map[string]any{"edge": map[string]any{"from": e.From, "rel": e.Rel, "to": e.To}},
	}
}

// Edges returns a snapshot of the edges that are valid at t.
func (s *Store) Edges(t time.Time) []Edge {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Edge, 0, len(s.edges))
	for _, e := range s.edges {
		if !e.Expires.IsZero() && !t.Before(e.Expires) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// AddACL adds an ACL entry.
func (s *Store) AddACL(a ACLEntry) {
	s.mu.Lock()
	s.rev++
	s.acls = append(s.acls, a)
	s.logLocked(func(w *writer) { writeACL(w, a) })
	s.mu.Unlock()
	s.emit(Change{Kind: "acl", Names: []string{"acl.changed"}, Entities: []string{a.Subject, a.Resource}})
}

// ACLs returns a snapshot of the ACL entries.
func (s *Store) ACLs() []ACLEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]ACLEntry(nil), s.acls...)
}

// PutApproval records or replaces an approval.
func (s *Store) PutApproval(a Approval) {
	s.mu.Lock()
	s.rev++
	s.approvals[a.ID] = a
	s.logLocked(func(w *writer) { writeApproval(w, a) })
	s.mu.Unlock()
	s.emit(Change{Kind: "approval", Names: []string{"approval.changed"}, Entities: []string{a.Requester, a.Approver, a.Resource}})
}

// RevokeApproval marks an approval revoked.
func (s *Store) RevokeApproval(id string) bool {
	s.mu.Lock()
	a, ok := s.approvals[id]
	if ok {
		a.Revoked = true
		s.approvals[id] = a
		s.rev++
		s.logLocked(func(w *writer) {
			w.open("revoke_approval", id)
			w.close()
		})
	}
	s.mu.Unlock()
	if ok {
		s.emit(Change{Kind: "approval", Names: []string{"approval.changed", "approval.revoked"}, Entities: []string{a.Requester, a.Approver, a.Resource}})
	}
	return ok
}

// Approvals returns a snapshot of all approvals, sorted by id.
func (s *Store) Approvals() []Approval {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Approval, 0, len(s.approvals))
	for _, a := range s.approvals {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// RecordCount notes one event for a named counter and key.
func (s *Store) RecordCount(name, key string, at time.Time) {
	s.mu.Lock()
	k := factKey(name, key)
	s.counters[k] = append(s.counters[k], at)
	s.logLocked(func(w *writer) {
		w.open("counter", name+"|"+key)
		w.attr("name", name)
		w.attr("key", key)
		w.attr("at", []any{at.UTC().Format(time.RFC3339Nano)})
		w.close()
	})
	s.mu.Unlock()
	s.emit(Change{Kind: "counter", Names: []string{"counter.changed"}, Entities: []string{key}})
}

// CountSince returns how many events a counter holds in (since, now].
func (s *Store) CountSince(name, key string, since time.Time) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, t := range s.counters[factKey(name, key)] {
		if t.After(since) {
			n++
		}
	}
	return n
}

// SeedCount records n events at a time, used for loading scenarios.
func (s *Store) SeedCount(name, key string, n int, at time.Time) {
	for i := 0; i < n; i++ {
		s.RecordCount(name, key, at)
	}
}

// Clone deep-copies the store (without subscribers) so what-if analysis and
// scenario overlays never touch live state.
func (s *Store) Clone() *Store {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := NewStore()
	c.rev = s.rev
	for k, v := range s.subjects {
		v.Attrs = copyMap(v.Attrs)
		v.Roles = append([]string(nil), v.Roles...)
		c.subjects[k] = v
	}
	for k, v := range s.resources {
		v.Attrs = copyMap(v.Attrs)
		c.resources[k] = v
	}
	for k, v := range s.facts {
		c.facts[k] = v
	}
	c.edges = append([]Edge(nil), s.edges...)
	c.acls = append([]ACLEntry(nil), s.acls...)
	for k, v := range s.approvals {
		c.approvals[k] = v
	}
	for k, v := range s.counters {
		c.counters[k] = append([]time.Time(nil), v...)
	}
	return c
}

func copyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if sub, ok := v.(map[string]any); ok {
			out[k] = copyMap(sub)
			continue
		}
		out[k] = v
	}
	return out
}

func mergeMaps(base map[string]any, over map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(over))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		out[k] = v
	}
	return out
}

func toAnySlice(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

func (f Fact) String() string {
	return fmt.Sprintf("%s[%s]=%v", f.Path, f.Key, f.Value)
}
