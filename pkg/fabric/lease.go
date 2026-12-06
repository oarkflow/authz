package fabric

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/bcl"
)

// Lease is the validity a decision carries. An allow is not a permanent fact:
// it lasts until its TTL ends or until something it depended on changes, and
// the enforcement point can ask whether it still holds.
type Lease struct {
	ID            string
	Subject       string
	Action        string
	Resource      string
	Policy        string
	Clause        string
	IssuedAt      time.Time
	ExpiresAt     time.Time
	RevokeOn      []string
	Entities      []string
	Token         string
	Revoked       bool
	RevokedReason string
	RevokedAt     time.Time
}

// Revocation is published when a lease is revoked.
type Revocation struct {
	Lease  Lease
	Reason string
	At     time.Time
}

// LeaseManager tracks active leases and revokes them as facts change.
type LeaseManager struct {
	mu     sync.Mutex
	eng    *Engine
	leases map[string]*Lease
	subs   []func(Revocation)
}

func newLeaseManager(e *Engine) *LeaseManager {
	return &LeaseManager{eng: e, leases: map[string]*Lease{}}
}

// terms builds the lease a decision would carry.
func (m *LeaseManager) terms(d *Decision, p *Policy, sess *Session) *Lease {
	max := m.eng.Config().MaxLease
	ttl := p.Lease.TTL
	if ttl <= 0 || ttl > max {
		ttl = max
	}
	return &Lease{
		ID:        "L-" + strings.TrimPrefix(d.ID, "d-"),
		Subject:   d.Request.Subject.ID,
		Action:    d.Request.Action,
		Resource:  d.Request.Resource.Key(),
		Policy:    d.Policy,
		Clause:    d.Clause,
		IssuedAt:  d.Time,
		ExpiresAt: d.Time.Add(ttl),
		RevokeOn:  append([]string(nil), p.Lease.RevokeOn...),
		Entities:  sess.entityList(),
		Token:     d.Token,
	}
}

func (m *LeaseManager) register(l *Lease) {
	cp := *l
	m.mu.Lock()
	m.leases[cp.ID] = &cp
	m.mu.Unlock()
}

// OnRevoke registers a callback fired when a lease is revoked, so enforcement
// points can drop sessions immediately rather than waiting for the TTL.
func (m *LeaseManager) OnRevoke(fn func(Revocation)) {
	m.mu.Lock()
	m.subs = append(m.subs, fn)
	m.mu.Unlock()
}

// Get returns a copy of a lease.
func (m *LeaseManager) Get(id string) (Lease, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.leases[id]
	if !ok {
		return Lease{}, false
	}
	return *l, true
}

// Valid reports whether a lease still holds, with the reason when it does not.
func (m *LeaseManager) Valid(id string) (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.leases[id]
	switch {
	case !ok:
		return false, "unknown lease"
	case l.Revoked:
		return false, "revoked: " + l.RevokedReason
	case !m.eng.now().Before(l.ExpiresAt):
		return false, "expired at " + l.ExpiresAt.Format(time.RFC3339)
	}
	return true, ""
}

// Active lists leases that are neither revoked nor expired.
func (m *LeaseManager) Active() []Lease {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.eng.now()
	var out []Lease
	for _, l := range m.leases {
		if !l.Revoked && now.Before(l.ExpiresAt) {
			out = append(out, *l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Revoke revokes one lease.
func (m *LeaseManager) Revoke(id, reason string) bool {
	m.mu.Lock()
	l, ok := m.leases[id]
	if !ok || l.Revoked {
		m.mu.Unlock()
		return false
	}
	l.Revoked, l.RevokedReason, l.RevokedAt = true, reason, m.eng.now()
	rev := Revocation{Lease: *l, Reason: reason, At: l.RevokedAt}
	subs := append([]func(Revocation){}, m.subs...)
	m.mu.Unlock()
	for _, fn := range subs {
		fn(rev)
	}
	return true
}

func isCondition(s string) bool { return strings.ContainsAny(s, " <>=!") }

// onChange revokes leases whose revoke_on triggers match a store change and
// that depend on one of the entities the change touched.
func (m *LeaseManager) onChange(c Change) {
	m.mu.Lock()
	type hit struct{ id, reason string }
	var hits []hit
	for id, l := range m.leases {
		if l.Revoked {
			continue
		}
		if len(c.Entities) > 0 && !overlaps(l.Entities, c.Entities) {
			continue
		}
		for _, trig := range l.RevokeOn {
			if reason, ok := triggerMatches(trig, c); ok {
				hits = append(hits, hit{id, reason})
				break
			}
		}
	}
	m.mu.Unlock()
	sort.Slice(hits, func(i, j int) bool { return hits[i].id < hits[j].id })
	for _, h := range hits {
		m.Revoke(h.id, h.reason)
	}
}

func triggerMatches(trig string, c Change) (string, bool) {
	if !isCondition(trig) {
		for _, n := range c.Names {
			if n == trig {
				return "event " + trig, true
			}
		}
		return "", false
	}
	if c.Vars == nil {
		return "", false
	}
	v, err := bcl.Eval(trig, c.Vars)
	if err != nil {
		return "", false
	}
	if b, ok := v.(bool); ok && b {
		return fmt.Sprintf("condition %s", trig), true
	}
	return "", false
}

func overlaps(a, b []string) bool {
	set := make(map[string]struct{}, len(a))
	for _, x := range a {
		set[x] = struct{}{}
	}
	for _, y := range b {
		if _, ok := set[y]; ok {
			return true
		}
	}
	return false
}
