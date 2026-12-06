package fabric

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oarkflow/bcl"
)

var bg = context.Background()

func mustLoad(t *testing.T, dir string) *System {
	t.Helper()
	sys, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return sys
}

// chartReq builds a request from the hospital's read-chart template: nothing
// about it is written in the BCL, the test passes the values.
func chartReq(t testing.TB, sys *System, user, patient string, more ...Inputs) *Request {
	t.Helper()
	in := mergeInputs(Inputs{"user": user, "patient": patient}, more...)
	r, err := sys.Request("read-chart", in)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func mustBCL(t *testing.T, name, src string) {
	t.Helper()
	if _, err := bcl.CompileBytes([]byte(src), &bcl.Options{DisableInterpolation: true}); err != nil {
		t.Fatalf("%s is not valid BCL: %v\n%s", name, err, src)
	}
}

// ---- the shipped examples --------------------------------------------------

func TestExampleScenarios(t *testing.T) {
	for _, dir := range []string{"hospital", "documents", "catalog", "plugins"} {
		t.Run(dir, func(t *testing.T) {
			sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", dir))
			results, err := sys.RunScenarios(bg)
			if err != nil {
				t.Fatal(err)
			}
			if len(results) == 0 {
				t.Fatal("no scenarios")
			}
			for _, r := range results {
				if !r.Passed {
					t.Errorf("%s: %v", r.Name, r.Failures)
				}
			}
		})
	}
}

func TestExampleInvariantsHold(t *testing.T) {
	for _, dir := range []string{"hospital", "documents"} {
		sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", dir))
		n := 0
		for _, p := range sys.Engine.Policies() {
			for _, r := range sys.Engine.Verify(p) {
				n++
				if !r.Holds {
					t.Errorf("%s/%s violated: %v (%s)", dir, r.Invariant, r.Counterexample, r.Note)
				}
			}
		}
		if n == 0 {
			t.Errorf("%s: no invariants verified", dir)
		}
	}
}

func TestExamplesLintClean(t *testing.T) {
	for _, dir := range []string{"hospital", "documents"} {
		sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", dir))
		for _, p := range sys.Engine.Policies() {
			for _, f := range Lint(p) {
				if f.Severity == "warn" {
					t.Errorf("%s: %s: %s", dir, f.Code, f.Message)
				}
			}
		}
	}
}

// ---- BCL only --------------------------------------------------------------

func TestOnlyBCL(t *testing.T) {
	banned := []string{`"encoding/json"`, `"encoding/xml"`, `"encoding/gob"`, `"encoding/csv"`, "yaml", "toml", "json"}
	var goFiles []string
	for _, pat := range []string{"*.go", filepath.Join("wasm", "*.go"), filepath.Join("..", "..", "cmd", "fabric", "*.go")} {
		m, _ := filepath.Glob(pat)
		goFiles = append(goFiles, m...)
	}
	for _, f := range goFiles {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), `"`) { // import lines only
				continue
			}
			for _, bad := range banned {
				if strings.Contains(strings.ToLower(line), bad) {
					t.Errorf("%s imports a non-BCL format: %s", f, strings.TrimSpace(line))
				}
			}
		}
	}
	root := filepath.Join("..", "..", "examples", "fabric")
	nested := regexp.MustCompile(`\[\s*\[`)
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		ext := filepath.Ext(path)
		// plugins are compiled modules, and the sources they come from sit in
		// a src directory beside them; everything else is BCL
		inSrc := filepath.Base(filepath.Dir(path)) == "src" && (ext == ".c" || ext == ".h" || ext == ".rs" || ext == ".zig")
		// a README explains an example, a .rego file is a Rego plugin's source,
		// and an example's main.go is its runnable Go driver (a program, not
		// configuration)
		doc := ext == ".md" || ext == ".rego" || (filepath.Base(path) == "main.go" && filepath.Dir(filepath.Dir(path)) == root)
		if ext != ".bcl" && ext != ".wasm" && !inSrc && !doc {
			t.Errorf("%s: examples contain only .bcl files (plugin modules with their sources, Rego policies, READMEs)", path)
			return nil
		}
		if ext != ".bcl" {
			return nil
		}
		b, _ := os.ReadFile(path)
		if nested.Match(b) {
			t.Errorf("%s: nested arrays are JSON-shaped; use BCL blocks", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestEdgeListsAreRejected(t *testing.T) {
	_, err := LoadSources(map[string]string{"a.bcl": `edges [["a", "r", "b"]]`})
	if err == nil || !strings.Contains(err.Error(), "edge") {
		t.Fatalf("want a hint to use edge blocks, got %v", err)
	}
}

func TestRenderedOutputIsValidBCL(t *testing.T) {
	sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", "hospital"))
	for _, u := range []string{"u:rao", "u:patel", "u:lee", "u:kim"} {
		d, err := sys.Engine.Check(bg, chartReq(t, sys, u, "8841"))
		if err != nil {
			t.Fatal(err)
		}
		mustBCL(t, "decision "+u, RenderDecision(d))
		mustBCL(t, "compact decision "+u, RenderDecisionWith(d, RenderOptions{Proof: "compact"}))
	}
	results, err := sys.RunScenarios(bg)
	if err != nil {
		t.Fatal(err)
	}
	mustBCL(t, "report", RenderReport(results))
	mustBCL(t, "params", RenderParams(sys.Params()))
	for _, r := range results {
		if r.Filter != nil {
			mustBCL(t, "filter", RenderFilter(r.Filter))
		}
		if r.WhoCan != nil {
			mustBCL(t, "who_can", RenderWhoCan(r.WhoCan))
		}
	}
	mustBCL(t, "policies", RenderPolicySummary(sys.Engine))
	mustBCL(t, "lint", RenderLint(Lint(sys.Engine.Policy("phi-read"))))
	mustBCL(t, "verify", RenderVerify(sys.Engine.Verify(sys.Engine.Policy("phi-read"))))
	enf := NewEnforcer().Enforce(bg, &Decision{Effect: Deny, Reason: "x"}, nil)
	mustBCL(t, "enforcement", RenderEnforcement(enf))
}

func TestRenderEscapesHostileStrings(t *testing.T) {
	d := &Decision{ID: "d-1", Effect: Deny, Reason: "quote \" backslash \\ newline \n ${HOME} tab \t end",
		Request: Request{Subject: Subject{ID: `u:"evil"`}, Action: "read", Resource: Resource{Type: "t", ID: "1"}}}
	mustBCL(t, "hostile decision", RenderDecision(d))
}

// ---- the algebra -----------------------------------------------------------

func TestAlgebra(t *testing.T) {
	st := func(m map[string]Status) func(string) Status {
		return func(n string) Status { return m[n] }
	}
	cases := []struct {
		src  string
		in   map[string]Status
		want Status
	}{
		{"a and b", map[string]Status{"a": StPass, "b": StPass}, StPass},
		{"a and b", map[string]Status{"a": StPass, "b": StChallenge}, StChallenge},
		{"a and b", map[string]Status{"a": StPass, "b": StUnknown}, StUnknown},
		{"a and b", map[string]Status{"a": StFail, "b": StUnknown}, StFail},
		{"a or b", map[string]Status{"a": StFail, "b": StUnknown}, StUnknown},
		{"a or b", map[string]Status{"a": StPending, "b": StChallenge}, StChallenge},
		{"not a", map[string]Status{"a": StFail}, StPass},
		{"not a", map[string]Status{"a": StPending}, StUnknown},
		{"a and (b or c)", map[string]Status{"a": StPass, "b": StFail, "c": StPass}, StPass},
		{"a && !b || c", map[string]Status{"a": StPass, "b": StPass, "c": StPending}, StPending},
		{"atleast(2, a, b, c)", map[string]Status{"a": StPass, "b": StPass, "c": StFail}, StPass},
		{"atleast(2, a, b, c)", map[string]Status{"a": StPass, "b": StChallenge, "c": StFail}, StChallenge},
		{"atleast(2, a, b)", map[string]Status{"a": StPass, "b": StPass}, StPass},
		{"all(a, b)", map[string]Status{"a": StPass, "b": StPass}, StPass},
		{"any(a, b)", map[string]Status{"a": StFail, "b": StPass}, StPass},
		{"none(a, b)", map[string]Status{"a": StFail, "b": StFail}, StPass},
		{"is-clinician and on:shift", map[string]Status{"is-clinician": StPass, "on:shift": StPass}, StPass},
	}
	for _, c := range cases {
		a, err := ParseAlg(c.src)
		if err != nil {
			t.Fatalf("%q: %v", c.src, err)
		}
		if got := a.status(st(c.in)); got != c.want {
			t.Errorf("%q with %v = %s, want %s", c.src, c.in, got, c.want)
		}
		if re, err := ParseAlg(a.String()); err != nil || re.String() != a.String() {
			t.Errorf("%q does not round-trip through String(): %v", c.src, err)
		}
	}
	for _, bad := range []string{"", "a and", "(a", "a b", "atleast(a, b)", "atleast(3, a, b)", "foo(a)", "a & b", "a )"} {
		if _, err := ParseAlg(bad); err == nil {
			t.Errorf("ParseAlg(%q) should fail", bad)
		}
	}
}

func TestLatticeLaws(t *testing.T) {
	all := []Status{StFail, StUnknown, StPending, StChallenge, StPass}
	for _, a := range all {
		for _, b := range all {
			if Meet(a, b) != Meet(b, a) || Join(a, b) != Join(b, a) {
				t.Fatalf("not commutative: %s %s", a, b)
			}
			if Meet(a, Join(a, b)) != a || Join(a, Meet(a, b)) != a {
				t.Fatalf("absorption fails: %s %s", a, b)
			}
			for _, c := range all {
				if Meet(a, Meet(b, c)) != Meet(Meet(a, b), c) || Join(a, Join(b, c)) != Join(Join(a, b), c) {
					t.Fatalf("not associative: %s %s %s", a, b, c)
				}
			}
		}
		if Negate(Negate(a)) != a && (a == StPass || a == StFail) {
			t.Fatalf("negation is not an involution on decided states: %s", a)
		}
	}
}

func TestGraphPatterns(t *testing.T) {
	edges := []Edge{
		{From: "a", Rel: "parent", To: "b"}, {From: "b", Rel: "parent", To: "c"},
		{From: "c", Rel: "owns", To: "doc"}, {From: "x", Rel: "owns", To: "doc"},
	}
	g := newGraphIndex(edges)
	reach := func(pat, from string, hops int) string {
		steps, err := parsePattern(pat)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(g.reachable(steps, from, hops), ",")
	}
	cases := []struct {
		pat, from string
		hops      int
		want      string
	}{
		{"parent* owns", "a", 5, "doc"},
		{"parent+", "a", 5, "b,c"},
		{"parent?", "a", 5, "a,b"},
		{"parent parent", "a", 5, "c"},
		{"parent* owns", "a", 2, ""}, // needs three hops
		{"owns ^owns", "c", 5, "c,x"},
		{"^parent+", "c", 5, "a,b"},
	}
	for _, c := range cases {
		if got := reach(c.pat, c.from, c.hops); got != c.want {
			t.Errorf("%q from %s (hops %d) = %q, want %q", c.pat, c.from, c.hops, got, c.want)
		}
	}
	if _, err := parsePattern(" "); err == nil {
		t.Error("empty pattern should fail")
	}
}

// ---- engine behaviour on small inline policies -----------------------------

const baseEngine = `engine "t" {
  clock 2026-12-07T14:05:00Z
}
obligation "audit" {
  type audit
}
obligation "mfa" {
  type step_up
}
`

func load(t *testing.T, files map[string]string, setup func(*Engine)) *System {
	t.Helper()
	files["00-engine.bcl"] = baseEngine
	sys, err := LoadWith(files, setup)
	if err != nil {
		t.Fatal(err)
	}
	return sys
}

func req(subject, action, resource string) *Request {
	typ, id, _ := strings.Cut(resource, ":")
	return &Request{Subject: Subject{ID: subject}, Action: action, Resource: Resource{Type: typ, ID: id}}
}

func TestDefaultDenyAndAllow(t *testing.T) {
	sys := load(t, map[string]string{"p.bcl": `
policy "p" {
  rule "is-admin" {
    kind rbac
    any ["admin"]
  }
  clause "admins" {
    effect allow
    require is-admin
  }
  always ["audit"]
}
subject "u:a" {
  roles ["admin"]
}
subject "u:b" {
  roles ["user"]
}`}, nil)
	d, _ := sys.Engine.Check(bg, req("u:a", "read", "doc:1"))
	if !d.Allowed() || d.Clause != "admins" || !d.HasObligation("audit") {
		t.Fatalf("admin: %+v", d)
	}
	d, _ = sys.Engine.Check(bg, req("u:b", "read", "doc:1"))
	if d.Allowed() || d.Policy != "" {
		t.Fatalf("user should be denied by default: %+v", d)
	}
	if len(d.Counter) == 0 || d.Counter[0].Needs[0].Rule != "is-admin" {
		t.Fatalf("want a counterfactual naming is-admin, got %+v", d.Counter)
	}
	d, _ = sys.Engine.Check(bg, &Request{Subject: Subject{ID: "u:a"}, Action: "read", Resource: Resource{Type: "doc", ID: "1"}, Tenant: "nowhere"})
	if !d.Allowed() {
		t.Fatalf("policy tenant defaults to *: %+v", d)
	}
	if _, err := sys.Engine.Check(bg, &Request{}); err == nil {
		t.Fatal("an empty request must be an error, not a deny")
	}
}

func TestDenyOverridesAndFirstApplicable(t *testing.T) {
	policy := func(combine string) map[string]string {
		return map[string]string{"p.bcl": fmt.Sprintf(`
policy "p" {
  combine %s
  rule "yes" {
    kind expr
    expr "1 == 1"
  }
  clause "grant" {
    effect allow
    require yes
  }
  clause "block" {
    effect deny
    require yes
  }
}`, combine)}
	}
	d, _ := load(t, policy("deny_overrides"), nil).Engine.Check(bg, req("u", "read", "doc:1"))
	if d.Effect != Deny || d.Clause != "block" {
		t.Fatalf("deny_overrides: %+v", d)
	}
	d, _ = load(t, policy("permit_overrides"), nil).Engine.Check(bg, req("u", "read", "doc:1"))
	if d.Effect != Allow || d.Clause != "grant" {
		t.Fatalf("permit_overrides: %+v", d)
	}
	d, _ = load(t, policy("first_applicable"), nil).Engine.Check(bg, req("u", "read", "doc:1"))
	if d.Effect != Allow || d.Clause != "grant" {
		t.Fatalf("first_applicable picks the first clause: %+v", d)
	}
}

func TestIndeterminateDenyClauseFailsClosed(t *testing.T) {
	policy := `
policy "p" {
  rule "banned" {
    kind expr
    expr "subject.flag.nested.deeper > 3"
    on_missing unknown
  }
  rule "ok" {
    kind expr
    expr "1 == 1"
  }
  clause "ban" {
    effect deny
    require banned
  }
  clause "grant" {
    effect allow
    require ok
  }
}`
	sys := load(t, map[string]string{"p.bcl": policy}, nil)
	d, _ := sys.Engine.Check(bg, req("u", "read", "doc:1"))
	if d.Allowed() {
		t.Fatalf("an unreadable deny clause must not be skipped: %+v", d)
	}
	sys.Engine.SetConfig(EngineConfig{OnIndeterminate: "ignore", Clock: time.Date(2026, 12, 7, 14, 5, 0, 0, time.UTC)})
	d, _ = sys.Engine.Check(bg, req("u", "read", "doc:1"))
	if !d.Allowed() {
		t.Fatalf("with on_indeterminate ignore the grant applies: %+v", d)
	}
}

func TestCounterCommitsOnlyOnAuthorize(t *testing.T) {
	sys := load(t, map[string]string{"p.bcl": `
policy "p" {
  rule "quota" {
    kind counter
    name "reads"
    window "1h"
    limit 2
  }
  clause "grant" {
    effect allow
    require quota
  }
}`}, nil)
	for i := 0; i < 5; i++ {
		if d, _ := sys.Engine.Check(bg, req("u", "read", "doc:1")); !d.Allowed() {
			t.Fatal("Check must not consume quota")
		}
	}
	for i := 0; i < 2; i++ {
		if d, _ := sys.Engine.Authorize(bg, req("u", "read", "doc:1")); !d.Allowed() {
			t.Fatalf("authorize %d should pass", i)
		}
	}
	d, _ := sys.Engine.Authorize(bg, req("u", "read", "doc:1"))
	if d.Allowed() {
		t.Fatal("third authorize should hit the quota")
	}
	if d, _ := sys.Engine.Authorize(bg, req("other", "read", "doc:1")); !d.Allowed() {
		t.Fatal("quota is per subject")
	}
}

func TestWhatIfDoesNotTouchLiveState(t *testing.T) {
	sys, err := LoadDir(filepath.Join("..", "..", "examples", "fabric", "hospital"))
	if err != nil {
		t.Fatal(err)
	}
	before := sys.Store.Rev()
	r := chartReq(t, sys, "u:rao", "8841")
	d, err := sys.Engine.WhatIf(bg, r, func(s *Store) {
		s.PutSubject(SubjectRecord{ID: "u:rao", Roles: []string{"physician"}, Attrs: map[string]any{"status": "suspended"}})
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Allowed() || d.Clause != "hard-stop" {
		t.Fatalf("what-if suspension should deny: %+v", d)
	}
	if sys.Store.Rev() != before {
		t.Fatal("what-if mutated the live store")
	}
	if d, _ := sys.Engine.Check(bg, r); !d.Allowed() {
		t.Fatalf("live decision changed: %+v", d)
	}
}

func TestConsistencyToken(t *testing.T) {
	sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", "hospital"))
	r := *chartReq(t, sys, "u:rao", "8841")
	r.MinRevision = sys.Store.Rev() + 100
	if _, err := sys.Engine.Check(bg, &r); !errors.Is(err, ErrStale) {
		t.Fatalf("want ErrStale, got %v", err)
	}
	r.MinRevision = sys.Store.Rev()
	d, err := sys.Engine.Check(bg, &r)
	if err != nil || !strings.HasPrefix(d.Token, fmt.Sprintf("ft_%d_", sys.Store.Rev())) {
		t.Fatalf("token %q err %v", d.Token, err)
	}
	d2, _ := sys.Engine.Check(bg, &r)
	if d.Token != d2.Token {
		t.Fatal("same facts must give the same token")
	}
	sys.Store.PutFact(Fact{Path: "session.risk", Key: "s-77", Value: 0.2, Confidence: 0.9})
	d3, _ := sys.Engine.Check(bg, &r)
	if d3.Token == d.Token {
		t.Fatal("changed facts must change the token")
	}
}

func TestParallelMatchesSequential(t *testing.T) {
	dir := filepath.Join("..", "..", "examples", "fabric", "hospital")
	seq, par := mustLoad(t, dir), mustLoad(t, dir)
	cfg := par.Engine.Config()
	cfg.Parallel = true
	seq.Engine.SetConfig(func() EngineConfig { c := cfg; c.Parallel = false; return c }())
	par.Engine.SetConfig(cfg)
	scs, err := seq.Scenarios()
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range scs {
		if sc.Request == nil || sc.Overlay != nil {
			continue
		}
		a, _ := seq.Engine.Check(bg, sc.Request)
		b, _ := par.Engine.Check(bg, sc.Request)
		if a.Effect != b.Effect || a.Clause != b.Clause || strings.Join(a.ObligationNames(), ",") != strings.Join(b.ObligationNames(), ",") {
			t.Errorf("%s: sequential %s/%s vs parallel %s/%s", sc.Name, a.Effect, a.Clause, b.Effect, b.Clause)
		}
	}
}

func TestConcurrentChecksAreRaceFree(t *testing.T) {
	sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", "hospital"))
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 20; j++ {
				for _, u := range []string{"u:rao", "u:kim", "u:patel"} {
					r, err := sys.Request("read-chart", Inputs{"user": u, "patient": "8841"})
					if err != nil {
						t.Error(err)
						return
					}
					if _, err := sys.Engine.Authorize(bg, r); err != nil {
						t.Error(err)
					}
				}
				sys.Store.PutFact(Fact{Path: "session.risk", Key: "s-77", Value: 0.3, Confidence: 0.9})
			}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
}

// ---- leases ----------------------------------------------------------------

func TestLeaseRevokedByEventAndCondition(t *testing.T) {
	sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", "hospital"))
	var revoked []string
	sys.Engine.Leases().OnRevoke(func(r Revocation) { revoked = append(revoked, r.Reason) })

	grant := func() *Lease {
		d, err := sys.Engine.Authorize(bg, chartReq(t, sys, "u:rao", "8841"))
		if err != nil || !d.Allowed() || d.Lease == nil {
			t.Fatalf("expected an allow with a lease: %+v %v", d, err)
		}
		return d.Lease
	}

	// 1. an unrelated change does not revoke
	l := grant()
	sys.Store.PutFact(Fact{Path: "consent", Key: "p:9001", Value: map[string]any{"purposes": []any{"treatment"}}})
	if ok, why := sys.Engine.Leases().Valid(l.ID); !ok {
		t.Fatalf("a change to another patient revoked the lease: %s", why)
	}
	// 2. an event on an entity the decision used revokes it
	sys.Store.PutFact(Fact{Path: "consent", Key: "p:8841", Value: map[string]any{"purposes": []any{"treatment"}, "revoked": true}})
	if ok, why := sys.Engine.Leases().Valid(l.ID); ok || !strings.Contains(why, "consent.changed") {
		t.Fatalf("consent change should revoke: ok=%v why=%q", ok, why)
	}
	// restore consent, then trip the numeric condition on the risk signal
	sys.Store.PutFact(Fact{Path: "consent", Key: "p:8841", Value: map[string]any{"purposes": []any{"treatment"}}})
	l = grant()
	sys.Store.PutFact(Fact{Path: "session.risk", Key: "s-77", Value: 0.5, Confidence: 0.9})
	if ok, _ := sys.Engine.Leases().Valid(l.ID); !ok {
		t.Fatal("risk 0.5 is below the trigger and must not revoke")
	}
	sys.Store.PutFact(Fact{Path: "session.risk", Key: "s-77", Value: 0.85, Confidence: 0.9})
	if ok, why := sys.Engine.Leases().Valid(l.ID); ok || !strings.Contains(why, "session.risk >= 0.8") {
		t.Fatalf("risk 0.85 should revoke: ok=%v why=%q", ok, why)
	}
	// 3. a relationship change revokes
	sys.Store.PutFact(Fact{Path: "session.risk", Key: "s-77", Value: 0.2, Confidence: 0.9})
	l = grant()
	sys.Store.RemoveEdge("team:cardio", "treats", "p:8841")
	if ok, why := sys.Engine.Leases().Valid(l.ID); ok || !strings.Contains(why, "treats.changed") {
		t.Fatalf("edge removal should revoke: ok=%v why=%q", ok, why)
	}
	sys.Store.AddEdge(Edge{From: "team:cardio", Rel: "treats", To: "p:8841"})
	// 4. an attribute condition on the subject revokes
	l = grant()
	sys.Store.PutSubject(SubjectRecord{ID: "u:rao", Roles: []string{"physician"}, Attrs: map[string]any{"status": "suspended"}})
	if ok, why := sys.Engine.Leases().Valid(l.ID); ok || !strings.Contains(why, "suspended") {
		t.Fatalf("suspension should revoke: ok=%v why=%q", ok, why)
	}
	if len(revoked) < 4 {
		t.Fatalf("subscribers saw %d revocations: %v", len(revoked), revoked)
	}
}

func TestLeaseExpires(t *testing.T) {
	var now atomic.Pointer[time.Time]
	start := time.Date(2026, 12, 7, 14, 5, 0, 0, time.UTC)
	now.Store(&start)
	sys := load(t, map[string]string{"p.bcl": `
policy "p" {
  rule "ok" {
    kind expr
    expr "1 == 1"
  }
  clause "grant" {
    effect allow
    require ok
  }
  lease {
    ttl "5m"
  }
}`}, nil)
	// the engine block fixed the clock; swap in a movable one
	sys.Engine.clock = func() time.Time { return *now.Load() }
	d, _ := sys.Engine.Authorize(bg, req("u", "read", "doc:1"))
	if d.Lease == nil {
		t.Fatal("no lease")
	}
	if got := d.Lease.ExpiresAt.Sub(d.Lease.IssuedAt); got != 5*time.Minute {
		t.Fatalf("ttl %s", got)
	}
	if ok, _ := sys.Engine.Leases().Valid(d.Lease.ID); !ok {
		t.Fatal("fresh lease invalid")
	}
	later := start.Add(6 * time.Minute)
	now.Store(&later)
	if ok, why := sys.Engine.Leases().Valid(d.Lease.ID); ok || !strings.Contains(why, "expired") {
		t.Fatalf("expired lease reported valid: %q", why)
	}
	if n := len(sys.Engine.Leases().Active()); n != 0 {
		t.Fatalf("%d active leases after expiry", n)
	}
}

func TestLeaseTTLIsCappedByEngine(t *testing.T) {
	sys := load(t, map[string]string{"p.bcl": `
policy "p" {
  rule "ok" {
    kind expr
    expr "1 == 1"
  }
  clause "grant" {
    effect allow
    require ok
  }
  lease {
    ttl "24h"
  }
}`}, nil)
	d, _ := sys.Engine.Check(bg, req("u", "read", "doc:1"))
	if got := d.Lease.ExpiresAt.Sub(d.Lease.IssuedAt); got != 10*time.Minute {
		t.Fatalf("lease ttl %s should be capped at the engine's 10m", got)
	}
}

// ---- enforcement -----------------------------------------------------------

func TestEnforcerFailsClosed(t *testing.T) {
	sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", "hospital"))
	enf := NewEnforcer()
	record := map[string]any{"patient": "p:9001", "psych_notes": "private", "diagnosis_detail": "x", "ssn": "123"}

	d, _ := sys.Engine.Authorize(bg, chartReq(t, sys, "u:rao", "9001"))
	out := enf.Enforce(bg, d, record)
	if !out.Allowed {
		t.Fatalf("builtin obligations should discharge: %s", out.Reason)
	}
	if out.Record["psych_notes"] != "***" || out.Record["diagnosis_detail"] != "***" || out.Record["ssn"] != "123" {
		t.Fatalf("masking wrong: %v", out.Record)
	}
	if out.Record["_watermark"] == nil {
		t.Fatal("watermark missing")
	}
	if record["psych_notes"] != "private" {
		t.Fatal("enforcement mutated the caller's record")
	}

	// an obligation type nobody handles refuses the release
	d.Obligations = append(d.Obligations, Obligation{Name: "x", Type: "teleport"})
	if out := enf.Enforce(bg, d, record); out.Allowed || out.Record != nil || !strings.Contains(out.Reason, "no handler") {
		t.Fatalf("unknown obligation must fail closed: %+v", out)
	}
	// a handler that fails refuses the release
	enf.Handle("teleport", func(context.Context, Obligation, *Enforcement) error { return errors.New("no signal") })
	if out := enf.Enforce(bg, d, record); out.Allowed || out.Record != nil {
		t.Fatalf("failing handler must fail closed: %+v", out)
	}
	// a challenge needs a step-up handler
	ch := &Decision{Effect: Challenge, Obligations: []Obligation{{Name: "require_mfa", Type: "step_up"}}}
	if out := enf.Enforce(bg, ch, record); out.Allowed || !strings.Contains(out.Reason, "step-up") {
		t.Fatalf("challenge is not an allow: %+v", out)
	}
	// a revoked lease refuses the release
	enf.Leases = sys.Engine.Leases()
	d2, _ := sys.Engine.Authorize(bg, chartReq(t, sys, "u:rao", "8841"))
	sys.Engine.Leases().Revoke(d2.Lease.ID, "test")
	if out := enf.Enforce(bg, d2, record); out.Allowed || !strings.Contains(out.Reason, "revoked") {
		t.Fatalf("revoked lease: %+v", out)
	}
}

// ---- filter mode -----------------------------------------------------------

func TestFilterAgreesWithCheck(t *testing.T) {
	sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", "hospital"))
	for _, user := range []string{"u:rao", "u:kim", "u:patel", "u:lee"} {
		fr := &FilterRequest{
			Tenant: "hospital-a", Subject: Subject{ID: user}, Action: "read", ResourceType: "patient_record",
			Env:     map[string]any{"purpose": "treatment"},
			Context: map[string]map[string]any{"device": {"posture": "managed", "disk_encrypted": true}, "session": {"id": "s-77"}},
			Columns: map[string]string{"resource.patient": "patient_id"},
		}
		res, err := sys.Engine.Filter(bg, fr)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Complete {
			t.Fatalf("%s: filter should be complete: %s", user, res.Note)
		}
		allowed := map[string]bool{}
		for _, a := range res.SQL.Args {
			allowed[fmt.Sprint(a)] = true
		}
		for _, id := range []string{"8841", "9001", "5555", "6006", "7007"} {
			r := &Request{
				Tenant: "hospital-a", Subject: fr.Subject, Action: "read",
				Resource: Resource{Type: "patient_record", ID: id}, Env: fr.Env, Context: fr.Context,
			}
			d, _ := sys.Engine.Check(bg, r)
			inFilter := allowed["p:"+id]
			if d.Allowed() != inFilter {
				t.Errorf("%s on %s: Check says %v but the filter says %v (%s)", user, id, d.Allowed(), inFilter, res.SQL.Text)
			}
		}
	}
}

func TestToSQL(t *testing.T) {
	p := pAnd(PIn{Field: "resource.a", Values: []any{"x", "it's"}}, pNot(PCmp{Field: "resource.b", Op: "ge", Value: 3}), likeFromGlob("resource.c", "ab*_"))
	q, err := ToSQL(p, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if q.Text != `(a IN ($1, $2)) AND (NOT (b >= $3)) AND (c LIKE $4 ESCAPE '\')` || len(q.Args) != 4 || q.Args[3] != `ab%\_` || !q.Exact {
		t.Fatalf("%q %v", q.Text, q.Args)
	}
	if _, err := ToSQL(PCmp{Field: "resource.x; DROP TABLE y", Op: "eq", Value: 1}, nil, false); err == nil {
		t.Fatal("a hostile field name must be refused")
	}
	if _, err := ToSQL(PCmp{Field: "resource.x", Op: "eq", Value: 1}, map[string]string{"resource.x": "a b"}, false); err == nil {
		t.Fatal("a hostile column mapping must be refused")
	}
	o, _ := ToSQL(pNot(POpaque{Rule: "r"}), nil, false)
	if o.Exact || o.Text != "TRUE" {
		t.Fatalf("opaque terms over-approximate: %+v", o)
	}
	if q, _ := ToSQL(PIn{Field: "resource.a"}, nil, false); q.Text != "FALSE" {
		t.Fatalf("empty IN is FALSE, got %q", q.Text)
	}
	if got := pAnd(PIn{Field: "f", Values: []any{1, 2, 3}}, PIn{Field: "f", Values: []any{2, 3, 4}}).String(); got != "f IN (2, 3)" {
		t.Fatalf("IN sets should intersect: %s", got)
	}
	if _, ok := pAnd(PIn{Field: "f", Values: []any{1}}, PIn{Field: "f", Values: []any{2}}).(PFalse); !ok {
		t.Fatal("an empty intersection is FALSE")
	}
}

// ---- extensibility ---------------------------------------------------------

func TestCustomEvaluator(t *testing.T) {
	geo := EvaluatorFunc{Name: "geofence", Fn: func(r *Rule) (Compiled, error) {
		allowed := r.Strs("countries")
		if len(allowed) == 0 {
			return nil, errors.New("geofence needs countries")
		}
		return CompiledFunc(func(s *Session, r *Rule) EvalResult {
			c, ok := s.ValueString("env.country")
			if !ok {
				return EvalResult{Status: StUnknown, Detail: "no country"}
			}
			for _, a := range allowed {
				if a == c {
					return EvalResult{Status: StPass, Detail: "in " + c}
				}
			}
			return EvalResult{Status: StFail, Detail: c + " is outside the fence", Hint: "connect from " + strings.Join(allowed, " or ")}
		}), nil
	}}
	files := map[string]string{"p.bcl": `
policy "p" {
  rule "fence" {
    kind geofence
    countries ["NP", "US"]
  }
  clause "grant" {
    effect allow
    require fence
  }
}`}
	sys := load(t, files, func(e *Engine) { e.RegisterEvaluator(geo) })
	r := req("u", "read", "doc:1")
	r.Env = map[string]any{"country": "US"}
	if d, _ := sys.Engine.Check(bg, r); !d.Allowed() {
		t.Fatalf("US should pass: %+v", d)
	}
	r.Env = map[string]any{"country": "KP"}
	d, _ := sys.Engine.Check(bg, r)
	if d.Allowed() || len(d.Counter) == 0 || !strings.Contains(d.Counter[0].Note, "connect from NP or US") {
		t.Fatalf("KP should be denied with a hint: %+v", d.Counter)
	}
	// without the evaluator registered the policy does not load
	if _, err := LoadSources(map[string]string{"00-engine.bcl": baseEngine, "p.bcl": files["p.bcl"]}); err == nil || !strings.Contains(err.Error(), "unknown rule kind") {
		t.Fatalf("want unknown rule kind, got %v", err)
	}
}

func TestPanickingEvaluatorIsContained(t *testing.T) {
	boom := EvaluatorFunc{Name: "boom", Fn: func(*Rule) (Compiled, error) {
		return CompiledFunc(func(*Session, *Rule) EvalResult { panic("kaboom") }), nil
	}}
	sys := load(t, map[string]string{"p.bcl": `
policy "p" {
  rule "b" {
    kind boom
  }
  clause "grant" {
    effect allow
    require b
  }
}`}, func(e *Engine) { e.RegisterEvaluator(boom) })
	d, err := sys.Engine.Check(bg, req("u", "read", "doc:1"))
	if err != nil || d.Allowed() || !strings.Contains(d.Reason, "panic") {
		t.Fatalf("a panic must become an Unknown, not a crash or an allow: %+v %v", d, err)
	}
}

func TestExternalSourceWithCaching(t *testing.T) {
	var calls atomic.Int32
	src := SourceFunc(func(_ context.Context, path, key string) (Fact, bool, error) {
		calls.Add(1)
		return Fact{Path: path, Key: key, Value: 0.1, Confidence: 0.9, ObservedAt: time.Date(2026, 12, 7, 14, 4, 50, 0, time.UTC)}, true, nil
	})
	sys := load(t, map[string]string{"p.bcl": `
fact_source "risk-svc" {
  kind external
  provides ["session.risk"]
  key "session.id"
  ttl "30s"
}
policy "p" {
  rule "risk" {
    kind signal
    path "session.risk"
    key "session.id"
    fresh "60s"
    band "low" {
      below 0.5
      status pass
    }
  }
  clause "grant" {
    effect allow
    require risk
  }
}`}, func(e *Engine) { e.RegisterSource("risk-svc", src) })
	r := req("u", "read", "doc:1")
	r.Context = map[string]map[string]any{"session": {"id": "s1"}}
	for i := 0; i < 3; i++ {
		d, err := sys.Engine.Check(bg, r)
		if err != nil || !d.Allowed() {
			t.Fatalf("%+v %v", d, err)
		}
		if d.Proof.Children[0].Children[0].Facts[0].Source != "risk-svc" {
			t.Fatalf("proof should name the source: %+v", d.Proof.Children[0].Children[0])
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("cache ttl should collapse 3 checks into 1 fetch, got %d", calls.Load())
	}
	r.Context["session"]["id"] = "s2"
	sys.Engine.Check(bg, r)
	if calls.Load() != 2 {
		t.Fatalf("a different key is a different fetch, got %d", calls.Load())
	}
}

func TestExternalSourceErrorFailsClosed(t *testing.T) {
	src := SourceFunc(func(context.Context, string, string) (Fact, bool, error) {
		return Fact{}, false, errors.New("risk service down")
	})
	sys := load(t, map[string]string{"p.bcl": `
fact_source "risk-svc" {
  kind external
  provides ["session.risk"]
  key "session.id"
}
policy "p" {
  rule "risk" {
    kind signal
    path "session.risk"
    key "session.id"
    band "low" {
      below 0.5
      status pass
    }
  }
  clause "grant" {
    effect allow
    require risk
  }
}`}, func(e *Engine) { e.RegisterSource("risk-svc", src) })
	r := req("u", "read", "doc:1")
	r.Context = map[string]map[string]any{"session": {"id": "s1"}}
	d, err := sys.Engine.Check(bg, r)
	if err != nil || d.Allowed() || !strings.Contains(d.Reason, "risk service down") {
		t.Fatalf("a source outage must deny and say why: %+v %v", d, err)
	}
}

// ---- control plane ---------------------------------------------------------

func TestVerifyFindsAViolation(t *testing.T) {
	sys := load(t, map[string]string{"p.bcl": `
policy "leaky" {
  rule "banned" {
    kind expr
    expr "subject.banned == true"
  }
  rule "vip" {
    kind expr
    expr "subject.vip == true"
  }
  clause "ban" {
    effect deny
    require banned
  }
  clause "vips" {
    effect allow
    require "vip or not banned"
  }
  invariant "banned-never-allowed" {
    given {
      banned pass
    }
    never allow
  }
  invariant "banned-vip-never-allowed" {
    given {
      banned pass
      vip pass
    }
    never allow
  }
}`}, func(*Engine) {})
	res := sys.Engine.Verify(sys.Engine.Policy("leaky"))
	// deny_overrides makes both hold: the deny clause fires whenever banned passes
	for _, r := range res {
		if !r.Holds {
			t.Fatalf("%s should hold under deny_overrides: %v", r.Invariant, r.Counterexample)
		}
	}
	// under permit_overrides the same invariant is violated, with a counterexample
	p := sys.Engine.Policy("leaky")
	p.Combine = PermitOverrides
	res = sys.Engine.Verify(p)
	if res[0].Holds || res[0].Counterexample["vip"] != StPass || res[0].Effect != Allow {
		t.Fatalf("expected a counterexample with vip=pass: %+v", res[0])
	}
	// an invariant over too many free rules says so instead of hanging
	big := &Policy{ID: "big", Combine: DenyOverrides, ruleIdx: map[string]*Rule{}}
	var names []string
	for i := 0; i < 20; i++ {
		n := fmt.Sprintf("r%d", i)
		big.Rules = append(big.Rules, &Rule{Name: n, Kind: "expr"})
		names = append(names, n)
	}
	alg, _ := ParseAlg(strings.Join(names, " and "))
	big.Clauses = []*Clause{{ID: "c", Effect: "allow", Require: alg}}
	r := verifyInvariant(big, Invariant{ID: "x", Never: []Effect{Allow}}, true)
	if r.Holds || !strings.Contains(r.Note, "too many") {
		t.Fatalf("%+v", r)
	}
}

func TestCompareFlagsWidening(t *testing.T) {
	oldE := load(t, map[string]string{"p.bcl": `
policy "p" {
  rule "admin" {
    kind rbac
    any ["admin"]
  }
  clause "grant" {
    effect allow
    require admin
  }
}
subject "u:a" {
  roles ["admin"]
}
subject "u:b" {
  roles ["staff"]
}`}, nil)
	newE := load(t, map[string]string{"p.bcl": `
policy "p" {
  rule "admin" {
    kind rbac
    any ["admin", "staff"]
  }
  clause "grant" {
    effect allow
    require admin
  }
}
subject "u:a" {
  roles ["admin"]
}
subject "u:b" {
  roles ["staff"]
}`}, nil)
	rep, err := Compare(bg, oldE.Engine, newE.Engine, []*Request{
		{Name: "admin", Subject: Subject{ID: "u:a"}, Action: "read", Resource: Resource{Type: "doc", ID: "1"}},
		{Name: "staff", Subject: Subject{ID: "u:b"}, Action: "read", Resource: Resource{Type: "doc", ID: "1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Changed != 1 || rep.Widened != 1 || rep.Entries[1].Direction != "widened" {
		t.Fatalf("%+v", rep)
	}
	mustBCL(t, "diff", RenderDiff(rep))
}

func TestAuditChainDetectsTampering(t *testing.T) {
	chain := NewAuditChain()
	sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", "hospital"))
	sys.Engine.SetAudit(chain)
	for _, u := range []string{"u:rao", "u:kim", "u:patel", "u:lee"} {
		if _, err := sys.Engine.Authorize(bg, chartReq(t, sys, u, "8841")); err != nil {
			t.Fatal(err)
		}
	}
	if err := chain.Verify(); err != nil {
		t.Fatal(err)
	}
	text := chain.Export()
	mustBCL(t, "audit export", text)
	if err := VerifyExport(text); err != nil {
		t.Fatalf("a pristine export must verify: %v", err)
	}
	for name, mutate := range map[string]func(string) string{
		"edit":    func(s string) string { return strings.Replace(s, `effect "allow"`, `effect "deny"`, 1) },
		"delete":  func(s string) string { return strings.Replace(s, `record "2"`, `record "9"`, 1) },
		"relink":  func(s string) string { return strings.Replace(s, `prev_hash ""`, `prev_hash "abc"`, 1) },
		"subject": func(s string) string { return strings.Replace(s, `"u:rao"`, `"u:eve"`, 1) },
	} {
		if err := VerifyExport(mutate(text)); err == nil {
			t.Errorf("tampering (%s) went undetected", name)
		}
	}
}

func TestLoadErrorsAreSpecific(t *testing.T) {
	bad := map[string]string{
		"unknown kind":       `policy "p" { rule "r" { kind telepathy } clause "c" { effect allow require r } }`,
		"unknown rule ref":   `policy "p" { rule "r" { kind expr expr "1 == 1" } clause "c" { effect allow require "r and ghost" } }`,
		"unknown obligation": `policy "p" { rule "r" { kind expr expr "1 == 1" } clause "c" { effect allow require r obligations ["nope"] } }`,
		"bad expression":     `policy "p" { rule "r" { kind expr expr "1 ==" } clause "c" { effect allow require r } }`,
		"bad clause effect":  `policy "p" { rule "r" { kind expr expr "1 == 1" } clause "c" { effect maybe require r } }`,
		"bad algebra":        `policy "p" { rule "r" { kind expr expr "1 == 1" } clause "c" { effect allow require "r and" } }`,
		"no clauses":         `policy "p" { rule "r" { kind expr expr "1 == 1" } }`,
		"unknown block":      `gadget "x" { }`,
		"bad signal band":    `policy "p" { rule "r" { kind signal path "a.b" band "x" { status pass } } clause "c" { effect allow require r } }`,
		"bad combine":        `policy "p" { combine whatever rule "r" { kind expr expr "1 == 1" } clause "c" { effect allow require r } }`,
		"bad edge":           `edge "e" { from "a" }`,
		"bad resource id":    `resource "nocolon" { }`,
		"bad acl effect":     `acl "a" { effect maybe }`,
		"counter no window":  `policy "p" { rule "r" { kind counter limit 3 } clause "c" { effect allow require r } }`,
	}
	for name, src := range bad {
		if _, err := LoadSources(map[string]string{"00-engine.bcl": baseEngine, "x.bcl": src}); err == nil {
			t.Errorf("%s: expected a load error", name)
		} else if testing.Verbose() {
			t.Logf("%s: %v", name, err)
		}
	}
}

func TestTemporalWindows(t *testing.T) {
	sys := load(t, map[string]string{"p.bcl": `
policy "p" {
  rule "night" {
    kind temporal
    start "22:00"
    end "06:00"
    tz "UTC"
  }
  rule "weekday" {
    kind temporal
    days ["mon", "tue"]
  }
  rule "fresh-login" {
    kind temporal
    since "env.login_at"
    max_elapsed "8h"
  }
  clause "n" {
    effect allow
    require night
    obligations ["audit"]
  }
  clause "w" {
    effect allow
    require weekday
  }
  clause "f" {
    effect allow
    require fresh-login
    obligations ["mfa"]
  }
}`}, nil)
	at := func(ts string, env map[string]any) *Decision {
		r := req("u", "read", "doc:1")
		r.Time, _ = asTime(ts)
		r.Env = env
		d, err := sys.Engine.Check(bg, r)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := at("2026-12-09T23:30:00Z", nil); !d.HasObligation("audit") { // a Wednesday, inside the overnight window
		t.Fatalf("23:30 is inside 22:00-06:00: %+v", d)
	}
	if d := at("2026-12-09T03:00:00Z", nil); !d.HasObligation("audit") {
		t.Fatalf("03:00 is inside the wrapped window: %+v", d)
	}
	if d := at("2026-12-09T12:00:00Z", nil); d.HasObligation("audit") || d.Allowed() {
		t.Fatalf("noon is outside: %+v", d)
	}
	if d := at("2026-12-08T12:00:00Z", nil); d.Clause != "w" { // Monday
		t.Fatalf("monday: %+v", d)
	}
	if d := at("2026-12-09T12:00:00Z", map[string]any{"login_at": "2026-12-09T09:00:00Z"}); d.Clause != "f" {
		t.Fatalf("recent login: %+v", d)
	}
	if d := at("2026-12-09T12:00:00Z", map[string]any{"login_at": "2026-12-08T09:00:00Z"}); d.Allowed() {
		t.Fatalf("a day-old login must not pass: %+v", d)
	}
}

func TestPolicyHotSwap(t *testing.T) {
	sys := load(t, map[string]string{"p.bcl": `
policy "p" {
  version "1"
  rule "ok" {
    kind expr
    expr "1 == 1"
  }
  clause "grant" {
    effect allow
    require ok
  }
}`}, nil)
	if d, _ := sys.Engine.Check(bg, req("u", "read", "doc:1")); !d.Allowed() {
		t.Fatal("v1 allows")
	}
	next := load(t, map[string]string{"p.bcl": `
policy "p" {
  version "2"
  rule "no" {
    kind expr
    expr "1 == 2"
  }
  clause "grant" {
    effect allow
    require no
  }
}`}, nil)
	sys.Engine.AddPolicy(next.Engine.Policy("p"))
	d, _ := sys.Engine.Check(bg, req("u", "read", "doc:1"))
	if d.Allowed() {
		t.Fatal("v2 denies")
	}
	if got := d.Considered[0].Version; got != "2" {
		t.Fatalf("decision should name the policy version that ran, got %q", got)
	}
}

func TestWhoCan(t *testing.T) {
	sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", "documents"))
	base := &Request{Subject: Subject{ID: "x"}, Action: "read", Resource: Resource{Type: "document", ID: "d3"}}
	c, err := sys.Engine.WhoCan(bg, base)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, x := range sortedCandidates(c) {
		ids = append(ids, x.Subject)
	}
	if strings.Join(ids, ",") != "u:ann,u:bob" {
		t.Fatalf("%v", ids)
	}
	mustBCL(t, "who_can", RenderWhoCan(c))
}

func TestDecisionRoundTripsThroughBCL(t *testing.T) {
	sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", "hospital"))
	d, _ := sys.Engine.Check(bg, chartReq(t, sys, "u:rao", "8841"))
	n, err := bcl.CompileBytes([]byte(RenderDecision(d)), &bcl.Options{DisableInterpolation: true})
	if err != nil {
		t.Fatal(err)
	}
	blocks := topBlocks(n)
	if len(blocks) != 1 || blocks[0].Type != "decision" || str(blocks[0].Body, "effect") != "allow" ||
		str(blocks[0].Body, "clause") != "standard" || !boolean(blocks[0].Body, "allowed", false) {
		t.Fatalf("decision did not survive a round trip: %+v", blocks)
	}
}

func BenchmarkCheckHospital(b *testing.B) {
	sys, err := LoadDir(filepath.Join("..", "..", "examples", "fabric", "hospital"))
	if err != nil {
		b.Fatal(err)
	}
	r := chartReq(b, sys, "u:rao", "8841")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sys.Engine.Check(bg, r); err != nil {
			b.Fatal(err)
		}
	}
}

// ---- inputs and placeholders -------------------------------------------------

const askTemplate = `
param user string {
  required true
  description "who is asking"
}

param doc string {
  required true
}

param action string {
  default "read"
}

param limit int {
  default 3
}

param flag bool {
  default false
}

param tags list {
  default "x"
}

request "ask" {
  subject {
    id context("user")
  }
  action context("action")
  resource {
    type "doc"
    id "${context.doc}"
  }
  env {
    limit context.int("limit")
    flag context.bool("flag")
    tags context.list("tags")
    label "${context.user}/${context.doc}"
  }
}
`

func TestRequestTemplatesTakeInputs(t *testing.T) {
	sys, err := LoadSources(map[string]string{"00-engine.bcl": baseEngine, "r.bcl": askTemplate})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(sys.RequestNames(), ","); got != "ask" {
		t.Fatalf("request names %q", got)
	}
	r, err := sys.Request("ask", Inputs{"user": "u:a", "doc": "d9"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Subject.ID != "u:a" || r.Action != "read" || r.Resource.Key() != "doc:d9" {
		t.Fatalf("placeholders not filled: %+v", r)
	}
	if f, _ := asFloat(r.Env["limit"]); f != 3 || r.Env["flag"] != false || r.Env["label"] != "u:a/d9" {
		t.Fatalf("defaults and string placeholders: %#v", r.Env)
	}
	if tags := asStrings(r.Env["tags"]); len(tags) != 1 || tags[0] != "x" {
		t.Fatalf("list default: %#v", r.Env["tags"])
	}

	// the same template, other values: strings from a command line are coerced
	r, err = sys.Request("ask", Inputs{"user": "u:b", "doc": "d1", "action": "write", "limit": "42", "flag": "true", "tags": "a, b ,c"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Subject.ID != "u:b" || r.Action != "write" || r.Resource.ID != "d1" {
		t.Fatalf("%+v", r)
	}
	if f, _ := asFloat(r.Env["limit"]); f != 42 || r.Env["flag"] != true || strings.Join(asStrings(r.Env["tags"]), "|") != "a|b|c" {
		t.Fatalf("coercion: %#v", r.Env)
	}
	// later Inputs override earlier ones
	r, _ = sys.Request("ask", Inputs{"user": "u:a", "doc": "d1"}, Inputs{"user": "u:z"})
	if r.Subject.ID != "u:z" {
		t.Fatalf("override: %+v", r.Subject)
	}
}

func TestInputErrorsAreSpecific(t *testing.T) {
	sys, err := LoadSources(map[string]string{"00-engine.bcl": baseEngine, "r.bcl": askTemplate})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		name string
		in   Inputs
		want string
	}{
		"missing required": {"ask", Inputs{"user": "u:a"}, "missing required input(s): doc"},
		"description":      {"ask", Inputs{"doc": "d"}, "who is asking"},
		"undeclared":       {"ask", Inputs{"user": "u", "doc": "d", "usr": "typo"}, `input "usr" is not declared`},
		"bad int":          {"ask", Inputs{"user": "u", "doc": "d", "limit": "many"}, `not a valid int`},
		"bad bool":         {"ask", Inputs{"user": "u", "doc": "d", "flag": "perhaps"}, `not a valid bool`},
		"fractional int":   {"ask", Inputs{"user": "u", "doc": "d", "limit": "2.5"}, `not a valid int`},
		"unknown request":  {"nope", Inputs{"user": "u", "doc": "d"}, `no request named "nope" (have: ask)`},
	}
	for name, c := range cases {
		_, err := sys.Request(c.name, c.in)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want error containing %q, got %v", name, c.want, err)
		}
	}
}

func TestHostileInputsAreDataNotSource(t *testing.T) {
	sys, err := LoadSources(map[string]string{"00-engine.bcl": baseEngine, "r.bcl": askTemplate})
	if err != nil {
		t.Fatal(err)
	}
	evil := `u:a" } policy "evil" { rule "x" { kind expr expr "1 == 1" } clause "c" { effect allow require x } } request "z" { subject { id "`
	r, err := sys.Request("ask", Inputs{"user": evil, "doc": `${context.user}`})
	if err != nil {
		t.Fatal(err)
	}
	if r.Subject.ID != evil {
		t.Fatalf("the input must arrive verbatim as a value, got %q", r.Subject.ID)
	}
	if len(sys.Engine.Policies()) != 0 {
		t.Fatal("an input must never become policy source")
	}
	if names := sys.RequestNames(); len(names) != 1 {
		t.Fatalf("%v", names)
	}
}

func TestDeploymentInputsParameterizePolicy(t *testing.T) {
	files := map[string]string{"00-engine.bcl": baseEngine, "p.bcl": `
param quota int {
  default 2
}

param window string {
  default "1h"
}

policy "p" {
  rule "quota" {
    kind counter
    name "reads"
    window context("window")
    limit context.int("quota")
  }
  clause "grant" {
    effect allow
    require quota
  }
}`}
	use := func(sys *System) (allowed int) {
		for i := 0; i < 6; i++ {
			if d, _ := sys.Engine.Authorize(bg, req("u", "read", "doc:1")); d.Allowed() {
				allowed++
			}
		}
		return allowed
	}
	def, err := LoadSources(files)
	if err != nil {
		t.Fatal(err)
	}
	if got := use(def); got != 2 {
		t.Fatalf("default quota 2, allowed %d", got)
	}
	five, err := LoadSources(files, WithInputs(Inputs{"quota": "5"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := use(five); got != 5 {
		t.Fatalf("quota input 5, allowed %d", got)
	}
	if _, err := LoadSources(files, WithInputs(Inputs{"quota": "lots"})); err == nil {
		t.Fatal("a bad deployment input must fail the load")
	}
	if _, err := LoadSources(files, WithInputs(Inputs{"qouta": "5"})); err == nil || !strings.Contains(err.Error(), "not declared") {
		t.Fatalf("a typo must fail the load, got %v", err)
	}
	required := map[string]string{"p.bcl": `
param secret string {
  required true
}
policy "p" {
  rule "r" {
    kind expr
    expr "1 == 1"
  }
  clause "c" {
    effect allow
    require r
  }
}`}
	if _, err := LoadSources(required); err == nil || !strings.Contains(err.Error(), "missing required input(s): secret") {
		t.Fatalf("a required deployment input must be supplied at load, got %v", err)
	}
}

func TestScenariosTakeInputs(t *testing.T) {
	sys, err := LoadSources(map[string]string{"00-engine.bcl": baseEngine, "p.bcl": `
policy "p" {
  rule "admin" {
    kind rbac
    any ["admin"]
  }
  clause "grant" {
    effect allow
    require admin
  }
}
subject "u:a" {
  roles ["admin"]
}
subject "u:b" {
  roles ["user"]
}`, "s.bcl": `
param who string {
  default "u:a"
}

scenario "the chosen user is an admin" {
  request {
    subject context("who")
    action "read"
    resource "doc:1"
  }
  expect {
    effect allow
  }
}`})
	if err != nil {
		t.Fatal(err)
	}
	res, err := sys.RunScenarios(bg)
	if err != nil || !res[0].Passed {
		t.Fatalf("default user is an admin: %+v %v", res, err)
	}
	res, err = sys.RunScenarios(bg, Inputs{"who": "u:b"})
	if err != nil || res[0].Passed {
		t.Fatalf("u:b is not an admin, so the expectation must now fail: %+v %v", res, err)
	}
}

func TestTemplateFilesHoldOnlyTemplates(t *testing.T) {
	_, err := LoadSources(map[string]string{"x.bcl": `
subject "u:a" {}
request "r" {
  subject "u:a"
  action "read"
  resource "doc:1"
}`})
	if err == nil || !strings.Contains(err.Error(), "may hold only those") {
		t.Fatalf("got %v", err)
	}
}

func TestParamDeclarationsAreValidated(t *testing.T) {
	_, err := LoadSources(map[string]string{
		"a.bcl": "param x string {\n  default \"1\"\n}\nsubject \"u:a\" {}",
		"b.bcl": "param x string {\n  default \"2\"\n}\nsubject \"u:b\" {}",
	})
	if err == nil || !strings.Contains(err.Error(), "already declared") {
		t.Fatalf("duplicate param: %v", err)
	}
	_, err = LoadSources(map[string]string{"a.bcl": "param n int {\n  default \"abc\"\n}\nsubject \"u:a\" {}"})
	if err == nil {
		t.Fatal("a default that does not match the param type must fail the load")
	}
}

func TestParseAssignments(t *testing.T) {
	in, err := ParseAssignments([]string{"user=u:rao", "expr=a=b", " spaced = v "})
	if err != nil || in["user"] != "u:rao" || in["expr"] != "a=b" || in["spaced"] != " v " {
		t.Fatalf("%v %v", in, err)
	}
	for _, bad := range []string{"novalue", "=x"} {
		if _, err := ParseAssignments([]string{bad}); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func TestParamsAreListed(t *testing.T) {
	sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", "hospital"))
	byName := map[string]ParamInfo{}
	for _, p := range sys.Params() {
		byName[p.Name] = p
	}
	if p := byName["user"]; !p.Required || p.Type != "string" || p.Description == "" {
		t.Fatalf("user: %+v", p)
	}
	if p := byName["phi_quota"]; p.Required || !p.HasDefault || p.Type != "int" {
		t.Fatalf("phi_quota: %+v", p)
	}
}

func TestHospitalReadChartWithAnyValues(t *testing.T) {
	sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", "hospital"))
	cases := []struct {
		name string
		in   Inputs
		want Effect
	}{
		{"treating physician", Inputs{"user": "u:rao", "patient": "8841"}, Allow},
		{"psych chart", Inputs{"user": "u:rao", "patient": "9001"}, Allow},
		{"outside the team, one approval so far", Inputs{"user": "u:patel", "patient": "8841"}, Pending},
		{"outside the team, nobody approved", Inputs{"user": "u:ortiz", "patient": "7007"}, Deny},
		{"wrong purpose", Inputs{"user": "u:rao", "patient": "9001", "purpose": "marketing"}, Deny},
		{"weekend", Inputs{"user": "u:rao", "patient": "8841", "at": "2026-12-05T14:05:00Z"}, Deny},
		{"unmanaged device", Inputs{"user": "u:rao", "patient": "8841", "device_posture": "byod"}, Deny},
		{"risky session", Inputs{"user": "u:rao", "patient": "8841", "session": "s-88"}, Challenge},
		{"lockdown", Inputs{"user": "u:rao", "patient": "8841", "lockdown": "true"}, Deny},
		{"break-glass invoked", Inputs{"user": "u:ortiz", "patient": "8841", "break_glass": "true"}, Pending},
	}
	for _, c := range cases {
		r, err := sys.Request("read-chart", c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		d, err := sys.Engine.Check(bg, r)
		if err != nil || d.Effect != c.want {
			t.Errorf("%s: want %s, got %v (%s) %v", c.name, c.want, d.Effect, d.Reason, err)
		}
	}
}

func TestDeploymentThresholdsComeFromInputs(t *testing.T) {
	dir := filepath.Join("..", "..", "examples", "fabric", "hospital")
	in := Inputs{"user": "u:rao", "patient": "8841", "session": "s-88"} // risk 0.65
	check := func(extra Inputs) Effect {
		sys, err := LoadDir(dir, WithInputs(mergeInputs(extra)))
		if err != nil {
			t.Fatal(err)
		}
		r, err := sys.Request("read-chart", in)
		if err != nil {
			t.Fatal(err)
		}
		d, _ := sys.Engine.Check(bg, r)
		return d.Effect
	}
	if got := check(nil); got != Challenge {
		t.Fatalf("default thresholds: risk 0.65 asks for step-up, got %s", got)
	}
	if got := check(Inputs{"risk_low": "0.7"}); got != Allow {
		t.Fatalf("raising risk_low to 0.7 lets 0.65 through, got %s", got)
	}
	if got := check(Inputs{"risk_elevated": "0.6"}); got != Deny {
		t.Fatalf("lowering risk_elevated to 0.6 denies 0.65, got %s", got)
	}
	if got := check(Inputs{"phi_quota": "12"}); got != Deny {
		t.Fatalf("rao has used 12 reads, a quota of 12 is spent, got %s", got)
	}
}
