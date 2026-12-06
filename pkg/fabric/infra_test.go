package fabric

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// ---- parameterized conditions (custom kinds written in BCL) ------------------------

const regionTemplate = `
condition "in-region" {
  arg "region" {
    type string
  }
  arg "min_level" {
    type number
    default 1
  }
  all "gate" {
    check "region" {
      path "resource.region"
      op "eq"
      value "$arg.region"
    }
    check "level" {
      path "subject.level"
      op "ge"
      value "$arg.min_level"
    }
  }
}
`

func templatePolicy(rules string) map[string]string {
	return map[string]string{"00-engine.bcl": baseEngine, "t.bcl": regionTemplate, "p.bcl": `
policy "p" {
` + rules + `
  clause "go" {
    effect allow
    require {
      rules [r]
    }
  }
}`}
}

func TestParameterizedConditions(t *testing.T) {
	sys, err := LoadSources(templatePolicy(`
  rule "r" {
    kind condition
    any "either" {
      use "in-region" {
        as "eu"
        with {
          region "eu"
          min_level 3
        }
      }
      use "in-region" {
        as "us"
        with {
          region "us"
        }
      }
    }
  }`))
	if err != nil {
		t.Fatal(err)
	}
	try := func(region string, level int64) *Decision {
		r := req("u", "read", "doc:1")
		r.Subject.Attrs = map[string]any{"level": level}
		r.Resource.Attrs = map[string]any{"region": region}
		d, err := sys.Engine.Check(bg, r)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if !try("eu", 3).Allowed() || try("eu", 2).Allowed() {
		t.Error("the eu use requires level 3")
	}
	if !try("us", 1).Allowed() { // min_level defaults to 1
		t.Error("the us use takes the default level")
	}
	if try("ap", 9).Allowed() {
		t.Error("no region matches")
	}
	d := try("eu", 2)
	if !strings.Contains(d.Reason, "subject.level") {
		t.Errorf("the hint should come from the instantiated template: %s", d.Reason)
	}
	// the uses are labelled in proofs
	var labels []string
	walkProof(d.Proof, func(n *ProofNode) {
		if n.Kind == "use" {
			labels = append(labels, n.Name)
		}
	})
	if strings.Join(labels, ",") != "eu,us" {
		t.Errorf("labels %v", labels)
	}
}

func TestParameterizedConditionErrors(t *testing.T) {
	cases := map[string]struct{ use, want string }{
		"missing required": {"use \"in-region\" {\n}", "missing argument(s): region"},
		"unknown argument": {"use \"in-region\" {\n with {\n region \"eu\"\n colour \"red\"\n }\n}", `unknown argument "colour"`},
		"wrong type":       {"use \"in-region\" {\n with {\n region \"eu\"\n min_level \"high\"\n }\n}", "not a valid number"},
		"unknown key":      {"use \"in-region\" {\n with {\n region \"eu\"\n }\n flavour \"x\"\n}", "unknown key"},
	}
	for name, c := range cases {
		_, err := LoadSources(templatePolicy("rule \"r\" {\n kind condition\n " + c.use + "\n}"))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// a template with required arguments loads even when unused
	if _, err := LoadSources(map[string]string{"00-engine.bcl": baseEngine, "t.bcl": regionTemplate}); err != nil {
		t.Errorf("an unused template with required args must load: %v", err)
	}
	// templates may use each other; cycles are refused
	nested := `
condition "outer" {
  arg "r" {
    type string
  }
  use "in-region" {
    with {
      region "$arg.r"
    }
  }
}`
	sys, err := LoadSources(map[string]string{"00-engine.bcl": baseEngine, "t.bcl": regionTemplate + nested, "p.bcl": `
policy "p" {
  rule "r" {
    kind condition
    use "outer" {
      with {
        r "eu"
      }
    }
  }
  clause "go" {
    effect allow
    require {
      rules [r]
    }
  }
}`})
	if err != nil {
		t.Fatalf("nested templates: %v", err)
	}
	r := req("u", "read", "doc:1")
	r.Subject.Attrs = map[string]any{"level": int64(1)}
	r.Resource.Attrs = map[string]any{"region": "eu"}
	if d, _ := sys.Engine.Check(bg, r); !d.Allowed() {
		t.Errorf("nested template: %s", d.Reason)
	}
	cycle := `
condition "a" {
  arg "x" {
    type string
    default "1"
  }
  use "b" {
  }
}
condition "b" {
  use "a" {
  }
}`
	if _, err := LoadSources(map[string]string{"00-engine.bcl": baseEngine, "t.bcl": cycle}); err == nil || !strings.Contains(err.Error(), "refers to itself") {
		t.Errorf("cycle: %v", err)
	}
}

func TestTemplateArgumentsAreDataNotSource(t *testing.T) {
	list := `
condition "among" {
  arg "choices" {
    type list
  }
  arg "prefix" {
    type string
    default "x"
  }
  all "g" {
    check "in" {
      path "resource.region"
      op "in"
      value "$arg.choices"
    }
    check "label" {
      path "resource.label"
      op "starts_with"
      value "$arg.prefix-"
    }
  }
}`
	evil := `eu" } policy "evil" { rule "x" { kind condition } }`
	sys, err := LoadSources(map[string]string{"00-engine.bcl": baseEngine, "t.bcl": list, "p.bcl": `
policy "p" {
  rule "r" {
    kind condition
    use "among" {
      with {
        choices ["eu", "us"]
        prefix "ops"
      }
    }
  }
  clause "go" {
    effect allow
    require {
      rules [r]
    }
  }
}`})
	if err != nil {
		t.Fatal(err)
	}
	r := req("u", "read", "doc:1")
	r.Resource.Attrs = map[string]any{"region": "us", "label": "ops-7"}
	if d, _ := sys.Engine.Check(bg, r); !d.Allowed() {
		t.Fatalf("list argument and embedded substitution: %s", d.Reason)
	}
	r.Resource.Attrs["label"] = "dev-7"
	if d, _ := sys.Engine.Check(bg, r); d.Allowed() {
		t.Fatal("prefix should be ops-")
	}
	// a hostile argument is a value, not syntax
	sys2, err := LoadSources(map[string]string{"00-engine.bcl": baseEngine, "t.bcl": regionTemplate, "p.bcl": fmt.Sprintf(`
policy "p" {
  rule "r" {
    kind condition
    use "in-region" {
      with {
        region %s
      }
    }
  }
  clause "go" {
    effect allow
    require {
      rules [r]
    }
  }
}`, quote(evil))})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(sys2.Engine.Policies()); n != 1 {
		t.Fatalf("an argument must never add policies, found %d", n)
	}
	r2 := req("u", "read", "doc:1")
	r2.Subject.Attrs = map[string]any{"level": int64(5)}
	r2.Resource.Attrs = map[string]any{"region": evil}
	if d, _ := sys2.Engine.Check(bg, r2); !d.Allowed() {
		t.Fatalf("the hostile string compares as a plain value: %s", d.Reason)
	}
}

// ---- WhoCan ---------------------------------------------------------------------------

func graphWorld(t *testing.T, people int) *System {
	t.Helper()
	var data strings.Builder
	for i := 0; i < people; i++ {
		team := "t" + fmt.Sprint(i%10)
		fmt.Fprintf(&data, "subject \"u:%d\" {\n  attrs {\n    status \"active\"\n  }\n}\nedge \"m%d\" {\n  from \"u:%d\"\n  rel member_of\n  to \"%s\"\n}\n", i, i, i, team)
	}
	data.WriteString("edge \"t3-owns\" {\n  from \"t3\"\n  rel owns\n  to \"doc-a\"\n}\nedge \"t5-owns\" {\n  from \"t5\"\n  rel owns\n  to \"doc-a\"\n}\n")
	return load(t, map[string]string{"data.bcl": data.String(), "p.bcl": `
policy "p" {
  rule "owner" {
    kind graph
    from "subject.id"
    to "resource.id"
    path "member_of owns"
  }
  rule "active" {
    kind condition
    check "a" {
      path "subject.status"
      op "eq"
      value "active"
    }
  }
  clause "go" {
    effect allow
    require {
      rules [owner, active]
    }
  }
}`}, nil)
}

func TestWhoCanPrunesByRelationshipAndMatchesBruteForce(t *testing.T) {
	sys := graphWorld(t, 200)
	base := &Request{Subject: Subject{ID: "x"}, Action: "read", Resource: Resource{Type: "doc", ID: "doc-a"}}
	got, stats, err := sys.Engine.WhoCanWithStats(bg, base)
	if err != nil {
		t.Fatal(err)
	}
	if !stats.Pruned || stats.Checked >= stats.Subjects/2 {
		t.Fatalf("expected pruning to a fraction of %d subjects, checked %d (pruned=%v)", stats.Subjects, stats.Checked, stats.Pruned)
	}
	// brute force: check everyone
	var want []string
	for i := 0; i < 200; i++ {
		r := *base
		r.Subject = Subject{ID: fmt.Sprintf("u:%d", i)}
		if d, _ := sys.Engine.Check(bg, &r); d.Effect != Deny {
			want = append(want, r.Subject.ID)
		}
	}
	var have []string
	for _, c := range got {
		have = append(have, c.Subject)
	}
	sort.Strings(want)
	sort.Strings(have)
	if len(want) == 0 || strings.Join(have, ",") != strings.Join(want, ",") {
		t.Fatalf("pruned result differs from brute force:\n got %v\nwant %v", have, want)
	}
	if len(have) != 40 { // teams t3 and t5 have 20 members each
		t.Fatalf("%d allowed", len(have))
	}
	// deterministic under parallelism
	for i := 0; i < 5; i++ {
		again, _ := sys.Engine.WhoCan(bg, base)
		if fmt.Sprint(again) != fmt.Sprint(got) {
			t.Fatal("WhoCan must be deterministic")
		}
	}
	// no required relationship, no pruning
	hospital := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", "hospital"))
	r := chartReq(t, hospital, "x", "8841")
	if _, st, _ := hospital.Engine.WhoCanWithStats(bg, r); st.Pruned {
		t.Error("the hospital policy has a break-glass clause without a relationship: nothing can be pruned")
	}
}

func TestRequiredRulesAndReversePatterns(t *testing.T) {
	alg, _ := ParseAlg("a and (b or c) and (a or d) and not e")
	got := requiredRules(alg)
	if !got["a"] || got["b"] || got["c"] || got["d"] || got["e"] {
		t.Errorf("%v", got)
	}
	alg2, _ := ParseAlg("(a and b) or (a and c)")
	if r := requiredRules(alg2); !r["a"] || r["b"] || r["c"] {
		t.Errorf("%v", r)
	}
	steps, _ := parsePattern("member_of* owns ^contains")
	rev := reverseSteps(steps)
	if len(rev) != 3 || rev[0].rel != "contains" || rev[0].inverse || rev[2].rel != "member_of" || !rev[2].inverse || !rev[2].star {
		t.Errorf("%+v", rev)
	}
}

// ---- durable store ----------------------------------------------------------------------

func TestStoreSnapshotRoundTrips(t *testing.T) {
	sys := mustLoad(t, filepath.Join("..", "..", "examples", "fabric", "hospital"))
	// add the tricky values: quotes, newlines, unicode, nested objects, lists, times
	sys.Store.PutFact(Fact{Path: "note", Key: "k1", Source: "ehr", Confidence: 0.75,
		ObservedAt: time.Date(2026, 12, 7, 13, 0, 0, 123456789, time.UTC),
		Value:      map[string]any{"text": "he said \"hi\"\nand left \\ ${HOME} é日本", "tags": []any{"a", "b"}, "n": 3.5, "deep": map[string]any{"ok": true}}})
	sys.Store.AddEdge(Edge{From: "u:x", Rel: "temp", To: "y", Expires: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)})
	sys.Store.AddACL(ACLEntry{ID: "a1", Subject: "role:r", Action: "read", Resource: "doc:*", Deny: true})
	text := sys.Store.Export()
	mustBCL(t, "store snapshot", text)
	for _, banned := range []string{"{\"", "\":", "[[", "]]"} {
		if strings.Contains(text, banned) {
			t.Errorf("snapshot contains JSON-looking %q", banned)
		}
	}

	restored := NewStore()
	if err := restored.Import(text); err != nil {
		t.Fatal(err)
	}
	if again := restored.Export(); again != text {
		t.Fatalf("export of an import must be identical\n--- first\n%s\n--- again\n%s", text, again)
	}
	if restored.Rev() < sys.Store.Rev() {
		t.Errorf("revision %d should be at least %d", restored.Rev(), sys.Store.Rev())
	}
	f, ok := restored.Fact("note", "k1")
	if !ok || f.Source != "ehr" || f.Confidence != 0.75 || !f.ObservedAt.Equal(time.Date(2026, 12, 7, 13, 0, 0, 123456789, time.UTC)) {
		t.Fatalf("%+v", f)
	}
	m := f.Value.(map[string]any)
	if m["text"] != "he said \"hi\"\nand left \\ ${HOME} é日本" {
		t.Fatalf("text did not survive: %q", m["text"])
	}
	if m["n"] != 3.5 {
		t.Fatalf("number did not survive: %#v", m["n"])
	}

	// decisions are identical on the restored store
	fork := sys.Engine.fork(restored)
	for _, u := range []string{"u:rao", "u:kim", "u:patel", "u:lee"} {
		for _, p := range []string{"8841", "9001", "5555", "6006", "7007"} {
			r := chartReq(t, sys, u, p)
			a, _ := sys.Engine.Check(bg, r)
			b, _ := fork.Check(bg, r)
			if a.Effect != b.Effect || a.Clause != b.Clause || a.Reason != b.Reason {
				t.Fatalf("%s/%s: live %s/%s, restored %s/%s", u, p, a.Effect, a.Clause, b.Effect, b.Clause)
			}
		}
	}
}

func TestDurableStoreSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.bcl")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	s.PutSubject(SubjectRecord{ID: "u:a", Roles: []string{"admin"}, Attrs: map[string]any{"team": "ops"}})
	s.PutFact(Fact{Path: "consent", Key: "p1", Value: map[string]any{"purposes": []any{"treatment"}}})
	s.AddEdge(Edge{From: "u:a", Rel: "member_of", To: "t1"})
	s.RecordCount("reads", "u:a", time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC))
	s.RecordCount("reads", "u:a", time.Date(2026, 12, 7, 14, 1, 0, 0, time.UTC))
	if err := s.PersistErr(); err != nil {
		t.Fatal(err)
	}
	rev := s.Rev()
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	jb, err := os.ReadFile(path + ".journal")
	if err != nil || len(jb) == 0 {
		t.Fatalf("every change appends to the journal: %v", err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if rec, ok := s2.Subject("u:a"); !ok || rec.Attrs["team"] != "ops" || len(rec.Roles) != 1 {
		t.Fatalf("%+v", rec)
	}
	if _, ok := s2.Fact("consent", "p1"); !ok {
		t.Fatal("fact lost")
	}
	if n := len(s2.Edges(time.Now())); n != 1 {
		t.Fatalf("%d edges", n)
	}
	if n := s2.CountSince("reads", "u:a", time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)); n != 2 {
		t.Fatalf("counter survived as %d", n)
	}
	if s2.Rev() < rev {
		t.Fatalf("revision went backwards: %d < %d", s2.Rev(), rev)
	}
	// further changes keep being written, and a corrupt snapshot is refused
	s2.DeleteFact("consent", "p1")
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
	s3, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s3.Fact("consent", "p1"); ok {
		t.Fatal("a deletion must persist")
	}
	if err := s3.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("subject \"x\" {"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(path); err == nil {
		t.Fatal("a corrupt state file must be an error, not an empty store")
	}
}

func TestEngineCountersPersistThroughAuthorize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.bcl")
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"00-engine.bcl": baseEngine, "p.bcl": `
policy "p" {
  rule "quota" {
    kind counter
    name "reads"
    window "1h"
    limit 2
  }
  clause "go" {
    effect allow
    require {
      rules [quota]
    }
  }
}`}
	sys, err := LoadSources(files)
	if err != nil {
		t.Fatal(err)
	}
	eng := sys.Engine.fork(store)
	for i := 0; i < 2; i++ {
		if d, _ := eng.Authorize(bg, req("u", "read", "doc:1")); !d.Allowed() {
			t.Fatal("within quota")
		}
	}
	// "restart": a new engine over the reopened store still sees the quota spent
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := sys.Engine.fork(reopened).Check(bg, req("u", "read", "doc:1")); d.Allowed() {
		t.Fatal("the quota must survive a restart")
	}
}
