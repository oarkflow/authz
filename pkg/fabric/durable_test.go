package fabric

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

var metaBlock = regexp.MustCompile(`(?s)store "meta" \{.*?\n\}\n`)

// state is a store's content without the snapshot bookkeeping.
func state(s *Store) string { return metaBlock.ReplaceAllString(s.Export(), "") }

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// crashCopy copies the files of an open store as a crash would leave them: no
// Close, no final compaction.
func crashCopy(t *testing.T, path string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "state.bcl")
	copyFile(t, path, dst)
	copyFile(t, path+".journal", dst+".journal")
	return dst
}

func populate(s *Store, n int) {
	base := time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC)
	s.PutSubject(SubjectRecord{ID: "u:a", Type: "user", Roles: []string{"admin", "dev"}, Attrs: map[string]any{"team": "ops", "level": int64(3), "nested": map[string]any{"k": "v"}}})
	s.PutResource(ResourceRecord{Type: "doc", ID: "d1", Attrs: map[string]any{"owner": "u:a", "tags": []any{"x", "y"}}})
	s.AddACL(ACLEntry{ID: "a1", Subject: "u:a", Action: "read", Resource: "doc:*"})
	s.AddACL(ACLEntry{ID: "a2", Subject: "role:viewer", Action: "delete", Resource: "doc:*", Deny: true})
	s.PutApproval(Approval{ID: "ap1", Requester: "u:a", Action: "read", Resource: "doc:d1", Approver: "u:b", Role: "lead", GrantedAt: base})
	s.PutApproval(Approval{ID: "ap2", Requester: "u:a", Action: "read", Resource: "doc:d1", Approver: "u:c", Role: "lead", GrantedAt: base})
	s.RevokeApproval("ap2")
	s.AddEdge(Edge{From: "u:a", Rel: "member_of", To: "t1"})
	s.AddEdge(Edge{From: "u:a", Rel: "member_of", To: "t2", Expires: base.Add(24 * time.Hour)})
	s.RemoveEdge("u:a", "member_of", "t2")
	for i := 0; i < n; i++ {
		s.PutFact(Fact{Path: "score", Key: fmt.Sprint(i), Value: float64(i) / 2, Source: "calc", Confidence: 0.9, ObservedAt: base.Add(time.Duration(i) * time.Second)})
		if i%3 == 0 {
			s.RecordCount("hits", "u:a", base.Add(time.Duration(i)*time.Minute))
		}
		if i%5 == 0 {
			s.DeleteFact("score", fmt.Sprint(i-1))
		}
	}
	s.PutFact(Fact{Path: "consent", Key: "p1", Value: map[string]any{"purposes": []any{"treatment"}, "revoked": false}})
}

func TestJournalRecoversEveryKindOfChangeAfterACrash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.bcl")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	populate(s, 50)
	want := state(s)
	revision := s.Rev()
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	crashed := crashCopy(t, path) // no Close: the journal is all there is
	if _, err := os.Stat(crashed); err == nil {
		t.Fatal("no snapshot should exist before the first compaction")
	}
	r, err := OpenStore(crashed)
	if err != nil {
		t.Fatal(err)
	}
	if got := state(r); got != want {
		t.Fatalf("replay differs from the live store\n--- live\n%s\n--- replayed\n%s", want, got)
	}
	if r.Rev() != revision {
		t.Errorf("revision %d, want %d", r.Rev(), revision)
	}
	if n := r.CountSince("hits", "u:a", time.Time{}); n != 17 {
		t.Errorf("counter hits %d", n)
	}
	if _, ok := r.Fact("score", "4"); ok {
		t.Error("a deleted fact must stay deleted")
	}
	if ap := r.Approvals(); len(ap) != 2 || !ap[1].Revoked {
		t.Errorf("approvals %+v", ap)
	}
	if n := len(r.Edges(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))); n != 1 {
		t.Errorf("edges %d", n)
	}
	// the recovered store keeps journaling, and a second recovery sees everything
	r.PutFact(Fact{Path: "after", Key: "k", Value: "v"})
	want2 := state(r)
	r2, err := OpenStore(crashCopy(t, crashed))
	if err != nil {
		t.Fatal(err)
	}
	if state(r2) != want2 {
		t.Error("changes made after recovery were lost")
	}
	r.Close()
	r2.Close()
	s.Close()
}

func TestTornFinalRecordIsDroppedNotFatal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.bcl")
	s, _ := OpenStoreWith(path, StoreOptions{NoCompactOnClose: true})
	for i := 0; i < 5; i++ {
		s.PutFact(Fact{Path: "k", Key: fmt.Sprint(i), Value: float64(i)})
	}
	s.Close()
	jp := path + ".journal"
	full, _ := os.ReadFile(jp)
	lastStart := strings.LastIndex(string(full), journalMagic)
	for name, cut := range map[string]int{
		"mid-header":  lastStart + 10,
		"mid-body":    lastStart + (len(full)-lastStart)/2,
		"missing nl":  len(full) - 1,
		"after body":  len(full),
		"just header": lastStart + len(strings.SplitN(string(full[lastStart:]), "\n", 2)[0]) + 1,
	} {
		dir := t.TempDir()
		p := filepath.Join(dir, "state.bcl")
		if err := os.WriteFile(p+".journal", full[:cut], 0o600); err != nil {
			t.Fatal(err)
		}
		r, err := OpenStore(p)
		if err != nil {
			t.Fatalf("%s: a torn tail must be recovered, got %v", name, err)
		}
		_, has4 := r.Fact("k", "4")
		for i := 0; i < 4; i++ {
			if _, ok := r.Fact("k", fmt.Sprint(i)); !ok {
				t.Errorf("%s: intact record %d lost", name, i)
			}
		}
		if cut == len(full) != has4 && name != "missing nl" {
			t.Errorf("%s: last record present=%v", name, has4)
		}
		// appending after recovery produces a clean journal
		r.PutFact(Fact{Path: "k", Key: "new", Value: 1.0})
		r.Close()
		r2, err := OpenStore(p)
		if err != nil {
			t.Fatalf("%s: reopen after repair: %v", name, err)
		}
		if _, ok := r2.Fact("k", "new"); !ok {
			t.Errorf("%s: record appended after the repair was lost", name)
		}
		r2.Close()
	}
}

func TestCorruptionBeforeTheTailIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.bcl")
	s, _ := OpenStoreWith(path, StoreOptions{NoCompactOnClose: true})
	for i := 0; i < 6; i++ {
		s.PutFact(Fact{Path: "k", Key: fmt.Sprint(i), Value: float64(i)})
	}
	s.Close()
	jp := path + ".journal"
	b, _ := os.ReadFile(jp)
	// flip one byte in the second record's body: its checksum no longer matches
	idx := strings.Index(string(b), journalMagic)
	second := idx + strings.Index(string(b[idx+1:]), journalMagic) + 1
	body := second + strings.Index(string(b[second:]), "\n") + 1
	b[body+5] ^= 0x20
	if err := os.WriteFile(jp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(path); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("damage followed by valid records must be refused, got %v", err)
	}
}

func TestCompactionKeepsTheJournalShortAndLosesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.bcl")
	s, err := OpenStoreWith(path, StoreOptions{CompactRecords: 20, Sync: SyncNever})
	if err != nil {
		t.Fatal(err)
	}
	populate(s, 200)
	want := state(s)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a snapshot should exist after compaction: %v", err)
	}
	if fi, _ := os.Stat(path + ".journal"); fi.Size() > 20*1500 {
		t.Errorf("journal is %d bytes: compaction should have bounded it", fi.Size())
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	r, err := OpenStore(crashCopy(t, path))
	if err != nil {
		t.Fatal(err)
	}
	if state(r) != want {
		t.Fatal("snapshot plus journal must equal the live state")
	}
	r.Close()
	s.Close()
}

func TestCrashBetweenSnapshotAndTruncationReplaysNothingTwice(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.bcl")
	s, _ := OpenStoreWith(path, StoreOptions{NoCompactOnClose: true})
	for i := 0; i < 10; i++ {
		s.RecordCount("hits", "u", time.Date(2026, 12, 7, 14, i, 0, 0, time.UTC))
	}
	s.PutFact(Fact{Path: "k", Key: "1", Value: "v"})
	s.Flush()
	journalBefore, _ := os.ReadFile(path + ".journal")
	if err := s.Compact(); err != nil { // snapshot written, journal emptied
		t.Fatal(err)
	}
	s.Close()
	// simulate dying after the snapshot rename but before the truncation
	if err := os.WriteFile(path+".journal", journalBefore, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if n := r.CountSince("hits", "u", time.Time{}); n != 10 {
		t.Fatalf("the snapshot already holds the counter hits; replaying the old journal doubled them to %d", n)
	}
}

func TestStoreFilesAreLockedAgainstASecondWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.bcl")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(path); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("a second writer must be refused, got %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenStore(path)
	if err != nil {
		t.Fatalf("after Close the files are free: %v", err)
	}
	s2.Close()
	if err := s2.Close(); err != nil {
		t.Errorf("Close is idempotent: %v", err)
	}
}

func TestJournalSurvivesConcurrentWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.bcl")
	s, err := OpenStoreWith(path, StoreOptions{Sync: SyncInterval, SyncEvery: 5 * time.Millisecond, CompactRecords: 300})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				s.PutFact(Fact{Path: "p", Key: fmt.Sprintf("%d-%d", g, i), Value: float64(i)})
				if i%7 == 0 {
					s.AddEdge(Edge{From: fmt.Sprint(g), Rel: "r", To: fmt.Sprint(i)})
				}
			}
		}(g)
	}
	wg.Wait()
	want := state(s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if state(r) != want {
		t.Fatal("concurrent writes must replay to the identical state")
	}
	if len(r.FactsByPath("p")) != 800 {
		t.Errorf("%d facts", len(r.FactsByPath("p")))
	}
}

func TestChangeCostDoesNotGrowWithState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.bcl")
	s, err := OpenStoreWith(path, StoreOptions{Sync: SyncNever, CompactRecords: 1 << 30, CompactBytes: 1 << 40})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	timeN := func(n, offset int) time.Duration {
		start := time.Now()
		for i := 0; i < n; i++ {
			s.PutFact(Fact{Path: "p", Key: fmt.Sprint(offset + i), Value: float64(i)})
		}
		return time.Since(start)
	}
	small := timeN(2000, 0)
	timeN(30000, 2000) // grow the state
	large := timeN(2000, 40000)
	// the old design rewrote the whole snapshot each time: this would be 15x slower
	if large > small*4+50*time.Millisecond {
		t.Errorf("2000 changes took %s on a small store and %s on a large one", small, large)
	}
	fi, _ := os.Stat(path + ".journal")
	perRecord := fi.Size() / 34000
	if perRecord > 400 {
		t.Errorf("%d bytes per record", perRecord)
	}
	if s.PersistErr() != nil {
		t.Fatal(s.PersistErr())
	}
}

func TestJournalWriteFailureIsReported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.bcl")
	var got error
	s, _ := OpenStoreWith(path, StoreOptions{OnError: func(err error) { got = err }})
	s.jr.f.Close() // the disk "goes away"
	s.PutFact(Fact{Path: "k", Key: "1", Value: 1.0})
	if s.PersistErr() == nil || got == nil {
		t.Fatal("a failed journal write must be reported, not swallowed")
	}
	if _, ok := s.Fact("k", "1"); !ok {
		t.Error("the store keeps serving from memory")
	}
}
