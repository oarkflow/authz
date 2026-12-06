package fabric

import (
	"bytes"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Durable state.
//
// A durable store is two BCL files: a snapshot and an append-only journal.
// Every mutation appends one record to the journal (a few hundred bytes, one
// write, one optional fsync), so the cost of a change does not grow with the
// size of the state. When the journal gets long the store compacts: it writes a
// fresh snapshot atomically and starts a new journal.
//
// A journal record is a framed BCL block:
//
//	#fabric-journal 1 <seq> <length> <crc32>
//	fact "consent|p:8841" {
//	  path "consent"
//	  ...
//	}
//
// The frame lets recovery tell a torn write (a crash mid-append, which it
// truncates) from corruption in the middle of the file (which it refuses). The
// snapshot records the last journal sequence it contains, so a crash between
// writing a snapshot and truncating the journal replays nothing twice.

// SyncMode says when the journal is forced to disk.
type SyncMode int

const (
	// SyncAlways fsyncs after every record: nothing acknowledged is lost.
	SyncAlways SyncMode = iota
	// SyncInterval fsyncs in the background every SyncEvery: a crash may lose the
	// last interval, but writes are cheap.
	SyncInterval
	// SyncNever leaves flushing to the operating system.
	SyncNever
)

// StoreOptions tunes a durable store.
type StoreOptions struct {
	Sync SyncMode
	// SyncEvery is the background fsync period for SyncInterval (default 50ms).
	SyncEvery time.Duration
	// CompactRecords compacts after this many journal records (default 4096).
	CompactRecords int
	// CompactBytes compacts when the journal exceeds this size (default 4 MiB).
	CompactBytes int64
	// NoCompactOnClose leaves the journal in place when the store is closed.
	NoCompactOnClose bool
	// OnError is called when a journal write fails; the store keeps serving from
	// memory and PersistErr reports the failure.
	OnError func(error)
}

func (o StoreOptions) withDefaults() StoreOptions {
	if o.SyncEvery <= 0 {
		o.SyncEvery = 50 * time.Millisecond
	}
	if o.CompactRecords <= 0 {
		o.CompactRecords = 4096
	}
	if o.CompactBytes <= 0 {
		o.CompactBytes = 4 << 20
	}
	return o
}

// ErrJournalCorrupt is returned when the journal is damaged somewhere other than
// its tail.
var ErrJournalCorrupt = errors.New("fabric: journal is corrupt before its end")

// ---- writing blocks ------------------------------------------------------------

func writeSubject(w *writer, r SubjectRecord) {
	w.open("subject", r.ID)
	w.attrIf("type", r.Type)
	w.attrIf("roles", r.Roles)
	w.mapBlock("attrs", r.Attrs)
	w.close()
}

func writeResource(w *writer, r ResourceRecord) {
	w.open("resource", r.Type+":"+r.ID)
	w.mapBlock("attrs", r.Attrs)
	w.close()
}

func writeFact(w *writer, f Fact) {
	w.open("fact", f.Path+"|"+f.Key)
	w.attr("path", f.Path)
	w.attr("key", f.Key)
	switch v := f.Value.(type) {
	case map[string]any:
		w.mapBlock("value", v)
	default:
		w.attr("value", v)
	}
	w.attrIf("source", f.Source)
	w.attrIf("observed", f.ObservedAt)
	if f.Confidence != 0 {
		w.attr("confidence", f.Confidence)
	}
	w.close()
}

func writeEdge(w *writer, e Edge) {
	w.open("edge", e.From+"|"+e.Rel+"|"+e.To)
	w.attr("from", e.From)
	w.attr("rel", e.Rel)
	w.attr("to", e.To)
	w.attrIf("expires", e.Expires)
	w.close()
}

func writeACL(w *writer, a ACLEntry) {
	w.open("acl", a.ID)
	w.attr("subject", a.Subject)
	w.attrIf("action", a.Action)
	w.attr("resource", a.Resource)
	eff := "allow"
	if a.Deny {
		eff = "deny"
	}
	w.attr("effect", eff)
	w.attrIf("expires", a.Expires)
	w.close()
}

func writeApproval(w *writer, a Approval) {
	w.open("approval", a.ID)
	w.attr("requester", a.Requester)
	w.attrIf("action", a.Action)
	w.attr("resource", a.Resource)
	w.attr("approver", a.Approver)
	w.attrIf("role", a.Role)
	w.attrIf("granted", a.GrantedAt)
	w.attrIf("expires", a.Expires)
	if a.Revoked {
		w.attr("revoked", true)
	}
	w.close()
}

// Export renders the whole store as BCL.
func (s *Store) Export() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.exportLocked()
}

func (s *Store) exportLocked() string {
	w := &writer{}
	w.comment("fabric store snapshot")
	w.open("store", "meta")
	w.attr("revision", s.rev)
	if s.jr != nil {
		w.attr("journal_seq", s.jr.seq)
	}
	w.close()

	ids := make([]string, 0, len(s.subjects))
	for id := range s.subjects {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		writeSubject(w, s.subjects[id])
	}
	keys := make([]string, 0, len(s.resources))
	for k := range s.resources {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		writeResource(w, s.resources[k])
	}
	fkeys := make([]string, 0, len(s.facts))
	for k := range s.facts {
		fkeys = append(fkeys, k)
	}
	sort.Strings(fkeys)
	for _, k := range fkeys {
		writeFact(w, s.facts[k])
	}
	for _, e := range s.edges {
		writeEdge(w, e)
	}
	for _, a := range s.acls {
		writeACL(w, a)
	}
	aids := make([]string, 0, len(s.approvals))
	for id := range s.approvals {
		aids = append(aids, id)
	}
	sort.Strings(aids)
	for _, id := range aids {
		writeApproval(w, s.approvals[id])
	}
	ckeys := make([]string, 0, len(s.counters))
	for k := range s.counters {
		ckeys = append(ckeys, k)
	}
	sort.Strings(ckeys)
	for _, k := range ckeys {
		if len(s.counters[k]) == 0 {
			continue
		}
		name, key := splitFactKey(k)
		w.open("counter", name+"|"+key)
		w.attr("name", name)
		w.attr("key", key)
		at := make([]any, len(s.counters[k]))
		for i, t := range s.counters[k] {
			at[i] = t.UTC().Format(time.RFC3339Nano)
		}
		w.attr("at", at)
		w.close()
	}
	return w.String()
}

func splitFactKey(k string) (a, b string) {
	for i := 0; i < len(k); i++ {
		if k[i] == 0 {
			return k[:i], k[i+1:]
		}
	}
	return k, ""
}

// Import reads a snapshot (or any data blocks) into the store.
func (s *Store) Import(text string) error {
	_, err := s.importBlocks(text)
	return err
}

// importBlocks applies the blocks in text and returns the snapshot's metadata.
func (s *Store) importBlocks(text string) (meta struct{ rev, seq uint64 }, err error) {
	n, err := compileBCL("store", []byte(text), "", nil)
	if err != nil {
		return meta, err
	}
	for _, b := range topBlocks(n) {
		if err := s.applyOp(b); err != nil {
			return meta, fmt.Errorf("%s %q: %w", b.Type, b.ID, err)
		}
		if b.Type == "store" {
			meta.rev = uint64(integer(b.Body, "revision", 0))
			meta.seq = uint64(integer(b.Body, "journal_seq", 0))
		}
	}
	s.mu.Lock()
	if meta.rev > s.rev {
		s.rev = meta.rev
	}
	s.mu.Unlock()
	return meta, nil
}

// applyOp applies one snapshot or journal block to the store.
func (s *Store) applyOp(b typedBlock) error {
	switch b.Type {
	case "store":
		return nil
	case "delete_fact":
		s.DeleteFact(str(b.Body, "path"), str(b.Body, "key"))
		return nil
	case "remove_edge":
		s.RemoveEdge(str(b.Body, "from"), str(b.Body, "rel"), str(b.Body, "to"))
		return nil
	case "revoke_approval":
		s.RevokeApproval(b.ID)
		return nil
	}
	return applyData(s, b, time.Time{})
}

// ---- the journal ---------------------------------------------------------------

type journal struct {
	path    string
	f       *os.File
	seq     uint64 // last sequence written
	records int    // records since the last compaction
	bytes   int64
	opts    StoreOptions
	dirty   bool
	err     error
	stop    chan struct{}
	done    chan struct{}
	mu      sync.Mutex // guards f, dirty, err against the background syncer
}

const journalMagic = "#fabric-journal 1"

func frame(seq uint64, text string) []byte {
	crc := crc32.ChecksumIEEE([]byte(text))
	return []byte(fmt.Sprintf("%s %d %d %08x\n%s\n", journalMagic, seq, len(text), crc, text))
}

// append writes one record. The caller holds the store lock, which orders
// records exactly like the mutations they describe.
func (j *journal) append(text string, s *Store) {
	j.seq++
	rec := frame(j.seq, text)
	j.mu.Lock()
	_, err := j.f.Write(rec)
	if err == nil && j.opts.Sync == SyncAlways {
		err = j.f.Sync()
	} else {
		j.dirty = true
	}
	if err != nil && j.err == nil {
		j.err = err
		if j.opts.OnError != nil {
			j.opts.OnError(err)
		}
	}
	j.mu.Unlock()
	j.records++
	j.bytes += int64(len(rec))
	if j.records >= j.opts.CompactRecords || j.bytes >= j.opts.CompactBytes {
		s.compactLocked()
	}
}

func (j *journal) sync() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.dirty && j.f != nil {
		if err := j.f.Sync(); err != nil && j.err == nil {
			j.err = err
		}
		j.dirty = false
	}
}

func (j *journal) run() {
	defer close(j.done)
	t := time.NewTicker(j.opts.SyncEvery)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			j.sync()
		case <-j.stop:
			return
		}
	}
}

func (s *Store) logLocked(render func(w *writer)) {
	if s.jr == nil {
		return
	}
	w := &writer{}
	render(w)
	s.jr.append(w.String(), s)
}

// compactLocked writes a snapshot and starts a fresh journal. The snapshot
// names the last journal sequence it contains, so if the process dies between
// the two steps, recovery skips the records the snapshot already holds.
func (s *Store) compactLocked() {
	if s.jr == nil {
		return
	}
	if err := writeAtomic(s.dur.path, []byte(s.exportLocked())); err != nil {
		s.jr.fail(err)
		return
	}
	j := s.jr
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.f.Truncate(0); err != nil {
		j.fail0(err)
		return
	}
	if _, err := j.f.Seek(0, io.SeekStart); err != nil {
		j.fail0(err)
		return
	}
	_ = j.f.Sync()
	j.records, j.bytes, j.dirty = 0, 0, false
}

func (j *journal) fail(err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.fail0(err)
}

func (j *journal) fail0(err error) {
	if j.err == nil {
		j.err = err
		if j.opts.OnError != nil {
			j.opts.OnError(err)
		}
	}
}

// durable is a store's connection to its files.
type durable struct {
	path string
	lock *os.File
	mu   sync.Mutex
}

// replay applies the intact records of a journal and reports where the intact
// prefix ends. A damaged tail (a torn final write) is expected after a crash;
// damage followed by further valid records is corruption.
func replay(s *Store, data []byte, after uint64) (lastSeq uint64, goodEnd int, count int, err error) {
	pos := 0
	for pos < len(data) {
		nl := bytes.IndexByte(data[pos:], '\n')
		if nl < 0 {
			break
		}
		header := string(data[pos : pos+nl])
		fields := strings.Fields(header)
		if len(fields) != 5 || fields[0]+" "+fields[1] != journalMagic {
			break
		}
		seq, e1 := strconv.ParseUint(fields[2], 10, 64)
		length, e2 := strconv.Atoi(fields[3])
		crc, e3 := strconv.ParseUint(fields[4], 16, 32)
		if e1 != nil || e2 != nil || e3 != nil || length < 0 {
			break
		}
		start := pos + nl + 1
		end := start + length
		if end+1 > len(data) || data[end] != '\n' {
			break
		}
		body := data[start:end]
		if crc32.ChecksumIEEE(body) != uint32(crc) {
			break
		}
		if seq > after {
			n, cerr := compileBCL("journal", body, "", nil)
			if cerr != nil {
				return lastSeq, pos, count, fmt.Errorf("%w: record %d: %v", ErrJournalCorrupt, seq, cerr)
			}
			for _, b := range topBlocks(n) {
				if aerr := s.applyOp(b); aerr != nil {
					return lastSeq, pos, count, fmt.Errorf("%w: record %d: %v", ErrJournalCorrupt, seq, aerr)
				}
			}
			count++
		}
		lastSeq = seq
		pos = end + 1
		goodEnd = pos
	}
	if goodEnd < len(data) {
		// anything left must be a torn tail: no valid record may follow
		if idx := bytes.Index(data[goodEnd+1:], []byte(journalMagic)); idx >= 0 {
			return lastSeq, goodEnd, count, ErrJournalCorrupt
		}
	}
	return lastSeq, goodEnd, count, nil
}

// OpenStore opens a store backed by a snapshot file and a journal
// (path and path+".journal") with the default options.
func OpenStore(path string) (*Store, error) { return OpenStoreWith(path, StoreOptions{}) }

// OpenStoreWith opens a durable store. It takes an exclusive lock on the files
// (so two processes cannot interleave journal records), loads the snapshot,
// replays the journal and truncates a torn final record.
func OpenStoreWith(path string, opts StoreOptions) (*Store, error) {
	opts = opts.withDefaults()
	lock, err := lockFile(path + ".lock")
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Store, error) {
		unlockFile(lock)
		return nil, err
	}
	s := NewStore()
	var snapSeq uint64
	if b, err := os.ReadFile(path); err == nil {
		meta, err := s.importBlocks(string(b))
		if err != nil {
			return fail(fmt.Errorf("fabric: %s: %w", path, err))
		}
		snapSeq = meta.seq
	} else if !os.IsNotExist(err) {
		return fail(err)
	}
	jpath := path + ".journal"
	data, err := os.ReadFile(jpath)
	if err != nil && !os.IsNotExist(err) {
		return fail(err)
	}
	last, goodEnd, replayed, err := replay(s, data, snapSeq)
	if err != nil {
		return fail(fmt.Errorf("fabric: %s: %w", jpath, err))
	}
	if last < snapSeq {
		last = snapSeq
	}
	f, err := os.OpenFile(jpath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fail(err)
	}
	if goodEnd < len(data) { // drop the torn tail
		if err := f.Truncate(int64(goodEnd)); err != nil {
			f.Close()
			return fail(err)
		}
	}
	if _, err := f.Seek(int64(goodEnd), io.SeekStart); err != nil {
		f.Close()
		return fail(err)
	}
	j := &journal{path: jpath, f: f, seq: last, records: replayed, bytes: int64(goodEnd), opts: opts}
	if opts.Sync == SyncInterval {
		j.stop, j.done = make(chan struct{}), make(chan struct{})
		go j.run()
	}
	s.dur = &durable{path: path, lock: lock}
	s.mu.Lock()
	s.jr = j
	s.mu.Unlock()
	return s, nil
}

// Flush forces the journal to disk and reports the last write error.
func (s *Store) Flush() error {
	if s.jr == nil {
		return nil
	}
	s.jr.mu.Lock()
	if s.jr.f != nil {
		if err := s.jr.f.Sync(); err != nil && s.jr.err == nil {
			s.jr.err = err
		}
		s.jr.dirty = false
	}
	s.jr.mu.Unlock()
	return s.PersistErr()
}

// Compact writes a fresh snapshot and empties the journal.
func (s *Store) Compact() error {
	if s.jr == nil {
		return nil
	}
	s.mu.Lock()
	s.compactLocked()
	s.mu.Unlock()
	return s.PersistErr()
}

// PersistErr returns the first error a journal or snapshot write hit, if any.
func (s *Store) PersistErr() error {
	if s.jr == nil {
		return nil
	}
	s.jr.mu.Lock()
	defer s.jr.mu.Unlock()
	return s.jr.err
}

// Close flushes, compacts (unless disabled), closes the files and releases the
// lock. The store stays usable in memory but no longer persists.
func (s *Store) Close() error {
	if s.jr == nil {
		return nil
	}
	j := s.jr
	if j.stop != nil {
		close(j.stop)
		<-j.done
	}
	s.mu.Lock()
	if !j.opts.NoCompactOnClose {
		s.compactLocked()
	}
	s.jr = nil
	s.mu.Unlock()
	j.mu.Lock()
	err := j.err
	if j.f != nil {
		if e := j.f.Sync(); e != nil && err == nil {
			err = e
		}
		if e := j.f.Close(); e != nil && err == nil {
			err = e
		}
		j.f = nil
	}
	j.mu.Unlock()
	unlockFile(s.dur.lock)
	return err
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".fabric-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil { // make the rename itself durable
		d.Sync()
		d.Close()
	}
	return nil
}
