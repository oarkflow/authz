package fabric

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"
)

// AuditRecord is one link of the tamper-evident audit chain.
type AuditRecord struct {
	Seq      uint64
	Time     time.Time
	Decision string
	Subject  string
	Action   string
	Resource string
	Effect   string
	Policy   string
	Clause   string
	Token    string
	PrevHash string
	Hash     string
}

func (r AuditRecord) payload() string {
	return strings.Join([]string{
		fmt.Sprint(r.Seq), r.Time.UTC().Format(time.RFC3339), r.Decision, r.Subject, r.Action,
		r.Resource, r.Effect, r.Policy, r.Clause, r.Token,
	}, "|")
}

func chainHash(prev, payload string) string {
	sum := sha256.Sum256([]byte(prev + "\n" + payload))
	return hex.EncodeToString(sum[:])
}

// AuditChain is an append-only log where each record commits to the one
// before it, so any edit, deletion or reordering is detectable.
type AuditChain struct {
	mu   sync.Mutex
	recs []AuditRecord
}

// NewAuditChain returns an empty chain.
func NewAuditChain() *AuditChain { return &AuditChain{} }

// Append records a decision.
func (c *AuditChain) Append(d *Decision) AuditRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec := AuditRecord{
		Seq: uint64(len(c.recs) + 1), Time: d.Time, Decision: d.ID,
		Subject: d.Request.Subject.ID, Action: d.Request.Action, Resource: d.Request.Resource.Key(),
		Effect: d.Effect.String(), Policy: d.Policy, Clause: d.Clause, Token: d.Token,
	}
	if n := len(c.recs); n > 0 {
		rec.PrevHash = c.recs[n-1].Hash
	}
	rec.Hash = chainHash(rec.PrevHash, rec.payload())
	c.recs = append(c.recs, rec)
	return rec
}

// Records returns a copy of the chain.
func (c *AuditChain) Records() []AuditRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]AuditRecord(nil), c.recs...)
}

// Verify recomputes every hash and reports the first inconsistency.
func (c *AuditChain) Verify() error {
	return verifyRecords(c.Records())
}

func verifyRecords(recs []AuditRecord) error {
	prev := ""
	for i, r := range recs {
		if r.Seq != uint64(i+1) {
			return fmt.Errorf("audit: record %d has sequence %d", i+1, r.Seq)
		}
		if r.PrevHash != prev {
			return fmt.Errorf("audit: record %d does not link to its predecessor", r.Seq)
		}
		if want := chainHash(prev, r.payload()); r.Hash != want {
			return fmt.Errorf("audit: record %d has been altered", r.Seq)
		}
		prev = r.Hash
	}
	return nil
}

// Export writes the chain as BCL.
func (c *AuditChain) Export() string {
	w := &writer{}
	w.comment("fabric audit chain: every record commits to the previous one")
	for _, r := range c.Records() {
		w.open("record", fmt.Sprint(r.Seq))
		w.attr("time", r.Time)
		w.attr("decision", r.Decision)
		w.attr("subject", r.Subject)
		w.attr("action", r.Action)
		w.attr("resource", r.Resource)
		w.attr("effect", r.Effect)
		w.attr("policy", r.Policy)
		w.attr("clause", r.Clause)
		w.attr("token", r.Token)
		w.attr("prev_hash", r.PrevHash)
		w.attr("hash", r.Hash)
		w.close()
	}
	return w.String()
}

// VerifyExport re-reads an exported chain and verifies it end to end.
func VerifyExport(src string) error {
	n, err := compileBCL("audit", []byte(src), "", nil)
	if err != nil {
		return err
	}
	var recs []AuditRecord
	for _, b := range topBlocks(n) {
		if b.Type != "record" {
			continue
		}
		var seq uint64
		fmt.Sscan(b.ID, &seq)
		recs = append(recs, AuditRecord{
			Seq: seq, Time: timeOf(b.Body, "time"), Decision: str(b.Body, "decision"),
			Subject: str(b.Body, "subject"), Action: str(b.Body, "action"), Resource: str(b.Body, "resource"),
			Effect: str(b.Body, "effect"), Policy: str(b.Body, "policy"), Clause: str(b.Body, "clause"),
			Token: str(b.Body, "token"), PrevHash: str(b.Body, "prev_hash"), Hash: str(b.Body, "hash"),
		})
	}
	return verifyRecords(recs)
}
