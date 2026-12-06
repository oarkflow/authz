package fabric

import (
	"context"
	"fmt"
	"strings"
)

// Enforcement is the outcome of applying a decision at the enforcement point.
type Enforcement struct {
	Allowed    bool
	Reason     string
	Discharged []string
	// Record is the data the PEP is about to release; handlers (masking,
	// watermarking) rewrite it. It is nil when access is refused.
	Record map[string]any
	Notes  []string
}

// ObligationHandler discharges one obligation. Returning an error fails the
// enforcement: an allow whose obligations cannot be met is a deny.
type ObligationHandler func(ctx context.Context, o Obligation, enf *Enforcement) error

// Enforcer is the policy enforcement point's obligation runtime.
//
// The rule is fail-closed: if a decision carries an obligation the enforcer has
// no handler for, or a handler fails, the request is refused. That is what
// makes obligations part of the contract rather than advice.
type Enforcer struct {
	handlers map[string]ObligationHandler
	// Leases, when set, makes Enforce refuse decisions whose lease is no
	// longer valid.
	Leases *LeaseManager
}

// NewEnforcer returns an enforcer with handlers for the obligation types that
// need no outside system: audit, watermark, mask, notify and review_within.
// Register handlers for the rest (such as step_up) with Handle.
func NewEnforcer() *Enforcer {
	e := &Enforcer{handlers: map[string]ObligationHandler{}}
	e.Handle("audit", func(_ context.Context, o Obligation, enf *Enforcement) error {
		enf.Notes = append(enf.Notes, fmt.Sprintf("audited at level %v", orAny(o.Params["level"], "standard")))
		return nil
	})
	e.Handle("watermark", func(_ context.Context, o Obligation, enf *Enforcement) error {
		if enf.Record != nil {
			enf.Record["_watermark"] = fmt.Sprint(orAny(o.Params["label"], "restricted"))
		}
		return nil
	})
	e.Handle("mask", func(_ context.Context, o Obligation, enf *Enforcement) error {
		for _, f := range asStrings(o.Params["fields"]) {
			if enf.Record != nil {
				if _, ok := enf.Record[f]; ok {
					enf.Record[f] = "***"
				}
			}
		}
		return nil
	})
	e.Handle("notify", func(_ context.Context, o Obligation, enf *Enforcement) error {
		enf.Notes = append(enf.Notes, fmt.Sprintf("notified %v", orAny(o.Params["team"], "owner")))
		return nil
	})
	e.Handle("review_within", func(_ context.Context, o Obligation, enf *Enforcement) error {
		enf.Notes = append(enf.Notes, fmt.Sprintf("review due within %v", orAny(o.Params["within"], "24h")))
		return nil
	})
	return e
}

func orAny(v any, def any) any {
	if v == nil {
		return def
	}
	return v
}

// Handle registers the handler for an obligation type.
func (e *Enforcer) Handle(typ string, h ObligationHandler) { e.handlers[typ] = h }

// Enforce applies a decision to a record the caller is about to release.
func (e *Enforcer) Enforce(ctx context.Context, d *Decision, record map[string]any) *Enforcement {
	enf := &Enforcement{}
	switch d.Effect {
	case Deny:
		enf.Reason = "denied: " + d.Reason
		return enf
	case Challenge:
		enf.Reason = "step-up required: " + strings.Join(d.ObligationNames(), ", ")
		return enf
	case Pending:
		enf.Reason = "approval pending: " + d.Reason
		return enf
	}
	if e.Leases != nil && d.Lease != nil {
		if ok, why := e.Leases.Valid(d.Lease.ID); !ok {
			enf.Reason = "lease " + why
			return enf
		}
	}
	enf.Record = copyMap(record)
	for _, o := range d.Obligations {
		h, ok := e.handlers[o.Type]
		if !ok {
			enf.Record = nil
			enf.Reason = fmt.Sprintf("refused: no handler for obligation %q (type %q)", o.Name, o.Type)
			return enf
		}
		if err := h(ctx, o, enf); err != nil {
			enf.Record = nil
			enf.Reason = fmt.Sprintf("refused: obligation %q failed: %v", o.Name, err)
			return enf
		}
		enf.Discharged = append(enf.Discharged, o.Name)
	}
	enf.Allowed = true
	enf.Reason = "released with " + fmt.Sprint(len(enf.Discharged)) + " obligation(s) discharged"
	return enf
}
