// Package fhfabric is a policy enforcement point for the fh web server: a
// middleware that asks a fabric engine whether the caller may do what the
// route does, and turns the answer into an HTTP response.
//
//	deny       403, with the reason and what would change the answer
//	pending    202, the request waits for an approval
//	challenge  401, with the step-up the policy asks for
//	allow      the handler runs; the obligations have been discharged first
//
// The middleware is fail-closed: a request it cannot identify, a route it has
// no mapping for, an engine error, or an obligation nobody can discharge all
// end in a refusal and the handler never runs.
//
// It owns no authorization rules. Who the caller is (Authenticate) and what
// the route means in policy terms (Route) are the application's; whether that
// is allowed is the policy's.
package fhfabric

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/oarkflow/authz/pkg/fabric"
	fh "github.com/oarkflow/fh"
)

// Locals keys the middleware sets for the handler.
const (
	LocalDecision = "fabric.decision"
	LocalSubject  = "fabric.subject"
)

// ErrUnauthenticated is what Authenticate returns for a missing or bad
// credential; the middleware answers 401.
var ErrUnauthenticated = errors.New("unauthenticated")

// Config wires the middleware to an application.
type Config struct {
	Engine *fabric.Engine
	// Enforcer discharges obligations on allow. Nil means fabric.NewEnforcer().
	Enforcer *fabric.Enforcer
	// Authenticate says who is calling. Return ErrUnauthenticated (or wrap it)
	// when there is no valid credential.
	Authenticate func(c fh.Ctx) (fabric.Subject, error)
	// Route maps a request to a policy question: the action and the resource.
	// ok=false means the route has no policy mapping, and the request is refused.
	Route func(c fh.Ctx) (action string, res fabric.Resource, ok bool)
	// Env adds environment attributes (ip, purpose, ...). Optional.
	Env func(c fh.Ctx) map[string]any
	// OnDecision sees every decision, allowed or not (for logging and metrics).
	OnDecision func(c fh.Ctx, d *fabric.Decision)
}

// Authenticate runs only the authentication half, for routes that need a known
// caller but no policy question (a worklist the handler filters itself).
func Authenticate(cfg Config) fh.HandlerFunc {
	return func(c fh.Ctx) error {
		sub, err := cfg.Authenticate(c)
		if err != nil {
			return unauthenticated(c, err)
		}
		c.Locals(LocalSubject, sub)
		return c.Next()
	}
}

// Guard returns the middleware that authenticates, asks the policy, and lets
// the handler run only on an allow.
func Guard(cfg Config) fh.HandlerFunc {
	enf := cfg.Enforcer
	if enf == nil {
		enf = fabric.NewEnforcer()
	}
	return func(c fh.Ctx) error {
		sub, ok := c.Locals(LocalSubject).(fabric.Subject)
		if !ok {
			var err error
			if sub, err = cfg.Authenticate(c); err != nil {
				return unauthenticated(c, err)
			}
			c.Locals(LocalSubject, sub)
		}
		action, res, mapped := cfg.Route(c)
		if !mapped {
			return refuse(c, http.StatusForbidden, map[string]any{"error": "forbidden", "reason": "no policy covers this route"})
		}
		req := &fabric.Request{Subject: sub, Action: action, Resource: res}
		if cfg.Env != nil {
			req.Env = cfg.Env(c)
		}
		d, err := cfg.Engine.Check(context.Background(), req)
		if err != nil {
			return refuse(c, http.StatusInternalServerError, map[string]any{"error": "authorization unavailable"})
		}
		if cfg.OnDecision != nil {
			cfg.OnDecision(c, d)
		}
		c.Locals(LocalDecision, d)
		c.Set("X-Decision-Id", d.ID)
		if d.Clause != "" {
			c.Set("X-Decision-Clause", d.Clause)
		}
		switch d.Effect {
		case fabric.Allow:
			e := enf.Enforce(context.Background(), d, nil)
			if !e.Allowed {
				return refuse(c, http.StatusForbidden, map[string]any{"error": "forbidden", "reason": e.Reason, "decision": d.ID})
			}
			if len(e.Discharged) > 0 {
				c.Set("X-Obligations", strings.Join(e.Discharged, ","))
			}
			return c.Next()
		case fabric.Pending:
			return refuse(c, http.StatusAccepted, body("pending", d))
		case fabric.Challenge:
			c.Set("WWW-Authenticate", `step-up realm="fabric", obligations="`+strings.Join(d.ObligationNames(), ",")+`"`)
			return refuse(c, http.StatusUnauthorized, body("step-up required", d))
		}
		return refuse(c, http.StatusForbidden, body("forbidden", d))
	}
}

// Decision returns the decision the guard made for this request.
func Decision(c fh.Ctx) *fabric.Decision {
	d, _ := c.Locals(LocalDecision).(*fabric.Decision)
	return d
}

// Subject returns the authenticated caller.
func Subject(c fh.Ctx) fabric.Subject {
	s, _ := c.Locals(LocalSubject).(fabric.Subject)
	return s
}

func body(status string, d *fabric.Decision) map[string]any {
	out := map[string]any{"error": status, "reason": d.Reason, "decision": d.ID, "clause": d.Clause}
	// Several clauses can be blocked by the same rule; say each need once.
	var needs []map[string]string
	seen := map[[2]string]bool{}
	for _, cf := range d.Counter {
		for _, n := range cf.Needs {
			k := [2]string{n.Rule, n.Hint}
			if seen[k] {
				continue
			}
			seen[k] = true
			needs = append(needs, map[string]string{"rule": n.Rule, "hint": n.Hint})
		}
	}
	if len(needs) > 0 {
		out["needs"] = needs
	}
	return out
}

func refuse(c fh.Ctx, code int, v map[string]any) error { return c.Status(code).JSON(v) }

func unauthenticated(c fh.Ctx, err error) error {
	c.Set("WWW-Authenticate", `Bearer realm="fabric"`)
	return refuse(c, http.StatusUnauthorized, map[string]any{"error": "unauthenticated", "reason": err.Error()})
}
