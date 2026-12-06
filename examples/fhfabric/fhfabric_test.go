package fhfabric_test

import (
	stdctx "context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"examples/fhfabric"

	"github.com/oarkflow/authz/pkg/fabric"
	fh "github.com/oarkflow/fh"
)

// serve starts an fh app guarded by the expense policy and returns its URL.
func serve(t *testing.T, enf *fabric.Enforcer, mutate func(*fhfabric.Config)) string {
	t.Helper()
	sys, err := fabric.LoadDir("../fabric/expenses")
	if err != nil {
		t.Fatal(err)
	}
	cfg := fhfabric.Config{
		Engine:   sys.Engine,
		Enforcer: enf,
		Authenticate: func(c fh.Ctx) (fabric.Subject, error) {
			id := c.Get("X-User")
			if id == "" {
				return fabric.Subject{}, fhfabric.ErrUnauthenticated
			}
			return fabric.Subject{ID: id}, nil
		},
		Route: func(c fh.Ctx) (string, fabric.Resource, bool) {
			return "approve", fabric.Resource{Type: "expense", ID: c.Params("id")}, true
		},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	app := fh.New(fh.WithStartupBannerDisabled(true))
	app.Post("/expenses/:id/approve", fhfabric.Guard(cfg), func(c fh.Ctx) error {
		return c.SendString("done by " + fhfabric.Subject(c).ID)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.Serve(ln) }()
	t.Cleanup(func() { _ = app.Shutdown() })
	return "http://" + ln.Addr().String()
}

func post(t *testing.T, base, path, user string) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest("POST", base+path, nil)
	if user != "" {
		req.Header.Set("X-User", user)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func TestGuardMapsDecisionsToStatuses(t *testing.T) {
	enf := fabric.NewEnforcer()
	enf.Handle("notify", func(_ stdctx.Context, _ fabric.Obligation, _ *fabric.Enforcement) error { return nil })
	base := serve(t, enf, nil)
	cases := []struct {
		user, path string
		code       int
		in         string
	}{
		{"", "/expenses/1001/approve", 401, "unauthenticated"},
		{"u:ben", "/expenses/1001/approve", 200, "done by u:ben"},
		{"u:ben", "/expenses/1003/approve", 403, "approval_limit"},
		{"u:ben", "/expenses/1002/approve", 403, "own expense"},
		{"u:dee", "/expenses/1003/approve", 200, "done by u:dee"},
	}
	for _, c := range cases {
		code, body, h := post(t, base, c.path, c.user)
		if code != c.code || !strings.Contains(body, c.in) {
			t.Errorf("%s %s: %d %q, want %d containing %q", c.user, c.path, code, body, c.code, c.in)
		}
		if c.user != "" && code != 401 && h.Get("X-Decision-Id") == "" {
			t.Errorf("%s %s: no X-Decision-Id header", c.user, c.path)
		}
	}
}

// An allow whose obligation cannot be discharged is a refusal: the handler
// must not run.
func TestGuardIsFailClosedOnObligations(t *testing.T) {
	enf := fabric.NewEnforcer()
	enf.Handle("notify", func(stdctx.Context, fabric.Obligation, *fabric.Enforcement) error {
		return fmt.Errorf("mail relay down")
	})
	base := serve(t, enf, nil)
	code, body, _ := post(t, base, "/expenses/1003/approve", "u:dee")
	if code != 403 || strings.Contains(body, "done by") {
		t.Fatalf("finance approval while the notify handler fails: %d %q, want 403 and no handler run", code, body)
	}
	if code, _, _ := post(t, base, "/expenses/1001/approve", "u:ben"); code != 200 {
		t.Fatalf("a manager approval has no obligations to fail: %d", code)
	}
}

func TestGuardRefusesUnmappedRoutes(t *testing.T) {
	base := serve(t, nil, func(c *fhfabric.Config) {
		c.Route = func(fh.Ctx) (string, fabric.Resource, bool) { return "", fabric.Resource{}, false }
	})
	if code, _, _ := post(t, base, "/expenses/1001/approve", "u:ben"); code != 403 {
		t.Fatalf("a route with no policy mapping: %d, want 403", code)
	}
}

func TestGuardReportsEveryDecision(t *testing.T) {
	var seen []string
	base := serve(t, fabric.NewEnforcer(), func(c *fhfabric.Config) {
		c.OnDecision = func(_ fh.Ctx, d *fabric.Decision) { seen = append(seen, fmt.Sprint(d.Effect)) }
	})
	post(t, base, "/expenses/1003/approve", "u:ben")
	post(t, base, "/expenses/1001/approve", "u:ben")
	if strings.Join(seen, ",") != "deny,allow" {
		t.Fatalf("decisions seen: %v", seen)
	}
}
