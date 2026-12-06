// Command expenses-api is the expense approval policy behind a real HTTP
// service, built on the fh web server and the fhfabric middleware.
//
//	cd examples && go run ./fabric/expenses-api            # scripted run, no port needed
//	cd examples && go run ./fabric/expenses-api -listen :8080
//
// The policy is the one in ../expenses (BCL, with proved invariants). Nothing
// about who may approve what is written in Go: the routes only say "this is the
// approve action on that expense", and the middleware asks the engine.
//
//	GET  /expenses                 the caller's worklist (each expense checked)
//	GET  /expenses/:id/approvers   who may approve it (WhoCan)
//	POST /expenses/:id/approve     guarded: 200 on allow, 403 on deny, with the way forward
//
// An approval changes the world: the cost center's spend grows, so the next
// expense that no longer fits the budget is refused by the same policy, with
// no code change.
package main

import (
	stdctx "context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"

	"examples/fhfabric"
	"github.com/oarkflow/authz/pkg/fabric"
	fh "github.com/oarkflow/fh"
)

func main() {
	dir := flag.String("dir", "fabric/expenses", "the policy deployment directory")
	listen := flag.String("listen", "", "serve on this address instead of running the scripted demo")
	flag.Parse()
	sys, err := fabric.LoadDir(*dir)
	if err != nil {
		die(err)
	}
	srv := &server{sys: sys, secret: secret()}
	if *listen != "" {
		app := srv.app()
		fmt.Printf("listening on %s; tokens:\n", *listen)
		for _, u := range sys.Engine.Store().Subjects() {
			fmt.Printf("  %-6s %s\n", u.ID, srv.token(u.ID))
		}
		die(app.Listen(*listen))
	}
	// The scripted run serves on a free loopback port and talks to it over HTTP.
	app := srv.app(fh.WithStartupBannerDisabled(true))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		die(err)
	}
	go func() { _ = app.Serve(ln) }()
	defer app.Shutdown()
	if !demo(srv, "http://"+ln.Addr().String()) {
		os.Exit(1)
	}
}

// ---- the service -----------------------------------------------------------------

type server struct {
	sys    *fabric.System
	secret []byte
	mu     sync.Mutex // approvals change the cost center's spend: one at a time
	outbox []string   // notifications the obligation handler queued
}

func (s *server) app(opts ...fh.Option) *fh.App {
	// The notify obligation (finance is told about approvals they own) is
	// discharged by the application: here it queues a message.
	enf := fabric.NewEnforcer()
	enf.Handle("notify", func(_ stdctx.Context, o fabric.Obligation, _ *fabric.Enforcement) error {
		s.mu.Lock()
		s.outbox = append(s.outbox, o.Name)
		s.mu.Unlock()
		return nil
	})
	cfg := fhfabric.Config{
		Engine:       s.sys.Engine,
		Enforcer:     enf,
		Authenticate: s.authenticate,
		Route: func(c fh.Ctx) (string, fabric.Resource, bool) {
			// the only guarded route: POST /expenses/:id/approve
			return "approve", fabric.Resource{Type: "expense", ID: c.Params("id")}, true
		},
	}
	app := fh.New(opts...)
	app.Get("/healthz", func(c fh.Ctx) error { return c.SendString("ok") })

	api := app.Group("/expenses", fhfabric.Authenticate(cfg))
	api.Get("", s.worklist)
	api.Get("/:id/approvers", s.approvers)
	api.Post("/:id/approve", s.open, fhfabric.Guard(cfg), s.approve)
	return app
}

// authenticate checks a signed bearer token. The signature is HMAC-SHA256 of
// the subject id under a server secret; the subject must exist in the store.
func (s *server) authenticate(c fh.Ctx) (fabric.Subject, error) {
	tok := strings.TrimPrefix(c.Get("Authorization"), "Bearer ")
	id, sig, ok := strings.Cut(tok, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(s.sign(id))) {
		return fabric.Subject{}, fmt.Errorf("%w: missing or invalid bearer token", fhfabric.ErrUnauthenticated)
	}
	if _, known := s.sys.Engine.Store().Subject(id); !known {
		return fabric.Subject{}, fmt.Errorf("%w: unknown user", fhfabric.ErrUnauthenticated)
	}
	return fabric.Subject{ID: id}, nil
}

func (s *server) sign(id string) string {
	m := hmac.New(sha256.New, s.secret)
	m.Write([]byte(id))
	return hex.EncodeToString(m.Sum(nil))
}

func (s *server) token(id string) string { return id + "." + s.sign(id) }

// open stops requests for an expense that does not exist (404) or is already
// approved (409) before the policy is asked: those are facts about the
// resource, not authorization, and an approved expense must not fire the
// finance notification a second time.
func (s *server) open(c fh.Ctx) error {
	e, ok := s.sys.Engine.Store().Resource("expense", c.Params("id"))
	if !ok {
		return c.Status(404).JSON(map[string]any{"error": "not found"})
	}
	if st, _ := e.Attrs["status"].(string); st == "approved" {
		return c.Status(409).JSON(map[string]any{"error": "conflict", "reason": "already approved"})
	}
	return c.Next()
}

// worklist lists every expense with what the caller can do about it.
func (s *server) worklist(c fh.Ctx) error {
	who := fhfabric.Subject(c)
	var rows []map[string]any
	for _, e := range s.sys.Engine.Store().Resources("expense") {
		if st, _ := e.Attrs["status"].(string); st == "approved" {
			continue
		}
		d, err := s.sys.Engine.Check(c.Context(), &fabric.Request{Subject: who, Action: "approve", Resource: fabric.Resource{Type: e.Type, ID: e.ID}})
		if err != nil {
			return c.Status(500).JSON(map[string]any{"error": "authorization unavailable"})
		}
		row := map[string]any{"id": e.ID, "amount": e.Attrs["amount"], "category": e.Attrs["category"], "can_approve": d.Allowed()}
		if !d.Allowed() {
			row["why_not"] = firstHint(d)
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i]["id"].(string) < rows[j]["id"].(string) })
	return c.JSON(rows)
}

func (s *server) approvers(c fh.Ctx) error {
	cands, err := s.sys.Engine.WhoCan(c.Context(), &fabric.Request{Action: "approve", Resource: fabric.Resource{Type: "expense", ID: c.Params("id")}})
	if err != nil {
		return c.Status(500).JSON(map[string]any{"error": err.Error()})
	}
	who := []string{}
	for _, k := range cands {
		if k.Effect == fabric.Allow {
			who = append(who, k.Subject)
		}
	}
	sort.Strings(who)
	return c.JSON(map[string]any{"expense": c.Params("id"), "approvers": who})
}

// approve runs only when the policy said allow. It books the expense against
// the cost center, which is what makes the next decision different.
func (s *server) approve(c fh.Ctx) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The decision was made before the lock; with the lock held the data may
	// have moved (another approval used up the budget), so ask again.
	d, err := s.sys.Engine.Check(c.Context(), &fabric.Request{Subject: fhfabric.Subject(c), Action: "approve", Resource: fabric.Resource{Type: "expense", ID: c.Params("id")}})
	if err != nil || !d.Allowed() {
		return c.Status(409).JSON(map[string]any{"error": "conflict", "reason": "the expense changed while it was being approved; try again"})
	}
	st := s.sys.Engine.Store()
	e, _ := st.Resource("expense", c.Params("id"))
	amount := num(e.Attrs["amount"])
	cc, _ := e.Attrs["cost_center"].(string)
	for _, other := range st.Resources("expense") {
		if other.Attrs["cost_center"] != cc {
			continue
		}
		attrs := map[string]any{}
		for k, v := range other.Attrs {
			attrs[k] = v
		}
		attrs["cc_spent"] = num(attrs["cc_spent"]) + amount
		if other.ID == e.ID {
			attrs["status"] = "approved"
		}
		other.Attrs = attrs
		st.PutResource(other)
	}
	return c.JSON(map[string]any{"expense": e.ID, "status": "approved", "by": fhfabric.Subject(c).ID, "decision": fhfabric.Decision(c).ID})
}

func num(v any) float64 {
	switch n := v.(type) {
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case float64:
		return n
	}
	return 0
}

func firstHint(d *fabric.Decision) string {
	if d.Clause == "no-self-approval" {
		return "your own expense"
	}
	for _, cf := range d.Counter {
		for _, n := range cf.Needs {
			if n.Hint != "" {
				return n.Hint
			}
			return n.Rule
		}
	}
	return d.Reason
}

// ---- the scripted run ---------------------------------------------------------------

type step struct {
	who, method, path string
	want              int
	note              string
}

func demo(s *server, base string) bool {
	steps := []step{
		{"", "GET", "/expenses", 401, "no credential"},
		{"forged", "GET", "/expenses", 401, "a token signed by someone else"},
		{"u:ana", "POST", "/expenses/1002/approve", 403, "an employee has no approval role"},
		{"u:ben", "GET", "/expenses", 200, "Ben's worklist, with the reason for each refusal"},
		{"u:ben", "POST", "/expenses/1002/approve", 403, "Ben's own conference ticket"},
		{"u:ben", "POST", "/expenses/1003/approve", 403, "3100 is above Ben's limit of 2500"},
		{"u:ben", "POST", "/expenses/1005/approve", 403, "mistyped cost center CC-20"},
		{"u:ben", "POST", "/expenses/1008/approve", 403, "gifts are not an ordinary category"},
		{"u:ben", "POST", "/expenses/1001/approve", 200, "the team lunch: approved"},
		{"u:cho", "POST", "/expenses/1009/approve", 403, "18000 without a purchase order"},
		{"u:cho", "POST", "/expenses/1010/approve", 200, "18000 with PO-481516, within Cho's 20000 limit"},
		{"u:cho", "POST", "/expenses/1004/approve", 403, "CC-2040 is at 9500 + 48; 900 no longer fits"},
		{"u:dee", "POST", "/expenses/1003/approve", 200, "finance approves above Ben's limit, and is notified"},
		{"u:dee", "GET", "/expenses/1006/approvers", 200, "who could approve the receipt-less 80?"},
		{"u:dee", "POST", "/expenses/9999/approve", 404, "an expense that does not exist"},
		{"u:dee", "POST", "/expenses/1010/approve", 409, "already approved by Cho: no second notice"},
	}
	ok := true
	t := newTable([]string{"#", "Caller", "Request", "Status", "Scenario", "Policy answer"}, []int{2, 6, 30, 6, 52, 64})
	t.header()
	for i, st := range steps {
		code, body := s.do(base, st)
		status := fmt.Sprintf("%d", code)
		if code != st.want {
			status += " !" + fmt.Sprint(st.want)
			ok = false
		}
		t.row(fmt.Sprint(i+1), nameOf(st.who), st.method+" "+st.path, status, st.note, summarize(body))
	}
	t.rule()
	s.mu.Lock()
	fmt.Printf("\nnotifications queued by the obligation handler: %v\n", s.outbox)
	s.mu.Unlock()
	if len(s.outbox) != 1 {
		fmt.Println("FAIL: expected exactly one finance notification")
		ok = false
	}
	return ok
}

func (s *server) do(base string, st step) (int, string) {
	req, _ := http.NewRequest(st.method, base+st.path, nil)
	switch st.who {
	case "":
	case "forged":
		req.Header.Set("Authorization", "Bearer u:dee."+strings.Repeat("0", 64))
	default:
		req.Header.Set("Authorization", "Bearer "+s.token(st.who))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		die(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// summarize turns a response body into one short phrase.
func summarize(body string) string {
	var rows []map[string]any
	if json.Unmarshal([]byte(body), &rows) == nil {
		var yes, no []string
		for _, r := range rows {
			if r["can_approve"] == true {
				yes = append(yes, fmt.Sprint(r["id"]))
			} else {
				no = append(no, fmt.Sprint(r["id"]))
			}
		}
		return fmt.Sprintf("may approve %s; blocked on %d others", strings.Join(yes, ","), len(no))
	}
	var m map[string]any
	if json.Unmarshal([]byte(body), &m) != nil {
		return ""
	}
	if st, ok := m["status"]; ok {
		return fmt.Sprintf("%v by %v", st, m["by"])
	}
	if a, ok := m["approvers"]; ok {
		return fmt.Sprintf("approvers: %v", a)
	}
	out := fmt.Sprint(m["error"])
	if c, _ := m["clause"].(string); c != "" {
		out += " [" + c + "]"
	}
	var hints []string
	if needs, ok := m["needs"].([]any); ok {
		for _, n := range needs {
			nm := n.(map[string]any)
			h, _ := nm["hint"].(string)
			if h == "" {
				h, _ = nm["rule"].(string)
			}
			hints = append(hints, h)
		}
	}
	if len(hints) > 0 {
		out += ": " + hints[0]
	} else if r, _ := m["reason"].(string); r != "" {
		out += ": " + strings.TrimPrefix(r, "unauthenticated: ")
	}
	return out
}

// table prints aligned rows; long cells are cut with an ellipsis.
type table struct {
	head []string
	w    []int
}

func newTable(head []string, w []int) *table { return &table{head, w} }

func (t *table) rule() {
	var b strings.Builder
	b.WriteString("+")
	for _, w := range t.w {
		b.WriteString(strings.Repeat("-", w+2) + "+")
	}
	fmt.Println(b.String())
}

func (t *table) header() { t.rule(); t.row(t.head...); t.rule() }

func (t *table) row(cells ...string) {
	var b strings.Builder
	b.WriteString("|")
	for i, c := range cells {
		r := []rune(c)
		if len(r) > t.w[i] {
			c = string(r[:t.w[i]-1]) + "…"
		}
		b.WriteString(" " + c + strings.Repeat(" ", t.w[i]-len([]rune(c))) + " |")
	}
	fmt.Println(b.String())
}

func nameOf(w string) string {
	if w == "" {
		return "anon"
	}
	return w
}

func secret() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		die(err)
	}
	return b
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
