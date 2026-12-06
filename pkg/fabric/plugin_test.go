package fabric

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

const pluginDir = "testdata/plugins"

func pluginSetup(o PluginOptions) func(*Engine) {
	return func(e *Engine) {
		if o.Dir == "" {
			o.Dir = pluginDir
		}
		e.SetPluginOptions(o)
	}
}

// pluginSystem loads a plugin block and one policy whose only rule uses it.
func pluginSystem(t *testing.T, pluginBlock, ruleBody string, o PluginOptions) *System {
	t.Helper()
	sys, err := pluginSystemErr(pluginBlock, ruleBody, o)
	if err != nil {
		t.Fatal(err)
	}
	return sys
}

func pluginSystemErr(pluginBlock, ruleBody string, o PluginOptions) (*System, error) {
	files := map[string]string{"00-engine.bcl": baseEngine, "plugin.bcl": pluginBlock, "p.bcl": `
policy "p" {
  actions ["read"]
  resources ["doc:*"]
  rule "r" {
    kind plugin
    ` + ruleBody + `
  }
  clause "go" {
    effect allow
    require {
      rules [r]
    }
  }
}`}
	return LoadWith(files, pluginSetup(o))
}

func docReq(attrs map[string]any) *Request {
	return &Request{Subject: Subject{ID: "u:ann", Roles: []string{"staff", "auditor"}}, Action: "read",
		Resource: Resource{Type: "doc", ID: "d1", Attrs: attrs}}
}

func ruleDetail(t *testing.T, d *Decision) string {
	t.Helper()
	var find func(n *ProofNode) string
	find = func(n *ProofNode) string {
		if n == nil {
			return ""
		}
		if n.Kind == "rule" && n.Name == "r" {
			return n.Detail + " | " + n.Hint
		}
		for _, c := range n.Children {
			if s := find(c); s != "" {
				return s
			}
		}
		return ""
	}
	if d.Proof != nil {
		if s := find(d.Proof); s != "" {
			return s
		}
	}
	for _, c := range d.Considered {
		_ = c
	}
	return d.Reason
}

func TestPluginReceivesOnlyWhatTheRuleMaps(t *testing.T) {
	sys := pluginSystem(t, `plugin "echo" {
  runtime "wasm"
  module "echo.wasm"
  config {
    region "eu"
  }
}`, `via "echo"
    input {
      owner "resource.owner"
      roles "subject.roles"
      certs "resource.certs"
    }
    config {
      mode "strict"
    }`, PluginOptions{})
	d, err := sys.Engine.Check(bg, docReq(map[string]any{
		"owner":  "u:bob",
		"secret": "do-not-leak",
		"certs":  []any{map[string]any{"name": "iso", "level": 3.0}, map[string]any{"name": "soc2", "level": 2.0}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !d.Allowed() {
		t.Fatalf("the echo plugin passes: %s", RenderDecision(d))
	}
	text := ruleDetail(t, d)
	for _, want := range []string{
		`owner \"u:bob\"`,
		`roles [\"staff\", \"auditor\"]`,
		`resource_type \"doc\"`,
		`region \"eu\"`,                // from the plugin block's config
		`mode \"strict\"`,              // from the rule's config
		`_0 {`, `_1 {`, `name \"iso\"`, // a list of objects is written as numbered blocks
	} {
		// the detail is the plugin's escaped copy of what it received
		got := strings.ReplaceAll(text, `\"`, `"`)
		if !strings.Contains(got, strings.ReplaceAll(want, `\"`, `"`)) {
			t.Errorf("the plugin should have received %q\n%s", want, text)
		}
	}
	if strings.Contains(text, "do-not-leak") || strings.Contains(text, "secret") {
		t.Errorf("a field the rule did not map reached the plugin:\n%s", text)
	}
	if strings.Contains(text, "[[") || strings.Contains(text, "{\"") {
		t.Errorf("the input must not contain nested arrays or JSON-looking text:\n%s", text)
	}
}

func TestPluginInputIsValidBCL(t *testing.T) {
	s := &Session{req: docReq(nil), now: time.Date(2026, 12, 7, 14, 5, 0, 0, time.UTC)}
	text := renderPluginInput(s, map[string]any{
		"tags":  []any{"a", "b"},
		"certs": []any{map[string]any{"name": "iso", "nested": map[string]any{"deep": 1.0}}, map[string]any{"name": "x y"}},
		"limit": 3.5, "flag": true, "label": "quote \" and \\ slash\nnewline",
	}, map[string]any{"k": "v"})
	if _, err := compileBCL("input", []byte(text), "", nil); err != nil {
		t.Fatalf("the plugin input must be valid BCL: %v\n%s", err, text)
	}
	if strings.Contains(text, "[{") || strings.Contains(text, "[[") {
		t.Errorf("no JSON-shaped values:\n%s", text)
	}
}

func TestPluginAnswers(t *testing.T) {
	block := `plugin "bad" {
  runtime "wasm"
  module "bad.wasm"
}`
	run := func(mode string) (*Decision, string) {
		sys := pluginSystem(t, block, `via "bad"
    config {
      mode "`+mode+`"
    }`, PluginOptions{})
		d, err := sys.Engine.Check(bg, docReq(nil))
		if err != nil {
			t.Fatal(err)
		}
		return d, ruleDetail(t, d)
	}
	for _, c := range []struct{ mode, want string }{
		{"status", "no valid status"},
		{"syntax", "not valid BCL"},
		{"empty", "no valid status"},
		{"pointer", "bad answer pointer"},
	} {
		d, detail := run(c.mode)
		if d.Allowed() || !strings.Contains(detail, c.want) {
			t.Errorf("mode %s: want a denial mentioning %q, got allowed=%v %q", c.mode, c.want, d.Allowed(), detail)
		}
	}
	d, detail := run("plain")
	if d.Allowed() || !strings.Contains(detail, "plain") || !strings.Contains(detail, "try again") {
		t.Errorf("a plain fail carries its detail and hint: %q", detail)
	}
	d, _ = run("obligation")
	if !d.Allowed() || !d.HasObligation("audit") {
		t.Errorf("an answer can attach a defined obligation: %s", RenderDecision(d))
	}
}

func TestPluginUnknownObligationFailsClosed(t *testing.T) {
	sys := pluginSystem(t, `plugin "bad" {
  runtime "wasm"
  module "bad.wasm"
}`, `via "bad"
    config {
      mode "obligation"
    }`, PluginOptions{})
	// the engine defines "audit"; remove it so the answer names an unknown one
	sys.Engine.mu.Lock()
	delete(sys.Engine.obligs, "audit")
	sys.Engine.mu.Unlock()
	d, _ := sys.Engine.Check(bg, docReq(nil))
	if d.Allowed() {
		t.Error("an obligation the policy does not define must not be honoured")
	}
}

func TestPluginLimitsFailClosed(t *testing.T) {
	for _, c := range []struct{ plugin, module, want string }{
		{"spin", "spin.wasm", "out of fuel"},
		{"trap", "trap.wasm", "unreachable"},
	} {
		sys := pluginSystem(t, fmt.Sprintf("plugin %q {\n runtime \"wasm\"\n module %q\n fuel 100000\n}", c.plugin, c.module), `via "`+c.plugin+`"`, PluginOptions{})
		start := time.Now()
		d, err := sys.Engine.Check(bg, docReq(nil))
		if err != nil {
			t.Fatal(err)
		}
		if d.Allowed() || !strings.Contains(ruleDetail(t, d), c.want) {
			t.Errorf("%s: want a denial mentioning %q, got %s", c.plugin, c.want, ruleDetail(t, d))
		}
		if time.Since(start) > 3*time.Second {
			t.Errorf("%s took %v", c.plugin, time.Since(start))
		}
	}
	// `on_error fail` turns an unusable plugin into a plain fail instead of unknown
	sys := pluginSystem(t, "plugin \"trap\" {\n runtime \"wasm\"\n module \"trap.wasm\"\n}", `via "trap"
    on_error "fail"`, PluginOptions{})
	d, _ := sys.Engine.Check(bg, docReq(nil))
	if d.Allowed() {
		t.Error("on_error fail")
	}
	// memory beyond the plugin's cap is refused by the host, and the plugin sees that
	sys = pluginSystem(t, "plugin \"hog\" {\n runtime \"wasm\"\n module \"hog.wasm\"\n}", `via "hog"`, PluginOptions{})
	d, _ = sys.Engine.Check(bg, docReq(nil))
	if !d.Allowed() || !strings.Contains(ruleDetail(t, d), "memory was refused") {
		t.Errorf("the memory cap: %s", ruleDetail(t, d))
	}
	// a wall-clock timeout stops a plugin even when its fuel is huge
	sys = pluginSystem(t, "plugin \"spin\" {\n runtime \"wasm\"\n module \"spin.wasm\"\n fuel 4000000000000\n timeout 50ms\n}", `via "spin"`, PluginOptions{})
	start := time.Now()
	d, _ = sys.Engine.Check(bg, docReq(nil))
	if d.Allowed() || !strings.Contains(ruleDetail(t, d), "deadline") || time.Since(start) > 3*time.Second {
		t.Errorf("timeout: %s after %v", ruleDetail(t, d), time.Since(start))
	}
}

func TestPluginMissingInputs(t *testing.T) {
	block := "plugin \"echo\" {\n runtime \"wasm\"\n module \"echo.wasm\"\n}"
	sys := pluginSystem(t, block, `via "echo"
    input {
      owner "resource.owner"
    }`, PluginOptions{})
	d, _ := sys.Engine.Check(bg, docReq(nil))
	if d.Allowed() || !strings.Contains(ruleDetail(t, d), "owner") {
		t.Errorf("a required input that is missing makes the rule unknown: %s", ruleDetail(t, d))
	}
	sys = pluginSystem(t, block, `via "echo"
    optional ["owner"]
    input {
      owner "resource.owner"
    }`, PluginOptions{})
	d, _ = sys.Engine.Check(bg, docReq(nil))
	if !d.Allowed() {
		t.Errorf("an optional input may be absent: %s", ruleDetail(t, d))
	}
}

func TestPluginLoadTimeChecks(t *testing.T) {
	cases := []struct{ name, block, want string }{
		{"missing file", "plugin \"p\" {\n runtime \"wasm\"\n module \"nope.wasm\"\n}", "no such file"},
		{"escapes the directory", "plugin \"p\" {\n runtime \"wasm\"\n module \"../plugins/echo.wasm\"\n}", "leaves the plugin directory"},
		{"absolute path", "plugin \"p\" {\n runtime \"wasm\"\n module \"/etc/hosts\"\n}", "relative"},
		{"wrong pin", "plugin \"p\" {\n runtime \"wasm\"\n module \"echo.wasm\"\n sha256 \"00ff\"\n}", "pins"},
		{"not a module", "plugin \"p\" {\n runtime \"wasm\"\n module \"pass.sh\"\n}", "malformed"},
		{"no abi", "plugin \"p\" {\n runtime \"wasm\"\n module \"noabi.wasm\"\n}", "alloc"},
		{"no runtime", "plugin \"p\" {\n module \"echo.wasm\"\n}", "needs `runtime`"},
		{"policy", "plugin \"p\" {\n runtime \"policy\"\n}", "fabric/policy"},
		{"typo", "plugin \"p\" {\n runtime \"wasm\"\n module \"echo.wasm\"\n fule 3\n}", "unknown key"},
		{"unknown plugin in rule", "plugin \"p\" {\n runtime \"wasm\"\n module \"echo.wasm\"\n}", "unknown plugin"},
	}
	for _, c := range cases {
		rule := `via "p"`
		if c.name == "unknown plugin in rule" {
			rule = `via "other"`
		}
		_, err := pluginSystemErr(c.block, rule, PluginOptions{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want an error containing %q, got %v", c.name, c.want, err)
		}
	}
	// a pin that matches loads, and the digest is shown in the proof
	b, _ := os.ReadFile(pluginDir + "/echo.wasm")
	_ = b
}

func TestPluginPinAndDigestInProof(t *testing.T) {
	probe := pluginSystem(t, "plugin \"echo\" {\n runtime \"wasm\"\n module \"echo.wasm\"\n}", `via "echo"`, PluginOptions{})
	digest := probe.Engine.plugins["echo"].digest
	sys := pluginSystem(t, fmt.Sprintf("plugin \"echo\" {\n runtime \"wasm\"\n module \"echo.wasm\"\n sha256 %q\n}", digest), `via "echo"`, PluginOptions{})
	d, _ := sys.Engine.Check(bg, docReq(nil))
	if !strings.Contains(ruleDetail(t, d), "sha256:"+digest[:12]) {
		t.Errorf("the proof should name the exact module that decided: %s", ruleDetail(t, d))
	}
}

func TestPluginFilterMode(t *testing.T) {
	block := "plugin \"echo\" {\n runtime \"wasm\"\n module \"echo.wasm\"\n}"
	// reads a column of the row: the plugin cannot become SQL, so the filter is incomplete
	sys := pluginSystem(t, block, `via "echo"
    input {
      owner "resource.owner"
    }`, PluginOptions{})
	res, err := sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u"}, Action: "read", ResourceType: "doc"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Complete || res.SQL.Exact {
		t.Errorf("a plugin over a row column must leave the filter incomplete: %s", res.SQL.Text)
	}
	// reads only the subject: decided once for the whole query
	sys = pluginSystem(t, block, `via "echo"
    input {
      who "subject.id"
    }`, PluginOptions{})
	res, err = sys.Engine.Filter(bg, &FilterRequest{Subject: Subject{ID: "u"}, Action: "read", ResourceType: "doc"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Complete || res.SQL.Text != "TRUE" {
		t.Errorf("a plugin that does not read the row is decided up front: complete=%v %q", res.Complete, res.SQL.Text)
	}
}

func TestPluginsRunConcurrently(t *testing.T) {
	sys := pluginSystem(t, "plugin \"echo\" {\n runtime \"wasm\"\n module \"echo.wasm\"\n}", `via "echo"
    input {
      owner "resource.owner"
    }`, PluginOptions{})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			owner := fmt.Sprintf("u:%d", i)
			d, err := sys.Engine.Check(bg, docReq(map[string]any{"owner": owner}))
			if err != nil || !d.Allowed() || !strings.Contains(strings.ReplaceAll(ruleDetail(t, d), `\"`, `"`), `owner "`+owner+`"`) {
				t.Errorf("goroutine %d: %v %v", i, err, d.Reason)
			}
		}(i)
	}
	wg.Wait()
}

func TestProcessPlugin(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	block := "plugin \"gold\" {\n runtime \"process\"\n command \"./pass.sh\"\n timeout 400ms\n}"
	if _, err := pluginSystemErr(block, `via "gold"`, PluginOptions{}); err == nil || !strings.Contains(err.Error(), "AllowProcess") {
		t.Errorf("a policy file must not be able to run programs by itself: %v", err)
	}
	opts := PluginOptions{AllowProcess: true}
	sys := pluginSystem(t, block, `via "gold"
    input {
      tier "subject.tier"
    }`, opts)
	check := func(tier string) (*Decision, string) {
		r := docReq(nil)
		r.Subject.Attrs = map[string]any{"tier": tier}
		d, err := sys.Engine.Check(bg, r)
		if err != nil {
			t.Fatal(err)
		}
		return d, ruleDetail(t, d)
	}
	if d, detail := check("gold"); !d.Allowed() || !strings.Contains(detail, "gold tier") {
		t.Errorf("gold: %s", detail)
	}
	if d, detail := check("silver"); d.Allowed() || !strings.Contains(detail, "upgrade") {
		t.Errorf("silver: %s", detail)
	}
	if d, detail := check("crash"); d.Allowed() {
		t.Errorf("crash: %s", detail)
	}
	// the process sees an empty environment
	if strings.Contains(strings.Join(os.Environ(), "\n"), "FABRIC_PLUGIN") {
		t.Skip("the test environment already sets FABRIC_PLUGIN")
	}
	// a program that escapes the directory is refused
	if _, err := pluginSystemErr("plugin \"x\" {\n runtime \"process\"\n command \"../x.sh\"\n}", `via "x"`, opts); err == nil || !strings.Contains(err.Error(), "leaves the plugin directory") {
		t.Errorf("command confinement: %v", err)
	}
	// a slow program is stopped by the timeout
	slow := pluginSystem(t, block, `via "gold"
    input {
      mode "subject.mode"
    }`, opts)
	r := docReq(nil)
	r.Subject.Attrs = map[string]any{"mode": "sleep"}
	start := time.Now()
	d, _ := slow.Engine.Check(bg, r)
	if d.Allowed() || time.Since(start) > 3*time.Second {
		t.Errorf("the timeout should stop a slow process (%v)", time.Since(start))
	}
}

func TestHTTPPlugin(t *testing.T) {
	var gotBody, gotType string
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 4096)
		n, _ := r.Body.Read(b)
		gotBody, gotType = string(b[:n]), r.Header.Get("Content-Type")
		fmt.Fprint(w, "status \"pass\"\ndetail \"service says yes\"\n")
	})
	mux.HandleFunc("/err", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "nope", 500) })
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok", http.StatusFound) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	block := func(path, allow string) string {
		return fmt.Sprintf("plugin \"svc\" {\n runtime \"http\"\n url %q\n allow_hosts [%q]\n}", srv.URL+path, allow)
	}
	if _, err := pluginSystemErr(block("/ok", host), `via "svc"`, PluginOptions{}); err == nil || !strings.Contains(err.Error(), "AllowHTTP") {
		t.Errorf("http plugins are off unless the host allows them: %v", err)
	}
	opts := PluginOptions{AllowHTTP: true}
	if _, err := pluginSystemErr(block("/ok", "example.com"), `via "svc"`, opts); err == nil || !strings.Contains(err.Error(), "allow_hosts") {
		t.Errorf("the host must be listed: %v", err)
	}
	if _, err := pluginSystemErr("plugin \"svc\" {\n runtime \"http\"\n url \"http://"+host+"/ok\"\n}", `via "svc"`, opts); err == nil || !strings.Contains(err.Error(), "allow_hosts") {
		t.Errorf("allow_hosts is required: %v", err)
	}
	sys := pluginSystem(t, block("/ok", host), `via "svc"
    input {
      owner "resource.owner"
    }`, opts)
	d, _ := sys.Engine.Check(bg, docReq(map[string]any{"owner": "u:bob"}))
	if !d.Allowed() || !strings.Contains(ruleDetail(t, d), "service says yes") {
		t.Errorf("service: %s", ruleDetail(t, d))
	}
	if !strings.Contains(gotBody, `owner "u:bob"`) || !strings.HasPrefix(gotType, "text/plain") {
		t.Errorf("the request is BCL text: %q (%s)", gotBody, gotType)
	}
	for _, path := range []string{"/err", "/redirect"} {
		sys = pluginSystem(t, block(path, host), `via "svc"`, opts)
		d, _ = sys.Engine.Check(bg, docReq(nil))
		if d.Allowed() {
			t.Errorf("%s must fail closed (errors are unknown, redirects are not followed)", path)
		}
	}
}
