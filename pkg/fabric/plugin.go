package fabric

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Plugins let a policy author add a rule kind without writing Go. A plugin is
// code the engine runs to answer one question about a request:
//
//   - runtime "wasm": a WebAssembly module, run by the interpreter in the wasm
//     subpackage inside strict limits (instructions, memory, time). The
//     module is written in any language that compiles to WebAssembly (C,
//     Rust, Zig, TinyGo, AssemblyScript).
//   - runtime "process": an executable that reads a request on standard input
//     and writes its answer on standard output.
//   - runtime "http": a service that takes the request as the body of a POST
//     and answers in the response body.
//
// All three speak BCL text, in both directions. A plugin receives only what the
// rule maps to it (`input { name "path" }`), its `config`, and a few fields
// about the request; it returns
//
//	status "pass"            # pass, fail, unknown, pending or challenge
//	detail "why"
//	hint "what would change the answer"
//	obligations ["audit"]    # optional
//
// Anything that goes wrong (a trap, a timeout, malformed output, an unknown
// status) makes the rule Unknown, which fails closed.
//
// The process and http runtimes reach outside the engine, so they are off
// unless the host turns them on (PluginOptions): a policy file cannot enable
// them for itself.

// PluginOptions is the host's policy about plugins.
type PluginOptions struct {
	// Dir is where module files and relative commands are found. Paths may not
	// leave it. LoadDir sets it to the deployment directory by default.
	Dir string
	// AllowProcess permits runtime "process".
	AllowProcess bool
	// AllowHTTP permits runtime "http", to the hosts each plugin lists.
	AllowHTTP bool
	// HTTP overrides the client used by runtime "http".
	HTTP HTTPDoer
}

// WithPlugins sets the plugin options at load time.
func WithPlugins(o PluginOptions) LoadOption {
	return func(c *loadConfig) { c.plugins = &o }
}

// PluginSpec is a `plugin "name" { ... }` block.
type PluginSpec struct {
	Name    string
	Runtime string // wasm, process or http

	// wasm
	Module      string // file, relative to PluginOptions.Dir
	SHA256      string // optional hex digest the module must have
	Fuel        uint64 // instructions per call
	MemoryPages int    // 64 KiB pages

	// process
	Command string
	Args    []string

	// http
	URL        string
	AllowHosts []string

	// policy: Module is the JSON policy file. Query remains available to custom
	// registered runtimes that need an entry-point name.
	Query string

	Timeout time.Duration
	// Config is merged under each rule's own `config`.
	Config map[string]any
}

// plugin is a loaded plugin.
type plugin struct {
	spec   PluginSpec
	run    pluginRunner
	digest string // of the module, when there is one
}

type pluginRunner interface {
	call(ctx context.Context, input []byte) ([]byte, error)
}

// SetPluginOptions sets what plugins may do. Call it before loading policies.
func (e *Engine) SetPluginOptions(o PluginOptions) {
	e.mu.Lock()
	e.pluginOpts = o
	e.mu.Unlock()
}

// PluginOptions returns the current options.
func (e *Engine) PluginOptions() PluginOptions {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.pluginOpts
}

// AddPlugin loads a plugin. For runtime "wasm" a nil module is read from
// spec.Module under the plugin directory; a non-nil module is used as given
// (embedded plugins).
func (e *Engine) AddPlugin(spec PluginSpec, module []byte) error {
	if spec.Name == "" {
		return fmt.Errorf("a plugin needs a name")
	}
	opts := e.PluginOptions()
	if spec.Timeout <= 0 {
		spec.Timeout = time.Second
	}
	p := &plugin{spec: spec}
	switch spec.Runtime {
	case "wasm":
		if module == nil {
			if spec.Module == "" {
				return fmt.Errorf("plugin %q: a wasm plugin needs `module`", spec.Name)
			}
			path, err := confine(opts.Dir, spec.Module)
			if err != nil {
				return fmt.Errorf("plugin %q: %w", spec.Name, err)
			}
			if module, err = os.ReadFile(path); err != nil {
				return fmt.Errorf("plugin %q: %w", spec.Name, err)
			}
		}
		sum := sha256.Sum256(module)
		p.digest = hex.EncodeToString(sum[:])
		if want := strings.ToLower(strings.TrimSpace(spec.SHA256)); want != "" && want != p.digest {
			return fmt.Errorf("plugin %q: the module's sha256 is %s, the policy pins %s", spec.Name, p.digest, want)
		}
		r, err := newWasmRunner(spec, module)
		if err != nil {
			return fmt.Errorf("plugin %q: %w", spec.Name, err)
		}
		p.run = r
	case "process":
		if !opts.AllowProcess {
			return fmt.Errorf("plugin %q: process plugins run programs, and the host has not allowed that (PluginOptions.AllowProcess, or -allow-process on the command line)", spec.Name)
		}
		if spec.Command == "" {
			return fmt.Errorf("plugin %q: a process plugin needs `command`", spec.Name)
		}
		r, err := newProcessRunner(spec, opts)
		if err != nil {
			return fmt.Errorf("plugin %q: %w", spec.Name, err)
		}
		p.run = r
	case "http":
		if !opts.AllowHTTP {
			return fmt.Errorf("plugin %q: http plugins call a service, and the host has not allowed that (PluginOptions.AllowHTTP, or -allow-http on the command line)", spec.Name)
		}
		r, err := newHTTPRunner(spec, opts)
		if err != nil {
			return fmt.Errorf("plugin %q: %w", spec.Name, err)
		}
		p.run = r
	case "":
		return fmt.Errorf("plugin %q: needs `runtime` (wasm, process or http)", spec.Name)
	default:
		rtMu.RLock()
		mk := runtimes[spec.Runtime]
		rtMu.RUnlock()
		if mk == nil {
			importHint := "import the matching runtime package"
			if spec.Runtime == "policy" {
				importHint = `import _ "github.com/oarkflow/authz/pkg/fabric/policy"`
			}
			return fmt.Errorf("plugin %q: unknown runtime %q (wasm, process, http%s; %s)", spec.Name, spec.Runtime, registeredRuntimes(), importHint)
		}
		if module == nil && spec.Module != "" {
			path, err := confine(opts.Dir, spec.Module)
			if err != nil {
				return fmt.Errorf("plugin %q: %w", spec.Name, err)
			}
			if module, err = os.ReadFile(path); err != nil {
				return fmt.Errorf("plugin %q: %w", spec.Name, err)
			}
		}
		if module != nil {
			sum := sha256.Sum256(module)
			p.digest = hex.EncodeToString(sum[:])
			if want := strings.ToLower(strings.TrimSpace(spec.SHA256)); want != "" && want != p.digest {
				return fmt.Errorf("plugin %q: the source's sha256 is %s, the policy pins %s", spec.Name, p.digest, want)
			}
		}
		r, err := mk(spec, module)
		if err != nil {
			return fmt.Errorf("plugin %q: %w", spec.Name, err)
		}
		p.run = r
	}
	e.mu.Lock()
	if e.plugins == nil {
		e.plugins = map[string]*plugin{}
	}
	e.plugins[spec.Name] = p
	e.mu.Unlock()
	return nil
}

// PluginRunner answers one plugin call: BCL text in, BCL text out (see
// ParsePluginInput and PluginAnswer for the two shapes).
type PluginRunner interface {
	Call(ctx context.Context, input []byte) ([]byte, error)
}

type runnerAdapter struct{ r PluginRunner }

func (a runnerAdapter) call(ctx context.Context, in []byte) ([]byte, error) { return a.r.Call(ctx, in) }

var (
	rtMu     sync.RWMutex
	runtimes = map[string]func(PluginSpec, []byte) (pluginRunner, error){}
)

// RegisterRuntime adds a plugin runtime, selected by `runtime "<name>"`. The
// factory gets the spec and the contents of its `module` file (nil when the
// plugin has none). Importing a runtime package registers it; the policy file
// still cannot enable anything the host did not import.
func RegisterRuntime(name string, mk func(spec PluginSpec, source []byte) (PluginRunner, error)) {
	rtMu.Lock()
	defer rtMu.Unlock()
	runtimes[name] = func(s PluginSpec, src []byte) (pluginRunner, error) {
		r, err := mk(s, src)
		if err != nil {
			return nil, err
		}
		return runnerAdapter{r}, nil
	}
}

func registeredRuntimes() string {
	rtMu.RLock()
	defer rtMu.RUnlock()
	var out string
	for _, n := range sortedKeys(runtimes) {
		out += ", " + n
	}
	return out
}

// ParsePluginInput decodes the BCL a plugin receives into plain values:
// `request`, `input` and `config` maps (lists of objects arrive as maps keyed
// _0, _1, ... and are turned back into lists).
func ParsePluginInput(in []byte) (map[string]any, error) {
	n, err := compileBCL("plugin input", in, "", nil)
	if err != nil {
		return nil, err
	}
	return unnumber(plainMap(n.Body)).(map[string]any), nil
}

func unnumber(v any) any {
	switch t := v.(type) {
	case map[string]any:
		numbered := len(t) > 0
		for k := range t {
			if !strings.HasPrefix(k, "_") {
				numbered = false
				break
			}
			if _, err := strconv.Atoi(k[1:]); err != nil {
				numbered = false
				break
			}
		}
		if numbered {
			out := make([]any, len(t))
			ok := true
			for k, e := range t {
				i, _ := strconv.Atoi(k[1:])
				if i < 0 || i >= len(out) {
					ok = false
					break
				}
				out[i] = unnumber(e)
			}
			if ok {
				return out
			}
		}
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = unnumber(e)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = unnumber(e)
		}
		return out
	}
	return v
}

// PluginAnswer writes the BCL a plugin returns.
func PluginAnswer(status, detail, hint string, obligations []string) []byte {
	w := &writer{}
	w.attr("status", status)
	w.attrIf("detail", detail)
	w.attrIf("hint", hint)
	if len(obligations) > 0 {
		w.attr("obligations", toAnySlice(obligations))
	}
	return []byte(w.String())
}

// PluginNames lists the loaded plugins.
func (e *Engine) PluginNames() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]string, 0, len(e.plugins))
	for n := range e.plugins {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// confine joins a relative path to dir and refuses anything that leaves it.
func confine(dir, rel string) (string, error) {
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("%q must be relative to the plugin directory", rel)
	}
	clean := filepath.Clean(rel)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%q leaves the plugin directory", rel)
	}
	if dir == "" {
		dir = "."
	}
	return filepath.Join(dir, clean), nil
}

func parsePluginSpec(b typedBlock) (PluginSpec, error) {
	allowed := map[string]bool{"runtime": true, "module": true, "sha256": true, "fuel": true, "memory_pages": true,
		"command": true, "args": true, "url": true, "query": true, "allow_hosts": true, "timeout": true, "config": true, "description": true}
	if err := unknownKeys(b, allowed, false); err != nil {
		return PluginSpec{}, err
	}
	return PluginSpec{
		Name: b.ID, Runtime: strings.ToLower(str(b.Body, "runtime")), Module: str(b.Body, "module"), SHA256: str(b.Body, "sha256"),
		Fuel: uint64(integer(b.Body, "fuel", 0)), MemoryPages: integer(b.Body, "memory_pages", 0),
		Query: str(b.Body, "query"), Command: str(b.Body, "command"), Args: strs(b.Body, "args"), URL: str(b.Body, "url"), AllowHosts: strs(b.Body, "allow_hosts"),
		Timeout: dur(b.Body, "timeout"), Config: plainMap(sub(b.Body, "config")),
	}, nil
}

// ---- the rule kind ----------------------------------------------------------

type pluginEval struct {
	eng      *Engine
	name     string
	p        *plugin
	inputs   map[string]string // name -> fact path
	optional map[string]bool
	config   map[string]any
	onError  Status
	paths    []string
}

func compilePluginRule(r *Rule) (Compiled, error) {
	allowed := map[string]bool{"via": true, "input": true, "optional": true, "config": true, "on_error": true}
	for k := range r.Raw {
		if !ruleCommonAttrs[k] && !allowed[k] {
			return nil, fmt.Errorf("unknown key %q in a plugin rule (a plugin rule takes: via, input, optional, config, on_error)", k)
		}
	}
	name := r.Str("via")
	if name == "" {
		return nil, fmt.Errorf("a plugin rule needs `via \"<plugin>\"`")
	}
	eng := r.Engine()
	eng.mu.RLock()
	p := eng.plugins[name]
	eng.mu.RUnlock()
	if p == nil {
		return nil, fmt.Errorf("unknown plugin %q (loaded: %s)", name, strings.Join(eng.PluginNames(), ", "))
	}
	e := &pluginEval{eng: eng, name: name, p: p, inputs: map[string]string{}, optional: map[string]bool{}, onError: StUnknown}
	for k, v := range r.Sub("input") {
		path, ok := asString(v)
		if !ok || !pathPattern.MatchString(path) {
			return nil, fmt.Errorf("input %q must map to a field path such as \"resource.owner\"", k)
		}
		e.inputs[k] = path
		e.paths = append(e.paths, path)
	}
	for _, o := range r.Strs("optional") {
		if _, ok := e.inputs[o]; !ok {
			return nil, fmt.Errorf("`optional` names %q, which is not an input", o)
		}
		e.optional[o] = true
	}
	e.config = map[string]any{}
	for k, v := range p.spec.Config {
		e.config[k] = v
	}
	for k, v := range plainMap(r.Sub("config")) {
		e.config[k] = v
	}
	if s := r.Str("on_error"); s != "" {
		st, ok := ParseStatus(s)
		if !ok || (st != StUnknown && st != StFail) {
			return nil, fmt.Errorf("`on_error` must be unknown or fail, got %q", s)
		}
		e.onError = st
	}
	sort.Strings(e.paths)
	return e, nil
}

// Needs implements Needer.
func (e *pluginEval) Needs() []string { return e.paths }

func (e *pluginEval) label() string {
	if e.p.digest != "" {
		return fmt.Sprintf("plugin %s@sha256:%.12s", e.name, e.p.digest)
	}
	return "plugin " + e.name
}

// rowDependent says whether the rule reads a column of the row being queried.
func (e *pluginEval) rowDependent() bool {
	for _, p := range e.paths {
		if isResourceField(p) {
			return true
		}
	}
	return false
}

// Residual implements Residualer. A plugin cannot be turned into SQL, so a
// plugin that reads the row is opaque (the caller re-checks rows with Check);
// one that does not is decided once for the whole query.
func (e *pluginEval) Residual(s *Session, r *Rule) (Status, Pred) {
	if e.rowDependent() {
		return StPass, POpaque{Rule: r.Name, Expr: e.label()}
	}
	res := e.Eval(s, r)
	return res.Status, nil
}

func (e *pluginEval) fail(detail string) EvalResult {
	return EvalResult{Status: e.onError, Detail: e.label() + ": " + detail, Hint: "the " + e.name + " plugin could not decide"}
}

// Eval implements Compiled.
func (e *pluginEval) Eval(s *Session, r *Rule) EvalResult {
	vars, _ := s.Vars(e.paths)
	in := map[string]any{}
	for _, name := range sortedKeys(e.inputs) {
		v, ok := lookupPath(vars, e.inputs[name])
		if !ok || v == nil {
			if e.optional[name] {
				continue
			}
			return EvalResult{Status: StUnknown, Detail: fmt.Sprintf("%s: input %s (%s) is not known", e.label(), name, e.inputs[name]), Hint: "needs " + e.inputs[name]}
		}
		in[name] = plain(v)
	}
	text := renderPluginInput(s, in, e.config)
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, e.p.spec.Timeout)
	defer cancel()
	out, err := e.p.run.call(ctx, []byte(text))
	if err != nil {
		return e.fail(err.Error())
	}
	return e.parseOutput(out)
}

const maxPluginOutput = 1 << 20

func (e *pluginEval) parseOutput(out []byte) EvalResult {
	if len(out) > maxPluginOutput {
		return e.fail("the answer is larger than 1 MiB")
	}
	n, err := compileBCL("plugin output", out, "", nil)
	if err != nil {
		return e.fail("the answer is not valid BCL: " + err.Error())
	}
	body := n.Body
	st, ok := ParseStatus(str(body, "status"))
	if !ok {
		return e.fail(fmt.Sprintf("the answer has no valid status (got %q; use \"pass\", \"fail\", \"unknown\", \"pending\" or \"challenge\")", str(body, "status")))
	}
	res := EvalResult{Status: st, Detail: str(body, "detail"), Hint: str(body, "hint"), Obligations: strs(body, "obligations")}
	e.eng.mu.RLock()
	for _, o := range res.Obligations {
		if e.eng.obligs[o] == nil {
			e.eng.mu.RUnlock()
			return e.fail(fmt.Sprintf("the answer asks for obligation %q, which the policy does not define", o))
		}
	}
	e.eng.mu.RUnlock()
	if res.Detail == "" {
		res.Detail = fmt.Sprintf("%s answered %s", e.label(), st)
	} else {
		res.Detail = e.label() + ": " + res.Detail
	}
	return res
}

// renderPluginInput writes the BCL a plugin receives. Lists of objects are
// written as a block of numbered blocks (_0, _1, ...) rather than a nested
// array, so the text stays plain BCL.
func renderPluginInput(s *Session, in, config map[string]any) string {
	w := &writer{}
	w.open("request", "")
	w.attr("action", s.req.Action)
	w.attr("subject", s.req.Subject.ID)
	w.attr("resource_type", s.req.Resource.Type)
	w.attrIf("resource", s.req.Resource.ID)
	w.attrIf("tenant", s.req.Tenant)
	w.attr("time", s.now)
	w.close()
	w.open("input", "")
	writeValues(w, in)
	w.close()
	if len(config) > 0 {
		w.open("config", "")
		writeValues(w, config)
		w.close()
	}
	return w.String()
}

func writeValues(w *writer, m map[string]any) {
	for _, k := range sortedKeys(m) {
		writeValue(w, k, m[k])
	}
}

func writeValue(w *writer, key string, v any) {
	switch t := v.(type) {
	case map[string]any:
		w.open(attrName(key), "")
		writeValues(w, t)
		w.close()
	case []any:
		objects := false
		for _, el := range t {
			if _, ok := el.(map[string]any); ok {
				objects = true
			}
			if _, ok := el.([]any); ok {
				objects = true
			}
		}
		if !objects {
			w.attr(key, t)
			return
		}
		w.open(attrName(key), "")
		for i, el := range t {
			writeValue(w, fmt.Sprintf("_%d", i), el)
		}
		w.close()
	default:
		w.attr(key, v)
	}
}
