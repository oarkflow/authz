package fabric

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// System is a fully loaded deployment: the engine, its store, and the request
// and scenario templates the BCL files declared.
//
// Deployment files (policies, config, data) are compiled once at load time,
// with any inputs given through WithInputs. Files that hold `request` or
// `scenario` blocks are templates: they are compiled again on every call with
// the inputs the caller passes, so no subject, resource or purpose has to be
// written into them.
type System struct {
	Engine *Engine
	Store  *Store
	Files  []string

	inputs      Inputs
	decls       map[string]paramDecl
	deployDecls map[string]bool
	templates   []*template
}

type template struct {
	name      string
	src       []byte
	baseDir   string
	requests  []string
	scenarios []string
	declared  map[string]bool // params declared in this file
}

// RequestNames lists the declared request templates in file order.
func (s *System) RequestNames() []string {
	var out []string
	for _, t := range s.templates {
		out = append(out, t.requests...)
	}
	return out
}

// ScenarioNames lists the declared scenarios in file order.
func (s *System) ScenarioNames() []string {
	var out []string
	for _, t := range s.templates {
		out = append(out, t.scenarios...)
	}
	return out
}

// Params describes the inputs the deployment accepts, sorted by name.
func (s *System) Params() []ParamInfo {
	var out []ParamInfo
	for _, n := range sortedKeys(s.decls) {
		d := s.decls[n]
		out = append(out, ParamInfo{Name: d.Name, Type: d.Type, Description: d.Description, Required: d.Required, Default: d.Default, HasDefault: d.HasDefault, File: d.File})
	}
	return out
}

// ParamInfo is the public description of one declared input.
type ParamInfo struct {
	Name        string
	Type        string
	Description string
	Required    bool
	Default     any
	HasDefault  bool
	File        string
}

// compileTemplate compiles one template file with the given inputs. A param
// is required only for the file that declares it (and for deployment files,
// which were already satisfied at load), so scenarios can run without the
// inputs a request template needs.
func (s *System) compileTemplate(t *template, in []Inputs) ([]blockRef, error) {
	scoped := make(map[string]paramDecl, len(s.decls))
	for name, p := range s.decls {
		if !t.declared[name] && !s.deployDecls[name] {
			p.Required = false
		}
		scoped[name] = p
	}
	ctxm, err := resolveInputs(scoped, mergeInputs(s.inputs, in...))
	if err != nil {
		return nil, err
	}
	n, err := compileBCL(t.name, t.src, t.baseDir, ctxm)
	if err != nil {
		return nil, err
	}
	var out []blockRef
	for _, b := range topBlocks(n) {
		out = append(out, blockRef{b, t.name})
	}
	return out, nil
}

func (s *System) templateBlocks(in []Inputs, want func(*template) bool) ([]blockRef, error) {
	var out []blockRef
	for _, t := range s.templates {
		if want != nil && !want(t) {
			continue
		}
		bs, err := s.compileTemplate(t, in)
		if err != nil {
			return nil, err
		}
		out = append(out, bs...)
	}
	return out, nil
}

func hasName(names []string, name string) bool {
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}

// Request builds a named request from its template, filling placeholders from
// the inputs. Later Inputs override earlier ones and the deployment's own.
func (s *System) Request(name string, in ...Inputs) (*Request, error) {
	blocks, err := s.templateBlocks(in, func(t *template) bool { return hasName(t.requests, name) })
	if err != nil {
		return nil, fmt.Errorf("request %q: %w", name, err)
	}
	for _, b := range blocks {
		if b.Type == "request" && b.ID == name {
			r, err := parseRequest(name, b.Body)
			if err != nil {
				return nil, fmt.Errorf("%s: request %q: %w", b.file, name, err)
			}
			return r, nil
		}
	}
	return nil, fmt.Errorf("no request named %q (have: %s)", name, strings.Join(s.RequestNames(), ", "))
}

// Requests builds every request template with the same inputs.
func (s *System) Requests(in ...Inputs) ([]*Request, error) {
	blocks, err := s.templateBlocks(in, func(t *template) bool { return len(t.requests) > 0 })
	if err != nil {
		return nil, err
	}
	var out []*Request
	for _, b := range blocks {
		if b.Type != "request" {
			continue
		}
		r, err := parseRequest(b.ID, b.Body)
		if err != nil {
			return nil, fmt.Errorf("%s: request %q: %w", b.file, b.ID, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// Scenarios builds the scenarios, filling placeholders from the inputs.
func (s *System) Scenarios(in ...Inputs) ([]*Scenario, error) {
	blocks, err := s.templateBlocks(in, func(t *template) bool { return len(t.scenarios) > 0 })
	if err != nil {
		return nil, err
	}
	var out []*Scenario
	for _, b := range blocks {
		if b.Type != "scenario" {
			continue
		}
		sc, err := parseScenario(b.ID, b.Body)
		if err != nil {
			return nil, fmt.Errorf("%s: scenario %q: %w", b.file, b.ID, err)
		}
		out = append(out, sc)
	}
	return out, nil
}

type namedSource struct {
	name string
	src  []byte
}

// LoadOption customizes loading.
type LoadOption func(*loadConfig)

type loadConfig struct {
	setup   func(*Engine)
	inputs  Inputs
	plugins *PluginOptions
}

// WithInputs supplies values for the params declared by deployment files, for
// example a quota or a risk threshold, and defaults for request templates.
func WithInputs(in Inputs) LoadOption {
	return func(c *loadConfig) { c.inputs = mergeInputs(c.inputs, in) }
}

// WithSetup runs a hook after the engine exists but before any policy is
// compiled. Use it to register custom rule evaluators and external fact
// sources that the BCL refers to by name.
func WithSetup(fn func(*Engine)) LoadOption { return func(c *loadConfig) { c.setup = fn } }

// LoadFiles loads BCL files.
func LoadFiles(paths []string, opts ...LoadOption) (*System, error) {
	var srcs []namedSource
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		srcs = append(srcs, namedSource{p, b})
	}
	return build(srcs, "", opts)
}

// LoadDir loads every .bcl file in a directory (sorted by name), treating them
// as one deployment.
func LoadDir(dir string, opts ...LoadOption) (*System, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var srcs []namedSource
	for _, en := range entries {
		if en.IsDir() || !strings.HasSuffix(en.Name(), ".bcl") {
			continue
		}
		p := filepath.Join(dir, en.Name())
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		srcs = append(srcs, namedSource{p, b})
	}
	if len(srcs) == 0 {
		return nil, fmt.Errorf("fabric: no .bcl files in %s", dir)
	}
	return build(srcs, dir, opts)
}

// LoadFS loads every .bcl file in a directory of an fs.FS (for go:embed).
func LoadFS(fsys fs.FS, dir string, opts ...LoadOption) (*System, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var srcs []namedSource
	for _, en := range entries {
		if en.IsDir() || !strings.HasSuffix(en.Name(), ".bcl") {
			continue
		}
		b, err := fs.ReadFile(fsys, filepath.ToSlash(filepath.Join(dir, en.Name())))
		if err != nil {
			return nil, err
		}
		srcs = append(srcs, namedSource{en.Name(), b})
	}
	if len(srcs) == 0 {
		return nil, fmt.Errorf("fabric: no .bcl files in %s", dir)
	}
	return build(srcs, "", opts)
}

// LoadSources loads BCL given as name -> source text.
func LoadSources(files map[string]string, opts ...LoadOption) (*System, error) {
	var srcs []namedSource
	for _, n := range sortedKeys(files) {
		srcs = append(srcs, namedSource{n, []byte(files[n])})
	}
	return build(srcs, "", opts)
}

// LoadWith is LoadSources with a setup hook.
func LoadWith(files map[string]string, setup func(*Engine)) (*System, error) {
	return LoadSources(files, WithSetup(setup))
}

type blockRef struct {
	typedBlock
	file string
}

func build(srcs []namedSource, baseDir string, opts []LoadOption) (*System, error) {
	var cfg loadConfig
	for _, o := range opts {
		o(&cfg)
	}
	store := NewStore()
	eng := NewEngine(store)
	if cfg.setup != nil {
		cfg.setup(eng)
	}
	if cfg.plugins != nil {
		eng.SetPluginOptions(*cfg.plugins)
	}
	if o := eng.PluginOptions(); o.Dir == "" && baseDir != "" {
		o.Dir = baseDir // module files sit next to the policies by default
		eng.SetPluginOptions(o)
	}
	sys := &System{Engine: eng, Store: store, inputs: cfg.inputs, decls: map[string]paramDecl{}, deployDecls: map[string]bool{}}

	// pass 1: scan structure without evaluating placeholders
	type file struct {
		namedSource
		template bool
	}
	var files []file
	deployDecls := map[string]paramDecl{}
	for _, s := range srcs {
		sys.Files = append(sys.Files, s.name)
		sc, err := scanSource(s.name, s.src)
		if err != nil {
			return nil, err
		}
		isTpl := len(sc.blocks["request"]) > 0 || len(sc.blocks["scenario"]) > 0
		var tpl *template
		if isTpl {
			for typ := range sc.blocks {
				if typ != "request" && typ != "scenario" {
					return nil, fmt.Errorf("%s: a file with request or scenario blocks may hold only those (found %q); move it to another file", s.name, typ)
				}
			}
			tpl = &template{name: s.name, src: s.src, baseDir: baseDir, declared: map[string]bool{},
				requests: sc.blocks["request"], scenarios: sc.blocks["scenario"]}
			sys.templates = append(sys.templates, tpl)
		}
		for _, p := range sc.params {
			if prev, dup := sys.decls[p.Name]; dup {
				return nil, fmt.Errorf("%s: param %q is already declared in %s", s.name, p.Name, prev.File)
			}
			sys.decls[p.Name] = p
			if isTpl {
				tpl.declared[p.Name] = true
			} else {
				deployDecls[p.Name] = p
				sys.deployDecls[p.Name] = true
			}
		}
		files = append(files, file{s, isTpl})
	}
	for k := range cfg.inputs {
		if _, ok := sys.decls[k]; !ok {
			return nil, fmt.Errorf("input %q is not declared by any param (declared: %s)", k, strings.Join(sortedKeys(sys.decls), ", "))
		}
	}
	deployInputs := Inputs{}
	for k, v := range cfg.inputs {
		if _, ok := deployDecls[k]; ok {
			deployInputs[k] = v
		}
	}
	dctx, err := resolveInputs(deployDecls, deployInputs)
	if err != nil {
		return nil, err
	}

	// pass 2: compile deployment files with the deployment inputs
	var blocks []blockRef
	for _, f := range files {
		if f.template {
			continue
		}
		n, err := compileBCL(f.name, f.src, baseDir, dctx)
		if err != nil {
			return nil, err
		}
		for _, b := range topBlocks(n) {
			blocks = append(blocks, blockRef{b, f.name})
		}
		if _, ok := n.Body["edges"]; ok {
			return nil, fmt.Errorf("%s: write relationships as `edge \"name\" { from ... rel ... to ... }` blocks, not as a list", f.name)
		}
	}

	wrap := func(b blockRef, err error) error {
		return fmt.Errorf("%s: %s %q: %w", b.file, b.Type, b.ID, err)
	}

	// engine configuration first: it may fix the clock that fact ages use
	for _, b := range blocks {
		if b.Type != "engine" {
			continue
		}
		c, err := parseEngineConfig(b)
		if err != nil {
			return nil, wrap(b, err)
		}
		eng.SetConfig(c)
	}
	now := eng.now()

	phases := [][]string{
		{"fact_schema", "tenant", "role", "obligation", "fact_source", "plugin", "condition"},
		{"subject", "resource", "fact", "approval", "acl", "counter", "edge"},
		{"policy"},
	}
	known := map[string]bool{"engine": true, "bcl": true, "schema": true}
	for _, ph := range phases {
		for _, t := range ph {
			known[t] = true
		}
	}
	for _, b := range blocks {
		if !known[b.Type] {
			return nil, wrap(b, fmt.Errorf("unknown block type"))
		}
	}
	for i, ph := range phases {
		for _, t := range ph {
			for _, b := range blocks {
				if b.Type != t {
					continue
				}
				if err := sys.apply(b, now); err != nil {
					return nil, wrap(b, err)
				}
			}
		}
		if i == 0 {
			if err := eng.buildConditions(); err != nil {
				return nil, err
			}
		}
	}
	return sys, nil
}

func (s *System) apply(b blockRef, now time.Time) error {
	e := s.Engine
	switch b.Type {
	case "tenant":
		if p := str(b.Body, "parent"); p != "" {
			e.SetTenantParent(b.ID, p)
		}
	case "fact_schema":
		fields, open, err := parseFactSchema(b.typedBlock)
		if err != nil {
			return err
		}
		e.DefineSchema(b.ID, fields, open)
	case "condition":
		return e.DefineCondition(b.typedBlock)
	case "role":
		e.DefineRole(RoleDef{Name: b.ID, Inherits: strs(b.Body, "inherits"), Permits: strs(b.Body, "permits")})
	case "obligation":
		def := ObligationDef{Name: b.ID, Type: str(b.Body, "type"), Params: map[string]any{}}
		if def.Type == "" {
			return fmt.Errorf("obligation needs a `type`")
		}
		for k, v := range b.Body {
			if k != "type" {
				def.Params[k] = plain(v)
			}
		}
		e.DefineObligation(def)
	case "plugin":
		spec, err := parsePluginSpec(b.typedBlock)
		if err != nil {
			return err
		}
		return e.AddPlugin(spec, nil)
	case "fact_source":
		return e.AddSource(SourceSpec{
			Name: b.ID, Kind: str(b.Body, "kind"), Provides: strs(b.Body, "provides"),
			KeyExpr: str(b.Body, "key"), TTL: dur(b.Body, "ttl"), MaxAge: dur(b.Body, "max_age"),
		})
	case "policy":
		p, err := e.compilePolicy(b.typedBlock)
		if err != nil {
			return err
		}
		e.AddPolicy(p)
	case "bcl", "schema", "engine":
	default:
		return applyData(s.Store, b.typedBlock, now)
	}
	return nil
}

func parseEngineConfig(b blockRef) (EngineConfig, error) {
	c := EngineConfig{
		Name:               b.ID,
		Combine:            Combine(str(b.Body, "combine")),
		OnIndeterminate:    str(b.Body, "on_indeterminate"),
		Types:              str(b.Body, "types"),
		Parallel:           boolean(b.Body, "parallel", false),
		Counterfactuals:    boolean(b.Body, "counterfactuals", true),
		MaxCounterfactuals: integer(b.Body, "max_counterfactuals", 0),
		MaxLease:           dur(b.Body, "max_lease"),
		Clock:              timeOf(b.Body, "clock"),
	}
	switch c.Combine {
	case "", DenyOverrides, FirstApplicable:
	default:
		return c, fmt.Errorf("engine combine must be deny_overrides or first_applicable, not %q", c.Combine)
	}
	switch c.OnIndeterminate {
	case "", "deny", "ignore":
	default:
		return c, fmt.Errorf("on_indeterminate must be deny or ignore")
	}
	switch c.Types {
	case "", "warn", "strict", "off":
	default:
		return c, fmt.Errorf("types must be warn, strict or off")
	}
	return c, nil
}

// ---- data blocks -----------------------------------------------------------

func applyData(store *Store, b typedBlock, now time.Time) error {
	switch b.Type {
	case "subject":
		store.PutSubject(SubjectRecord{
			ID: b.ID, Type: str(b.Body, "type"), Roles: strs(b.Body, "roles"), Attrs: plainMap(sub(b.Body, "attrs")),
		})
	case "resource":
		typ, id, ok := strings.Cut(b.ID, ":")
		if !ok {
			return fmt.Errorf("resource id must look like type:id")
		}
		store.PutResource(ResourceRecord{Type: typ, ID: id, Attrs: plainMap(sub(b.Body, "attrs"))})
	case "fact":
		path, key := str(b.Body, "path"), str(b.Body, "key")
		if path == "" || key == "" {
			return fmt.Errorf("fact needs `path` and `key`")
		}
		f := Fact{
			Path: path, Key: key, Value: plain(b.Body["value"]), Source: str(b.Body, "source"),
			Confidence: num(b.Body, "confidence", 0), ObservedAt: timeOf(b.Body, "observed"),
		}
		if age := dur(b.Body, "age"); age > 0 && f.ObservedAt.IsZero() {
			f.ObservedAt = now.Add(-age)
		}
		store.PutFact(f)
	case "approval":
		a := Approval{
			ID: b.ID, Requester: str(b.Body, "requester"), Action: str(b.Body, "action"), Resource: str(b.Body, "resource"),
			Approver: str(b.Body, "approver"), Role: str(b.Body, "role"),
			GrantedAt: timeOf(b.Body, "granted"), Expires: timeOf(b.Body, "expires"), Revoked: boolean(b.Body, "revoked", false),
		}
		if a.Requester == "" || a.Approver == "" || a.Resource == "" {
			return fmt.Errorf("approval needs requester, approver and resource")
		}
		if a.GrantedAt.IsZero() {
			a.GrantedAt = now
		}
		store.PutApproval(a)
	case "acl":
		eff := strings.ToLower(str(b.Body, "effect"))
		if eff != "allow" && eff != "deny" {
			return fmt.Errorf("acl effect must be allow or deny")
		}
		store.AddACL(ACLEntry{
			ID: b.ID, Subject: orStar(str(b.Body, "subject")), Action: str(b.Body, "action"),
			Resource: orStar(str(b.Body, "resource")), Deny: eff == "deny", Expires: timeOf(b.Body, "expires"),
		})
	case "edge":
		e := Edge{From: str(b.Body, "from"), Rel: str(b.Body, "rel"), To: str(b.Body, "to"), Expires: timeOf(b.Body, "expires")}
		if e.From == "" || e.Rel == "" || e.To == "" {
			return fmt.Errorf("edge needs from, rel and to")
		}
		store.AddEdge(e)
	case "edge_remove":
		from, rel, to := str(b.Body, "from"), str(b.Body, "rel"), str(b.Body, "to")
		if from == "" || rel == "" || to == "" {
			return fmt.Errorf("edge_remove needs from, rel and to")
		}
		store.RemoveEdge(from, rel, to)
	case "counter":
		key := str(b.Body, "key")
		if key == "" {
			return fmt.Errorf("counter seed needs `key`")
		}
		name := orDefault(str(b.Body, "name"), b.ID)
		if at := asList(b.Body["at"]); len(at) > 0 { // a snapshot lists every hit
			for _, t := range at {
				tm, ok := asTime(t)
				if !ok {
					return fmt.Errorf("counter hit %v is not a time", t)
				}
				store.RecordCount(name, key, tm)
			}
			return nil
		}
		store.SeedCount(name, key, integer(b.Body, "count", 1), now)
	default:
		return fmt.Errorf("unknown data block %q", b.Type)
	}
	return nil
}

var dataTypes = []string{"subject", "resource", "fact", "approval", "acl", "counter", "edge", "edge_remove"}

// applyOverlay applies a scenario's `overlay` block to a store.
func applyOverlay(store *Store, body map[string]any, now time.Time) error {
	if body == nil {
		return nil
	}
	for _, t := range dataTypes {
		for _, b := range nested(body, t) {
			if err := applyData(store, b, now); err != nil {
				return fmt.Errorf("overlay %s %q: %w", t, b.ID, err)
			}
		}
	}
	for _, r := range strs(body, "retract") { // "path|key"
		path, key, ok := strings.Cut(r, "|")
		if !ok {
			return fmt.Errorf("retract entries look like path|key")
		}
		store.DeleteFact(path, key)
	}
	for _, id := range strs(body, "revoke_approvals") {
		store.RevokeApproval(id)
	}
	return nil
}

// ---- requests --------------------------------------------------------------

func parseRequest(name string, body map[string]any) (*Request, error) {
	r := &Request{Name: name, Tenant: str(body, "tenant"), Action: str(body, "action")}
	if sid, ok := body["subject"].(string); ok {
		r.Subject.ID = sid
	} else if s := sub(body, "subject"); s != nil {
		r.Subject = Subject{ID: str(s, "id"), Type: str(s, "type"), Roles: strs(s, "roles"), Attrs: plainMap(sub(s, "attrs"))}
	}
	if rs, ok := body["resource"].(string); ok {
		typ, id, _ := strings.Cut(rs, ":")
		r.Resource = Resource{Type: typ, ID: id}
	} else if rs := sub(body, "resource"); rs != nil {
		r.Resource = Resource{Type: str(rs, "type"), ID: str(rs, "id"), Attrs: plainMap(sub(rs, "attrs"))}
	}
	if env := sub(body, "env"); env != nil {
		r.Env = map[string]any{}
		for k, v := range env {
			if k == "time" {
				if t, ok := asTime(v); ok {
					r.Time = t
				}
				continue
			}
			r.Env[k] = plain(v)
		}
	}
	if ctx := sub(body, "facts"); ctx != nil {
		r.Context = map[string]map[string]any{}
		for ns, v := range ctx {
			if m := bodyMap(v); m != nil {
				r.Context[ns] = plainMap(m)
			}
		}
	}
	r.MinRevision = uint64(integer(body, "min_revision", 0))
	if r.Subject.ID == "" || r.Action == "" || r.Resource.Type == "" {
		return nil, fmt.Errorf("request needs subject, action and resource")
	}
	return r, nil
}

func parseFilterRequest(body map[string]any) (*FilterRequest, error) {
	fr := &FilterRequest{
		Tenant: str(body, "tenant"), Action: str(body, "action"), ResourceType: str(body, "resource_type"),
		IncludeConditional: boolean(body, "include_conditional", false), Dollar: boolean(body, "dollar", false),
		Dialect: str(body, "dialect"), AllowRegex: boolean(body, "allow_regex", false),
	}
	if sid, ok := body["subject"].(string); ok {
		fr.Subject.ID = sid
	} else if s := sub(body, "subject"); s != nil {
		fr.Subject = Subject{ID: str(s, "id"), Roles: strs(s, "roles"), Attrs: plainMap(sub(s, "attrs"))}
	}
	if ctx := sub(body, "facts"); ctx != nil {
		fr.Context = map[string]map[string]any{}
		for ns, v := range ctx {
			if m := bodyMap(v); m != nil {
				fr.Context[ns] = plainMap(m)
			}
		}
	}
	if env := sub(body, "env"); env != nil {
		fr.Env = map[string]any{}
		for k, v := range env {
			if k == "time" {
				if t, ok := asTime(v); ok {
					fr.Time = t
				}
				continue
			}
			fr.Env[k] = plain(v)
		}
	}
	if cols := sub(body, "columns"); cols != nil {
		fr.Columns = map[string]string{}
		for k, v := range cols {
			if s, ok := asString(v); ok {
				fr.Columns[strings.ReplaceAll(k, "__", ".")] = s
			}
		}
	}
	fr.Table = str(body, "table")
	for _, cb := range nested(body, "collection") {
		if cb.ID == "" {
			return nil, fmt.Errorf("a collection needs the field path it maps, for example collection \"resource.certs\" { ... }")
		}
		if err := unknownKeys(cb, map[string]bool{"table": true, "parent": true, "key": true, "columns": true, "value_column": true}, false); err != nil {
			return nil, fmt.Errorf("collection %q: %v", cb.ID, err)
		}
		c := Collection{Table: str(cb.Body, "table"), Parent: str(cb.Body, "parent"), Key: str(cb.Body, "key"), ValueColumn: str(cb.Body, "value_column")}
		if c.Table == "" || c.Parent == "" {
			return nil, fmt.Errorf("collection %q needs a table and a parent column", cb.ID)
		}
		if cols := sub(cb.Body, "columns"); cols != nil {
			c.Columns = map[string]string{}
			for k, v := range cols {
				if s, ok := asString(v); ok {
					c.Columns[strings.ReplaceAll(k, "__", ".")] = s
				}
			}
		}
		if fr.Collections == nil {
			fr.Collections = map[string]Collection{}
		}
		fr.Collections[cb.ID] = c
	}
	if fr.Subject.ID == "" || fr.Action == "" || fr.ResourceType == "" {
		return nil, fmt.Errorf("filter needs subject, action and resource_type")
	}
	return fr, nil
}

// ---- scenarios -------------------------------------------------------------

// Scenario is a runnable, self-checking example written in BCL.
type Scenario struct {
	Name    string
	Request *Request
	Filter  *FilterRequest
	WhoCan  *Request
	Overlay map[string]any
	Expect  map[string]any
}

func parseScenario(name string, body map[string]any) (*Scenario, error) {
	sc := &Scenario{Name: name, Overlay: sub(body, "overlay"), Expect: sub(body, "expect")}
	var err error
	switch {
	case sub(body, "filter") != nil:
		sc.Filter, err = parseFilterRequest(sub(body, "filter"))
	case sub(body, "who_can") != nil:
		sc.WhoCan, err = parseRequest(name, sub(body, "who_can"))
	case sub(body, "request") != nil:
		sc.Request, err = parseRequest(name, sub(body, "request"))
	default:
		err = fmt.Errorf("scenario needs a request, filter or who_can block")
	}
	return sc, err
}

// ScenarioResult is the outcome of running one scenario.
type ScenarioResult struct {
	Name     string
	Passed   bool
	Failures []string
	Decision *Decision
	Filter   *FilterResult
	WhoCan   []Candidate
}

// fork returns an engine that shares this engine's configuration, policies and
// sources but reads a different store, so scenarios can overlay facts without
// touching live state.
func (e *Engine) fork(store *Store) *Engine {
	e.mu.RLock()
	defer e.mu.RUnlock()
	f := &Engine{
		cfg: e.cfg, store: store, policies: append([]*Policy(nil), e.policies...),
		evaluators: e.evaluators, bindings: e.bindings, sources: e.sources, obligs: e.obligs,
		roles: e.roles, tenants: e.tenants, cache: e.cache, clock: e.clock,
		conds: e.conds, schemas: e.schemas, warnings: e.warnings,
	}
	f.leases = newLeaseManager(f)
	return f
}

// RunScenarios runs every scenario and checks its expectations. The inputs
// fill the placeholders in the scenario templates.
func (s *System) RunScenarios(ctx context.Context, in ...Inputs) ([]ScenarioResult, error) {
	scs, err := s.Scenarios(in...)
	if err != nil {
		return nil, err
	}
	out := make([]ScenarioResult, 0, len(scs))
	for _, sc := range scs {
		out = append(out, s.RunScenario(ctx, sc))
	}
	return out, nil
}

// RunScenario runs one scenario against an isolated copy of the store.
func (s *System) RunScenario(ctx context.Context, sc *Scenario) ScenarioResult {
	res := ScenarioResult{Name: sc.Name}
	fail := func(format string, args ...any) { res.Failures = append(res.Failures, fmt.Sprintf(format, args...)) }
	clone := s.Store.Clone()
	if err := applyOverlay(clone, sc.Overlay, s.Engine.now()); err != nil {
		fail("overlay: %v", err)
		return res
	}
	eng := s.Engine.fork(clone)
	switch {
	case sc.Filter != nil:
		fr, err := eng.Filter(ctx, sc.Filter)
		if err != nil {
			fail("filter: %v", err)
			break
		}
		res.Filter = fr
		for _, f := range checkFilterExpect(fr, sc.Expect) {
			fail("%s", f)
		}
	case sc.WhoCan != nil:
		c, err := eng.WhoCan(ctx, sc.WhoCan)
		if err != nil {
			fail("who_can: %v", err)
			break
		}
		res.WhoCan = sortedCandidates(c)
		for _, f := range checkWhoCanExpect(res.WhoCan, sc.Expect) {
			fail("%s", f)
		}
	default:
		d, err := eng.Check(ctx, sc.Request)
		if err != nil {
			fail("check: %v", err)
			break
		}
		res.Decision = d
		for _, f := range checkDecisionExpect(d, sc.Expect) {
			fail("%s", f)
		}
	}
	res.Passed = len(res.Failures) == 0
	return res
}

func checkDecisionExpect(d *Decision, ex map[string]any) []string {
	var f []string
	if v := str(ex, "effect"); v != "" && d.Effect.String() != v {
		f = append(f, fmt.Sprintf("effect: want %s, got %s (%s)", v, d.Effect, d.Reason))
	}
	if v := str(ex, "clause"); v != "" && d.Clause != v {
		f = append(f, fmt.Sprintf("clause: want %q, got %q", v, d.Clause))
	}
	if v := str(ex, "policy"); v != "" && d.Policy != v {
		f = append(f, fmt.Sprintf("policy: want %q, got %q", v, d.Policy))
	}
	for _, n := range strs(ex, "obligations") {
		if !d.HasObligation(n) {
			f = append(f, fmt.Sprintf("obligations: missing %q (have %s)", n, quoteList(d.ObligationNames())))
		}
	}
	for _, n := range strs(ex, "no_obligations") {
		if d.HasObligation(n) {
			f = append(f, fmt.Sprintf("obligations: unexpected %q", n))
		}
	}
	if v := str(ex, "detail_contains"); v != "" && !strings.Contains(proofText(d.Proof), v) {
		f = append(f, fmt.Sprintf("proof: no node mentions %q", v))
	}
	if v := str(ex, "reason_contains"); v != "" && !strings.Contains(d.Reason, v) {
		f = append(f, fmt.Sprintf("reason: %q does not contain %q", d.Reason, v))
	}
	for _, want := range strs(ex, "needs") {
		found := false
		for _, c := range d.Counter {
			for _, n := range c.Needs {
				if n.Rule == want {
					found = true
				}
			}
		}
		if !found {
			f = append(f, fmt.Sprintf("counterfactual: no alternative needs rule %q", want))
		}
	}
	if _, ok := ex["blocked"]; ok {
		want := boolean(ex, "blocked", false)
		got := false
		for _, c := range d.Counter {
			got = got || c.Blocked
		}
		if got != want {
			f = append(f, fmt.Sprintf("blocked: want %v, got %v", want, got))
		}
	}
	if _, ok := ex["lease"]; ok {
		want := boolean(ex, "lease", false)
		if (d.Lease != nil) != want {
			f = append(f, fmt.Sprintf("lease: want %v, got %v", want, d.Lease != nil))
		}
	}
	return f
}

func checkFilterExpect(fr *FilterResult, ex map[string]any) []string {
	var f []string
	if _, ok := ex["complete"]; ok && fr.Complete != boolean(ex, "complete", true) {
		f = append(f, fmt.Sprintf("complete: want %v, got %v", boolean(ex, "complete", true), fr.Complete))
	}
	if v := str(ex, "sql_contains"); v != "" && !strings.Contains(fr.SQL.Text, v) {
		f = append(f, fmt.Sprintf("sql %q does not contain %q", fr.SQL.Text, v))
	}
	for _, v := range strs(ex, "args") {
		found := false
		for _, a := range fr.SQL.Args {
			if fmt.Sprint(a) == v {
				found = true
			}
		}
		if !found {
			f = append(f, fmt.Sprintf("args: missing %q (have %v)", v, fr.SQL.Args))
		}
	}
	for _, v := range strs(ex, "args_absent") {
		for _, a := range fr.SQL.Args {
			if fmt.Sprint(a) == v {
				f = append(f, fmt.Sprintf("args: unexpected %q", v))
			}
		}
	}
	if v := str(ex, "predicate"); v != "" && fr.Pred.String() != v {
		f = append(f, fmt.Sprintf("predicate: want %q, got %q", v, fr.Pred.String()))
	}
	return f
}

func checkWhoCanExpect(c []Candidate, ex map[string]any) []string {
	want := strs(ex, "subjects")
	var got []string
	for _, x := range c {
		got = append(got, x.Subject)
	}
	sort.Strings(want)
	if strings.Join(want, ",") != strings.Join(got, ",") {
		return []string{fmt.Sprintf("subjects: want %s, got %s", quoteList(want), quoteList(got))}
	}
	return nil
}

// proofText flattens the details and hints of a proof, for expectations that
// look for what a rule said.
func proofText(n *ProofNode) string {
	if n == nil {
		return ""
	}
	var b strings.Builder
	var walk func(n *ProofNode)
	walk = func(n *ProofNode) {
		b.WriteString(n.Detail)
		b.WriteByte('\n')
		b.WriteString(n.Hint)
		b.WriteByte('\n')
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}
