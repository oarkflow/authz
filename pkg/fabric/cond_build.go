package fabric

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

// This file builds condition trees from BCL blocks and type-checks them.
//
// The surface syntax is plain BCL blocks. Every node is named, because names
// label proofs and hints, and because BCL merges unnamed sibling blocks of the
// same type, so a missing name could silently drop a node:
//
//	all "device-ok" {
//	  check "posture" {
//	    path "device.posture"
//	    op eq
//	    value "managed"
//	  }
//	  check "encrypted" {
//	    path "device.disk_encrypted"
//	    op is_true
//	  }
//	}
//
// Groups combine child nodes. all, any (some), none (nor), nand, one (xor),
// majority, atleast, atmost, exactly (with `count`), bounded (with `min` and
// `max`), implies (a `premise` and a `conclusion`) and iff. `not` is a reserved
// word in BCL, so it is not a keyword: none with one child is a negation.
//
// Add `over "list.path"` and `as "x"` to any counting group and it becomes a
// quantifier: the children are evaluated once per element and the results are
// combined by the same rule. `every` is all, `some` is any, and so on.
// `use "name"` includes a reusable `condition "name" { ... }`.

var nodeKeys = []string{"check", "expr", "use", "all", "every", "any", "some", "none", "nor", "nand", "one", "xor",
	"majority", "atleast", "atmost", "exactly", "bounded", "implies", "iff"}

// groupAliases maps the friendlier spellings to the canonical kind.
var groupAliases = map[string]GroupKind{
	"all": GAll, "every": GAll, "any": GAny, "some": GAny, "none": GNone, "nor": GNone,
	"nand": GNand, "one": GOne, "xor": GOne, "majority": GMajority, "atleast": GAtLeast,
	"atmost": GAtMost, "exactly": GExactly, "bounded": GBounded, "iff": GIff,
}

var pathPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$`)

var checkAttrs = map[string]bool{"path": true, "op": true, "value": true, "to": true, "min": true, "max": true, "missing": true, "hint": true, "description": true,
	"transform": true, "ignore_case": true, "scale": true, "offset": true}
var exprAttrs = map[string]bool{"source": true, "missing": true, "hint": true, "description": true}
var groupAttrs = map[string]bool{"count": true, "min": true, "max": true, "hint": true, "description": true}
var quantAttrs = map[string]bool{"over": true, "as": true, "count": true, "min": true, "max": true, "hint": true, "description": true}
var impliesAttrs = map[string]bool{"premise": true, "conclusion": true, "hint": true, "description": true}

// namedCond is a reusable condition defined by a top-level `condition` block.
type namedCond struct {
	src      typedBlock
	root     Cond
	building bool
}

// DefineCondition registers a reusable condition for `use` nodes. It is built
// lazily so conditions may refer to each other in any order.
func (e *Engine) DefineCondition(b typedBlock) error {
	if b.ID == "" {
		return fmt.Errorf("condition needs a name")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, dup := e.conds[b.ID]; dup {
		return fmt.Errorf("condition %q is defined twice", b.ID)
	}
	e.conds[b.ID] = &namedCond{src: b}
	return nil
}

// buildConditions builds every registered condition, surfacing errors early.
func (e *Engine) buildConditions() error {
	e.mu.RLock()
	names := sortedKeys(e.conds)
	e.mu.RUnlock()
	for _, n := range names {
		if e.conds[n] != nil {
			decls, err := condArgs(e.conds[n].src)
			if err != nil {
				return fmt.Errorf("condition %q: %w", n, err)
			}
			if _, err := fillArgs(decls, nil); err != nil {
				continue // a template with required arguments is checked where it is used
			}
		}
		if _, err := e.resolveCondition(n, nil); err != nil {
			return err
		}
	}
	return nil
}

// ---- parameterized conditions -------------------------------------------------
//
// A condition can declare arguments, which makes it a reusable template, a
// custom kind of condition written in BCL:
//
//	condition "in-region" {
//	  arg "region" {
//	    type string
//	  }
//	  arg "min_level" {
//	    type number
//	    default 1
//	  }
//	  all "gate" {
//	    check "region" { path "resource.region" op "eq" value "$arg.region" }
//	    check "level"  { path "subject.level" op "ge" value "$arg.min_level" }
//	  }
//	}
//
// and is used with its arguments:
//
//	use "in-region" {
//	  as "eu-only"
//	  with {
//	    region "eu"
//	    min_level 3
//	  }
//	}
//
// A string value that is exactly `$arg.name` is replaced by the argument (and
// keeps its type, so a list stays a list); `$arg.name` inside longer text is
// replaced by the argument's text. Arguments are checked against their declared
// types before the template is built, and the result is type-checked like any
// other condition. Argument values are data, never re-parsed as policy.

func condArgs(b typedBlock) ([]paramDecl, error) {
	var out []paramDecl
	seen := map[string]bool{}
	for _, a := range nested(b.Body, "arg") {
		if a.ID == "" {
			return nil, fmt.Errorf("an arg needs a name")
		}
		if seen[a.ID] {
			return nil, fmt.Errorf("arg %q is declared twice", a.ID)
		}
		seen[a.ID] = true
		p := paramDecl{Name: a.ID, Type: strings.ToLower(str(a.Body, "type"))}
		if d, ok := a.Body["default"]; ok {
			p.Default, p.HasDefault = plain(d), true
		}
		p.Required = !p.HasDefault
		if _, ok := parseType(p.Type); p.Type != "" && !ok && p.Type != "int" {
			return nil, fmt.Errorf("arg %q has unknown type %q", a.ID, p.Type)
		}
		out = append(out, p)
	}
	return out, nil
}

// fillArgs applies defaults, rejects unknown names, enforces required ones and
// coerces values to their declared types.
func fillArgs(decls []paramDecl, given map[string]any) (map[string]any, error) {
	byName := map[string]paramDecl{}
	for _, d := range decls {
		byName[d.Name] = d
	}
	for k := range given {
		if _, ok := byName[k]; !ok {
			return nil, fmt.Errorf("unknown argument %q (declared: %s)", k, strings.Join(sortedKeys(byName), ", "))
		}
	}
	out := map[string]any{}
	var missing []string
	for _, d := range decls {
		v, ok := given[d.Name]
		if !ok {
			if d.HasDefault {
				v = d.Default
			} else {
				missing = append(missing, d.Name)
				continue
			}
		}
		cv, err := coerce(d, v)
		if err != nil {
			return nil, err
		}
		out[d.Name] = cv
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("missing argument(s): %s", strings.Join(missing, ", "))
	}
	return out, nil
}

var argRef = regexp.MustCompile(`\$arg\.([A-Za-z_][A-Za-z0-9_]*)`)

// substituteArgs copies a body, replacing $arg.name references.
func substituteArgs(v any, args map[string]any) any {
	switch t := v.(type) {
	case string:
		if m := argRef.FindStringSubmatch(t); m != nil && m[0] == t {
			if a, ok := args[m[1]]; ok {
				return a
			}
		}
		return argRef.ReplaceAllStringFunc(t, func(ref string) string {
			if a, ok := args[ref[len("$arg."):]]; ok {
				return fmt.Sprint(a)
			}
			return ref
		})
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = substituteArgs(x, args)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = substituteArgs(x, args)
		}
		return out
	case []map[string]any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = substituteArgs(x, args)
		}
		return out
	}
	return v
}

// instantiate builds a condition template with the given arguments.
func (e *Engine) instantiate(name string, given map[string]any, stack []string) (Cond, error) {
	e.mu.RLock()
	nc := e.conds[name]
	e.mu.RUnlock()
	if nc == nil {
		return nil, fmt.Errorf("unknown condition %q (defined: %s)", name, strings.Join(e.condNames(), ", "))
	}
	decls, err := condArgs(nc.src)
	if err != nil {
		return nil, err
	}
	if len(decls) == 0 && len(given) == 0 {
		return e.resolveCondition(name, stack)
	}
	for _, s := range stack {
		if s == name {
			return nil, fmt.Errorf("condition %q refers to itself (%s)", name, strings.Join(append(stack, name), " -> "))
		}
	}
	args, err := fillArgs(decls, given)
	if err != nil {
		return nil, err
	}
	body, _ := substituteArgs(nc.src.Body, args).(map[string]any)
	return e.buildConditionTree(body, "condition "+name, append(stack, name))
}

func (e *Engine) resolveCondition(name string, stack []string) (Cond, error) {
	e.mu.Lock()
	nc := e.conds[name]
	if nc == nil {
		e.mu.Unlock()
		return nil, fmt.Errorf("unknown condition %q (defined: %s)", name, strings.Join(e.condNames(), ", "))
	}
	if nc.root != nil {
		root := nc.root
		e.mu.Unlock()
		return root, nil
	}
	if nc.building {
		e.mu.Unlock()
		return nil, fmt.Errorf("condition %q refers to itself (%s)", name, strings.Join(append(stack, name), " -> "))
	}
	nc.building = true
	e.mu.Unlock()

	root, err := e.buildConditionTree(nc.src.Body, "condition "+name, append(stack, name))

	e.mu.Lock()
	nc.building = false
	if err == nil {
		nc.root = root
	}
	e.mu.Unlock()
	return root, err
}

func (e *Engine) condNames() []string {
	names := make([]string, 0, len(e.conds))
	for n := range e.conds {
		names = append(names, n)
	}
	return sortedStrings(names)
}

// Condition returns a built reusable condition.
func (e *Engine) Condition(name string) (Cond, bool) {
	c, err := e.resolveCondition(name, nil)
	return c, err == nil
}

type condCtx struct {
	e     *Engine
	where string
	bound map[string]Type
	// boundFields holds the declared fields of the elements a quantifier
	// variable ranges over, when the list was declared as a list of objects.
	boundFields map[string]map[string]*fieldSchema
	stack       []string
}

// buildConditionTree builds the single root node found in a block body.
func (e *Engine) buildConditionTree(body map[string]any, where string, stack []string) (Cond, error) {
	cc := &condCtx{e: e, where: where, bound: map[string]Type{}, boundFields: map[string]map[string]*fieldSchema{}, stack: stack}
	nodes, err := childNodes(body)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	if len(nodes) != 1 {
		return nil, fmt.Errorf("%s: expects exactly one root condition node (check, all, any, none, not, atleast, some, every or use), found %d", where, len(nodes))
	}
	return cc.node(nodes[0])
}

// childNodes returns a body's condition nodes in a stable order: by node type
// (checks first), then in the order BCL lists them. Unnamed nodes are errors.
func childNodes(body map[string]any) ([]typedBlock, error) {
	var out []typedBlock
	for _, key := range nodeKeys {
		for _, b := range nested(body, key) {
			if b.ID == "" {
				return nil, fmt.Errorf("every condition node needs a name; write %s \"some-name\" { ... } (BCL merges unnamed sibling blocks, which would drop nodes)", key)
			}
			b.Type = key
			out = append(out, b)
		}
	}
	return out, nil
}

// fieldAt finds the declared schema of a path, including paths below a
// quantifier variable whose elements are declared objects.
func (cc *condCtx) fieldAt(path string) *fieldSchema {
	root, rest, _ := strings.Cut(path, ".")
	if fields := cc.boundFields[root]; fields != nil && rest != "" {
		parts := strings.Split(rest, ".")
		fs := fields[parts[0]]
		for _, p := range parts[1:] {
			if fs == nil || fs.Fields == nil {
				return nil
			}
			fs = fs.Fields[p]
		}
		return fs
	}
	return cc.e.schemas.fieldAt(path)
}

func (cc *condCtx) typeOfPath(path string) (Type, error) {
	root, rest, _ := strings.Cut(path, ".")
	if bt, ok := cc.bound[root]; ok {
		if rest == "" {
			return bt, nil
		}
		if fields := cc.boundFields[root]; fields != nil {
			fs := fields[strings.Split(rest, ".")[0]]
			for _, p := range strings.Split(rest, ".")[1:] {
				if fs == nil || fs.Fields == nil {
					fs = nil
					break
				}
				fs = fs.Fields[p]
			}
			if fs == nil {
				msg := fmt.Sprintf("element field %q is not declared for the elements of %q", rest, root)
				switch cc.e.Config().Types {
				case "strict":
					return tAny, fmt.Errorf("%s", msg)
				case "off":
				default:
					cc.e.warn(Finding{Severity: "warn", Policy: cc.where, Code: "unknown-field", Message: msg})
				}
				return tAny, nil
			}
			return fs.T, nil
		}
		return tAny, nil // the insides of an element are untyped
	}
	t, st := cc.e.schemas.typeOf(path)
	if st == pathUnknown {
		msg := fmt.Sprintf("field %q is not declared in the fact_schema for %q", path, root)
		if hint := cc.e.schemas.suggest(path); hint != "" {
			msg += fmt.Sprintf(" (did you mean %q?)", hint)
		}
		switch cc.e.Config().Types {
		case "strict":
			return tAny, fmt.Errorf("%s", msg)
		case "off":
		default:
			cc.e.warn(Finding{Severity: "warn", Policy: cc.where, Code: "unknown-field", Message: msg})
		}
		return tAny, nil
	}
	return t, nil
}

func (cc *condCtx) fail(b typedBlock, format string, args ...any) error {
	return fmt.Errorf("%s: %s %q: %s", cc.where, b.Type, b.ID, fmt.Sprintf(format, args...))
}

func unknownKeys(b typedBlock, allowed map[string]bool, nodes bool) error {
	var bad []string
	for k := range b.Body {
		if allowed[k] {
			continue
		}
		if k == "$expr" {
			return fmt.Errorf("BCL read a bare word such as an operator as an expression; quote it, for example op \"ge\"")
		}
		if nodes {
			isNode := false
			for _, n := range nodeKeys {
				if k == n {
					isNode = true
				}
			}
			if isNode {
				continue
			}
		}
		bad = append(bad, k)
	}
	if len(bad) > 0 {
		return fmt.Errorf("unknown key(s) %s", quoteList(sortedStrings(bad)))
	}
	return nil
}

func (cc *condCtx) node(b typedBlock) (Cond, error) {
	switch b.Type {
	case "check":
		return cc.check(b)
	case "expr":
		return cc.exprNode(b)
	case "use":
		return cc.use(b)
	case "implies":
		return cc.implies(b)
	}
	if _, over := b.Body["over"]; over {
		return cc.quant(b)
	}
	return cc.group(b)
}

func (cc *condCtx) children(b typedBlock) ([]Cond, error) {
	nodes, err := childNodes(b.Body)
	if err != nil {
		return nil, cc.fail(b, "%v", err)
	}
	seen := map[string]bool{}
	var out []Cond
	for _, n := range nodes {
		c, err := cc.node(n)
		if err != nil {
			return nil, err
		}
		// names are checked on the built node: a `use` may be relabelled with
		// `as`, so several uses of one template can share a group
		if seen[c.Label()] {
			return nil, cc.fail(b, "two child nodes are both named %q", c.Label())
		}
		seen[c.Label()] = true
		out = append(out, c)
	}
	return out, nil
}

// countArgs reads and validates `count`, `min` and `max` for a counting kind.
// n is the number of children, or -1 when it is not known yet (quantifiers).
func (cc *condCtx) countArgs(b typedBlock, kind GroupKind, n int) (k, k2 int, err error) {
	_, hasCount := b.Body["count"]
	_, hasMin := b.Body["min"]
	_, hasMax := b.Body["max"]
	upper := func(v int) bool { return n < 0 || v <= n }
	switch kind {
	case GAtLeast, GAtMost, GExactly:
		if !hasCount || hasMin || hasMax {
			return 0, 0, cc.fail(b, "%s takes a `count`", b.Type)
		}
		k = integer(b.Body, "count", -1)
		lo := 0
		if kind == GAtLeast {
			lo = 1
		}
		if k < lo || !upper(k) {
			return 0, 0, cc.fail(b, "count must be between %d and the number of children, got %d", lo, k)
		}
	case GBounded:
		if hasCount || !hasMin || !hasMax {
			return 0, 0, cc.fail(b, "bounded takes `min` and `max`")
		}
		k, k2 = integer(b.Body, "min", -1), integer(b.Body, "max", -1)
		if k < 0 || k2 < k || !upper(k2) {
			return 0, 0, cc.fail(b, "need 0 <= min <= max <= the number of children, got min %d, max %d", k, k2)
		}
	default:
		if hasCount || hasMin || hasMax {
			return 0, 0, cc.fail(b, "`count`, `min` and `max` belong to atleast, atmost, exactly and bounded")
		}
	}
	return k, k2, nil
}

func (cc *condCtx) group(b typedBlock) (Cond, error) {
	if err := unknownKeys(b, groupAttrs, true); err != nil {
		return nil, cc.fail(b, "%v", err)
	}
	kids, err := cc.children(b)
	if err != nil {
		return nil, err
	}
	if len(kids) == 0 {
		return nil, cc.fail(b, "a group needs at least one child node")
	}
	kind := groupAliases[b.Type]
	if _, has := b.Body["count"]; has && b.Type == "some" {
		kind = GAtLeast // "some, count 2" reads as "at least 2"
	}
	if kind == GIff && len(kids) != 2 {
		return nil, cc.fail(b, "iff compares exactly two children, found %d", len(kids))
	}
	k, k2, err := cc.countArgs(b, kind, len(kids))
	if err != nil {
		return nil, err
	}
	return &CGroup{Name: b.ID, Kind: kind, K: k, K2: k2, Kids: kids}, nil
}

// implies builds `implies "x" { premise "p" { ... } conclusion "c" { ... } }`:
// it holds when the premise fails or the conclusion holds.
func (cc *condCtx) implies(b typedBlock) (Cond, error) {
	if err := unknownKeys(b, impliesAttrs, false); err != nil {
		return nil, cc.fail(b, "%v (implies takes a premise and a conclusion)", err)
	}
	part := func(key string) (Cond, error) {
		blocks := nested(b.Body, key)
		if len(blocks) != 1 {
			return nil, cc.fail(b, "implies needs exactly one `%s` block", key)
		}
		nodes, err := childNodes(blocks[0].Body)
		if err != nil {
			return nil, cc.fail(b, "%s: %v", key, err)
		}
		if len(nodes) != 1 {
			return nil, cc.fail(b, "`%s` needs exactly one condition node, found %d", key, len(nodes))
		}
		return cc.node(nodes[0])
	}
	p, err := part("premise")
	if err != nil {
		return nil, err
	}
	c, err := part("conclusion")
	if err != nil {
		return nil, err
	}
	return &CGroup{Name: b.ID, Kind: GImplies, Kids: []Cond{p, c}}, nil
}

func (cc *condCtx) use(b typedBlock) (Cond, error) {
	if err := unknownKeys(b, map[string]bool{"hint": true, "description": true, "with": true, "as": true}, false); err != nil {
		return nil, cc.fail(b, "%v (use takes: with, as)", err)
	}
	for _, s := range cc.stack {
		if s == b.ID {
			return nil, cc.fail(b, "refers to itself (%s)", strings.Join(append(cc.stack, b.ID), " -> "))
		}
	}
	var given map[string]any
	if w := sub(b.Body, "with"); w != nil {
		given = map[string]any{}
		for k, v := range w {
			given[k] = plain(v)
		}
	}
	body, err := cc.e.instantiate(b.ID, given, cc.stack)
	if err != nil {
		return nil, cc.fail(b, "%v", err)
	}
	label := b.ID
	if as := str(b.Body, "as"); as != "" {
		label = as
	}
	return &CUse{Name: label, Target: b.ID, Body: body}, nil
}

func (cc *condCtx) quant(b typedBlock) (Cond, error) {
	if err := unknownKeys(b, quantAttrs, true); err != nil {
		return nil, cc.fail(b, "%v", err)
	}
	kind, ok := groupAliases[b.Type]
	if !ok || kind == GIff {
		return nil, cc.fail(b, "%s cannot range over a list", b.Type)
	}
	if _, has := b.Body["count"]; has && b.Type == "some" {
		kind = GAtLeast
	}
	over, as := str(b.Body, "over"), str(b.Body, "as")
	k, k2, err := cc.countArgs(b, kind, -1)
	if err != nil {
		return nil, err
	}
	return cc.makeQuant(b.ID, kind, k, k2, over, as,
		func(format string, args ...any) error { return cc.fail(b, format, args...) },
		func() (Cond, error) {
			kids, err := cc.children(b)
			if err != nil {
				return nil, err
			}
			if len(kids) == 0 {
				return nil, cc.fail(b, "a quantifier needs at least one child node")
			}
			if len(kids) == 1 {
				return kids[0], nil
			}
			return &CGroup{Name: b.ID + ".body", Kind: GAll, Kids: kids}, nil
		})
}

// makeQuant builds a quantifier. body is called with the element variable
// bound, so conditions inside can read it (and be type-checked against it).
func (cc *condCtx) makeQuant(name string, kind GroupKind, k, k2 int, over, as string,
	fail func(string, ...any) error, body func() (Cond, error)) (Cond, error) {
	if !pathPattern.MatchString(over) {
		return nil, fail("`over` must be a field path, got %q", over)
	}
	if !pathPattern.MatchString(as) || strings.Contains(as, ".") {
		return nil, fail("`as` must be a plain variable name, got %q", as)
	}
	if _, isRoot := cc.e.schemas.roots[as]; isRoot {
		return nil, fail("variable %q shadows the %q data root", as, as)
	}
	if _, dup := cc.bound[as]; dup {
		return nil, fail("variable %q is already bound by an enclosing quantifier", as)
	}
	ot, err := cc.typeOfPath(over)
	if err != nil {
		return nil, fail("%v", err)
	}
	if ot.Kind != TList && ot.Kind != TAny {
		return nil, fail("`over` %q is a %s, not a list", over, ot)
	}
	elem := Type{Kind: ot.Elem}
	if ot.Kind == TAny {
		elem = tAny
	}
	cc.bound[as] = elem
	defer delete(cc.bound, as)
	var elemFields map[string]*fieldSchema
	if fs := cc.fieldAt(over); fs != nil && fs.T.Kind == TList && fs.T.Elem == TObject && fs.Fields != nil {
		elemFields = fs.Fields
		if cc.boundFields == nil {
			cc.boundFields = map[string]map[string]*fieldSchema{}
		}
		cc.boundFields[as] = elemFields
		defer delete(cc.boundFields, as)
	}
	inner, err := body()
	if err != nil {
		return nil, err
	}
	return &CQuant{Name: name, Kind: kind, K: k, K2: k2, Over: over, As: as, Body: inner, elem: elem, elemFields: elemFields}, nil
}

// checkSpec is a check before type checking, from either syntax.
type checkSpec struct {
	name, field, to, transform string
	op                         Op
	value, min, max            *Val
	missing                    Status
	hint                       string
	ignoreCase                 bool
	scale                      *float64
	offset                     *Val
	errf                       func(format string, args ...any) error
}

func (cc *condCtx) check(b typedBlock) (Cond, error) {
	if err := unknownKeys(b, checkAttrs, false); err != nil {
		return nil, cc.fail(b, "%v (a check takes: path, op, value, to, min, max, missing, hint, transform, ignore_case, scale, offset)", err)
	}
	sp := checkSpec{
		name: b.ID, field: str(b.Body, "path"), to: str(b.Body, "to"), transform: strings.ToLower(str(b.Body, "transform")),
		op: Op(strings.ToLower(str(b.Body, "op"))), missing: StUnknown, hint: str(b.Body, "hint"),
		ignoreCase: boolean(b.Body, "ignore_case", false),
		errf:       func(format string, args ...any) error { return cc.fail(b, format, args...) },
	}
	if m := str(b.Body, "missing"); m != "" {
		st, ok := ParseStatus(m)
		if !ok || (st != StUnknown && st != StFail && st != StPass) {
			return nil, cc.fail(b, "`missing` must be unknown, fail or pass, got %q", m)
		}
		sp.missing = st
	}
	for _, key := range []string{"value", "min", "max", "offset"} {
		raw, has := b.Body[key]
		if !has {
			continue
		}
		v, err := valFromBCL(raw)
		if err != nil {
			return nil, cc.fail(b, "`%s`: %v", key, err)
		}
		switch key {
		case "value":
			sp.value = &v
		case "min":
			sp.min = &v
		case "max":
			sp.max = &v
		case "offset":
			sp.offset = &v
		}
	}
	if raw, has := b.Body["scale"]; has {
		f, ok := asFloat(raw)
		if !ok {
			return nil, cc.fail(b, "`scale` must be a number")
		}
		sp.scale = &f
	}
	return cc.makeCheck(sp)
}

var ignoreCaseOps = map[Op]bool{
	OpEq: true, OpNe: true, OpIn: true, OpNotIn: true, OpContains: true, OpNotContains: true,
	OpStartsWith: true, OpEndsWith: true, OpGlob: true, OpMatches: true,
	OpHasAny: true, OpHasAll: true, OpHasNone: true, OpSubsetOf: true,
}

func lowerVal(v Val) Val {
	switch v.T.Kind {
	case TString:
		v.S = strings.ToLower(v.S)
	case TList:
		out := Val{T: v.T}
		for _, e := range v.L {
			out.L = append(out.L, lowerVal(e))
		}
		return out
	}
	return v
}

// makeCheck type-checks a check and builds it.
func (cc *condCtx) makeCheck(sp checkSpec) (*CCheck, error) {
	fail := sp.errf
	if !pathPattern.MatchString(sp.field) {
		return nil, fail("`path` must be a dotted path such as subject.level, got %q", sp.field)
	}
	spec, ok := opSpecs[sp.op]
	if !ok {
		return nil, fail("unknown op %q (known: %s)", sp.op, strings.Join(opNames(), ", "))
	}
	c := &CCheck{Name: sp.name, Field: sp.field, Op: sp.op, Missing: sp.missing, Hint: sp.hint,
		Transform: sp.transform, IgnoreCase: sp.ignoreCase}
	ft, err := cc.typeOfPath(sp.field)
	if err != nil {
		return nil, fail("%v", err)
	}
	c.rtype, c.ltype = ft, ft
	if sp.transform != "" {
		ts, ok := transformSpecs[sp.transform]
		if !ok {
			return nil, fail("unknown transform %q (known: %s)", sp.transform, strings.Join(transformNames(), ", "))
		}
		if ts.in.Kind != TAny && !compatible(ft, ts.in) {
			return nil, fail("transform %s needs a %s field, but %s is a %s", sp.transform, ts.in, sp.field, ft)
		}
		if sp.transform == "len" || sp.transform == "count" {
			if ft.Kind != TAny && ft.Kind != TList && ft.Kind != TString && ft.Kind != TObject {
				return nil, fail("transform %s needs a list, string or object, but %s is a %s", sp.transform, sp.field, ft)
			}
		}
		c.ltype = ts.out(ft)
		if spec.shape == shapeNone && (sp.op == OpExists || sp.op == OpMissing) {
			return nil, fail("exists and missing test the field itself; drop the transform")
		}
	}
	lt := c.ltype
	if !spec.left(lt) {
		return nil, fail("operator %s cannot be applied to %s, a %s value", sp.op, c.leftText(), lt)
	}
	if sp.ignoreCase {
		if !ignoreCaseOps[sp.op] {
			return nil, fail("ignore_case does not apply to operator %s", sp.op)
		}
		if lt.Kind != TAny && lt.Kind != TString && !(lt.Kind == TList && (lt.Elem == TString || lt.Elem == TAny)) {
			return nil, fail("ignore_case needs text, but %s is a %s", c.leftText(), lt)
		}
	}

	hasValue, hasTo := sp.value != nil, sp.to != ""
	switch spec.shape {
	case shapeNone:
		if hasValue || hasTo || sp.min != nil || sp.max != nil {
			return nil, fail("operator %s takes no operand", sp.op)
		}
	case shapeBetween:
		if hasValue || hasTo || sp.min == nil || sp.max == nil {
			return nil, fail("operator between takes `min` and `max`")
		}
		mn, err := cc.coerceOperand(*sp.min, "min", spec, lt, fail)
		if err != nil {
			return nil, err
		}
		mx, err := cc.coerceOperand(*sp.max, "max", spec, lt, fail)
		if err != nil {
			return nil, err
		}
		c.Min, c.Max = mn, mx
		if mn.T.Kind == TNumber && mn.N > mx.N {
			return nil, fail("min %s is above max %s", mn, mx)
		}
	default:
		if sp.min != nil || sp.max != nil {
			return nil, fail("`min` and `max` belong to the between operator")
		}
		switch {
		case hasValue && hasTo:
			return nil, fail("give either `value` or `to`, not both")
		case !hasValue && !hasTo:
			return nil, fail("operator %s needs a `value` or a `to` field", sp.op)
		case hasTo:
			if !pathPattern.MatchString(sp.to) {
				return nil, fail("`to` must be a dotted path, got %q", sp.to)
			}
			tt, err := cc.typeOfPath(sp.to)
			if err != nil {
				return nil, fail("%v", err)
			}
			if want := spec.right(lt); !compatible(tt, want) {
				return nil, fail("%s is a %s but %s %s needs a %s", sp.to, tt, c.leftText(), spec.text, want)
			}
			c.To = sp.to
			if err := cc.adjust(c, sp, lt, fail); err != nil {
				return nil, err
			}
		default:
			if sp.scale != nil || sp.offset != nil {
				return nil, fail("`scale` and `offset` adjust a `to` field; with a literal, write the result in `value`")
			}
			v, err := cc.coerceOperand(*sp.value, "value", spec, lt, fail)
			if err != nil {
				return nil, err
			}
			c.Value = v
		}
	}
	if (sp.scale != nil || sp.offset != nil) && c.To == "" {
		return nil, fail("`scale` and `offset` need a `to` field")
	}
	if sp.ignoreCase && sp.op != OpMatches { // a regex keeps its text; (?i) handles case
		c.Value, c.Min, c.Max = lowerVal(c.Value), lowerVal(c.Min), lowerVal(c.Max)
	}
	switch c.Op {
	case OpMatches:
		pat := c.Value.S
		if sp.ignoreCase {
			pat = "(?i)" + sp.value.S
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fail("invalid regular expression %q: %v", c.Value.S, err)
		}
		c.re = re
	case OpInCIDR, OpNotInCIDR:
		for _, e := range c.Value.L {
			n, err := parseNetwork(e.S)
			if err != nil {
				return nil, fail("%v", err)
			}
			c.cidrs = append(c.cidrs, n)
		}
	}
	return c, nil
}

// parseNetwork accepts a CIDR block or a single address.
func parseNetwork(s string) (*net.IPNet, error) {
	if _, n, err := net.ParseCIDR(s); err == nil {
		return n, nil
	}
	if ip := net.ParseIP(s); ip != nil {
		bits := 128
		if ip.To4() != nil {
			ip, bits = ip.To4(), 32
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}, nil
	}
	return nil, fmt.Errorf("%q is not a CIDR block or IP address", s)
}

// adjust reads `scale` and `offset` for a `to` operand.
func (cc *condCtx) adjust(c *CCheck, sp checkSpec, lt Type, fail func(string, ...any) error) error {
	if sp.scale != nil {
		if lt.Kind != TNumber && lt.Kind != TDuration && lt.Kind != TAny {
			return fail("`scale` needs numbers or durations, but %s is a %s", c.leftText(), lt)
		}
		c.Scale, c.HasScale = *sp.scale, true
	}
	if sp.offset != nil {
		v := *sp.offset
		switch {
		case v.T.Kind == TNumber && lt.Kind != TTime && lt.Kind != TDuration:
			c.OffN = v.N
		case v.T.Kind == TNumber && lt.Kind == TDuration:
			c.OffD = time.Duration(v.N * float64(time.Second))
		case v.T.Kind == TString || v.T.Kind == TDuration:
			cv, err := coerceVal(v, tDuration)
			if err != nil {
				return fail("`offset`: %v", err)
			}
			c.OffD = cv.D
			if lt.Kind == TNumber {
				return fail("a duration `offset` does not apply to the number %s", c.leftText())
			}
		default:
			return fail("`offset` must be a number or a duration")
		}
		c.HasOff = true
	}
	return nil
}

// coerceOperand type-checks an operand literal against the operator.
func (cc *condCtx) coerceOperand(v Val, key string, spec opSpec, lt Type, fail func(string, ...any) error) (Val, error) {
	want := spec.right(lt)
	// operators on networks accept one block as well as a list of them
	if want.Kind == TList && want.Elem == TString && v.T.Kind == TString && spec.text != "" &&
		(spec.text == "is inside the network" || spec.text == "is outside the network") {
		v = Val{T: listOf(TString), L: []Val{v}}
	}
	if lt.Kind == TAny {
		switch {
		case want.Kind == TTime || want.Kind == TDuration:
		case want.Kind == TList:
			if v.T.Kind != TList {
				return v, fail("`%s` must be a list for this operator", key)
			}
			return v, nil
		default:
			return v, nil
		}
	}
	if want.Kind == TAny {
		return v, nil
	}
	cv, err := coerceVal(v, want)
	if err != nil {
		return v, fail("`%s`: %v", key, err)
	}
	return cv, nil
}

func compileRegex(s string) (*regexp.Regexp, error) {
	re, err := regexp.Compile(s)
	if err != nil {
		return nil, fmt.Errorf("invalid regular expression %q: %v", s, err)
	}
	return re, nil
}
