package fabric

import (
	"fmt"
	"strings"
)

var ruleCommonAttrs = map[string]bool{
	"kind": true, "fresh": true, "min_confidence": true, "obligations": true, "on_pending": true,
	"on_challenge": true, "hint": true, "needs": true, "description": true,
}

// condEval is the evaluator for `kind condition` rules.
type condEval struct {
	root  Cond
	needs []string
}

func compileCondRule(r *Rule) (Compiled, error) {
	var bad []string
	for k := range r.Raw {
		if ruleCommonAttrs[k] {
			continue
		}
		isNode := false
		for _, n := range nodeKeys {
			if k == n {
				isNode = true
			}
		}
		if !isNode {
			bad = append(bad, k)
		}
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("unknown key(s) %s in a condition rule (expected a condition node: %s)", quoteList(sortedStrings(bad)), strings.Join(nodeKeys, ", "))
	}
	root, err := r.Engine().buildConditionTree(r.Raw, "rule "+r.Name, nil)
	if err != nil {
		return nil, err
	}
	return &condEval{root: root, needs: condFields(root)}, nil
}

// compileExprRule compiles a `kind expr` rule: a string expression (or BCL's
// own `when { all { ... } }` tree) into the same typed condition a block rule
// builds, so it is type-checked, explained per check and analysable.
//
// `missing` (or the older `on_missing`) says what an absent field means:
// unknown (default, fail closed), fail or pass.
func compileExprRule(r *Rule) (Compiled, error) {
	missing := StUnknown
	m := r.Str("missing")
	if m == "" {
		m = r.Str("on_missing")
	}
	switch m {
	case "":
	case "ignore":
		missing = StFail
	default:
		st, ok := ParseStatus(m)
		if !ok || (st != StUnknown && st != StFail && st != StPass) {
			return nil, fmt.Errorf("`missing` must be unknown, fail or pass, got %q", m)
		}
		missing = st
	}
	var root Cond
	var err error
	switch {
	case r.Str("expr") != "":
		root, err = r.Engine().buildExpressionRoot(r.Str("expr"), "rule "+r.Name, missing)
	case r.Sub("when") != nil:
		root, err = r.Engine().buildLegacyWhen(r.Sub("when"), "rule "+r.Name, missing)
	default:
		return nil, fmt.Errorf("expr rule needs `expr` (the expression text) or a `when` block")
	}
	if err != nil {
		return nil, err
	}
	return &condEval{root: root, needs: condFields(root)}, nil
}

func (e *condEval) Needs() []string { return e.needs }

// Root returns the rule's condition tree.
func (e *condEval) Root() Cond { return e.root }

func (e *condEval) Eval(s *Session, r *Rule) EvalResult {
	vars, _ := s.Vars(e.needs)
	res := evalCond(e.root, &condEnv{s: s, vars: vars})
	out := EvalResult{
		Status:   res.Status,
		Children: []*ProofNode{res.Node},
		Entities: []string{s.req.Subject.ID},
	}
	switch res.Status {
	case StPass:
		out.Detail = e.root.String()
	default:
		out.Detail = firstLeafDetail(res.Node)
		out.Hint = res.Node.Hint
	}
	return out
}

// firstLeafDetail finds the first check that did not pass.
func firstLeafDetail(n *ProofNode) string {
	if n == nil {
		return ""
	}
	if len(n.Children) == 0 {
		if n.Status < StPass {
			return n.Detail
		}
		return ""
	}
	for _, c := range n.Children {
		if n.Kind == "none" || n.Kind == "not" {
			if c.Status == StPass {
				return c.Name + " holds (" + c.Detail + ")"
			}
			continue
		}
		if c.Status < StPass {
			if d := firstLeafDetail(c); d != "" {
				return d
			}
		}
	}
	return n.Detail
}

// requireAlg reads a clause's `require`: either the legacy algebra string or a
// block of named groups over rule names.
//
//	require {
//	  all "standard" {
//	    rules [is-clinician, treating, has-consent]
//	    any "route" {
//	      rules [on-shift, emergency]
//	    }
//	  }
//	}
func requireAlg(v any) (Alg, error) {
	if v == nil {
		return nil, fmt.Errorf("missing")
	}
	if s, ok := v.(string); ok {
		return ParseAlg(s)
	}
	body := bodyMap(v)
	if body == nil {
		return nil, fmt.Errorf("expected a string or a block")
	}
	return algFromBody(body, "require")
}

var algGroupKeys = []string{"all", "every", "any", "some", "none", "nor", "nand", "one", "xor", "majority",
	"atleast", "atmost", "exactly", "bounded", "implies", "iff"}

func algFromBody(body map[string]any, where string) (Alg, error) {
	var kids []Alg
	for _, name := range strs(body, "rules") {
		kids = append(kids, &algLeaf{Name: name})
	}
	for _, key := range algGroupKeys {
		for _, b := range nested(body, key) {
			if b.ID == "" {
				return nil, fmt.Errorf("every %s group needs a name; write %s \"some-name\" { ... }", key, key)
			}
			g, err := algFromGroup(key, b)
			if err != nil {
				return nil, err
			}
			kids = append(kids, g)
		}
	}
	for k := range body {
		known := k == "rules"
		for _, g := range algGroupKeys {
			known = known || k == g
		}
		if !known {
			return nil, fmt.Errorf("unknown key %q in %s (expected rules or one of %s)", k, where, strings.Join(algGroupKeys, ", "))
		}
	}
	switch len(kids) {
	case 0:
		return nil, fmt.Errorf("%s needs rules or a group", where)
	case 1:
		return kids[0], nil
	}
	return &algAnd{Kids: kids}, nil
}

func algFromGroup(kind string, b typedBlock) (Alg, error) {
	if kind == "implies" {
		return algImplies(b)
	}
	inner := map[string]any{}
	for k, v := range b.Body {
		if k == "count" || k == "min" || k == "max" {
			continue
		}
		inner[k] = v
	}
	// validate the body (unknown keys, nested groups, empty groups)...
	if _, err := algFromBody(inner, kind+" "+b.ID); err != nil {
		return nil, err
	}
	// ...then take its children directly, so a group's own rule is applied to
	// them rather than to a pre-combined conjunction
	kids := algChildren(inner)
	canon, ok := groupAliases[kind]
	if !ok {
		return nil, fmt.Errorf("unknown group %q", kind)
	}
	return buildAlgGroup(canon, integer(b.Body, "count", integer(b.Body, "min", -1)), integer(b.Body, "max", -1), kids, kind+" "+b.ID)
}

// algChildren lists the rules and nested groups of a body, in a stable order.
func algChildren(body map[string]any) []Alg {
	var kids []Alg
	for _, name := range strs(body, "rules") {
		kids = append(kids, &algLeaf{Name: name})
	}
	for _, key := range algGroupKeys {
		for _, b := range nested(body, key) {
			if g, err := algFromGroup(key, b); err == nil {
				kids = append(kids, g)
			}
		}
	}
	return kids
}

// algImplies builds implies { premise { ... } conclusion { ... } }.
func algImplies(b typedBlock) (Alg, error) {
	part := func(key string) (Alg, error) {
		blocks := nested(b.Body, key)
		if len(blocks) != 1 {
			return nil, fmt.Errorf("implies %q needs exactly one `%s` block", b.ID, key)
		}
		return algFromBody(blocks[0].Body, "implies "+b.ID+" "+key)
	}
	p, err := part("premise")
	if err != nil {
		return nil, err
	}
	c, err := part("conclusion")
	if err != nil {
		return nil, err
	}
	return &algOr{[]Alg{&algNot{p}, c}}, nil
}
