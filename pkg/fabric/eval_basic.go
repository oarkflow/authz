package fabric

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

func builtinEvaluators() []Evaluator {
	return []Evaluator{
		EvaluatorFunc{"rbac", compileRBAC},
		EvaluatorFunc{"condition", compileCondRule},
		EvaluatorFunc{"expr", compileExprRule},
		EvaluatorFunc{"abac", compileExprRule},
		EvaluatorFunc{"match", compileMatch},
		EvaluatorFunc{"compare", compileMatch},
		EvaluatorFunc{"acl", compileACL},
		EvaluatorFunc{"graph", compileGraph},
		EvaluatorFunc{"temporal", compileTemporal},
		EvaluatorFunc{"signal", compileSignal},
		EvaluatorFunc{"counter", compileCounter},
		EvaluatorFunc{"consent", compileConsent},
		EvaluatorFunc{"approval", compileApproval},
		EvaluatorFunc{"plugin", compilePluginRule},
	}
}

func subjectRoles(s *Session) []string {
	v, _ := lookupPath(s.base, "subject.roles")
	return asStrings(v)
}

// ---- rbac ------------------------------------------------------------------

type rbacEval struct {
	any, all []string
	perm     bool
}

func compileRBAC(r *Rule) (Compiled, error) {
	e := &rbacEval{any: r.Strs("any"), all: r.Strs("all"), perm: r.Bool("permission", false)}
	if len(e.any) == 0 && len(e.all) == 0 && !e.perm {
		return nil, fmt.Errorf("rbac rule needs one of: any, all, permission")
	}
	return e, nil
}

func (e *rbacEval) Eval(s *Session, r *Rule) EvalResult {
	have := s.eng.expandRoles(subjectRoles(s))
	res := EvalResult{Status: StPass, Entities: []string{s.req.Subject.ID}}
	var notes []string
	if len(e.any) > 0 {
		hit := ""
		for _, want := range e.any {
			if have[want] {
				hit = want
				break
			}
		}
		if hit == "" {
			return EvalResult{Status: StFail, Detail: fmt.Sprintf("holds none of roles %s", quoteList(e.any)),
				Hint: fmt.Sprintf("needs one of roles %s", quoteList(e.any))}
		}
		notes = append(notes, "has role "+hit)
	}
	if len(e.all) > 0 {
		for _, want := range e.all {
			if !have[want] {
				return EvalResult{Status: StFail, Detail: "missing role " + want, Hint: "needs role " + want}
			}
		}
		notes = append(notes, "has all of "+quoteList(e.all))
	}
	if e.perm {
		want := s.req.Action + ":" + s.req.Resource.Type
		ok := false
		for role := range have {
			if def := s.eng.roles[role]; def != nil {
				for _, p := range def.Permits {
					if glob(p, want) {
						ok = true
					}
				}
			}
		}
		if !ok {
			return EvalResult{Status: StFail, Detail: "no role permits " + want, Hint: "needs a role that permits " + want}
		}
		notes = append(notes, "role permits "+want)
	}
	res.Detail = strings.Join(notes, "; ")
	return res
}

func (e *rbacEval) Residual(s *Session, r *Rule) (Status, Pred) { return e.Eval(s, r).Status, nil }

// ---- match -----------------------------------------------------------------

type matchEval struct{ left, op, right string }

func compileMatch(r *Rule) (Compiled, error) {
	e := &matchEval{left: r.Str("left"), op: strings.ToLower(r.Str("op")), right: r.Str("right")}
	if e.op == "" {
		e.op = "eq"
	}
	switch e.op {
	case "eq", "ne", "lt", "le", "gt", "ge", "in", "contains":
	default:
		return nil, fmt.Errorf("match: unknown op %q", e.op)
	}
	if e.left == "" || e.right == "" {
		return nil, fmt.Errorf("match rule needs left and right")
	}
	return e, nil
}

func (e *matchEval) val(s *Session, expr string) (any, bool) {
	if v, ok := s.Value(expr); ok {
		return v, true
	}
	if !strings.ContainsAny(expr, ".") {
		return expr, true // bare word: a literal
	}
	return nil, false
}

func compareValues(op string, a, b any) (bool, error) {
	switch op {
	case "in":
		for _, item := range asList(b) {
			if fmt.Sprint(item) == fmt.Sprint(a) {
				return true, nil
			}
		}
		return false, nil
	case "contains":
		return compareValues("in", b, a)
	}
	af, aok := asFloat(a)
	bf, bok := asFloat(b)
	if _, isStr := a.(string); isStr {
		aok = false
	}
	if _, isStr := b.(string); isStr {
		bok = false
	}
	if aok && bok {
		switch op {
		case "eq":
			return af == bf, nil
		case "ne":
			return af != bf, nil
		case "lt":
			return af < bf, nil
		case "le":
			return af <= bf, nil
		case "gt":
			return af > bf, nil
		case "ge":
			return af >= bf, nil
		}
	}
	as, bs := fmt.Sprint(a), fmt.Sprint(b)
	switch op {
	case "eq":
		return as == bs, nil
	case "ne":
		return as != bs, nil
	case "lt":
		return as < bs, nil
	case "le":
		return as <= bs, nil
	case "gt":
		return as > bs, nil
	case "ge":
		return as >= bs, nil
	}
	return false, fmt.Errorf("unsupported op %q", op)
}

func (e *matchEval) Eval(s *Session, r *Rule) EvalResult {
	l, lok := e.val(s, e.left)
	rv, rok := e.val(s, e.right)
	if !lok || !rok {
		return EvalResult{Status: StUnknown, Detail: fmt.Sprintf("cannot resolve %s %s %s", e.left, e.op, e.right)}
	}
	ok, err := compareValues(e.op, l, rv)
	if err != nil {
		return EvalResult{Status: StUnknown, Detail: err.Error()}
	}
	text := fmt.Sprintf("%s %s %s", e.left, e.op, e.right)
	if ok {
		return EvalResult{Status: StPass, Detail: text, Entities: []string{s.req.Subject.ID}}
	}
	return EvalResult{Status: StFail, Detail: fmt.Sprintf("%v %s %v is false", l, e.op, rv), Hint: "requires " + text}
}

func isResourceField(expr string) bool {
	return strings.HasPrefix(expr, "resource.") && expr != "resource.type"
}

func (e *matchEval) Residual(s *Session, r *Rule) (Status, Pred) {
	lres, rres := isResourceField(e.left), isResourceField(e.right)
	switch {
	case lres && !rres:
		v, ok := e.val(s, e.right)
		if !ok {
			return StUnknown, nil
		}
		if e.op == "in" {
			return StPass, PIn{Field: e.left, Values: asList(v)}
		}
		return StPass, PCmp{Field: e.left, Op: e.op, Value: v}
	case rres && !lres && (e.op == "eq" || e.op == "ne"):
		v, ok := e.val(s, e.left)
		if !ok {
			return StUnknown, nil
		}
		return StPass, PCmp{Field: e.right, Op: e.op, Value: v}
	case rres && !lres && e.op == "contains":
		v, ok := e.val(s, e.left)
		if !ok {
			return StUnknown, nil
		}
		return StPass, PIn{Field: e.right, Values: asList(v)}
	case lres && rres:
		return StPass, POpaque{Rule: r.Name, Expr: fmt.Sprintf("%s %s %s", e.left, e.op, e.right)}
	}
	return e.Eval(s, r).Status, nil
}

// ---- acl -------------------------------------------------------------------

type aclEval struct{}

func compileACL(r *Rule) (Compiled, error) { return aclEval{}, nil }

func aclMatchesSubject(s *Session, e ACLEntry, have map[string]bool) bool {
	switch {
	case e.Subject == "*" || e.Subject == s.req.Subject.ID:
		return true
	case strings.HasPrefix(e.Subject, "role:"):
		return have[strings.TrimPrefix(e.Subject, "role:")]
	}
	return false
}

func (aclEval) Eval(s *Session, r *Rule) EvalResult {
	have := s.eng.expandRoles(subjectRoles(s))
	key := s.req.Resource.Key()
	var allow *ACLEntry
	for _, e := range s.store.ACLs() {
		e := e
		if !e.Expires.IsZero() && !s.now.Before(e.Expires) {
			continue
		}
		if !aclMatchesSubject(s, e, have) || !glob(orStar(e.Action), s.req.Action) || !glob(e.Resource, key) {
			continue
		}
		if e.Deny {
			return EvalResult{Status: StFail, Detail: "denied by acl " + e.ID, Hint: "acl " + e.ID + " explicitly denies this"}
		}
		if allow == nil {
			allow = &e
		}
	}
	if allow == nil {
		return EvalResult{Status: StFail, Detail: "no acl entry grants " + s.req.Action + " on " + key,
			Hint: "needs an acl grant for " + s.req.Action + " on " + key}
	}
	return EvalResult{Status: StPass, Detail: "granted by acl " + allow.ID, Entities: []string{s.req.Subject.ID, key}}
}

func orStar(s string) string {
	if s == "" {
		return "*"
	}
	return s
}

func (aclEval) Residual(s *Session, r *Rule) (Status, Pred) {
	have := s.eng.expandRoles(subjectRoles(s))
	var allows, denies []Pred
	for _, e := range s.store.ACLs() {
		if !e.Expires.IsZero() && !s.now.Before(e.Expires) {
			continue
		}
		if !aclMatchesSubject(s, e, have) || !glob(orStar(e.Action), s.req.Action) {
			continue
		}
		typePat, idPat, _ := strings.Cut(e.Resource, ":")
		if !glob(typePat, s.req.Resource.Type) {
			continue
		}
		var p Pred = PTrue{}
		if idPat != "" && idPat != "*" {
			if strings.ContainsAny(idPat, "*?") {
				p = likeFromGlob("resource.id", idPat)
			} else {
				p = PCmp{Field: "resource.id", Op: "eq", Value: idPat}
			}
		}
		if e.Deny {
			denies = append(denies, p)
		} else {
			allows = append(allows, p)
		}
	}
	if len(allows) == 0 {
		return StFail, nil
	}
	return StPass, pAnd(pOr(allows...), pNot(pOr(denies...)))
}

// ---- helpers shared by evaluators ------------------------------------------

func parseClock(s string) (int, error) {
	t, err := time.Parse("15:04", strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("invalid time of day %q (want HH:MM)", s)
	}
	return t.Hour()*60 + t.Minute(), nil
}

func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
