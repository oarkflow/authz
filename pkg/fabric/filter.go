package fabric

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

// FilterRequest asks: "for this subject and action, which resources of this
// type are allowed?" Instead of checking rows one by one, the engine partially
// evaluates its policies and returns a predicate for the data layer.
type FilterRequest struct {
	Tenant       string
	Subject      Subject
	Action       string
	ResourceType string
	Env          map[string]any
	Context      map[string]map[string]any
	Time         time.Time
	// Columns maps resource fields to column names for SQL rendering.
	Columns map[string]string
	// Dollar renders $1-style placeholders instead of ? (always on for postgres).
	Dollar bool
	// Dialect picks what can be pushed into SQL: "ansi" (default), "postgres",
	// "mysql" or "sqlite". See the table in docs/FABRIC.md.
	Dialect string
	// AllowRegex pushes `matches` checks down as the dialect's regular
	// expression operator. Engines disagree about regular-expression syntax, so
	// this is opt-in; the pattern is passed through unchanged.
	AllowRegex bool
	// Table is the name (or alias) of the queried table. It is needed when
	// lists are stored in child tables (Collections), because the subqueries
	// that count their elements refer back to it.
	Table string
	// Collections says where list-valued resource fields live when they are
	// stored as rows of a child table instead of an array column. The key is
	// the field path, for example "resource.certs". With a mapping the
	// quantifiers over that list are pushed into SQL in every dialect.
	Collections map[string]Collection
	// IncludeConditional also admits rows that would need a step-up or an
	// approval. By default they are excluded.
	IncludeConditional bool
}

// Collection maps a list-valued resource field to the child table that holds
// its elements, one row per element.
//
//	collection "resource.certs" {
//	  table  "certs"          # one row per element
//	  parent "product_id"     # column that points back at the queried row
//	  key    "id"             # the queried row's column it points at (default id)
//	  columns {               # element field -> column (default: same name)
//	    expires "expires_at"
//	  }
//	}
//
// A list of scalars names the column that holds the value instead
// (value_column). A row with no child rows has an empty list: the SQL cannot
// tell "no list" from "empty list", so quantifiers over it see zero elements.
type Collection struct {
	Table       string
	Parent      string
	Key         string
	Columns     map[string]string
	ValueColumn string

	// JSONColumn stores the list inline instead: a column of the queried table
	// that holds a JSON array (of objects, or of scalars). Table and Parent are
	// then not used. Types says how each element field is read, since JSON has
	// no column types: "text" (default), "number", "bool" or "time" (RFC 3339
	// text, whole seconds in MySQL). ValueType does the same for a list of
	// scalars. Postgres reads json/jsonb, sqlite uses json1, MySQL JSON_TABLE
	// (8.0.14 or later).
	JSONColumn string
	Types      map[string]string
	ValueType  string
}

// FilterResult is a partially evaluated policy.
type FilterResult struct {
	Pred     Pred
	SQL      SQL
	Complete bool // false when some rule could not be reduced: re-check rows with Check
	Policies []string
	Note     string
}

// resid is a rule's partial evaluation.
type resid struct {
	st   Status
	pred Pred
}

type pair struct{ pass, fail Pred }

// Filter partially evaluates the policies for a subject and action and returns
// a predicate over resource fields.
//
// Everything that depends only on the subject, the environment or other facts
// is decided now. What depends on the row (resource attributes, relationship
// targets, per-patient consent) is left as a predicate. A rule that cannot be
// reduced becomes an opaque term, which makes the result incomplete and
// over-approximating: the SQL then returns a superset and the caller must
// re-check those rows with Check.
func (e *Engine) Filter(ctx context.Context, fr *FilterRequest) (*FilterResult, error) {
	if fr == nil || fr.Subject.ID == "" || fr.Action == "" || fr.ResourceType == "" {
		return nil, errors.New("fabric: filter needs a subject id, an action and a resource type")
	}
	req := &Request{
		Tenant: fr.Tenant, Subject: fr.Subject, Action: fr.Action,
		Resource: Resource{Type: fr.ResourceType}, Env: fr.Env, Context: fr.Context, Time: fr.Time,
	}
	dialect, err := normalizeDialect(fr.Dialect)
	if err != nil {
		return nil, err
	}
	sess := e.newSession(ctx, e.store, req)
	sess.dialect, sess.allowRegex = dialect, fr.AllowRegex
	sess.collections = fr.Collections
	res := &FilterResult{}
	var regions, denies []Pred
	for _, p := range e.applicable(req.Tenant, req.Action, req.Resource) {
		res.Policies = append(res.Policies, p.ID)
		region, denyOK := e.policyRegion(sess, p, fr.IncludeConditional)
		regions = append(regions, region)
		denies = append(denies, denyOK)
	}
	if len(regions) == 0 {
		res.Pred = PFalse{}
		res.Note = "no policy applies"
	} else {
		res.Pred = pAnd(pOr(regions...), pAnd(denies...))
	}
	res.Complete = !hasOpaque(res.Pred)
	sql, err := ToSQLWith(res.Pred, SQLOptions{Columns: fr.Columns, Dollar: fr.Dollar, Dialect: dialect, Table: fr.Table, Collections: fr.Collections})
	if err != nil {
		return nil, err
	}
	res.SQL = sql
	if !res.Complete {
		res.Note = "some rules could not be reduced; re-check returned rows with Check"
	}
	return res, nil
}

// policyRegion returns the predicate for rows a policy allows and the
// predicate for rows none of its deny clauses touch ("denyOK").
//
// A deny clause applies when its requirement passes and, fail-closed, when it
// is indeterminate. So a row is clear of a deny clause only if the clause
// definitely fails for it; a NULL column or an unknown fact keeps the row out,
// exactly as Check would deny it.
func (e *Engine) policyRegion(sess *Session, p *Policy, includeConditional bool) (region, denyOK Pred) {
	var mu sync.Mutex
	memo := map[string]resid{}
	residual := func(name string) resid {
		mu.Lock()
		defer mu.Unlock()
		if r, ok := memo[name]; ok {
			return r
		}
		rule := p.ruleIdx[name]
		var r resid
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					r = resid{StUnknown, nil}
				}
			}()
			if rs, ok := rule.impl.(Residualer); ok {
				st, pr := rs.Residual(sess, rule)
				r = resid{st, pr}
			} else {
				r = resid{runRule(sess, rule).Status, nil}
			}
		}()
		memo[name] = r
		return r
	}
	leaf := func(name string) pair {
		if pr, ok := p.ruleIdx[name].impl.(PairResidualer); ok {
			cp := pr.ResidualPair(sess, p.ruleIdx[name])
			return pair{cp.Pass, cp.Fail}
		}
		r := residual(name)
		switch r.st {
		case StPass:
			if r.pred == nil {
				return pair{PTrue{}, PFalse{}}
			}
			return pair{r.pred, pNot(r.pred)}
		case StFail:
			return pair{PFalse{}, PTrue{}}
		case StChallenge, StPending:
			if includeConditional {
				if r.pred == nil {
					return pair{PTrue{}, PFalse{}}
				}
				return pair{r.pred, PFalse{}}
			}
		}
		return pair{PFalse{}, PFalse{}}
	}
	var allows, denyPreds, denyFails []Pred
	prior := Pred(PFalse{})
	var firstApplicable []Pred
	for _, c := range p.Clauses {
		pp := predAlg(c.Require, leaf)
		pr := pp.pass
		if c.Effect == "deny" {
			denyPreds = append(denyPreds, pr)
			denyFails = append(denyFails, pp.fail)
		} else {
			allows = append(allows, pr)
		}
		if p.Combine == FirstApplicable {
			if c.Effect == "allow" {
				firstApplicable = append(firstApplicable, pAnd(pr, pNot(prior)))
			}
			prior = pOr(prior, pr)
		}
	}
	var clear Pred = pNot(pOr(denyPreds...))
	if e.Config().OnIndeterminate != "ignore" {
		clear = pAnd(denyFails...)
	}
	region, denyOK = pAnd(pOr(allows...), clear), clear
	switch p.Combine {
	case FirstApplicable:
		region, denyOK = pOr(firstApplicable...), PTrue{}
	case PermitOverrides:
		region, denyOK = pOr(allows...), PTrue{}
	}
	if p.Applies != nil {
		// The policy takes part only where its condition definitely passes.
		// Where that is unknown it may still deny (fail closed), so rows are
		// clear of it when it definitely does not apply or when its deny
		// clauses are definitely clear.
		vars, _ := sess.Vars(condFields(p.Applies))
		ap := residualCond(p.Applies, &condEnv{s: sess, vars: vars}, false)
		region = pAnd(ap.Pass, region)
		denyOK = pOr(ap.Fail, denyOK)
	}
	return region, denyOK
}

// predAlg reduces a rule algebra expression to a (pass, fail) predicate pair,
// given each rule's pair.
func predAlg(a Alg, leaf func(string) pair) pair {
	switch t := a.(type) {
	case *algLeaf:
		return leaf(t.Name)
	case *algAnd:
		var passes, fails []Pred
		for _, k := range t.Kids {
			r := predAlg(k, leaf)
			passes, fails = append(passes, r.pass), append(fails, r.fail)
		}
		return pair{pAnd(passes...), pOr(fails...)}
	case *algOr:
		var passes, fails []Pred
		for _, k := range t.Kids {
			r := predAlg(k, leaf)
			passes, fails = append(passes, r.pass), append(fails, r.fail)
		}
		return pair{pOr(passes...), pAnd(fails...)}
	case *algNot:
		r := predAlg(t.Kid, leaf)
		return pair{r.fail, r.pass}
	case *algAtLeast:
		var passes []Pred
		for _, k := range t.Kids {
			passes = append(passes, predAlg(k, leaf).pass)
		}
		if len(passes) > 10 {
			return pair{POpaque{Rule: "atleast", Expr: t.String()}, PFalse{}}
		}
		var alts []Pred
		combos(len(passes), t.K, func(idx []int) {
			sel := make([]Pred, len(idx))
			for i, j := range idx {
				sel[i] = passes[j]
			}
			alts = append(alts, pAnd(sel...))
		})
		return pair{pOr(alts...), PFalse{}}
	}
	return pair{PFalse{}, PFalse{}}
}

// combos calls fn for every k-subset of indexes 0..n-1.
func combos(n, k int, fn func([]int)) {
	if k <= 0 {
		fn(nil)
		return
	}
	var rec func(start int, cur []int)
	rec = func(start int, cur []int) {
		if len(cur) == k {
			fn(append([]int(nil), cur...))
			return
		}
		for i := start; i < n; i++ {
			rec(i+1, append(cur, i))
		}
	}
	rec(0, nil)
}

// sortedCandidates is used by callers that print results deterministically.
func sortedCandidates(c []Candidate) []Candidate {
	out := append([]Candidate(nil), c...)
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out
}
