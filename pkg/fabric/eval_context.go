package fabric

import (
	"fmt"
	"strings"
	"time"
)

// ---- temporal --------------------------------------------------------------

type temporalEval struct {
	days       []string
	start, end string
	tz         string
	fromFact   string
	key        string
	notBefore  string
	notAfter   string
	since      string
	maxElapsed time.Duration
}

func compileTemporal(r *Rule) (Compiled, error) {
	e := &temporalEval{
		days: lowerAll(r.Strs("days")), start: r.Str("start"), end: r.Str("end"), tz: r.Str("tz"),
		fromFact: r.Str("from_fact"), key: r.Str("key"),
		notBefore: r.Str("not_before"), notAfter: r.Str("not_after"),
		since: r.Str("since"), maxElapsed: r.Dur("max_elapsed"),
	}
	if (e.start == "") != (e.end == "") {
		return nil, fmt.Errorf("temporal: start and end go together")
	}
	if e.start == "" && e.fromFact == "" && e.notBefore == "" && e.notAfter == "" && e.since == "" && len(e.days) == 0 {
		return nil, fmt.Errorf("temporal rule needs a window (days/start/end), from_fact, not_before/not_after, or since/max_elapsed")
	}
	for _, c := range []string{e.start, e.end} {
		if c != "" {
			if _, err := parseClock(c); err != nil {
				return nil, err
			}
		}
	}
	if e.since != "" && e.maxElapsed <= 0 {
		return nil, fmt.Errorf("temporal: since needs max_elapsed")
	}
	return e, nil
}

func lowerAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
		if len(out[i]) > 3 {
			out[i] = out[i][:3]
		}
	}
	return out
}

func (e *temporalEval) Eval(s *Session, r *Rule) EvalResult {
	days, start, end, tz := e.days, e.start, e.end, e.tz
	var facts []FactRef
	if e.fromFact != "" {
		key := e.key
		if key == "" {
			key = "subject.id"
		}
		k, ok := s.ValueString(key)
		if !ok {
			return EvalResult{Status: StUnknown, Detail: "cannot resolve key " + key}
		}
		res, err := s.Fetch(e.fromFact, k)
		if err != nil {
			return EvalResult{Status: StUnknown, Detail: err.Error()}
		}
		if st, why := s.usable(r, res, e.fromFact); st != StPass {
			return EvalResult{Status: st, Detail: why, Hint: "needs a current " + e.fromFact + " fact"}
		}
		facts = append(facts, refOf(res))
		m, _ := res.Fact.Value.(map[string]any)
		if m == nil {
			return EvalResult{Status: StUnknown, Detail: e.fromFact + " is not a shift object", Facts: facts}
		}
		days, start, end, tz = lowerAll(strs(m, "days")), str(m, "start"), str(m, "end"), str(m, "tz")
	}
	loc := time.UTC
	if tz != "" {
		l, err := time.LoadLocation(tz)
		if err != nil {
			return EvalResult{Status: StUnknown, Detail: "unknown time zone " + tz, Facts: facts}
		}
		loc = l
	}
	now := s.now.In(loc)
	var notes []string
	if len(days) > 0 {
		wd := weekdays[now.Weekday()]
		ok := false
		for _, d := range days {
			if d == wd {
				ok = true
			}
		}
		if !ok {
			return EvalResult{Status: StFail, Facts: facts, Detail: fmt.Sprintf("%s is outside days %s", wd, quoteList(days)),
				Hint: "only valid on " + strings.Join(days, ", ")}
		}
	}
	if start != "" {
		a, err1 := parseClock(start)
		b, err2 := parseClock(end)
		if err1 != nil || err2 != nil {
			return EvalResult{Status: StUnknown, Detail: "invalid shift window", Facts: facts}
		}
		m := now.Hour()*60 + now.Minute()
		in := (a <= b && m >= a && m < b) || (a > b && (m >= a || m < b)) // a > b wraps midnight
		if !in {
			return EvalResult{Status: StFail, Facts: facts,
				Detail: fmt.Sprintf("%s is outside %s-%s", now.Format("15:04"), start, end),
				Hint:   fmt.Sprintf("only valid between %s and %s", start, end)}
		}
		notes = append(notes, fmt.Sprintf("%s within %s-%s", now.Format("15:04"), start, end))
	}
	for _, c := range []struct {
		expr   string
		before bool
	}{{e.notBefore, true}, {e.notAfter, false}} {
		if c.expr == "" {
			continue
		}
		v, ok := s.Value(c.expr)
		if !ok {
			return EvalResult{Status: StUnknown, Detail: "cannot resolve " + c.expr, Facts: facts}
		}
		t, ok := asTime(v)
		if !ok {
			return EvalResult{Status: StUnknown, Detail: c.expr + " is not a time", Facts: facts}
		}
		if c.before && s.now.Before(t) {
			return EvalResult{Status: StFail, Facts: facts, Detail: "not before " + t.Format(time.RFC3339), Hint: "not valid until " + t.Format(time.RFC3339)}
		}
		if !c.before && !s.now.Before(t) {
			return EvalResult{Status: StFail, Facts: facts, Detail: "expired at " + t.Format(time.RFC3339), Hint: "expired at " + t.Format(time.RFC3339)}
		}
	}
	if e.since != "" {
		v, ok := s.Value(e.since)
		if !ok {
			return EvalResult{Status: StUnknown, Detail: "cannot resolve " + e.since, Facts: facts}
		}
		t, ok := asTime(v)
		if !ok {
			return EvalResult{Status: StUnknown, Detail: e.since + " is not a time", Facts: facts}
		}
		if el := s.now.Sub(t); el > e.maxElapsed {
			return EvalResult{Status: StFail, Facts: facts,
				Detail: fmt.Sprintf("%s elapsed since %s, limit %s", el.Round(time.Second), e.since, e.maxElapsed),
				Hint:   "needs a fresh " + e.since}
		}
	}
	if len(notes) == 0 {
		notes = append(notes, "within allowed time")
	}
	return EvalResult{Status: StPass, Detail: strings.Join(notes, "; "), Facts: facts, Entities: []string{s.req.Subject.ID}}
}

func (e *temporalEval) Residual(s *Session, r *Rule) (Status, Pred) { return e.Eval(s, r).Status, nil }

// ---- signal ----------------------------------------------------------------

type band struct {
	id     string
	below  float64
	status Status
	obl    []string
	hint   string
}

type signalEval struct {
	path       string
	key        string
	bands      []band
	elseStatus Status
}

func compileSignal(r *Rule) (Compiled, error) {
	e := &signalEval{path: r.Str("path"), key: r.Str("key"), elseStatus: StFail}
	if e.path == "" {
		return nil, fmt.Errorf("signal rule needs `path`")
	}
	if e.key == "" {
		e.key = strings.SplitN(e.path, ".", 2)[0] + ".id"
	}
	if st := r.Str("else"); st != "" {
		s, ok := ParseStatus(st)
		if !ok {
			return nil, fmt.Errorf("signal: unknown else status %q", st)
		}
		e.elseStatus = s
	}
	for _, b := range r.Blocks("band") {
		st, ok := ParseStatus(str(b.Body, "status"))
		if !ok {
			return nil, fmt.Errorf("signal band %q: unknown status %q", b.ID, str(b.Body, "status"))
		}
		if _, has := b.Body["below"]; !has {
			return nil, fmt.Errorf("signal band %q needs `below`", b.ID)
		}
		e.bands = append(e.bands, band{
			id: b.ID, below: num(b.Body, "below", 0), status: st,
			obl: strs(b.Body, "obligations"), hint: str(b.Body, "hint"),
		})
	}
	if len(e.bands) == 0 {
		return nil, fmt.Errorf("signal rule needs at least one band")
	}
	return e, nil
}

func (e *signalEval) Eval(s *Session, r *Rule) EvalResult {
	key, ok := s.ValueString(e.key)
	if !ok {
		return EvalResult{Status: StUnknown, Detail: "cannot resolve key " + e.key, Hint: "needs " + e.path}
	}
	res, err := s.Fetch(e.path, key)
	if err != nil {
		return EvalResult{Status: StUnknown, Detail: err.Error()}
	}
	if st, why := s.usable(r, res, e.path); st != StPass {
		return EvalResult{Status: st, Detail: why, Hint: "needs a fresh " + e.path + " signal"}
	}
	f := refOf(res)
	val := res.Fact.Value
	if m, ok := val.(map[string]any); ok {
		val = m["value"]
	}
	x, ok := asFloat(val)
	if !ok {
		return EvalResult{Status: StUnknown, Detail: e.path + " is not numeric", Facts: []FactRef{f}}
	}
	out := EvalResult{Facts: []FactRef{f}, Entities: []string{key}}
	for _, b := range e.bands {
		if x < b.below {
			out.Status = b.status
			out.Obligations = b.obl
			out.Detail = fmt.Sprintf("%s=%.2f < %.2f (band %s)", e.path, x, b.below, b.id)
			out.Hint = b.hint
			if b.status < StPass && out.Hint == "" {
				out.Hint = fmt.Sprintf("%s must drop below %.2f", e.path, e.passBelow())
			}
			return out
		}
	}
	out.Status = e.elseStatus
	out.Detail = fmt.Sprintf("%s=%.2f is above every band", e.path, x)
	out.Hint = fmt.Sprintf("%s must drop below %.2f", e.path, e.passBelow())
	return out
}

func (e *signalEval) passBelow() float64 {
	for _, b := range e.bands {
		if b.status == StPass {
			return b.below
		}
	}
	return e.bands[0].below
}

func (e *signalEval) Residual(s *Session, r *Rule) (Status, Pred) { return e.Eval(s, r).Status, nil }

// ---- counter ---------------------------------------------------------------

type counterEval struct {
	name   string
	key    string
	window time.Duration
	limit  int
	record bool
}

func compileCounter(r *Rule) (Compiled, error) {
	e := &counterEval{name: r.Str("name"), key: r.Str("key"), window: r.Dur("window"), limit: r.Int("limit", 0), record: r.Bool("record", true)}
	if e.name == "" {
		e.name = r.Name
	}
	if e.key == "" {
		e.key = "subject.id"
	}
	if e.window <= 0 || e.limit <= 0 {
		return nil, fmt.Errorf("counter rule needs a positive window and limit")
	}
	return e, nil
}

func (e *counterEval) Eval(s *Session, r *Rule) EvalResult {
	key, ok := s.ValueString(e.key)
	if !ok {
		return EvalResult{Status: StUnknown, Detail: "cannot resolve key " + e.key}
	}
	n := s.store.CountSince(e.name, key, s.now.Add(-e.window))
	if n >= e.limit {
		return EvalResult{Status: StFail, Detail: fmt.Sprintf("%d of %d used in %s", n, e.limit, e.window),
			Hint: fmt.Sprintf("quota of %d per %s is used up", e.limit, e.window)}
	}
	return EvalResult{Status: StPass, Detail: fmt.Sprintf("%d of %d used in %s", n, e.limit, e.window), Entities: []string{key}}
}

func (e *counterEval) Residual(s *Session, r *Rule) (Status, Pred) { return e.Eval(s, r).Status, nil }

// Commit records one hit once the decision is enforced.
func (e *counterEval) Commit(s *Session, r *Rule) {
	if !e.record {
		return
	}
	if key, ok := s.ValueString(e.key); ok {
		s.store.RecordCount(e.name, key, s.now)
	}
}

// ---- consent ---------------------------------------------------------------

type consentEval struct {
	path    string
	subject string
	purpose string
}

func compileConsent(r *Rule) (Compiled, error) {
	e := &consentEval{path: r.Str("path"), subject: r.Str("subject"), purpose: r.Str("purpose")}
	if e.path == "" {
		e.path = "consent"
	}
	if e.subject == "" {
		e.subject = "resource.patient"
	}
	if e.purpose == "" {
		e.purpose = "env.purpose"
	}
	return e, nil
}

// consentCovers reports whether a consent fact value permits a purpose now.
func consentCovers(v any, purpose string, now time.Time) (bool, string) {
	m, ok := v.(map[string]any)
	if !ok {
		return false, "malformed consent record"
	}
	if boolean(m, "revoked", false) {
		return false, "consent revoked"
	}
	if exp := timeOf(m, "expires"); !exp.IsZero() && !now.Before(exp) {
		return false, "consent expired " + exp.Format(time.RFC3339)
	}
	for _, p := range strs(m, "purposes") {
		if p == purpose || p == "*" {
			return true, "permits " + purpose
		}
	}
	return false, fmt.Sprintf("consent does not cover purpose %q", purpose)
}

func (e *consentEval) Eval(s *Session, r *Rule) EvalResult {
	subj, ok1 := s.ValueString(e.subject)
	purpose, ok2 := s.ValueString(e.purpose)
	if !ok1 || !ok2 {
		return EvalResult{Status: StUnknown, Detail: fmt.Sprintf("cannot resolve %s / %s", e.subject, e.purpose)}
	}
	res, err := s.Fetch(e.path, subj)
	if err != nil {
		return EvalResult{Status: StUnknown, Detail: err.Error()}
	}
	if !res.Found {
		return EvalResult{Status: StFail, Detail: "no consent on record for " + subj,
			Hint: fmt.Sprintf("%s must grant consent for purpose %q", subj, purpose)}
	}
	if st, why := s.usable(r, res, e.path); st != StPass {
		return EvalResult{Status: st, Detail: why}
	}
	f := refOf(res)
	ok, why := consentCovers(res.Fact.Value, purpose, s.now)
	if !ok {
		return EvalResult{Status: StFail, Detail: why, Facts: []FactRef{f},
			Hint: fmt.Sprintf("%s must grant consent for purpose %q", subj, purpose)}
	}
	return EvalResult{Status: StPass, Detail: "consent " + why, Facts: []FactRef{f}, Entities: []string{subj}}
}

// Residual is "subject field IN (everyone whose consent covers the purpose)".
func (e *consentEval) Residual(s *Session, r *Rule) (Status, Pred) {
	if !isResourceField(e.subject) {
		return e.Eval(s, r).Status, nil
	}
	purpose, ok := s.ValueString(e.purpose)
	if !ok {
		return StUnknown, nil
	}
	var vals []any
	for _, f := range s.store.FactsByPath(e.path) {
		if ok, _ := consentCovers(f.Value, purpose, s.now); ok {
			vals = append(vals, f.Key)
			s.Touch(f.Key)
		}
	}
	return StPass, PIn{Field: e.subject, Values: vals}
}

// ---- approval --------------------------------------------------------------

type approvalEval struct {
	quorum   int
	roles    []string
	ttl      time.Duration
	distinct bool
	// invoke is an expression that is true when the subject has explicitly
	// invoked the approval path (for example env.break_glass). Without it, or
	// when it is false, a request with no approvals at all simply fails: the
	// approval path is only "pending" once someone has asked for it.
	invoke string
}

func compileApproval(r *Rule) (Compiled, error) {
	e := &approvalEval{quorum: r.Int("quorum", 1), roles: r.Strs("roles"), ttl: r.Dur("ttl"), distinct: r.Bool("distinct", true), invoke: r.Str("invoke")}
	if e.quorum < 1 {
		return nil, fmt.Errorf("approval quorum must be at least 1")
	}
	return e, nil
}

func (e *approvalEval) Eval(s *Session, r *Rule) EvalResult {
	key := s.req.Resource.Key()
	approvers := map[string]bool{}
	count := 0
	for _, a := range s.store.Approvals() {
		if a.Revoked || a.Requester != s.req.Subject.ID || a.Approver == s.req.Subject.ID {
			continue
		}
		if !glob(orStar(a.Action), s.req.Action) || !glob(a.Resource, key) {
			continue
		}
		exp := a.Expires
		if exp.IsZero() && e.ttl > 0 && !a.GrantedAt.IsZero() {
			exp = a.GrantedAt.Add(e.ttl)
		}
		if !exp.IsZero() && !s.now.Before(exp) {
			continue
		}
		if len(e.roles) > 0 {
			ok := false
			for _, role := range e.roles {
				if role == a.Role {
					ok = true
				}
			}
			if !ok {
				continue
			}
		}
		if e.distinct {
			if approvers[a.Approver] {
				continue
			}
			approvers[a.Approver] = true
		}
		count++
	}
	detail := fmt.Sprintf("approvals %d of %d", count, e.quorum)
	if len(e.roles) > 0 {
		detail += " from roles " + quoteList(e.roles)
	}
	if count >= e.quorum {
		return EvalResult{Status: StPass, Detail: detail, Entities: []string{s.req.Subject.ID, key}}
	}
	hint := fmt.Sprintf("needs %d more approval(s)%s", e.quorum-count, rolesSuffix(e.roles))
	invoked := false
	if e.invoke != "" {
		if v, ok := s.Value(e.invoke); ok {
			invoked, _ = v.(bool)
		}
	}
	if count == 0 && !invoked {
		return EvalResult{Status: StFail, Detail: detail + ", none requested", Hint: hint}
	}
	return EvalResult{
		Status: StPending, Detail: detail, Hint: hint,
		Entities: []string{s.req.Subject.ID, key},
	}
}

func rolesSuffix(roles []string) string {
	if len(roles) == 0 {
		return ""
	}
	return " from roles " + quoteList(roles)
}

func (e *approvalEval) Residual(s *Session, r *Rule) (Status, Pred) { return e.Eval(s, r).Status, nil }
