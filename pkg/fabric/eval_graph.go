package fabric

import (
	"fmt"
	"sort"
	"strings"

	"github.com/oarkflow/bcl"
)

func checkExpr(expr string) error {
	_, err := bcl.CompileExpression(expr)
	return err
}

// relStep is one step of a relationship path pattern.
type relStep struct {
	rel     string
	star    bool // zero or more
	opt     bool // zero or one
	inverse bool // walk the edge backwards
}

// parsePattern parses a path pattern such as "member_of* treats" or
// "owner_of/^contains+". Steps are separated by spaces or '/'; a trailing
// '*', '+' or '?' repeats the step; a leading '^' walks the edge backwards.
func parsePattern(p string) ([]relStep, error) {
	fields := strings.FieldsFunc(p, func(r rune) bool { return r == ' ' || r == '/' || r == '\t' })
	if len(fields) == 0 {
		return nil, fmt.Errorf("empty path pattern")
	}
	var steps []relStep
	for _, f := range fields {
		st := relStep{}
		if strings.HasPrefix(f, "^") {
			st.inverse = true
			f = f[1:]
		}
		plus := false
		switch {
		case strings.HasSuffix(f, "*"):
			st.star = true
			f = f[:len(f)-1]
		case strings.HasSuffix(f, "+"):
			plus = true
			f = f[:len(f)-1]
		case strings.HasSuffix(f, "?"):
			st.opt = true
			f = f[:len(f)-1]
		}
		if f == "" {
			return nil, fmt.Errorf("empty relation in pattern %q", p)
		}
		st.rel = f
		if plus { // x+ == x x*
			steps = append(steps, relStep{rel: f, inverse: st.inverse})
			st.star = true
		}
		steps = append(steps, st)
	}
	return steps, nil
}

type graphIndex struct {
	out map[string][]Edge
	in  map[string][]Edge
}

func newGraphIndex(edges []Edge) *graphIndex {
	g := &graphIndex{out: map[string][]Edge{}, in: map[string][]Edge{}}
	for _, e := range edges {
		g.out[e.From] = append(g.out[e.From], e)
		g.in[e.To] = append(g.in[e.To], e)
	}
	return g
}

type hop struct {
	from, rel, to string
	inverse       bool
}

type gstate struct {
	node string
	pos  int
}

type gparent struct {
	prev gstate
	h    hop
	root bool
}

// closure lists the pattern positions reachable from pos by skipping optional
// and starred steps.
func closure(steps []relStep, pos int) []int {
	out := []int{pos}
	for pos < len(steps) && (steps[pos].star || steps[pos].opt) {
		pos++
		out = append(out, pos)
	}
	return out
}

// walk runs a breadth-first search over the relationship graph from `from`,
// following the pattern, up to maxHops edges. accept is called for every node
// at which the whole pattern has been matched; returning true stops the search
// and walk returns the path to that node.
func (g *graphIndex) walk(steps []relStep, from string, maxHops int, accept func(node string) bool) ([]hop, bool) {
	start := gstate{from, 0}
	parents := map[gstate]gparent{start: {root: true}}
	depth := map[gstate]int{start: 0}
	queue := []gstate{start}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		cl := closure(steps, cur.pos)
		for _, j := range cl {
			if j == len(steps) && accept(cur.node) {
				return rebuild(parents, cur), true
			}
		}
		if depth[cur] >= maxHops {
			continue
		}
		for _, j := range cl {
			if j >= len(steps) {
				continue
			}
			st := steps[j]
			edges := g.out[cur.node]
			if st.inverse {
				edges = g.in[cur.node]
			}
			for _, e := range edges {
				if e.Rel != st.rel {
					continue
				}
				next := e.To
				if st.inverse {
					next = e.From
				}
				np := j + 1
				if st.star {
					np = j
				}
				ns := gstate{next, np}
				if _, seen := parents[ns]; seen {
					continue
				}
				parents[ns] = gparent{prev: cur, h: hop{e.From, e.Rel, e.To, st.inverse}}
				depth[ns] = depth[cur] + 1
				queue = append(queue, ns)
			}
		}
	}
	return nil, false
}

func rebuild(parents map[gstate]gparent, at gstate) []hop {
	var rev []hop
	for {
		p := parents[at]
		if p.root {
			break
		}
		rev = append(rev, p.h)
		at = p.prev
	}
	out := make([]hop, len(rev))
	for i := range rev {
		out[len(rev)-1-i] = rev[i]
	}
	return out
}

func formatPath(from string, hops []hop) string {
	if len(hops) == 0 {
		return from
	}
	var b strings.Builder
	b.WriteString(from)
	cur := from
	for _, h := range hops {
		next := h.to
		if h.inverse {
			next = h.from
		}
		fmt.Fprintf(&b, " -%s-> %s", h.rel, next)
		cur = next
	}
	_ = cur
	return b.String()
}

// reachable returns every node at which the pattern matches, searching from
// `from`.
func (g *graphIndex) reachable(steps []relStep, from string, maxHops int) []string {
	set := map[string]bool{}
	g.walk(steps, from, maxHops, func(node string) bool {
		set[node] = true
		return false
	})
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ---- graph evaluator -------------------------------------------------------

type graphEval struct {
	from, to string
	pattern  string
	steps    []relStep
	maxHops  int
}

func compileGraph(r *Rule) (Compiled, error) {
	e := &graphEval{from: r.Str("from"), to: r.Str("to"), pattern: r.Str("path"), maxHops: r.Int("max_hops", 4)}
	if e.from == "" {
		e.from = "subject.id"
	}
	if e.to == "" {
		e.to = "resource.id"
	}
	steps, err := parsePattern(e.pattern)
	if err != nil {
		return nil, err
	}
	e.steps = steps
	return e, nil
}

func (s *Session) graphIdx() *graphIndex {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.graph == nil {
		s.graph = newGraphIndex(s.store.Edges(s.now))
	}
	return s.graph
}

func (e *graphEval) Eval(s *Session, r *Rule) EvalResult {
	from, ok1 := s.ValueString(e.from)
	to, ok2 := s.ValueString(e.to)
	if !ok1 || !ok2 {
		return EvalResult{Status: StUnknown, Detail: fmt.Sprintf("cannot resolve %s -> %s", e.from, e.to)}
	}
	hops, found := s.graphIdx().walk(e.steps, from, e.maxHops, func(n string) bool { return n == to })
	if !found {
		return EvalResult{
			Status: StFail,
			Detail: fmt.Sprintf("no path %q from %s to %s within %d hops", e.pattern, from, to, e.maxHops),
			Hint:   fmt.Sprintf("needs relationship path %q from %s to %s", e.pattern, from, to),
		}
	}
	entities := []string{from, to}
	for _, h := range hops {
		entities = append(entities, h.from, h.to)
	}
	return EvalResult{Status: StPass, Detail: formatPath(from, hops), Entities: dedupe(entities)}
}

// Residual turns a path rule into "target IN (everything reachable)" when the
// target is a resource field.
func (e *graphEval) Residual(s *Session, r *Rule) (Status, Pred) {
	if !isResourceField(e.to) {
		return e.Eval(s, r).Status, nil
	}
	from, ok := s.ValueString(e.from)
	if !ok {
		return StUnknown, nil
	}
	nodes := s.graphIdx().reachable(e.steps, from, e.maxHops)
	vals := make([]any, len(nodes))
	for i, n := range nodes {
		vals[i] = n
	}
	s.Touch(append([]string{from}, nodes...)...)
	return StPass, PIn{Field: e.to, Values: vals}
}
