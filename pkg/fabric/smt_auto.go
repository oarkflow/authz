package fabric

import (
	"errors"
	"regexp/syntax"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Finite automata over rune sets: the engine of the string theory. A language
// constraint on a string field (a regular expression, a glob, a prefix, a
// case-insensitive comparison, a bound on its length) becomes a DFA; the
// constraints on one field are intersected and the result is empty (the
// constraints contradict) or has a witness word.

const maxDFAStates = 4000

var errTooBig = errors.New("fabric: automaton too large")

// ---- NFA --------------------------------------------------------------------

type nedge struct {
	set rset
	to  int
}

type nfa struct {
	edges [][]nedge
	eps   [][]int
}

func (n *nfa) state() int {
	n.edges = append(n.edges, nil)
	n.eps = append(n.eps, nil)
	return len(n.edges) - 1
}

func (n *nfa) edge(from int, s rset, to int) {
	if !s.isEmpty() {
		n.edges[from] = append(n.edges[from], nedge{s, to})
	}
}

func (n *nfa) epsilon(from, to int) { n.eps[from] = append(n.eps[from], to) }

// ---- DFA --------------------------------------------------------------------

type dedge struct {
	set rset
	to  int
}

// dfa is complete over its universe: every state's edges partition it.
type dfa struct {
	start int
	acc   []bool
	edges [][]dedge
	univ  rset
}

func (d *dfa) n() int { return len(d.acc) }

// determinize runs the subset construction.
func determinize(n *nfa, start int, accepting map[int]bool, univ rset) (*dfa, error) {
	closure := func(set []int) []int {
		seen := map[int]bool{}
		stack := append([]int(nil), set...)
		for len(stack) > 0 {
			s := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if seen[s] {
				continue
			}
			seen[s] = true
			stack = append(stack, n.eps[s]...)
		}
		out := make([]int, 0, len(seen))
		for s := range seen {
			out = append(out, s)
		}
		sort.Ints(out)
		return out
	}
	key := func(set []int) string {
		var b strings.Builder
		for _, s := range set {
			b.WriteString(string(rune(s + 1)))
			b.WriteByte(',')
		}
		return b.String()
	}
	d := &dfa{univ: univ}
	ids := map[string]int{}
	var sets [][]int
	add := func(set []int) int {
		k := key(set)
		if id, ok := ids[k]; ok {
			return id
		}
		id := len(sets)
		ids[k] = id
		sets = append(sets, set)
		acc := false
		for _, s := range set {
			if accepting[s] {
				acc = true
			}
		}
		d.acc = append(d.acc, acc)
		d.edges = append(d.edges, nil)
		return id
	}
	d.start = add(closure([]int{start}))
	for i := 0; i < len(sets); i++ {
		if len(sets) > maxDFAStates {
			return nil, errTooBig
		}
		cur := sets[i]
		// the cells of the alphabet that no edge here tells apart
		var edges []nedge
		for _, s := range cur {
			for _, e := range n.edges[s] {
				if c := e.set.inter(univ); !c.isEmpty() {
					edges = append(edges, nedge{c, e.to})
				}
			}
		}
		parts := []rset{univ}
		for _, e := range edges {
			var next []rset
			for _, p := range parts {
				if in := p.inter(e.set); !in.isEmpty() {
					next = append(next, in)
				}
				if out := p.minus(e.set); !out.isEmpty() {
					next = append(next, out)
				}
			}
			parts = next
			if len(parts) > 600 {
				return nil, errTooBig
			}
		}
		byTarget := map[int]rset{}
		for _, p := range parts {
			rep := p[0].lo
			var targets []int
			for _, e := range edges {
				if e.set.has(rep) {
					targets = append(targets, e.to)
				}
			}
			t := add(closure(targets))
			byTarget[t] = byTarget[t].union(p)
		}
		ts := make([]int, 0, len(byTarget))
		for t := range byTarget {
			ts = append(ts, t)
		}
		sort.Ints(ts)
		for _, t := range ts {
			d.edges[i] = append(d.edges[i], dedge{byTarget[t], t})
		}
	}
	return d, nil
}

// step finds the edge of a state that takes rune r.
func (d *dfa) step(s int, r rune) int {
	for _, e := range d.edges[s] {
		if e.set.has(r) {
			return e.to
		}
	}
	return -1
}

// accepts runs a word.
func (d *dfa) accepts(w string) bool {
	s := d.start
	for _, r := range w {
		s = d.step(s, r)
		if s < 0 {
			return false
		}
	}
	return d.acc[s]
}

func (d *dfa) complement() *dfa {
	out := &dfa{start: d.start, edges: d.edges, univ: d.univ, acc: make([]bool, len(d.acc))}
	for i, a := range d.acc {
		out.acc[i] = !a
	}
	return out
}

// intersect is the product automaton, restricted to reachable states.
func intersect(a, b *dfa) (*dfa, error) {
	out := &dfa{univ: a.univ}
	ids := map[[2]int]int{}
	var pairs [][2]int
	add := func(p, q int) int {
		k := [2]int{p, q}
		if id, ok := ids[k]; ok {
			return id
		}
		id := len(pairs)
		ids[k] = id
		pairs = append(pairs, k)
		out.acc = append(out.acc, a.acc[p] && b.acc[q])
		out.edges = append(out.edges, nil)
		return id
	}
	out.start = add(a.start, b.start)
	for i := 0; i < len(pairs); i++ {
		if len(pairs) > maxDFAStates {
			return nil, errTooBig
		}
		p, q := pairs[i][0], pairs[i][1]
		byTarget := map[int]rset{}
		for _, ea := range a.edges[p] {
			for _, eb := range b.edges[q] {
				if c := ea.set.inter(eb.set); !c.isEmpty() {
					t := add(ea.to, eb.to)
					byTarget[t] = byTarget[t].union(c)
				}
			}
		}
		ts := make([]int, 0, len(byTarget))
		for t := range byTarget {
			ts = append(ts, t)
		}
		sort.Ints(ts)
		for _, t := range ts {
			out.edges[i] = append(out.edges[i], dedge{byTarget[t], t})
		}
	}
	return out, nil
}

// live returns the states that are reachable from the start and can reach an
// accepting state.
func (d *dfa) live() (reach, coreach []bool) {
	n := d.n()
	reach, coreach = make([]bool, n), make([]bool, n)
	stack := []int{d.start}
	reach[d.start] = true
	for len(stack) > 0 {
		s := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, e := range d.edges[s] {
			if !reach[e.to] {
				reach[e.to] = true
				stack = append(stack, e.to)
			}
		}
	}
	rev := make([][]int, n)
	for s := range d.edges {
		for _, e := range d.edges[s] {
			rev[e.to] = append(rev[e.to], s)
		}
	}
	for s, a := range d.acc {
		if a {
			coreach[s] = true
			stack = append(stack, s)
		}
	}
	for len(stack) > 0 {
		s := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, p := range rev[s] {
			if !coreach[p] {
				coreach[p] = true
				stack = append(stack, p)
			}
		}
	}
	return reach, coreach
}

func (d *dfa) isEmpty() bool {
	reach, coreach := d.live()
	for s := range reach {
		if reach[s] && coreach[s] {
			return false
		}
	}
	return true
}

// words lists up to limit distinct accepted words, shortest first, none
// longer than maxLen runes. It tries two runes per edge, which is enough to
// find distinct words when they exist.
func (d *dfa) words(limit, maxLen int) []string {
	_, coreach := d.live()
	type item struct {
		state int
		word  []rune
	}
	queue := []item{{d.start, nil}}
	var out []string
	seen := map[string]bool{}
	for len(queue) > 0 && len(out) < limit {
		cur := queue[0]
		queue = queue[1:]
		if d.acc[cur.state] {
			w := string(cur.word)
			if !seen[w] {
				seen[w] = true
				out = append(out, w)
			}
		}
		if len(cur.word) >= maxLen || len(queue) > 20000 {
			continue
		}
		for _, e := range d.edges[cur.state] {
			if !coreach[e.to] {
				continue
			}
			r := e.set.pick()
			for k := 0; k < 2; k++ {
				queue = append(queue, item{e.to, append(append([]rune(nil), cur.word...), r)})
				r2, ok := e.set.pick2(r)
				if !ok {
					break
				}
				r = r2
			}
		}
	}
	return out
}

// lengths reports which word lengths up to maxLen the language has, and
// whether it has words of unbounded length.
func (d *dfa) lengths(maxLen int) (ok []bool, unbounded bool) {
	_, coreach := d.live()
	ok = make([]bool, maxLen+1)
	cur := map[int]bool{d.start: true}
	for l := 0; l <= maxLen; l++ {
		for s := range cur {
			if d.acc[s] {
				ok[l] = true
			}
		}
		next := map[int]bool{}
		for s := range cur {
			for _, e := range d.edges[s] {
				if coreach[e.to] {
					next[e.to] = true
				}
			}
		}
		cur = next
	}
	// an infinite language has a cycle among the live states
	reach, _ := d.live()
	const (
		white, grey, black = 0, 1, 2
	)
	color := make([]int, d.n())
	var cyc bool
	var dfs func(s int)
	dfs = func(s int) {
		color[s] = grey
		for _, e := range d.edges[s] {
			if !reach[e.to] || !coreach[e.to] {
				continue
			}
			switch color[e.to] {
			case grey:
				cyc = true
			case white:
				dfs(e.to)
			}
		}
		color[s] = black
	}
	if reach[d.start] && coreach[d.start] {
		dfs(d.start)
	}
	return ok, cyc
}

// ---- constructors -------------------------------------------------------------

func univDFA(acc bool, univ rset) *dfa {
	return &dfa{acc: []bool{acc}, edges: [][]dedge{{{univ, 0}}}, univ: univ}
}

func fromNFA(n *nfa, start, accept int, univ rset) (*dfa, error) {
	return determinize(n, start, map[int]bool{accept: true}, univ)
}

// chain builds the NFA fragment for a literal word.
func (n *nfa) literal(from int, w string) int {
	cur := from
	for _, r := range w {
		next := n.state()
		n.edge(cur, single(r), next)
		cur = next
	}
	return cur
}

func (n *nfa) loop(from int, s rset) {
	n.edge(from, s, from)
}

func dfaLiteral(w string) (*dfa, error) {
	n := &nfa{}
	s := n.state()
	e := n.literal(s, w)
	return fromNFA(n, s, e, realRunes)
}

func dfaWords(ws []string) (*dfa, error) {
	n := &nfa{}
	s := n.state()
	acc := n.state()
	for _, w := range ws {
		n.epsilon(n.literal(s, w), acc)
	}
	return fromNFA(n, s, acc, realRunes)
}

// dfaAffix matches words with the literal as prefix, suffix or substring.
func dfaAffix(lit string, prefix, suffix bool) (*dfa, error) {
	n := &nfa{}
	s := n.state()
	cur := s
	if !prefix {
		n.loop(cur, realRunes)
	}
	cur = n.literal(cur, lit)
	end := n.state()
	n.epsilon(cur, end)
	if !suffix {
		n.loop(end, realRunes)
	}
	return fromNFA(n, s, end, realRunes)
}

// dfaGlob builds the language of a glob pattern. `*` matches any run and `?`
// is not supported (the runtime reads it as one byte, the solver reads runes;
// callers keep such patterns opaque).
func dfaGlob(pattern string) (*dfa, error) {
	n := &nfa{}
	s := n.state()
	cur := s
	for _, r := range pattern {
		if r == '*' {
			n.loop(cur, realRunes)
			continue
		}
		next := n.state()
		n.edge(cur, single(r), next)
		cur = next
	}
	return fromNFA(n, s, cur, realRunes)
}

// dfaLex builds {w : w < c} (less) or {w : w > c} (greater), optionally
// including c itself. Words compare as UTF-8 does, which is rune order.
func dfaLex(c string, less, orEqual bool) (*dfa, error) {
	runes := []rune(c)
	n := &nfa{}
	eq := make([]int, len(runes)+1)
	for i := range eq {
		eq[i] = n.state()
	}
	free := n.state() // already decided in the accepted direction: anything goes
	acc := n.state()
	n.loop(free, realRunes)
	n.epsilon(free, acc)
	for i, r := range runes {
		n.edge(eq[i], single(r), eq[i+1])
		if less {
			n.edge(eq[i], rsetOf(rrange{0, r - 1}).inter(realRunes), free)
			n.epsilon(eq[i], acc) // a proper prefix of c is smaller
		} else {
			n.edge(eq[i], rsetOf(rrange{r + 1, runeMax}).inter(realRunes), free)
		}
	}
	if !less {
		// longer than c with c as a prefix
		n.edge(eq[len(runes)], realRunes, free)
	}
	if orEqual {
		n.epsilon(eq[len(runes)], acc)
	}
	return fromNFA(n, eq[0], acc, realRunes)
}

// dfaLen is the set of words whose length (in runes) lies in [lo, hi]; hi < 0
// means no upper bound.
func dfaLen(lo, hi int) (*dfa, error) {
	if lo < 0 {
		lo = 0
	}
	n := &nfa{}
	top := lo
	if hi >= 0 {
		top = hi
	}
	if top > 4000 {
		return nil, errTooBig
	}
	st := make([]int, top+1)
	for i := range st {
		st[i] = n.state()
	}
	acc := n.state()
	for i := 0; i < top; i++ {
		n.edge(st[i], realRunes, st[i+1])
	}
	if hi < 0 {
		n.loop(st[top], realRunes)
	}
	for i := lo; i <= top; i++ {
		n.epsilon(st[i], acc)
	}
	return fromNFA(n, st[0], acc, realRunes)
}

// preimageDFA returns {w : map(w) in L(d)} for a rune-wise case mapping.
func preimageDFA(d *dfa, m *caseMap) *dfa {
	out := &dfa{start: d.start, acc: d.acc, univ: d.univ, edges: make([][]dedge, d.n())}
	for s := range d.edges {
		for _, e := range d.edges[s] {
			out.edges[s] = append(out.edges[s], dedge{m.preimage(e.set).inter(d.univ), e.to})
		}
	}
	return out
}

// toNFA embeds a DFA in an NFA and returns its start and accepting states.
func (n *nfa) embed(d *dfa) (start int, accepts []int) {
	base := len(n.edges)
	for range d.acc {
		n.state()
	}
	for s := range d.edges {
		for _, e := range d.edges[s] {
			n.edge(base+s, e.set, base+e.to)
		}
		if d.acc[s] {
			accepts = append(accepts, base+s)
		}
	}
	return base + d.start, accepts
}

// trimPreimage returns {w : TrimSpace(w) in L(d)}.
func trimPreimage(d *dfa) (*dfa, error) {
	sp := spaceRunes().inter(realRunes)
	nonsp := realRunes.minus(sp)
	// words with no white space at either end
	g := &nfa{}
	g0, a, b, acc := g.state(), g.state(), g.state(), g.state()
	g.edge(g0, nonsp, a)
	g.edge(a, nonsp, a)
	g.edge(a, sp, b)
	g.edge(b, sp, b)
	g.edge(b, nonsp, a)
	g.epsilon(g0, acc) // the empty word
	g.epsilon(a, acc)
	noEdge, err := determinize(g, g0, map[int]bool{acc: true}, realRunes)
	if err != nil {
		return nil, err
	}
	core, err := intersect(d, noEdge)
	if err != nil {
		return nil, err
	}
	n := &nfa{}
	start := n.state()
	n.loop(start, sp)
	cs, cacc := n.embed(core)
	n.epsilon(start, cs)
	end := n.state()
	for _, a := range cacc {
		n.epsilon(a, end)
	}
	n.loop(end, sp)
	return fromNFA(n, start, end, realRunes)
}

// ---- regular expressions -------------------------------------------------------

var errUnsupportedRegex = errors.New("fabric: regular expression uses a construct the solver does not model")

// dfaRegex compiles a Go regular expression to the language of words it
// matches (anywhere in the word, as MatchString does).
func dfaRegex(pattern string) (*dfa, error) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, err
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		return nil, err
	}
	if len(prog.Inst) > 3000 {
		return nil, errTooBig
	}
	n := &nfa{}
	loopStart := n.state() // anything before the match
	states := make([]int, len(prog.Inst))
	for i := range states {
		states[i] = n.state()
	}
	end := n.state() // anything after the match
	acc := n.state()
	n.loop(loopStart, extRunes)
	n.epsilon(loopStart, states[prog.Start])
	for i, in := range prog.Inst {
		s := states[i]
		switch in.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			n.epsilon(s, states[in.Out])
			n.epsilon(s, states[in.Arg])
		case syntax.InstCapture, syntax.InstNop:
			n.epsilon(s, states[in.Out])
		case syntax.InstEmptyWidth:
			switch syntax.EmptyOp(in.Arg) {
			case syntax.EmptyBeginText:
				n.edge(s, single(markBOT), states[in.Out])
			case syntax.EmptyEndText:
				n.edge(s, single(markEOT), states[in.Out])
			default:
				return nil, errUnsupportedRegex
			}
		case syntax.InstMatch:
			n.epsilon(s, end)
		case syntax.InstFail:
		case syntax.InstRune1:
			n.edge(s, single(in.Rune[0]).inter(realRunes), states[in.Out])
		case syntax.InstRuneAny:
			n.edge(s, realRunes, states[in.Out])
		case syntax.InstRuneAnyNotNL:
			n.edge(s, realRunes.minus(single('\n')), states[in.Out])
		case syntax.InstRune:
			var set rset
			if len(in.Rune) == 1 && syntax.Flags(in.Arg)&syntax.FoldCase != 0 {
				for r := unicode.SimpleFold(in.Rune[0]); ; r = unicode.SimpleFold(r) {
					set = append(set, rrange{r, r})
					if r == in.Rune[0] {
						break
					}
				}
			} else {
				for j := 0; j+1 < len(in.Rune); j += 2 {
					set = append(set, rrange{in.Rune[j], in.Rune[j+1]})
				}
			}
			n.edge(s, rsetOf(set...).inter(realRunes), states[in.Out])
		}
	}
	n.loop(end, extRunes)
	n.epsilon(end, acc)
	d, err := determinize(n, loopStart, map[int]bool{acc: true}, extRunes)
	if err != nil {
		return nil, err
	}
	// keep only well-formed words BOT w EOT and drop the markers
	return unmark(d)
}

// unmark restricts a language over marked words to those of the form
// BOT w EOT and returns the language of the w.
func unmark(d *dfa) (*dfa, error) {
	// start --BOT--> s1 ; s --EOT--> accepting state
	s1 := d.step(d.start, markBOT)
	if s1 < 0 {
		return univDFA(false, realRunes), nil
	}
	out := &dfa{start: s1, univ: realRunes, acc: make([]bool, d.n()), edges: make([][]dedge, d.n())}
	for s := range d.edges {
		for _, e := range d.edges[s] {
			if c := e.set.inter(realRunes); !c.isEmpty() {
				out.edges[s] = append(out.edges[s], dedge{c, e.to})
			}
		}
		if t := d.step(s, markEOT); t >= 0 && d.acc[t] {
			out.acc[s] = true
		}
		// complete the edges over the real alphabet: a gap goes to a dead state
	}
	return completeDFA(out), nil
}

// completeDFA adds a dead state for any part of the alphabet an edge set misses.
func completeDFA(d *dfa) *dfa {
	dead := -1
	for s := range d.edges {
		var covered rset
		for _, e := range d.edges[s] {
			covered = covered.union(e.set)
		}
		missing := d.univ.minus(covered)
		if missing.isEmpty() {
			continue
		}
		if dead < 0 {
			dead = d.n()
			d.acc = append(d.acc, false)
			d.edges = append(d.edges, []dedge{{d.univ, dead}})
		}
		d.edges[s] = append(d.edges[s], dedge{missing, dead})
	}
	return d
}

// globHasQuestion reports whether a glob uses `?`.
func globHasQuestion(p string) bool { return strings.ContainsRune(p, '?') }

var _ = utf8.RuneError
