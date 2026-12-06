package fabric

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Alg is a node of the rule algebra: the little language a clause uses to
// combine rule outcomes.
//
//	is-clinician and treating and (consent or emergency) and not suspended
//	atleast(2, device-ok, location-ok, mfa-fresh)
//
// Operators work over Status, not booleans: "and" is the lattice meet, "or" is
// the join, and "atleast(k, ...)" is the k-th best outcome, so atleast(1, ..)
// is "or" and atleast(n, ..) over n operands is "and".
type Alg interface {
	String() string
	// status computes the outcome from leaf statuses without side effects. The
	// verifier and the counterfactual search use it.
	status(leaf func(string) Status) Status
	collect(out *[]string)
}

type algLeaf struct{ Name string }
type algAnd struct{ Kids []Alg }
type algOr struct{ Kids []Alg }
type algNot struct{ Kid Alg }
type algAtLeast struct {
	K    int
	Kids []Alg
}

func (a *algLeaf) String() string { return a.Name }
func (a *algAnd) String() string  { return joinAlg(a.Kids, " and ") }
func (a *algOr) String() string   { return joinAlg(a.Kids, " or ") }
func (a *algNot) String() string  { return "not " + paren(a.Kid) }
func (a *algAtLeast) String() string {
	parts := []string{strconv.Itoa(a.K)}
	for _, k := range a.Kids {
		parts = append(parts, k.String())
	}
	return "atleast(" + strings.Join(parts, ", ") + ")"
}

func paren(a Alg) string {
	switch a.(type) {
	case *algAnd, *algOr:
		return "(" + a.String() + ")"
	}
	return a.String()
}

func joinAlg(kids []Alg, sep string) string {
	parts := make([]string, len(kids))
	for i, k := range kids {
		parts[i] = paren(k)
	}
	return strings.Join(parts, sep)
}

func (a *algLeaf) status(leaf func(string) Status) Status { return leaf(a.Name) }

func (a *algAnd) status(leaf func(string) Status) Status {
	s := StPass
	for _, k := range a.Kids {
		s = Meet(s, k.status(leaf))
	}
	return s
}

func (a *algOr) status(leaf func(string) Status) Status {
	s := StFail
	for _, k := range a.Kids {
		s = Join(s, k.status(leaf))
	}
	return s
}

func (a *algNot) status(leaf func(string) Status) Status { return Negate(a.Kid.status(leaf)) }

func (a *algAtLeast) status(leaf func(string) Status) Status {
	return kthBest(a.K, statusesOf(a.Kids, leaf))
}

func statusesOf(kids []Alg, leaf func(string) Status) []Status {
	out := make([]Status, len(kids))
	for i, k := range kids {
		out[i] = k.status(leaf)
	}
	return out
}

// kthBest returns the k-th largest status (1-based).
func kthBest(k int, ss []Status) Status {
	if k <= 0 {
		return StPass
	}
	if k > len(ss) {
		return StFail
	}
	cp := append([]Status(nil), ss...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] > cp[j] })
	return cp[k-1]
}

func (a *algLeaf) collect(out *[]string) { *out = append(*out, a.Name) }
func (a *algAnd) collect(out *[]string) {
	for _, k := range a.Kids {
		k.collect(out)
	}
}
func (a *algOr) collect(out *[]string) {
	for _, k := range a.Kids {
		k.collect(out)
	}
}
func (a *algNot) collect(out *[]string) { a.Kid.collect(out) }
func (a *algAtLeast) collect(out *[]string) {
	for _, k := range a.Kids {
		k.collect(out)
	}
}

// RulesIn lists the rule names an algebra expression mentions, in order,
// without duplicates.
func RulesIn(a Alg) []string {
	var all []string
	a.collect(&all)
	return dedupe(all)
}

// ---- parser ----------------------------------------------------------------

type algTok struct {
	kind string // ident, num, lp, rp, comma, and, or, not, eof
	text string
	pos  int
}

func lexAlg(src string) ([]algTok, error) {
	var out []algTok
	i := 0
	isWord := func(c byte) bool {
		return c == '_' || c == '-' || c == '.' || c == ':' || c == '*' ||
			(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
	}
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(':
			out = append(out, algTok{"lp", "(", i})
			i++
		case c == ')':
			out = append(out, algTok{"rp", ")", i})
			i++
		case c == ',':
			out = append(out, algTok{"comma", ",", i})
			i++
		case c == '!':
			out = append(out, algTok{"not", "!", i})
			i++
		case c == '&' && i+1 < len(src) && src[i+1] == '&':
			out = append(out, algTok{"and", "&&", i})
			i += 2
		case c == '|' && i+1 < len(src) && src[i+1] == '|':
			out = append(out, algTok{"or", "||", i})
			i += 2
		case isWord(c):
			j := i
			for j < len(src) && isWord(src[j]) {
				j++
			}
			word := src[i:j]
			switch strings.ToLower(word) {
			case "and":
				out = append(out, algTok{"and", word, i})
			case "or":
				out = append(out, algTok{"or", word, i})
			case "not":
				out = append(out, algTok{"not", word, i})
			default:
				if _, err := strconv.Atoi(word); err == nil {
					out = append(out, algTok{"num", word, i})
				} else {
					out = append(out, algTok{"ident", word, i})
				}
			}
			i = j
		default:
			return nil, fmt.Errorf("unexpected %q at column %d", string(c), i+1)
		}
	}
	out = append(out, algTok{"eof", "", len(src)})
	return out, nil
}

type algParser struct {
	toks []algTok
	pos  int
}

// ParseAlg parses a rule-algebra expression.
func ParseAlg(src string) (Alg, error) {
	toks, err := lexAlg(src)
	if err != nil {
		return nil, err
	}
	p := &algParser{toks: toks}
	a, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if t := p.peek(); t.kind != "eof" {
		return nil, fmt.Errorf("unexpected %q at column %d", t.text, t.pos+1)
	}
	return a, nil
}

func (p *algParser) peek() algTok { return p.toks[p.pos] }
func (p *algParser) next() algTok {
	t := p.toks[p.pos]
	if t.kind != "eof" {
		p.pos++
	}
	return t
}

func (p *algParser) parseOr() (Alg, error) {
	first, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	kids := []Alg{first}
	for p.peek().kind == "or" {
		p.next()
		k, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		kids = append(kids, k)
	}
	if len(kids) == 1 {
		return first, nil
	}
	return &algOr{kids}, nil
}

func (p *algParser) parseAnd() (Alg, error) {
	first, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	kids := []Alg{first}
	for p.peek().kind == "and" {
		p.next()
		k, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		kids = append(kids, k)
	}
	if len(kids) == 1 {
		return first, nil
	}
	return &algAnd{kids}, nil
}

func (p *algParser) parseUnary() (Alg, error) {
	if p.peek().kind == "not" {
		p.next()
		k, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &algNot{k}, nil
	}
	return p.parsePrimary()
}

func (p *algParser) parsePrimary() (Alg, error) {
	t := p.next()
	switch t.kind {
	case "lp":
		a, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if c := p.next(); c.kind != "rp" {
			return nil, fmt.Errorf("expected ')' at column %d", c.pos+1)
		}
		return a, nil
	case "ident":
		if p.peek().kind == "lp" {
			return p.parseCall(t)
		}
		return &algLeaf{t.text}, nil
	case "num":
		return &algLeaf{t.text}, nil
	}
	return nil, fmt.Errorf("unexpected %q at column %d", t.text, t.pos+1)
}

func (p *algParser) parseCall(name algTok) (Alg, error) {
	p.next() // (
	fn := strings.ToLower(name.text)
	canon, ok := groupAliases[fn]
	if fn == "implies" {
		canon, ok = GImplies, true
	}
	if !ok {
		return nil, fmt.Errorf("unknown function %q at column %d", name.text, name.pos+1)
	}
	var nums []int
	for i := 0; i < countWords(fn); i++ {
		n := p.next()
		if n.kind != "num" {
			return nil, fmt.Errorf("%s expects %d number(s) first, at column %d", fn, countWords(fn), n.pos+1)
		}
		v, _ := strconv.Atoi(n.text)
		nums = append(nums, v)
		if c := p.next(); c.kind != "comma" {
			return nil, fmt.Errorf("expected ',' at column %d", c.pos+1)
		}
	}
	var kids []Alg
	for {
		a, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		kids = append(kids, a)
		t := p.next()
		if t.kind == "rp" {
			break
		}
		if t.kind != "comma" {
			return nil, fmt.Errorf("expected ',' or ')' at column %d", t.pos+1)
		}
	}
	k, k2 := 0, 0
	if len(nums) > 0 {
		k = nums[0]
	}
	if len(nums) > 1 {
		k2 = nums[1]
	}
	return buildAlgGroup(canon, k, k2, kids, fn)
}

// buildAlgGroup combines rule-algebra operands with any combinator, from either
// the block form (require { some "g" { ... } }) or the text form (some(a, b)).
// Counting kinds are composed from the three primitives: and, or, not and
// "at least k".
func buildAlgGroup(kind GroupKind, k, k2 int, kids []Alg, label string) (Alg, error) {
	n := len(kids)
	if n == 0 {
		return nil, fmt.Errorf("%s needs at least one operand", label)
	}
	atLeast := func(k int) Alg { return &algAtLeast{K: k, Kids: kids} }
	switch kind {
	case GAll:
		if n == 1 {
			return kids[0], nil
		}
		return &algAnd{kids}, nil
	case GAny:
		if n == 1 {
			return kids[0], nil
		}
		return &algOr{kids}, nil
	case GNone:
		if n == 1 {
			return &algNot{kids[0]}, nil
		}
		return &algNot{&algOr{kids}}, nil
	case GNand, GNot:
		if n == 1 {
			return &algNot{kids[0]}, nil
		}
		return &algNot{&algAnd{kids}}, nil
	case GOne:
		return &algAnd{[]Alg{atLeast(1), &algNot{atLeast(2)}}}, nil
	case GMajority:
		return atLeast(n/2 + 1), nil
	case GAtLeast:
		if k < 1 || k > n {
			return nil, fmt.Errorf("%s: count must be between 1 and %d, got %d", label, n, k)
		}
		return atLeast(k), nil
	case GAtMost:
		if k < 0 || k > n {
			return nil, fmt.Errorf("%s: count must be between 0 and %d, got %d", label, n, k)
		}
		return &algNot{atLeast(k + 1)}, nil
	case GExactly:
		if k < 0 || k > n {
			return nil, fmt.Errorf("%s: count must be between 0 and %d, got %d", label, n, k)
		}
		return &algAnd{[]Alg{atLeast(k), &algNot{atLeast(k + 1)}}}, nil
	case GBounded:
		if k < 0 || k2 < k || k2 > n {
			return nil, fmt.Errorf("%s: need 0 <= min <= max <= %d, got %d and %d", label, n, k, k2)
		}
		return &algAnd{[]Alg{atLeast(k), &algNot{atLeast(k2 + 1)}}}, nil
	case GIff:
		if n != 2 {
			return nil, fmt.Errorf("%s compares exactly two operands, found %d", label, n)
		}
		return &algOr{[]Alg{&algAnd{[]Alg{kids[0], kids[1]}}, &algAnd{[]Alg{&algNot{kids[0]}, &algNot{kids[1]}}}}}, nil
	case GImplies:
		if n != 2 {
			return nil, fmt.Errorf("%s takes exactly two operands, found %d", label, n)
		}
		return &algOr{[]Alg{&algNot{kids[0]}, kids[1]}}, nil
	}
	return nil, fmt.Errorf("unknown group %q", label)
}

// ---- evaluation ------------------------------------------------------------

// ruleOutcome is the memoized result of evaluating one rule for one decision.
type ruleOutcome struct {
	Name     string
	Status   Status
	Detail   string
	Hint     string
	Obligs   []string
	Facts    []FactRef
	Entities []string
	Children []*ProofNode
}

// algResult is the result of evaluating an algebra expression.
type algResult struct {
	Status Status
	Node   *ProofNode
	Obligs []string
	Leaves map[string]Status
}

type outcomeFn func(rule string) *ruleOutcome

func (a *algLeaf) evalAlg(of outcomeFn, lazy bool) algResult {
	o := of(a.Name)
	node := &ProofNode{Kind: "rule", Name: a.Name, Status: o.Status, Detail: o.Detail, Hint: o.Hint, Facts: o.Facts, Children: o.Children}
	res := algResult{Status: o.Status, Node: node, Leaves: map[string]Status{a.Name: o.Status}}
	if o.Status >= StPending {
		res.Obligs = o.Obligs
	}
	return res
}

func skipped(a Alg) *ProofNode {
	kind := "rule"
	switch a.(type) {
	case *algAnd:
		kind = "and"
	case *algOr:
		kind = "or"
	case *algNot:
		kind = "not"
	case *algAtLeast:
		kind = "atleast"
	}
	return &ProofNode{Kind: kind, Name: a.String(), Skipped: true, Detail: "not evaluated (short-circuit)"}
}

type evaluable interface {
	evalAlg(of outcomeFn, lazy bool) algResult
}

func evalAlg(a Alg, of outcomeFn, lazy bool) algResult {
	return a.(evaluable).evalAlg(of, lazy)
}

func mergeLeaves(dst map[string]Status, src map[string]Status) {
	for k, v := range src {
		dst[k] = v
	}
}

func (a *algAnd) evalAlg(of outcomeFn, lazy bool) algResult {
	node := &ProofNode{Kind: "and", Name: a.String()}
	res := algResult{Status: StPass, Node: node, Leaves: map[string]Status{}}
	for i, k := range a.Kids {
		r := evalAlg(k, of, lazy)
		node.Children = append(node.Children, r.Node)
		res.Status = Meet(res.Status, r.Status)
		res.Obligs = append(res.Obligs, r.Obligs...)
		mergeLeaves(res.Leaves, r.Leaves)
		if lazy && r.Status == StFail {
			for _, rest := range a.Kids[i+1:] {
				node.Children = append(node.Children, skipped(rest))
			}
			break
		}
	}
	node.Status = res.Status
	return res
}

func (a *algOr) evalAlg(of outcomeFn, lazy bool) algResult {
	node := &ProofNode{Kind: "or", Name: a.String()}
	res := algResult{Status: StFail, Node: node, Leaves: map[string]Status{}}
	type kidRes struct {
		s  Status
		ob []string
	}
	var kids []kidRes
	for i, k := range a.Kids {
		r := evalAlg(k, of, lazy)
		node.Children = append(node.Children, r.Node)
		res.Status = Join(res.Status, r.Status)
		kids = append(kids, kidRes{r.Status, r.Obligs})
		mergeLeaves(res.Leaves, r.Leaves)
		if lazy && r.Status == StPass {
			for _, rest := range a.Kids[i+1:] {
				node.Children = append(node.Children, skipped(rest))
			}
			break
		}
	}
	for _, k := range kids {
		if k.s == res.Status {
			res.Obligs = append(res.Obligs, k.ob...)
		}
	}
	node.Status = res.Status
	return res
}

func (a *algNot) evalAlg(of outcomeFn, lazy bool) algResult {
	r := evalAlg(a.Kid, of, lazy)
	node := &ProofNode{Kind: "not", Name: a.String(), Status: Negate(r.Status), Children: []*ProofNode{r.Node}}
	return algResult{Status: node.Status, Node: node, Leaves: r.Leaves}
}

func (a *algAtLeast) evalAlg(of outcomeFn, lazy bool) algResult {
	node := &ProofNode{Kind: "atleast", Name: a.String()}
	res := algResult{Node: node, Leaves: map[string]Status{}}
	type kidRes struct {
		s  Status
		ob []string
	}
	var kids []kidRes
	for _, k := range a.Kids {
		r := evalAlg(k, of, lazy)
		node.Children = append(node.Children, r.Node)
		kids = append(kids, kidRes{r.Status, r.Obligs})
		mergeLeaves(res.Leaves, r.Leaves)
	}
	ss := make([]Status, len(kids))
	for i, k := range kids {
		ss[i] = k.s
	}
	res.Status = kthBest(a.K, ss)
	sort.SliceStable(kids, func(i, j int) bool { return kids[i].s > kids[j].s })
	for i := 0; i < a.K && i < len(kids); i++ {
		if kids[i].s >= StPending {
			res.Obligs = append(res.Obligs, kids[i].ob...)
		}
	}
	node.Status = res.Status
	node.Detail = fmt.Sprintf("%d of %d required", a.K, len(a.Kids))
	return res
}
