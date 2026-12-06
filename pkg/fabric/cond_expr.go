package fabric

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/oarkflow/bcl"
)

// String expressions.
//
// Conditions can be written as text as well as blocks:
//
//	subject.level >= 3 and (subject.status in ["active", "vip"] or "admin" in subject.roles)
//	len(subject.roles) > 1 and not subject.banned
//	env.ip in_cidr ["10.0.0.0/8"] and hour(env.time) between 8 and 18
//
// The text is parsed once, at load time, into the same typed tree the block
// syntax builds. So a string expression is type-checked against the schemas,
// explained check by check, pushed into queries when it reads row fields, and
// analysed by the solver exactly like its block equivalent.
//
// An expression that uses syntax outside this grammar (arithmetic, ternaries,
// other function calls) is still supported: it becomes an opaque node evaluated
// by BCL's expression engine. It keeps working, but cannot be typed, pushed
// into a query or analysed, and lint says so.

type exprTok struct {
	kind string // ident, num, str, op, lp, rp, lb, rb, comma, eof
	text string
	num  float64
	pos  int
}

// errUnsupported marks syntax outside the grammar, not a mistake.
type errUnsupported struct{ msg string }

func (e *errUnsupported) Error() string { return e.msg }

func lexExpr(src string) ([]exprTok, error) {
	var out []exprTok
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(':
			out = append(out, exprTok{kind: "lp", text: "(", pos: i})
			i++
		case c == ')':
			out = append(out, exprTok{kind: "rp", text: ")", pos: i})
			i++
		case c == '[':
			out = append(out, exprTok{kind: "lb", text: "[", pos: i})
			i++
		case c == ']':
			out = append(out, exprTok{kind: "rb", text: "]", pos: i})
			i++
		case c == ',':
			out = append(out, exprTok{kind: "comma", text: ",", pos: i})
			i++
		case c == '"' || c == '\'':
			j := i + 1
			var b strings.Builder
			closed := false
			for j < len(src) {
				if src[j] == '\\' && j+1 < len(src) {
					switch src[j+1] {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					default:
						b.WriteByte(src[j+1])
					}
					j += 2
					continue
				}
				if src[j] == c {
					closed = true
					j++
					break
				}
				b.WriteByte(src[j])
				j++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string at column %d", i+1)
			}
			out = append(out, exprTok{kind: "str", text: b.String(), pos: i})
			i = j
		case c >= '0' && c <= '9' || (c == '-' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9' && startsOperand(out)):
			j := i + 1
			for j < len(src) && (src[j] >= '0' && src[j] <= '9' || src[j] == '.') {
				j++
			}
			f, err := strconv.ParseFloat(src[i:j], 64)
			if err != nil {
				return nil, fmt.Errorf("bad number %q at column %d", src[i:j], i+1)
			}
			// a unit suffix makes a duration literal: 30s, 5m, 8h, 2d, 250ms
			k := j
			for k < len(src) && unicode.IsLetter(rune(src[k])) {
				k++
			}
			if unit := src[j:k]; unit == "s" || unit == "m" || unit == "h" || unit == "d" || unit == "ms" {
				d, derr := parseDuration(src[i:k])
				if derr != nil {
					return nil, fmt.Errorf("bad duration %q at column %d", src[i:k], i+1)
				}
				out = append(out, exprTok{kind: "dur", text: src[i:k], num: float64(d), pos: i})
				i = k
				continue
			}
			out = append(out, exprTok{kind: "num", text: src[i:j], num: f, pos: i})
			i = j
		case c == '_' || unicode.IsLetter(rune(c)):
			j := i
			for j < len(src) && (src[j] == '_' || src[j] == '.' || unicode.IsLetter(rune(src[j])) || unicode.IsDigit(rune(src[j]))) {
				j++
			}
			out = append(out, exprTok{kind: "ident", text: src[i:j], pos: i})
			i = j
		default:
			two := ""
			if i+1 < len(src) {
				two = src[i : i+2]
			}
			switch {
			case two == "==" || two == "!=" || two == "<=" || two == ">=" || two == "&&" || two == "||":
				out = append(out, exprTok{kind: "op", text: two, pos: i})
				i += 2
			case c == '<' || c == '>' || c == '!':
				out = append(out, exprTok{kind: "op", text: string(c), pos: i})
				i++
			case c == '+' || c == '-' || c == '*' || c == '/':
				out = append(out, exprTok{kind: "op", text: string(c), pos: i})
				i++
			case strings.ContainsRune("%?:{}=&|", rune(c)):
				return nil, &errUnsupported{fmt.Sprintf("operator %q at column %d is outside the typed grammar", string(c), i+1)}
			default:
				return nil, fmt.Errorf("unexpected %q at column %d", string(c), i+1)
			}
		}
	}
	return append(out, exprTok{kind: "eof", pos: len(src)}), nil
}

// startsOperand reports whether a '-' here begins a negative number rather than
// a subtraction.
func startsOperand(prev []exprTok) bool {
	if len(prev) == 0 {
		return true
	}
	switch prev[len(prev)-1].kind {
	case "op", "lp", "lb", "comma":
		return true
	case "ident":
		switch prev[len(prev)-1].text {
		case "and", "or", "not", "in", "between":
			return true
		}
	}
	return false
}

type exprParser struct {
	cc      *condCtx
	src     string
	toks    []exprTok
	pos     int
	missing Status
	hint    string
}

func (p *exprParser) peek() exprTok { return p.toks[p.pos] }
func (p *exprParser) next() exprTok {
	t := p.toks[p.pos]
	if t.kind != "eof" {
		p.pos++
	}
	return t
}

func (p *exprParser) isWord(w string) bool {
	t := p.peek()
	return t.kind == "ident" && strings.EqualFold(t.text, w)
}

func (p *exprParser) errf(format string, args ...any) error {
	return fmt.Errorf("expression %q: %s", p.src, fmt.Sprintf(format, args...))
}

// compileStringCond turns expression text into a condition. missing is the
// default for checks whose field is absent; unknown (fail closed) unless the
// author says otherwise.
func (cc *condCtx) compileStringCond(src string, missing Status, hint string) (Cond, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return nil, fmt.Errorf("empty expression")
	}
	toks, err := lexExpr(src)
	var cond Cond
	if err == nil {
		p := &exprParser{cc: cc, src: src, toks: toks, missing: missing, hint: hint}
		cond, err = p.parse()
	}
	if err == nil {
		return cond, nil
	}
	var un *errUnsupported
	if !asUnsupported(err, &un) {
		return nil, err
	}
	// valid BCL, but not something the typed grammar models: keep it working
	if _, cerr := bcl.CompileExpression(src); cerr != nil {
		return nil, fmt.Errorf("expression %q: %v", src, cerr)
	}
	return &CExpr{Name: src, Raw: src, Missing: missing, fields: refsIn(src)}, nil
}

func asUnsupported(err error, target **errUnsupported) bool {
	for err != nil {
		if u, ok := err.(*errUnsupported); ok {
			*target = u
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func (p *exprParser) parse() (Cond, error) {
	c, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if t := p.peek(); t.kind != "eof" {
		return nil, p.errf("unexpected %q at column %d", t.text, t.pos+1)
	}
	return c, nil
}

func (p *exprParser) parseOr() (Cond, error) {
	first, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	kids := []Cond{first}
	for p.isWord("or") || (p.peek().kind == "op" && p.peek().text == "||") {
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
	return &CGroup{Name: "any", Kind: GAny, Kids: kids}, nil
}

func (p *exprParser) parseAnd() (Cond, error) {
	first, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	kids := []Cond{first}
	for p.isWord("and") || (p.peek().kind == "op" && p.peek().text == "&&") {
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
	return &CGroup{Name: "all", Kind: GAll, Kids: kids}, nil
}

// groupWords are the combinators usable as calls and as quantifiers in text.
var groupWords = map[string]bool{
	"all": true, "every": true, "any": true, "some": true, "none": true, "nor": true, "nand": true,
	"one": true, "xor": true, "majority": true, "atleast": true, "atmost": true, "exactly": true,
	"bounded": true, "implies": true, "iff": true,
}

// countWords is how many leading numbers a combinator takes in text.
func countWords(w string) int {
	switch w {
	case "atleast", "atmost", "exactly":
		return 1
	case "bounded":
		return 2
	}
	return 0
}

func (p *exprParser) tokAt(i int) exprTok {
	if p.pos+i >= len(p.toks) {
		return p.toks[len(p.toks)-1]
	}
	return p.toks[p.pos+i]
}

// quantifierAhead recognises `some x in path (...)` and `atleast 2 x in path (...)`.
func (p *exprParser) quantifierAhead() (word string, nums int, ok bool) {
	t := p.peek()
	if t.kind != "ident" || !groupWords[strings.ToLower(t.text)] {
		return "", 0, false
	}
	word = strings.ToLower(t.text)
	nums = countWords(word)
	i := 1
	for j := 0; j < nums; j++ {
		if p.tokAt(i).kind != "num" {
			return "", 0, false
		}
		i++
	}
	v, in := p.tokAt(i), p.tokAt(i+1)
	if v.kind == "ident" && in.kind == "ident" && strings.EqualFold(in.text, "in") && p.tokAt(i+2).kind == "ident" {
		return word, nums, true
	}
	return "", 0, false
}

func (p *exprParser) parseGroupCall() (Cond, error) {
	t := p.next()
	word := strings.ToLower(t.text)
	p.next() // (
	var nums []int
	for j := 0; j < countWords(word); j++ {
		n := p.next()
		if n.kind != "num" {
			return nil, p.errf("%s expects %d number(s) first, at column %d", word, countWords(word), n.pos+1)
		}
		nums = append(nums, int(n.num))
		if c := p.next(); c.kind != "comma" {
			return nil, p.errf("expected ',' at column %d", c.pos+1)
		}
	}
	var kids []Cond
	for {
		k, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		kids = append(kids, k)
		sep := p.next()
		if sep.kind == "rp" {
			break
		}
		if sep.kind != "comma" {
			return nil, p.errf("expected ',' or ')' at column %d", sep.pos+1)
		}
	}
	kind := groupAliases[word]
	if word == "implies" {
		kind = GImplies
	}
	if (kind == GImplies || kind == GIff) && len(kids) != 2 {
		return nil, p.errf("%s takes exactly two conditions, found %d", word, len(kids))
	}
	k, k2 := 0, 0
	if len(nums) > 0 {
		k = nums[0]
	}
	if len(nums) > 1 {
		k2 = nums[1]
	}
	n := len(kids)
	switch kind {
	case GAtLeast:
		if k < 1 || k > n {
			return nil, p.errf("atleast: count must be between 1 and %d, got %d", n, k)
		}
	case GAtMost, GExactly:
		if k < 0 || k > n {
			return nil, p.errf("%s: count must be between 0 and %d, got %d", word, n, k)
		}
	case GBounded:
		if k < 0 || k2 < k || k2 > n {
			return nil, p.errf("bounded: need 0 <= min <= max <= %d, got %d and %d", n, k, k2)
		}
	}
	if kind == GNone && n == 1 {
		return &CGroup{Name: "not", Kind: GNot, Kids: kids}, nil
	}
	return &CGroup{Name: word, Kind: kind, K: k, K2: k2, Kids: kids}, nil
}

// parseQuantifier reads `word [numbers] x in path ( condition )`.
func (p *exprParser) parseQuantifier() (Cond, error) {
	word := strings.ToLower(p.next().text)
	var nums []int
	for j := 0; j < countWords(word); j++ {
		nums = append(nums, int(p.next().num))
	}
	as := p.next().text
	p.next() // in
	over := p.next().text
	if lp := p.next(); lp.kind != "lp" {
		return nil, p.errf("expected '(' before the condition on each element, at column %d", lp.pos+1)
	}
	kind := groupAliases[word]
	k, k2 := 0, 0
	if len(nums) > 0 {
		k = nums[0]
	}
	if len(nums) > 1 {
		k2 = nums[1]
	}
	if kind == GIff || word == "implies" {
		return nil, p.errf("%s cannot range over a list", word)
	}
	switch kind {
	case GAtLeast:
		if k < 1 {
			return nil, p.errf("atleast: count must be at least 1")
		}
	case GBounded:
		if k < 0 || k2 < k {
			return nil, p.errf("bounded: need 0 <= min <= max")
		}
	}
	q, err := p.cc.makeQuant(word+" "+as+" in "+over, kind, k, k2, over, as,
		func(format string, args ...any) error { return p.errf(format, args...) },
		func() (Cond, error) {
			body, err := p.parseOr()
			if err != nil {
				return nil, err
			}
			if rp := p.next(); rp.kind != "rp" {
				return nil, p.errf("expected ')' at column %d", rp.pos+1)
			}
			return body, nil
		})
	return q, err
}

func (p *exprParser) parseUnary() (Cond, error) {
	if _, _, ok := p.quantifierAhead(); ok {
		return p.parseQuantifier()
	}
	if t := p.peek(); t.kind == "ident" && groupWords[strings.ToLower(t.text)] && p.tokAt(1).kind == "lp" {
		return p.parseGroupCall()
	}
	if p.isWord("not") && !(p.toks[p.pos+1].kind == "ident" && strings.EqualFold(p.toks[p.pos+1].text, "in")) ||
		(p.peek().kind == "op" && p.peek().text == "!") {
		p.next()
		k, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		if c, ok := k.(*CConst); ok {
			return &CConst{Name: "not " + c.Name, Value: !c.Value}, nil
		}
		return &CGroup{Name: "not", Kind: GNot, Kids: []Cond{k}}, nil
	}
	if p.peek().kind == "lp" {
		// "(" starts either a grouped condition or an arithmetic operand such as
		// (a + 2) * 3 > 6. Try the condition first; if what follows the closing
		// parenthesis continues an expression, reparse as an operand.
		save := p.pos
		p.next()
		c, err := p.parseOr()
		if err == nil {
			if t := p.next(); t.kind != "rp" {
				err = p.errf("expected ')' at column %d", t.pos+1)
			} else if !p.continuesOperand() {
				return c, nil
			}
		}
		p.pos = save
		if cmp, cerr := p.parseComparison(); cerr == nil {
			return cmp, nil
		}
		if err != nil {
			return nil, err
		}
		return nil, p.errf("unexpected expression at column %d", p.peek().pos+1)
	}
	return p.parseComparison()
}

// operand is one side of a comparison. A field operand may carry an affine
// adjustment, mul*field + add (+ addDur for times and durations), which the
// comparison folds away: `age + 1 > 2` becomes `age > 1`, and
// `size <= limit * 0.5` becomes a comparison with `to limit scale 0.5`.
type operand struct {
	path      string
	transform string
	lit       *Val
	mul       float64
	scaled    bool
	add       float64
	addDur    time.Duration
}

func (o operand) isLit() bool { return o.lit != nil }

func (o operand) factor() float64 {
	if o.scaled {
		return o.mul
	}
	return 1
}

func (o operand) plain() bool { return !o.scaled && o.add == 0 && o.addDur == 0 }

// parseOperand parses an additive expression of fields and literals.
func (p *exprParser) parseOperand() (operand, error) {
	left, err := p.parseProduct()
	if err != nil {
		return operand{}, err
	}
	for p.peek().kind == "op" && (p.peek().text == "+" || p.peek().text == "-") {
		sign := p.next().text
		right, err := p.parseProduct()
		if err != nil {
			return operand{}, err
		}
		if left, err = p.addOperands(left, sign, right); err != nil {
			return operand{}, err
		}
	}
	return left, nil
}

func (p *exprParser) parseProduct() (operand, error) {
	left, err := p.parseAtom()
	if err != nil {
		return operand{}, err
	}
	for p.peek().kind == "op" && (p.peek().text == "*" || p.peek().text == "/") {
		sign := p.next().text
		right, err := p.parseAtom()
		if err != nil {
			return operand{}, err
		}
		if left, err = p.mulOperands(left, sign, right); err != nil {
			return operand{}, err
		}
	}
	return left, nil
}

func scaleDur(d time.Duration, f float64) time.Duration { return time.Duration(float64(d) * f) }

func (p *exprParser) addOperands(a operand, sign string, b operand) (operand, error) {
	sg := 1.0
	if sign == "-" {
		sg = -1
	}
	switch {
	case a.isLit() && b.isLit():
		switch {
		case a.lit.T.Kind == TNumber && b.lit.T.Kind == TNumber:
			return operand{lit: &Val{T: tNumber, N: a.lit.N + sg*b.lit.N}}, nil
		case a.lit.T.Kind == TDuration && b.lit.T.Kind == TDuration:
			return operand{lit: &Val{T: tDuration, D: a.lit.D + time.Duration(sg)*b.lit.D}}, nil
		case a.lit.T.Kind == TString && sign == "+" && b.lit.T.Kind == TString:
			return operand{lit: &Val{T: tString, S: a.lit.S + b.lit.S}}, nil
		}
		return operand{}, &errUnsupported{"cannot add these values"}
	case !a.isLit() && b.isLit():
		switch b.lit.T.Kind {
		case TNumber:
			a.add += sg * b.lit.N
		case TDuration:
			a.addDur += time.Duration(sg) * b.lit.D
		default:
			return operand{}, &errUnsupported{"only numbers and durations can be added to a field"}
		}
		return a, nil
	case a.isLit() && !b.isLit():
		if sign == "-" { // a - b = -b + a
			var err error
			if b, err = p.mulOperands(b, "*", operand{lit: &Val{T: tNumber, N: -1}}); err != nil {
				return operand{}, err
			}
		}
		return p.addOperands(b, "+", a)
	}
	return operand{}, &errUnsupported{"arithmetic between two fields"}
}

func (p *exprParser) mulOperands(a operand, op string, b operand) (operand, error) {
	switch {
	case a.isLit() && b.isLit():
		switch {
		case a.lit.T.Kind == TNumber && b.lit.T.Kind == TNumber:
			if op == "/" {
				if b.lit.N == 0 {
					return operand{}, &errUnsupported{"division by zero"}
				}
				return operand{lit: &Val{T: tNumber, N: a.lit.N / b.lit.N}}, nil
			}
			return operand{lit: &Val{T: tNumber, N: a.lit.N * b.lit.N}}, nil
		case a.lit.T.Kind == TDuration && b.lit.T.Kind == TNumber:
			f := b.lit.N
			if op == "/" {
				if f == 0 {
					return operand{}, &errUnsupported{"division by zero"}
				}
				f = 1 / f
			}
			return operand{lit: &Val{T: tDuration, D: scaleDur(a.lit.D, f)}}, nil
		case a.lit.T.Kind == TNumber && b.lit.T.Kind == TDuration && op == "*":
			return operand{lit: &Val{T: tDuration, D: scaleDur(b.lit.D, a.lit.N)}}, nil
		}
		return operand{}, &errUnsupported{"cannot multiply these values"}
	case a.isLit() && !b.isLit():
		if op == "/" {
			return operand{}, &errUnsupported{"a literal divided by a field"}
		}
		a, b = b, a
		fallthrough
	case !a.isLit() && b.isLit():
		if b.lit.T.Kind != TNumber {
			return operand{}, &errUnsupported{"a field can only be scaled by a number"}
		}
		f := b.lit.N
		if op == "/" {
			if f == 0 {
				return operand{}, &errUnsupported{"division by zero"}
			}
			f = 1 / f
		}
		a.mul = a.factor() * f
		a.scaled = true
		a.add *= f
		a.addDur = scaleDur(a.addDur, f)
		return a, nil
	}
	return operand{}, &errUnsupported{"arithmetic between two fields"}
}

func (p *exprParser) parseAtom() (operand, error) {
	t := p.next()
	switch t.kind {
	case "num":
		return operand{lit: &Val{T: tNumber, N: t.num}}, nil
	case "dur":
		return operand{lit: &Val{T: tDuration, D: time.Duration(t.num)}}, nil
	case "str":
		return operand{lit: &Val{T: tString, S: t.text}}, nil
	case "lp":
		o, err := p.parseOperand()
		if err != nil {
			return operand{}, err
		}
		if rp := p.next(); rp.kind != "rp" {
			return operand{}, p.errf("expected ')' at column %d", rp.pos+1)
		}
		return o, nil
	case "lb":
		list := Val{T: listOf(TAny)}
		for p.peek().kind != "rb" {
			e, err := p.parseOperand()
			if err != nil {
				return operand{}, err
			}
			if !e.isLit() || e.lit.T.Kind == TList {
				return operand{}, &errUnsupported{"a list holds only plain values"}
			}
			if list.T.Elem == TAny {
				list.T.Elem = e.lit.T.Kind
			} else if list.T.Elem != e.lit.T.Kind {
				return operand{}, p.errf("a list mixes %s and %s values", list.T.Elem, e.lit.T.Kind)
			}
			list.L = append(list.L, *e.lit)
			if p.peek().kind == "comma" {
				p.next()
			} else if p.peek().kind != "rb" {
				return operand{}, p.errf("expected ',' or ']' at column %d", p.peek().pos+1)
			}
		}
		p.next()
		return operand{lit: &list}, nil
	case "ident":
		low := strings.ToLower(t.text)
		if low == "true" || low == "false" {
			return operand{lit: &Val{T: tBool, B: low == "true"}}, nil
		}
		if p.peek().kind == "lp" { // function call
			if low == "regex" {
				p.next()
				arg := p.next()
				if arg.kind != "str" || p.next().kind != "rp" {
					return operand{}, &errUnsupported{"regex() takes one string"}
				}
				return operand{lit: &Val{T: tString, S: arg.text}}, nil
			}
			if _, ok := transformSpecs[low]; !ok {
				return operand{}, &errUnsupported{fmt.Sprintf("function %s() is outside the typed grammar", t.text)}
			}
			p.next()
			arg, err := p.parseAtom()
			if err != nil {
				return operand{}, err
			}
			if arg.isLit() || arg.transform != "" || !arg.plain() {
				return operand{}, &errUnsupported{"a transform applies to one plain field"}
			}
			if rp := p.next(); rp.kind != "rp" {
				return operand{}, p.errf("expected ')' at column %d", rp.pos+1)
			}
			arg.transform = low
			return arg, nil
		}
		return operand{path: t.text}, nil
	}
	return operand{}, p.errf("unexpected %q at column %d", t.text, t.pos+1)
}

var cmpWords = map[string]Op{
	"==": OpEq, "!=": OpNe, "<": OpLt, "<=": OpLe, ">": OpGt, ">=": OpGe,
}

var wordOps = map[string]Op{
	"in": OpIn, "not_in": OpNotIn, "contains": OpContains, "not_contains": OpNotContains,
	"has_any": OpHasAny, "has_all": OpHasAll, "has_none": OpHasNone,
	"starts_with": OpStartsWith, "ends_with": OpEndsWith, "glob": OpGlob, "matches": OpMatches,
	"in_cidr": OpInCIDR, "not_in_cidr": OpNotInCIDR, "subset_of": OpSubsetOf,
	"before": OpBefore, "after": OpAfter, "within_last": OpWithinLast, "older_than": OpOlderThan,
}

var flipCmp = map[Op]Op{OpEq: OpEq, OpNe: OpNe, OpLt: OpGt, OpLe: OpGe, OpGt: OpLt, OpGe: OpLe}

func (p *exprParser) parseComparison() (Cond, error) {
	left, err := p.parseOperand()
	if err != nil {
		return nil, err
	}
	t := p.peek()
	var op Op
	haveOp := false
	switch {
	case t.kind == "op" && cmpWords[t.text] != "":
		op, haveOp = cmpWords[t.text], true
		p.next()
	case t.kind == "ident":
		w := strings.ToLower(t.text)
		switch {
		case w == "not" && p.toks[p.pos+1].kind == "ident" && strings.EqualFold(p.toks[p.pos+1].text, "in"):
			p.next()
			p.next()
			op, haveOp = OpNotIn, true
		case wordOps[w] != "":
			op, haveOp = wordOps[w], true
			p.next()
		case w == "exists" || w == "missing" || w == "empty" || w == "not_empty":
			p.next()
			return p.finishUnary(left, Op(w))
		case w == "between":
			p.next()
			return p.finishBetween(left)
		}
	}
	if !haveOp { // a bare operand: a boolean field or constant
		if left.isLit() {
			if left.lit.T.Kind != TBool {
				return nil, p.errf("a bare %s is not a condition", left.lit.T)
			}
			return &CConst{Name: left.lit.String(), Value: left.lit.B}, nil
		}
		return p.finishUnary(left, OpIsTrue)
	}
	right, err := p.parseOperand()
	if err != nil {
		return nil, err
	}
	return p.finishBinary(left, op, right)
}

// continuesOperand reports whether the next token extends the expression just
// read into a larger operand or comparison.
func (p *exprParser) continuesOperand() bool {
	t := p.peek()
	switch t.kind {
	case "op":
		return t.text != "&&" && t.text != "||"
	case "ident":
		w := strings.ToLower(t.text)
		return wordOps[w] != "" || w == "between" || w == "exists" || w == "missing" || w == "empty" || w == "not_empty"
	}
	return false
}

func (p *exprParser) specBase(o operand, op Op) checkSpec {
	return checkSpec{
		field: o.path, transform: o.transform, op: op, missing: p.missing, hint: p.hint,
		errf: func(format string, args ...any) error { return p.errf(format, args...) },
	}
}

func (p *exprParser) build(sp checkSpec) (Cond, error) {
	c, err := p.cc.makeCheck(sp)
	if err != nil {
		return nil, err
	}
	c.Name = c.String()
	return c, nil
}

func (p *exprParser) finishUnary(o operand, op Op) (Cond, error) {
	if o.isLit() {
		return nil, p.errf("%s applies to a field, not a literal", op)
	}
	if !o.plain() {
		return nil, &errUnsupported{"arithmetic before " + string(op)}
	}
	return p.build(p.specBase(o, op))
}

func (p *exprParser) finishBetween(left operand) (Cond, error) {
	lo, err := p.parseOperand()
	if err != nil {
		return nil, err
	}
	if !p.isWord("and") {
		return nil, p.errf("between needs `and` between its bounds")
	}
	p.next()
	hi, err := p.parseOperand()
	if err != nil {
		return nil, err
	}
	if left.isLit() || !lo.isLit() || !hi.isLit() || !left.plain() {
		return nil, &errUnsupported{"between with a computed bound or an adjusted field"}
	}
	sp := p.specBase(left, OpBetween)
	sp.min, sp.max = lo.lit, hi.lit
	return p.build(sp)
}

// shiftLiteral solves `mul*x + add (+ addDur) OP v` for x by moving the
// adjustment to the literal. Ordering comparisons flip when mul is negative.
func (p *exprParser) shiftLiteral(left operand, op Op, v Val) (Val, Op, error) {
	timeOp := op == OpBefore || op == OpAfter
	if flipCmp[op] == "" && !timeOp {
		return v, op, &errUnsupported{"arithmetic before " + string(op)}
	}
	if timeOp && (left.scaled || left.add != 0) {
		return v, op, &errUnsupported{"scaling a time"}
	}
	if left.addDur != 0 {
		switch v.T.Kind {
		case TDuration:
			v.D -= left.addDur
		case TString: // a time written as text
			tm, ok := asTime(v.S)
			if !ok {
				return v, op, p.errf("%q is not a time", v.S)
			}
			v = Val{T: tTime, Tm: tm.Add(-left.addDur)}
		case TTime:
			v.Tm = v.Tm.Add(-left.addDur)
		default:
			return v, op, &errUnsupported{"a duration adjustment against a " + v.T.String()}
		}
	}
	if left.scaled || left.add != 0 {
		m := left.factor()
		if m == 0 {
			return v, op, &errUnsupported{"multiplication by zero"}
		}
		switch v.T.Kind {
		case TNumber:
			v.N = (v.N - left.add) / m
		case TDuration: // age(x) * 2 > 5h  =>  age(x) > 2.5h
			if left.add != 0 {
				return v, op, &errUnsupported{"adding a number to a duration"}
			}
			v.D = scaleDur(v.D, 1/m)
		default:
			return v, op, &errUnsupported{"numeric arithmetic against a " + v.T.String()}
		}
		if m < 0 {
			op = flipCmp[op]
		}
	}
	return v, op, nil
}

func (p *exprParser) finishBinary(left operand, op Op, right operand) (Cond, error) {
	switch {
	case left.isLit() && right.isLit():
		return p.fold(left, op, right)
	case left.isLit(): // 3 < subject.level, or "admin" in subject.roles
		switch {
		case flipCmp[op] != "":
			left, right, op = right, left, flipCmp[op]
		case op == OpIn && right.plain():
			left, right, op = right, left, OpContains
		case op == OpNotIn && right.plain():
			left, right, op = right, left, OpNotContains
		default:
			return nil, &errUnsupported{"a literal on the left of " + string(op)}
		}
	}
	sp := p.specBase(left, op)
	if right.isLit() {
		v := *right.lit
		if !left.plain() {
			var err error
			if v, op, err = p.shiftLiteral(left, op, v); err != nil {
				return nil, err
			}
			sp.op = op
		}
		sp.value = &v
		return p.build(sp)
	}
	if right.transform != "" {
		return nil, &errUnsupported{"a transform on the right-hand side"}
	}
	// field against field: fold both adjustments into scale and offset on `to`
	if left.scaled {
		return nil, &errUnsupported{"a scaled field on the left of a field comparison"}
	}
	if !right.plain() && flipCmp[op] == "" {
		return nil, &errUnsupported{"arithmetic before " + string(op)}
	}
	sp.to = right.path
	if right.scaled {
		f := right.mul
		sp.scale = &f
	}
	if off := right.add - left.add; off != 0 {
		sp.offset = &Val{T: tNumber, N: off}
	}
	if d := right.addDur - left.addDur; d != 0 {
		sp.offset = &Val{T: tDuration, D: d}
	}
	if right.add-left.add != 0 && right.addDur-left.addDur != 0 {
		return nil, &errUnsupported{"mixing number and duration adjustments"}
	}
	return p.build(sp)
}

// fold evaluates a comparison of two literals now.
func (p *exprParser) fold(l operand, op Op, r operand) (Cond, error) {
	c := &CCheck{Op: op}
	if op == OpMatches {
		re, err := compileRegex(r.lit.S)
		if err != nil {
			return nil, p.errf("%v", err)
		}
		c.re = re
	}
	ok, err := applyOp(op, c, *l.lit, *r.lit, p.cc.e.now())
	if err != nil {
		return nil, &errUnsupported{err.Error()}
	}
	return &CConst{Name: fmt.Sprintf("%s %s %s", l.lit, op, r.lit), Value: ok}, nil
}

// exprNode builds an `expr "name" { source `...` }` node of a condition tree.
func (cc *condCtx) exprNode(b typedBlock) (Cond, error) {
	if err := unknownKeys(b, exprAttrs, false); err != nil {
		return nil, cc.fail(b, "%v (an expr node takes: source, missing, hint)", err)
	}
	src := str(b.Body, "source")
	if src == "" {
		return nil, cc.fail(b, "an expr node needs `source`, the expression text")
	}
	missing := StUnknown
	if m := str(b.Body, "missing"); m != "" {
		st, ok := ParseStatus(m)
		if !ok || (st != StUnknown && st != StFail && st != StPass) {
			return nil, cc.fail(b, "`missing` must be unknown, fail or pass, got %q", m)
		}
		missing = st
	}
	c, err := cc.compileStringCond(src, missing, str(b.Body, "hint"))
	if err != nil {
		return nil, cc.fail(b, "%v", err)
	}
	return &CGroup{Name: b.ID, Kind: GAll, Kids: []Cond{c}}, nil
}

// buildExpressionRoot compiles a string condition outside a block tree (a rule
// with `expr`, a conditional's `when`, an `assume` string).
func (e *Engine) buildExpressionRoot(src, where string, missing Status) (Cond, error) {
	cc := &condCtx{e: e, where: where, bound: map[string]Type{}}
	c, err := cc.compileStringCond(src, missing, "")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	return c, nil
}

// buildLegacyWhen converts BCL's own `when { all { ... } }` tree, whose leaves
// are expression lines, into a typed condition.
func (e *Engine) buildLegacyWhen(when map[string]any, where string, missing Status) (Cond, error) {
	cc := &condCtx{e: e, where: where, bound: map[string]Type{}}
	var conv func(c map[string]any) (Cond, error)
	conv = func(c map[string]any) (Cond, error) {
		op, _ := c["op"].(string)
		if x, ok := c["expr"]; ok && (op == "expr" || op == "") {
			src, _ := asString(x)
			return cc.compileStringCond(src, missing, "")
		}
		var kids []Cond
		for _, k := range asList(c["children"]) {
			m, ok := k.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("malformed condition")
			}
			kc, err := conv(m)
			if err != nil {
				return nil, err
			}
			kids = append(kids, kc)
		}
		if len(kids) == 0 {
			return nil, fmt.Errorf("an empty %s group", op)
		}
		switch op {
		case "any":
			return &CGroup{Name: "any", Kind: GAny, Kids: kids}, nil
		case "not":
			return &CGroup{Name: "not", Kind: GNot, Kids: kids}, nil
		}
		return &CGroup{Name: "all", Kind: GAll, Kids: kids}, nil
	}
	root, err := conv(when)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	return root, nil
}
