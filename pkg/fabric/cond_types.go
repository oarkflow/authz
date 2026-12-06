package fabric

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

// This file defines the typed condition model.
//
// A condition is a tree, not a string. Leaves are `check`s that compare a
// typed field with a typed value (or with another field); inner nodes are the
// logical groups all, any, none, not and atleast, or the quantifiers some and
// every over a list. Every node has a name, which labels it in proofs and in
// "what would make this pass" hints. Because the tree is data, the engine can
// type-check it at load time, evaluate it with three-valued logic, explain it
// leaf by leaf, push it into a query, and reason about it statically.

// TKind is the kind of a value.
type TKind int8

const (
	TAny TKind = iota
	TString
	TNumber
	TBool
	TTime
	TDuration
	TList
	TObject
)

// Type is a value type. Lists carry the kind of their elements.
type Type struct {
	Kind TKind
	Elem TKind
}

var (
	tAny      = Type{Kind: TAny}
	tString   = Type{Kind: TString}
	tNumber   = Type{Kind: TNumber}
	tBool     = Type{Kind: TBool}
	tTime     = Type{Kind: TTime}
	tDuration = Type{Kind: TDuration}
	tObject   = Type{Kind: TObject}
)

func listOf(k TKind) Type { return Type{Kind: TList, Elem: k} }

func (k TKind) String() string {
	switch k {
	case TString:
		return "string"
	case TNumber:
		return "number"
	case TBool:
		return "bool"
	case TTime:
		return "time"
	case TDuration:
		return "duration"
	case TList:
		return "list"
	case TObject:
		return "object"
	}
	return "any"
}

func (t Type) String() string {
	if t.Kind == TList {
		if t.Elem == TAny {
			return "list"
		}
		return t.Elem.String() + "_list"
	}
	return t.Kind.String()
}

// parseType parses the spelling used in fact_schema blocks.
func parseType(s string) (Type, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "string", "text":
		return tString, true
	case "number", "int", "integer", "float":
		return tNumber, true
	case "bool", "boolean":
		return tBool, true
	case "time", "datetime", "timestamp":
		return tTime, true
	case "duration":
		return tDuration, true
	case "object", "map":
		return tObject, true
	case "any":
		return tAny, true
	case "list", "array":
		return listOf(TAny), true
	case "string_list", "strings":
		return listOf(TString), true
	case "number_list", "numbers":
		return listOf(TNumber), true
	case "bool_list":
		return listOf(TBool), true
	case "time_list":
		return listOf(TTime), true
	}
	return tAny, false
}

// compatible reports whether a value of type a can be used where b is wanted.
// "any" is compatible with everything: untyped data is checked at run time.
func compatible(a, b Type) bool {
	if a.Kind == TAny || b.Kind == TAny {
		return true
	}
	if a.Kind != b.Kind {
		return false
	}
	if a.Kind == TList && a.Elem != TAny && b.Elem != TAny {
		return a.Elem == b.Elem
	}
	return true
}

// Val is a typed literal.
type Val struct {
	T  Type
	S  string
	N  float64
	B  bool
	Tm time.Time
	D  time.Duration
	L  []Val
}

func (v Val) String() string {
	switch v.T.Kind {
	case TString:
		return fmt.Sprintf("%q", v.S)
	case TNumber:
		return trimFloat(v.N)
	case TBool:
		return fmt.Sprint(v.B)
	case TTime:
		return v.Tm.UTC().Format(time.RFC3339)
	case TDuration:
		return v.D.String()
	case TList:
		parts := make([]string, len(v.L))
		for i, e := range v.L {
			parts[i] = e.String()
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	return "null"
}

func trimFloat(f float64) string {
	s := fmt.Sprintf("%g", f)
	return s
}

// raw converts a typed value to a plain Go value (for predicates and SQL).
func (v Val) raw() any {
	switch v.T.Kind {
	case TString:
		return v.S
	case TNumber:
		return v.N
	case TBool:
		return v.B
	case TTime:
		return v.Tm.UTC().Format(time.RFC3339)
	case TDuration:
		return v.D.String()
	case TList:
		out := make([]any, len(v.L))
		for i, e := range v.L {
			out[i] = e.raw()
		}
		return out
	}
	return nil
}

// valFromBCL converts a decoded BCL value into a typed value.
func valFromBCL(raw any) (Val, error) {
	switch t := raw.(type) {
	case string:
		return Val{T: tString, S: t}, nil
	case bool:
		return Val{T: tBool, B: t}, nil
	case int64, int, int32, float64, float32, uint64:
		f, _ := asFloat(t)
		return Val{T: tNumber, N: f}, nil
	case map[string]any:
		if s, ok := t["$duration"].(string); ok {
			d, err := parseDuration(s)
			if err != nil {
				return Val{}, fmt.Errorf("invalid duration %q", s)
			}
			return Val{T: tDuration, D: d}, nil
		}
		if s, ok := t["$datetime"].(string); ok {
			tm, ok := asTime(s)
			if !ok {
				return Val{}, fmt.Errorf("invalid time %q", s)
			}
			return Val{T: tTime, Tm: tm}, nil
		}
		return Val{}, fmt.Errorf("an object is not a valid condition value")
	case []any:
		out := Val{T: listOf(TAny)}
		for _, e := range t {
			ev, err := valFromBCL(e)
			if err != nil {
				return Val{}, err
			}
			if ev.T.Kind == TList {
				return Val{}, fmt.Errorf("nested lists are not supported in conditions")
			}
			if out.T.Elem == TAny {
				out.T.Elem = ev.T.Kind
			} else if out.T.Elem != ev.T.Kind {
				return Val{}, fmt.Errorf("a list mixes %s and %s values", out.T.Elem, ev.T.Kind)
			}
			out.L = append(out.L, ev)
		}
		return out, nil
	case []string:
		return valFromBCL(toAnySlice(t))
	case nil:
		return Val{}, fmt.Errorf("null is not a valid condition value; use the exists or missing operator")
	}
	return Val{}, fmt.Errorf("unsupported value %v (%T)", raw, raw)
}

// coerceVal converts a literal to a wanted type where a lossless conversion
// exists (text to time, text to duration, a number to a number list of one).
func coerceVal(v Val, want Type) (Val, error) {
	if compatible(v.T, want) && !(v.T.Kind == TString && (want.Kind == TTime || want.Kind == TDuration)) {
		if want.Kind == TList && want.Elem == TTime && v.T.Kind == TList {
			return coerceList(v, TTime)
		}
		return v, nil
	}
	switch {
	case v.T.Kind == TString && want.Kind == TTime:
		tm, ok := asTime(v.S)
		if !ok {
			return v, fmt.Errorf("%q is not a time (RFC 3339)", v.S)
		}
		return Val{T: tTime, Tm: tm}, nil
	case v.T.Kind == TString && want.Kind == TDuration:
		d, err := parseDuration(v.S)
		if err != nil {
			return v, fmt.Errorf("%q is not a duration", v.S)
		}
		return Val{T: tDuration, D: d}, nil
	case v.T.Kind == TList && want.Kind == TList:
		return coerceList(v, want.Elem)
	}
	return v, fmt.Errorf("a %s value is given where %s is expected", v.T, want)
}

func coerceList(v Val, elem TKind) (Val, error) {
	out := Val{T: listOf(elem)}
	for _, e := range v.L {
		ce, err := coerceVal(e, Type{Kind: elem})
		if err != nil {
			return v, err
		}
		out.L = append(out.L, ce)
	}
	return out, nil
}

// Op is a comparison operator of a check.
type Op string

const (
	OpEq          Op = "eq"
	OpNe          Op = "ne"
	OpLt          Op = "lt"
	OpLe          Op = "le"
	OpGt          Op = "gt"
	OpGe          Op = "ge"
	OpIn          Op = "in"
	OpNotIn       Op = "not_in"
	OpContains    Op = "contains"
	OpNotContains Op = "not_contains"
	OpHasAny      Op = "has_any"
	OpHasAll      Op = "has_all"
	OpHasNone     Op = "has_none"
	OpStartsWith  Op = "starts_with"
	OpEndsWith    Op = "ends_with"
	OpMatches     Op = "matches"
	OpGlob        Op = "glob"
	OpBetween     Op = "between"
	OpExists      Op = "exists"
	OpMissing     Op = "missing"
	OpEmpty       Op = "empty"
	OpNotEmpty    Op = "not_empty"
	OpIsTrue      Op = "is_true"
	OpIsFalse     Op = "is_false"
	OpBefore      Op = "before"
	OpAfter       Op = "after"
	OpWithinLast  Op = "within_last"
	OpOlderThan   Op = "older_than"
	OpInCIDR      Op = "in_cidr"
	OpNotInCIDR   Op = "not_in_cidr"
	OpSubsetOf    Op = "subset_of"
)

// operand shapes
const (
	shapeNone    = iota // no operand
	shapeValue          // value or to
	shapeBetween        // min and max
)

type opSpec struct {
	shape int
	// left says whether the field's type is acceptable.
	left func(Type) bool
	// right gives the type the operand must have, given the field's type.
	right func(left Type) Type
	text  string // how the operator reads in explanations
}

func isScalar(t Type) bool { return t.Kind != TList && t.Kind != TObject }
func isOrderable(t Type) bool {
	switch t.Kind {
	case TNumber, TString, TTime, TDuration, TAny:
		return true
	}
	return false
}
func isListish(t Type) bool { return t.Kind == TList || t.Kind == TAny }
func isStringish(t Type) bool {
	return t.Kind == TString || t.Kind == TAny
}

func sameAsLeft(l Type) Type { return l }
func elemOf(l Type) Type {
	if l.Kind == TList {
		return Type{Kind: l.Elem}
	}
	return tAny
}

var opSpecs = map[Op]opSpec{
	OpEq:    {shapeValue, func(t Type) bool { return isScalar(t) || t.Kind == TAny }, sameAsLeft, "=="},
	OpNe:    {shapeValue, func(t Type) bool { return isScalar(t) || t.Kind == TAny }, sameAsLeft, "!="},
	OpLt:    {shapeValue, isOrderable, sameAsLeft, "<"},
	OpLe:    {shapeValue, isOrderable, sameAsLeft, "<="},
	OpGt:    {shapeValue, isOrderable, sameAsLeft, ">"},
	OpGe:    {shapeValue, isOrderable, sameAsLeft, ">="},
	OpIn:    {shapeValue, func(t Type) bool { return isScalar(t) || t.Kind == TAny }, func(l Type) Type { return listOf(l.Kind) }, "in"},
	OpNotIn: {shapeValue, func(t Type) bool { return isScalar(t) || t.Kind == TAny }, func(l Type) Type { return listOf(l.Kind) }, "not in"},
	OpContains: {shapeValue, func(t Type) bool { return isListish(t) || isStringish(t) }, func(l Type) Type {
		if l.Kind == TString {
			return tString
		}
		return elemOf(l)
	}, "contains"},
	OpNotContains: {shapeValue, func(t Type) bool { return isListish(t) || isStringish(t) }, func(l Type) Type {
		if l.Kind == TString {
			return tString
		}
		return elemOf(l)
	}, "does not contain"},
	OpHasAny:     {shapeValue, isListish, func(l Type) Type { return listOf(l.Elem) }, "has any of"},
	OpHasAll:     {shapeValue, isListish, func(l Type) Type { return listOf(l.Elem) }, "has all of"},
	OpHasNone:    {shapeValue, isListish, func(l Type) Type { return listOf(l.Elem) }, "has none of"},
	OpStartsWith: {shapeValue, isStringish, func(Type) Type { return tString }, "starts with"},
	OpEndsWith:   {shapeValue, isStringish, func(Type) Type { return tString }, "ends with"},
	OpMatches:    {shapeValue, isStringish, func(Type) Type { return tString }, "matches"},
	OpGlob:       {shapeValue, isStringish, func(Type) Type { return tString }, "matches the pattern"},
	OpBetween:    {shapeBetween, isOrderable, sameAsLeft, "is between"},
	OpExists:     {shapeNone, func(Type) bool { return true }, nil, "exists"},
	OpMissing:    {shapeNone, func(Type) bool { return true }, nil, "is missing"},
	OpEmpty:      {shapeNone, func(t Type) bool { return isListish(t) || isStringish(t) || t.Kind == TObject }, nil, "is empty"},
	OpNotEmpty:   {shapeNone, func(t Type) bool { return isListish(t) || isStringish(t) || t.Kind == TObject }, nil, "is not empty"},
	OpIsTrue:     {shapeNone, func(t Type) bool { return t.Kind == TBool || t.Kind == TAny }, nil, "is true"},
	OpIsFalse:    {shapeNone, func(t Type) bool { return t.Kind == TBool || t.Kind == TAny }, nil, "is false"},
	OpBefore:     {shapeValue, func(t Type) bool { return t.Kind == TTime || t.Kind == TAny }, func(Type) Type { return tTime }, "is before"},
	OpAfter:      {shapeValue, func(t Type) bool { return t.Kind == TTime || t.Kind == TAny }, func(Type) Type { return tTime }, "is after"},
	OpWithinLast: {shapeValue, func(t Type) bool { return t.Kind == TTime || t.Kind == TAny }, func(Type) Type { return tDuration }, "is within the last"},
	OpOlderThan:  {shapeValue, func(t Type) bool { return t.Kind == TTime || t.Kind == TAny }, func(Type) Type { return tDuration }, "is older than"},
	OpInCIDR:     {shapeValue, isStringish, func(Type) Type { return listOf(TString) }, "is inside the network"},
	OpNotInCIDR:  {shapeValue, isStringish, func(Type) Type { return listOf(TString) }, "is outside the network"},
	OpSubsetOf:   {shapeValue, isListish, func(l Type) Type { return listOf(l.Elem) }, "is a subset of"},
}

// transformSpec describes a function applied to a field before it is compared.
type transformSpec struct {
	// in is the type the field must have; out is the type of the result.
	in  Type
	out func(in Type) Type
}

var transformSpecs = map[string]transformSpec{
	"len":           {tAny, func(Type) Type { return tNumber }},
	"count":         {tAny, func(Type) Type { return tNumber }},
	"lower":         {tString, func(Type) Type { return tString }},
	"upper":         {tString, func(Type) Type { return tString }},
	"trim":          {tString, func(Type) Type { return tString }},
	"abs":           {tNumber, func(Type) Type { return tNumber }},
	"hour":          {tTime, func(Type) Type { return tNumber }},
	"minute_of_day": {tTime, func(Type) Type { return tNumber }},
	"weekday":       {tTime, func(Type) Type { return tString }},
	"date":          {tTime, func(Type) Type { return tString }},
	"age":           {tTime, func(Type) Type { return tDuration }},
	"sum":           {listOf(TNumber), func(Type) Type { return tNumber }},
	"min":           {listOf(TNumber), func(Type) Type { return tNumber }},
	"max":           {listOf(TNumber), func(Type) Type { return tNumber }},
	"avg":           {listOf(TNumber), func(Type) Type { return tNumber }},
}

func transformNames() []string {
	out := make([]string, 0, len(transformSpecs))
	for n := range transformSpecs {
		out = append(out, n)
	}
	return sortedStrings(out)
}

func opNames() []string {
	out := make([]string, 0, len(opSpecs))
	for o := range opSpecs {
		out = append(out, string(o))
	}
	return sortedStrings(out)
}

// ---- the tree ---------------------------------------------------------------

// Cond is a node of a condition tree.
type Cond interface {
	// Label is the node's name.
	Label() string
	// String renders the node in a short readable form.
	String() string
	condNode()
}

// GroupKind is the logic of a group node.
type GroupKind string

const (
	GAll      GroupKind = "all"      // every child passes
	GAny      GroupKind = "any"      // at least one passes (also: some)
	GNone     GroupKind = "none"     // no child passes (also: nor)
	GNot      GroupKind = "not"      // not all pass
	GNand     GroupKind = "nand"     // not all pass
	GOne      GroupKind = "one"      // exactly one passes (xor)
	GMajority GroupKind = "majority" // more than half pass
	GAtLeast  GroupKind = "atleast"  // at least K pass
	GAtMost   GroupKind = "atmost"   // at most K pass
	GExactly  GroupKind = "exactly"  // exactly K pass
	GBounded  GroupKind = "bounded"  // between K and K2 pass
	GImplies  GroupKind = "implies"  // premise implies conclusion
	GIff      GroupKind = "iff"      // both pass or both fail
)

// countRange gives the inclusive range of passing children that satisfies a
// counting kind, for n children. Every counting combinator is a range, which is
// what lets one implementation of evaluation, filter reduction and hints serve
// them all.
func countRange(kind GroupKind, k, k2, n int) (lo, hi int, ok bool) {
	switch kind {
	case GAll:
		return n, n, true
	case GAny:
		return 1, n, true
	case GNone:
		return 0, 0, true
	case GNot, GNand:
		return 0, n - 1, true
	case GOne:
		return 1, 1, true
	case GMajority:
		return n/2 + 1, n, true
	case GAtLeast:
		return k, n, true
	case GAtMost:
		return 0, k, true
	case GExactly:
		return k, k, true
	case GBounded:
		return k, k2, true
	}
	return 0, 0, false
}

// aggregate combines child statuses under a kind with three-valued logic: the
// result passes when the count of passing children is in range, fails when it
// is out of range whatever the unknown ones turn out to be, and is unknown
// otherwise.
func aggregate(kind GroupKind, k, k2 int, st []Status) Status {
	switch kind {
	case GImplies:
		return Join(Negate(st[0]), st[1])
	case GIff:
		return Join(Meet(st[0], st[1]), Meet(Negate(st[0]), Negate(st[1])))
	}
	lo, hi, _ := countRange(kind, k, k2, len(st))
	return Meet(kthBest(lo, st), Negate(kthBest(hi+1, st)))
}

// phrase describes a counting kind in words.
func phrase(kind GroupKind, k, k2, n int) string {
	switch kind {
	case GAll:
		return "all"
	case GAny:
		return "at least one"
	case GNone:
		return "none"
	case GNot, GNand:
		return "not all"
	case GOne:
		return "exactly one"
	case GMajority:
		return fmt.Sprintf("a majority (at least %d)", n/2+1)
	case GAtLeast:
		return fmt.Sprintf("at least %d", k)
	case GAtMost:
		return fmt.Sprintf("at most %d", k)
	case GExactly:
		return fmt.Sprintf("exactly %d", k)
	case GBounded:
		return fmt.Sprintf("between %d and %d", k, k2)
	}
	return string(kind)
}

// CGroup combines child conditions.
type CGroup struct {
	Name string
	Kind GroupKind
	K    int // atleast, atmost, exactly, bounded (low)
	K2   int // bounded (high)
	Kids []Cond
}

// CQuant applies a combinator to the elements of a list: the body is evaluated
// with As bound to each element and the results are combined by Kind. Any
// combinator works: some (any), every (all), none, one, majority, atleast,
// atmost, exactly, bounded.
type CQuant struct {
	Name string
	Kind GroupKind
	K    int
	K2   int
	Over string
	As   string
	Body Cond // evaluated with As bound to each element
	// elem is the element type of Over, when known.
	elem Type
	// elemFields declares the fields of the elements when Over is a declared
	// list of objects.
	elemFields map[string]*fieldSchema
}

// CUse includes a named, reusable condition.
type CUse struct {
	Name   string
	Target string
	Body   Cond
}

// CRuleAtom stands for a rule that is not a condition. It exists only inside
// formulas built for analysis, where it is a free proposition.
type CRuleAtom struct {
	Rule string
}

// CCheck is a leaf: one typed comparison.
type CCheck struct {
	Name  string
	Field string
	Op    Op
	// Exactly one of the operand forms is used, by the operator's shape.
	Value Val
	To    string // compare with another field instead of a literal
	Min   Val
	Max   Val
	// Missing says what an absent field means: unknown (the default, fail
	// closed), fail, or pass.
	Missing Status
	Hint    string
	// Transform is a function applied to the field first (len, lower, hour, ...).
	Transform string
	// IgnoreCase compares text without regard to case.
	IgnoreCase bool
	// Scale and Offset adjust the `to` operand: to*Scale+Offset (numbers and
	// durations) or to+Offset (times).
	Scale    float64
	HasScale bool
	OffN     float64
	OffD     time.Duration
	HasOff   bool

	ltype Type // static type of the compared value (after any transform)
	rtype Type // static type of the field before the transform
	re    *regexp.Regexp
	cidrs []*net.IPNet
}

// CConst is a constant condition, from a string expression like `1 == 1`.
type CConst struct {
	Name  string
	Value bool
}

// CExpr is a string expression that falls outside the typed grammar. It is
// evaluated by BCL's expression engine: still supported, but opaque to typing,
// filter pushdown and static analysis.
type CExpr struct {
	Name    string
	Raw     string
	Missing Status
	fields  []string
}

func (*CGroup) condNode()    {}
func (*CQuant) condNode()    {}
func (*CUse) condNode()      {}
func (*CRuleAtom) condNode() {}
func (*CCheck) condNode()    {}
func (*CConst) condNode()    {}
func (*CExpr) condNode()     {}

func (c *CConst) Label() string { return c.Name }
func (c *CExpr) Label() string  { return c.Name }
func (c *CConst) String() string {
	if c.Value {
		return "true"
	}
	return "false"
}
func (c *CExpr) String() string { return c.Raw }

func (c *CGroup) Label() string    { return c.Name }
func (c *CQuant) Label() string    { return c.Name }
func (c *CUse) Label() string      { return c.Name }
func (c *CRuleAtom) Label() string { return c.Rule }
func (c *CCheck) Label() string    { return c.Name }

// leftText is the compared value as written, with any transform.
func (c *CCheck) leftText() string {
	if c.Transform != "" {
		return c.Transform + "(" + c.Field + ")"
	}
	return c.Field
}

func (c *CCheck) toText() string {
	t := c.To
	if c.HasScale {
		t += " * " + trimFloat(c.Scale)
	}
	if c.HasOff {
		if c.OffD != 0 {
			t += " + " + c.OffD.String()
		} else {
			t += " + " + trimFloat(c.OffN)
		}
	}
	return t
}

func (c *CCheck) String() string {
	spec := opSpecs[c.Op]
	ic := ""
	if c.IgnoreCase {
		ic = " (ignoring case)"
	}
	switch {
	case spec.shape == shapeNone:
		return fmt.Sprintf("%s %s", c.leftText(), spec.text)
	case spec.shape == shapeBetween:
		return fmt.Sprintf("%s %s %s and %s", c.leftText(), spec.text, c.Min, c.Max)
	case c.To != "":
		return fmt.Sprintf("%s %s %s%s", c.leftText(), spec.text, c.toText(), ic)
	}
	return fmt.Sprintf("%s %s %s%s", c.leftText(), spec.text, c.Value, ic)
}

func (c *CGroup) String() string {
	parts := make([]string, len(c.Kids))
	for i, k := range c.Kids {
		parts[i] = k.String()
	}
	switch c.Kind {
	case GNot, GNand:
		return "not (" + strings.Join(parts, " and ") + ")"
	case GAny:
		return "(" + strings.Join(parts, " or ") + ")"
	case GAll:
		return "(" + strings.Join(parts, " and ") + ")"
	case GImplies:
		return "(" + parts[0] + " implies " + parts[1] + ")"
	case GIff:
		return "(" + parts[0] + " iff " + parts[1] + ")"
	}
	return fmt.Sprintf("%s of (%s)", phrase(c.Kind, c.K, c.K2, len(c.Kids)), strings.Join(parts, "; "))
}

func (c *CQuant) String() string {
	return fmt.Sprintf("%s element %s of %s satisfies %s", phrase(c.Kind, c.K, c.K2, 0), c.As, c.Over, c.Body)
}

func (c *CUse) String() string      { return "use " + c.Target }
func (c *CRuleAtom) String() string { return "rule " + c.Rule }

// walkCond visits every node, parents before children.
func walkCond(c Cond, fn func(Cond)) {
	if c == nil {
		return
	}
	fn(c)
	switch t := c.(type) {
	case *CGroup:
		for _, k := range t.Kids {
			walkCond(k, fn)
		}
	case *CQuant:
		walkCond(t.Body, fn)
	case *CUse:
		walkCond(t.Body, fn)
	}
}

func okGroupKind(k GroupKind) bool {
	switch k {
	case GAll, GAny, GNone, GNot, GNand, GOne, GMajority, GAtLeast, GAtMost, GExactly, GBounded, GImplies, GIff:
		return true
	}
	return false
}

// condFields lists the field paths a condition reads, excluding variables
// bound by quantifiers, in first-use order.
func condFields(c Cond) []string {
	var out []string
	seen := map[string]bool{}
	var visit func(c Cond, bound map[string]bool)
	add := func(path string, bound map[string]bool) {
		if root, _, _ := strings.Cut(path, "."); bound[root] {
			return
		}
		if !seen[path] {
			seen[path] = true
			out = append(out, path)
		}
	}
	visit = func(c Cond, bound map[string]bool) {
		switch t := c.(type) {
		case *CCheck:
			add(t.Field, bound)
			if t.To != "" {
				add(t.To, bound)
			}
		case *CGroup:
			for _, k := range t.Kids {
				visit(k, bound)
			}
		case *CQuant:
			add(t.Over, bound)
			inner := map[string]bool{t.As: true}
			for k := range bound {
				inner[k] = true
			}
			visit(t.Body, inner)
		case *CUse:
			visit(t.Body, bound)
		case *CExpr:
			for _, f := range t.fields {
				add(f, bound)
			}
		}
	}
	visit(c, map[string]bool{})
	return out
}
