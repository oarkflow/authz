package fabric

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Pred is a residual predicate over resource fields. Filter mode partially
// evaluates a policy for a subject and action; everything that depends only on
// the subject, the environment or other facts folds into constants, and what
// remains is a Pred the data layer can push into a query.
type Pred interface {
	String() string
}

// PTrue matches every row.
type PTrue struct{}

// PFalse matches no row.
type PFalse struct{}

// PAnd is a conjunction.
type PAnd struct{ Kids []Pred }

// POr is a disjunction.
type POr struct{ Kids []Pred }

// PNot is a negation.
type PNot struct{ Kid Pred }

// PCmp compares a resource field with a constant.
type PCmp struct {
	Field string
	Op    string // eq ne lt le gt ge
	Value any
}

// PIn tests a resource field for membership in a constant set.
type PIn struct {
	Field  string
	Values []any
}

// PLike matches a resource field against a SQL LIKE pattern (escape is '\\').
type PLike struct {
	Field   string
	Pattern string
}

// PNull tests whether a resource field is absent (IS NULL) or present.
type PNull struct {
	Field  string
	IsNull bool
}

// PColCmp compares two resource fields with each other.
type PColCmp struct {
	Left  string
	Op    string
	Right string
}

// likeFromGlob converts a glob ("*" any run, "?" one character) to a LIKE
// pattern, escaping the characters LIKE treats specially.
func likeFromGlob(field, g string) PLike {
	return PLike{Field: field, Pattern: globToLike(g)}
}

// likeLiteral builds a LIKE pattern that matches a literal substring, prefix
// or suffix (mode "contains", "prefix" or "suffix").
func likeLiteral(field, mode, lit string) PLike {
	esc := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(lit)
	switch mode {
	case "prefix":
		esc += "%"
	case "suffix":
		esc = "%" + esc
	default:
		esc = "%" + esc + "%"
	}
	return PLike{Field: field, Pattern: esc}
}

// POpaque stands for a rule that could not be reduced to a predicate. It makes
// a filter incomplete: callers must re-check the surviving rows with Check.
type POpaque struct {
	Rule string
	Expr string
}

func (PTrue) String() string  { return "TRUE" }
func (PFalse) String() string { return "FALSE" }
func (p PAnd) String() string { return joinPred(p.Kids, " AND ") }
func (p POr) String() string  { return joinPred(p.Kids, " OR ") }
func (p PNot) String() string { return "NOT (" + p.Kid.String() + ")" }
func (p PCmp) String() string {
	return fmt.Sprintf("%s %s %s", p.Field, cmpSymbol(p.Op), literal(p.Value))
}
func (p PIn) String() string {
	parts := make([]string, len(p.Values))
	for i, v := range p.Values {
		parts[i] = literal(v)
	}
	return fmt.Sprintf("%s IN (%s)", p.Field, strings.Join(parts, ", "))
}
func (p PLike) String() string { return fmt.Sprintf("%s LIKE '%s'", p.Field, p.Pattern) }
func (p PNull) String() string {
	if p.IsNull {
		return p.Field + " IS NULL"
	}
	return p.Field + " IS NOT NULL"
}
func (p PColCmp) String() string { return fmt.Sprintf("%s %s %s", p.Left, cmpSymbol(p.Op), p.Right) }
func (p POpaque) String() string { return fmt.Sprintf("<rule %s: %s>", p.Rule, p.Expr) }

func joinPred(kids []Pred, sep string) string {
	parts := make([]string, len(kids))
	for i, k := range kids {
		switch k.(type) {
		case PAnd, POr:
			parts[i] = "(" + k.String() + ")"
		default:
			parts[i] = k.String()
		}
	}
	return strings.Join(parts, sep)
}

func cmpSymbol(op string) string {
	switch op {
	case "eq":
		return "="
	case "ne":
		return "<>"
	case "lt":
		return "<"
	case "le":
		return "<="
	case "gt":
		return ">"
	case "ge":
		return ">="
	}
	return op
}

func literal(v any) string {
	switch t := v.(type) {
	case string:
		return "'" + strings.ReplaceAll(t, "'", "''") + "'"
	case nil:
		return "NULL"
	case time.Time:
		return "'" + t.UTC().Format(time.RFC3339) + "'"
	}
	return fmt.Sprint(v)
}

func globToLike(g string) string {
	g = strings.ReplaceAll(g, "%", `\%`)
	g = strings.ReplaceAll(g, "_", `\_`)
	g = strings.ReplaceAll(g, "*", "%")
	return strings.ReplaceAll(g, "?", "_")
}

// Smart constructors fold constants as they build.

func pAnd(kids ...Pred) Pred {
	var out []Pred
	for _, k := range kids {
		switch t := k.(type) {
		case PTrue:
			continue
		case PFalse:
			return PFalse{}
		case PAnd:
			out = append(out, t.Kids...)
		default:
			out = append(out, k)
		}
	}
	out = intersectIns(dedupePreds(out))
	for _, k := range out {
		if _, ok := k.(PFalse); ok {
			return PFalse{}
		}
	}
	switch len(out) {
	case 0:
		return PTrue{}
	case 1:
		return out[0]
	}
	return PAnd{out}
}

// dedupePreds drops structurally identical terms.
func dedupePreds(kids []Pred) []Pred {
	seen := map[string]bool{}
	out := kids[:0:0]
	for _, k := range kids {
		key := k.String()
		if !seen[key] {
			seen[key] = true
			out = append(out, k)
		}
	}
	return out
}

// intersectIns folds several "field IN (...)" terms on the same field into one
// term holding the intersection, so "reachable AND consented" becomes a single
// set. An empty intersection is FALSE.
func intersectIns(kids []Pred) []Pred {
	first := map[string]int{}
	var out []Pred
	for _, k := range kids {
		in, ok := k.(PIn)
		if !ok {
			out = append(out, k)
			continue
		}
		i, seen := first[in.Field]
		if !seen {
			first[in.Field] = len(out)
			out = append(out, in)
			continue
		}
		prev := out[i].(PIn)
		keep := map[string]bool{}
		for _, v := range in.Values {
			keep[fmt.Sprint(v)] = true
		}
		var vals []any
		for _, v := range prev.Values {
			if keep[fmt.Sprint(v)] {
				vals = append(vals, v)
			}
		}
		if len(vals) == 0 {
			return []Pred{PFalse{}}
		}
		out[i] = PIn{Field: in.Field, Values: vals}
	}
	return out
}

func pOr(kids ...Pred) Pred {
	var out []Pred
	for _, k := range kids {
		switch t := k.(type) {
		case PFalse:
			continue
		case PTrue:
			return PTrue{}
		case POr:
			out = append(out, t.Kids...)
		default:
			out = append(out, k)
		}
	}
	out = dedupePreds(out)
	switch len(out) {
	case 0:
		return PFalse{}
	case 1:
		return out[0]
	}
	return POr{out}
}

func pNot(k Pred) Pred {
	switch t := k.(type) {
	case PTrue:
		return PFalse{}
	case PFalse:
		return PTrue{}
	case PNot:
		return t.Kid
	}
	return PNot{k}
}

// predOf turns a (status, residual) pair from a rule into a single predicate.
// Only a full Pass counts as granting; challenged and pending outcomes need
// something the data layer cannot express, so they exclude rows unless the
// caller opted in with includeConditional.
func predOf(s Status, p Pred, includeConditional bool) Pred {
	switch s {
	case StPass:
		if p == nil {
			return PTrue{}
		}
		return p
	case StChallenge, StPending:
		if includeConditional {
			if p == nil {
				return PTrue{}
			}
			return p
		}
	}
	return PFalse{}
}

// hasOpaque reports whether a predicate contains an unreduced rule.
func hasOpaque(p Pred) bool {
	switch t := p.(type) {
	case POpaque:
		return true
	case PAnd:
		for _, k := range t.Kids {
			if hasOpaque(k) {
				return true
			}
		}
	case POr:
		for _, k := range t.Kids {
			if hasOpaque(k) {
				return true
			}
		}
	case PNot:
		return hasOpaque(t.Kid)
	case PQuant:
		return hasOpaque(t.Pass) || hasOpaque(t.Fail)
	}
	return false
}

// SQL is a rendered predicate.
type SQL struct {
	Text  string
	Args  []any
	Exact bool // false when the SQL over-approximates because of opaque rules
}

var identPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)

// PredFields lists the resource fields a predicate mentions.
func PredFields(p Pred) []string {
	set := map[string]bool{}
	var walk func(p Pred)
	walk = func(p Pred) {
		switch t := p.(type) {
		case PCmp:
			set[t.Field] = true
		case PIn:
			set[t.Field] = true
		case PLike:
			set[t.Field] = true
		case PNull:
			set[t.Field] = true
		case PRegex:
			set[t.Field] = true
		case PArr:
			set[t.Field] = true
		case PCIDR:
			set[t.Field] = true
		case PQuant:
			set[t.Field] = true
		case PColCmp:
			set[t.Left] = true
			set[t.Right] = true
		case PAnd:
			for _, k := range t.Kids {
				walk(k)
			}
		case POr:
			for _, k := range t.Kids {
				walk(k)
			}
		case PNot:
			walk(t.Kid)
		}
	}
	walk(p)
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}
