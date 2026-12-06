package fabric

import (
	"fmt"
	"strings"
	"time"

	"github.com/oarkflow/bcl"
)

// Rule is one named, typed check inside a policy. The Kind selects the
// evaluator that interprets Raw, the attributes written in the BCL block.
type Rule struct {
	Name        string
	Kind        string
	Raw         map[string]any
	Fresh       time.Duration // facts older than this make the rule Unknown
	MinConf     float64       // facts less certain than this make the rule Unknown
	Obligations []string      // attached when the rule passes
	OnPending   []string      // attached when the rule is pending approval
	OnChallenge []string      // attached when the rule asks for a step-up
	Needs       []string      // fact paths to resolve before evaluating
	Hint        string        // shown in counterfactuals when the rule fails
	impl        Compiled
	eng         *Engine
}

// Engine returns the engine the rule is being compiled for, so evaluators can
// resolve reusable conditions and schemas.
func (r *Rule) Engine() *Engine { return r.eng }

// Str reads a string attribute.
func (r *Rule) Str(key string) string { return str(r.Raw, key) }

// Strs reads a list-of-strings attribute.
func (r *Rule) Strs(key string) []string { return strs(r.Raw, key) }

// Num reads a numeric attribute.
func (r *Rule) Num(key string, def float64) float64 { return num(r.Raw, key, def) }

// Int reads an integer attribute.
func (r *Rule) Int(key string, def int) int { return integer(r.Raw, key, def) }

// Bool reads a boolean attribute.
func (r *Rule) Bool(key string, def bool) bool { return boolean(r.Raw, key, def) }

// Dur reads a duration attribute.
func (r *Rule) Dur(key string) time.Duration { return dur(r.Raw, key) }

// Sub reads a nested block.
func (r *Rule) Sub(key string) map[string]any { return sub(r.Raw, key) }

// Blocks reads nested named blocks.
func (r *Rule) Blocks(key string) []typedBlock { return nested(r.Raw, key) }

// EvalResult is what an evaluator returns for one rule.
type EvalResult struct {
	Status      Status
	Detail      string
	Hint        string
	Facts       []FactRef
	Entities    []string
	Obligations []string // extra obligations beyond the rule's own
	// Children are proof nodes below the rule, such as the checks of a
	// condition.
	Children []*ProofNode
}

// Compiled is an evaluator bound to one rule's configuration.
type Compiled interface {
	Eval(s *Session, r *Rule) EvalResult
}

// CompiledFunc adapts a function to Compiled.
type CompiledFunc func(s *Session, r *Rule) EvalResult

// Eval implements Compiled.
func (f CompiledFunc) Eval(s *Session, r *Rule) EvalResult { return f(s, r) }

// Evaluator is a pluggable rule type. Implement it to teach the engine a new
// kind of policy (a geofence, a model score, a quota service) and register it
// with Engine.RegisterEvaluator; policies then use `kind <name>`.
type Evaluator interface {
	Kind() string
	Compile(r *Rule) (Compiled, error)
}

// EvaluatorFunc adapts a kind name and compile function to Evaluator.
type EvaluatorFunc struct {
	Name string
	Fn   func(r *Rule) (Compiled, error)
}

// Kind implements Evaluator.
func (e EvaluatorFunc) Kind() string { return e.Name }

// Compile implements Evaluator.
func (e EvaluatorFunc) Compile(r *Rule) (Compiled, error) { return e.Fn(r) }

// Needer is implemented by compiled rules that can say up front which fact
// paths they will read.
type Needer interface {
	Needs() []string
}

// Residualer is implemented by compiled rules that support filter mode: they
// reduce themselves to a status and a predicate over resource fields.
type Residualer interface {
	Residual(s *Session, r *Rule) (Status, Pred)
}

// Committer is implemented by compiled rules with side effects that must only
// happen once a decision is actually enforced (for example recording a hit on
// a rate counter).
type Committer interface {
	Commit(s *Session, r *Rule)
}

// runRule evaluates a rule defensively: a panicking evaluator yields Unknown
// instead of taking the engine down.
func runRule(s *Session, r *Rule) (out *ruleOutcome) {
	out = &ruleOutcome{Name: r.Name}
	defer func() {
		if rec := recover(); rec != nil {
			out.Status = StUnknown
			out.Detail = fmt.Sprintf("evaluator panic: %v", rec)
		}
	}()
	if r.impl == nil {
		out.Status, out.Detail = StUnknown, "rule has no evaluator"
		return out
	}
	res := r.impl.Eval(s, r)
	out.Status = res.Status
	out.Detail = res.Detail
	out.Hint = res.Hint
	if out.Hint == "" {
		out.Hint = r.Hint
	}
	out.Facts = res.Facts
	out.Children = res.Children
	out.Entities = res.Entities
	switch res.Status {
	case StPass:
		out.Obligs = append(out.Obligs, r.Obligations...)
	case StPending:
		out.Obligs = append(out.Obligs, r.OnPending...)
	case StChallenge:
		out.Obligs = append(out.Obligs, r.OnChallenge...)
	}
	out.Obligs = append(out.Obligs, res.Obligations...)
	if res.Status >= StPending && len(res.Entities) > 0 {
		s.Touch(res.Entities...)
	}
	return out
}

// Value resolves an expression (a dotted path or quoted literal), fetching the
// fact from a source when the request did not carry it.
func (s *Session) Value(expr string) (any, bool) {
	if v, ok := s.Lookup(expr); ok {
		return v, true
	}
	s.Resolve([]string{expr})
	return s.Lookup(expr)
}

// ValueString is Value coerced to a string.
func (s *Session) ValueString(expr string) (string, bool) {
	v, ok := s.Value(expr)
	if !ok {
		return "", false
	}
	return fmt.Sprint(v), true
}

// evalBool evaluates a BCL expression against variables.
func (s *Session) evalBool(expr string, vars map[string]any) (bool, error) {
	prog, err := bcl.CompileExpression(expr)
	if err != nil {
		return false, err
	}
	v, err := prog.Eval(vars, &bcl.EvalOptions{
		StrictFunctions: true,
		AllowTime:       true,
		Variables:       vars,
		Now:             func() time.Time { return s.now },
	})
	if err != nil {
		return false, err
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("expression %q is %T, not a boolean", expr, v)
	}
	return b, nil
}

func quoteList(ss []string) string {
	return "[" + strings.Join(ss, ", ") + "]"
}
