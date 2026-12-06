// Package policy registers a small, local policy runtime for Fabric plugins.
// Policy files are JSON: an ordered list of BCL expressions and answers. The
// runtime evaluates expressions with the existing BCL expression engine, so
// policies need no separate evaluator dependency.
package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/authz/pkg/fabric"
	"github.com/oarkflow/bcl"
)

func init() { fabric.RegisterRuntime("policy", newRunner) }

type answer struct {
	Status      string   `json:"status"`
	Detail      string   `json:"detail,omitempty"`
	Hint        string   `json:"hint,omitempty"`
	Obligations []string `json:"obligations,omitempty"`
}

type rule struct {
	When   string `json:"when"`
	Answer answer `json:"answer"`
}

type document struct {
	Rules   []rule  `json:"rules"`
	Default *answer `json:"default,omitempty"`
}

type compiledRule struct {
	program *bcl.ExpressionProgram
	answer  answer
}

type runner struct {
	rules         []compiledRule
	defaultAnswer *answer
}

func newRunner(_ fabric.PluginSpec, src []byte) (fabric.PluginRunner, error) {
	if len(src) == 0 {
		return nil, fmt.Errorf("a policy plugin needs a JSON module file")
	}
	var doc document
	dec := json.NewDecoder(strings.NewReader(string(src)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if len(doc.Rules) == 0 && doc.Default == nil {
		return nil, fmt.Errorf("policy: module needs at least one rule or a default answer")
	}
	r := &runner{defaultAnswer: doc.Default}
	for i, rule := range doc.Rules {
		if strings.TrimSpace(rule.When) == "" {
			return nil, fmt.Errorf("policy: rule %d needs a when expression", i)
		}
		if rule.Answer.Status == "" {
			return nil, fmt.Errorf("policy: rule %d needs an answer status", i)
		}
		program, err := bcl.CompileExpression(rule.When)
		if err != nil {
			return nil, fmt.Errorf("policy: rule %d: %w", i, err)
		}
		r.rules = append(r.rules, compiledRule{program: program, answer: rule.Answer})
	}
	if doc.Default != nil && doc.Default.Status == "" {
		return nil, fmt.Errorf("policy: default answer needs a status")
	}
	return r, nil
}

func (r *runner) Call(_ context.Context, in []byte) ([]byte, error) {
	input, err := fabric.ParsePluginInput(in)
	if err != nil {
		return nil, fmt.Errorf("policy: bad request: %w", err)
	}
	for _, rule := range r.rules {
		functions := map[string]bcl.EvalFunction{
			"risk_score": riskScore,
			"is_frozen":  isFrozen,
		}
		v, err := rule.program.Eval(input, &bcl.EvalOptions{StrictFunctions: true, AllowTime: true, Variables: input, Functions: functions})
		if err != nil {
			return nil, fmt.Errorf("policy: evaluate %q: %w", rule.program.Raw, err)
		}
		matched, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("policy: expression %q returned %T, expected bool", rule.program.Raw, v)
		}
		if matched {
			return render(rule.answer), nil
		}
	}
	if r.defaultAnswer != nil {
		return render(*r.defaultAnswer), nil
	}
	return fabric.PluginAnswer("unknown", "no policy rule matched this request", "", nil), nil
}

func riskScore(args []any, _ *bcl.EvalOptions) (any, error) {
	if len(args) != 3 {
		return nil, fmt.Errorf("risk_score expects tier, touches_schema, and lines_changed")
	}
	tier, ok := number(args[0])
	if !ok {
		return nil, fmt.Errorf("risk_score tier must be numeric")
	}
	touches, ok := args[1].(bool)
	if !ok {
		return nil, fmt.Errorf("risk_score touches_schema must be bool")
	}
	lines, ok := number(args[2])
	if !ok {
		return nil, fmt.Errorf("risk_score lines_changed must be numeric")
	}
	points := 0
	switch tier {
	case 1:
		points += 3
	case 2:
		points += 2
	case 3:
		points++
	}
	if touches {
		points += 2
	}
	if lines > 500 {
		points += 2
	} else if lines > 100 {
		points++
	}
	return points, nil
}

func isFrozen(args []any, _ *bcl.EvalOptions) (any, error) {
	if len(args) != 3 {
		return nil, fmt.Errorf("is_frozen expects environment, request time, and freeze hour")
	}
	environment, ok := args[0].(string)
	if !ok {
		return nil, fmt.Errorf("is_frozen environment must be a string, got %T", args[0])
	}
	if environment != "prod" {
		return false, nil
	}
	var t time.Time
	switch stamp := args[1].(type) {
	case time.Time:
		t = stamp
	case string:
		var err error
		t, err = time.Parse(time.RFC3339, stamp)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("is_frozen request time must be a timestamp")
	}
	hour, ok := number(args[2])
	if !ok {
		return nil, fmt.Errorf("is_frozen freeze hour must be numeric")
	}
	weekday := t.UTC().Weekday()
	return weekday == time.Saturday || weekday == time.Sunday || (weekday == time.Friday && t.UTC().Hour() >= int(hour)), nil
}

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	case json.Number:
		f, err := strconv.ParseFloat(string(n), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func render(a answer) []byte {
	return fabric.PluginAnswer(strings.ToLower(a.Status), a.Detail, a.Hint, a.Obligations)
}
