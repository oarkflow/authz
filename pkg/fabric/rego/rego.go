// Package rego adds `runtime "rego"` to fabric plugins: a rule can be decided
// by a Rego policy, evaluated in-process by the Open Policy Agent library.
//
//	import _ "github.com/oarkflow/authz/pkg/fabric/rego"
//
//	plugin "region" {
//	  runtime "rego"
//	  module  "region.rego"
//	  query   "data.region.decision"
//	}
//
// The policy sees `input.request` (action, subject, resource_type, resource,
// tenant, time), `input.input` (the fields the rule maps) and `input.config`.
// The query's value is turned into an answer:
//
//	true / false                   pass / fail
//	"pass" | "fail" | ...          that status
//	{"status": "pass", "detail": "...", "hint": "...", "obligations": [...]}
//	{"allow": true, "detail": "..."}
//
// An undefined result is unknown, which fails closed. The builtins that reach
// outside the process (http.send, net.lookup_ip_addr, opa.runtime) are removed,
// so a policy file cannot talk to the network or read the environment.
package rego

import (
	"context"
	"fmt"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	opa "github.com/open-policy-agent/opa/v1/rego"

	"github.com/oarkflow/authz/pkg/fabric"
)

func init() { fabric.RegisterRuntime("rego", newRunner) }

var denied = map[string]bool{
	"http.send": true, "net.lookup_ip_addr": true, "opa.runtime": true,
	"rego.metadata.chain": false, "trace": false,
}

type runner struct {
	q opa.PreparedEvalQuery
}

func newRunner(spec fabric.PluginSpec, src []byte) (fabric.PluginRunner, error) {
	if len(src) == 0 {
		return nil, fmt.Errorf("a rego plugin needs `module` (the .rego file)")
	}
	query := spec.Query
	if query == "" {
		query = "data.fabric.decision"
	}
	caps := ast.CapabilitiesForThisVersion()
	kept := caps.Builtins[:0:0]
	for _, b := range caps.Builtins {
		if !denied[b.Name] {
			kept = append(kept, b)
		}
	}
	caps.Builtins = kept
	caps.AllowNet = []string{}
	name := spec.Module
	if name == "" {
		name = spec.Name + ".rego"
	}
	q, err := opa.New(
		opa.Query(query),
		opa.Module(name, string(src)),
		opa.Capabilities(caps),
		opa.StrictBuiltinErrors(false),
	).PrepareForEval(context.Background())
	if err != nil {
		return nil, fmt.Errorf("rego: %w", err)
	}
	return &runner{q: q}, nil
}

func (r *runner) Call(ctx context.Context, in []byte) ([]byte, error) {
	input, err := fabric.ParsePluginInput(in)
	if err != nil {
		return nil, fmt.Errorf("rego: bad request: %w", err)
	}
	rs, err := r.q.Eval(ctx, opa.EvalInput(input))
	if err != nil {
		return nil, fmt.Errorf("rego: %w", err)
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return fabric.PluginAnswer("unknown", "the policy's query is undefined for this request", "", nil), nil
	}
	return answer(rs[0].Expressions[0].Value), nil
}

func answer(v any) []byte {
	pass := func(b bool) string {
		if b {
			return "pass"
		}
		return "fail"
	}
	switch t := v.(type) {
	case bool:
		return fabric.PluginAnswer(pass(t), "", "", nil)
	case string:
		return fabric.PluginAnswer(strings.ToLower(t), "", "", nil)
	case map[string]any:
		status, _ := t["status"].(string)
		if b, ok := t["allow"].(bool); ok && status == "" {
			status = pass(b)
		}
		if status == "" {
			status = "unknown"
		}
		str := func(k string) string { s, _ := t[k].(string); return s }
		var obl []string
		if l, ok := t["obligations"].([]any); ok {
			for _, o := range l {
				if s, ok := o.(string); ok {
					obl = append(obl, s)
				}
			}
		}
		return fabric.PluginAnswer(strings.ToLower(status), str("detail"), str("hint"), obl)
	}
	return fabric.PluginAnswer("unknown", fmt.Sprintf("the policy returned %T, expected a bool, a status or an object", v), "", nil)
}
