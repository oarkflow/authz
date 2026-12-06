package policy_test

import (
	"context"
	"strings"
	"testing"

	"github.com/oarkflow/authz/pkg/fabric"
	_ "github.com/oarkflow/authz/pkg/fabric/policy"
)

const engine = `engine "t" {
  clock 2026-12-07T14:05:00Z
}`

func load(t *testing.T, plugin, rule string) (*fabric.System, error) {
	t.Helper()
	files := map[string]string{"00-engine.bcl": engine, "plugin.bcl": plugin, "p.bcl": `
policy "p" {
  actions ["read"]
  resources ["doc:*"]
  rule "r" {
    kind plugin
    ` + rule + `
  }
  clause "go" {
    effect allow
    require {
      rules [r]
    }
  }
}`}
	return fabric.LoadWith(files, func(e *fabric.Engine) { e.SetPluginOptions(fabric.PluginOptions{Dir: "testdata"}) })
}

func check(t *testing.T, sys *fabric.System, attrs map[string]any) *fabric.Decision {
	t.Helper()
	d, err := sys.Engine.Check(context.Background(), &fabric.Request{
		Subject: fabric.Subject{ID: "u:ann"}, Action: "read",
		Resource: fabric.Resource{Type: "doc", ID: "d1", Attrs: attrs}})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestLocalPolicyPlugin(t *testing.T) {
	sys, err := load(t, `plugin "region" {
  runtime "policy"
  module "region.policy.json"
}`, `via "region"
    input {
      region "resource.region"
    }`)
	if err != nil {
		t.Fatal(err)
	}
	if d := check(t, sys, map[string]any{"region": "eu"}); !d.Allowed() {
		t.Errorf("eu should be allowed: %s", d.Reason)
	}
	if d := check(t, sys, map[string]any{"region": "cn"}); d.Allowed() {
		t.Error("cn should be denied")
	}
}

func TestLocalPolicyPluginFailsClosed(t *testing.T) {
	// A policy without a default returns unknown when no rule matches.
	files := map[string]string{"00-engine.bcl": engine, "plugin.bcl": `plugin "region" { runtime "policy" module "unmatched.policy.json" }`, "p.bcl": `policy "p" { actions ["read"] resources ["doc:*"] rule "r" { kind plugin via "region" } clause "go" { effect allow require { rules [r] } }}`}
	sys, err := fabric.LoadWith(files, func(e *fabric.Engine) { e.SetPluginOptions(fabric.PluginOptions{Dir: "testdata"}) })
	if err != nil {
		t.Fatal(err)
	}
	if d := check(t, sys, nil); d.Allowed() {
		t.Error("unmatched policy must fail closed")
	}
}

func TestLocalPolicyPluginCompileErrors(t *testing.T) {
	files := map[string]string{"00-engine.bcl": engine, "plugin.bcl": `plugin "bad" { runtime "policy" module "bad.policy.json" }`, "p.bcl": `policy "p" { actions ["read"] resources ["doc:*"] rule "r" { kind plugin via "bad" } clause "go" { effect allow require { rules [r] } }}`}
	_, err := fabric.LoadWith(files, func(e *fabric.Engine) { e.SetPluginOptions(fabric.PluginOptions{Dir: "testdata"}) })
	if err == nil || !strings.Contains(err.Error(), "policy") {
		t.Errorf("expected policy compile error, got %v", err)
	}
}
