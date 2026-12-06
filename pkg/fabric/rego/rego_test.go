package rego_test

import (
	"context"
	"strings"
	"testing"

	"github.com/oarkflow/authz/pkg/fabric"
	_ "github.com/oarkflow/authz/pkg/fabric/rego"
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

func TestRegoPlugin(t *testing.T) {
	sys, err := load(t, `plugin "region" {
  runtime "rego"
  module "region.rego"
  query "data.region.decision"
  config {
    allowed ["eu", "us"]
  }
}`, `via "region"
    optional ["certs"]
    input {
      region "resource.region"
      certs "resource.certs"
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
	// lists of objects reach the policy as lists
	d := check(t, sys, map[string]any{"region": "cn", "certs": []any{map[string]any{"level": 1.0}, map[string]any{"level": 3.0}}})
	if !d.Allowed() {
		t.Errorf("a level-3 certificate should allow: %s", d.Reason)
	}
}

func TestRegoUndefinedIsUnknownAndNetworkIsOff(t *testing.T) {
	sys, err := load(t, `plugin "region" {
  runtime "rego"
  module "region.rego"
  query "data.region.nothing"
}`, `via "region"
    input {
      region "resource.region"
    }`)
	if err != nil {
		t.Fatal(err)
	}
	if d := check(t, sys, map[string]any{"region": "eu"}); d.Allowed() {
		t.Error("an undefined query must not allow")
	}
	_, err = load(t, `plugin "net" {
  runtime "rego"
  module "net.rego"
  query "data.net.x"
}`, `via "net"
    input {
      region "resource.region"
    }`)
	if err == nil || !strings.Contains(err.Error(), "http.send") {
		t.Errorf("http.send must be unavailable, got %v", err)
	}
}

func TestRegoPinnedDigest(t *testing.T) {
	_, err := load(t, `plugin "region" {
  runtime "rego"
  module "region.rego"
  sha256 "00"
  query "data.region.decision"
}`, `via "region"
    input {
      region "resource.region"
    }`)
	if err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Errorf("a wrong pin must be refused: %v", err)
	}
}
