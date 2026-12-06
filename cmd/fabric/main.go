// Command fabric runs the fact-graph policy engine from the command line.
//
// Policies, configuration, facts, requests and scenarios are BCL files in a
// directory; every result is printed as BCL. There is no JSON or YAML anywhere.
//
// Nothing about a request is hard-coded: request templates declare `param`s
// and read them with BCL placeholders, and values are passed at execution time
// with -set name=value (repeatable):
//
//	fabric params   <dir>                     list the inputs the deployment accepts
//	fabric check    <dir> <request> [-set k=v ...] [-proof=full|compact|none]
//	fabric test     <dir> [-set k=v ...]      run every scenario, check expectations
//	fabric run      <dir> <scenario> [-set k=v ...]
//	fabric policies <dir>                     summarize the loaded policies
//	fabric export   <dir>                     print the fact store as a BCL snapshot
//	fabric verify   <dir>                     prove the policies' invariants
//	fabric lint     <dir>                     review the policies for smells
//	fabric diff     <old> <new> [-set k=v ...] compare two policy sets over the same requests
//	fabric demo     <dir> [-set k=v ...]      a lease, a revocation and enforcement
//
// Plugins (rule kinds written outside the engine, in WebAssembly) load from the
// deployment directory. Plugins that run programs or call services are off
// unless the command line turns them on: -allow-process, -allow-http.
//
// -set values also reach the deployment files, so thresholds such as a quota or
// a risk limit can be changed without editing a policy.
package main

import (
	"context"
	"fmt"
	_ "github.com/oarkflow/authz/pkg/fabric/policy"
	"os"
	"strings"

	"github.com/oarkflow/authz/pkg/fabric"
)

type args struct {
	positional   []string
	sets         []string
	proof        string
	pluginDir    string
	allowProcess bool
	allowHTTP    bool
}

func parseArgs(in []string) args {
	a := args{proof: "full"}
	for i := 0; i < len(in); i++ {
		switch {
		case in[i] == "-set" && i+1 < len(in):
			a.sets = append(a.sets, in[i+1])
			i++
		case strings.HasPrefix(in[i], "-set="):
			a.sets = append(a.sets, strings.TrimPrefix(in[i], "-set="))
		case strings.HasPrefix(in[i], "-proof="):
			a.proof = strings.TrimPrefix(in[i], "-proof=")
		case strings.HasPrefix(in[i], "-plugin-dir="):
			a.pluginDir = strings.TrimPrefix(in[i], "-plugin-dir=")
		case in[i] == "-allow-process":
			a.allowProcess = true
		case in[i] == "-allow-http":
			a.allowHTTP = true
		default:
			a.positional = append(a.positional, in[i])
		}
	}
	return a
}

func main() {
	if len(os.Args) < 3 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	a := parseArgs(os.Args[2:])
	dir := a.positional[0]
	rest := a.positional[1:]
	inputs, err := fabric.ParseAssignments(a.sets)
	if err != nil {
		fatal(err)
	}
	ctx := context.Background()
	pluginOpts := fabric.PluginOptions{Dir: a.pluginDir, AllowProcess: a.allowProcess, AllowHTTP: a.allowHTTP}
	sys, err := fabric.LoadDir(dir, fabric.WithInputs(inputs), fabric.WithPlugins(pluginOpts))
	if err != nil {
		fatal(err)
	}

	switch cmd {
	case "params":
		fmt.Print(fabric.RenderParams(sys.Params()))
	case "policies":
		fmt.Print(fabric.RenderPolicySummary(sys.Engine))
	case "export":
		fmt.Print(sys.Store.Export())
	case "check":
		if len(rest) < 1 {
			usage()
			os.Exit(2)
		}
		req, err := sys.Request(rest[0])
		if err != nil {
			fatal(err)
		}
		d, err := sys.Engine.Check(ctx, req)
		if err != nil {
			fatal(err)
		}
		fmt.Print(fabric.RenderDecisionWith(d, fabric.RenderOptions{Proof: a.proof}))
	case "test":
		results, err := sys.RunScenarios(ctx)
		if err != nil {
			fatal(err)
		}
		fmt.Print(fabric.RenderReport(results))
		for _, r := range results {
			if !r.Passed {
				os.Exit(1)
			}
		}
	case "run":
		if len(rest) < 1 {
			usage()
			os.Exit(2)
		}
		runScenario(ctx, sys, rest[0])
	case "verify":
		code := 0
		for _, p := range sys.Engine.Policies() {
			res := sys.Engine.Verify(p)
			if len(res) == 0 {
				continue
			}
			fmt.Print(fabric.RenderVerify(res))
			for _, r := range res {
				if !r.Holds {
					code = 1
				}
			}
		}
		os.Exit(code)
	case "lint":
		fmt.Print(fabric.RenderLint(sys.Engine.LintAll()))
	case "diff":
		if len(rest) < 1 {
			usage()
			os.Exit(2)
		}
		other, err := fabric.LoadDir(rest[0], fabric.WithInputs(inputs), fabric.WithPlugins(pluginOpts))
		if err != nil {
			fatal(err)
		}
		reqs, err := sys.Requests()
		if err != nil {
			fmt.Fprintln(os.Stderr, "fabric: skipping request templates:", err)
			reqs = nil
		}
		scs, err := sys.Scenarios()
		if err != nil {
			fatal(err)
		}
		for _, sc := range scs {
			if sc.Request != nil {
				reqs = append(reqs, sc.Request)
			}
		}
		rep, err := fabric.Compare(ctx, sys.Engine, other.Engine, reqs)
		if err != nil {
			fatal(err)
		}
		fmt.Print(fabric.RenderDiff(rep))
	case "demo":
		demo(ctx, sys, inputs)
	default:
		usage()
		os.Exit(2)
	}
}

func runScenario(ctx context.Context, sys *fabric.System, name string) {
	scs, err := sys.Scenarios()
	if err != nil {
		fatal(err)
	}
	for _, sc := range scs {
		if sc.Name != name {
			continue
		}
		r := sys.RunScenario(ctx, sc)
		switch {
		case r.Decision != nil:
			fmt.Print(fabric.RenderDecision(r.Decision))
		case r.Filter != nil:
			fmt.Print(fabric.RenderFilter(r.Filter))
		case r.WhoCan != nil:
			fmt.Print(fabric.RenderWhoCan(r.WhoCan))
		}
		if !r.Passed {
			for _, f := range r.Failures {
				fmt.Fprintln(os.Stderr, "expectation failed:", f)
			}
			os.Exit(1)
		}
		return
	}
	fatal(fmt.Errorf("no scenario named %q", name))
}

// demo authorizes a request, shows its lease, changes a fact the decision
// depended on, and shows the lease revoked and the enforcement point refusing.
// The request comes from the read-chart template; pass -set to change who reads
// which chart.
func demo(ctx context.Context, sys *fabric.System, inputs fabric.Inputs) {
	in := fabric.Inputs{"user": "u:rao", "patient": "8841"}
	for k, v := range inputs {
		in[k] = v
	}
	req, err := sys.Request("read-chart", in)
	if err != nil {
		fatal(fmt.Errorf("demo needs the hospital example: %w", err))
	}
	audit := fabric.NewAuditChain()
	sys.Engine.SetAudit(audit)
	eng := sys.Engine

	d, err := eng.Authorize(ctx, req)
	if err != nil {
		fatal(err)
	}
	fmt.Println("# 1. authorize: the decision is a contract")
	fmt.Print(fabric.RenderDecisionWith(d, fabric.RenderOptions{Proof: "compact"}))
	if d.Lease == nil {
		fmt.Println("\n# no lease was issued because the request was not allowed; try -set user=u:rao -set patient=8841")
		return
	}

	enf := fabric.NewEnforcer()
	enf.Leases = eng.Leases()
	record := map[string]any{"patient": "p:" + req.Resource.ID, "ssn": "123-45-6789", "notes": "stable"}
	fmt.Println("\n# 2. the enforcement point discharges obligations before releasing data")
	fmt.Print(fabric.RenderEnforcement(enf.Enforce(ctx, d, record)))

	eng.Leases().OnRevoke(func(r fabric.Revocation) {
		fmt.Printf("\n# 3. lease %s revoked: %s\n", r.Lease.ID, r.Reason)
	})
	sys.Store.PutFact(fabric.Fact{
		Path: "consent", Key: "p:" + req.Resource.ID,
		Value:  map[string]any{"purposes": []any{"treatment"}, "revoked": true},
		Source: "consent-svc",
	})
	l, _ := eng.Leases().Get(d.Lease.ID)
	fmt.Print(fabric.RenderLease(l))

	fmt.Println("\n# 4. the same decision object is now refused at the enforcement point")
	fmt.Print(fabric.RenderEnforcement(enf.Enforce(ctx, d, record)))

	d2, err := eng.Check(ctx, req)
	if err != nil {
		fatal(err)
	}
	fmt.Println("\n# 5. and a fresh check explains why")
	fmt.Print(fabric.RenderDecisionWith(d2, fabric.RenderOptions{Proof: "compact"}))

	fmt.Println("\n# 6. the audit chain is tamper-evident")
	text := audit.Export()
	fmt.Print(text)
	if err := fabric.VerifyExport(text); err != nil {
		fatal(err)
	}
	tampered := strings.Replace(text, `effect "allow"`, `effect "deny"`, 1)
	if err := fabric.VerifyExport(tampered); err != nil {
		fmt.Printf("# editing one record is detected: %v\n", err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: fabric <command> <dir> [args] [-set name=value ...]

  params   <dir>                      list the inputs the deployment accepts
  check    <dir> <request> [-proof=full|compact|none]
                                      decide a request built from its template
  test     <dir>                      run every scenario and check expectations
  run      <dir> <scenario>           run one scenario and print the full result
  policies <dir>                      summarize the loaded policies
  export   <dir>                      print the fact store as a BCL snapshot
  verify   <dir>                      prove the policies' invariants
  lint     <dir>                      review the policies for smells
  diff     <old> <new>                compare two policy sets over the same requests
  demo     <dir>                      walk through a lease, a revocation and enforcement

  -set name=value        pass an input (repeatable); declared by a param in the BCL
  -plugin-dir=<path>     where plugin modules and commands are found (default: <dir>)
  -allow-process         let plugins run programs (runtime "process"); off by default
  -allow-http            let plugins call services (runtime "http"); off by default`)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "fabric:", err)
	os.Exit(1)
}
