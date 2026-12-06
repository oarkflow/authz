# rego: a rule decided by a Rego policy

Most rules are conditions written in BCL. When a decision already exists as Rego,
or needs Rego's data-shaping (`some`, comprehensions, `sprintf`), a **plugin**
rule hands the request to it and turns the answer into a rule result.

```
rule "export-allowed"  -- kind plugin, via "export-rules"
        |  only the fields listed under `input` (plus a few request fields and `config`)
        v
plugin "export-rules"  -- runtime "rego", module "export.rego", query "data.exports.decision"
        |  evaluated in-process by the Open Policy Agent library
        v
status / detail / hint / obligations  ->  rule passes, fails, or is unknown
```

## The files

| File | What it holds |
|---|---|
| `plugins.bcl` | declares the plugin: runtime, Rego file, pinned sha256, query, `config` |
| `export.rego` | the decision |
| `policy.bcl` | the rule that calls the plugin, and the clause that uses it |
| `schema.bcl`, `data.bcl`, `scenarios.bcl` | types, sample data (including a list of objects), 6 scenarios |

## What the Rego policy receives

```json
{
  "request": {"action": "export", "subject": "u:ann", "resource_type": "dataset", "resource": "dataset:payroll", "time": "..."},
  "input":   {"region": "eu", "classification": "restricted", "certs": [{"name": "soc2", "level": 3}], "clearance": 3},
  "config":  {"allowed_regions": ["eu", "us"], "min_cert_level": 3}
}
```

`input` holds only what the rule maps: the policy cannot read anything else about
the resource. Lists of objects arrive as real lists.

## What it returns

The query's value decides the result:

| Value | Result |
|---|---|
| `true` / `false` | pass / fail |
| `"pass"`, `"fail"`, `"unknown"`, `"pending"`, `"challenge"` | that status |
| `{"status": ..., "detail": ..., "hint": ..., "obligations": [...]}` | that status, with an explanation shown in the proof |
| `{"allow": true}` | pass (or fail when false) |
| undefined | unknown, which fails closed |

## Safety

* The Rego file is read from the deployment directory only (no `..`), and
  `sha256` refuses a swapped file.
* `http.send`, `net.lookup_ip_addr` and `opa.runtime` are removed. A policy that
  uses them is refused at load time, so Rego cannot reach the network or read the
  environment.
* `timeout` bounds each evaluation.

## Try it

```
fabric test   examples/fabric/rego
fabric policies examples/fabric/rego
```

The `fabric` command already includes the Rego runtime. In your own program add
one import (it is a separate package so that users of the core do not compile OPA):

```go
import (
    "github.com/oarkflow/authz/pkg/fabric"
    _ "github.com/oarkflow/authz/pkg/fabric/rego"
)
sys, err := fabric.LoadDir("examples/fabric/rego")
```

Edit `export.rego` without updating `sha256` in `plugins.bcl` and loading fails
with `the source's sha256 is ..., the policy pins ...`.
