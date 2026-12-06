# changegate: a production deploy gate, with the risk model in Rego

**The situation.** Engineers ship changes to production. A platform team decides
who may deploy what, and they have strong views on risk: a tiny change to an
internal wiki should not wait for anyone, a database migration on the payments
API should need two SREs, and nothing goes out on a Friday evening. The risk model
already exists as Rego, because the same team uses it in their CI. This example
keeps that Rego as it is and wraps it with the rest of the access decision.

## What decides what

| Concern | Where it lives | Why |
|---|---|---|
| Is this person an engineer or SRE? | `rbac` rule | a role check |
| Is it their team's service? | `expr` rule `subject.team == resource.owner_team` | two fields compared |
| Is there a real ticket and a rollback plan? | `condition` rule (regex `^CHG-[0-9]{5}$`) | the change record |
| How risky is the change, and is production frozen? | **Rego** (`risk.rego`) | the platform team's own model |
| Have two SREs signed off? | `approval` rule, quorum 2, expires in 4h | human sign-off |
| Is the account suspended? | deny clause, outranks everything | hard stop |

Two clauses combine them:

* `fast-path`: engineer, owner, ticket, and the Rego says **low** (allow) or
  **medium** (allow after a second factor, `challenge`).
* `reviewed`: the same, but Rego accepts up to **high**, and two SREs must have
  approved. Until they do, the answer is `pending` and an approval request opens.

The same `risk.rego` serves both clauses. Each rule hands it a different
`config { max_class ... }`.

## The Rego policy

`risk.rego` adds up independent reasons ("tier-1 service", "database migration",
"640 lines changed"), maps the score to low/medium/high, and checks the freeze
window from the request's own clock (`input.request.time`). Its answer is an
object (`status`, `detail`, `hint`, `obligations`), so the engineer sees exactly
why:

```
risk high (score 7: 640 lines changed, database migration, tier-1 service)
hint: this needs the reviewed path: two SRE approvals
```

and on a Friday evening:

```
risk low (score 1: tier-3 service), and production is frozen
hint: the weekly freeze runs from Friday 15:00 UTC to Monday; ask the release manager for an exception
```

The plugin is sandboxed (in-process, no network, no environment) and pinned by
`sha256` in `plugins.bcl`: changing the risk model is a reviewed change to this
file as well.

## Run it

```
fabric test   examples/fabric/changegate    # 13 scenarios
fabric verify examples/fabric/changegate    # 3 invariants, proved for all facts
fabric lint   examples/fabric/changegate
fabric run    examples/fabric/changegate "the owner of a high-risk change waits for two SRE approvals (one so far)"
```

The scenarios are the situations people actually hit: the low-risk change that
goes straight out, the medium one that asks for MFA, a migration waiting for its
second approval and then allowed with the on-call notified, someone else's
service, a made-up ticket, no rollback plan, a suspended account, Friday
evening, Friday morning, the weekend freeze overriding even a fully approved
change, and staging, which is never frozen.

## The pipeline side: `main.go`

`main.go` is the deploy pipeline's enforcement point. For each change it asks the
policy and does what the effect says:

| Effect | The pipeline |
|---|---|
| `allow` | proceeds and records the obligations (`audit_change`, `notify_oncall`) |
| `challenge` | asks the engineer for a second factor, then asks again |
| `pending` | opens the approval request and waits |
| `deny` | stops and prints why, with the hint |

```
cd examples && go run ./fabric/changegate
```

It walks through Monday afternoon (a low-risk change, a medium one, an unreviewed
migration, someone else's service, a fake ticket, a suspended account), then a
migration collecting its second SRE approval (`pending` becomes `allow` the moment
the approval is stored, with no change to the policy), then the same changes on
Friday evening, and finally a `WhatIf` that answers "what would it take?" on a
copy of the facts without touching the real ones.

## What `verify` proves

Not just that these scenarios pass: that **no possible facts** break the promise.

* `suspended-never-deploys`: under `subject.status == "suspended"`, no allow
  clause can hold.
* `no-ticket-no-deploy`: if the ticket does not match `^CHG-[0-9]{5}$`, no allow
  clause can hold. The solver compiles the regular expression to an automaton.
* `other-teams-never-deploy`: if `subject.team != resource.owner_team`, no allow
  clause can hold. That is a text comparison between two fields, solved as
  equivalence classes.

## Using it from Go

```go
import (
    "github.com/oarkflow/authz/pkg/fabric"
    _ "github.com/oarkflow/authz/pkg/fabric/rego" // adds runtime "rego"
)

sys, _ := fabric.LoadDir("examples/fabric/changegate")
d, _ := sys.Engine.Check(ctx, &fabric.Request{
    Subject:  fabric.Subject{ID: "u:dana"},
    Action:   "deploy",
    Resource: fabric.Resource{Type: "change", ID: "chg-20411"},
})
d.Effect      // challenge
d.Obligations // audit_change, require_mfa
```
