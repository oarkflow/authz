# fabric: a policy-algebra authorization engine, written entirely in BCL

`pkg/fabric` goes beyond ACL, RBAC and ABAC. Those are three *shapes of fact*;
fabric treats them as special cases of one model and adds what they cannot
express (relationships, consent, time, risk, history, human approval), a decision
that is a contract rather than a boolean, a typed condition language that can be
written as blocks or as text, and static analysis of the policies themselves.

**Everything is BCL** ([oarkflow/bcl](https://github.com/oarkflow/bcl)):
policies, engine configuration, facts, requests, scenarios, and every result the
engine prints. The package imports no JSON, YAML, TOML or XML code, and the
examples contain no JSON-shaped data (no nested arrays; relationships are `edge`
blocks). Tests enforce both.

```
go run ./cmd/fabric test    examples/fabric/hospital     # 23 self-checking scenarios
go run ./cmd/fabric test    examples/fabric/documents    # 12 more, incl. string expressions
go run ./cmd/fabric check   examples/fabric/hospital read-chart -set user=u:rao -set patient=8841
go run ./cmd/fabric params  examples/fabric/hospital     # what you can pass
go run ./cmd/fabric test    examples/fabric/changegate   # a deploy gate with a local policy module
go run ./cmd/fabric verify  examples/fabric/expenses     # promises proved for all facts; see expenses-draft for a change that breaks one
(cd examples && go run ./fabric/expenses-api)           # the expense policy behind an fh HTTP service (middleware: examples/fhfabric)
(cd examples && go run ./fabric/docshare -dir fabric/docshare)   # a document list as one SQL query
go run ./cmd/fabric verify  examples/fabric/hospital     # prove the invariants
go run ./cmd/fabric lint    examples/fabric/hospital     # smells, incl. unsatisfiable conditions
go run ./cmd/fabric demo    examples/fabric/hospital     # lease, revocation, enforcement, audit
```

## The model

| Concept | What it is |
|---|---|
| **Fact** | A typed observation with a key, a source, a revision, an age and a confidence: an attribute, a role, a graph edge, an ACL entry, a consent record, a risk score, an approval, a counter. |
| **Rule** | A named, typed check over facts. `kind` picks the evaluator: `condition`, `expr`, `rbac`, `acl`, `graph`, `temporal`, `signal`, `counter`, `consent`, `approval`, `compare`, or one you register. |
| **Condition** | A typed tree (`check`, `all` `any` `some` `every` `none` `nand` `one` `majority` `atleast` `atmost` `exactly` `bounded` `implies` `iff`, quantifiers over lists, `use`) written as BCL blocks **or as a string expression**. Both compile to the same tree. See below. |
| **Status** | A rule's outcome lives in a lattice, not a boolean: `fail < unknown < pending < challenge < pass`. |
| **Clause** | An `allow` or `deny` clause whose `require` combines rule names with any of the combinators below (or the string form `a and (b or c)`). |
| **Decision** | A contract: effect (`deny < pending < challenge < allow`), obligations the enforcement point must discharge, a proof tree with the facts and the individual checks it read, counterfactuals, and a lease. |
| **Lease** | How long an allow lasts and which changes revoke it early. |

Every rule kind is a kind of condition, and clauses compose them freely with
the combinators below, so a policy can mix a typed comparison, a
relationship path, a consent record and an approval quorum in one requirement.

Unknown (a missing, stale or low-confidence fact, an evaluator error, a panic)
sits between fail and pending, so it can never be mistaken for a pass, and an
unreadable *deny* clause fails closed.

```
                 control plane                              data plane
  BCL files ──► load ─► compile ─► verify invariants       request template + inputs
  (policy,        │        │        lint, diff                      │
   config,        │        ▼                                        ▼
   schemas,       │   policies ───────────────────────►  ┌─────────────────────────┐
   data,          │                                      │ engine                  │
   templates)     └─► fact store ◄── external sources    │ plan ► resolve facts    │
                       edges, facts, ACLs, approvals,    │ ► evaluate rules (lazy, │
                       counters                          │   parallel, memoized)   │
                            │ change events              │ ► combine (algebra)     │
                            ▼                            └───────────┬─────────────┘
                      lease manager ◄────────────────────────────────┤ Decision contract
                      (revokes on change)                            ▼
                                                        enforcer (PEP): obligations, fail-closed
```

## Conditions

A condition says what has to be true of the data. It can be written two ways,
and you can mix them freely:

**Blocks** (explicit; every node is named, and the names label proofs):

```bcl
rule "device-ok" {
  kind condition
  all "device" {
    check "posture" {
      path "device.posture"
      op "eq"
      value "managed"
      hint "use a managed device"
    }
    check "encrypted" {
      path "device.disk_encrypted"
      op "is_true"
    }
  }
}
```

**Text** (compact):

```bcl
rule "device-ok" {
  kind expr
  expr `device.posture == "managed" and device.disk_encrypted`
}
```

Text is not interpreted at run time. It is parsed once, at load, into the same
typed tree the blocks build, so a string expression is type-checked against the
schemas, explained check by check, pushed into queries and analysed by the
solver exactly like its block twin. Text works anywhere a condition does: a
rule's `expr`, an `expr "name" { source `...` }` node inside a block tree, a
conditional obligation's `when`, an invariant's `assume`, a policy's `applies`.

Arithmetic of **one field with constants** is part of the grammar and is folded
into the typed check: `subject.age + 1 > 2` becomes `subject.age > 1`,
`resource.size * 2 > 10` becomes `resource.size > 5` (a negative factor flips the
comparison), `resource.size <= subject.limit * 0.5 + 10` becomes a comparison
with `to subject.limit scale 0.5 offset 10`, and durations are literals:
`session.login < env.time - 8h`, `age(session.login) > 90m`. Precedence and
parentheses work as usual.

An expression that uses syntax outside the typed grammar (arithmetic between
two fields such as `a + b > 2`, other function calls) is **still supported**. It becomes
an opaque node evaluated by BCL's expression engine. It cannot be typed, pushed
into a query or analysed, and `fabric lint` says so (`opaque-expression`).

### What a check can say

| | |
|---|---|
| Compare | `eq ne lt le gt ge`, `between` (`min`/`max`), against a `value` or another field with `to` |
| Sets and lists | `in not_in`, `contains not_contains`, `has_any has_all has_none`, `subset_of` |
| Text | `starts_with ends_with glob matches` (RE2 regular expressions, checked at load) |
| Network | `in_cidr not_in_cidr` (CIDR blocks or single addresses) |
| Time | `before after within_last older_than`, against a literal, a field, or `to` plus an `offset` |
| Presence | `exists missing empty not_empty is_true is_false` |
| Transform the field first | `transform`: `len lower upper trim abs hour minute_of_day weekday date age sum min max avg` (times are read in UTC) |
| Case-insensitive | `ignore_case true` on the text and list operators |
| Arithmetic on the other side | `to` with `scale` and `offset`: `resource.amount <= subject.limit * 0.5`, `login before env.time - 8h` |

### Combinators

Every combinator works on conditions, on rule names in a clause's `require`, and
in text. Each one is a range over how many children pass, evaluated with
three-valued logic: a group **passes** when the count is in range however the
unknown children resolve, **fails** when it is out of range however they
resolve, and is **unknown** otherwise. A property test checks every combinator
against that definition.

| Block | Text | Passes when |
|---|---|---|
| `all` (`every`) | `all(a, b)` / `a and b` | every child passes |
| `any` (`some`) | `any(a, b)` / `a or b` | at least one passes |
| `none` (`nor`) | `none(a, b)` / `not a` | no child passes (one child: a plain negation) |
| `nand` | `nand(a, b)` | not all pass |
| `one` (`xor`) | `one(a, b, c)` | exactly one passes |
| `majority` | `majority(a, b, c)` | more than half pass |
| `atleast` + `count N` | `atleast(2, a, b, c)` | at least N pass |
| `atmost` + `count N` | `atmost(1, a, b, c)` | at most N pass |
| `exactly` + `count N` | `exactly(2, a, b, c)` | exactly N pass |
| `bounded` + `min`, `max` | `bounded(1, 3, a, b, c, d)` | between min and max pass |
| `implies` with `premise` and `conclusion` | `implies(a, b)` | the premise fails or the conclusion passes |
| `iff` (two children) | `iff(a, b)` | both pass or both fail |

(`not` is a reserved word in BCL, so there is no `not` block; use `none`.)

**Quantifiers.** Add `over` and `as` to *any* counting combinator and it ranges
over a list: the children are evaluated once per element and the results are
combined by the same rule. `some` is "some element satisfies", `every` is "every
element", and so on:

```bcl
some "has-valid-acls" {
  over "subject.certs"
  as "c"
  all "valid" {
    check "name"    { path "c.name"    op "eq"    value "ACLS" }
    check "current" { path "c.expires" op "after" value "2027-01-01T00:00:00Z" }
  }
}

atleast "two-recent-scores" {
  over "subject.scores"
  as "s"
  count 2
  check "recent" { path "s" op "gt" value 50 }
}
```

An empty list behaves as the combinator says it should: `every` and `none` hold,
`some`, `one` and `majority` do not. `some` with `count N` still reads as "at
least N".

In text, a quantifier is `word [numbers] x in path (condition)`:

```
some r in subject.roles (lower(r) == "admin")
every s in subject.scores (s >= 50)
atleast 2 s in subject.scores (s > 50)
bounded 1 3 c in subject.certs (c.name starts_with "A")
```

**In a clause's `require`**, the same words group rule names, and groups nest:

```bcl
clause "go" {
  effect allow
  require {
    all "gates" {
      rules [is-clinician, treating]
      majority "signals" {
        rules [device-ok, quota, risk]
      }
      implies "emergency-needs-approval" {
        premise "p" {
          rules [break-glass-requested]
        }
        conclusion "c" {
          rules [emergency]
        }
      }
    }
  }
}
```

`use "name" {}` includes a reusable top-level `condition "name" { ... }`.

**Where `any` and `some` (and every other combinator) apply.**

| Context | How |
|---|---|
| A rule's condition tree (`kind condition`) | blocks: `any "x" { ... }`, `some "x" { ... }` |
| A reusable `condition "name"`, a `use`, a conditional obligation's `condition { }`, an invariant's `assume { }`, a policy's `applies { }` | the same blocks |
| Text anywhere a condition is accepted (`expr`, `when`, `assume`, `applies`, an `expr` node) | `any(a, b)`, `some(a, b)`, `a or b` |
| Over the elements of a list | add `over`/`as` to the block, or write `some x in path (...)` in text |
| A clause's `require` (over rule names, nested) | `any "x" { rules [a, b] }`, `some(a, b)` in the string form |

`any` and `some` are the same combinator ("at least one"); `every` is `all`. One
place where the word means something else: the `rbac` rule's `any ["physician",
"nurse"]` attribute is a *role list* ("has any of these roles"), not a combinator.

**Parameterized conditions: custom kinds written in BCL.** A condition can
declare `arg`s and then be used with values, so a pattern you repeat becomes a
new kind of condition without any Go:

```bcl
condition "in-region" {
  arg "region" { type string }
  arg "min_level" { type number  default 1 }
  all "gate" {
    check "region" { path "resource.region"  op "eq"  value "$arg.region" }
    check "level"  { path "subject.level"    op "ge"  value "$arg.min_level" }
  }
}

use "in-region" {
  as "eu-only"
  with {
    region "eu"
    min_level 3
  }
}
```

A value that is exactly `$arg.name` is replaced by the argument and keeps its
type (a list stays a list); `$arg.name` inside longer text is replaced by its
text. Arguments are type-checked, required ones enforced, and they are data,
never re-parsed as policy. Templates may use each other; cycles are refused.

### Types, schemas and missing data

`fact_schema "subject" { level number  status string  shift { start string } }`
declares the shape of a data root (types: `string number bool time duration
object any string_list number_list`). Declaring a schema closes its root:

- operators are type-checked (`level < "high"` is a load error);
- a field the schema does not declare is a typo caught at load, with a
  suggestion (`did you mean "subject.status"?`). `types strict` in the `engine`
  block makes it an error; the default `warn` reports it through `fabric lint`.

Missing data is three-valued, never a quiet `false`. A check whose field is
absent is **unknown**, and unknown never grants (and an unreadable deny clause
denies). Say what absence means per check with `missing "fail"` (absent means
not true: right for a `lockdown` flag) or `missing "pass"`; for text, with the
rule's `missing` (or `on_missing`). A conditional obligation whose condition is
unknown still applies: obligations are restrictions, so they fail safe.

### Proofs and hints name the failing check

```
fabric check examples/fabric/hospital read-chart -set user=u:rao -set patient=8841 \
    -set device_posture=byod -set disk_encrypted=false -proof=none
```

```bcl
note "clause \"standard\" would grant access if: use a managed device; enable disk encryption"
```

Without a `hint`, a check explains itself with the actual value:
`subject.level = 1, but needs >= 3` and `needs subject.level >= 3 (is 1)`.

### Pushing conditions into queries

For list endpoints, `Filter` partially evaluates the policy: everything about the
subject, environment and facts is decided now, and every check on a row field
becomes a predicate. Pick the target with `dialect` (`ansi` by default,
`postgres`, `mysql`, `sqlite`; `AllowRegex` opts in to regular expressions).

| Check on a row field | ansi | postgres | mysql | sqlite |
|---|:-:|:-:|:-:|:-:|
| `eq ne lt le gt ge between in not_in`, `is_true`, `exists`, `missing`, `missing pass/fail`, column against column, a subject-side value (with `scale`/`offset` folded in) | yes | yes | yes | yes |
| `starts_with ends_with contains glob` (case-sensitive, metacharacters escaped) | yes | yes | yes (`LIKE BINARY`) | yes (`GLOB`) |
| `lower upper trim abs`, `ignore_case` | yes | yes | yes | yes |
| `len`, `hour`, `minute_of_day`, `date`, `weekday` | | yes | yes | yes |
| `before after within_last older_than`, `age(col) > 2h`, time literals | yes | yes | yes | yes |
| `matches` (with `AllowRegex`) | | `~` `~*` | `REGEXP_LIKE` | `REGEXP` |
| lists: `has_any has_all has_none subset_of contains empty not_empty`, `len/sum/min/max/avg` of a list | | arrays | | |
| `in_cidr not_in_cidr` | | `inet <<=` | | |
| **quantifiers over a list column** (`some every none one majority atleast atmost exactly bounded`) | | `unnest` subqueries | | |
| counted groups, `implies`, `iff`, any nesting | yes | yes | yes | yes |

Whatever a dialect cannot express stays opaque (`complete false`, re-check rows
with `Check`), so a filter is never silently wrong. Times are bound as times
(as RFC 3339 text for sqlite). `hour` and friends read the column in UTC, so the
column and the session time zone must agree. MySQL's default collation is
case-insensitive, so text comparisons are emitted as `BINARY col = ?` to match
`Check`. Regular-expression syntax differs between engines (RE2 here, POSIX or
PCRE there), which is why it is opt-in and the pattern is passed through
unchanged.

A quantifier over a list column becomes counting subqueries over `unnest`. For
each row it counts the elements that definitely pass and definitely fail the
body, and applies the combinator's range to those counts, so unknown elements
and missing lists behave exactly as three-valued `Check` does; the body may read
the element and other columns of the row (correlated):

```bcl
rule "interesting" {
  kind expr
  expr `some t in resource.tags (t in subject.interests)`
}
```

```
fabric run examples/fabric/catalog "postgres: everything pushes down, including the list quantifier"
```

How it was verified: the sqlite output runs in a real `sqlite3` over 735 rows for
each of 59 conditions and is compared with `Check` row by row. The postgres
list, array and quantifier reductions are checked by evaluating the generated
predicates in Go over generated list data (including correlated bodies and
missing or empty lists), because no PostgreSQL server was available. The
postgres and mysql SQL text is asserted, but **not executed against a live
server**.

The documents example turns its whole policy into one query with no row to
re-check:

```bcl
filter {
  complete true
  predicate "(resource.department = 'finance' OR resource.owner = 'u:ann') AND NOT (resource.classification = 'secret')"
  sql "((department = ?) OR (owner = ?)) AND (NOT (classification = ?))"
  args ["finance", "u:ann", "secret"]
}
```

The `NOT (...)` is exactly what `Check` does: a row whose classification is NULL
is unknown for the deny clause, which fails closed, and SQL's three-valued
`NOT NULL` also excludes it. A test compares the filter with `Check` over every
combination of present and missing attributes.

### Static analysis

Conditions are data, so the engine can reason about them. `Satisfiable`,
`Tautology` and `Implies` convert a condition to disjunctive normal form and
decide each conjunction with a per-field constraint solver (intervals, point
sets, exclusions, presence). Comparisons of a field with constants are decided
exactly, and so is every counted group (`one`, `majority`, `atleast`, `atmost`,
`exactly`, `bounded`, `nand`, `implies`, `iff`), which is expanded exactly into
"at least k of n" alternatives. Anything else (a rule that is not a condition, a
regular expression, a transform, a quantifier over a list) is a free
proposition, so `unsatisfiable` is always a proof and `satisfiable` is exact
when no such atom took part.

`fabric lint` uses it for `unsatisfiable-condition`, `tautological-condition`,
`redundant-check` (one check implied by another), `dead-clause`, and
`opaque-expression`. `fabric verify` uses it for invariants stated *as
conditions*:

```bcl
invariant "suspended-never-allowed-by-any-facts" {
  assume {
    check "is-suspended" {
      path "subject.status"
      op "eq"
      value "suspended"
    }
  }
  never ["allow"]
}
```

```bcl
invariant "phi-read/suspended-never-allowed-by-any-facts" {
  holds true
  checked 2
  note "proved: under the assumption, no allow clause can apply for any facts (2 cases examined)"
}
```

That proof ranges over every possible fact, not over a finite set of rule
outcomes: whatever the other rules say, no allow clause can apply while the
status is `suspended`, because the hard-stop deny clause outranks them. If the
policy had a hole, the result names the clause that can still allow and a model
of field values that does it (`subject.status = "banned"; subject.age = 18`).
(Rule-outcome invariants with `given { rule status }` remain, and enumerate every
combination of rule outcomes, including unknown.)

### Scoping a policy

`applies` (text or blocks) says when a policy takes part at all:

```bcl
policy "premium-only" {
  applies `subject.tier == "premium"`
  ...
}
```

A policy whose `applies` fails is skipped. If it cannot be established (missing
data) the policy may still deny but can never grant; `applies_missing "fail"`
makes absence mean "does not apply".

### BCL gotchas the loader explains

- Operators are quoted strings: `op "ge"`. A bare operator word after a name is
  read by BCL as an expression, not a value.
- A check's field attribute is `path`, because `field` is a BCL keyword.
- `not` is a BCL keyword, so there is no `not` block; `none` with one child is
  a negation.
- Every condition node needs a name. BCL merges unnamed sibling blocks of the
  same type, which would silently drop nodes, so the loader refuses them.
- Unknown keys are errors, so a misspelt `chek` or `valeu` is caught at load.

## Inputs and placeholders: nothing is hard-coded

Requests and scenarios are **templates**. A file declares the inputs it accepts
with BCL's own `param` and reads them with BCL's own `context(...)` functions or
`${context.name}` placeholders. The caller passes values at execution time.

```bcl
param user string {
  required true
  description "id of the principal asking, for example u:rao"
}
param patient string { required true }
param purpose string { default "treatment" }
param break_glass bool { default false }

request "read-chart" {
  tenant context("tenant")
  subject { id context("user") }
  action context("action")
  resource {
    type "patient_record"
    id context("patient")
  }
  env {
    purpose "${context.purpose}"
    break_glass context.bool("break_glass")
  }
}
```

```
fabric check examples/fabric/hospital read-chart -set user=u:ortiz -set patient=7007 -set break_glass=true
```

```go
req, err := sys.Request("read-chart", fabric.Inputs{"user": "u:rao", "patient": "8841"})
```

- `param name type { required, default, description }`; types are `string`,
  `int`, `number`, `bool`, `list`, `duration`, `datetime`. Values arriving as
  text are coerced and validated.
- A missing required input, an undeclared name, or a wrong type is an error that
  names the input. Typos never silently disappear.
- Inputs are *data*, substituted into already-parsed values and never re-parsed,
  so an input cannot inject policy (there is a test for it).
- Deployment files take inputs too, at load time: `limit context.int("phi_quota")`
  with `fabric.LoadDir(dir, fabric.WithInputs(...))` or `-set phi_quota=12`.
- A file with `request` or `scenario` blocks may hold only those (plus `param`s).

## A policy

`examples/fabric/hospital/policy.bcl` (abridged):

```bcl
policy "phi-read" {
  tenant "hospital-a"
  actions ["read"]
  resources ["patient_record:*"]

  rule "is-clinician" { kind rbac   any ["physician", "nurse"] }
  rule "treating"     { kind graph  from "subject.id"  to "resource.patient"  path "member_of* treats" }
  rule "has-consent"  { kind consent  subject "resource.patient"  purpose "env.purpose" }
  rule "on-shift"     { kind temporal from_fact "subject.shift" }
  rule "device-ok"    { kind condition ... }        # blocks, above
  rule "quota"        { kind counter name "phi_reads" window "1h" limit context.int("phi_quota") }
  rule "risk" {
    kind signal
    path "session.risk"
    fresh "60s"
    min_confidence 0.8
    band "low"      { below context.float("risk_low")      status pass }
    band "elevated" { below context.float("risk_elevated") status challenge  obligations ["require_mfa"] }
  }
  rule "emergency" {
    kind approval
    quorum 2
    roles ["charge_nurse", "on_call_attending"]
    ttl "30m"
    invoke "env.break_glass"
    on_pending ["open_approval_request"]
  }

  clause "hard-stop"   { effect deny   require { rules [suspended] } }
  clause "standard"    { effect allow  require { all "every-gate" { rules [is-clinician, treating, has-consent, on-shift, device-ok, quota, risk] } } }
  clause "break-glass" { effect allow  require { all "emergency-path" { rules [is-clinician, emergency] } }  obligations ["notify_privacy", "mask_ssn"] }

  always ["audit_full", "watermark"]
  conditional "psych-masking" { condition { check "is-psych" { path "resource.sensitivity" op "eq" value "psych" } }  apply ["mask_psych"] }
  lease { ttl "5m"  revoke_on ["consent.changed", "treats.changed", "session.risk >= 0.8"] }
}
```

`require` is a block of named groups over rule names (any combinator), or the
compact string `a and (b or c) and not d`.

## Results

A challenge (risk 0.65 asks for step-up instead of denying):

```
fabric check examples/fabric/hospital read-chart -set user=u:rao -set patient=8841 -set session=s-88 -proof=none
```

```bcl
decision "d-000001" {
  effect challenge
  allowed false
  policy "phi-read"
  clause "standard"
  reason "clause \"standard\" holds once the subject steps up"
  obligations {
    obligation "audit_full"  { type "audit"     origin "policy:phi-read" }
    obligation "watermark"   { type "watermark" origin "policy:phi-read" }
    obligation "require_mfa" { type "step_up"   origin "policy:phi-read/rule"  method "mfa" }
  }
  ...
}
```

## Leases, enforcement and audit

`Authorize` (unlike the side-effect-free `Check`) advances counters, registers
the lease and appends to the audit chain. When a fact the decision depended on
changes, the lease is revoked and subscribers are told; the enforcer then
refuses the same decision:

```
# 3. lease L-000001 revoked: event consent.changed
enforcement {
  allowed false
  reason "lease revoked: event consent.changed"
}
```

`revoke_on` entries are event names or conditions on the new value
(`session.risk >= 0.8`); a change only revokes leases that depended on the
entities it touched. The enforcer is fail-closed: an obligation with no handler,
or a handler that errors, turns an allow into a refusal. The audit chain
hash-links every decision, and `VerifyExport` detects an edited, reordered or
deleted record from the exported BCL.

## Control plane

- `fabric verify`: invariants over rule outcomes (`given`) and over conditions
  (`assume`), as above.
- `fabric lint`: unused rules, unbounded signal freshness, shadowed clauses,
  missing lease or obligations, plus the condition checks above and every load
  warning (such as undeclared fields).
- `fabric diff old new`: replays requests through two policy sets and reports
  each change as widened, narrowed or rerouted.
- `Engine.WhatIf`, `Engine.WhoCan`: simulation and the reverse query.

## Extending it

```go
sys, err := fabric.LoadDir("policies",
    fabric.WithSetup(func(e *fabric.Engine) {
        e.RegisterEvaluator(geofence)                 // new `kind geofence`
        e.RegisterSource("risk-svc", riskClient)      // `fact_source ... kind external`
    }))
```

## Where this lives

It stays in this repository, next to `authz`. `~/Sites/rules` (the `rules`
module) is a decision *platform* (service, storage, versioning, HTTP) that
already depends on `authz`; its "semantic IR" stores conditions as raw strings
and finds their fact references with a regular expression, so it has no
structured condition model to reuse, and moving fabric there would make
authorization users depend on the platform (and its `yaml.v3` dependency). The
natural integration runs the other way: `rules` can use fabric as its
authorization backend through the dependency it already has.

## Durable state, `WhoCan`

**Durable store.** `fabric.OpenStore(path)` keeps the fact store in a BCL file:
it loads the file if present and rewrites it atomically after every change
(temporary file, fsync, rename), so a crash leaves the old or the new snapshot,
never a torn one. Subjects, resources, facts (with source, observation time and
confidence), edges, ACLs, approvals, rate-counter hits and the revision all
round-trip, and `Export`/`Import` do the same to a string
(`fabric export <dir>` prints it). Quotas therefore survive a restart.

**`WhoCan`** checks candidates in parallel, and when every policy that could
allow the request requires a relationship path to the resource (a `graph` rule
from `subject.id` on every allow clause), it first computes the subjects that can
reach the resource by walking the reversed pattern, and checks only those. On a
200-subject graph it checks 40, with the identical answer. A policy with an
allow path that needs no relationship (the hospital's break-glass clause)
prevents pruning, and `WhoCanWithStats` reports what was pruned.

## Honest limits

What is still not done, and why:

- **Postgres and MySQL are verified against real servers**, but only when you ask:
  `FABRIC_LIVE_SQL=1 go test ./pkg/fabric -run 'Live|AgreesWithCheck'` starts
  throwaway `postgres:16-alpine` and `mysql:8.4` containers with docker and compares
  every generated filter with `Check` row by row (59 scalar conditions on each,
  postgres arrays, `unnest` quantifiers and CIDR, and child-table and JSON-column
  quantifiers on both). A driver must bind slices (`[]string`, `[]float64`) as
  arrays for the postgres list operators. It was run on postgres 13, 16 and 17 and
  mysql 8.0, 8.4 and 9 (`FABRIC_PG_IMAGE`, `FABRIC_MYSQL_IMAGE` pick the image). The
  portable `ansi` text is run on sqlite with case-sensitive `LIKE`; 48 of the 56
  conditions push down completely in it and agree row by row.
- **Quantifiers over lists of objects** push into SQL when the list is declared in
  `Collections`: as a child table (`Table`, `Parent`), or inline as a JSON array
  column (`JSONColumn`, with `Types` saying how each element field is read; MySQL
  needs 8.0.14+ and reads times to the second). An object list with no mapping is
  evaluated exactly by `Check` and stays out of the SQL.
- **The durable store** is a snapshot plus an append-only journal, compacted when
  it grows, so a change costs one small append rather than a rewrite. One process
  writes at a time (the files are locked); large or shared state belongs behind a
  `Source`.
- **Plugins:** `runtime wasm` runs a module in the built-in interpreter
  (`pkg/fabric/wasm`), alongside `process` and `http`. Importing
  `github.com/oarkflow/authz/pkg/fabric/policy` registers `runtime policy`, a
  JSON rule list evaluated with BCL expressions and local `risk_score` and
  `is_frozen` helpers. Conditions use the `input`, `request` and `config`
  objects; the first matching rule returns its configured answer.
- **The solver** (`Satisfiable`, `Tautology`, `Implies`, lint, verify) is exact for
  comparisons with constants, counted groups, text constraints (`matches`, `glob`,
  `starts_with`, `ends_with`, `contains`, `empty`, `len`, `lower`, `upper`, `trim`,
  `ignore_case`, ranges, `in`) through finite automata, and comparisons between two
  number fields (with `scale`/`offset`) and string expressions that compare sums of
  number fields (`a + b > 2`, `2*x - y <= 10`) through exact rational linear
  arithmetic;
  `abs` of a number is handled too. A quantifier is proven impossible (or
  unfalsifiable) when no mix of passing, failing and unknown elements can satisfy
  its range, for any list length; otherwise it stays a free proposition because its
  body may read fields outside the element. Also free, so "satisfiable" can mean
  "possibly": `glob` with `?`, regular expressions with `\b` or `(?m)`, very large
  automata, `len` of a list, time and list operators, text compared between two
  fields, and non-condition rules.
- **Arithmetic between two fields** (`a + b > 2`) is evaluated by BCL's expression
  engine and analysed by the solver, but it is not pushed into SQL: a filter keeps
  it opaque (`complete false`), so re-check those rows with `Check`.
- **Dialect caveats**: `hour` and friends assume UTC columns; regular-expression
  syntax is passed through to the engine; MySQL text comparisons use `BINARY`.
- A check of the bundled hospital policy takes about 80 µs and 480 allocations
  on an Apple M-series laptop (`go test -bench Check ./pkg/fabric`).
