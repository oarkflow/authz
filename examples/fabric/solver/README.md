# solver: finding mistakes in a policy before it runs

Every condition in a policy is also a logical formula. fabric's solver reads it
and answers questions about **all possible facts**, not just the ones in
`data.bcl`:

* can this rule ever pass? (`lint`: `unsatisfiable-condition`)
* can this clause ever apply? (`lint`: `dead-clause`)
* is one check already implied by another? (`lint`: `redundant-check`)
* can any allow clause apply under an assumption? (`verify`: invariants)

`Satisfiable`, `Tautology` and `Implies` expose the same engine to Go.

## What it understands exactly

| In a condition | How the solver reasons about it |
|---|---|
| `eq ne lt le gt ge in not_in between` against constants | intervals and finite sets |
| `matches`, `glob` (no `?`), `starts_with`, `ends_with`, `contains`, `empty`, `ignore_case` | finite automata over Unicode text |
| `len`, `lower`, `upper`, `trim` of a string | pulled back through the automaton |
| `abs(x)` of a number | split into two ranges |
| one number field against another (`to`, `scale`, `offset`) | exact rational linear arithmetic |
| `a + b <= c`, `2*x - y > 10` written as an expression | the same linear solver |
| `some`/`every`/... over a list | proven impossible when no mix of passing, failing and unknown elements can satisfy the range; otherwise a free proposition |

Anything else (time, list operators, `\b` in a regex, `glob` with `?`) stays an
opaque proposition. The solver is then still sound: **unsatisfiable is always a
proof**, while "satisfiable" is exact only when no opaque proposition took part
(`Sat.Exact`).

## The files

| File | What it holds |
|---|---|
| `policy.bcl` | the policy: three good rules, three deliberate mistakes, one invariant |
| `schema.bcl`, `data.bcl` | field types and a few uploads |
| `scenarios.bcl` | ordinary request/expectation tests |

The mistakes, and what the solver says about each:

1. `invoice-or-report` needs a file name that matches `^report-` **and** starts
   with `invoice-`. No string does both. The automata for the two languages have
   an empty intersection.
2. `impossible-tag` needs one tag starting with both `a` and `b`. No element can
   satisfy that body, so `some` can never hold for a list of any length.
3. Clause `override` requires `fits-quota` (size + attachments <= quota) **and**
   `over-quota` (size + attachments > quota). The linear solver sees that
   `x <= q` and `x > q` contradict even though both are written as arithmetic
   between three fields.

It also reports that in `report-name`, `ends_with ".pdf"` adds nothing next to
`matches "^report-[0-9]+\.pdf$"`: the regular expression implies it.

## Try it

```
fabric test   examples/fabric/solver   # 3 scenarios pass
fabric lint   examples/fabric/solver   # the findings above
fabric verify examples/fabric/solver   # proves temp-files-never-published
```

`verify` proves the invariant *for all facts*: it assumes `resource.filename`
starts with `tmp-` and shows no allow clause can apply, because the allow clause
needs `report-<number>.pdf` and the two languages do not intersect.

## From Go

```go
cond := ... // a Cond built by the loader or by hand
s := fabric.Satisfiable(cond)
s.Satisfiable // can it pass?
s.Exact       // false: an opaque proposition took part, "satisfiable" means "possibly"
s.Values      // when Exact, field values that make it pass (feed them to Check)
fabric.Implies(a, b)  // a proof; false means "not proven"
fabric.Tautology(c)   // passes whenever its fields are present
```
