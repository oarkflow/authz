# expenses: approval rules you can prove, and a change you can catch

**The situation.** Finance and audit have a short list of promises about expense
approval:

1. nobody approves their own expense;
2. a cost center is never pushed over budget;
3. a purchase over 10000 never goes through without a purchase order;
4. a malformed cost center is never approved.

The rules that implement them are spread over two clauses (managers with a
personal limit, and finance). Scenarios can show they work on the cases someone
thought of. This example shows how to prove them for **every possible expense**,
and what happens when a well-meant edit breaks one.

## The policy

`policy.bcl`, version 3:

| Rule | Kind | Says |
|---|---|---|
| `own-expense` | text field vs field | `resource.submitter == subject.employee_id` (feeds a deny clause) |
| `within-limit` | number field vs field | `resource.amount <= subject.approval_limit` |
| `fits-budget` | arithmetic over three fields | `resource.amount + resource.cc_spent <= resource.cc_budget` |
| `cost-center-format` | regular expression | `^CC-[0-9]{4}$` |
| `receipt` | any-of | receipt attached, or amount at most 25 |
| `ordinary-category` | set membership | travel, meals, software, training |
| `po-for-big` | any-of | amount at most 10000, or a PO number `^PO-[0-9]{6}$` |

Clauses: `no-self-approval` (deny), `manager` (needs the limit, an ordinary
category and everything else), `finance` (no limit, any category, still needs
budget, receipt, cost center and, when large, a PO; notifies finance).

## Run it

```
fabric test   examples/fabric/expenses     # 14 scenarios
fabric verify examples/fabric/expenses     # the four promises, proved
fabric lint   examples/fabric/expenses
```

`verify` output, for example:

```
invariant "expense-approval/never-over-budget" {
  holds true
  note "proved: under the assumption, no allow clause can apply for any facts"
}
```

How it is proved: the invariant *assumes* the dangerous situation, for instance
`resource.amount + resource.cc_spent > resource.cc_budget`, and the solver shows
that no allow clause can then hold, because each requires the opposite
inequality. The two inequalities are linear over the same three fields, which the
solver decides exactly. The self-approval promise works the same way over two
text fields, and the PO promise over a regular expression.

## The approval service: `main.go`

```
cd examples && go run ./fabric/expenses
```

It prints each approver's worklist: what they may approve, and for every refusal
the rule and the hint they would see (`within-limit`, `fits-budget`, `po-for-big`
...). It then asks the reverse question with `WhoCan` ("who may approve expense
1010?" gives `u:cho` and `u:dee`) and finishes by running the verifier over every
promise, exiting non-zero if one is broken.

## The draft: tests pass, proof fails

`expenses-draft/` is the same deployment after a plausible edit (version 4).
The author reasons that "a manager's personal limit already caps the amount", so
the `po-for-big` rule is dropped from the manager clause, and the scenario that
exercised it is deleted as redundant.

```
fabric test   examples/fabric/expenses-draft     # 13 passed, 0 failed
fabric verify examples/fabric/expenses-draft
```

```
invariant "expense-approval/big-purchase-needs-po" {
  holds false
  note "clause \"manager\" can still allow under the assumption"
}
```

Every test still passes, yet a senior manager (limit 20000) could now approve an
18000 purchase with no purchase order. `fabric diff` shows the same thing from
the other side, by replaying the old scenarios through both versions:

```
fabric diff examples/fabric/expenses examples/fabric/expenses-draft
```

reports `widened 1`: the request that used to be refused is now allowed. Put
`fabric verify` in CI and the edit is rejected with the broken promise named.

### The CI gate: `expenses-draft/main.go`

`main.go` in the draft directory is that CI step as a program. It loads the
deployed policy and the candidate, and refuses the candidate when a promise that
held before no longer holds, or when replaying the known scenarios shows a
request that was refused and is now allowed:

```
cd examples
go run ./fabric/expenses-draft                       # exit 1: the change is refused
go run ./fabric/expenses-draft -new fabric/expenses  # exit 0: a change that weakens nothing
```

On the draft it prints the broken promise, a concrete counterexample the solver
found (an expense of 10001, a limit of 10001, no purchase order, ...), and the
widened request, then `refused: this change weakens the policy.`

## What the solver understands

`matches`, `starts_with`, `glob`, `ends_with`, `contains`, `len`, `lower`,
`upper`, `trim`, ranges and sets over text (as automata); sums and comparisons of
number fields (exact linear arithmetic); equality and inequality between text
fields; counted groups. Time, list operators and `\b` in a regular expression are
not modelled, which makes the answer "possibly" instead of a proof, never a wrong
proof.
