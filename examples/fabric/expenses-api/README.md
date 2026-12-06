# expenses-api: the expense policy behind a real HTTP service

`../expenses` decides who may approve which expense. This example puts that
policy in front of a service built on the [fh](https://github.com/oarkflow/fh)
web server, using the `fhfabric` middleware (`examples/fhfabric`).

```
cd examples
go run ./fabric/expenses-api                 # scripted run over real HTTP, on a free port
go run ./fabric/expenses-api -listen :8080   # serve it; prints a bearer token per user
```

## What is in Go, and what is not

Go holds the plumbing: who the caller is, and what a route means.

```go
cfg := fhfabric.Config{
    Engine:       sys.Engine,
    Authenticate: s.authenticate,          // signed bearer token -> subject
    Route: func(c fh.Ctx) (string, fabric.Resource, bool) {
        return "approve", fabric.Resource{Type: "expense", ID: c.Params("id")}, true
    },
}
api := app.Group("/expenses", fhfabric.Authenticate(cfg))
api.Post("/:id/approve", s.open, fhfabric.Guard(cfg), s.approve)
```

Nothing about limits, budgets, self-approval, receipts or purchase orders is
written in Go. Change `../expenses/policy.bcl`, and the service's answers change.

## What the middleware does with a decision

| Policy says | HTTP | Body |
|---|---|---|
| allow | handler runs | obligations discharged first, listed in `X-Obligations` |
| deny | 403 | the reason, and `needs`: the hint of each rule that blocked it |
| pending | 202 | why, and what is awaited |
| challenge | 401 + `WWW-Authenticate: step-up` | the obligations to satisfy |
| no/invalid credential | 401 | |
| route with no policy mapping, engine error | 403 / 500 | fail closed |
| allow, but an obligation fails | 403 | the handler never runs |

Every response to a guarded request carries `X-Decision-Id` (and
`X-Decision-Clause`), so a support person can find the decision in the audit
log.

## The scripted run

16 requests, each with its expected status; the program exits 1 if any differs.

- no credential, or a token signed by someone else: 401
- an employee, then a manager approving their own expense: 403 (`no-self-approval`)
- 3100 above a manager's 2500 limit, a mistyped cost center, a gift: 403, each with the rule's own hint
- the team lunch: 200. Its amount is booked against the cost center
- Cho approves an 18000 purchase only once it has a purchase order
- the 900 travel expense, which fit before: now 403, because the cost center's spend has grown. Same policy, different data, no code change
- finance approves what is above a manager's limit: 200, and the `notify` obligation runs (the handler queues a message; exactly one is sent in the whole run)
- an expense that does not exist: 404; one already approved: 409. These are facts about the resource, so they are checked before the policy and cannot trigger a notification

`GET /expenses` is the worklist: it asks the policy about every open expense
for the caller and reports `can_approve` or the `why_not` hint.
`GET /expenses/:id/approvers` is the reverse question (`WhoCan`).

## Result of the scripted run

`go run ./fabric/expenses-api` prints one line per request and exits 1 if any status differs from the one expected.

| # | Caller | Request | Status | What happened |
|---|--------|---------|:------:|---------------|
| 1 | anonymous | `GET /expenses` | 401 | No credential |
| 2 | forged token | `GET /expenses` | 401 | Token not signed by this server |
| 3 | `u:ana` | `POST /expenses/1002/approve` | 403 | An employee holds neither approving role; `needs` lists the roles and the limit |
| 4 | `u:ben` | `GET /expenses` | 200 | Worklist: 1001 and 1007 approvable, a reason given for each other expense |
| 5 | `u:ben` | `POST /expenses/1002/approve` | 403 | His own expense (`no-self-approval`) |
| 6 | `u:ben` | `POST /expenses/1003/approve` | 403 | 3100 is above his limit of 2500 |
| 7 | `u:ben` | `POST /expenses/1005/approve` | 403 | Cost center `CC-20` is mistyped |
| 8 | `u:ben` | `POST /expenses/1008/approve` | 403 | Gifts are not an ordinary category |
| 9 | `u:ben` | `POST /expenses/1001/approve` | 200 | Team lunch approved; 48 is booked against CC-2040 |
| 10 | `u:cho` | `POST /expenses/1009/approve` | 403 | 18000 needs a purchase order |
| 11 | `u:cho` | `POST /expenses/1010/approve` | 200 | Same purchase with `PO-481516`, within his 20000 limit |
| 12 | `u:cho` | `POST /expenses/1004/approve` | 403 | 9500 + 48 + 900 exceeds the 10000 budget, which fit before row 9 |
| 13 | `u:dee` | `POST /expenses/1003/approve` | 200 | Finance has no personal limit; `notify_finance` is discharged |
| 14 | `u:dee` | `GET /expenses/1006/approvers` | 200 | Empty list: no receipt, so nobody may approve it |
| 15 | `u:dee` | `POST /expenses/9999/approve` | 404 | No such expense; the policy is not asked |
| 16 | `u:dee` | `POST /expenses/1010/approve` | 409 | Already approved by Cho; no second notification |

The program prints this table itself (long cells are cut with `…`):

```
+----+--------+--------------------------------+--------+------------------------------------------------------+------------------------------------------------------------------+
| #  | Caller | Request                        | Status | Scenario                                             | Policy answer                                                    |
+----+--------+--------------------------------+--------+------------------------------------------------------+------------------------------------------------------------------+
| 1  | anon   | GET /expenses                  | 401    | no credential                                        | unauthenticated: missing or invalid bearer token                 |
| 2  | forged | GET /expenses                  | 401    | a token signed by someone else                       | unauthenticated: missing or invalid bearer token                 |
| 3  | u:ana  | POST /expenses/1002/approve    | 403    | an employee has no approval role                     | forbidden: needs one of roles [finance]                          |
| 4  | u:ben  | GET /expenses                  | 200    | Ben's worklist, with the reason for each refusal     | may approve 1001,1007; blocked on 8 others                       |
| 5  | u:ben  | POST /expenses/1002/approve    | 403    | Ben's own conference ticket                          | forbidden [no-self-approval]: nobody approves their own expense  |
| 6  | u:ben  | POST /expenses/1003/approve    | 403    | 3100 is above Ben's limit of 2500                    | forbidden: needs resource.amount <= subject.approval_limit (is … |
| 7  | u:ben  | POST /expenses/1005/approve    | 403    | mistyped cost center CC-20                           | forbidden: cost centers look like CC-1234                        |
| 8  | u:ben  | POST /expenses/1008/approve    | 403    | gifts are not an ordinary category                   | forbidden: gifts and other categories go to finance              |
| 9  | u:ben  | POST /expenses/1001/approve    | 200    | the team lunch: approved                             | approved by u:ben                                                |
| 10 | u:cho  | POST /expenses/1009/approve    | 403    | 18000 without a purchase order                       | forbidden: one of: needs resource.amount <= 10000 (is 18000) | … |
| 11 | u:cho  | POST /expenses/1010/approve    | 200    | 18000 with PO-481516, within Cho's 20000 limit       | approved by u:cho                                                |
| 12 | u:cho  | POST /expenses/1004/approve    | 403    | CC-2040 is at 9500 + 48; 900 no longer fits          | forbidden: requires resource.amount + resource.cc_spent <= reso… |
| 13 | u:dee  | POST /expenses/1003/approve    | 200    | finance approves above Ben's limit, and is notified  | approved by u:dee                                                |
| 14 | u:dee  | GET /expenses/1006/approvers   | 200    | who could approve the receipt-less 80?               | approvers: []                                                    |
| 15 | u:dee  | POST /expenses/9999/approve    | 404    | an expense that does not exist                       | not found                                                        |
| 16 | u:dee  | POST /expenses/1010/approve    | 409    | already approved by Cho: no second notice            | conflict: already approved                                       |
+----+--------+--------------------------------+--------+------------------------------------------------------+------------------------------------------------------------------+

notifications queued by the obligation handler: [notify_finance]
```

Totals: 16 requests; 2 are 401, 7 are 403, 3 are 200 on POST, 2 are 200 on GET, 1 is 404 and 1 is 409. Exactly one finance notification is queued (row 13).

## Things worth knowing

- **The decision and the action are separate moments.** The guard allows, then
  the handler takes a lock and asks again before booking, because another
  approval may have used up the budget in between (it answers 409 if so).
- **fh's `app.Test` shuts the app down after one request**, so the scripted run
  serves on a loopback port instead.
- **The wire format is JSON** (fh's `c.JSON`). The policy, schema and data stay BCL.
- **Tokens** here are `user.hmac(user)` under a per-run secret, to keep the
  example self-contained. In production, put your identity provider's
  verification in `Authenticate`; the middleware only needs a `fabric.Subject`.
