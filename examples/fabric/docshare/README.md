# docshare: listing documents with the policy inside the SQL

**The situation.** A notes product stores every document in one table. "Show me
my documents" must return the right rows, in the right order, with correct
counts and stable pages. Loading rows and filtering them in the application
breaks all of that, and one forgotten check leaks a document. So the policy
becomes a `WHERE` clause. The same policy still answers "may Bob open document
d01?" for single documents, and the two must never disagree.

## The policy

| Rule | Says |
|---|---|
| `owner` | `resource.owner == subject.user_id` |
| `shared-with-me` | some share entry names one of the subject's principals (the user or a group), grants `viewer` or `editor`, and has not expired (`s.expires > env.now`) |
| `workspace-member` | internal document in a workspace the subject belongs to |
| `public` | public document |
| `published` | none of the labels is `draft` or `embargoed` (applies to workspace and public access, not to the owner or an explicit share) |
| `held-from-me` | `legal_hold` and the subject is not a legal officer: a deny clause, outranking everything, even the owner |

The share entries are a **list of objects** (`principal`, `role`, `expires`) and
the labels a list of strings. The application keeps them in JSON columns
(`shares_json`, `labels_json`).

## The two ways to ask

```go
// one document
d, _ := sys.Engine.Check(ctx, &fabric.Request{Subject: ..., Action: "read",
    Resource: fabric.Resource{Type: "document", ID: "d01"}, Env: map[string]any{"now": now}})

// all documents, as SQL
res, _ := sys.Engine.Filter(ctx, &fabric.FilterRequest{
    Subject: fabric.Subject{ID: "u:alice"}, Action: "read", ResourceType: "document",
    Dialect: "postgres", Table: "documents", Time: now, Env: map[string]any{"now": now},
    Collections: map[string]fabric.Collection{
        "resource.shares": {JSONColumn: "shares_json",
            Types: map[string]string{"principal": "text", "role": "text", "expires": "time"}},
        "resource.labels": {JSONColumn: "labels_json", ValueType: "text"},
    },
})
// SELECT ... FROM documents WHERE workspace_id = $1 AND (res.SQL.Text) ORDER BY ... LIMIT 20
```

Everything about the *subject* (their principals, workspaces, whether they are a
legal officer) and the *clock* is decided before the query is built and goes in as
bound arguments. What depends on the row stays in the SQL. The result carries
`Complete`: when a rule cannot be expressed in SQL, `Complete` is false, the query
is a superset, and the application re-checks the returned rows with `Check`.
Here every rule is expressible.

`Collections` tells the filter where the lists live. `JSONColumn` reads the array
with the database's JSON functions: `jsonb_array_elements` on Postgres, `json_each`
on SQLite, `JSON_TABLE` on MySQL 8.0.14 or later. `Types` says how each element
field is read, because JSON has no column types.

## Run it

```
fabric test examples/fabric/docshare                      # 12 scenarios, one document at a time
fabric verify examples/fabric/docshare                    # the legal-hold promise, proved
cd examples && go run ./fabric/docshare
```

The program loads the documents into a real SQLite table (the `sqlite3` shell is
needed), prints the Postgres query the application would send for one user, then
runs the compiled policy for every user and compares each result with `Check`,
document by document:

```
== 2026-12-07: who sees what
  u:alice   3 docs [d01 d02 d05]  (agrees with Check)
  u:bob     5 docs [d01 d03 d04 d05 d10]  (agrees with Check)
  ...
== 2027-03-02: the same data, three months on
  u:bob     4 docs [d03 d04 d05 d10]  (agrees with Check)
```

Bob loses `d01` between the two runs without anyone editing anything: his share
expired. Time is an input, not stored state.

The repository's test suite runs the same example on **real Postgres and MySQL**
servers in docker, for all six users at both dates:

```
FABRIC_LIVE_SQL=1 go test ./pkg/fabric -run DocshareExampleLive
```

## Things the data is built to exercise

* `d01` a draft shared with Bob, until a date (share expiry).
* `d03` a group share (`g:sales`, editor) reaching Frank, who is not the owner.
* `d04` a share that already expired.
* `d06` a public page, but embargoed.
* `d07` under legal hold: frozen even for its owner, still open to the legal
  officer who is in the group it was shared with.
* `d09` a share with a role the policy does not know (`commenter`): grants nothing.
