# jsonlists: a policy over a list of objects, as one SQL query

A filter turns a policy into a `WHERE` clause so a database can return only the
rows a subject may see. That is easy for scalar columns. This example is about a
list of objects (`certs`, each with a name, level and expiry), stored the way many
applications store it: **as a JSON column**.

```bcl
rule "certified" {
  kind expr
  expr `some c in resource.certs (c.level >= 3 and c.expires > "2026-12-07T00:00:00Z")`
}
rule "tidy-tags" {
  kind expr
  expr `every t in resource.tags (t >= "a" and t < "n")`
}
```

## Telling the filter where the lists live

```go
collections := map[string]fabric.Collection{
    "resource.certs": {JSONColumn: "certs_json",
        Types: map[string]string{"name": "text", "level": "number", "expires": "time"}},
    "resource.tags": {JSONColumn: "tags_json", ValueType: "text"},
}
res, _ := sys.Engine.Filter(ctx, &fabric.FilterRequest{
    Subject: fabric.Subject{ID: "u:ann"}, Action: "read", ResourceType: "vendor",
    Dialect: "postgres", Table: "vendors", Collections: collections,
})
// res.SQL.Text, res.SQL.Args, res.Complete
```

JSON has no column types, so `Types` says how each element field is read (`text`,
`number`, `bool`, `time`). `Table` is the queried table: the subqueries refer to
its JSON column.

## What comes out

Each quantifier becomes counting subqueries over the unnested array. For every row
it counts the elements that **definitely pass** and **definitely fail** the body
and applies the combinator's range to those counts, so a missing field or a
missing list behaves exactly as three-valued `Check` does.

| Dialect | The array becomes | Reading a field |
|---|---|---|
| postgres | `jsonb_array_elements(col::jsonb) AS el(j)` | `(el.j ->> 'level')::float8` |
| sqlite | `json_each(col) AS el` | `json_extract(el.value, '$.level')` |
| mysql (8.0.14+) | `JSON_TABLE(col, '$[*]' COLUMNS(...))` | `el.level` (times to the second) |

The same mapping with `Table`/`Parent` instead of `JSONColumn` handles lists kept
in a child table.

## Run it

```
cd examples
go run ./fabric/jsonlists -dir fabric/jsonlists
```

It prints the three queries, then (if the `sqlite3` shell is installed) loads five
sample vendors into a real database, runs the query, and compares the rows with
what `Check` allows for each:

```
Check allows: [v1 v4]
sqlite returns: [v1 v4]
the database and Check agree
```

Why the others are out: `v2`'s certificate is expired, `v3` has a tag starting
with `Z`, `v5` has no certification at all.

The test suite runs the same comparison for 28 quantifier conditions on postgres
13/16/17 and mysql 8.0/8.4/9 in docker: `FABRIC_LIVE_SQL=1 go test ./pkg/fabric`.
