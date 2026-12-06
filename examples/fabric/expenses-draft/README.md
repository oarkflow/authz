# expenses-draft

A candidate change to `../expenses` (version 4): the purchase-order rule is
dropped from the manager clause. Its own scenarios all pass, but a promise no
longer holds. See the "draft" section of `../expenses/README.md`.

```
fabric test   examples/fabric/expenses-draft    # passes
fabric verify examples/fabric/expenses-draft    # big-purchase-needs-po: holds false
cd examples && go run ./fabric/expenses-draft   # the CI gate in main.go: refuses it, exit 1
```
