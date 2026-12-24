# golem crypto reports

`src` is a throwaway Go service written for these tests. It holds no key
material and is never run. The two reports are golem's own output for it, with
the scan directory replaced by `/src/cryptosvc` and the sections the tests do
not read removed:

- `golem-report.json`: golem built from the change for
  cdxgen-plugins-bin issue 313.
- `golem-report-4.7.0.json`: the released golem 4.7.0.

Both were produced with
`golem analyze --dir src --callgraph static --dataflow crypto`. The 4.7.0
report adds `--taint-engine legacy`: the default engine of 4.7.0 reports no
flow into `golang.org/x/crypto/pbkdf2.Key`.
