# SSH ML-DSA key fixtures

`generator/` writes every other file here with `golang.org/x/crypto/ssh`
v0.60.0 on Go 1.27: run `go run . ..` in it. The keys are throwaway test keys
derived from fixed seeds in the generator, and no private key is written.
`facts.json` holds the key types, hashes and the host names that must never
reach a BOM.
