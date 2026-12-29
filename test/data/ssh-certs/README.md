# OpenSSH certificates and private key files

Every key here is a throwaway made for these files and used nowhere else.

`generator/generate.sh` signs the certificates of the classical key types with
`ssh-keygen -s` (OpenSSH 9.9), writes a KRL with `ssh-keygen -k`, and records
what `ssh-keygen -L` and `ssh-keygen -l` read back in `ssh-keygen-L.txt` and
`fingerprints.txt`. The private keys it uses are deleted when it ends.

`generator/main.go` uses golang.org/x/crypto v0.60.0 for the certificates of
the ML-DSA, composite and security-key types (the security-key signatures are
made with ordinary keys in the form a token writes) and for the private key
files. The `id_ed25519`, `id_rsa` and `id_mldsa44_ed25519` files are written by
`ssh.MarshalPrivateKey`, and in `encrypted/` by
`ssh.MarshalPrivateKeyWithPassphrase` with the passphrase the generator
states. x/crypto writes no standalone ML-DSA or security-key private files, so those
are built by hand on the layout of `PROTOCOL.key` with the real public key
blob. The security-key files and the encrypted ML-DSA files have filler for the
private section. The unencrypted ML-DSA files hold the throwaway seed in a
section laid out like the composite key x/crypto writes, since no specification
defines one. `lib/inventory/sshCertificates.poku.js` reads that seed, derives
the key with `node:crypto`, checks that its public half is the one in the file
and signs with it, so the files agree with FIPS 204. No independent SSH tool
confirms the layout, and cdxgen never reads a private section.

The critical options, extensions, serial numbers, comments and private sections
are sentinels that no output may hold. The key ids and principals are sentinels
that only their own BOM properties may hold.
