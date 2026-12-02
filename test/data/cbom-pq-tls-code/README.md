# TLS key-exchange groups written in code (issue 4930)

Fifty-seven folders, one JS file each: the six post-quantum groups the
issue names (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024,
MLKEM512, MLKEM768, MLKEM1024) written in each of the eight call shapes
that reach them (tls.createServer, tls.connect, tls.createSecureContext,
https.createServer, new https.Agent, http2.createSecureServer,
http2.connect, the tls.DEFAULT_ECDH_CURVE assignment) plus a colon list
pairing the group with a classical one. The `control-*` folders hold the
classical list (X25519:P-256), the library default (`auto`, which records
nothing) and an environment-driven value.

Regenerate with `gen.sh`. `lib/cli/cryptoPqTlsCode.poku.js` scans every
folder and asserts the protocol component's configuredGroups (normalized
the same way the config-file reader normalizes them), the hybrid flag and
the invariant checker's verdict.
