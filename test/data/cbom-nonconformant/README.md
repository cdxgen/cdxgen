# Nonconformant certificates for the CBOM readers

These fixtures belong to cdxgen issue 4929. Each file in `single/` is an
otherwise valid certificate issued and signed by `lab-ca` (RSA-2048) with one
field bent: an RSA key without NULL parameters, an exponent wider than 64 bits,
a brainpool or secp256k1 or SM2 curve, a duplicate extension, a name string
with an invalid character, BER lengths and so on. `single/issue-no-null.crt` is
the certificate from the issue, and `single/issue-refused-exponent.crt` carries
the exponent 2^64+1 that `openssl req -pkeyopt rsa_keygen_pubexp:18446744073709551617`
makes. `containers/` holds the same certificates in PEM bundles, concatenated DER,
PKCS#7, PKCS#12, JKS, JCEKS and OpenSSL `TRUSTED CERTIFICATE` files, including a
bundle with a corrupt block. `manifest.json` lists the SHA-256 of every
certificate in `single/` that `gen.mjs` wrote.

The files are generated, not hand-edited. `.gitattributes` marks them `-text`
so a checkout on Windows keeps the bytes the tests hash. Regenerate them with:

```bash
node gen.mjs <out>
bash containers.sh <out>
```

The run committed here used Node 26.13.1 (`gen.mjs`), OpenSSL 4.1.0 and keytool
from JDK 26 (`containers.sh`). The keys are generated on every run, so the
certificate hashes change with each run; the tests do not hard-code them. They
read the expected state, issue codes and key names from the table in
`lib/inventory/certificateFixtures.poku.js`, which comes from OpenSSL 4.1.0,
Go 1.27.4's `crypto/x509` and Node 26.13.1, and takes the hashes from the files.

No private key is written: `gen.mjs` keeps the signing key in memory and the
PKCS#12, JKS and JCEKS files hold trusted certificates only. The same files are
committed in cdxgen-plugins-bin under
`thirdparty/trustinspector/testdata/nonconformant/`, so both repositories test
the same certificates.

## Recorded plugin reports

`plugin-reports/` holds two trustinspector `certs --stdin --root <fixtures>`
reports over `single/` and `containers/`, recorded for the end-to-end test in
`lib/cli/cryptoCertsNonconformant.poku.js`. `trustinspector-main-188189ff.json`
comes from a build of cdxgen-plugins-bin at commit 188189ff (the 4.4.0 line):
it drops every certificate Go refuses and gives no certificate for a PKCS#12
store that has a certificate Go refuses. `trustinspector-fix.json`
comes from the build with the fix for the same issue (branch
`fix/trustinspector-unparsed-certs`): it lists every certificate entry and has
`features: ["certificate-parse-issues"]`. The files contain paths relative to
the fixtures directory and no host path. They are recordings of plugin output,
not hand-written.
