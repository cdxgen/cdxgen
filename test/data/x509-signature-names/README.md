# X.509 signature names

Self-signed throwaway certificates written with OpenSSL 4.1.1
(`openssl req -x509`), one per signature algorithm that the certificate readers
once recorded as a dotted OID, and two that bind X25519 and X448 keys
(`openssl x509 -force_pubkey`). The private keys were discarded.

The expected names in `lib/inventory/certificateSignatureNames.poku.js` come
from `openssl x509 -text`. `pss-maxsalt` (longest salt), `pss-mgf` (MGF1 with a
second hash) and `pss-sha1` (the default parameters) use parameter sets that Go's
crypto/x509 has no name for.
