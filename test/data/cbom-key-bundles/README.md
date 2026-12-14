# CBOM key bundles and extensionless DER keys (#4964)

Throwaway keys only. Ground truth by independent oracle:

- `control-pkcs8.pem`: PKCS#8 RSA-2048 private key (`openssl pkey -text`).
- `priv-then-validcert.pem`: the same PKCS#8 key followed by a valid
  self-signed certificate block for it.
- `priv-then-badcert.pem`: the same key followed by a truncated
  CERTIFICATE block (base64 of a cut DER).
- `badcert-then-priv.pem`: the truncated CERTIFICATE block first, then
  the same key.
- `der-pkcs8-noext` / `der-pkcs8.der`: PKCS#8 RSA-2048 in DER
  (`openssl pkey -inform DER`: 2048 bit).
- `der-pkcs1-noext`: PKCS#1 RSA-2048 in DER.
- `der-sec1-noext`: SEC1 EC private key, P-384
  (`openssl ec -inform DER`: 384 bit field).
- `spki-noext` / `spki.der` / `spki.pem`: SPKI RSA-2048 public key
  (`openssl pkey -pubin -inform DER`).

Expected CBOM facts (both `cbom` and `-t rootfs` modes):

- every bundle's private key is a `private-key` component with
  `format=PKCS8`, `size=2048` and an `algorithmRef` to RSA-2048;
- no unreadable-certificate component is created from the truncated
  blocks, and none merges occurrences across the two badcert files;
- the extensionless DER files classify by content in both modes.
