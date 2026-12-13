# cbom-key-material

Adversarial key-material fixture for the CBOM tests. The tree `r/` is a fake
root filesystem holding private keys, keystores and trusted package keys in
the places a real image would have them, plus the `deb` and yum repo snippets
that reference the keys.

Every key here was generated for this fixture and is useless outside it. The
regeneration script is `gen-fixture.sh` in this directory; run it once and
commit the result, never at test time. Tools used for this copy of the
fixture: OpenSSH 10, OpenSSL 4.1.0, keytool from JDK 27, gpg 2.5.24.

Passwords and private values present in the fixture, used by the leak checks
in the tests: the OpenSSH passphrase `secretpass`, the PKCS#8 password `x`,
the keystore passwords `changeit` and `s3cretpw`. None of them may appear in
a BOM, log or trace.

## Ground truth

Recorded from the oracles, not from cdxgen output: `ssh-keygen -l -f`,
`ssh-keygen -y -P`, `openssl pkey -text -noout`, `openssl asn1parse`,
`keytool -list -v`, and `gpg --list-packets`.

| File | Truth |
| --- | --- |
| `etc/ssh/ssh_host_rsa_key` | RSA private key, 2048 bits, OpenSSH container, no extension |
| `etc/ssh/ssh_host_ecdsa_key` | ECDSA private key, P-384 (384 bits), OpenSSH container |
| `etc/ssh/ssh_host_rsa_key.pub`, `ssh_host_ecdsa_key.pub` | matching OpenSSH public keys |
| `home/u/.ssh/id_ed25519` + `.pub` | Ed25519 key pair (256 bits) |
| `home/u/.ssh/id_enc_ed25519` | Ed25519 private key, passphrase-protected; header records cipher `aes256-ctr` and KDF `bcrypt`; public key blob and KDF parameters are unencrypted |
| `app/.ssh/deploy.key` | RSA private key, 3072 bits, in a dot directory, no `.pub` beside it |
| `deploy/legacy_rsa` | RSA private key, 2048 bits, PKCS#1 `BEGIN RSA PRIVATE KEY`, no extension |
| `deploy/server.key` | RSA private key, 2048 bits, PKCS#8 PEM |
| `deploy/server.der` | same key, PKCS#8 DER |
| `deploy/ec-pkcs8.pem` | EC private key, P-256, PKCS#8 |
| `deploy/ec-sec1.pem` | EC private key, P-384, SEC1 (`BEGIN EC PRIVATE KEY`) |
| `deploy/ed448.pem` | Ed448 private key (456 bits), PKCS#8 |
| `deploy/mldsa65.pem` | ML-DSA-65 private key, PKCS#8 |
| `deploy/mlkem768.pem` | ML-KEM-768 private key, PKCS#8 |
| `deploy/enc-pkcs8.key` | encrypted PKCS#8 (`ENCRYPTED PRIVATE KEY`), PBES2 with PBKDF2 (2048 iterations, PRF hmacWithSHA256) and AES-256-CBC; the key algorithm is unreadable without the password (`x`) |
| `keystores/keystore.p12` | PKCS#12, password `changeit`, one `PrivateKeyEntry` alias `probe`, RSA 2048 certificate |
| `keystores/custom.pfx` | PKCS#12, password `s3cretpw`, same shape |
| `keystores/keystore.jks` | JKS, password `changeit`, one `PrivateKeyEntry` alias `probe` |
| `keystores/secret.p12` | PKCS#12, password `changeit`, one `SecretKeyEntry` alias `aes`, AES-256 secret key |
| `keystores/legacy-rc2.p12` | PKCS#12 written with `openssl pkcs12 -export -legacy`, RC2/3DES, password `changeit` |
| `etc/apk/keys/probe-1.rsa.pub` | RSA-2048 public key, SPKI PEM |
| `etc/apt/trusted.gpg.d/probe.asc` | OpenPGP public key, RSA-3072 (`algo 1`), key id `AE515739D4892A8E`, created 2026-12-11, key expires after 1y |
| `etc/apt/trusted.gpg.d/probe.gpg` | same key, binary form |
| `etc/pki/rpm-gpg/RPM-GPG-KEY-probe` | same bytes as `probe.asc`, extensionless |
| `usr/share/keyrings/probe-ed-archive-keyring.gpg` | OpenPGP public key, EdDSA on Ed25519 (`algo 22`), key id `8AEDA0B632FD7948` |
| `etc/apt/sources.list.d/probe.list` | `deb` source with `signed-by=/usr/share/keyrings/probe-ed-archive-keyring.gpg` |
| `etc/yum.repos.d/probe.repo` | yum repo with `gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-probe` |
| `etc/os-release` | Debian 12 marker so rootfs scans detect the distro |
