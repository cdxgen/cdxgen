# What this corpus takes from planted, and what it changes

Source: https://github.com/bobeleva/planted at commit
`17ff82401baac0b7c7e4f880b3d4912034f7b6ff`, Apache-2.0. `LICENSE` and
`NOTICE` beside this file are the upstream files. The data was offered in
https://github.com/cdxgen/cdxgen/issues/4971#issuecomment-7694498812.

The cases `keys-on-disk`, `keystore-java`, `tls-hybrid-mlkem-config`,
`code-node` and `code-python` are here as `cases/planted-*`.

- The source files and `openssl.cnf` are copied unchanged.
- The keys, certificates and the PKCS#12 store are not upstream files, which
  holds none. They were generated once with the commands of each `build.sh`,
  with OpenSSL 4.1.1 and keytool, outside a container, and committed. They are
  throwaway test keys. The store password is `changeit`.
- The Dockerfiles, `verify.sh` scripts and `case.yaml` files are not copied.
  The labels are written again in `case.json`, in the format of this corpus.
  They add OIDs, functions, the public key and algorithms of each certificate,
  the private keys of the store, `SHA-256` as the OAEP hash at its own line,
  RSA-OAEP, and the signature algorithm beside each signing call.
