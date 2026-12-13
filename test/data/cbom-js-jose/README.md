# cbom-js-jose

A trimmed copy of the `dist/webapi` tree of jose 6.3.1 (npm), kept as a CBOM
fixture for WebCrypto and JOSE algorithm coverage. The package is
zero-dependency, so it also exercises the manifest-only subject path.

Regenerate and trim with:

    npm pack jose@6.3.1
    tar -xzf jose-6.3.1.tgz
    # copy package/dist/webapi (lib, key, jwk and index.js), package.json
    # and an MIT licence notice into this directory

Files kept: the JWE and JWS algorithm tables, content encryption, key
management, key import/export/generation, JWK helpers and the index. Tree
utilities (base64url, errors, deflate), the jwt/ and jwe|jws request modules
and jwks/ fetching were dropped because they hold no additional
crypto.subtle call sites or JOSE algorithm labels.

Expected crypto inventory (from reading the files, not from cdxgen output):
the JOSE labels A128KW, A192KW, A256KW, A128GCMKW, A192GCMKW, A256GCMKW,
A128GCM, A192GCM, A256GCM, A128CBC-HS256, A192CBC-HS384, A256CBC-HS512,
PBES2-HS256+A128KW, PBES2-HS384+A192KW, PBES2-HS512+A256KW, RSA-OAEP,
RSA-OAEP-256, RSA-OAEP-384, RSA-OAEP-512, ES256, ES384, ES512, PS256,
PS384, PS512, RS256, RS384, RS512, EdDSA, Ed25519, ML-DSA-44, ML-DSA-65,
ML-DSA-87, ECDH-ES and their +KW forms; the WebCrypto names AES-GCM,
AES-CBC, AES-KW, HMAC, PBKDF2, RSA-OAEP, ECDH, X25519, ECDSA,
RSASSA-PKCS1-v1_5, RSA-PSS, Ed25519 and SHA-256/384/512 digests. jose
documents ES256K and RSA1_5 as supported algorithm names, but the 6.3.1
webapi build states neither in the files kept here, so neither appears in
this tree's labels.
