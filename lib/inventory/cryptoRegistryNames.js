// Registry spellings and NIST quantum security categories for the classical
// algorithms cdxgen names (issue 4930).
//
// data/crypto-oid.json spells an algorithm the way its OID registry does
// (`sha-256`, `aes256-GCM`, `hmacWithSHA256`). The CycloneDX cryptography
// registry in data/cryptography-defs.json spells it with the family variant
// patterns (`SHA-256`, `AES-256-GCM`, `HMAC-SHA-256`). Every component name
// follows the registry, so a hash found in code and the same hash found by
// another producer land on one component.

// OID-registry name to registry name. A rule returns undefined for a name it
// does not recognise, and the caller keeps the OID-registry spelling: a
// guessed registry name is worse than the registry's own.
const NAME_RULES = [
  [/^sha-(1|224|256|384|512)$/, (m) => `SHA-${m[1]}`],
  [/^sha-512\/(224|256)$/, (m) => `SHA-512/${m[1]}`],
  // The registry spells the SHA-3 digests without the family hyphen
  // ("SHA3-256") since the 2026-02-24 refresh of
  // data/cryptography-defs.json.
  [/^sha3-(224|256|384|512)$/, (m) => `SHA3-${m[1]}`],
  [/^shake(128|256)$/, (m) => `SHAKE${m[1]}`],
  [/^md([245])$/, (m) => `MD${m[1]}`],
  [/^ripemd(128|160|256)$/, (m) => `RIPEMD-${m[1]}`],
  [/^blake2b512$/, () => "BLAKE2b-512"],
  [/^blake2s256$/, () => "BLAKE2s-256"],
  [
    /^aes(128|192|256)-(ECB|CBC|OFB|CFB|GCM|CCM|GMAC|XTS)$/,
    (m) => `AES-${m[1]}-${m[2]}`,
  ],
  [/^aes(128|192|256)-wrap$/, (m) => `AES-${m[1]}-Wrap`],
  [/^aes(128|192|256)-wrap-pad$/, (m) => `AES-${m[1]}-Wrap-PAD`],
  [
    /^aria(128|192|256)-(ecb|cbc|cfb|ofb|ctr|gcm|ccm|cmac|ocb2)$/,
    (m) => `ARIA-${m[1]}-${m[2].toUpperCase()}`,
  ],
  [
    /^camellia(128|192|256)-(ecb|cbc|cfb|ofb|ctr|gcm|ccm)$/,
    (m) => `CAMELLIA-${m[1]}-${m[2].toUpperCase()}`,
  ],
  [/^hmacWithSHA(1|224|256|384|512)$/, (m) => `HMAC-SHA-${m[1]}`],
  [/^id-hmacWithSHA3-(224|256|384|512)$/, (m) => `HMAC-SHA3-${m[1]}`],
  [/^hmacMD5$/, () => "HMAC-MD5"],
  [/^hmacSHA$/, () => "HMAC-SHA-1"],
  [/^kmacShake(128|256)$/, (m) => `KMAC${m[1]}`],
  [/^aes$/, () => "AES"],
  [/^rc4$/, () => "RC4"],
  [/^rc2CBC$/, () => "RC2-CBC"],
  [/^rc2ECB$/, () => "RC2-ECB"],
  [/^des$/, () => "DES"],
  [/^idea$/, () => "IDEA"],
  [/^des-EDE3-CBC$/, () => "3DES-CBC"],
  [/^chaCha20Poly1305$/, () => "ChaCha20-Poly1305"],
  [/^id-RSAES-OAEP$/, () => "RSA-OAEP"],
  [/^(?:dhKeyAgreement|dhpublicnumber)$/, () => "FFDH"],
  [/^id-ecDH$/, () => "ECDH"],
  [/^(?:x25519|curveX25519)$/, () => "x25519"],
  [/^curveX448$/, () => "x448"],
  [/^(?:Ed25519|ed25519|curveEd25519)$/, () => "Ed25519"],
  [/^(?:Ed448|ed448|curveEd448)$/, () => "Ed448"],
  // Signature schemes named by their OID: the same names Go prints for the
  // certificate signature algorithms (SHA256-RSA, ECDSA-SHA256), and the
  // GB/T 32918 and GM/T 0006 schemes Go prints nothing for.
  [
    /^(md2|md4|md5|sha1|sha224|sha256|sha384|sha512)WithRSAEncryption$/,
    (m) => `${m[1].toUpperCase()}-RSA`,
  ],
  // GM/T 0006 and data/crypto-oid.json read 1.2.156.10197.1.504 as SM3 with
  // RSA; Bouncy Castle's GMObjectIdentifiers lists it as sm2sign_with_sha512.
  // The committed fixture is signed as SM3 with RSA.
  [/^sm3WithRSAEncryption$/, () => "SM3withRSA"],
  [/^sm2sign_with_sm3$/, () => "SM2withSM3"],
  [/^id-ecdsa-with-sha3-(224|256|384|512)$/, (m) => `ECDSA-SHA3-${m[1]}`],
  [/^id-dsa-with-sha3-(224|256|384|512)$/, (m) => `DSA-SHA3-${m[1]}`],
  [
    /^id-rsassa-pkcs1-v1_5-with-sha3-(224|256|384|512)$/,
    (m) => `SHA3-${m[1]}-RSA`,
  ],
  [/^dsaWithSha(224|256|384|512)$/, (m) => `DSA-SHA${m[1]}`],
  [/^PBKDF2$/, () => "PBKDF2"],
  [/^PBES2$/, () => "PBES2"],
];

/**
 * The CycloneDX registry spelling of an OID-registry algorithm name.
 *
 * @param {string} name name from data/crypto-oid.json, such as `aes256-GCM`
 * @returns {string|undefined} registry name such as `AES-256-GCM`, or
 *   undefined when no rule recognises the name
 */
export function registryNameOfOidName(name) {
  if (typeof name !== "string" || !name) {
    return undefined;
  }
  for (const [pattern, build] of NAME_RULES) {
    const match = pattern.exec(name);
    if (match) {
      return build(match);
    }
  }
  return undefined;
}

// Primitives NIST broke or deprecated classically. They carry level 0: a
// classical attack already beats the claimed strength, so no category
// applies. Matching is by registry name or family prefix.
const CLASSICALLY_BROKEN = /^(?:MD2|MD4|MD5|SHA-1|DES|3DES|RC2|RC4)(?:-|$)/;

// Algorithms a quantum computer breaks outright (Shor): every RSA scheme,
// DSA, Diffie-Hellman over a finite field and every elliptic-curve
// algorithm, including the signature OIDs that pair them with a digest.
// The GB/T 32918 and GM/T 0006 schemes read the same: SM2withSM3 is an
// elliptic-curve scheme and SM3withRSA an RSA one. Level 0 is
// a fact about these, not a policy.
const SHOR_BROKEN =
  /^(?:RSA|RSASSA|RSAES|DSA|FFDH|DH|ECDSA|ECDH|ECIES|EdDSA|Ed25519|Ed448|x25519|x448|X25519|X448|SM2|SM3withRSA|ElGamal|EC-ElGamal|MD\d-RSA|SHA\d+-RSA|SHA3-\d+-RSA)/;

// NIST PQC call for proposals, "Evaluation Criteria", section 4.A.5. A
// category is the cost of the attack the primitive resists: AES key search
// for 1 (128-bit), 3 (192-bit) and 5 (256-bit), and collision search for
// SHA-256 and SHA3-256 (2) and SHA-384 and SHA3-384 (4). SHA-512 and
// SHA3-512 are placed at 5 by the same rule (collision cost of 2^256
// classically, matching AES-256 key search); NIST's text does not name them.
const KEY_SIZE_CATEGORY = new Map([
  [128, 1],
  [192, 3],
  [256, 5],
]);
const HASH_CATEGORY = new Map([
  ["SHA-256", 2],
  ["SHA3-256", 2],
  ["SHA-384", 4],
  ["SHA3-384", 4],
  ["SHA-512", 5],
  ["SHA3-512", 5],
]);

/**
 * The NIST quantum security category a classical algorithm name states, or
 * undefined when the standard states none. Never defaults to 0: an unknown
 * algorithm has no category rather than a false one.
 *
 * 0 means a quantum computer (or a classical attack) breaks the algorithm:
 * RSA, DSA, finite-field and elliptic-curve algorithms, and MD5, SHA-1, DES,
 * 3DES and RC4. Block ciphers and their modes take the category of their key
 * size (AES-128 1, AES-192 3, AES-256 5, and the same for the ciphers that
 * state a key size in the name). A digest takes its collision category.
 * HMAC, KDFs and XOFs carry none: NIST does not assign one.
 *
 * @param {string} name registry name of the algorithm
 * @returns {number|undefined} category 0 to 5, or undefined
 */
export function classicalQuantumSecurityLevel(name) {
  if (typeof name !== "string" || !name) {
    return undefined;
  }
  if (CLASSICALLY_BROKEN.test(name)) {
    return 0;
  }
  if (SHOR_BROKEN.test(name)) {
    return 0;
  }
  if (HASH_CATEGORY.has(name)) {
    return HASH_CATEGORY.get(name);
  }
  const cipher = /^(?:AES|ARIA|CAMELLIA)-(128|192|256)(?:-|$)/.exec(name);
  if (cipher) {
    return KEY_SIZE_CATEGORY.get(Number(cipher[1]));
  }
  return undefined;
}
