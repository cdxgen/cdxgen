// The algorithms the JavaScript source scan keeps without an OID. This module
// imports nothing, so that the collector, the BOM filters and the invariant
// checker can share one list.

// Algorithms that have no registered OID, or whose OID needs a size, digest or
// mode the source does not state. The key is the name in lower case without
// separators; the value is the name, spelled as pythonCrypto.js spells it,
// the primitive and, for what a quantum computer or a classical attack
// breaks, the NIST category 0. A name that is not here or in the block cipher
// pattern below stays skipped: a scanned string is not proof of an algorithm.
const UNREGISTERED_ALGORITHMS = new Map(
  [
    ["HMAC", "mac"],
    ["HKDF", "kdf"],
    ["bcrypt", "kdf"],
    ["Argon2", "kdf"],
    ["Argon2d", "kdf"],
    ["Argon2i", "kdf"],
    ["Argon2id", "kdf"],
    ["ConcatKDF", "kdf"],
    ["X963KDF", "kdf"],
    ["BLAKE-224", "hash"],
    ["BLAKE-256", "hash"],
    ["BLAKE-384", "hash"],
    ["BLAKE-512", "hash"],
    ["BLAKE2b", "hash"],
    ["BLAKE2s", "hash"],
    ["BLAKE3", "hash"],
    ["SHA-0", "hash"],
    ["Keccak", "hash"],
    ["Keccak-224", "hash"],
    ["Keccak-256", "hash"],
    ["Keccak-384", "hash"],
    ["Keccak-512", "hash"],
    ["Whirlpool", "hash"],
    ["cSHAKE128", "xof"],
    ["cSHAKE256", "xof"],
    ["TurboSHAKE128", "xof"],
    ["TurboSHAKE256", "xof"],
    ["KT128", "xof"],
    ["KT256", "xof"],
    ["KangarooTwelve", "xof"],
    ["KMAC", "mac"],
    ["CMAC", "mac"],
    ["AES-CMAC", "mac"],
    ["Poly1305", "mac"],
    ["SipHash", "mac"],
    ["ChaCha8", "stream-cipher"],
    ["ChaCha12", "stream-cipher"],
    ["ChaCha20", "stream-cipher"],
    ["Salsa20", "stream-cipher"],
    ["XChaCha20", "stream-cipher"],
    ["XSalsa20", "stream-cipher"],
    ["Rabbit", "stream-cipher"],
    ["XChaCha20-Poly1305", "ae"],
    ["XSalsa20-Poly1305", "ae"],
    ["Schnorr", "signature", 0],
    ["Ed25519ctx", "signature", 0],
    ["Ed25519ph", "signature", 0],
    ["Ed448ph", "signature", 0],
    ["Blowfish", "block-cipher"],
    ["CAST5", "block-cipher"],
    ["SEED", "block-cipher"],
    ["RC2", "block-cipher", 0],
    ["3DES", "block-cipher", 0],
  ].map(([name, primitive, level]) => [
    name.toLowerCase().replaceAll("-", ""),
    { name, primitive, level },
  ]),
);
UNREGISTERED_ALGORITHMS.set("tripledes", UNREGISTERED_ALGORITHMS.get("3des"));
// AES with what the source states of its size and mode, in the OpenSSL
// (`aes-256-ctr`), table (`aes256-CTR`) and WebCrypto (`AES-CTR`) spellings.
const AES_NAME_PATTERN =
  /^(?:id-)?aes(?:-?(128|192|256))?(?:-(cbc|ccm|cfb|cfb1|cfb8|ctr|ecb|gcm|gcm-siv|kw|kwp|ocb|ofb|siv|xts))?$/i;
const OTHER_BLOCK_CIPHER_PATTERN =
  /^(des|des-ede3|bf|blowfish|cast5|rc2)-(cbc|ctr|ecb|cfb|cfb1|cfb8|ofb)$/i;
const OTHER_BLOCK_CIPHER_NAMES = new Map([
  ["des", ["DES", 0]],
  ["des-ede3", ["3DES", 0]],
  ["bf", ["Blowfish"]],
  ["blowfish", ["Blowfish"]],
  ["cast5", ["CAST5"]],
  ["rc2", ["RC2", 0]],
]);
// HKDF with a digest that has no HKDF OID, in the registry spelling.
const HKDF_NAME_PATTERN =
  /^hkdf-((?:sha-(?:1|224|512\/(?:224|256))|sha3-(?:224|256|384|512))|md5|sm3)$/i;
const AES_QUANTUM_LEVELS = { 128: 1, 192: 3, 256: 5 };
// The values of the CycloneDX mode enum; every other mode is `other`.
const SCHEMA_CIPHER_MODES = new Set([
  "cbc",
  "ccm",
  "cfb",
  "ctr",
  "ecb",
  "gcm",
  "ofb",
]);

function schemaCipherMode(mode) {
  const lower = mode.toLowerCase().replace(/^cfb[18]$/, "cfb");
  return SCHEMA_CIPHER_MODES.has(lower) ? lower : "other";
}

/**
 * Describe an algorithm that the source scan reports without an OID, because
 * none is registered for it or the source states no size, digest or mode to
 * pick one. Nothing is added to what the name states.
 *
 * @param {string} name Algorithm name, in any spelling
 * @returns {{name: string, primitive: string, mode?: string, parameterSetIdentifier?: string, nistQuantumSecurityLevel?: number}|undefined}
 *   The description, or undefined when the name is not a known algorithm
 */
export function unregisteredAlgorithm(name) {
  const trimmed = String(name || "").trim();
  const aes = AES_NAME_PATTERN.exec(trimmed);
  if (aes) {
    const bits = aes[1];
    const mode = aes[2]?.toUpperCase();
    let primitive = "block-cipher";
    if (mode === "KW" || mode === "KWP") {
      primitive = "key-wrap";
    } else if (/^(?:CCM|GCM|GCM-SIV|OCB|SIV)$/.test(mode || "")) {
      primitive = "ae";
    }
    return {
      name: ["AES", bits, mode].filter(Boolean).join("-"),
      primitive,
      ...(mode && primitive !== "key-wrap"
        ? { mode: schemaCipherMode(mode) }
        : {}),
      ...(bits
        ? {
            parameterSetIdentifier: bits,
            nistQuantumSecurityLevel: AES_QUANTUM_LEVELS[bits],
          }
        : {}),
    };
  }
  const hkdf = HKDF_NAME_PATTERN.exec(trimmed);
  if (hkdf) {
    return { name: `HKDF-${hkdf[1].toUpperCase()}`, primitive: "kdf" };
  }
  const cipher = OTHER_BLOCK_CIPHER_PATTERN.exec(trimmed);
  const [family, level] = cipher
    ? OTHER_BLOCK_CIPHER_NAMES.get(cipher[1].toLowerCase())
    : [];
  const known = cipher
    ? {
        name: `${family}-${cipher[2].toUpperCase()}`,
        primitive: "block-cipher",
        mode: schemaCipherMode(cipher[2]),
        level,
      }
    : UNREGISTERED_ALGORITHMS.get(trimmed.toLowerCase().replace(/[-_]/g, ""));
  if (!known) {
    return undefined;
  }
  const { level: quantumLevel, ...description } = known;
  return {
    ...description,
    ...(quantumLevel === undefined
      ? {}
      : { nistQuantumSecurityLevel: quantumLevel }),
  };
}

/**
 * Whether a component is one the source scan made for a known algorithm with no
 * OID: it names a source file or a JWK file as where it was read, and carries
 * the canonical name.
 *
 * @param {Object} component A CycloneDX cryptographic-asset component
 * @returns {boolean} True when the component may stay without an OID
 */
export function isUnregisteredSourceAlgorithm(component) {
  return (
    Boolean(component?.properties) &&
    component.properties.some(
      (property) =>
        property.name === "cdx:crypto:sourceType" &&
        /^(?:js-ast:|jwk-file$)/.test(property.value),
    ) &&
    unregisteredAlgorithm(component.name)?.name === component.name
  );
}
