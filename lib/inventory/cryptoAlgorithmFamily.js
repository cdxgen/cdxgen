// Maps cdxgen's detected cryptographic-algorithm names onto the CycloneDX 1.7
// `cryptoProperties.algorithmProperties.algorithmFamily` enum and curve names
// onto the `ellipticCurve` enum, both defined in
// data/cryptography-defs.schema.json. The spellings of a curve come from the
// registry, data/cryptography-defs.json.
//
// Losing cryptographic data to satisfy an enum is the wrong trade, so an
// unmappable curve name falls back to the deprecated 1.6 free-text `curve`
// property rather than being dropped. An unmappable algorithm family is left
// unset: the algorithm is still represented by its OID/primitive, and a wrong
// family is worse than none.

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";

const cryptoDefs = JSON.parse(
  readFileSync(
    join(dirNameStr, "data", "cryptography-defs.schema.json"),
    "utf-8",
  ),
);
const cryptoOids = JSON.parse(
  readFileSync(join(dirNameStr, "data", "crypto-oid.json"), "utf-8"),
);
const ALGORITHM_FAMILIES = new Set(
  cryptoDefs.definitions.algorithmFamiliesEnum.enum,
);

// Exported so the drift test (lib/inventory/cryptoAlgorithmFamily.poku.js)
// can fail when a family cdxgen's own tables name is missing from the enum.
export { ALGORITHM_FAMILIES as algorithmFamilies };

// The compact upper-case names of the families the 2026-02-24 registry
// names but the 1.7 schema enum does not list (ANSI-KDF, SSH-KDF, TLS-PRF,
// SP800-56C, RSA-X931; the 2.0 cryptography defs carry them all). A family
// the 1.7 schema would reject is worse than none, so a name that is only
// such a family resolves to no family instead of the nearest rule: SSH-KDF
// would otherwise land in the HKDF rule through its HKDF substring.
const ENUM_MISSING_FAMILIES = new Set([
  "ANSIKDF",
  "SSHKDF",
  "TLSPRF",
  "SP80056C",
  "RSAX931",
]);

const ELLIPTIC_CURVES = new Set(cryptoDefs.definitions.ellipticCurvesEnum.enum);
// The `primitive` enum lives on `algorithmProperties` in bom-1.7.schema.json.
// Source the allowed values once so a non-conforming detected primitive (for
// example a rusi "key-generation" kind) is not written into a field the schema
// constrains to a closed enum.
const bom17 = JSON.parse(
  readFileSync(join(dirNameStr, "data", "bom-1.7.schema.json"), "utf-8"),
);
const VALID_PRIMITIVES = new Set(
  bom17.definitions.cryptoProperties.properties.algorithmProperties.properties
    .primitive.enum,
);
// The classical security strength of a key size, per SP 800-57 Table 2
// (data/crypto-classical-strength.json), so a key-derived algorithm
// component states the level CBS-003 compares (cdxgen/cdxgen#4961).
const classicalStrength = JSON.parse(
  readFileSync(
    join(dirNameStr, "data", "crypto-classical-strength.json"),
    "utf-8",
  ),
);

// Every family name in its compact form, so a detected name that *is* a family
// resolves without a hand-written rule. This covers the long tail of the enum
// — MD5, RIPEMD, ARIA, Twofish, Serpent, Whirlpool and the rest — which no
// rule below mentions. Matching is exact: a name equal to a family is that
// family, no substring guessing.
const FAMILY_BY_COMPACT_NAME = new Map(
  [...ALGORITHM_FAMILIES].map((family) => [compactUpperCase(family), family]),
);

// Names that resolve to no family, checked before every other rule. The
// first group are TLS key-exchange group names, not algorithms: X25519MLKEM768
// and SecP384r1MLKEM1024 are hybrids whose halves are the algorithms, and
// the traced and configured-group producers split a hybrid into its halves
// through lib/inventory/tracedCrypto.js. The second group are the
// pre-standard spellings Kyber, Dilithium and SPHINCS+: an algorithm the
// FIPS standards did not name carries no FIPS family, whatever hash its
// name mentions. The migration guidance in lib/inventory/pqcMigration.js
// reads these names through its own tables, because recommending a
// migration is different from stating a family. The bare spellings MLKEM768
// and ml-kem-768 compact to the same string and stay resolvable, because
// the algorithm named ML-KEM-768 is exactly what the family enum says.
// FrodoKEM, HQC, Classic-McEliece, Falcon and BIKE left this list when the
// registry gave them families (see FAMILY_RULES below); Kyber, Dilithium and
// Sphincs+ stay, because the FIPS standards renamed their algorithms and the
// pre-standard spelling names no family. SABER and NTRU were not selected.
const NO_FAMILY_RULES = [
  /^X25519MLKEM\d+$/,
  /^SECP\d+R1MLKEM\d+$/,
  /^CURVESM2MLKEM\d+$/,
  /^X25519KYBER\d+DRAFT\d*$/,
  /^(?:KYBER|DILITHIUM|SPHINCS|SABER|NTRU)/,
];

// Ordered rules for names that are not themselves a family: OID spellings,
// suffixed variants and vendor aliases. Order matters because some OID names
// combine a hash with a signature scheme (e.g. "sha256WithRSAEncryption" is
// RSA, not SHA-2). The first match wins. Compact names strip every character
// outside [A-Z0-9].
const FAMILY_RULES = [
  // A composite ML-DSA signature (RFC 10073) names its classical half
  // alongside ("MLDSA65-ECDSA-P256-SHA512", the registry's
  // "ML-DSA-65-ECDSA-secp384r1-SHA-512"); the registry gives the combination
  // its own family rather than plain ML-DSA, so this rule runs before the
  // ML-DSA one.
  [
    "Composite-ML-DSA",
    (c) =>
      c.startsWith("COMPOSITEMLDSA") ||
      (c.includes("MLDSA") &&
        /RSA|ECDSA|ED25519|ED448|BRAINPOOL|P256|P384|P521/.test(c)),
  ],
  ["ML-DSA", (c) => c.includes("MLDSA")],
  ["ML-KEM", (c) => c.includes("MLKEM")],
  // The round-4 KEM families. FrodoKEM runs before the AES and SHA rules
  // because its parameter sets name a cipher or a hash
  // ("FrodoKEM-640-AES", "FrodoKEM-976-SHAKE").
  ["FrodoKEM", (c) => c.startsWith("FRODO") || c.startsWith("EFRODO")],
  ["SLH-DSA", (c) => c.includes("SLHDSA")],
  ["RSASSA-PSS", (c) => c.includes("RSA") && c.includes("PSS")],
  // A digest paired with RSA names an RSASSA PKCS#1 v1.5 signature
  // ("RSA-SHA256", "RSA_PKCS1_SHA256"), not a hash of that family, and the
  // "with" may come first ("rsaWithSHA1", "SHA256withRSA"). The Go-style
  // signature names ("SHA256-RSA", "MD5-RSA") are the same schemes.
  // RSASSA-PSS above has already taken the PSS spellings, and the RSAES
  // encryption schemes are a different scheme and stay out.
  [
    "RSASSA-PKCS1",
    (c) =>
      !c.includes("RSAES") &&
      (c.includes("WITHRSA") ||
        c.includes("RSASSA") ||
        c.includes("RSAWITH") ||
        c.includes("RSAPKCS1") ||
        // The OIW spellings the OID registry carries
        // ("rsaSignatureWithsha1", "rsaSignatureWithripemd160").
        c.startsWith("RSASIGNATUREWITH") ||
        /^RSA(SHA|RIPEMD)/.test(c) ||
        /^(?:SHA\d+|MD5|RIPEMD\d+)RSA$/.test(c)),
  ],
  ["RSAES-OAEP", (c) => c.includes("RSA") && c.includes("OAEP")],
  ["RSAES-PKCS1", (c) => c.includes("RSAESPKCS1")],
  ["ECDSA", (c) => c.includes("ECDSA")],
  // The registry lists the x25519 and x448 key agreement under ECDH, so
  // the bare spellings and the OID-registry names curveX25519 and
  // curveX448 resolve through this rule as well.
  [
    "ECDH",
    (c) =>
      c.includes("ECDH") ||
      c === "X25519" ||
      c === "X448" ||
      c === "CURVEX25519" ||
      c === "CURVEX448",
  ],
  // The registry spells EdDSA "Ed(25519|448)[(ph|ctx)]", so the OID-registry
  // names curveEd25519 and curveEd25519ph resolve with the same rule.
  [
    "EdDSA",
    (c) => c.includes("EDDSA") || c.includes("ED25519") || c.includes("ED448"),
  ],
  // A digest paired with DSA names a DSA signature ("SHA256withDSA",
  // "dsaWithSha256"), not a hash of that family. OpenSSL also spells the
  // scheme with a hyphen ("DSA-SHA256", "DSA-SHA3-256"). A sized DSA key
  // ("DSA-1024") is the DSA family as well. KCDSA is a different scheme and
  // stays out.
  [
    "DSA",
    (c) =>
      !c.includes("KCDSA") &&
      (c.includes("WITHDSA") ||
        c.includes("DSAWITH") ||
        /^DSA(SHA|RIPEMD|\d)/.test(c)),
  ],
  ["HKDF", (c) => c.includes("HKDF")],
  ["PBKDF2", (c) => c.includes("PBKDF2")],
  ["PBKDF1", (c) => c.includes("PBKDF1")],
  ["PBES2", (c) => c.includes("PBES2")],
  ["PBES1", (c) => c.includes("PBES1")],
  ["HMAC", (c) => c.includes("HMAC")],
  // The stateful hash-based signatures name their hash function inside the
  // set name ("LMS_SHA256_M32_H10", "LMOTS_SHA256_N32_W8",
  // "XMSS-SHA2_10_256", "XMSSMT-SHAKE256_20/2_192", "WOTSP-SHA2_256"), so
  // their anchored rules run before the hash families would read that
  // token as the answer (issue 4948). WOTSP is the one-time signature of
  // XMSS (RFC 8391), whose names appear in signatures and test vectors.
  ["XMSS", (c) => c.startsWith("XMSS") || c.startsWith("WOTSP")],
  // The registry's LMS family covers the LMS, LMOTS and HSS spellings
  // (RFC 8554, SP 800-208); hssLmsHashSig is the S/MIME OID name the
  // primitive tables carry.
  [
    "LMS",
    (c) => c.startsWith("LMS") || c.startsWith("LMOTS") || c.startsWith("HSS"),
  ],
  // The registry lists the whole Keccak family under SHA-3
  // ("SHA3-(224|256|384|512)", "SHAKE(128|256)", "cSHAKE", "KMAC(128|256)",
  // "TupleHash", "ParallelHash" and their XOF forms). KMAC is keyed SHA-3
  // (NIST SP 800-185) and lost its separate family when upstream folded it
  // into SHA-3 (CycloneDX/specification#824), so the KMAC128, KMAC256 and
  // kmacShake128/kmacShake256 spellings keep a family through this rule.
  [
    "SHA-3",
    (c) =>
      /SHA3\d{3}/.test(c) ||
      /^(?:C?SHAKE|KMAC(?:SHAKE)?|TUPLEHASH|PARALLELHASH)(?:XOF)?\d{3}/.test(
        c,
      ) ||
      // A bare KMAC names the construction without a key length.
      c === "KMAC",
  ],
  ["SHA-2", (c) => /SHA(224|256|384|512)/.test(c) || c.includes("SHA2")],
  ["SHA-1", (c) => c === "SHA" || c.includes("SHA1")],
  ["RIPEMD", (c) => c.startsWith("RIPEMD")],
  ["ChaCha20", (c) => c.includes("CHACHA20")],
  ["ChaCha", (c) => c.includes("CHACHA")],
  ["Poly1305", (c) => c.includes("POLY1305")],
  ["BLAKE3", (c) => c.includes("BLAKE3")],
  ["BLAKE2", (c) => c.includes("BLAKE2")],
  ["AES", (c) => c.includes("AES")],
  ["3DES", (c) => c.includes("3DES") || c.includes("DESEDE")],
  ["DES", (c) => c.startsWith("DES")],
  ["DSA", (c) => c === "DSA"],
  ["SEED", (c) => c.includes("SEED")],
  ["CAMELLIA", (c) => c.includes("CAMELLIA")],
  ["GOST", (c) => c.includes("GOST")],
  ["Salsa20", (c) => c.includes("SALSA20")],
  ["Twofish", (c) => c.includes("TWOFISH")],
  ["Blowfish", (c) => c.includes("BLOWFISH")],
  ["Serpent", (c) => c.includes("SERPENT")],
  ["ARIA", (c) => c.startsWith("ARIA")],
  ["IDEA", (c) => c.startsWith("IDEA")],
  ["Whirlpool", (c) => c.includes("WHIRLPOOL")],
  ["bcrypt", (c) => c.includes("BCRYPT")],
  ["ElGamal", (c) => c.includes("ELGAMAL")],
  [
    "FFDH",
    (c) =>
      c === "DH" ||
      c === "DHPUBLICNUMBER" ||
      c.includes("DIFFIEHELLMAN") ||
      c.includes("DHKEYAGREEMENT"),
  ],
  // Families the registry added that no rule above mentions. The ShangMi
  // national-standard families are detected with a suffix or their
  // pre-standard spelling ("sm4-gcm", "sm4-cbc", "sms4_ecb", "sm2encrypt");
  // the other two are the registry's own names with the numbers stripped.
  // SM2 before SM3: a signature name combines the hash with the scheme
  // ("SM3withSM2" is an SM2 signature over an SM3 digest), and the family
  // follows the scheme the way sha256WithRSAEncryption follows RSA.
  ["SM2", (c) => c.includes("SM2")],
  ["SM3", (c) => c.startsWith("SM3")],
  ["SM4", (c) => c.startsWith("SM4") || c.startsWith("SMS4")],
  ["SM9", (c) => c.startsWith("SM9")],
  // The Argon2 variants spell the family with their type ("Argon2id",
  // "Argon2i", "Argon2d"), which the enum does not list on its own.
  ["Argon2", (c) => c.startsWith("ARGON2")],
  // The round-4 KEM families and their parameter sets ("BIKE-L1",
  // "HQC-128", "mceliece348864", "Falcon-512").
  ["BIKE", (c) => c.startsWith("BIKE")],
  ["HQC", (c) => c.startsWith("HQC")],
  [
    "Classic-McEliece",
    (c) => c.startsWith("MCELIECE") || c.startsWith("CLASSICMCELIECE"),
  ],
  ["Falcon", (c) => c.startsWith("FALCON")],
  ["UMAC", (c) => c.startsWith("UMAC")],
  // The RC2 and RC5 families were always in the enum; the suffixed
  // OID-registry names (rc2CBC, rc5-CBCPad) had no rule.
  ["RC2", (c) => c.startsWith("RC2")],
  ["RC5", (c) => c.startsWith("RC5")],
];

// Exported so the drift test can fail when a rule emits a family no enum
// lists (see lib/inventory/cryptoAlgorithmFamily.poku.js).
export { FAMILY_RULES as familyRules };

function readData(name) {
  return JSON.parse(readFileSync(join(dirNameStr, "data", name), "utf-8"));
}

// Spellings the registry does not carry: the RFC 7748 function names and the
// BN254 group name.
const UNREGISTERED_CURVE_SPELLINGS = new Map([
  ["X25519", "other/Curve25519"],
  ["X448", "other/Curve448"],
  ["BN254G1", "bn/bn254"],
]);

// The test-example curves of GOST R 34.10. Outside `gost/gost256`, the bare
// name reads as any 256-bit GOST algorithm, so it names no curve.
const UNMAPPED_CURVE_NAMES = new Set(["gost256", "gost512"]);

// Every spelling data/cryptography-defs.json has for a curve: the enum value
// `category/name`, the name, each alias and the OID, lower-cased, and the
// same names again without punctuation ("P256", "nistp256"). A curve's own
// name wins over another curve's alias of it, and curves that share an OID
// (nist/P-256, secg/secp256r1) are named by the first one listed. A spelling
// that would still name two curves is left out.
function curveSpellings() {
  const curves = readData("cryptography-defs.json").ellipticCurves.flatMap(
    (family) =>
      family.curves.map((curve) => ({
        ...curve,
        family: family.name,
        key: `${family.name}/${curve.name}`,
      })),
  );
  const exact = new Map();
  const compact = new Map();
  const add = (index, pairs) => {
    const claimed = new Map();
    for (const [spelling, key] of pairs) {
      if (!claimed.has(spelling)) {
        claimed.set(spelling, new Set());
      }
      claimed.get(spelling).add(key);
    }
    for (const [spelling, keys] of claimed) {
      if (keys.size === 1 && !index.has(spelling)) {
        index.set(spelling, [...keys][0]);
      }
    }
  };
  const own = curves.filter((c) => !UNMAPPED_CURVE_NAMES.has(c.name));
  const aliases = curves.flatMap((c) =>
    (c.aliases || []).flatMap((alias) => [
      [alias.name, c.key],
      [`${alias.category}/${alias.name}`, c.key],
    ]),
  );
  const lower = (pairs) => pairs.map(([s, key]) => [s.toLowerCase(), key]);
  const squeeze = (pairs) =>
    pairs.map(([s, key]) => [compactUpperCase(s), key]);
  const names = own.map((c) => [c.name, c.key]);
  const qualified = own.map((c) => [c.key, c.key]);
  add(exact, lower(qualified));
  add(exact, lower(names));
  add(exact, lower(aliases));
  for (const curve of curves) {
    if (curve.oid && !exact.has(curve.oid)) {
      exact.set(curve.oid, curve.key);
    }
  }
  add(compact, squeeze(names));
  add(compact, squeeze(qualified));
  add(compact, squeeze(aliases));
  return { exact, compact };
}

function compactUpperCase(name) {
  return String(name || "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "");
}

const CURVE_SPELLINGS = curveSpellings();
const CURVE_ORDER_BITS = readData(
  "cryptography-order-bits.json",
).ellipticCurves;
// SP 800-57 sizes an elliptic curve by the order of its base point, which a
// pairing-friendly curve's strength does not follow.
const PAIRING_CURVE_CATEGORIES = new Set(["bls", "bn", "mnt"]);

/**
 * The order size of a registry curve that is not pairing-friendly, for a
 * curve whose name states no size or another number
 * (`id-tc26-gost-3410-12-512-paramSetA`, `Curve4417`).
 *
 * @param {string} curve Curve name, alias, OID or enum value
 * @returns {number|undefined} The order size in bits
 */
export function registryCurveSize(curve) {
  const key = resolveEllipticCurve(curve).ellipticCurve;
  return key && !PAIRING_CURVE_CATEGORIES.has(key.split("/")[0])
    ? CURVE_ORDER_BITS[key]?.orderBits
    : undefined;
}

// Named group prime lengths (ffdhe, modp) of
// data/crypto-classical-strength.json, keyed by compact upper-case name.
const NAMED_GROUP_BITS = new Map(
  Object.entries(classicalStrength.namedGroups || {})
    .filter(
      ([key, value]) =>
        !key.startsWith("$") && key !== "source" && typeof value === "number",
    )
    .map(([key, value]) => [compactUpperCase(key), value]),
);

// The rows of SP 800-57 Table 2 per key family, smallest size first, as
// [size, strength] pairs.
const STRENGTH_ROWS = Object.fromEntries(
  [
    ["rsa", classicalStrength.rsa?.modulusBits],
    ["ff", classicalStrength.ff?.modulusBits],
    ["ec", classicalStrength.ec?.curveBits],
  ].map(([keyFamily, table]) => [
    keyFamily,
    Object.entries(table || {})
      .map(([size, strength]) => [Number(size), strength])
      .filter(([size, strength]) => size > 0 && Number.isInteger(strength))
      .sort((left, right) => left[0] - right[0]),
  ]),
);

/**
 * The classical security strength SP 800-57 Part 1 Rev. 5 Table 2 gives a
 * key size, or undefined for a size that is not a positive integer or a
 * family the table does not cover.
 *
 * Each row of the table is the smallest size that reaches its strength, so
 * a size between two rows gets the strength of the largest row at or below
 * it: an RSA-4096 key reaches the 128 bits of the 3072-bit row but not the
 * 192 bits of the 7680-bit row, and a 521-bit curve is in the 512-and-above
 * row. The first row of the table reads "<= 80": a 1024-bit modulus or a
 * 160-bit curve gives at most 80 bits. A key below that row (RSA-512,
 * RSA-768, a 112-bit curve) is weaker still, and the table states no
 * smaller value, so it gets 80 as well: the most the table allows it, an
 * upper bound rather than an estimate. That keeps it below the 112 bits
 * NIST still approves, so CBS-003 reports it with the 1024-bit keys.
 *
 * @param {string} keyFamily rsa, ff or ec
 * @param {number|undefined} keySize Modulus length or curve size in bits
 * @returns {number|undefined} The strength in bits
 */
export function classicalSecurityStrength(keyFamily, keySize) {
  if (!Number.isInteger(keySize) || keySize <= 0) {
    return undefined;
  }
  const rows = STRENGTH_ROWS[keyFamily];
  if (!rows?.length) {
    return undefined;
  }
  let strength = rows[0][1];
  for (const [size, rowStrength] of rows) {
    if (size > keySize) {
      break;
    }
    strength = rowStrength;
  }
  return strength;
}

// The Montgomery and Edwards curves of RFC 7748 and RFC 8032, which SP
// 800-57 Table 2 does not list by name. RFC 7748 section 1 gives curve25519
// about 128 bits of security and curve448 about 224 bits; Ed25519 and
// Ed448 (RFC 8032 section 1) use the same curves.
const NAMED_CURVE_STRENGTH = new Map([
  ["X25519", { bits: 255, strength: 128 }],
  ["CURVE25519", { bits: 255, strength: 128 }],
  ["ED25519", { bits: 255, strength: 128 }],
  ["EDWARDS25519", { bits: 255, strength: 128 }],
  ["X448", { bits: 448, strength: 224 }],
  ["CURVE448", { bits: 448, strength: 224 }],
  ["ED448", { bits: 448, strength: 224 }],
  ["EDWARDS448", { bits: 448, strength: 224 }],
]);

function namedCurve(curve) {
  const text = `${curve ?? ""}`;
  return NAMED_CURVE_STRENGTH.get(
    compactUpperCase(text.slice(text.lastIndexOf("/") + 1)),
  );
}

/**
 * The classical security strength of an elliptic curve named by its curve
 * name: the RFC 7748 strength of the 25519 and 448 curves, otherwise the SP
 * 800-57 strength of the curve size in the name.
 *
 * @param {string} curve Curve name ("nist/P-256", "other/Ed25519", "X448")
 * @returns {number|undefined} The strength in bits
 */
export function curveSecurityStrength(curve) {
  const named = namedCurve(curve);
  if (named) {
    return named.strength;
  }
  return classicalSecurityStrength("ec", curveDigits(curve));
}

/**
 * The prime length of a named Diffie-Hellman group ("ffdhe3072", "modp14"),
 * or undefined for any other name.
 *
 * @param {string} name Group name
 * @returns {number|undefined} The prime length in bits
 */
export function namedGroupBits(name) {
  return NAMED_GROUP_BITS.get(compactUpperCase(name));
}

/**
 * The size of a curve: 255 for the 25519 curves and 448 for the 448 curves,
 * the order size for another registry curve outside the pairing-friendly
 * ones, otherwise the first run of 3 to 4 digits in the name ("BLS12-381" is
 * 381), or undefined when the name states no size.
 *
 * @param {string} curve Curve or parameter-set name
 * @returns {number|undefined} The curve size in bits
 */
export function curveDigits(curve) {
  const named = namedCurve(curve);
  if (named) {
    return named.bits;
  }
  const size = registryCurveSize(curve);
  if (size !== undefined) {
    return size;
  }
  const match = `${curve ?? ""}`.match(/\d{3,4}/u);
  return match ? Number(match[0]) : undefined;
}

const LONGEST_DIGEST_BITS = 512;

// The modulus or prime length a name states ("RSA-2048", "RSA2048",
// "RSA-2048-SHA256"). A signature name also states its digest ("RSA-SHA256",
// "DSA-SHA3-512", "RSA-OAEP-256"), so a number no longer than a digest is a
// key size only directly after the key type.
function namedModulusBits(name) {
  let previous = "";
  for (const part of `${name ?? ""}`.toUpperCase().split(/[^A-Z0-9]+/)) {
    const [, word, digits] = /^([A-Z]*)(\d{3,5})$/.exec(part) || [];
    const size = Number(digits);
    if (
      digits &&
      !word.startsWith("SHA") &&
      (size > LONGEST_DIGEST_BITS ||
        /^(?:RSA|DSA|DH|FFDH|FFDHE|MODP)$/.test(word || previous))
    ) {
      return size;
    }
    previous = part;
  }
  return undefined;
}

/**
 * The key size an algorithm component states through its own identity: the
 * curve size for an elliptic-curve family, the modulus for a name or
 * parameter set that states one for the RSA and finite-field families. A
 * parameter set on its own decides nothing (a digest size such as "256" on
 * a signature is not a key size), so the name or family must say which
 * family the size belongs to.
 *
 * @param {Object} component A component with cryptoProperties
 * @returns {{keyFamily: string, keySize: number, curve?: string}|undefined}
 *   The family and size, with the curve name for an elliptic-curve key, or
 *   undefined when the component states no key size
 */
export function statedKeySize(component) {
  const cryptoProps = component?.cryptoProperties;
  const algorithmProperties = cryptoProps?.algorithmProperties || {};
  const compactName = compactUpperCase(component?.name);
  const family = algorithmProperties.algorithmFamily;
  const parameterSet = algorithmProperties.parameterSetIdentifier;
  if (
    family === "ECDSA" ||
    family === "ECDH" ||
    algorithmProperties.ellipticCurve ||
    algorithmProperties.curve
  ) {
    const curve =
      algorithmProperties.ellipticCurve ?? algorithmProperties.curve;
    const curveSize = curveDigits(curve);
    if (curveSize !== undefined) {
      return { keyFamily: "ec", keySize: curveSize, curve };
    }
  }
  // X25519, Ed25519, X448 and Ed448 name their curve in the algorithm name.
  if (namedCurve(component?.name)) {
    return {
      keyFamily: "ec",
      keySize: namedCurve(component.name).bits,
      curve: component.name,
    };
  }
  const parameterNumber = /^\d+$/.test(String(parameterSet ?? ""))
    ? Number(parameterSet)
    : namedGroupBits(parameterSet);
  const modulusBits =
    namedModulusBits(component?.name) ??
    (parameterNumber > LONGEST_DIGEST_BITS || /^[A-Z]+$/.test(compactName)
      ? parameterNumber
      : undefined);
  if (compactName.startsWith("RSA")) {
    if (modulusBits !== undefined) {
      return { keyFamily: "rsa", keySize: modulusBits };
    }
  }
  if (
    family === "DSA" ||
    family === "FFDH" ||
    /^(?:DSA|FFDH|FFDHE|MODP|DH)/.test(compactName)
  ) {
    if (modulusBits !== undefined) {
      return { keyFamily: "ff", keySize: modulusBits };
    }
  }
  return undefined;
}

// The primitive each algorithm name states by its identity alone, keyed by the
// data/crypto-oid.json name. Every name below occurs in that table, and every
// entry was checked against the meaning its OID has in the registry it comes
// from (the OpenSSL objects.txt entries, the NIST CSOR assignments and the
// RFCs the descriptions cite). A name that names both a key and a scheme
// (rsaEncryption signs and encrypts), a bare family (aes) or a curve-less key
// type (ecPublicKey) decides no primitive and stays out: for those the usages
// decide. Matching is exact, so an alias such as "x448" resolves through its
// normalized table name ("curveX448"), never through a substring. The GNU
// curve25519 and curve448 entries (1.3.6.1.4.1.11591.15.1 and .2) stay out:
// GnuPG uses that arc for EdDSA, so the name and the OID disagree.
const ALGORITHM_PRIMITIVE_NAMES = {
  hash: [
    "sha-1",
    "sha-224",
    "sha-256",
    "sha-384",
    "sha-512",
    "sha-512/224",
    "sha-512/256",
    "sha3-224",
    "sha3-256",
    "sha3-384",
    "sha3-512",
    "md2",
    "md4",
    "md5",
    "ripemd128",
    "ripemd160",
    "ripemd256",
    "blake2b512",
    "blake2s256",
    "sm3",
    "mdc2singleLength",
    "mdc2doubleLength",
    "has160",
    "tiger",
  ],
  xof: ["shake128", "shake256", "shake128len", "shake256len"],
  mac: [
    "hmacWithSHA1",
    "hmacWithSHA224",
    "hmacWithSHA256",
    "hmacWithSHA384",
    "hmacWithSHA512",
    "id-hmacWithSHA3-224",
    "id-hmacWithSHA3-256",
    "id-hmacWithSHA3-384",
    "id-hmacWithSHA3-512",
    "kmacShake128",
    "kmacShake256",
    "hmacMD5",
    "hmacSHA",
    "hmacTiger",
    "dhSigHmacSha1",
    "seedMAC",
    "decDEAMAC",
    "aria128-cmac",
    "aria192-cmac",
    "aria256-cmac",
    "aes128-GMAC",
    "aes192-GMAC",
    "aes256-GMAC",
  ],
  // GMAC is GCM restricted to authenticated data, so it authenticates and
  // cannot encrypt: a MAC, not authenticated encryption.
  "stream-cipher": ["rc4"],
  ae: [
    "aes128-GCM",
    "aes192-GCM",
    "aes256-GCM",
    "aes128-CCM",
    "aes192-CCM",
    "aes256-CCM",
    "aria128-gcm",
    "aria192-gcm",
    "aria256-gcm",
    "aria128-ccm",
    "aria192-ccm",
    "aria256-ccm",
    "aria128-ocb2",
    "aria192-ocb2",
    "aria256-ocb2",
    "camellia128-gcm",
    "camellia192-gcm",
    "camellia256-gcm",
    "camellia128-ccm",
    "camellia192-ccm",
    "camellia256-ccm",
    "sm4-gcm",
    "sm4-ccm",
    "chaCha20Poly1305",
    "aesSIV-CMAC-256",
    "aesSIV-CMAC-384",
    "aesSIV-CMAC-512",
    "authEnc128",
    "authEnc256",
  ],
  "block-cipher": [
    ...["128", "192", "256"].flatMap((bits) =>
      ["CBC", "CFB", "ECB", "OFB"].map((mode) => `aes${bits}-${mode}`),
    ),
    // IEEE 1619 disk encryption mode.
    "aes128-XTS",
    "aes256-XTS",
    ...["128", "192", "256"].flatMap((bits) =>
      ["cbc", "cfb", "ecb", "ofb", "ctr"].map((mode) => `aria${bits}-${mode}`),
    ),
    ...["128", "192", "256"].flatMap((bits) =>
      ["cbc", "cfb", "ecb", "ofb", "ctr"].map(
        (mode) => `camellia${bits}-${mode}`,
      ),
    ),
    ...["cbc", "cfb", "ctr", "ecb", "ofb", "xts"].map((mode) => `sm4-${mode}`),
    "sms4_ecb",
    "sm1_ecb",
    "ssf33_ecb",
    "des",
    "des-EDE",
    "des-EDE3-CBC",
    "des3",
    "desx-CBC",
    "idea",
    "ideaCBC",
    "ideaCFB",
    "ideaECB",
    "ideaOFB",
    "ideaCBCISOpad",
    "ideaCBCpad",
    "ideaECBISOpad",
    "ideaECBpad",
    "rc2CBC",
    "rc2ECB",
    "rc2CbcPad",
    "rc2BSafe1Cbc",
    "rc5CBC",
    "rc5-CBCPad",
    "blowfishCBC",
    "blowfishCFB",
    "blowfishECB",
    "blowfishOFB",
    "misty1-cbc",
    "seedCBC",
    "seedCFB",
    "seedECB",
    "seedOFB",
    "des40",
    "desCDMF",
    "desCBCpad",
    "desCbcIV8",
    "desCbcPadIV8",
    "desECBISOpad",
    "desECBpad",
    "desEDE2CbcIV8",
    "desEDE2CbcPadIV8",
    "desEDE3CbcIV8",
    "desEDE3CbcPadIV8",
    "des3CBCpad",
    "des3CBCISOpad",
    "des3ECBpad",
    "des3ECBISOpad",
    "decDEA",
  ],
  "key-wrap": [
    // RFC 3537: wrapping an HMAC key with Triple-DES or AES.
    "hmacWith3DESwrap",
    "hmacWithAESwrap",
    "aes128-wrap",
    "aes192-wrap",
    "aes256-wrap",
    "aes128-wrap-pad",
    "aes192-wrap-pad",
    "aes256-wrap-pad",
    "3desWrap",
    "cms3DESwrap",
    "cmsRC2wrap",
    "rc2Wrap",
    "pwriKEK",
    "aesSIV-CMAC-wrap256",
    "aesSIV-CMAC-wrap384",
    "aesSIV-CMAC-wrap512",
    "aria128-keywrap",
    "aria192-keywrap",
    "aria256-keywrap",
    "aria128-keywrapWithPad",
    "aria192-keywrapWithPad",
    "aria256-keywrapWithPad",
  ],
  signature: [
    "ed25519",
    "Ed25519",
    "curveEd25519",
    "curveEd25519ph",
    "ed448",
    "Ed448",
    "curveEd448",
    "curveEd448ph",
    "ecdsaWithSHA1",
    "ecdsaWithSHA224",
    "ecdsaWithSHA256",
    "ecdsaWithSHA384",
    "ecdsaWithSHA512",
    "ecdsaShake128",
    "ecdsaShake256",
    "id-ecdsa-with-sha3-224",
    "id-ecdsa-with-sha3-256",
    "id-ecdsa-with-sha3-384",
    "id-ecdsa-with-sha3-512",
    "ecdsaWithRecommended",
    "ecdsaWithSpecified",
    "sha224WithRSAEncryption",
    "sha256WithRSAEncryption",
    "sha384WithRSAEncryption",
    "sha512WithRSAEncryption",
    "sha512-224WithRSAEncryption",
    "sha512-256WithRSAEncryption",
    "sha1WithRSA",
    "sha1-with-rsa-signature",
    "sha1WithRSAEncryptionBSafe1",
    "md5WithRSAEncryption",
    "md5WithRSAEncryptionBSafe1",
    "md2WithRSAEncryption",
    "md2WithRSAEncryptionBSafe1",
    "md4withRSAEncryption",
    "sm3WithRSAEncryption",
    "rsaSignatureWithripemd160",
    // The registry spells these two with "rimpemd"; keep the table spelling.
    "rsaSignatureWithrimpemd128",
    "rsaSignatureWithrimpemd256",
    "rsaSignatureWithsha1",
    "rsaSignatureWithripemd160l1024l11",
    "rsaSignatureWithsha1l1024l11",
    "rsassa-pss",
    "rsaPssShake128",
    "rsaPssShake256",
    "id-rsassa-pkcs1-v1_5-with-sha3-224",
    "id-rsassa-pkcs1-v1_5-with-sha3-256",
    "id-rsassa-pkcs1-v1_5-with-sha3-384",
    "id-rsassa-pkcs1-v1_5-with-sha3-512",
    "dsa",
    "dsaWithSha1",
    "dsaWithSha224",
    "dsaWithSha256",
    "dsaWithSha384",
    "dsaWithSha512",
    "dsaWithRIPEMD160",
    "id-dsa-with-sha3-224",
    "id-dsa-with-sha3-256",
    "id-dsa-with-sha3-384",
    "id-dsa-with-sha3-512",
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa-sha2-128f",
    "slh-dsa-sha2-128s",
    "slh-dsa-sha2-192f",
    "slh-dsa-sha2-192s",
    "slh-dsa-sha2-256f",
    "slh-dsa-sha2-256s",
    "slh-dsa-shake-128f",
    "slh-dsa-shake-128s",
    "slh-dsa-shake-192f",
    "slh-dsa-shake-192s",
    "slh-dsa-shake-256f",
    "slh-dsa-shake-256s",
    "hssLmsHashSig",
    "rsaSignature",
    "kcdsaWithSHA1",
    "kcdsaWithHAS160",
    "rsaWithSHA1",
    "rsaWithRIPEMD160",
    "rsaWithHAS160",
  ],
  "key-agree": [
    "x25519",
    "curveX25519",
    "curveX448",
    "id-ecDH",
    "dhKeyAgreement",
    "dhpublicnumber",
    "esDH",
    "esDHwith3DES",
    "esDHwithRC2",
    "cryptoProECDH256",
    "cryptoProECDH512",
    "ecdhHKDF-SHA256",
    "ecdhHKDF-SHA384",
    "ecdhHKDF-SHA512",
    "ssDH",
  ],
  kem: ["ml-kem-512", "ml-kem-768", "ml-kem-1024", "kemRSA", "rsaKEM"],
  kdf: [
    "hkdfWithSha256",
    "hkdfWithSha384",
    "hkdfWithSha512",
    "PBKDF2",
    "scrypt",
  ],
  pke: ["id-RSAES-OAEP", "sm2encrypt"],
};

const PRIMITIVE_BY_NAME = new Map();
const PRIMITIVE_BY_OID = new Map();
{
  const oidOwners = new Map();
  for (const [primitive, names] of Object.entries(ALGORITHM_PRIMITIVE_NAMES)) {
    for (const name of names) {
      PRIMITIVE_BY_NAME.set(name, primitive);
      const oid = cryptoOids[name]?.oid;
      if (oid) {
        // One OID naming two primitives means the table disagrees with the
        // registry somewhere; leave the OID out rather than guess.
        const owner = oidOwners.get(oid);
        if (owner === undefined) {
          oidOwners.set(oid, primitive);
          PRIMITIVE_BY_OID.set(oid, primitive);
        } else if (owner !== primitive) {
          PRIMITIVE_BY_OID.delete(oid);
        }
      }
    }
  }
}

/**
 * Resolve the primitive an algorithm's identity alone decides, from the
 * data/crypto-oid.json name (or its OID). Returns undefined when the name does
 * not decide a primitive (an ambiguous identity such as rsaEncryption, a bare
 * key type such as ecPublicKey or aes, or an unknown name), so the caller can
 * leave the field unset or let the usages decide.
 *
 * @param {string} name Algorithm name as it appears in data/crypto-oid.json
 * @param {string} [oid] Algorithm OID, checked when the name is unknown
 * @returns {string|undefined} A CycloneDX 1.7 primitive enum value, or undefined
 */
export function resolveAlgorithmPrimitive(name, oid) {
  const byName = PRIMITIVE_BY_NAME.get(String(name || "").trim());
  if (byName) {
    return byName;
  }
  if (oid) {
    return PRIMITIVE_BY_OID.get(oid);
  }
  return undefined;
}

/**
 * Every algorithm name the primitive tables know, sorted, so the drift test
 * can check each name against the registry's family enum.
 *
 * @returns {string[]} The data/crypto-oid.json names of the primitive tables
 */
export function algorithmPrimitiveNames() {
  return [...PRIMITIVE_BY_NAME.keys()].sort();
}

/**
 * Resolve a detected algorithm name to a CycloneDX 1.7 `algorithmFamily` enum
 * value. Returns undefined when no rule matches, so the caller can leave the
 * field unset rather than emitting an invalid value.
 *
 * @param {string} name Detected or OID algorithm name
 * @returns {string|undefined} A valid algorithmFamily enum value, or undefined
 */
export function resolveAlgorithmFamily(name) {
  const compact = compactUpperCase(name);
  if (!compact) {
    return undefined;
  }
  // A TLS group name or a pre-standard algorithm name states no family;
  // see NO_FAMILY_RULES above.
  for (const noFamilyRule of NO_FAMILY_RULES) {
    if (noFamilyRule.test(compact)) {
      return undefined;
    }
  }
  // A name that already is a family wins, whatever its spelling ("AES",
  // "ml-dsa", "Whirlpool").
  if (ALGORITHM_FAMILIES.has(name)) {
    return name;
  }
  if (ENUM_MISSING_FAMILIES.has(compact)) {
    return undefined;
  }
  const exact = FAMILY_BY_COMPACT_NAME.get(compact);
  if (exact) {
    return exact;
  }
  for (const [family, matches] of FAMILY_RULES) {
    if (matches(compact)) {
      return family;
    }
  }
  return undefined;
}

/**
 * Resolve a curve name to the CycloneDX 1.7 `ellipticCurve` enum. When the
 * name cannot be mapped to the enum, the deprecated 1.6 free-text `curve`
 * property is returned instead so the cryptographic fact is preserved.
 *
 * @param {string} curveName Detected curve name
 * @returns {Object} `{ ellipticCurve }` when mappable, `{ curve }` when only
 *   the deprecated free-text form is available, or `{}` when no curve is named.
 */
export function resolveEllipticCurve(curveName) {
  const raw = String(curveName || "").trim();
  if (!raw) {
    return {};
  }
  if (ELLIPTIC_CURVES.has(raw)) {
    return { ellipticCurve: raw };
  }
  const lower = raw.toLowerCase();
  const compact = compactUpperCase(raw);
  const known = UNMAPPED_CURVE_NAMES.has(lower)
    ? undefined
    : (CURVE_SPELLINGS.exact.get(lower) ??
      UNREGISTERED_CURVE_SPELLINGS.get(compact) ??
      CURVE_SPELLINGS.compact.get(compact));
  if (known) {
    return { ellipticCurve: known };
  }
  // Fallback: keep the curve fact via the deprecated free-text property rather
  // than dropping it. Ref: cryptography-defs.schema.json marks `curve` as
  // deprecated in favour of `ellipticCurve`.
  return { curve: raw };
}

// The curve an EC key algorithm carries in its canonical name (`ECDSA-P256`,
// `ECDH-brainpoolP256r1`). A name whose second part is no registry curve, such
// as `ECDSA-SHA256`, names none.
function namedKeyCurve(name) {
  const curve = /^ECD(?:SA|H)-(.+)$/.exec(name || "")?.[1];
  return curve && resolveEllipticCurve(curve).ellipticCurve ? curve : undefined;
}

/**
 * Apply resolved algorithm-family, curve and classical-security-level
 * properties to a cryptographic component's
 * `cryptoProperties.algorithmProperties`. The component is mutated in place.
 * The primitive comes from what the algorithm identity decides
 * (resolveAlgorithmPrimitive) whenever the name or OID settles it, whatever a
 * producer passed or an earlier call kept, so one algorithm resolves to the
 * same primitive in any collection order. Only when the identity decides
 * nothing does the producer's primitive stand. The family and the classical
 * security level are filled in the same way: a value a producer passed is
 * never overwritten, and the level is set only when the component's own
 * identity states a key size (see classicalSecurityStrength for how sizes
 * between and below the SP 800-57 Table 2 rows are read).
 *
 * @param {Object} component A CycloneDX cryptographic-asset component
 * @param {Object} context Detected context
 * @param {string} [context.name] Algorithm name used to resolve the family
 * @param {string} [context.primitive] Cryptographic primitive (e.g. "signature")
 * @param {string} [context.curve] Curve name to resolve
 * @returns {Object} The mutated component
 */
export function applyAlgorithmProperties(component, context = {}) {
  if (!component || typeof component !== "object") {
    return component;
  }
  component.cryptoProperties = component.cryptoProperties || {};
  const cryptoProps = component.cryptoProperties;
  if (cryptoProps.assetType !== "algorithm") {
    return component;
  }
  cryptoProps.algorithmProperties = cryptoProps.algorithmProperties || {};
  const algoProps = cryptoProps.algorithmProperties;
  const intrinsicPrimitive = resolveAlgorithmPrimitive(
    context.name || component.name,
    cryptoProps.oid,
  );
  if (intrinsicPrimitive) {
    algoProps.primitive = intrinsicPrimitive;
  } else if (context.primitive && !algoProps.primitive) {
    algoProps.primitive = context.primitive;
  }
  // The schema closes `primitive` to a fixed enum; a collector may have written
  // a free-form value (e.g. a rusi "key-generation" kind). Drop a non-conforming
  // value from the structured field; collectors keep the raw value on a
  // property (`cdx:crypto:primitive`, `cdx:rusi:crypto:kind`), which is not
  // enum-constrained, so the detection is recorded either way.
  if (algoProps.primitive && !VALID_PRIMITIVES.has(algoProps.primitive)) {
    delete algoProps.primitive;
  }
  if (!algoProps.algorithmFamily) {
    const family = resolveAlgorithmFamily(context.name || component.name);
    if (family) {
      algoProps.algorithmFamily = family;
    }
  }
  // The curve is resolved first, so the level below can read a curve the
  // producer passed only in the context.
  const curveResolution = resolveEllipticCurve(
    context.curve ?? namedKeyCurve(context.name || component.name),
  );
  if (curveResolution.ellipticCurve && !algoProps.ellipticCurve) {
    algoProps.ellipticCurve = curveResolution.ellipticCurve;
  } else if (curveResolution.curve && !algoProps.curve) {
    algoProps.curve = curveResolution.curve;
  }
  // The strength SP 800-57 states for the key size the component's own
  // identity states, for the collectors that do not know it (a golem hash
  // asset, an atom flow). A level a producer passed is never overwritten.
  if (algoProps.classicalSecurityLevel === undefined) {
    const stated = statedKeySize(component);
    if (stated) {
      const strength = stated.curve
        ? curveSecurityStrength(stated.curve)
        : classicalSecurityStrength(stated.keyFamily, stated.keySize);
      if (strength !== undefined) {
        algoProps.classicalSecurityLevel = strength;
      }
    }
  }
  return component;
}
