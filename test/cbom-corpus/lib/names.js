/**
 * Names of algorithms, curves and key-exchange groups as the standards write
 * them, reduced to one spelling each so that a label and a finding compare.
 * This table is kept apart from cdxgen's own naming helpers on purpose: the
 * corpus would not see a mistake in a helper that it reused.
 */

const CURVES = new Map([
  ["P256", "P256"],
  ["PRIME256V1", "P256"],
  ["SECP256R1", "P256"],
  ["NISTP256", "P256"],
  ["NIST/P256", "P256"],
  ["P384", "P384"],
  ["SECP384R1", "P384"],
  ["NISTP384", "P384"],
  ["NIST/P384", "P384"],
  ["P521", "P521"],
  ["SECP521R1", "P521"],
  ["NISTP521", "P521"],
  ["NIST/P521", "P521"],
  ["K409", "K409"],
  ["SECT409K1", "K409"],
  ["NISTK409", "K409"],
  ["SECG/SECT409K1", "K409"],
  ["SECP256K1", "SECP256K1"],
  ["SECG/SECP256K1", "SECP256K1"],
  ["X25519", "CURVE25519"],
  ["CURVE25519", "CURVE25519"],
  ["OTHER/CURVE25519", "CURVE25519"],
  ["ED25519", "ED25519"],
  ["OTHER/ED25519", "ED25519"],
  ["X448", "CURVE448"],
  ["CURVE448", "CURVE448"],
  ["OTHER/CURVE448", "CURVE448"],
  ["ED448", "ED448"],
  ["OTHER/ED448", "ED448"],
]);

// Alternative spellings of one signature or group name.
const ALIASES = new Map([
  ["SHA1RSA", "RSASHA1"],
  ["SHA1WITHRSA", "RSASHA1"],
  ["SHA1WITHRSAENCRYPTION", "RSASHA1"],
  ["SHA256RSA", "RSASHA256"],
  ["SHA256WITHRSA", "RSASHA256"],
  ["SHA256WITHRSAENCRYPTION", "RSASHA256"],
  ["SHA384RSA", "RSASHA384"],
  ["SHA384WITHRSA", "RSASHA384"],
  ["SHA512RSA", "RSASHA512"],
  ["SHA512WITHRSA", "RSASHA512"],
  ["ECDSAWITHSHA256", "ECDSASHA256"],
  ["ECDSAWITHSHA384", "ECDSASHA384"],
  ["ECDSAWITHSHA512", "ECDSASHA512"],
  ["ECSECT409K1", "ECK409"],
  ["ECDSASECT409K1", "ECDSAK409"],
  ["ECDHSECT409K1", "ECDHK409"],
]);

const squash = (value) =>
  String(value ?? "")
    .toUpperCase()
    .replaceAll("-", "")
    .replaceAll("_", "")
    .replaceAll(" ", "");

/** @returns {string} one spelling per algorithm name */
export function canonicalName(name) {
  const text = squash(name);
  return ALIASES.get(text) ?? text;
}

/** @returns {string|undefined} one spelling per curve */
export function canonicalCurve(curve) {
  if (curve === undefined || curve === null || curve === "") {
    return undefined;
  }
  const text = squash(curve);
  return CURVES.get(text) ?? text;
}

/** @returns {string} one spelling per configured TLS or SSH group or value */
export function canonicalSetting(setting, value) {
  if (setting === "group") {
    return canonicalCurve(value) ?? "";
  }
  if (setting === "version") {
    return String(value ?? "")
      .toUpperCase()
      .replace("TLSV", "")
      .replace("TLS", "")
      .trim();
  }
  return String(value ?? "").toLowerCase();
}

const FAMILIES = [
  "PBKDF2",
  "SCRYPT",
  "HKDF",
  "HMAC",
  "MLKEM",
  "MLDSA",
  "SLHDSA",
  "RSAOAEP",
  "RSAPSS",
  "RSA",
  "ECDSA",
  "ECDH",
  "FFDH",
  "ED25519",
  "ED448",
  "X25519",
  "X448",
  "AES",
  "3DES",
  "DES",
  "RC4",
  "CHACHA20",
  "SHA3",
  "MD5",
  "DSA",
  "EC",
  "DH",
];

/**
 * The family a name belongs to. Two names of one family are candidates for the
 * same label, so that a wrong size or mode is reported as a partial match. A
 * signature that names its hash (RSA-SHA256, ECDSA-SHA384) is a family of its
 * own, so that it never stands in for the key algorithm.
 */
export function nameFamily(name) {
  const text = canonicalName(name);
  if (text.startsWith("MLDSA") && /ECDSA|RSA|ED25519|ED448/u.test(text)) {
    return "COMPOSITE-MLDSA";
  }
  if (text.includes("MLKEM") && !text.startsWith("MLKEM")) {
    return "HYBRID-MLKEM";
  }
  if (/^(RSA|ECDSA|DSA)SHA/u.test(text)) {
    return `${text.slice(0, text.indexOf("SHA"))}+HASH`;
  }
  // SHA-1 and each SHA-2 size are different algorithms; only the size of the
  // digest tells them apart, so they share one family.
  if (/^SHA\d/u.test(text) && !text.startsWith("SHA3")) {
    return "SHA";
  }
  return FAMILIES.find((family) => text.startsWith(family)) ?? text;
}
