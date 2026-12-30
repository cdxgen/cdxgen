// Checks on the bytes of a public key that need arithmetic: whether an
// elliptic curve point is one the key may hold, and whether a key of the
// fixed-length algorithms decodes and is not a value anyone can break. All of
// it is computed here, so the answer does not depend on the algorithms the
// runtime implements. Nothing here throws, and no check costs more than one
// modular exponentiation.

const littleEndian = (bytes) =>
  BigInt(`0x${Buffer.from(bytes).reverse().toString("hex") || "0"}`);
const bigEndian = (bytes) => BigInt(`0x${bytes.toString("hex") || "0"}`);

// The curves Go's crypto/x509 implements (namedCurveFromOID): the length of
// a coordinate in bytes, the field prime p and the coefficient b of
// y^2 = x^3 - 3x + b (NIST SP 800-186 sections 3.2.1.2 to 3.2.1.5).
const STRICT_CURVES = new Map([
  [
    "1.3.132.0.33", // P-224
    {
      size: 28,
      p: 2n ** 224n - 2n ** 96n + 1n,
      b: 0xb4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4n,
    },
  ],
  [
    "1.2.840.10045.3.1.7", // P-256
    {
      size: 32,
      p: 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n,
      b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
    },
  ],
  [
    "1.3.132.0.34", // P-384
    {
      size: 48,
      p: 2n ** 384n - 2n ** 128n - 2n ** 96n + 2n ** 32n - 1n,
      b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
    },
  ],
  [
    "1.3.132.0.35", // P-521
    {
      size: 66,
      p: 2n ** 521n - 1n,
      b: 0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00n,
    },
  ],
]);

/**
 * Check the public point of an elliptic curve key the way Go's crypto/x509
 * does, which reads the uncompressed form only (SEC 1 section 2.3.3) and
 * wants both coordinates below p and the point on the curve.
 *
 * @param {string} curveOid named curve
 * @param {Buffer} point content of the subjectPublicKey BIT STRING
 * @returns {string|undefined} the parse issue: `ec-unsupported-curve`,
 *   `ec-compressed-point` or `ec-invalid-point`
 */
export function ecPointIssue(curveOid, point) {
  const curve = STRICT_CURVES.get(curveOid);
  if (!curve) {
    return "ec-unsupported-curve";
  }
  const { size, p, b } = curve;
  if ((point[0] === 2 || point[0] === 3) && point.length === 1 + size) {
    return "ec-compressed-point";
  }
  if (point[0] !== 4 || point.length !== 1 + 2 * size) {
    return "ec-invalid-point";
  }
  const x = bigEndian(point.subarray(1, 1 + size));
  const y = bigEndian(point.subarray(1 + size));
  return x < p && y < p && (y * y - x * x * x + 3n * x - b) % p === 0n
    ? undefined
    : "ec-invalid-point";
}

const OID_X25519 = "1.3.101.110";
const OID_X448 = "1.3.101.111";
const OID_ED25519 = "1.3.101.112";
const OID_ED448 = "1.3.101.113";
const NIST_SIGNATURES = "2.16.840.1.101.3.4.3";
const NIST_KEMS = "2.16.840.1.101.3.4.4";

// The bytes of a public key per algorithm. None of them has parameters.
const RAW_KEY_BYTES = new Map([
  // RFC 8410 sections 3 and 4, with RFC 7748 and RFC 8032.
  [OID_X25519, 32],
  [OID_X448, 56],
  [OID_ED25519, 32],
  [OID_ED448, 57],
  // RFC 9881 section 4 and FIPS 204 table 2.
  [`${NIST_SIGNATURES}.17`, 1312],
  [`${NIST_SIGNATURES}.18`, 1952],
  [`${NIST_SIGNATURES}.19`, 2592],
  // RFC 9935 sections 3 and 4 and FIPS 203 table 3.
  [`${NIST_KEMS}.1`, 800],
  [`${NIST_KEMS}.2`, 1184],
  [`${NIST_KEMS}.3`, 1568],
  // RFC 9909 table 1 and FIPS 205 table 2: the pure parameter sets start at
  // arc 20 and the pre-hash ones at arc 35, each in the order 128s, 128f,
  // 192s, 192f, 256s and 256f, for SHA2 and then for SHAKE.
  ...[20, 26, 35, 41].flatMap((first) =>
    [32, 32, 48, 48, 64, 64].map((size, index) => [
      `${NIST_SIGNATURES}.${first + index}`,
      size,
    ]),
  ),
]);
const ML_DSA_OIDS = new Set([17, 18, 19].map((n) => `${NIST_SIGNATURES}.${n}`));
const ML_KEM_OIDS = new Set([1, 2, 3].map((n) => `${NIST_KEMS}.${n}`));
// The length of rho: the first bytes of an ML-DSA key, the last of an ML-KEM
// one.
const SEED_BYTES = 32;
const ML_KEM_Q = 3329;

const P25519 = 2n ** 255n - 19n;
const P448 = 2n ** 448n - 2n ** 224n - 1n;
const MONTGOMERY_A = 486662n;
// The coefficient d of edwards25519 is -121665/121666 (RFC 8032 section
// 5.1). The equations below are multiplied by the denominator.
const D_NUMERATOR = 121665n;
const D_DENOMINATOR = 121666n;
const ED448_D = -39081n;

/**
 * Whether a key of an algorithm with fixed-length public keys and no
 * parameters (X25519, X448, Ed25519, Ed448, ML-DSA, ML-KEM, SLH-DSA) breaks
 * either rule.
 *
 * @param {string} algorithmOid key algorithm
 * @param {boolean} hasParameters whether the AlgorithmIdentifier has any
 * @param {number} length bytes of the key
 * @returns {string|undefined} `invalid-public-key`, or undefined when the
 *   shape is right or the algorithm is another one
 */
export function rawKeyShapeIssue(algorithmOid, hasParameters, length) {
  const expected = RAW_KEY_BYTES.get(algorithmOid);
  return expected !== undefined && (hasParameters || length !== expected)
    ? "invalid-public-key"
    : undefined;
}

/**
 * Check the value of a key whose shape {@link rawKeyShapeIssue} accepts.
 * A small-order point (`low-order-public-key`) and a key whose polynomial
 * vector is zero (`zero-public-key`) decode, but anyone can forge a signature
 * for them or compute the shared secret. A key its standard says does not
 * decode is `invalid-public-key`. An X25519 or X448 value that is not
 * reduced, or on the twist, is no issue: RFC 7748 section 5 says to accept
 * it.
 *
 * @param {string} algorithmOid key algorithm
 * @param {Buffer} key content of the subjectPublicKey BIT STRING
 * @returns {string|undefined} the parse issue
 */
export function rawKeyValueIssue(algorithmOid, key) {
  if (ML_DSA_OIDS.has(algorithmOid)) {
    return isZero(key.subarray(SEED_BYTES)) ? "zero-public-key" : undefined;
  }
  if (ML_KEM_OIDS.has(algorithmOid)) {
    const vector = key.subarray(0, key.length - SEED_BYTES);
    if (isZero(vector)) {
      return "zero-public-key";
    }
    return coefficientsReduced(vector) ? undefined : "invalid-public-key";
  }
  switch (algorithmOid) {
    case OID_X25519:
      return isLowOrderX25519(withoutTopBit(key) % P25519)
        ? "low-order-public-key"
        : undefined;
    case OID_X448: {
      // u = 0 has order 2, u = 1 and u = -1 have order 4 on the curve or its
      // twist, and no point has order 8 (both cofactors are 4).
      const u = littleEndian(key) % P448;
      return u <= 1n || u === P448 - 1n ? "low-order-public-key" : undefined;
    }
    case OID_ED25519:
      return edwardsIssue(
        withoutTopBit(key),
        P25519,
        isLowOrderEd25519,
        // x^2 = (y^2 - 1) / (d y^2 + 1), RFC 8032 section 5.1.3.
        (yy) => D_DENOMINATOR * (yy - 1n) * (D_DENOMINATOR - D_NUMERATOR * yy),
      );
    case OID_ED448:
      return edwardsIssue(
        withoutTopBit(key),
        P448,
        // The cofactor is 4: the points of small order have y = 0, 1 or -1.
        (y, p) => y <= 1n || y === p - 1n,
        // x^2 = (y^2 - 1) / (d y^2 - 1), RFC 8032 section 5.2.3.
        (yy) => (yy - 1n) * (ED448_D * yy - 1n),
      );
    default:
      return undefined;
  }
}

const isZero = (bytes) => bytes.every((byte) => byte === 0);

// ByteDecode with d = 12 of FIPS 203 section 4.2.1: two coefficients in every
// three bytes. The modulus check of section 7.2 wants each below q.
function coefficientsReduced(vector) {
  for (let i = 0; i < vector.length; i += 3) {
    const low = vector[i] | ((vector[i + 1] & 0x0f) << 8);
    const high = (vector[i + 1] >> 4) | (vector[i + 2] << 4);
    if (low >= ML_KEM_Q || high >= ML_KEM_Q) {
      return false;
    }
  }
  return true;
}

// The little-endian value of a key without its most significant bit: the
// sign of x in the Edwards encodings, an unused bit in X25519.
const withoutTopBit = (key) =>
  BigInt.asUintN(key.length * 8 - 1, littleEndian(key));

// The u-coordinates of small order on Curve25519 and its twist. Doubling maps
// u to (u^2 - 1)^2 / (4u (u^2 + Au + 1)), so u = 0 has order 2, u = 1 and
// u = -1 double to it, and the points of order 8 double to u = 1. The twist
// has cofactor 4 and no point of order 8.
function isLowOrderX25519(u) {
  const square = u * u;
  const tangent = square - 1n;
  return (
    (u *
      tangent *
      (tangent * tangent - 4n * u * (square + MONTGOMERY_A * u + 1n))) %
      P25519 ===
    0n
  );
}

// The y-coordinates of small order on edwards25519: 1 and -1 for orders 1
// and 2, 0 for order 4, and for order 8 the ones doubling maps to y = 0,
// where x^2 = -y^2 and the curve equation becomes d y^4 + 2 y^2 - 1 = 0.
function isLowOrderEd25519(y) {
  const yy = y * y;
  return (
    (y *
      (yy - 1n) *
      (2n * D_DENOMINATOR * yy - D_NUMERATOR * yy * yy - D_DENOMINATOR)) %
      P25519 ===
    0n
  );
}

// An Ed25519 or Ed448 key from the value of its y field. `xSquareClass(y^2)`
// is x^2 times a square, so an x exists when it is a square modulo p
// (Euler's criterion). x is zero only for y = 1 and y = -1, which are of
// small order, so the case of x = 0 with the sign bit set needs no check of
// its own.
function edwardsIssue(value, p, isLowOrder, xSquareClass) {
  const y = value % p;
  if (isLowOrder(y, p)) {
    return "low-order-public-key";
  }
  return value < p && modPow(xSquareClass(y * y), (p - 1n) / 2n, p) === 1n
    ? undefined
    : "invalid-public-key";
}

function modPow(base, exponent, modulus) {
  let result = 1n;
  let power = ((base % modulus) + modulus) % modulus;
  for (let rest = exponent; rest > 0n; rest >>= 1n) {
    if (rest & 1n) {
      result = (result * power) % modulus;
    }
    power = (power * power) % modulus;
  }
  return result;
}
