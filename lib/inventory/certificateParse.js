// Structural certificate reader. `walkCertificate` follows
// `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }`
// (RFC 5280 section 4.1) with a BER-tolerant reader, so a certificate that a
// strict parser refuses still gives its identity fields. `strictIssues` then
// says why a strict parser (Go's crypto/x509, the reference the shared
// contract uses) would refuse it, as a fixed code and never as parser text,
// because error messages embed certificate content. Private keys and other
// SEQUENCEs are not certificates: the walk checks the element shape only and
// never reads a key body. Nothing here throws.

import { createPublicKey } from "node:crypto";

import {
  bitLength,
  containsBER,
  isValidNameString,
  oidOf,
  parseName,
  readChildren,
  readInteger,
  readOID,
  readStrictOID,
  readTLV,
  renderName,
  strictOidOf,
} from "./derWalk.js";
import { curveInfo } from "./ecCurves.js";

// Bounded parsing: a certificate DER larger than this is rejected.
export const MAX_CERT_DER_BYTES = 1024 * 1024;
// parseAI decodes an algorithm identifier's OID with
// ReadASN1ObjectIdentifier, which caps neither the total length nor the
// number of arcs, so the shaping gates of the walk and the fields that
// name an algorithm OID pass the read no cap.
const OID_OF_ANY_LENGTH = Number.POSITIVE_INFINITY;
// An RSA public exponent wider than this is recorded as "oversized".
const MAX_EXPONENT_BITS = 4096;
const MAX_EXTENSIONS = 64;

// The extensions the strict reader models: the ones whose extnValue it reads
// into, here and in extensionParses below. The value of any other extension
// is never decoded, so it is not looked at either.
const MODELLED_EXTENSIONS = new Set([
  "2.5.29.14",
  "2.5.29.15",
  "2.5.29.17",
  "2.5.29.19",
  "2.5.29.30",
  "2.5.29.31",
  "2.5.29.32",
  "2.5.29.35",
  "2.5.29.37",
  "1.3.6.1.5.5.7.1.1",
]);

const OID_RSA = "1.2.840.113549.1.1.1";
const OID_RSA_PSS = "1.2.840.113549.1.1.10";
const OID_EC = "1.2.840.10045.2.1";
const OID_DSA = "1.2.840.10040.4.1";
const OID_ED25519 = "1.3.101.112";
const OID_DH = "1.2.840.113549.1.3.1";
const OID_X942_DH = "1.2.840.10046.2.1";
// The stateful hash-based schemes whose keys state their parameter set in
// the key body rather than the algorithm identifier: HSS/LMS (RFC 9708) and
// XMSS and XMSS^MT (RFC 9802 sections 4.2 and 4.3).
const OID_HSS_LMS = "1.2.840.113549.1.9.16.3.17";
const OID_XMSS = "1.3.6.1.5.5.7.6.34";
const OID_XMSSMT = "1.3.6.1.5.5.7.6.35";
// ML-DSA-44, -65 and -87 (RFC 9881) and their public key sizes.
const ML_DSA_KEY_SIZES = {
  "2.16.840.1.101.3.4.3.17": 1312,
  "2.16.840.1.101.3.4.3.18": 1952,
  "2.16.840.1.101.3.4.3.19": 2592,
};
const INT64_MAX = 0x7fffffffffffffffn;
const FIXED_SIZE_KEYS = {
  "1.3.101.112": 256, // Ed25519 (RFC 8410)
  "1.3.101.113": 448, // Ed448
  "1.3.101.110": 256, // X25519
  "1.3.101.111": 448, // X448
};
// The curves Go's crypto/x509 implements (namedCurveFromOID).
const STRICT_CURVES = new Set([
  "1.3.132.0.33",
  "1.2.840.10045.3.1.7",
  "1.3.132.0.34",
  "1.3.132.0.35",
]);

// The RSASSA-PSS parameter sets Go's crypto/x509 has a name for: one SHA-2
// hash for the message and MGF1, a salt of the hash length and the default
// trailer field (RFC 4055 section 3.1).
const PSS_HASHES = {
  "2.16.840.1.101.3.4.2.1": { name: "SHA256-RSAPSS", saltLength: 32 },
  "2.16.840.1.101.3.4.2.2": { name: "SHA384-RSAPSS", saltLength: 48 },
  "2.16.840.1.101.3.4.2.3": { name: "SHA512-RSAPSS", saltLength: 64 },
};
const OID_MGF1 = "1.2.840.113549.1.1.8";

function childItems(der, tlv) {
  if (tlv?.tag !== 0x30) {
    return [];
  }
  const children = readChildren(der, tlv);
  return children.ok ? children.items : [];
}

// The name of an RSASSA-PSS signature, as the trustinspector plugin writes it,
// or undefined when the parameters are not one of the sets above.
function pssSignatureName(der, algorithm) {
  const [oid, parameters] = childItems(der, algorithm);
  if (!oid || oidOf(der, oid) !== OID_RSA_PSS) {
    return undefined;
  }
  // Each field is an explicitly tagged element: [0] to [3].
  const fields = new Map();
  for (const field of childItems(der, parameters)) {
    fields.set(
      field.tag,
      readTLV(der, field.contentStart, field.contentEnd) ?? undefined,
    );
  }
  const hashOid = oidOf(der, fields.get(0xa0));
  const [mgf, mgfHash] = childItems(der, fields.get(0xa1));
  const salt = fields.get(0xa2);
  const trailer = fields.get(0xa3);
  const known = PSS_HASHES[hashOid];
  const small = (tlv) =>
    tlv?.tag === 0x02 && tlv.contentEnd - tlv.contentStart === 1
      ? der[tlv.contentStart]
      : undefined;
  return known &&
    oidOf(der, mgf) === OID_MGF1 &&
    oidOf(der, mgfHash) === hashOid &&
    small(salt) === known.saltLength &&
    (!trailer || small(trailer) === 1)
    ? known.name
    : undefined;
}

/**
 * Walk one certificate. Accepts BER lengths and indefinite-length
 * encodings. A DER private key, a PKCS container or any other SEQUENCE that
 * is not shaped like a certificate gives undefined.
 *
 * @param {Buffer} buffer bytes holding the certificate at `offset`
 * @param {number} [offset] start of the outer SEQUENCE
 * @param {number} [end] exclusive end
 * @returns {object|undefined} spans and fields of the certificate
 */
export function walkCertificate(buffer, offset = 0, end = buffer?.length) {
  if (!Buffer.isBuffer(buffer) || end - offset > MAX_CERT_DER_BYTES) {
    return undefined;
  }
  const outer = readTLV(buffer, offset, end);
  if (outer?.tag !== 0x30) {
    return undefined;
  }
  const top = readChildren(buffer, outer);
  if (!top.ok || top.items.length !== 3) {
    return undefined;
  }
  const [tbs, outerAlgorithm, signature] = top.items;
  if (
    tbs.tag !== 0x30 ||
    outerAlgorithm.tag !== 0x30 ||
    signature.tag !== 0x03 ||
    oidOf(buffer, outerAlgorithm, OID_OF_ANY_LENGTH) === undefined
  ) {
    return undefined;
  }
  const fields = readChildren(buffer, tbs);
  if (!fields.ok) {
    return undefined;
  }
  const items = fields.items;
  let index = 0;
  let version = 1;
  let versionInvalid = false;
  if (items[index]?.tag === 0xa0) {
    const inner = readChildren(buffer, items[index]);
    if (!inner.ok || inner.items.length !== 1 || inner.items[0].tag !== 0x02) {
      return undefined;
    }
    const value = readInteger(buffer, inner.items[0]);
    if (value === undefined || value < 0n || value > 2n) {
      versionInvalid = true;
    }
    if (value !== undefined && value >= 0n && value < 1000n) {
      version = Number(value) + 1;
    }
    index++;
  }
  const [serial, innerAlgorithm, issuer, validity, subject, spki] = items.slice(
    index,
    index + 6,
  );
  if (
    serial?.tag !== 0x02 ||
    innerAlgorithm?.tag !== 0x30 ||
    oidOf(buffer, innerAlgorithm, OID_OF_ANY_LENGTH) === undefined ||
    issuer?.tag !== 0x30 ||
    validity?.tag !== 0x30 ||
    subject?.tag !== 0x30 ||
    spki?.tag !== 0x30
  ) {
    return undefined;
  }
  const times = readChildren(buffer, validity).items;
  let extensions;
  for (const entry of items.slice(index + 6)) {
    if (entry.tag === 0xa3) {
      extensions = entry;
    }
  }
  const walk = {
    buffer,
    outer,
    der: buffer.subarray(outer.start, outer.next),
    tbs,
    version,
    versionInvalid,
    serial,
    innerAlgorithm,
    outerAlgorithm,
    signature,
    issuer,
    validity,
    notBefore: times[0],
    notAfter: times[1],
    subject,
    spki,
    extensions,
  };
  // The reference reads DER only, inside the value of an extension it
  // decodes like anywhere else, so a BER length form in a modelled
  // extension value makes the certificate non-der-encoding too.
  const extensionValues = readExtensions(walk)
    .list.filter((ext) => MODELLED_EXTENSIONS.has(ext.oid))
    .map((ext) => ({ start: ext.start, end: ext.end }));
  walk.nonDer = containsBER(buffer, outer, extensionValues);
  return walk;
}

// ---------------------------------------------------------------------------
// Public key
// ---------------------------------------------------------------------------

// The LMS type codes (RFC 8554 section 8, plus the SP 800-208 rows RFC
// 9858 publishes) and the height each names. Within each hash-function
// block of five codes the heights are 5, 10, 15, 20, 25.
const LMS_HEIGHTS = [5, 10, 15, 20, 25];

function lmsParameterSet(body) {
  if (body.length < 28) {
    return undefined;
  }
  const levels = body.readUInt32BE(0);
  const type = body.readUInt32BE(4);
  if (levels < 1 || levels > 8 || type < 5 || type > 24) {
    return undefined;
  }
  const block = Math.floor((type - 5) / 5);
  const middle = ["SHA256_M32", "SHA256_M24", "SHAKE_M32", "SHAKE_M24"][block];
  const m = block % 2 ? 24 : 32;
  // The body is u32str(L) || u32str(type) || u32str(ots_type) || I(16) ||
  // T(m), RFC 8554 sections 5.3 and 6.1.
  if (body.length !== 4 + 24 + m) {
    return undefined;
  }
  return `LMS_${middle}_H${LMS_HEIGHTS[(type - 5) % 5]}`;
}

// The XMSS type codes of RFC 8391 Appendix B and SP 800-208 section 6.1,
// and the XMSS^MT ones of the same two publications: the type code sits in
// the first four bytes of the key body (RFC 9802 section 5), the root and
// the public seed follow. The XMSS and XMSS^MT registries deliberately
// share codes; the algorithm OID tells the two apart.
const XMSS_SETS = new Map([
  [1, ["XMSS-SHA2_10_256", 32]],
  [2, ["XMSS-SHA2_16_256", 32]],
  [3, ["XMSS-SHA2_20_256", 32]],
  [13, ["XMSS-SHA2_10_192", 24]],
  [14, ["XMSS-SHA2_16_192", 24]],
  [15, ["XMSS-SHA2_20_192", 24]],
  [16, ["XMSS-SHAKE256_10_256", 32]],
  [17, ["XMSS-SHAKE256_16_256", 32]],
  [18, ["XMSS-SHAKE256_20_256", 32]],
  [19, ["XMSS-SHAKE256_10_192", 24]],
  [20, ["XMSS-SHAKE256_16_192", 24]],
  [21, ["XMSS-SHAKE256_20_192", 24]],
]);

const XMSSMT_COMBOS = [
  "20/2",
  "20/4",
  "40/2",
  "40/4",
  "40/8",
  "60/3",
  "60/6",
  "60/12",
];

const XMSSMT_FAMILIES = [
  { base: 1, middle: "SHA2", n: 32 },
  { base: 33, middle: "SHA2", n: 24 },
  { base: 41, middle: "SHAKE256", n: 32 },
  { base: 49, middle: "SHAKE256", n: 24 },
];

const XMSSMT_SETS = new Map(
  XMSSMT_FAMILIES.flatMap(({ base, middle, n }) =>
    XMSSMT_COMBOS.map((combo, index) => [
      base + index,
      [`XMSSMT-${middle}_${combo}_${n * 8}`, n],
    ]),
  ),
);

function xmssParameterSet(body, mt) {
  if (body.length < 8) {
    return undefined;
  }
  const code = body.readUInt32BE(0);
  const entry = (mt ? XMSSMT_SETS : XMSS_SETS).get(code);
  if (!entry) {
    return undefined;
  }
  const [name, n] = entry;
  return body.length === 4 + 2 * n ? name : undefined;
}

/**
 * Read the SubjectPublicKeyInfo: the algorithm, its parameters and the size
 * the key states. A key that cannot be decoded keeps its algorithm and has
 * no size.
 *
 * @param {object} walk result of {@link walkCertificate}
 * @returns {object} `{algorithmOid, curveOid, explicitParameters, keyBits,
 *   rsaPublicExponent, damaged, ...}`
 */
export function readPublicKeyInfo(walk) {
  const der = walk.buffer;
  const info = {
    algorithmOid: undefined,
    curveOid: undefined,
    explicitParameters: false,
    keyBits: undefined,
    rsaPublicExponent: undefined,
    damaged: false,
  };
  const parts = readChildren(der, walk.spki).items;
  const algorithm = parts[0];
  const bitString = parts[1];
  if (algorithm?.tag !== 0x30 || bitString?.tag !== 0x03) {
    info.damaged = true;
    return info;
  }
  const algorithmParts = readChildren(der, algorithm).items;
  info.algorithmOid = oidOf(der, algorithmParts[0], OID_OF_ANY_LENGTH);
  info.parameters = algorithmParts[1];
  const unusedBits =
    bitString.contentEnd > bitString.contentStart
      ? der[bitString.contentStart]
      : 8;
  const keyStart = bitString.contentStart + 1;
  const keyEnd = bitString.contentEnd;
  info.keyStart = keyStart;
  info.keyEnd = keyEnd;
  if (unusedBits !== 0) {
    info.damaged = true;
    info.unusedBits = true;
    return info;
  }
  const oid = info.algorithmOid;
  if (oid === OID_HSS_LMS) {
    info.parameterSet = lmsParameterSet(
      der.subarray(info.keyStart, info.keyEnd),
    );
  } else if (oid === OID_XMSS) {
    info.parameterSet = xmssParameterSet(
      der.subarray(info.keyStart, info.keyEnd),
      false,
    );
  } else if (oid === OID_XMSSMT) {
    info.parameterSet = xmssParameterSet(
      der.subarray(info.keyStart, info.keyEnd),
      true,
    );
  } else if (oid === OID_RSA || oid === OID_RSA_PSS) {
    readRsaKey(der, info);
  } else if (oid === OID_EC) {
    readEcKey(der, info);
  } else if (oid === OID_DSA || oid === OID_DH || oid === OID_X942_DH) {
    // The prime p is the first of the domain parameters of all three.
    const params =
      info.parameters?.tag === 0x30
        ? readChildren(der, info.parameters).items
        : [];
    const p = readInteger(der, params[0]);
    if (p !== undefined && p > 0n) {
      info.keyBits = bitLength(p);
    }
  } else if (FIXED_SIZE_KEYS[oid]) {
    info.keyBits = FIXED_SIZE_KEYS[oid];
  }
  return info;
}

function readRsaKey(der, info) {
  if (info.unusedBits) {
    return;
  }
  const key = readTLV(der, info.keyStart, info.keyEnd);
  const numbers = key?.tag === 0x30 ? readChildren(der, key).items : [];
  const modulus = readInteger(der, numbers[0]);
  const exponent = readInteger(der, numbers[1]);
  if (modulus === undefined || exponent === undefined) {
    info.damaged = true;
    return;
  }
  info.rsaModulus = modulus;
  info.rsaExponent = exponent;
  if (modulus > 0n) {
    info.keyBits = bitLength(modulus);
  }
  if (exponent > 0n) {
    info.rsaPublicExponent =
      bitLength(exponent) > MAX_EXPONENT_BITS
        ? "oversized"
        : exponent.toString(10);
  }
}

function readEcKey(der, info) {
  const params = info.parameters;
  if (params?.tag === 0x06) {
    info.curveOid = readOID(der, params.contentStart, params.contentEnd);
  } else if (params?.tag === 0x30) {
    info.explicitParameters = true;
    const parts = readChildren(der, params).items;
    const field =
      parts[1]?.tag === 0x30 ? readChildren(der, parts[1]).items : [];
    // Prime-field curves only (X9.62 id-prime-field).
    if (oidOf(der, field[0]) === "1.2.840.10045.1.1") {
      const p = readInteger(der, field[1]);
      if (p !== undefined && p > 0n) {
        info.keyBits = bitLength(p);
      }
    }
    return;
  }
  const curve = curveInfo(info.curveOid);
  const pointLength = info.keyEnd - info.keyStart;
  info.pointFirstByte = pointLength > 0 ? der[info.keyStart] : undefined;
  info.pointLength = pointLength;
  if (curve?.bits) {
    info.keyBits = curve.bits;
  } else if (!curve && info.pointFirstByte === 4 && pointLength % 2 === 1) {
    info.keyBits = ((pointLength - 1) / 2) * 8;
  }
}

// ---------------------------------------------------------------------------
// Dates
// ---------------------------------------------------------------------------

/**
 * Format an instant as an RFC 3339 UTC date-time without a fraction. A
 * string is parsed as a date, a Date is used as it is.
 *
 * @param {Date|string|undefined} date instant to format
 * @returns {string|undefined} `YYYY-MM-DDTHH:MM:SSZ`, or undefined for a
 *   missing or invalid date and for a year outside 0000-9999 (RFC 3339
 *   allows a four-digit year only; toISOString prints expanded years as
 *   +YYYYYY/-YYYYYY, which no schema date-time accepts)
 */
export function rfc3339DateTime(date) {
  if (typeof date !== "string" && !(date instanceof Date)) {
    return undefined;
  }
  const parsed = date instanceof Date ? date : new Date(date.trim());
  if (Number.isNaN(parsed.getTime())) {
    return undefined;
  }
  const iso = parsed.toISOString().replace(/\.\d{3}Z$/, "Z");
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(iso) ? iso : undefined;
}

function toIso(year, month, day, hour, minute, second, offset) {
  const millis = Date.UTC(year, month - 1, day, hour, minute, second);
  const date = new Date(millis);
  if (
    Number.isNaN(millis) ||
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    return undefined;
  }
  let shift = 0;
  if (offset && offset !== "Z") {
    const sign = offset[0] === "-" ? -1 : 1;
    shift =
      sign * (Number(offset.slice(1, 3)) * 60 + Number(offset.slice(3, 5)));
  }
  return rfc3339DateTime(new Date(millis - shift * 60000));
}

/**
 * Read a validity time as RFC 3339 UTC. With `strict` the format must be one
 * Go's parser accepts; without it a missing zone, missing seconds and a
 * fraction are read as well.
 *
 * @param {Buffer} der input buffer
 * @param {object} tlv UTCTime or GeneralizedTime
 * @param {boolean} strict apply the strict formats
 * @returns {string|undefined} time, or undefined when it cannot be read
 */
export function readCertTime(der, tlv, strict = false) {
  if (!tlv || (tlv.tag !== 0x17 && tlv.tag !== 0x18)) {
    return undefined;
  }
  const text = der.toString("latin1", tlv.contentStart, tlv.contentEnd);
  if (tlv.tag === 0x17) {
    const match = strict
      ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|[+-]\d{4})$/.exec(text)
      : /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|[+-]\d{4})?$/.exec(
          text,
        );
    if (!match) {
      return undefined;
    }
    const yy = Number(match[1]);
    return toIso(
      yy >= 50 ? 1900 + yy : 2000 + yy,
      Number(match[2]),
      Number(match[3]),
      Number(match[4]),
      Number(match[5]),
      Number(match[6] || 0),
      match[7],
    );
  }
  const match = strict
    ? /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(Z|[+-]\d{4})$/.exec(text)
    : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:[.,]\d+)?(Z|[+-]\d{4})?$/.exec(
        text,
      );
  if (!match) {
    return undefined;
  }
  return toIso(
    Number(match[1]),
    Number(match[2]),
    Number(match[3]),
    Number(match[4]),
    Number(match[5]),
    Number(match[6]),
    match[7],
  );
}

// ---------------------------------------------------------------------------
// Extensions
// ---------------------------------------------------------------------------

/**
 * List the extensions of a walked certificate.
 *
 * @param {object} walk result of {@link walkCertificate}
 * @returns {{list: object[], ok: boolean}} `{oid, critical,
 *   criticalMalformed, start, end}` per extension (start and end bound the
 *   extnValue content; criticalMalformed is true when the criticality
 *   BOOLEAN is not one content octet of 0x00 or 0xff, which the reference
 *   refuses as "x509: malformed extension critical field")
 */
export function readExtensions(walk) {
  const list = [];
  // Extensions belong to v3 certificates (RFC 5280 section 4.1.2.9); Go, and
  // so the plugin, ignores them in v1 and v2.
  if (!walk.extensions || walk.version < 3) {
    return { list, ok: true };
  }
  const der = walk.buffer;
  const wrapper = readChildren(der, walk.extensions);
  const seq = wrapper.items[0];
  if (!wrapper.ok || wrapper.items.length !== 1 || seq?.tag !== 0x30) {
    return { list, ok: false };
  }
  const entries = readChildren(der, seq);
  let ok = entries.ok;
  for (const entry of entries.items.slice(0, MAX_EXTENSIONS)) {
    const parts = entry.tag === 0x30 ? readChildren(der, entry).items : [];
    // The reference reads every entry id with cryptobyte's
    // ReadASN1ObjectIdentifier (parseExtension), so an id that decoder
    // refuses leaves the entry out and the strict report refuses the
    // certificate.
    const oid = strictOidOf(der, parts[0]);
    let valueIndex = 1;
    let critical = false;
    let criticalMalformed = false;
    if (parts[1]?.tag === 0x01) {
      // The reference reads the criticality with cryptobyte's
      // ReadASN1Boolean: one content octet, 0x00 or 0xff, nothing else.
      criticalMalformed =
        parts[1].contentEnd - parts[1].contentStart !== 1 ||
        (der[parts[1].contentStart] !== 0x00 &&
          der[parts[1].contentStart] !== 0xff);
      critical = der[parts[1].contentStart] !== 0;
      valueIndex = 2;
    }
    const value = parts[valueIndex];
    if (!oid || value?.tag !== 0x04 || parts.length !== valueIndex + 1) {
      ok = false;
      continue;
    }
    list.push({
      oid,
      critical,
      criticalMalformed,
      start: value.contentStart,
      end: value.contentEnd,
    });
  }
  if (entries.items.length > MAX_EXTENSIONS) {
    ok = false;
  }
  return { list, ok };
}

const isIa5 = (der, tlv) => {
  for (let i = tlv.contentStart; i < tlv.contentEnd; i++) {
    if (der[i] >= 0x80) {
      return false;
    }
  }
  return true;
};

// Go parses a URI SAN with net/url.Parse; this reproduces the refusals that
// matter in practice (control characters, a malformed percent escape outside
// the query, characters a host cannot carry, a colon in the first segment of
// a scheme-less reference).
function uriParses(text) {
  if (
    [...text].some((ch) => ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f)
  ) {
    return false;
  }
  let rest = text;
  const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(text);
  if (scheme) {
    rest = text.slice(scheme[0].length);
  } else {
    if (text.startsWith(":")) {
      return false;
    }
    const firstSegment = text.split("/")[0];
    if (firstSegment.includes(":")) {
      return false;
    }
  }
  const hash = rest.indexOf("#");
  const fragment = hash >= 0 ? rest.slice(hash + 1) : "";
  let beforeFragment = hash >= 0 ? rest.slice(0, hash) : rest;
  const query = beforeFragment.indexOf("?");
  if (query >= 0) {
    beforeFragment = beforeFragment.slice(0, query);
  }
  for (const part of [beforeFragment, fragment]) {
    if (/%(?![0-9A-Fa-f]{2})/.test(part)) {
      return false;
    }
  }
  if (beforeFragment.startsWith("//")) {
    const authority = beforeFragment.slice(2).split("/")[0];
    const host = authority.slice(authority.lastIndexOf("@") + 1);
    if (/[^A-Za-z0-9\-._~!$&'()*+,;=:[\]<>"%]/.test(host)) {
      return false;
    }
  }
  return true;
}

function generalNameOk(der, tlv, { constraint = false } = {}) {
  switch (tlv.tag) {
    case 0x81:
    case 0x82:
      return isIa5(der, tlv);
    case 0x86:
      return (
        isIa5(der, tlv) &&
        (constraint ||
          uriParses(der.toString("latin1", tlv.contentStart, tlv.contentEnd)))
      );
    case 0x87: {
      const length = tlv.contentEnd - tlv.contentStart;
      return constraint
        ? length === 8 || length === 32
        : length === 4 || length === 16;
    }
    default:
      return true;
  }
}

// The OID shape newOIDFromDER of crypto/x509 checks on the content octets
// (crypto/x509/oid.go): not empty, the last subidentifier complete, no
// subidentifier starting with 0x80. It decodes no arc, so the check is
// linear in the content at any length.
function policyOidShaped(der, start, end) {
  if (start >= end || der[end - 1] & 0x80) {
    return false;
  }
  let leading = true;
  for (let i = start; i < end; i++) {
    const byte = der[i];
    if (leading && byte === 0x80) {
      return false;
    }
    leading = (byte & 0x80) === 0;
  }
  return true;
}

// The children of the SEQUENCE that is the first element of an extension
// value, ignoring whatever follows that element.
function sequenceChildren(der, ext) {
  const value = readTLV(der, ext.start, ext.end);
  // The element readers of the reference refuse a BER length form on every
  // element they touch, the toplevel element of an extension value
  // included.
  if (!value || value.ber || value.tag !== 0x30) {
    return undefined;
  }
  const children = readChildren(der, value);
  return children.ok ? children.items : undefined;
}

// The extensions the reference refuses in a critical marking
// (crypto/x509 parser.go, go1.27.4); the extensions it models otherwise may
// be critical.
const CRITICAL_REFUSED = new Set([
  "2.5.29.14",
  "2.5.29.35",
  "1.3.6.1.5.5.7.1.1",
]);

// Whether an extension value parses the way Go's processExtensions parses
// it (crypto/x509 parser.go). Only the extensions Go decodes are checked;
// any other is accepted. Each decoder reads the elements it models with
// cryptobyte, whose element reader refuses a BER length form (a non-minimal
// long form or an indefinite length) on every element it touches, so an
// element read here carries no such form. What a decoder does not read it
// does not check: the unread remainder of an extnValue, and the parts of a
// value after the element a decoder reads, are accepted here as they are
// accepted there. Name constraints is the one decoder that requires the
// extnValue empty after the element it reads.
function extensionParses(der, ext) {
  if (ext.critical && CRITICAL_REFUSED.has(ext.oid)) {
    return false;
  }
  switch (ext.oid) {
    case "2.5.29.15": {
      // crypto/x509 reads the BIT STRING with ReadASN1BitString and
      // reads past trailing bytes inside the extnValue OCTET STRING
      // (issue 5016). ReadASN1BitString refuses an empty value, a
      // padding count above seven, a value whose only octet is a
      // non-zero padding count, and a padding bit set in the last
      // octet; the tag, length, count and padding checks refuse the
      // same shapes here, and the tag check keeps refusing a
      // constructed tag.
      const value = readTLV(der, ext.start, ext.end);
      const length = value ? value.contentEnd - value.contentStart : 0;
      const padding = length > 0 ? der[value.contentStart] : 0;
      return (
        value?.tag === 0x03 &&
        !value.ber &&
        length > 0 &&
        padding <= 7 &&
        !(length === 1 && padding > 0) &&
        !(
          length > 1 && (der[value.contentEnd - 1] & ((1 << padding) - 1)) !== 0
        )
      );
    }
    case "2.5.29.19": {
      // parseBasicConstraintsExtension reads the SEQUENCE, then a BOOLEAN
      // of one content octet, 0x00 or 0xff, when it comes first
      // (ReadASN1Boolean), then a minimal, non-negative INTEGER within the
      // int the reference reads when it follows (checkASN1Integer and the
      // unsigned integer read). What follows the elements it reads is not
      // examined.
      const items = sequenceChildren(der, ext);
      if (!items) {
        return false;
      }
      let index = 0;
      if (items[0]?.tag === 0x01) {
        const octets = items[0].contentEnd - items[0].contentStart;
        const value = octets === 1 ? der[items[0].contentStart] : undefined;
        if (items[0].ber || (value !== 0x00 && value !== 0xff)) {
          return false;
        }
        index = 1;
      }
      if (items[index]?.tag === 0x02) {
        const pathLen = strictInteger(der, items[index]);
        if (pathLen === undefined || pathLen < 0n || pathLen > INT64_MAX) {
          return false;
        }
      }
      return true;
    }
    case "2.5.29.17": {
      // parseSANExtension reads each GeneralName element; any tag is read,
      // and only the content of the kinds it knows is checked.
      const items = sequenceChildren(der, ext);
      return (
        Boolean(items) &&
        items.every((item) => !item.ber && generalNameOk(der, item))
      );
    }
    case "2.5.29.31": {
      // The CRL distribution points decoder reads the toplevel SEQUENCE and
      // each DistributionPoint; the inside of a DistributionPoint is not
      // modelled here, its URIs are no certificate field of this reader.
      const items = sequenceChildren(der, ext);
      return (
        Boolean(items) && items.every((item) => item.tag === 0x30 && !item.ber)
      );
    }
    case "2.5.29.14": {
      // crypto/x509 reads the OCTET STRING and reads past trailing bytes
      // inside the extnValue.
      const value = readTLV(der, ext.start, ext.end);
      return value?.tag === 0x04 && !value.ber;
    }
    case "2.5.29.35": {
      // parseAuthorityKeyIdentifier reads the SEQUENCE and, when the first
      // element carries the [0] key identifier tag, that element; anything
      // else inside is not read.
      const items = sequenceChildren(der, ext);
      return Boolean(items) && (items[0]?.tag !== 0x80 || !items[0].ber);
    }
    case "2.5.29.37": {
      // crypto/x509 refuses the certificate unless every purpose child is a
      // primitive OID the OID reader can decode, whatever tag the child
      // carries instead and however damaged its content octets are (issue
      // 5016); it reads past trailing bytes inside the extnValue. The
      // purpose read is the reference's own OID decode
      // (ReadASN1ObjectIdentifier): five base-128 digits per subidentifier
      // at most, the value within its bound, no leading 0x80 octet, the
      // last subidentifier complete. The lenient readers keep the purposes
      // around a damaged child, so readCertificateFields leaves the
      // dropping of a damaged child to the reader and the strict report
      // flags the extension.
      const items = sequenceChildren(der, ext);
      return (
        Boolean(items) &&
        items.every(
          (item) =>
            item.tag === 0x06 &&
            !item.ber &&
            readStrictOID(der, item.contentStart, item.contentEnd) !==
              undefined,
        )
      );
    }
    case "2.5.29.32": {
      // parseCertificatePoliciesExtension reads each policy SEQUENCE and
      // the OBJECT IDENTIFIER that starts it, refuses the certificate when
      // the same OID content octets appear twice and checks the shape of
      // the octets with newOIDFromDER, which wants the last subidentifier
      // complete and no subidentifier starting with 0x80; what follows the
      // OID in a policy is not examined. The OID read is the one place of
      // the reference with no bound on a subidentifier, and it never
      // decodes an arc, so the duplicate check compares the content octets
      // and nothing here renders.
      const items = sequenceChildren(der, ext);
      const seen = new Set();
      return (
        Boolean(items) &&
        items.every((item) => {
          if (item.ber || item.tag !== 0x30) {
            return false;
          }
          const inner = readChildren(der, item).items;
          const oid = inner[0];
          if (oid?.tag !== 0x06 || oid.ber) {
            return false;
          }
          const content = der.toString(
            "latin1",
            oid.contentStart,
            oid.contentEnd,
          );
          if (seen.has(content)) {
            return false;
          }
          seen.add(content);
          return policyOidShaped(der, oid.contentStart, oid.contentEnd);
        })
      );
    }
    case "1.3.6.1.5.5.7.1.1": {
      // The authority information access decoder reads each entry SEQUENCE
      // and the OBJECT IDENTIFIER that starts it, with the reference's own
      // OID decode (ReadASN1ObjectIdentifier), and refuses the certificate
      // when the method cannot be decoded. When the next element of an
      // entry is a URI location, that element is read and the rest of the
      // entry is ignored; any other location, and no location at all, is
      // skipped without a read, so its shape is not checked.
      const items = sequenceChildren(der, ext);
      return (
        Boolean(items) &&
        items.every((item) => {
          if (item.ber || item.tag !== 0x30) {
            return false;
          }
          const inner = readChildren(der, item).items;
          const method = inner[0];
          if (
            method?.tag !== 0x06 ||
            method.ber ||
            readStrictOID(der, method.contentStart, method.contentEnd) ===
              undefined
          ) {
            return false;
          }
          const location = inner[1];
          return (
            location === undefined || location.tag !== 0x86 || !location.ber
          );
        })
      );
    }
    case "2.5.29.30": {
      // The one exception to the rule the comment states: Go's
      // parseNameConstraintsExtension refuses the certificate unless the
      // extnValue is empty after the toplevel SEQUENCE, so trailing bytes
      // refuse here too. The toplevel holds at most one permitted [0] list
      // and then at most one excluded [1] list, read with
      // ReadOptionalASN1 in that order and nothing after them, and RFC
      // 5280 section 4.2.1.10 wants one subtree at least: a certificate
      // whose permitted and excluded lists are absent or empty refuses
      // ("x509: empty name constraints extension"). Each subtree is a
      // SEQUENCE whose first element is the base GeneralName.
      const value = readTLV(der, ext.start, ext.end);
      const items = sequenceChildren(der, ext);
      if (!items || value?.ber || value?.next !== ext.end) {
        return false;
      }
      let index = 0;
      if (items[0]?.tag === 0xa0) {
        index = 1;
      }
      if (items[index]?.tag === 0xa1) {
        index++;
      }
      if (index !== items.length) {
        return false;
      }
      let populated = false;
      const listParses = (subtrees) => {
        if (subtrees.ber) {
          return false;
        }
        const children = readChildren(der, subtrees);
        if (!children.ok) {
          return false;
        }
        if (children.items.length > 0) {
          populated = true;
        }
        return children.items.every((subtree) => {
          // The subtree read reads each subtree SEQUENCE with ReadASN1,
          // which refuses a BER length form on the element it reads, so
          // the length form of the subtree is checked here and the
          // refusal does not depend on the walk's BER descent.
          const base =
            subtree.tag === 0x30 && !subtree.ber
              ? readChildren(der, subtree).items[0]
              : undefined;
          return (
            Boolean(base) &&
            !base.ber &&
            generalNameOk(der, base, { constraint: true })
          );
        });
      };
      return items.slice(0, index).every(listParses) && populated;
    }
    default:
      return true;
  }
}

// ---------------------------------------------------------------------------
// Why a strict parser refuses a certificate
// ---------------------------------------------------------------------------

function namesOk(der, nameTlv) {
  const { rdns, ok } = parseName(der, nameTlv);
  if (!ok) {
    return false;
  }
  return rdns.every((rdn) =>
    rdn.every((atv) => isValidNameString(atv.tag, atv.bytes)),
  );
}

function ecPointOk(walk) {
  try {
    createPublicKey({
      key: walk.buffer.subarray(walk.spki.start, walk.spki.next),
      format: "der",
      type: "spki",
    });
    return true;
  } catch {
    return false;
  }
}

// An INTEGER as Go's cryptobyte reads it: a DER header, content that is
// minimal (checkASN1Integer), and a value. Undefined for anything else.
function strictInteger(der, element) {
  if (!element || element.ber || element.tag !== 0x02) {
    return undefined;
  }
  const length = element.contentEnd - element.contentStart;
  if (length === 0) {
    return undefined;
  }
  if (length > 1) {
    const first = der[element.contentStart];
    const second = der[element.contentStart + 1];
    if (
      (first === 0 && !(second & 0x80)) ||
      (first === 0xff && second & 0x80)
    ) {
      return undefined;
    }
  }
  return readInteger(der, element);
}

// The refusal Go's parsePublicKey gives for an rsaEncryption key.
function rsaKeyIssue(walk, key) {
  const der = walk.buffer;
  const sequence = readTLV(der, key.keyStart, key.keyEnd);
  if (sequence?.tag !== 0x30 || sequence.ber) {
    return "invalid-public-key";
  }
  const numbers = readChildren(der, sequence).items;
  const modulus = strictInteger(der, numbers[0]);
  const exponent = strictInteger(der, numbers[1]);
  if (modulus === undefined || exponent === undefined) {
    // Go reads both into one error path: "invalid RSA modulus" and "invalid
    // RSA public exponent", the latter also for an exponent that is not a
    // minimal INTEGER.
    return "invalid-public-key";
  }
  // Go reads the exponent into an int; anything outside its range, positive
  // or negative, is refused before the sign checks.
  if (exponent > INT64_MAX || exponent < -INT64_MAX - 1n) {
    return "rsa-exponent-out-of-range";
  }
  if (modulus <= 0n) {
    return "rsa-modulus-not-positive";
  }
  if (exponent <= 0n) {
    return "rsa-exponent-not-positive";
  }
  return undefined;
}

// The refusal Go's parsePublicKey gives for a DSA key: y and the three
// parameters must be minimal INTEGERs, and all four positive.
function dsaKeyIssue(walk, key) {
  const der = walk.buffer;
  const y = strictInteger(der, readTLV(der, key.keyStart, key.keyEnd));
  const params = key.parameters;
  if (y === undefined || params?.tag !== 0x30 || params.ber) {
    return "invalid-public-key";
  }
  const numbers = readChildren(der, params).items;
  const values = numbers.slice(0, 3).map((item) => strictInteger(der, item));
  if (values.length < 3 || values.includes(undefined)) {
    return "invalid-public-key";
  }
  return [y, ...values].some((value) => value <= 0n)
    ? "invalid-public-key"
    : undefined;
}

function publicKeyIssue(walk, key) {
  if (key.unusedBits) {
    return "invalid-public-key";
  }
  const params = key.parameters;
  if (key.algorithmOid === OID_RSA) {
    if (params?.tag !== 0x05 || params.contentEnd !== params.contentStart) {
      return "rsa-parameters-not-null";
    }
    if (key.damaged || key.rsaModulus === undefined) {
      return "invalid-public-key";
    }
    return rsaKeyIssue(walk, key);
  }
  if (key.algorithmOid === OID_ED25519) {
    // RFC 8410 section 3: parameters absent; the key is 32 octets.
    if (params || key.keyEnd - key.keyStart !== 32) {
      return "invalid-public-key";
    }
  } else if (ML_DSA_KEY_SIZES[key.algorithmOid]) {
    if (
      params ||
      key.keyEnd - key.keyStart !== ML_DSA_KEY_SIZES[key.algorithmOid]
    ) {
      return "invalid-public-key";
    }
  } else if (key.algorithmOid === OID_DSA) {
    return dsaKeyIssue(walk, key);
  } else if (key.algorithmOid === OID_EC) {
    if (params?.tag === 0x30) {
      return "ec-explicit-parameters";
    }
    if (params?.tag !== 0x06) {
      return "invalid-public-key";
    }
    if (!STRICT_CURVES.has(key.curveOid)) {
      return "ec-unsupported-curve";
    }
    if (key.pointFirstByte === 2 || key.pointFirstByte === 3) {
      return "ec-compressed-point";
    }
    if (key.pointFirstByte !== 4 || !ecPointOk(walk)) {
      return "ec-invalid-point";
    }
  }
  return undefined;
}

/**
 * Read a SubjectPublicKeyInfo that is not inside a certificate (a public key
 * file) and apply the checks a strict parser makes of the key in one: the
 * result has the fields {@link readPublicKeyInfo} gives and the fixed code
 * from the shared list, or none when a strict parser accepts the key.
 *
 * @param {Buffer} spkiDer one SubjectPublicKeyInfo, as stored
 * @returns {{info: object, issues: string[]}|undefined} the key and its
 *   parse issues; undefined when the bytes are not shaped like an SPKI
 */
export function inspectSpki(spkiDer) {
  const spki = Buffer.isBuffer(spkiDer)
    ? readTLV(spkiDer, 0, spkiDer.length)
    : undefined;
  if (spki?.tag !== 0x30 || spki.next !== spkiDer.length) {
    return undefined;
  }
  const walk = { buffer: spkiDer, spki };
  const info = readPublicKeyInfo(walk);
  if (info.algorithmOid === undefined) {
    return undefined;
  }
  const issue = containsBER(spkiDer, spki)
    ? "non-der-encoding"
    : publicKeyIssue(walk, info);
  return { info, issues: issue ? [issue] : [] };
}

/**
 * Say why a strict parser would refuse a walked certificate, as the first
 * fixed code from the shared list (see docs/CBOM_CERTIFICATES.md). An empty
 * list means a strict parser accepts it.
 *
 * @param {object} walk result of {@link walkCertificate}
 * @param {object} [options] `{trailing}` true when bytes followed the
 *   certificate inside one PEM block
 * @returns {string[]} issue codes
 */
export function strictIssues(walk, { trailing = false } = {}) {
  const der = walk.buffer;
  if (walk.nonDer) {
    return ["non-der-encoding"];
  }
  if (walk.versionInvalid) {
    return ["invalid-version"];
  }
  const serial = walk.serial;
  // A negative serial is a valid INTEGER; the plugin's Go build accepts it
  // (GODEBUG x509negativeserial=1), so only a non-minimal encoding is refused.
  const serialLength = serial.contentEnd - serial.contentStart;
  if (
    serialLength === 0 ||
    (serialLength > 1 &&
      ((der[serial.contentStart] === 0 &&
        !(der[serial.contentStart + 1] & 0x80)) ||
        (der[serial.contentStart] === 0xff &&
          der[serial.contentStart + 1] & 0x80)))
  ) {
    return ["malformed-serial"];
  }
  // Go compares the inner and outer signature algorithms right after the
  // serial, before it reads names, validity, the key or the extensions, so a
  // certificate with two defects gets this code in both readers.
  const inner = der.subarray(
    walk.innerAlgorithm.start,
    walk.innerAlgorithm.next,
  );
  const outer = der.subarray(
    walk.outerAlgorithm.start,
    walk.outerAlgorithm.next,
  );
  if (!inner.equals(outer)) {
    return ["signature-algorithm-mismatch"];
  }
  // parseAI decodes the algorithm OID of the signature identifier the way
  // the reference decodes every OID (ReadASN1ObjectIdentifier), right
  // after the byte-equal comparison of the two identifiers and before the
  // names are read; the lenient readers keep the identifier readable as
  // its dotted OID, so the refusal is a strict-report code and the
  // certificate-level one the report uses.
  if (strictOidOf(der, walk.innerAlgorithm) === undefined) {
    return ["rejected"];
  }
  if (!namesOk(der, walk.issuer) || !namesOk(der, walk.subject)) {
    return ["invalid-name-string"];
  }
  if (
    !readCertTime(der, walk.notBefore, true) ||
    !readCertTime(der, walk.notAfter, true)
  ) {
    return ["malformed-validity"];
  }
  // parseAI decodes the algorithm OID of the SubjectPublicKeyInfo the same
  // way, after the subject and before the key is parsed; the lenient
  // readers keep the algorithm readable as its dotted OID, so this
  // refusal is also the certificate-level code.
  if (strictOidOf(der, readChildren(der, walk.spki).items[0]) === undefined) {
    return ["rejected"];
  }
  const keyIssue = publicKeyIssue(walk, readPublicKeyInfo(walk));
  if (keyIssue) {
    return [keyIssue];
  }
  const extensions = readExtensions(walk);
  // The reference reads each Extension entry whole before the values are
  // parsed: the criticality BOOLEAN, then the duplicate check, entry by
  // entry (parseCertificate's extensions loop, parser.go of go1.27.4), so
  // both entry-level codes come before any invalid-extension value read.
  const seen = new Set();
  for (const ext of extensions.list) {
    if (ext.criticalMalformed) {
      return ["malformed-extension-critical"];
    }
    if (seen.has(ext.oid)) {
      return [`duplicate-extension:${ext.oid}`];
    }
    seen.add(ext.oid);
  }
  for (const ext of extensions.list) {
    if (!extensionParses(der, ext)) {
      return [`invalid-extension:${ext.oid}`];
    }
  }
  if (!extensions.ok) {
    return ["rejected"];
  }
  if (trailing) {
    return ["trailing-data"];
  }
  return [];
}

// ---------------------------------------------------------------------------
// Fields
// ---------------------------------------------------------------------------

/**
 * Read every identity field the walk can reach: names, serial, validity,
 * key, signature algorithm, key identifiers, basic constraints and DNS
 * names. A field that cannot be read is left out.
 *
 * @param {object} walk result of {@link walkCertificate}
 * @returns {object} fields
 */
export function readCertificateFields(walk) {
  const der = walk.buffer;
  const subjectName = parseName(der, walk.subject);
  const issuerName = parseName(der, walk.issuer);
  const fields = {
    version: walk.version,
    subject: renderName(subjectName.rdns),
    issuer: renderName(issuerName.rdns),
    subjectDer: der.subarray(walk.subject.start, walk.subject.next),
    issuerDer: der.subarray(walk.issuer.start, walk.issuer.next),
    spkiDer: der.subarray(walk.spki.start, walk.spki.next),
    signatureAlgorithmOid: oidOf(der, walk.outerAlgorithm, OID_OF_ANY_LENGTH),
    pssSignatureName: pssSignatureName(der, walk.outerAlgorithm),
    notValidBefore: readCertTime(der, walk.notBefore),
    notValidAfter: readCertTime(der, walk.notAfter),
  };
  let serialHex = "";
  for (let i = walk.serial.contentStart; i < walk.serial.contentEnd; i++) {
    serialHex += der[i].toString(16).padStart(2, "0");
  }
  fields.serialHex = serialHex
    ? BigInt(`0x${serialHex}`).toString(16)
    : undefined;
  const key = readPublicKeyInfo(walk);
  fields.key = key;
  fields.keyAlgorithmOid = key.algorithmOid;
  const extensions = readExtensions(walk);
  // A certificate may carry the same extension OID twice, which the strict
  // parsers refuse; the lenient readers keep the certificate readable and
  // report the first occurrence, and the two values are never merged (the
  // lenient Go reader keeps the first the same way).
  const seenExtensionOids = new Set();
  for (const ext of extensions.list) {
    if (seenExtensionOids.has(ext.oid)) {
      continue;
    }
    seenExtensionOids.add(ext.oid);
    if (!extensionParses(der, ext)) {
      // The purposes survive a child crypto/x509 refuses: the lenient
      // readers keep the decodable ones around the damage, while
      // strictIssues flags the extension for the strict report (issue
      // 5016).
      if (ext.oid !== "2.5.29.37" || !sequenceChildren(der, ext)) {
        continue;
      }
    }
    if (ext.oid === "2.5.29.14") {
      const value = readTLV(der, ext.start, ext.end);
      fields.subjectKeyId = Buffer.from(
        der.subarray(value.contentStart, value.contentEnd),
      ).toString("hex");
    } else if (ext.oid === "2.5.29.35") {
      const seq = readTLV(der, ext.start, ext.end);
      const keyId = readChildren(der, seq).items.find((c) => c.tag === 0x80);
      if (keyId) {
        fields.authorityKeyId = Buffer.from(
          der.subarray(keyId.contentStart, keyId.contentEnd),
        ).toString("hex");
      }
    } else if (ext.oid === "2.5.29.19") {
      const items = readChildren(der, readTLV(der, ext.start, ext.end)).items;
      fields.isCA =
        items[0]?.tag === 0x01 ? der[items[0].contentStart] !== 0 : false;
      const pathLen = items.find((item) => item.tag === 0x02);
      if (pathLen) {
        const value = readInteger(der, pathLen);
        // The reference holds the integer exactly; pathLen is left unset
        // above 2^53-1, the largest integer a Number holds exactly, and a
        // wrong value is worse than none.
        if (value !== undefined && value <= Number.MAX_SAFE_INTEGER) {
          fields.pathLen = Number(value);
        }
      }
    } else if (ext.oid === "2.5.29.17") {
      const names = readChildren(der, readTLV(der, ext.start, ext.end)).items;
      fields.dnsNames = names
        .filter((item) => item.tag === 0x82)
        .map((item) =>
          der.toString("latin1", item.contentStart, item.contentEnd),
        );
    } else if (ext.oid === "2.5.29.15") {
      // KeyUsage (RFC 5280 section 4.2.1.3): a BIT STRING whose named bits
      // are read in RFC order, the names the trustinspector report carries.
      // The leading content octet counts the unused bits of the last byte,
      // so a bit at or past the declared count is padding, not a use.
      const value = readTLV(der, ext.start, ext.end);
      if (value?.tag === 0x03 && value.contentEnd > value.contentStart) {
        const unused = der[value.contentStart];
        const bits = value.contentEnd - value.contentStart - 1;
        if (unused <= 7 && bits > 0) {
          const totalBits = bits * 8 - unused;
          const names = KEY_USAGE_BIT_NAMES.filter(
            (_name, index) =>
              index < totalBits &&
              der[value.contentStart + 1 + (index >> 3)] &
                (0x80 >> (index % 8)),
          );
          if (names.length) {
            fields.keyUsage = names;
          }
        }
      }
    } else if (ext.oid === "2.5.29.37") {
      // ExtendedKeyUsage (RFC 5280 section 4.2.1.12): a SEQUENCE of purpose
      // OIDs, named the way the report names them; unknown purposes keep
      // their dotted OID. A purpose the strict reference cannot decode is
      // dropped the way a child that is not an OID is.
      const items = readChildren(der, readTLV(der, ext.start, ext.end)).items;
      const purposes = items
        .filter((item) => item.tag === 0x06)
        .map((item) => readStrictOID(der, item.contentStart, item.contentEnd))
        .filter(Boolean)
        .map((oid) => EXT_KEY_USAGE_NAMES[oid] || oid);
      if (purposes.length) {
        fields.extKeyUsage = purposes.sort();
      }
    }
  }
  return fields;
}

// The RFC 5280 section 4.2.1.3 KeyUsage bits in bit order, the names and
// order the trustinspector report carries.
const KEY_USAGE_BIT_NAMES = [
  "digitalSignature",
  "contentCommitment",
  "keyEncipherment",
  "dataEncipherment",
  "keyAgreement",
  "keyCertSign",
  "cRLSign",
  "encipherOnly",
  "decipherOnly",
];

// The extended key usage purposes crypto/x509 knows: the OIDs of the
// oidExtKeyUsage* block in Go's crypto/x509/x509.go and the short names the
// report carries, unknown purposes keeping their dotted OID. The fields
// reader and the TRUSTED CERTIFICATE reader share this one table, so both
// readers name one purpose the same way.
export const EXT_KEY_USAGE_NAMES = {
  "2.5.29.37.0": "any",
  "1.3.6.1.5.5.7.3.1": "serverAuth",
  "1.3.6.1.5.5.7.3.2": "clientAuth",
  "1.3.6.1.5.5.7.3.3": "codeSigning",
  "1.3.6.1.5.5.7.3.4": "emailProtection",
  "1.3.6.1.5.5.7.3.5": "ipsecEndSystem",
  "1.3.6.1.5.5.7.3.6": "ipsecTunnel",
  "1.3.6.1.5.5.7.3.7": "ipsecUser",
  "1.3.6.1.5.5.7.3.8": "timeStamping",
  "1.3.6.1.5.5.7.3.9": "ocspSigning",
  "1.3.6.1.4.1.311.10.3.3": "msSGC",
  "2.16.840.1.113730.4.1": "nsSGC",
  "1.3.6.1.4.1.311.2.1.22": "microsoftCommercialCodeSigning",
  "1.3.6.1.4.1.311.61.1.1": "microsoftKernelCodeSigning",
};
