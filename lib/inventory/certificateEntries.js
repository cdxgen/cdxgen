// Certificate entries of the container formats a source scan meets: PEM
// bundles, DER files, PKCS#7 certificate sets, JKS and JCEKS keystores. Every
// certificate entry in a file becomes one entry here, readable or not, so a
// certificate is never dropped because one parser refuses it. An entry is
// `{der, trailing, trustAccepted, trustRejected}` when the structural walk
// reads it and `{unreadableSha256}` when it does not. Private keys are never
// decoded: they are told apart from certificates by the tags of their outer
// elements only. Nothing here throws.

import { createHash } from "node:crypto";

import { EXT_KEY_USAGE_NAMES, walkCertificate } from "./certificateParse.js";
import { oidOf, readChildren, readOID, readTLV } from "./derWalk.js";

const MAX_ENTRIES = 2000;
const MAX_JKS_ENTRIES = 100000;
const MAX_JKS_BYTES = 64 * 1024 * 1024;

// The content-type OIDs of a PKCS#7 SignedData and of the data ContentInfo
// inside a PFX (RFC 5652 section 5.1, RFC 7292 section 4). Exported for the
// head-only container check the content-based key-material sweep uses.
export const OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
export const OID_PKCS7_DATA = "1.2.840.113549.1.7.1";

/**
 * The finite-field Diffie-Hellman key algorithms: dhKeyAgreement of PKCS#3 and
 * dhpublicnumber of X9.42 (RFC 3279 section 2.3.3).
 */
export const DH_KEY_OIDS = new Set([
  "1.2.840.113549.1.3.1",
  "1.2.840.10046.2.1",
]);

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

// Every `-----END <label>-----` marker of a text, as positions grouped by
// label, found in one pass. The label of a marker is what lies between
// `-----END ` and the next `-----`, at most 64 characters, so only a window
// of that size is read after each marker.
function endMarkerIndex(text) {
  const marker = "-----END ";
  const index = new Map();
  let position = text.indexOf(marker);
  while (position >= 0) {
    const labelStart = position + marker.length;
    const window = text.slice(labelStart, labelStart + 70);
    const close = window.indexOf("-----");
    if (close > 0 && close <= 64) {
      const label = window.slice(0, close);
      if (!/[\r\n]/.test(label)) {
        const positions = index.get(label);
        if (positions) {
          positions.push(position);
        } else {
          index.set(label, [position]);
        }
      }
    }
    position = text.indexOf(marker, position + 1);
  }
  return index;
}

/**
 * Find PEM blocks anywhere in a text, the way trustinspector does: a BEGIN
 * marker, the END marker with the same label, and no other BEGIN in
 * between. A BEGIN without its END is skipped and the scan goes on after it.
 * The END markers are indexed once and read with one cursor per label, so
 * the scan is linear in the size of the text however many BEGIN markers it
 * holds.
 *
 * @param {string} text file contents decoded as Latin-1 (one character per
 *   byte, so `raw` hashes to the bytes in the file)
 * @param {number} [limit] attempts and blocks
 * @returns {{label: string, raw: string, body: string}[]} blocks in file
 *   order; `raw` runs from the first `-` of BEGIN through the last `-` of END
 */
export function scanPemBlocks(text, limit = MAX_ENTRIES) {
  const blocks = [];
  const begin = "-----BEGIN ";
  let endIndex;
  const cursors = new Map();
  let offset = 0;
  for (let attempts = 0; attempts < limit && offset < text.length; attempts++) {
    const start = text.indexOf(begin, offset);
    if (start < 0) {
      break;
    }
    const typeStart = start + begin.length;
    offset = typeStart;
    const dashes = text.indexOf("-----", typeStart);
    if (dashes <= typeStart || dashes - typeStart > 64) {
      continue;
    }
    const label = text.slice(typeStart, dashes);
    if (/[\r\n]/.test(label)) {
      continue;
    }
    const bodyStart = dashes + 5;
    endIndex ??= endMarkerIndex(text);
    const positions = endIndex.get(label);
    if (!positions) {
      continue;
    }
    // Positions of one label are sorted and bodyStart only grows, so the
    // cursor only moves forward.
    let cursor = cursors.get(label) || 0;
    while (cursor < positions.length && positions[cursor] < bodyStart) {
      cursor++;
    }
    cursors.set(label, cursor);
    if (cursor >= positions.length) {
      continue;
    }
    const endPosition = positions[cursor];
    const nextBegin = text.indexOf(begin, bodyStart);
    if (nextBegin >= 0 && nextBegin < endPosition) {
      continue;
    }
    const end = endPosition + `-----END ${label}-----`.length;
    blocks.push({
      label,
      raw: text.slice(start, end),
      body: text.slice(bodyStart, endPosition),
    });
    offset = end;
  }
  return blocks;
}

/**
 * Decode a PEM body by the strict rules of RFC 7468: the base64 alphabet
 * only, padded. RFC 1421 header lines (`Name: value`) before the data are
 * skipped, as Go's pem.Decode skips them. Node's own base64 decoder silently
 * drops invalid characters, which would turn a corrupt block into a wrong
 * certificate.
 *
 * @param {string} body text between the BEGIN and END lines
 * @returns {Buffer|undefined} decoded bytes, undefined when the data is not valid base64
 */
export function decodePemBody(body) {
  const lines = body.split(/\r?\n/);
  let first = 0;
  while (first < lines.length && !lines[first].trim()) {
    first++;
  }
  if (lines[first]?.includes(":")) {
    while (first < lines.length && lines[first].trim()) {
      first++;
    }
  }
  const data = lines.slice(first).join("").replace(/[ \t]/g, "");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(data) || data.length % 4 !== 0) {
    return undefined;
  }
  return Buffer.from(data, "base64");
}

// Entry from bytes that should hold one certificate. `unreadableBytes` are
// what an unreadable entry is hashed over: the PEM block text, or the
// entry's own bytes in a binary container.
function entryFromBytes(bytes, unreadableBytes, extra = {}) {
  const walk = bytes ? walkCertificate(bytes) : undefined;
  if (!walk) {
    return { unreadableSha256: sha256(unreadableBytes) };
  }
  return { der: walk.der, trailing: bytes.length > walk.der.length, ...extra };
}

function purposeNames(der, container) {
  const names = [];
  for (const item of readChildren(der, container).items) {
    if (item.tag !== 0x06) {
      continue;
    }
    const oid = readOID(der, item.contentStart, item.contentEnd);
    if (oid) {
      names.push(EXT_KEY_USAGE_NAMES[oid] || oid);
    }
  }
  return names;
}

/**
 * Read the trust and reject lists of the X509_CERT_AUX that follows the
 * certificate in an OpenSSL `TRUSTED CERTIFICATE` block (x509_x509a.c:
 * `trust SEQUENCE OF OID`, `reject [0] SEQUENCE OF OID`). Elements are
 * walked one by one so a field this reader does not need cannot hide the
 * lists.
 *
 * @param {Buffer} aux the bytes after the certificate
 * @returns {{accepted: string[], rejected: string[]}} sorted purpose names
 */
export function parseCertificateAux(aux) {
  const accepted = new Set();
  const rejected = new Set();
  const outer = readTLV(aux, 0, aux.length);
  if (outer?.tag === 0x30) {
    for (const element of readChildren(aux, outer).items) {
      if (element.tag === 0x30) {
        for (const name of purposeNames(aux, element)) {
          accepted.add(name);
        }
      } else if (element.tag === 0xa0) {
        for (const name of purposeNames(aux, element)) {
          rejected.add(name);
        }
      }
    }
  }
  return { accepted: [...accepted].sort(), rejected: [...rejected].sort() };
}

/**
 * Certificate entries of a PKCS#7 SignedData (RFC 5652 section 5.1): every
 * SEQUENCE in the optional `certificates [0]` set.
 *
 * @param {Buffer} bytes DER ContentInfo
 * @returns {object[]|undefined} entries, undefined when the bytes are not a SignedData
 */
export function readPkcs7Entries(bytes) {
  const outer = readTLV(bytes, 0, bytes.length);
  if (outer?.tag !== 0x30) {
    return undefined;
  }
  const info = readChildren(bytes, outer).items;
  if (
    info[0]?.tag !== 0x06 ||
    readOID(bytes, info[0].contentStart, info[0].contentEnd) !==
      OID_SIGNED_DATA ||
    info[1]?.tag !== 0xa0
  ) {
    return undefined;
  }
  const signedData = readChildren(bytes, info[1]).items[0];
  if (signedData?.tag !== 0x30) {
    return undefined;
  }
  const parts = readChildren(bytes, signedData).items;
  const certificates = parts.find(
    (part, index) => index >= 3 && part.tag === 0xa0,
  );
  const entries = [];
  if (!certificates) {
    return entries;
  }
  for (const element of readChildren(bytes, certificates).items) {
    if (entries.length >= MAX_ENTRIES) {
      break;
    }
    if (element.tag !== 0x30) {
      continue;
    }
    const slice = bytes.subarray(element.start, element.next);
    entries.push(entryFromBytes(slice, slice));
  }
  return entries;
}

/**
 * Certificate entries of a PEM text: the blocks labelled `CERTIFICATE`,
 * `X509 CERTIFICATE` and `TRUSTED CERTIFICATE`, and the certificates of
 * `PKCS7` and `CMS` blocks.
 *
 * @param {string} text file contents decoded as Latin-1
 * @returns {object[]} entries in file order
 */
export function pemEntries(text) {
  const entries = [];
  for (const block of scanPemBlocks(text)) {
    if (entries.length >= MAX_ENTRIES) {
      break;
    }
    const raw = Buffer.from(block.raw, "latin1");
    switch (block.label) {
      case "CERTIFICATE":
      case "X509 CERTIFICATE": {
        const decoded = decodePemBody(block.body);
        entries.push(entryFromBytes(decoded, raw));
        break;
      }
      case "TRUSTED CERTIFICATE": {
        const decoded = decodePemBody(block.body);
        const entry = entryFromBytes(decoded, raw);
        if (entry.der) {
          entry.trailing = false;
          const aux = parseCertificateAux(decoded.subarray(entry.der.length));
          entry.trustAccepted = aux.accepted;
          entry.trustRejected = aux.rejected;
        }
        entries.push(entry);
        break;
      }
      case "PKCS7":
      case "CMS": {
        const decoded = decodePemBody(block.body);
        const found = decoded ? readPkcs7Entries(decoded) : undefined;
        if (found) {
          entries.push(...found);
        }
        break;
      }
      default:
    }
  }
  return entries.slice(0, MAX_ENTRIES);
}

// The bytes after the header of the element at the start of `data` when its
// identifier is `id`, without requiring the element to be complete. Same
// reading as the header check of trustinspector's `headerContent`.
function headerContent(data, id) {
  if (data.length < 2 || data[0] !== id) {
    return undefined;
  }
  const first = data[1];
  if (first < 0x80) {
    return data.subarray(2);
  }
  if (first === 0x80) {
    return data.subarray(2);
  }
  const count = first & 0x7f;
  if (first === 0xff || count > 4 || 2 + count > data.length) {
    return undefined;
  }
  return data.subarray(2 + count);
}

// The header of the element at `offset`, read without requiring the element
// to end inside `data`. `next` is where the element ends, which may lie past
// the end of `data`; it is undefined for an indefinite length whose end is
// not in `data`.
function peekElement(data, offset) {
  if (offset === undefined || offset + 2 > data.length) {
    return undefined;
  }
  const tag = data[offset];
  const first = data[offset + 1];
  if (first === 0x80) {
    return {
      tag,
      contentStart: offset + 2,
      next: readTLV(data, offset, data.length)?.next,
    };
  }
  if (first < 0x80) {
    return { tag, contentStart: offset + 2, next: offset + 2 + first };
  }
  const count = first & 0x7f;
  if (count > 4 || offset + 2 + count > data.length) {
    return undefined;
  }
  let length = 0;
  for (let i = 0; i < count; i++) {
    length = length * 256 + data[offset + 2 + i];
  }
  const contentStart = offset + 2 + count;
  return { tag, contentStart, next: contentStart + length };
}

const isTimeTag = (tag) => tag === 0x17 || tag === 0x18;

// The element at `offset` when it is an AlgorithmIdentifier.
function peekAlgorithm(data, offset) {
  const algorithm = peekElement(data, offset);
  return algorithm?.tag === 0x30 && data[algorithm.contentStart] === 0x06
    ? algorithm
    : undefined;
}

// Whether bytes begin like a CertificateList (RFC 5280 section 5.1):
// SEQUENCE { SEQUENCE { version INTEGER OPTIONAL, signature
// AlgorithmIdentifier, issuer Name, thisUpdate Time. With a version it
// starts like a version 1 certificate, and the Time that follows the issuer,
// where a certificate has the validity SEQUENCE, tells the two apart.
function looksLikeRevocationList(data) {
  const outer = peekElement(data, 0);
  if (outer?.tag !== 0x30) {
    return false;
  }
  const tbs = peekElement(data, outer.contentStart);
  if (tbs?.tag !== 0x30) {
    return false;
  }
  let offset = tbs.contentStart;
  const version = peekElement(data, offset);
  if (version?.tag === 0x02) {
    if (version.next !== version.contentStart + 1) {
      return false;
    }
    offset = version.next;
  }
  const issuer = peekElement(data, peekAlgorithm(data, offset)?.next);
  return issuer?.tag === 0x30 && isTimeTag(data[issuer.next]);
}

/**
 * Whether the first bytes of a file are those of a DER or BER certificate:
 * SEQUENCE { SEQUENCE { [0] version OPTIONAL, serial INTEGER, signature
 * AlgorithmIdentifier, issuer Name, validity SEQUENCE { Time. The head may
 * end before the certificate does. An issuer that runs past the head is
 * accepted when it starts like a name.
 *
 * @param {Buffer} head first bytes of a file
 * @returns {boolean} true when the head is that of a certificate
 */
export function looksLikeCertificateHead(head) {
  const outer = peekElement(head, 0);
  if (outer?.tag !== 0x30) {
    return false;
  }
  const tbs = peekElement(head, outer.contentStart);
  if (tbs?.tag !== 0x30 || tbs.next > outer.next) {
    return false;
  }
  let serial = peekElement(head, tbs.contentStart);
  if (serial?.tag === 0xa0) {
    if (head[serial.contentStart] !== 0x02) {
      return false;
    }
    serial = peekElement(head, serial.next);
  }
  if (serial?.tag !== 0x02 || !(serial.next > serial.contentStart)) {
    return false;
  }
  const issuer = peekElement(head, peekAlgorithm(head, serial.next)?.next);
  if (issuer?.tag !== 0x30) {
    return false;
  }
  if (issuer.next !== undefined && issuer.next < head.length) {
    const validity = peekElement(head, issuer.next);
    return validity?.tag === 0x30 && isTimeTag(head[validity.contentStart]);
  }
  const name = peekElement(head, issuer.contentStart);
  if (name?.tag !== 0x31) {
    return false;
  }
  const attribute = peekElement(head, name.contentStart);
  return attribute?.tag === 0x30 && head[attribute.contentStart] === 0x06;
}

/**
 * Whether bytes begin like a Certificate: SEQUENCE { SEQUENCE { [0] version
 * or INTEGER serial, SEQUENCE { OID ... That tells a damaged certificate
 * from a private key, a CSR, a certificate revocation list or any other
 * SEQUENCE, and it reads element headers only, so a private key body is never
 * decoded.
 *
 * @param {Buffer} data bytes at the start of a DER element
 * @returns {boolean} true when the prefix is shaped like a certificate
 */
export function looksLikeCertificatePrefix(data) {
  const content = headerContent(data, 0x30);
  if (!content || looksLikeRevocationList(data)) {
    return false;
  }
  let tbs = headerContent(content, 0x30);
  if (!tbs) {
    return false;
  }
  if (tbs.length > 0 && tbs[0] === 0xa0) {
    const version = readTLV(tbs, 0, tbs.length);
    if (!version) {
      return false;
    }
    tbs = tbs.subarray(version.next);
  }
  if (tbs.length < 2 || tbs[0] !== 0x02) {
    return false;
  }
  const serial = readTLV(tbs, 0, tbs.length);
  if (!serial || serial.contentEnd === serial.contentStart) {
    return false;
  }
  const algorithm = headerContent(tbs.subarray(serial.next), 0x30);
  return !!algorithm && algorithm.length > 0 && algorithm[0] === 0x06;
}

/**
 * Certificate entries of a DER file: every top-level element that is shaped
 * like a certificate, walked on its own so one bad element does not hide the
 * others. A certificate revocation list is passed over. The walk stops at
 * the first other element that is not shaped like a certificate (a private
 * key, a CSR, a trailing newline or padding), so what follows is neither read
 * nor hashed. An element that is cut short but
 * begins like a certificate is one unreadable entry.
 *
 * @param {Buffer} bytes file contents
 * @returns {object[]|undefined} entries, undefined when the first element is
 *   not a certificate
 */
export function derEntries(bytes) {
  const entries = [];
  let offset = 0;
  while (offset + 2 <= bytes.length && entries.length < MAX_ENTRIES) {
    if (bytes[offset] !== 0x30) {
      break;
    }
    const tlv = readTLV(bytes, offset, bytes.length);
    if (looksLikeRevocationList(bytes.subarray(offset))) {
      if (!tlv) {
        break;
      }
      offset = tlv.next;
      continue;
    }
    if (!tlv) {
      const rest = bytes.subarray(offset);
      if (looksLikeCertificatePrefix(rest)) {
        entries.push({ unreadableSha256: sha256(rest), trailing: false });
      }
      break;
    }
    const slice = bytes.subarray(offset, tlv.next);
    const entry = entryFromBytes(slice, slice);
    if (!entry.der && !looksLikeCertificatePrefix(slice)) {
      break;
    }
    entry.trailing = false;
    entries.push(entry);
    offset = tlv.next;
  }
  return entries.length ? entries : undefined;
}

/**
 * Name the kind of a DER container from its outer element only: `PKCS7` for
 * a SignedData ContentInfo, `PKCS12` for a PFX.
 *
 * @param {Buffer} der file contents
 * @returns {string|undefined} container format
 */
export function sniffDerContainer(der) {
  const outer = readTLV(der, 0, der.length);
  if (outer?.tag !== 0x30) {
    return undefined;
  }
  const items = readChildren(der, outer).items;
  if (items[0]?.tag === 0x06) {
    const oid = readOID(der, items[0].contentStart, items[0].contentEnd);
    return oid === OID_SIGNED_DATA ? "PKCS7" : undefined;
  }
  // PFX ::= SEQUENCE { version INTEGER, authSafe ContentInfo, macData }
  // (RFC 7292 section 4): the data OID sits inside the second element.
  if (items[0]?.tag === 0x02 && items[1]?.tag === 0x30) {
    const type = readChildren(der, items[1]).items[0];
    if (
      type?.tag === 0x06 &&
      readOID(der, type.contentStart, type.contentEnd) === OID_PKCS7_DATA
    ) {
      return "PKCS12";
    }
  }
  return undefined;
}

/**
 * Whether the element tags are those of a PKCS#1 RSAPrivateKey (RFC 8017
 * appendix A.1.2): nine INTEGERs, and after them the SEQUENCE of further
 * primes when the key has more than two.
 *
 * @param {number[]} tags tags of the elements inside the outer SEQUENCE
 * @returns {boolean} true for an RSA private key
 */
export function isRsaPrivateKeyTags(tags) {
  const integers =
    tags.length === 10 && tags[9] === 0x30 ? tags.slice(0, 9) : tags;
  return integers.length >= 9 && integers.every((tag) => tag === 0x02);
}

/**
 * Name a DER private key from the tags of its outer elements, never from
 * its contents: PKCS#1 RSAPrivateKey (nine INTEGERs), the DSA variant (six
 * INTEGERs, the same OpenSSL traditional shape), SEC 1 ECPrivateKey
 * (INTEGER, OCTET STRING), PKCS#8 (INTEGER, SEQUENCE, OCTET STRING) and
 * EncryptedPrivateKeyInfo (SEQUENCE, OCTET STRING). The names are the one
 * format vocabulary of the private-key producers: a format,
 * never an algorithm, so a DER PKCS#8 key is never called RSA.
 *
 * @param {Buffer} der file contents
 * @returns {string|undefined} `PKCS1`, `SEC1`, `PKCS8`, `ENCRYPTED-PKCS8`
 */
export function derPrivateKeyFormat(der) {
  const outer = readTLV(der, 0, der.length);
  if (outer?.tag !== 0x30) {
    return undefined;
  }
  const tags = readChildren(der, outer).items.map((item) => item.tag);
  if (isRsaPrivateKeyTags(tags)) {
    return "PKCS1";
  }
  if (tags.length === 6 && tags.every((tag) => tag === 0x02)) {
    return "PKCS1";
  }
  if (tags[0] === 0x02 && tags[1] === 0x04) {
    return "SEC1";
  }
  if (tags[0] === 0x02 && tags[1] === 0x30 && tags[2] === 0x04) {
    return "PKCS8";
  }
  if (tags.length === 2 && tags[0] === 0x30 && tags[1] === 0x04) {
    return "ENCRYPTED-PKCS8";
  }
  return undefined;
}

// The bit length of a modulus or prime, counted from its highest set bit: an
// RSA modulus may be a bit or two shorter than its octets (RSA-2047), and
// zero octets in front of it add nothing. The public key of the same key is
// measured the same way, so both name one size.
function integerBits(der, item) {
  if (item?.tag !== 0x02) {
    return undefined;
  }
  let start = item.contentStart;
  while (start < item.contentEnd && der[start] === 0) {
    start++;
  }
  return start < item.contentEnd
    ? (item.contentEnd - start - 1) * 8 + (32 - Math.clz32(der[start]))
    : undefined;
}

// The field size of explicit EC parameters (X9.62 ECParameters: version,
// fieldID, curve, base, order): the bits of the prime, or the degree m of a
// binary field. A key that spells its curve out names no curve, so this is
// the only size it states.
function explicitFieldBits(der, parameters) {
  if (parameters?.tag !== 0x30) {
    return undefined;
  }
  const fieldId = readChildren(der, parameters).items[1];
  if (fieldId?.tag !== 0x30) {
    return undefined;
  }
  const [type, value] = readChildren(der, fieldId).items;
  const oid = oidOf(der, type);
  if (oid === "1.2.840.10045.1.1") {
    return integerBits(der, value);
  }
  if (oid === "1.2.840.10045.1.2" && value?.tag === 0x30) {
    const degree = readChildren(der, value).items[0];
    const octets = degree ? degree.contentEnd - degree.contentStart : 0;
    return degree?.tag === 0x02 && octets > 0 && octets <= 3
      ? der.readUIntBE(degree.contentStart, octets) || undefined
      : undefined;
  }
  return undefined;
}

const curveOidOfItem = (der, item) =>
  item?.tag === 0x06
    ? readOID(der, item.contentStart, item.contentEnd)
    : undefined;

// The curve an EcpkParameters element states: the OID of a named curve, or the
// field size of explicit parameters.
const curveFacts = (der, parameters) => ({
  curveOid: curveOidOfItem(der, parameters),
  keyBits: explicitFieldBits(der, parameters),
});

/**
 * The algorithm facts a DER private key names, read without decoding the
 * key: the AlgorithmIdentifier of a PKCS#8 PrivateKeyInfo (RFC 5208, in
 * the one-shot form RFC 5958 gives), the
 * [0] parameters of an RFC 5915 SEC1 EC key, or the shape of a PKCS#1 RSA
 * (RFC 8017) or DSA key. An encrypted container (RFC 5958
 * EncryptedPrivateKeyInfo) names the encryption of the file, not the key,
 * and is not walked here. No key value is ever read.
 *
 * @param {Buffer} der decoded key bytes
 * @returns {{keyAlgorithmOid: string, curveOid?: string, keyBits?: number}|undefined}
 *   undefined when the shape is none of the reader's
 */
export function derPrivateKeyAlgorithm(der) {
  const outer = readTLV(der, 0, der.length);
  if (outer?.tag !== 0x30) {
    return undefined;
  }
  const children = readChildren(der, outer).items;
  const tags = children.map((item) => item.tag);
  // PKCS#1 RSA: SEQ { version, modulus, publicExponent, ... }.
  if (isRsaPrivateKeyTags(tags)) {
    return {
      keyAlgorithmOid: "1.2.840.113549.1.1.1",
      keyBits: integerBits(der, children[1]),
    };
  }
  // PKCS#1 DSA: SEQ { version, p, q, g, y, x }.
  if (tags.length === 6 && tags.every((tag) => tag === 0x02)) {
    return {
      keyAlgorithmOid: "1.2.840.10040.4.1",
      keyBits: integerBits(der, children[1]),
    };
  }
  // RFC 5915 SEC1 EC: SEQ { version, privateKey OCTET, [0] parameters,
  // [1] publicKey }. The context tag wraps the parameters; a key without them
  // stays a curve-less EC key.
  if (tags[0] === 0x02 && tags[1] === 0x04) {
    const wrapper = children[2];
    return {
      keyAlgorithmOid: "1.2.840.10045.2.1",
      ...curveFacts(
        der,
        wrapper?.tag === 0xa0
          ? readTLV(der, wrapper.contentStart, wrapper.contentEnd)
          : undefined,
      ),
    };
  }
  // PKCS#8 (RFC 5958 one-shot): SEQ { version INTEGER, algorithm
  // AlgorithmIdentifier, privateKey OCTET }.
  if (tags[0] === 0x02 && tags[1] === 0x30 && tags[2] === 0x04) {
    const algorithmChildren = readChildren(der, children[1]).items;
    const oid = curveOidOfItem(der, algorithmChildren[0]);
    if (!oid) {
      return undefined;
    }
    if (oid === "1.2.840.10045.2.1") {
      // RFC 5480: the parameters of an id-ecPublicKey name the curve.
      return { keyAlgorithmOid: oid, ...curveFacts(der, algorithmChildren[1]) };
    }
    if (oid === "1.2.840.113549.1.1.1" || oid === "1.2.840.113549.1.1.10") {
      // RSAPrivateKey inside the OCTET: version, modulus.
      const octet = children[2];
      const inner = readTLV(der, octet.contentStart, octet.contentEnd);
      const innerChildren =
        inner?.tag === 0x30 ? readChildren(der, inner).items : [];
      return {
        keyAlgorithmOid: oid,
        keyBits: integerBits(der, innerChildren[1]),
      };
    }
    if (oid === "1.2.840.10040.4.1" || DH_KEY_OIDS.has(oid)) {
      // The AlgorithmIdentifier states the domain parameters, and the prime p
      // comes first in each: DSA (p, q, g), PKCS#3 (p, g) and X9.42 (p, g, q).
      const params = algorithmChildren[1];
      const paramChildren =
        params?.tag === 0x30 ? readChildren(der, params).items : [];
      return {
        keyAlgorithmOid: oid,
        keyBits: integerBits(der, paramChildren[0]),
      };
    }
    // Ed25519, Ed448, X25519, X448 and every other OID: the identifier
    // alone names the key.
    return { keyAlgorithmOid: oid };
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// JKS and JCEKS
// ---------------------------------------------------------------------------

// Framing from OpenJDK: JavaKeyStore.engineLoad (magic 0xfeedfeed) and
// JceKeyStore.engineLoad (magic 0xcececece); tags 1 private key, 2 trusted
// certificate, 3 secret key (JCEKS only).
const JAVA_KEYSTORE_MAGICS = [
  { magic: 0xfeedfeed, format: "JKS" },
  { magic: 0xcececece, format: "JCEKS" },
];

/**
 * Name the Java keystore format a file starts like. The first two octets
 * name the format; `complete` is true when all four octets of the magic are
 * present, which is what a reader needs to frame the store, while a head
 * that stops after two octets still names the format.
 *
 * @param {Buffer} bytes first bytes of a file
 * @returns {{format: string, complete: boolean}|undefined} the format, or
 *   undefined when no keystore magic starts the bytes
 */
export function javaKeystoreMagic(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 2) {
    return undefined;
  }
  const first = bytes.readUInt16BE(0);
  for (const { magic, format } of JAVA_KEYSTORE_MAGICS) {
    if (first === magic >>> 16) {
      return {
        format,
        complete: bytes.length >= 4 && bytes.readUInt32BE(0) === magic,
      };
    }
  }
  return undefined;
}

class JavaReader {
  constructor(bytes, offset) {
    this.bytes = bytes;
    this.offset = offset;
    this.failed = false;
  }

  take(count) {
    if (this.failed || count > this.bytes.length - this.offset) {
      this.failed = true;
      return undefined;
    }
    const value = this.bytes.subarray(this.offset, this.offset + count);
    this.offset += count;
    return value;
  }

  uint16() {
    return this.take(2)?.readUInt16BE(0) ?? 0;
  }

  uint32() {
    return this.take(4)?.readUInt32BE(0) ?? 0;
  }

  // The length-prefixed UTF string of an alias. The alias of an entry is
  // stored in the clear; it names the entry and never protects it.
  readUtf() {
    const value = this.take(this.uint16());
    return value ? value.toString("utf-8") : undefined;
  }

  skipUtf() {
    this.take(this.uint16());
  }

  // A length-prefixed field is skipped by its length; its bytes are never
  // looked at (private keys).
  skipBytes() {
    const length = this.uint32();
    if (!this.failed && length > MAX_JKS_BYTES) {
      this.failed = true;
      return;
    }
    this.take(length);
  }

  certificate(version) {
    if (version === 2) {
      this.skipUtf();
    }
    const length = this.uint32();
    if (this.failed || length === 0 || length > MAX_JKS_BYTES) {
      this.failed = true;
      return undefined;
    }
    return this.take(length);
  }
}

/**
 * List the certificates of a JKS or JCEKS keystore: trusted-certificate
 * entries and the certificate chain of every private-key entry. Each
 * private-key entry is paired with its certificate through the alias both
 * carry (the alias is stored in the clear); the encrypted key bytes are
 * skipped by length and never read. The integrity digest is not read.
 *
 * @param {Buffer} bytes file contents
 * @returns {{format: string, entries: object[], privateKeyEntries: number, secretKeyEntries: number, keyPairings: object[], complete: boolean}|undefined}
 *   undefined when the bytes carry neither magic; `complete` is false when
 *   the walk stopped early (truncation, a JCEKS secret-key entry) or an entry
 *   is unreadable; `keyPairings` pairs a private-key entry's alias with the
 *   SHA-256 of the first certificate of its chain, when a chain was read
 */
export function readJavaKeystore(bytes) {
  if (bytes.length < 4) {
    return undefined;
  }
  const magic = javaKeystoreMagic(bytes);
  if (!magic?.complete) {
    return undefined;
  }
  const { format } = magic;
  const result = {
    format,
    entries: [],
    privateKeyEntries: 0,
    secretKeyEntries: 0,
    keyPairings: [],
    complete: false,
  };
  const reader = new JavaReader(bytes, 4);
  const version = reader.uint32();
  const count = reader.uint32();
  if (
    reader.failed ||
    (version !== 1 && version !== 2) ||
    count > MAX_JKS_ENTRIES
  ) {
    return result;
  }
  const add = (slice) => {
    if (slice && result.entries.length < MAX_ENTRIES) {
      result.entries.push(entryFromBytes(slice, slice));
    }
  };
  for (let i = 0; i < count; i++) {
    const tag = reader.uint32();
    if (tag === 2) {
      reader.skipUtf();
      reader.take(8);
      const slice = reader.certificate(version);
      if (reader.failed) {
        return result;
      }
      add(slice);
    } else if (tag === 1) {
      const alias = reader.readUtf();
      reader.take(8);
      reader.skipBytes();
      const chain = reader.uint32();
      if (reader.failed || chain > MAX_JKS_ENTRIES) {
        return result;
      }
      result.privateKeyEntries++;
      let firstCertificate;
      for (let j = 0; j < chain && !reader.failed; j++) {
        const slice = reader.certificate(version);
        add(slice);
        firstCertificate ??= slice;
      }
      result.keyPairings.push({
        ...(alias ? { alias } : {}),
        ...(firstCertificate?.length
          ? { certSha256: sha256(firstCertificate) }
          : {}),
      });
    } else {
      // A JCEKS secret key is a Java-serialized SealedObject with no length
      // prefix, so nothing after it can be framed.
      result.secretKeyEntries++;
      return result;
    }
    if (reader.failed) {
      return result;
    }
  }
  result.complete = result.entries.every((entry) => entry.der);
  return result;
}
