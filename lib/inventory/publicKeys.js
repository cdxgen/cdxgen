// Standalone public key files, read by content. A file holds one or more
// keys in one of these encodings, and every key is turned into the
// SubjectPublicKeyInfo (RFC 5280 section 4.1.2.7) the key would have inside a
// certificate, so the same key found in a certificate and in a key file is one
// component:
//
// - PEM `PUBLIC KEY` (SPKI, RFC 7468 section 13) and DER SPKI;
// - PEM `RSA PUBLIC KEY` and DER `RSAPublicKey` (PKCS #1, RFC 8017
//   appendix A.1.1);
// - OpenSSH public keys, one per line as in `.pub` and `authorized_keys`
//   files (RFC 4253 section 6.6, RFC 5656, RFC 8709, OpenSSH PROTOCOL.u2f),
//   with the options an `authorized_keys` line may carry before the key type;
// - RFC 4716 `---- BEGIN SSH2 PUBLIC KEY ----` blocks.
//
// The ML-DSA key types of draft-sfluhrer-ssh-mldsa have an SPKI form. OpenSSH
// security keys (`sk-*`) and the ssh-mldsa44-ed25519 composite have none, so
// they carry the SHA-256 of the key blob instead.
//
// known_hosts lines (sshd(8), SSH_KNOWN_HOSTS FILE FORMAT) are read the same
// way. Their host names, addresses and hashed host fields are skipped like the
// options and comments of authorized_keys, and are never read into a result;
// only the `@cert-authority` and `@revoked` markers are kept. Everything is
// bounded and nothing here throws.

import { createHash } from "node:crypto";

import { decodePemBody, scanPemBlocks } from "./certificateEntries.js";
import { oidOf, readChildren, readTLV } from "./derWalk.js";

const MAX_KEYS_PER_FILE = 1000;
const MAX_LINE_BYTES = 32 * 1024;
const MAX_BLOB_BYTES = 16 * 1024;
const MAX_LINES = 20000;
const MAX_SPKI_BYTES = 64 * 1024;
// An RFC 4716 block holds headers and a base64 body of at most
// MAX_BLOB_BYTES * 4/3 characters plus line breaks; anything larger is not
// read.
const MAX_SSH2_BLOCK_CHARS = 32 * 1024;
const INVALID_PUBLIC_KEY = "invalid-public-key";

const OID_RSA = "1.2.840.113549.1.1.1";
const OID_RSA_PSS = "1.2.840.113549.1.1.10";
const OID_DSA = "1.2.840.10040.4.1";
const OID_EC = "1.2.840.10045.2.1";
const OID_ED25519 = "1.3.101.112";
// Public key length of each standalone ML-DSA type (FIPS 204 table 2).
const OPENSSH_MLDSA = new Map([
  ["ssh-mldsa-44", ["2.16.840.1.101.3.4.3.17", 1312]],
  ["ssh-mldsa-65", ["2.16.840.1.101.3.4.3.18", 1952]],
  ["ssh-mldsa-87", ["2.16.840.1.101.3.4.3.19", 2592]],
]);
// draft-ietf-sshm-composite-sigs: the ML-DSA-44 key followed by the Ed25519
// key. The draft maps COMPSIG-MLDSA44-Ed25519-SHA512 of the LAMPS composite
// signatures to SSH, so the key is named by that algorithm's OID.
const OPENSSH_COMPOSITE = new Map([
  [
    "ssh-mldsa44-ed25519",
    { algorithmOid: "1.3.6.1.5.5.7.6.39", bytes: 1312 + 32 },
  ],
]);

const KNOWN_HOSTS_MARKERS = new Map([
  ["@cert-authority", "cert-authority"],
  ["@revoked", "revoked"],
]);

const KNOWN_HOSTS_FILE_NAMES = new Set([
  "known_hosts",
  "known_hosts2",
  "ssh_known_hosts",
  "ssh_known_hosts2",
]);

/**
 * Whether a file name is one ssh records trusted host keys in.
 *
 * @param {string} base file name without directories
 * @returns {boolean}
 */
export function isKnownHostsFileName(base) {
  return KNOWN_HOSTS_FILE_NAMES.has(base);
}

const OPENSSH_CURVES = {
  nistp256: ["1.2.840.10045.3.1.7", 256],
  nistp384: ["1.3.132.0.34", 384],
  nistp521: ["1.3.132.0.35", 521],
};

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

// ---------------------------------------------------------------------------
// DER building
// ---------------------------------------------------------------------------

function derLength(length) {
  if (length < 0x80) {
    return Buffer.from([length]);
  }
  const bytes = [];
  for (let value = length; value > 0; value = Math.floor(value / 256)) {
    bytes.unshift(value % 256);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derElement(tag, content) {
  return Buffer.concat([
    Buffer.from([tag]),
    derLength(content.length),
    content,
  ]);
}

// An INTEGER holding the two's complement bytes given, reduced to the
// shortest form (X.690 8.3.2): a redundant leading 0x00 or 0xff is removed.
function derInteger(bytes) {
  let start = 0;
  while (
    bytes.length - start > 1 &&
    ((bytes[start] === 0 && !(bytes[start + 1] & 0x80)) ||
      (bytes[start] === 0xff && bytes[start + 1] & 0x80))
  ) {
    start++;
  }
  return derElement(
    0x02,
    bytes.length === 0 ? Buffer.from([0]) : bytes.subarray(start),
  );
}

// Whether the two's complement bytes are the shortest form, as an INTEGER
// (X.690 8.3.2; a single 0x00 is zero) or, with `mpint`, as an SSH mpint
// (RFC 4251 section 5: zero is the empty string and unnecessary leading
// bytes of 0x00 or 0xff are not allowed).
function isMinimalNumber(bytes, mpint = false) {
  if (bytes.length === 0) {
    return mpint;
  }
  if (bytes.length === 1) {
    return !(mpint && bytes[0] === 0);
  }
  return !(
    (bytes[0] === 0 && !(bytes[1] & 0x80)) ||
    (bytes[0] === 0xff && bytes[1] & 0x80)
  );
}

// OBJECT IDENTIFIER content for a dotted OID made of small arcs.
function derOid(dotted) {
  const arcs = dotted.split(".").map(Number);
  const content = [arcs[0] * 40 + arcs[1]];
  for (const arc of arcs.slice(2)) {
    const groups = [arc & 0x7f];
    for (let rest = arc >> 7; rest > 0; rest >>= 7) {
      groups.unshift((rest & 0x7f) | 0x80);
    }
    content.push(...groups);
  }
  return derElement(0x06, Buffer.from(content));
}

function derSequence(...parts) {
  return derElement(0x30, Buffer.concat(parts));
}

function bitString(bytes) {
  return derElement(0x03, Buffer.concat([Buffer.from([0]), bytes]));
}

const NULL = Buffer.from([0x05, 0x00]);

/**
 * The SubjectPublicKeyInfo of an RSA key given as unsigned or two's
 * complement big-endian numbers: rsaEncryption with a NULL parameter, as
 * RFC 8017 appendix A.1 writes it.
 *
 * @param {Buffer} modulus modulus bytes
 * @param {Buffer} exponent public exponent bytes
 * @returns {Buffer} SPKI DER
 */
function rsaSpki(modulus, exponent) {
  return derSequence(
    derSequence(derOid(OID_RSA), NULL),
    bitString(derSequence(derInteger(modulus), derInteger(exponent))),
  );
}

// ---------------------------------------------------------------------------
// SPKI and PKCS #1 detection
// ---------------------------------------------------------------------------

// The bytes are one SubjectPublicKeyInfo and nothing else.
function isSpki(der) {
  if (der.length > MAX_SPKI_BYTES) {
    return false;
  }
  const outer = readTLV(der, 0, der.length);
  if (outer?.tag !== 0x30 || outer.next !== der.length) {
    return false;
  }
  const parts = readChildren(der, outer);
  if (!parts.ok || parts.items.length !== 2) {
    return false;
  }
  const [algorithm, key] = parts.items;
  return (
    algorithm.tag === 0x30 &&
    key.tag === 0x03 &&
    oidOf(der, algorithm) !== undefined
  );
}

// RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER } and
// nothing else. `strict` is for a file with no PEM label to say what it is:
// the modulus must then look like one (odd, at least 512 bits) so that a pair
// of INTEGERs such as a DSA or ECDSA signature is not read as a key.
function pkcs1Numbers(der, strict) {
  const outer = readTLV(der, 0, der.length);
  if (
    outer?.tag !== 0x30 ||
    outer.next !== der.length ||
    der.length > MAX_SPKI_BYTES
  ) {
    return undefined;
  }
  const parts = readChildren(der, outer);
  if (
    !parts.ok ||
    parts.items.length !== 2 ||
    parts.items.some((item) => item.tag !== 0x02)
  ) {
    return undefined;
  }
  const [modulus, exponent] = parts.items.map((item) =>
    der.subarray(item.contentStart, item.contentEnd),
  );
  if (!modulus.length || !exponent.length) {
    return undefined;
  }
  if (strict) {
    const significant = modulus[0] === 0 ? modulus.length - 1 : modulus.length;
    if (
      significant < 64 ||
      !(modulus[modulus.length - 1] & 1) ||
      exponent.length > modulus.length ||
      !isOddAtLeastThree(exponent)
    ) {
      return undefined;
    }
  }
  // The key is rebuilt as an SPKI with minimal INTEGERs, which would hide a
  // defect of the numbers as written; it is reported with the code a
  // strict parser's refusal gets in a certificate.
  const defective =
    outer.ber ||
    parts.items.some((item) => item.ber) ||
    !isMinimalNumber(modulus) ||
    !isMinimalNumber(exponent);
  return {
    modulus,
    exponent,
    issue: defective ? INVALID_PUBLIC_KEY : undefined,
  };
}

// A public exponent of 3 or more that is odd, from its two's complement
// bytes. A DH generator of 2 (or any even value) is not an RSA exponent.
function isOddAtLeastThree(bytes) {
  const last = bytes[bytes.length - 1];
  if (!(last & 1) || bytes[0] & 0x80) {
    return false;
  }
  // Odd and positive: the value is 1 only when every other byte is zero.
  return last !== 1 || bytes.subarray(0, -1).some((byte) => byte !== 0);
}

// ---------------------------------------------------------------------------
// SSH wire format
// ---------------------------------------------------------------------------

// RFC 4251 section 5: uint32 length-prefixed strings.
class BlobReader {
  constructor(bytes) {
    this.bytes = bytes;
    this.offset = 0;
  }

  string() {
    if (this.offset + 4 > this.bytes.length) {
      return undefined;
    }
    const length = this.bytes.readUInt32BE(this.offset);
    const start = this.offset + 4;
    if (length > this.bytes.length - start) {
      return undefined;
    }
    this.offset = start + length;
    return this.bytes.subarray(start, start + length);
  }

  get done() {
    return this.offset === this.bytes.length;
  }
}

// Decode one SSH public key blob. Returns an entry or undefined.
function entryFromSshBlob(blob, format) {
  if (blob.length === 0 || blob.length > MAX_BLOB_BYTES) {
    return undefined;
  }
  const reader = new BlobReader(blob);
  const typeBytes = reader.string();
  if (!typeBytes) {
    return undefined;
  }
  const type = typeBytes.toString("latin1");
  let spki;
  let securityKey;
  let composite;
  let issue;
  if (type === "ssh-rsa") {
    const e = reader.string();
    const n = reader.string();
    if (!e || !n) {
      return undefined;
    }
    spki = rsaSpki(n, e);
    if (!isMinimalNumber(n, true) || !isMinimalNumber(e, true)) {
      issue = INVALID_PUBLIC_KEY;
    }
  } else if (type === "ssh-dss") {
    const parts = [
      reader.string(),
      reader.string(),
      reader.string(),
      reader.string(),
    ];
    if (parts.includes(undefined)) {
      return undefined;
    }
    const [p, q, g, y] = parts;
    if (parts.some((part) => !isMinimalNumber(part, true))) {
      issue = INVALID_PUBLIC_KEY;
    }
    spki = derSequence(
      derSequence(
        derOid(OID_DSA),
        derSequence(derInteger(p), derInteger(q), derInteger(g)),
      ),
      bitString(derInteger(y)),
    );
  } else if (type.startsWith("ecdsa-sha2-")) {
    const curveName = reader.string()?.toString("latin1");
    const point = reader.string();
    const curve = OPENSSH_CURVES[curveName];
    if (!curve || type !== `ecdsa-sha2-${curveName}` || !point?.length) {
      return undefined;
    }
    spki = derSequence(
      derSequence(derOid(OID_EC), derOid(curve[0])),
      bitString(point),
    );
  } else if (type === "ssh-ed25519") {
    const key = reader.string();
    if (!key) {
      return undefined;
    }
    spki = derSequence(derSequence(derOid(OID_ED25519)), bitString(key));
  } else if (type === "sk-ssh-ed25519@openssh.com") {
    const key = reader.string();
    const application = reader.string();
    if (key?.length !== 32 || !application) {
      return undefined;
    }
    securityKey = { name: "sk-ssh-ed25519", bits: 256 };
  } else if (type === "sk-ecdsa-sha2-nistp256@openssh.com") {
    const curveName = reader.string()?.toString("latin1");
    const point = reader.string();
    const application = reader.string();
    if (curveName !== "nistp256" || !point?.length || !application) {
      return undefined;
    }
    securityKey = { name: "sk-ecdsa-P256", bits: 256 };
  } else if (OPENSSH_MLDSA.has(type)) {
    const [oid, length] = OPENSSH_MLDSA.get(type);
    const key = reader.string();
    if (key?.length !== length) {
      return undefined;
    }
    spki = derSequence(derSequence(derOid(oid)), bitString(key));
  } else if (OPENSSH_COMPOSITE.has(type)) {
    const { algorithmOid, bytes } = OPENSSH_COMPOSITE.get(type);
    if (reader.string()?.length !== bytes) {
      return undefined;
    }
    composite = { name: type, algorithmOid };
  } else {
    return undefined;
  }
  if (!reader.done) {
    return undefined;
  }
  if (securityKey) {
    return { format, securityKey, blobSha256: sha256(blob) };
  }
  if (composite) {
    return { format, composite, blobSha256: sha256(blob) };
  }
  return { format, spkiDer: spki, issue };
}

const elementBytes = (der, item) => der.subarray(item.start, item.next);

const allIntegers = (items) => items.every((item) => item.tag === 0x02);

// The content of the BIT STRING an explicit [1] publicKey field wraps.
function wrappedBitString(der, item) {
  const inner = readTLV(der, item.contentStart, item.contentEnd);
  return inner?.tag === 0x03
    ? der.subarray(inner.contentStart, inner.contentEnd)
    : undefined;
}

// ECPrivateKey (RFC 5915). The curve is the one a PKCS#8 wrapper states, or
// the [0] field of the key; a point without a curve names no key.
function ecPublicPart(der, items, statedCurve) {
  let curve = statedCurve;
  let point;
  for (const item of items.slice(2)) {
    if (item.tag === 0xa0 && !curve) {
      const choice = readTLV(der, item.contentStart, item.contentEnd);
      curve = choice && elementBytes(der, choice);
    } else if (item.tag === 0xa1) {
      point = wrappedBitString(der, item);
    }
  }
  return curve && point
    ? { algorithm: derSequence(derOid(OID_EC), curve), publicBits: point }
    : undefined;
}

// PrivateKeyInfo (RFC 5208) and OneAsymmetricKey (RFC 5958). The privateKey
// OCTET STRING is opened for RSA and EC keys only, whose structure carries
// the public numbers.
function pkcs8PublicPart(der, items) {
  const algorithm = elementBytes(der, items[1]);
  const stated = items.slice(3).find((item) => item.tag === 0x81);
  if (stated) {
    return {
      algorithm,
      publicBits: der.subarray(stated.contentStart, stated.contentEnd),
    };
  }
  const oid = oidOf(der, items[1]);
  const inner = readTLV(der, items[2].contentStart, items[2].contentEnd);
  if (inner?.tag !== 0x30) {
    return undefined;
  }
  const parts = readChildren(der, inner).items;
  if (oid === OID_RSA || oid === OID_RSA_PSS) {
    return parts.length >= 3 && allIntegers(parts.slice(0, 3))
      ? { algorithm, publicBits: rsaPublicBits(der, parts) }
      : undefined;
  }
  if (oid === OID_EC) {
    const parameters = readChildren(der, items[1]).items[1];
    return ecPublicPart(
      der,
      parts,
      parameters && elementBytes(der, parameters),
    );
  }
  return undefined;
}

// The BIT STRING content of an RSA key: no unused bits, then RSAPublicKey
// with the modulus and the exponent as the private key writes them.
const rsaPublicBits = (der, parts) =>
  Buffer.concat([
    Buffer.from([0]),
    derSequence(elementBytes(der, parts[1]), elementBytes(der, parts[2])),
  ]);

/**
 * The SHA-256 of the SubjectPublicKeyInfo of a DER private key, which is the
 * hash the certificate and the public key file of the same key carry. Only
 * the public numbers the file states are used: the modulus and exponent of an
 * RSA key, the public point of an EC key, the domain parameters and public
 * value of a DSA key and the publicKey field of an RFC 5958 key. A file
 * without them, such as an Ed25519 key in the RFC 5208 form, has no hash,
 * because the public key would have to be computed from the private one.
 *
 * @param {Buffer} der decoded key bytes
 * @returns {string|undefined} lowercase hex digest
 */
export function privateKeySpkiSha256(der) {
  const outer = readTLV(der, 0, der.length);
  if (outer?.tag !== 0x30) {
    return undefined;
  }
  const { items } = readChildren(der, outer);
  const tags = items.map((item) => item.tag);
  let part;
  if (items.length >= 9 && allIntegers(items)) {
    // PKCS#1: version, modulus, publicExponent, then the private numbers.
    part = {
      algorithm: derSequence(derOid(OID_RSA), NULL),
      publicBits: rsaPublicBits(der, items),
    };
  } else if (items.length === 6 && allIntegers(items)) {
    // The OpenSSL form of a DSA key: version, p, q, g, public, private.
    const [, p, q, g, y] = items.map((item) => elementBytes(der, item));
    part = {
      algorithm: derSequence(derOid(OID_DSA), derSequence(p, q, g)),
      publicBits: Buffer.concat([Buffer.from([0]), y]),
    };
  } else if (tags[0] === 0x02 && tags[1] === 0x04) {
    part = ecPublicPart(der, items);
  } else if (tags[0] === 0x02 && tags[1] === 0x30 && tags[2] === 0x04) {
    part = pkcs8PublicPart(der, items);
  }
  // One octet is the count of unused bits alone: an empty public key.
  if (!part || part.publicBits.length < 2) {
    return undefined;
  }
  return sha256(derSequence(part.algorithm, derElement(0x03, part.publicBits)));
}

/**
 * The SHA-256 of the SubjectPublicKeyInfo of an SSH public key blob, the form
 * an OpenSSH private key container states its public key in.
 *
 * @param {Buffer} blob public key blob (RFC 4253 section 6.6)
 * @returns {string|undefined} lowercase hex digest, undefined for a key type
 *   that has no SubjectPublicKeyInfo
 */
export function sshBlobSpkiSha256(blob) {
  const spki = entryFromSshBlob(blob)?.spkiDer;
  return spki && sha256(spki);
}

const SSH_KEY_TYPES = new Set([
  "ssh-rsa",
  "ssh-dss",
  "ecdsa-sha2-nistp256",
  "ecdsa-sha2-nistp384",
  "ecdsa-sha2-nistp521",
  "ssh-ed25519",
  "sk-ssh-ed25519@openssh.com",
  "sk-ecdsa-sha2-nistp256@openssh.com",
  ...OPENSSH_MLDSA.keys(),
  ...OPENSSH_COMPOSITE.keys(),
]);

const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

function decodeBase64(text) {
  if (!BASE64.test(text) || text.length % 4 !== 0) {
    return undefined;
  }
  return Buffer.from(text, "base64");
}

// Whitespace-separated words of an authorized_keys line, keeping a quoted
// option value (which may hold spaces) in one word. The options are never
// read; they only have to be skipped to reach the key type.
function lineWords(line) {
  const words = [];
  let current = "";
  let quoted = false;
  let escaped = false;
  for (const char of line) {
    if (escaped) {
      current += char;
      escaped = false;
    } else if (quoted && char === "\\") {
      current += char;
      escaped = true;
    } else if (char === '"') {
      current += char;
      quoted = !quoted;
    } else if (!quoted && (char === " " || char === "\t")) {
      if (current) {
        words.push(current);
        current = "";
      }
    } else {
      current += char;
    }
  }
  if (current) {
    words.push(current);
  }
  return words;
}

// sshd(8) AUTHORIZED_KEYS FILE FORMAT: a line is `[options] keytype base64
// [comment]`, the options being one word (quoted values may hold spaces), so
// the key type is the first word or the second. A known_hosts line is
// `[marker] hosts keytype base64 [comment]`: the hosts take the place of the
// options, and a marker puts the key type third.
function opensshLineEntry(line) {
  const words = lineWords(line);
  const marker = KNOWN_HOSTS_MARKERS.get(words[0]);
  let index = -1;
  if (marker) {
    index = SSH_KEY_TYPES.has(words[2]) ? 2 : -1;
  } else if (SSH_KEY_TYPES.has(words[0])) {
    index = 0;
  } else if (SSH_KEY_TYPES.has(words[1])) {
    index = 1;
  }
  if (index < 0 || index + 1 >= words.length) {
    return undefined;
  }
  const blob = decodeBase64(words[index + 1]);
  if (!blob) {
    return undefined;
  }
  const entry = entryFromSshBlob(blob, "OpenSSH");
  // The key type in the line and the one inside the blob must agree.
  const blobType = new BlobReader(blob).string()?.toString("latin1");
  if (!entry || blobType !== words[index]) {
    return undefined;
  }
  return marker ? { ...entry, knownHostsMarker: marker } : entry;
}

// Lines are walked in place, so a large file is never split whole: reading
// stops at MAX_LINES lines or MAX_KEYS_PER_FILE keys, and a line over
// MAX_LINE_BYTES is skipped without being copied.
function opensshEntries(text) {
  const entries = [];
  let start = 0;
  for (
    let seen = 0;
    start <= text.length &&
    seen < MAX_LINES &&
    entries.length < MAX_KEYS_PER_FILE;
    seen++
  ) {
    let end = text.indexOf("\n", start);
    if (end < 0) {
      end = text.length;
    }
    const next = end + 1;
    if (end > start && text[end - 1] === "\r") {
      end--;
    }
    if (end - start <= MAX_LINE_BYTES && end > start) {
      const line = text.slice(start, end);
      if (line.trimStart()[0] !== "#") {
        const entry = opensshLineEntry(line);
        if (entry) {
          entries.push(entry);
        }
      }
    }
    start = next;
  }
  return entries;
}

const SSH2_BEGIN = "---- BEGIN SSH2 PUBLIC KEY ----";
const SSH2_END = "---- END SSH2 PUBLIC KEY ----";

// RFC 4716 section 3.3: header lines `Tag: value` (a trailing backslash
// continues the line) come before the base64 body. Headers are skipped and
// never read.
function ssh2Entries(text) {
  const entries = [];
  let position = text.indexOf(SSH2_BEGIN);
  while (position >= 0 && entries.length < MAX_KEYS_PER_FILE) {
    const bodyStart = position + SSH2_BEGIN.length;
    const end = text.indexOf(SSH2_END, bodyStart);
    if (end < 0) {
      break;
    }
    if (end - bodyStart > MAX_SSH2_BLOCK_CHARS) {
      // Larger than any key blob and its headers: skipped without copying.
      position = text.indexOf(SSH2_BEGIN, end + SSH2_END.length);
      continue;
    }
    const lines = text.slice(bodyStart, end).split(/\r?\n/);
    const body = [];
    let inHeaders = true;
    let continued = false;
    for (const raw of lines) {
      const line = raw.trim();
      if (!line) {
        continue;
      }
      if (inHeaders && (continued || line.includes(":"))) {
        continued = line.endsWith("\\");
        continue;
      }
      inHeaders = false;
      body.push(line);
    }
    const blob = decodeBase64(body.join(""));
    const entry = blob ? entryFromSshBlob(blob, "SSH2") : undefined;
    if (entry) {
      entries.push(entry);
    }
    position = text.indexOf(SSH2_BEGIN, end + SSH2_END.length);
  }
  return entries;
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/**
 * Read the public keys a file holds. Each entry is `{format, spkiDer}` (the
 * SubjectPublicKeyInfo of the key, built from its numbers when the file
 * encodes it another way) or, for an OpenSSH security key,
 * `{format, securityKey: {name, bits}, blobSha256}`, or, for a composite key,
 * `{format, composite: {name, algorithmOid}, blobSha256}`. A key of a marked
 * known_hosts line also has `knownHostsMarker`. A key whose numbers are
 * not minimal as written carries `issue: "invalid-public-key"`. `format` is `SPKI`,
 * `PKCS1`, `OpenSSH` or `SSH2`. A file that is not a public key file, and
 * any key in it that does not parse, gives no entry.
 *
 * @param {Buffer} bytes file contents, already size-capped
 * @returns {object[]} entries in file order
 */
export function readPublicKeyEntries(bytes) {
  try {
    return readEntries(bytes);
  } catch {
    return [];
  }
}

function readEntries(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length === 0) {
    return [];
  }
  if (bytes[0] === 0x30) {
    if (isSpki(bytes)) {
      return [{ format: "SPKI", spkiDer: Buffer.from(bytes) }];
    }
    const numbers = pkcs1Numbers(bytes, true);
    if (numbers) {
      return [
        {
          format: "PKCS1",
          spkiDer: rsaSpki(numbers.modulus, numbers.exponent),
          issue: numbers.issue,
        },
      ];
    }
    // 0x30 is also the digit "0", with which a known_hosts line may start
    // (an address such as 0.0.0.0), so the text readers still run.
  }
  if (bytes.includes(0)) {
    return [];
  }
  const text = bytes.toString("latin1");
  const entries = [];
  if (text.includes("-----BEGIN ") && text.includes("PUBLIC KEY-----")) {
    for (const block of scanPemBlocks(text, MAX_KEYS_PER_FILE * 2)) {
      if (entries.length >= MAX_KEYS_PER_FILE) {
        break;
      }
      if (block.label !== "PUBLIC KEY" && block.label !== "RSA PUBLIC KEY") {
        continue;
      }
      const der = decodePemBody(block.body);
      if (!der) {
        continue;
      }
      if (block.label === "PUBLIC KEY" && isSpki(der)) {
        entries.push({ format: "SPKI", spkiDer: der });
      } else if (block.label === "RSA PUBLIC KEY") {
        const numbers = pkcs1Numbers(der, false);
        if (numbers) {
          entries.push({
            format: "PKCS1",
            spkiDer: rsaSpki(numbers.modulus, numbers.exponent),
            issue: numbers.issue,
          });
        }
      }
    }
  }
  if (text.includes(SSH2_BEGIN)) {
    entries.push(...ssh2Entries(text));
  }
  if (!entries.length && !text.includes("-----BEGIN ")) {
    entries.push(...opensshEntries(text));
  }
  return entries.slice(0, MAX_KEYS_PER_FILE);
}
