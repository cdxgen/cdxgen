// Finding key material by content, not only by extension. The
// certificate walk selects files by name; this module decides what a file is
// from its first bytes, so a private key that carries no extension, an
// armoured or binary OpenPGP key and an OpenSSH container are found wherever
// they live. The walkers of both modes call it and differ only in the paths
// they visit: `createCryptoCertsBom` in lib/cli/managedBom.js, and the rootfs
// walk in lib/inventory/rootfsCerts.js. Nothing here reads or emits a key
// value: the checks read file headers only.

import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
} from "node:fs";

import {
  javaKeystoreMagic,
  looksLikeCertificateHead,
  OID_PKCS7_DATA,
  OID_SIGNED_DATA,
} from "./certificateEntries.js";
import { rfc3339DateTime } from "./certificateParse.js";
import { readChildren, readInteger, readOID, readTLV } from "./derWalk.js";
import { curveInfo } from "./ecCurves.js";
import { splitPemBlocks } from "./pemBlocks.js";
import { sshBlobKeyHash } from "./publicKeys.js";

// The magic line an OpenSSH private key container starts with
// (PROTOCOL.key of the OpenSSH kit).
const OPENSSH_MAGIC = "openssh-key-v1\0";
const PEM_BEGIN = "-----BEGIN ";

// The OpenPGP packet tags that hold key material (RFC 9580 section 4.3):
// secret-key (5), public-key (6), secret-subkey (7) and public-subkey (14).
// Signature, user-id and the rest are not key material by themselves.
const OPENPGP_KEY_PACKET_TAGS = new Set([5, 6, 7, 14]);

/**
 * The OpenPGP packet tag the first byte names, when it names one: bit 7 set,
 * bit 6 choosing the old or the new format (RFC 9580 section 4.2).
 *
 * @param {Buffer} bytes file head
 * @returns {number|undefined} packet tag, or undefined
 */
function openPgpPacketTag(bytes) {
  const first = bytes[0];
  if (!(first & 0x80)) {
    return undefined;
  }
  return first & 0x40 ? first & 0x3f : (first >> 2) & 0x0f;
}

/**
 * Whether a file starts like an OpenSSH private key container.
 *
 * @param {Buffer} head first bytes of a file
 * @returns {boolean} true when the OpenSSH magic is present
 */
export function isOpenSshContainerHead(head) {
  return (
    Buffer.isBuffer(head) &&
    head.length >= OPENSSH_MAGIC.length &&
    head.toString("latin1", 0, OPENSSH_MAGIC.length) === OPENSSH_MAGIC
  );
}

// The public-key algorithm ids RFC 9580 section 9.1 defines for a key:
// RSA (1, 2, 3), ElGamal (16), DSA (17), ECDH (18), ECDSA (19), EdDSALegacy
// (22), X25519 (25), X448 (26), Ed25519 (27) and Ed448 (28).
const OPENPGP_HEAD_ALGORITHMS = new Set([
  1, 2, 3, 16, 17, 18, 19, 22, 25, 26, 27, 28,
]);
// The longest key packet body the head check accepts. Public keys are far
// smaller; a secret key with post-quantum material stays inside it.
const OPENPGP_MAX_KEY_PACKET_BODY = 65535;

// The body length and the offset of the body of the packet that starts at
// the first byte of `bytes`, or undefined when the header is not one a key
// packet has: a partial or indeterminate length never describes a key.
function openPgpPacketBodyBounds(bytes) {
  const first = bytes[0];
  if (first & 0x40) {
    const lengthByte = bytes[1];
    if (lengthByte < 192) {
      return { start: 2, length: lengthByte };
    }
    if (lengthByte < 224) {
      return { start: 3, length: (lengthByte - 192) * 256 + bytes[2] + 192 };
    }
    if (lengthByte === 255 && bytes.length >= 6) {
      return { start: 6, length: bytes.readUInt32BE(2) };
    }
    return undefined;
  }
  const lengthType = first & 0x03;
  if (lengthType === 0) {
    return { start: 2, length: bytes[1] };
  }
  if (lengthType === 1 && bytes.length >= 3) {
    return { start: 3, length: bytes.readUInt16BE(1) };
  }
  if (lengthType === 2 && bytes.length >= 5) {
    return { start: 5, length: bytes.readUInt32BE(1) };
  }
  return undefined;
}

/**
 * Whether a file starts like a binary OpenPGP key: its first packet is a
 * key packet (RFC 9580 section 4.3) with a plausible length, a version
 * between 3 and 6 and a public-key algorithm the RFC defines. Random bytes
 * pass the tag test once in four, so the stricter head keeps a tree of
 * binary files from being read whole. An armoured key starts with the PEM
 * header of its armour and is a PEM hit instead.
 *
 * @param {Buffer} head first bytes of a file
 * @returns {boolean} true when the head is a key packet
 */
export function isOpenPgpKeyPacketHead(head) {
  if (!Buffer.isBuffer(head) || head.length < 2) {
    return false;
  }
  const packetTag = openPgpPacketTag(head);
  if (packetTag === undefined || !OPENPGP_KEY_PACKET_TAGS.has(packetTag)) {
    return false;
  }
  const bounds = openPgpPacketBodyBounds(head);
  if (
    !bounds ||
    bounds.length < 6 ||
    bounds.length > OPENPGP_MAX_KEY_PACKET_BODY
  ) {
    return false;
  }
  const version = head[bounds.start];
  // A v3 body is version, creation time, validity days, then the algorithm;
  // the later versions have the algorithm after the creation time.
  const algorithmOffset = bounds.start + (version === 3 ? 7 : 5);
  if (!(version >= 3 && version <= 6) || algorithmOffset >= head.length) {
    return false;
  }
  return OPENPGP_HEAD_ALGORITHMS.has(head[algorithmOffset]);
}

// The content after the header of the element at the start of `data` when its
// identifier is `id`, without requiring the element to fit in the bytes read.
// Same reading as the header check of trustinspector and of
// looksLikeCertificatePrefix: a head that holds only the start of a large
// container still names it.
function contentAfterHeader(data, id) {
  if (data.length < 2 || data[0] !== id) {
    return undefined;
  }
  const first = data[1];
  // A short length, or the indefinite length 0x80 of a BER container.
  if (first <= 0x80) {
    return data.subarray(2);
  }
  const count = first & 0x7f;
  if (first === 0xff || count > 4 || 2 + count > data.length) {
    return undefined;
  }
  return data.subarray(2 + count);
}

// Whether a head of a DER file names a container the certificate walk
// recognises (a PKCS#7 SignedData or a PKCS#12 PFX), read from the element
// headers alone so the head may hold only the start of the file.
function headNamesDerContainer(head) {
  const outerContent = contentAfterHeader(head, 0x30);
  if (!outerContent?.length) {
    return false;
  }
  const first = readTLV(outerContent, 0, outerContent.length);
  if (first?.tag === 0x06) {
    return (
      readOID(outerContent, first.contentStart, first.contentEnd) ===
      OID_SIGNED_DATA
    );
  }
  // PFX ::= SEQUENCE { version INTEGER, authSafe ContentInfo, macData }
  // (RFC 7292 section 4): the data OID sits inside the second element, of
  // which only the header is read, since a store is larger than a head.
  if (first?.tag === 0x02) {
    const authSafe = contentAfterHeader(
      outerContent.subarray(first.next),
      0x30,
    );
    const type = authSafe && readTLV(authSafe, 0, authSafe.length);
    return (
      type?.tag === 0x06 &&
      readOID(authSafe, type.contentStart, type.contentEnd) === OID_PKCS7_DATA
    );
  }
  return false;
}

// Key AlgorithmIdentifiers a bare PKCS#8 (RFC 5208) or SPKI (RFC 5280)
// names first: the head check reads the OID only, and the classifier that
// follows verifies the whole structure before anything is emitted.
const BARE_KEY_ALGORITHM_OIDS = new Set([
  "1.2.840.113549.1.1.1", // rsaEncryption
  "1.2.840.113549.1.1.7", // id-RSAES-OAEP
  "1.2.840.113549.1.1.10", // RSASSA-PSS
  "1.2.840.113549.1.3.1", // dhKeyAgreement
  "1.2.840.10046.2.1", // dhpublicnumber, X9.42
  "1.2.840.10040.4.1", // id-dsa
  "1.2.840.10045.2.1", // id-ecPublicKey
  "1.3.101.110", // X25519
  "1.3.101.111", // X448
  "1.3.101.112", // Ed25519
  "1.3.101.113", // Ed448
  "2.16.840.1.101.3.4.4.1",
  "2.16.840.1.101.3.4.4.2",
  "2.16.840.1.101.3.4.4.3",
  "2.16.840.1.101.3.4.3.17",
  "2.16.840.1.101.3.4.3.18",
  "2.16.840.1.101.3.4.3.19",
]);

// The password-based encryption schemes of PKCS#5 (RFC 8018) and PKCS#12
// (RFC 7292 appendix C).
const PASSWORD_ENCRYPTION_OID = /^1\.2\.840\.113549\.1\.(5|12\.1)\.\d+$/;

function integerValue(bytes, tlv) {
  if (tlv?.tag !== 0x02 || tlv.contentEnd - tlv.contentStart !== 1) {
    return undefined;
  }
  return bytes[tlv.contentStart];
}

/**
 * Whether a head names a bare private-key or public-key DER container
 * (PKCS#8, PKCS#1, SEC 1 ECPrivateKey, or SPKI) by its first elements'
 * headers alone (#4964). A hit only earns the file a full classification;
 * ordinary binaries that begin with a SEQUENCE do not match the key
 * shapes, and one that somehow did still has to parse as a key to emit.
 */
function headNamesBareKeyDer(head) {
  const outerContent = contentAfterHeader(head, 0x30);
  if (!outerContent?.length) {
    return false;
  }
  const first = readTLV(outerContent, 0, outerContent.length);
  if (!first) {
    return false;
  }
  // SPKI: SEQUENCE { AlgorithmIdentifier, BIT STRING }.
  // PKCS#8: SEQUENCE { INTEGER version, AlgorithmIdentifier, OCTET STRING }.
  // EncryptedPrivateKeyInfo: SEQUENCE { AlgorithmIdentifier, OCTET STRING },
  // where the algorithm is the password-based encryption of the file.
  // Of the last element only the tag is read: a large key ends after the head.
  if (first.tag === 0x30) {
    const oidTlv = readTLV(outerContent, first.contentStart, first.contentEnd);
    if (oidTlv?.tag !== 0x06) {
      return false;
    }
    const oid = readOID(outerContent, oidTlv.contentStart, oidTlv.contentEnd);
    const secondTag = outerContent[first.next];
    return (
      (secondTag === 0x03 && BARE_KEY_ALGORITHM_OIDS.has(oid)) ||
      (secondTag === 0x04 && PASSWORD_ENCRYPTION_OID.test(oid))
    );
  }
  if (
    first.tag === 0x02 &&
    (integerValue(outerContent, first) === 0 ||
      integerValue(outerContent, first) === 1)
  ) {
    const algId = readTLV(outerContent, first.next, outerContent.length);
    if (algId?.tag === 0x30) {
      const oidTlv = readTLV(
        outerContent,
        algId.contentStart,
        algId.contentEnd,
      );
      if (
        oidTlv?.tag === 0x06 &&
        BARE_KEY_ALGORITHM_OIDS.has(
          readOID(outerContent, oidTlv.contentStart, oidTlv.contentEnd),
        )
      ) {
        return outerContent[algId.next] === 0x04;
      }
    }
    // Not PKCS#8-shaped: fall through to the PKCS#1 check below, whose
    // second element is an INTEGER where PKCS#8's is a SEQUENCE.
  }
  // SEC 1: SEQUENCE { INTEGER 1, OCTET STRING, ... }.
  // PKCS#1: SEQUENCE { INTEGER 0, INTEGER modulus, INTEGER exponent, ... }.
  if (first.tag === 0x02) {
    const version = integerValue(outerContent, first);
    const second = readTLV(outerContent, first.next, outerContent.length);
    if (version === 1) {
      return second?.tag === 0x04;
    }
    if (version === 0 && second?.tag === 0x02) {
      let ints = 2;
      let cursor = second.next;
      while (ints < 4) {
        const next = readTLV(outerContent, cursor, outerContent.length);
        if (next?.tag !== 0x02) {
          break;
        }
        ints++;
        cursor = next.next;
      }
      return ints >= 4;
    }
  }
  return false;
}

// A head may carry a byte-order mark and bounded white space before the
// PEM header, the way editors and templates leave a key file behind.
const PEM_LEAD_BYTES = 64;

// Whether the bytes before a PEM header are only a UTF-8 byte-order mark
// (the octets EF BB BF) and white space.
function isPemLead(head, offset) {
  let index = 0;
  if (head[0] === 0xef && head[1] === 0xbb && head[2] === 0xbf) {
    index = 3;
  }
  for (; index < offset; index++) {
    if (![0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20].includes(head[index])) {
      return false;
    }
  }
  return true;
}

// The first line of an OpenSSH certificate file: its type name and the start
// of the base64 blob. HostCertificate and CertificateFile may name a file
// anything, so it is found by this line.
const SSH_CERTIFICATE_HEAD =
  /^(?:ssh-|ecdsa-sha2-|sk-|rsa-sha2-)[a-z0-9-]{0,48}(?:-cert-v01@(?:openssh\.com|golang\.org)|-cert) AAAA/;

/**
 * Whether the first bytes of a file name key material: a PEM header, an
 * OpenSSH certificate line, an OpenSSH container, an OpenPGP key packet (armoured keys start with the
 * PEM header of their armour), a DER certificate, a DER container the
 * certificate walk recognises (PKCS#7, PKCS#12) or a bare DER key. Header
 * bytes only; a hit means the caller reads the file and classifies it.
 *
 * @param {Buffer} head first bytes of a file
 * @returns {boolean} true when the head names key material
 */
export function looksLikeKeyMaterial(head) {
  if (!Buffer.isBuffer(head) || head.length === 0) {
    return false;
  }
  if (
    javaKeystoreMagic(head) ||
    isOpenSshContainerHead(head) ||
    SSH_CERTIFICATE_HEAD.test(head.toString("latin1", 0, 128))
  ) {
    return true;
  }
  const offset = head
    .subarray(0, PEM_LEAD_BYTES + PEM_BEGIN.length)
    .indexOf(PEM_BEGIN, 0, "latin1");
  if (offset >= 0 && offset <= PEM_LEAD_BYTES && isPemLead(head, offset)) {
    return true;
  }
  if (isOpenPgpKeyPacketHead(head)) {
    return true;
  }
  return (
    head[0] === 0x30 &&
    (looksLikeCertificateHead(head) ||
      headNamesDerContainer(head) ||
      headNamesBareKeyDer(head))
  );
}

// ---------------------------------------------------------------------------
// The header of an encrypted PKCS#8 key (RFC 5958, RFC 8018)
// ---------------------------------------------------------------------------

// PBES2 and its supported key derivation function.
const PBES2_OID = "1.2.840.113549.1.5.13";
const PBKDF2_OID = "1.2.840.113549.1.5.12";
// The PRFs RFC 8018 names, keyed by OID. The parameters of PBKDF2 may omit
// the PRF, which means hmacWithSHA1.
const PRF_NAMES = new Map([
  ["1.2.840.113549.2.7", "hmacWithSHA1"],
  ["1.2.840.113549.2.8", "hmacWithSHA224"],
  ["1.2.840.113549.2.9", "hmacWithSHA256"],
  ["1.2.840.113549.2.10", "hmacWithSHA384"],
  ["1.2.840.113549.2.11", "hmacWithSHA512"],
]);
// The encryption schemes the PBES2 of OpenSSL and the JDK name, keyed by
// OID (RFC 8018 appendix B). An unknown scheme stays unnamed rather than
// carrying a dotted OID into the BOM.
const PBES2_CIPHER_NAMES = new Map([
  ["2.16.840.1.101.3.4.1.2", "aes-128-cbc"],
  ["2.16.840.1.101.3.4.1.22", "aes-192-cbc"],
  ["2.16.840.1.101.3.4.1.42", "aes-256-cbc"],
  ["1.2.840.113549.3.7", "des-ede3-cbc"],
]);

// The AlgorithmIdentifier {algorithm OID, parameters}.
function algorithmIdentifierOf(der, tlv) {
  if (tlv?.tag !== 0x30) {
    return undefined;
  }
  const parts = readChildren(der, tlv).items;
  if (parts[0]?.tag !== 0x06) {
    return undefined;
  }
  return {
    oid: readOID(der, parts[0].contentStart, parts[0].contentEnd),
    parameters: parts[1],
  };
}

/**
 * Read the unencrypted header of an EncryptedPrivateKeyInfo: the KDF, its
 * PRF and iteration count, and the cipher the key is encrypted with. The
 * key algorithm stays unknown: the header names the encryption of the
 * file, not the key inside it. The salt is never read or emitted.
 *
 * @param {Buffer} der the decoded EncryptedPrivateKeyInfo
 * @returns {object} `{kdf, prf?, cipher?, kdfIterations?}`, empty when the
 *   shape is not a PBES2 header this reader knows
 */
export function parseEncryptedPkcs8Header(der) {
  if (!Buffer.isBuffer(der) || der.length === 0) {
    return {};
  }
  const outer = readTLV(der, 0, der.length);
  if (outer?.tag !== 0x30) {
    return {};
  }
  const parts = readChildren(der, outer).items;
  const encryption = algorithmIdentifierOf(der, parts[0]);
  if (encryption?.oid !== PBES2_OID || parts[1]?.tag !== 0x04) {
    return {};
  }
  // PBES2-params ::= SEQUENCE { keyDerivationFunc AlgorithmIdentifier,
  // encryptionScheme AlgorithmIdentifier }. The parameters TLV is already
  // read; its children are the two algorithm identifiers.
  if (encryption.parameters?.tag !== 0x30) {
    return {};
  }
  const schemes = readChildren(der, encryption.parameters).items;
  const kdf = algorithmIdentifierOf(der, schemes[0]);
  const cipher = algorithmIdentifierOf(der, schemes[1]);
  if (kdf?.oid !== PBKDF2_OID) {
    return {};
  }
  // PBKDF2-params ::= SEQUENCE { salt OCTET STRING, iterationCount
  // INTEGER, keyLength [0] OPTIONAL, prf AlgorithmIdentifier DEFAULT }.
  // The salt is never read. The PRF is the one AlgorithmIdentifier of the
  // sequence: the optional keyLength is a context-tagged element, and when
  // the PRF is absent the DEFAULT is hmacWithSHA1.
  const kdfParts =
    kdf.parameters?.tag === 0x30 ? readChildren(der, kdf.parameters).items : [];
  const prfElement = kdfParts.find((part) => part.tag === 0x30);
  const prf = prfElement
    ? PRF_NAMES.get(algorithmIdentifierOf(der, prfElement)?.oid)
    : "hmacWithSHA1";
  const iterations = readInteger(der, kdfParts[1]);
  return {
    kdf: "PBKDF2",
    ...(prf ? { prf } : {}),
    ...(PBES2_CIPHER_NAMES.has(cipher?.oid)
      ? { cipher: PBES2_CIPHER_NAMES.get(cipher.oid) }
      : {}),
    ...(typeof iterations === "bigint" && iterations > 0n
      ? { kdfIterations: Number(iterations) }
      : {}),
  };
}

/**
 * Read at most `maxBytes` from the start of a regular file: the head the
 * content sniff reads, so a walk over a tree never opens every file in
 * full. The cap bounds the read, not the file: a five-kilobyte PEM of a
 * post-quantum key is read up to the head and classified whole by the
 * caller. Files that are not regular (directories, FIFOs, devices,
 * sockets) are never read. A file that cannot be opened (no read
 * permission, removed mid-walk) yields undefined.
 *
 * With `knownRegular` the caller has already learned from the directory
 * entry that the path is a regular file, so the size lookup is skipped. The
 * open then refuses a symbolic link and does not block on a FIFO, and the
 * descriptor is checked before it is read.
 *
 * @param {string} absolutePath file to read
 * @param {number} maxBytes head size in bytes
 * @param {object} [options] `{knownRegular?: boolean}`
 * @returns {Buffer|undefined} the head, or undefined when nothing was read
 */
export function readKeyMaterialHead(
  absolutePath,
  maxBytes,
  { knownRegular = false } = {},
) {
  let size = maxBytes;
  let flags = constants.O_RDONLY;
  if (knownRegular) {
    flags |= (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0);
  } else {
    try {
      const stats = lstatSync(absolutePath);
      if (!stats.isFile() || stats.size === 0) {
        return undefined;
      }
      size = Math.min(stats.size, maxBytes);
    } catch {
      return undefined;
    }
  }
  let fd;
  try {
    fd = openSync(absolutePath, flags);
  } catch {
    return undefined;
  }
  try {
    if (knownRegular && !fstatSync(fd).isFile()) {
      return undefined;
    }
    const buffer = Buffer.alloc(size);
    let total = 0;
    while (total < buffer.length) {
      const read = readSync(fd, buffer, total, buffer.length - total, null);
      if (read === 0) {
        break;
      }
      total += read;
    }
    return total ? buffer.subarray(0, total) : undefined;
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

// The head the content sniff reads: a PEM header line, an OpenSSH magic, an
// OpenPGP packet header and the start of a DER container all sit far inside
// it, and one small read keeps the sweep cheap on trees of many files.
export const KEY_MATERIAL_HEAD_BYTES = 4096;

// ---------------------------------------------------------------------------
// The OpenSSH private key container (PROTOCOL.key of the OpenSSH kit)
// ---------------------------------------------------------------------------

// The key type strings of the wire format and the algorithm each names. The
// RSA and DSA sizes come from the first modulus or prime of the blob; the
// EC and Ed25519 sizes are the curve's; a post-quantum size follows from the
// OID. A key type this table does not list yields no algorithm, never a
// guess. `wholeBlob` types name an algorithm only when the public key blob
// decodes whole.
const OPENSSH_KEY_TYPES = new Map([
  ["ssh-rsa", { oid: "1.2.840.113549.1.1.1", bitsFromBlob: true }],
  ["ssh-dss", { oid: "1.2.840.10040.4.1", bitsFromBlob: true }],
  [
    "ecdsa-sha2-nistp256",
    { oid: "1.2.840.10045.2.1", curve: "1.2.840.10045.3.1.7", bits: 256 },
  ],
  [
    "ecdsa-sha2-nistp384",
    { oid: "1.2.840.10045.2.1", curve: "1.3.132.0.34", bits: 384 },
  ],
  [
    "ecdsa-sha2-nistp521",
    { oid: "1.2.840.10045.2.1", curve: "1.3.132.0.35", bits: 521 },
  ],
  ["ssh-ed25519", { oid: "1.3.101.112", bits: 256 }],
  [
    "sk-ssh-ed25519@openssh.com",
    { oid: "1.3.101.112", bits: 256, wholeBlob: true },
  ],
  [
    "sk-ecdsa-sha2-nistp256@openssh.com",
    {
      oid: "1.2.840.10045.2.1",
      curve: "1.2.840.10045.3.1.7",
      bits: 256,
      wholeBlob: true,
    },
  ],
  ["ssh-mldsa-44", { oid: "2.16.840.1.101.3.4.3.17", wholeBlob: true }],
  ["ssh-mldsa-65", { oid: "2.16.840.1.101.3.4.3.18", wholeBlob: true }],
  ["ssh-mldsa-87", { oid: "2.16.840.1.101.3.4.3.19", wholeBlob: true }],
  ["ssh-mldsa44-ed25519", { oid: "1.3.6.1.5.5.7.6.39", wholeBlob: true }],
]);

// A bounded SSH wire reader (RFC 4251 section 5): every field is a uint32
// length followed by that many bytes, and a length past the buffer ends the
// read. Nothing throws; the caller sees what was read before the damage.
class BoundedByteReader {
  constructor(bytes, start, end) {
    this.bytes = bytes;
    this.position = start;
    this.end = Math.min(end, bytes.length);
    this.failed = false;
  }

  remaining() {
    return this.failed ? 0 : this.end - this.position;
  }

  uint8() {
    if (this.failed || this.position + 1 > this.end) {
      this.failed = true;
      return 0;
    }
    return this.bytes[this.position++];
  }

  uint16() {
    if (this.failed || this.position + 2 > this.end) {
      this.failed = true;
      return 0;
    }
    const value = this.bytes.readUInt16BE(this.position);
    this.position += 2;
    return value;
  }

  uint32() {
    if (this.failed || this.position + 4 > this.end) {
      this.failed = true;
      return 0;
    }
    const value = this.bytes.readUInt32BE(this.position);
    this.position += 4;
    return value;
  }

  // The next `count` bytes, or all that remain when fewer are left (the
  // caller checks `failed`).
  take(count) {
    if (this.failed || count > this.end - this.position) {
      this.failed = true;
      return undefined;
    }
    const value = this.bytes.subarray(this.position, this.position + count);
    this.position += count;
    return value;
  }

  // A field is skipped by its length and its bytes are never looked at.
  skipString(maxLength = Number.POSITIVE_INFINITY) {
    const length = this.uint32();
    if (
      this.failed ||
      length > maxLength ||
      length > this.end - this.position
    ) {
      this.failed = true;
      return undefined;
    }
    const value = this.bytes.subarray(this.position, this.position + length);
    this.position += length;
    return value;
  }
}

// Significant bit length of a minimal big-endian INTEGER: SSH mpints carry
// no padding and one leading zero octet only when the top bit is set.
function mpintBitLength(bytes) {
  if (!bytes?.length) {
    return undefined;
  }
  let start = 0;
  if (bytes.length > 1 && bytes[0] === 0) {
    start = 1;
  }
  const top = bytes[start];
  if (!top) {
    return undefined;
  }
  return (bytes.length - start - 1) * 8 + (32 - Math.clz32(top));
}

/**
 * Read the unencrypted public part of an OpenSSH private key container: the
 * cipher and KDF names, and the first public key blob, which names the
 * algorithm and its size or curve. The reader stops at the end of the
 * public key blob; the encrypted private section that follows is never
 * read, decrypted or emitted. Anything damaged yields the facts read so
 * far, and a wrong answer is never guessed.
 *
 * @param {Buffer} bytes the decoded container
 * @returns {object} `{keyAlgorithmOid, keyCurveOid?, keyBits?, spkiSha256?,
 *   keyBlobSha256?, cipher?, kdf?}`, empty when no fact could be read
 */
export function readOpenSshContainer(bytes) {
  if (!isOpenSshContainerHead(bytes)) {
    return {};
  }
  const reader = new BoundedByteReader(
    bytes,
    OPENSSH_MAGIC.length,
    bytes.length,
  );
  const cipher = reader.skipString(256)?.toString("utf-8");
  const kdf = reader.skipString(64)?.toString("utf-8");
  reader.skipString(1024); // kdfoptions: salt and rounds, never read
  const keyCount = reader.uint32();
  if (
    !cipher ||
    kdf === undefined ||
    reader.failed ||
    keyCount < 1 ||
    keyCount > 1024
  ) {
    return containerFacts(cipher, kdf);
  }
  const blob = reader.skipString(1024 * 1024);
  if (!blob || reader.failed) {
    return containerFacts(cipher, kdf);
  }
  const keyReader = new BoundedByteReader(blob, 0, blob.length);
  const keyType = keyReader.skipString(64)?.toString("utf-8");
  const known = OPENSSH_KEY_TYPES.get(keyType || "");
  const keyHash = known && sshBlobKeyHash(blob);
  if (!known || (known.wholeBlob && !keyHash)) {
    return containerFacts(cipher, kdf);
  }
  let keyBits = known.bits;
  if (known.bitsFromBlob) {
    // ssh-rsa: exponent first, then the modulus. ssh-dss: the prime p first.
    // The bits come from the first big integer of the blob.
    if (!keyReader.failed) {
      keyReader.skipString(1024 * 64);
    }
    if (!keyReader.failed) {
      keyBits = mpintBitLength(keyReader.skipString(1024 * 64));
    }
  }
  if (keyReader.failed) {
    keyBits = undefined;
  }
  return {
    ...containerFacts(cipher, kdf),
    ...keyHash,
    keyAlgorithmOid: known.oid,
    ...(known.curve ? { keyCurveOid: known.curve } : {}),
    ...(Number.isInteger(keyBits) && keyBits > 0 ? { keyBits } : {}),
  };
}

// A cipher or KDF name travels into a BOM property, so it must be a short
// printable name: the OpenSSH container stores it as raw bytes and a
// damaged or hostile key names anything. A name outside the shape the
// OpenSSH kit writes (printable ASCII, no spaces, at most 64 characters)
// is recorded as unknown, never as the raw bytes.
function openSshNameOrUnknown(name) {
  if (typeof name !== "string") {
    return undefined;
  }
  return /^[\x21-\x7e]{1,64}$/.test(name) ? name : "unknown";
}

// The container facts of an OpenSSH key: the cipher and KDF names, and the
// encryption state the cipher states. `none` names an unencrypted key.
function containerFacts(cipher, kdf) {
  return {
    ...(cipher
      ? {
          cipher: openSshNameOrUnknown(cipher),
          keyEncrypted: cipher !== "none",
        }
      : {}),
    ...(kdf ? { kdf: openSshNameOrUnknown(kdf) } : {}),
  };
}

// ---------------------------------------------------------------------------
// OpenPGP public keys (RFC 9580)
// ---------------------------------------------------------------------------

// The public-key algorithm numbers RFC 9580 section 9.1 defines, to the
// key algorithm each names. A number this table does not list names no
// algorithm: the facts stop at what the table knows, and no ALGO-<n> label
// is invented for a defined id.
const OPENPGP_ALGORITHMS = new Map([
  // RSA: n and e.
  [1, { oid: "1.2.840.113549.1.1.1", bitsFromKey: true, integers: 2 }],
  [2, { oid: "1.2.840.113549.1.1.1", bitsFromKey: true, integers: 2 }],
  [3, { oid: "1.2.840.113549.1.1.1", bitsFromKey: true, integers: 2 }],
  // ElGamal: p, g and y. No registry gives it one OID, so its name is stated.
  [16, { name: "ElGamal", bitsFromKey: true, integers: 3 }],
  // DSA: p, q, g and y.
  [17, { oid: "1.2.840.10040.4.1", bitsFromKey: true, integers: 4 }],
  // ECDH: the curve, the point and the KDF parameters.
  [
    18,
    {
      oid: "1.2.840.10045.2.1",
      curveInKey: true,
      integers: 1,
      kdfParameters: true,
    },
  ],
  [19, { oid: "1.2.840.10045.2.1", curveInKey: true, integers: 1 }],
  // EdDSALegacy: the curve OID and the point.
  [22, { oid: "1.3.101.112", bits: 256, curveInLegacyKey: true }],
  [25, { oid: "1.3.101.110", bits: 256, octets: 32 }],
  [26, { oid: "1.3.101.111", bits: 448, octets: 56 }],
  [27, { oid: "1.3.101.112", bits: 256, octets: 32 }],
  [28, { oid: "1.3.101.113", bits: 456, octets: 57 }],
]);

const OPENPGP_CURVE25519_OID = "1.3.6.1.4.1.3029.1.5.1";

// A creation or expiry time, in seconds since the epoch, as RFC 3339; zero
// means no time was stated.
function unixTimeToRfc3339(seconds) {
  return seconds > 0 ? rfc3339DateTime(new Date(seconds * 1000)) : undefined;
}

// The packets of an OpenPGP message or keyring, read one header at a time
// (RFC 9580 section 4.2). A truncated packet, a partial length or a byte
// that is no packet header ends the read.
function openPgpPackets(bytes) {
  const packets = [];
  const reader = new BoundedByteReader(bytes, 0, bytes.length);
  while (reader.remaining() >= 2) {
    const first = reader.uint8();
    if (!(first & 0x80)) {
      break;
    }
    let tag;
    let bodyLength;
    if (first & 0x40) {
      tag = first & 0x3f;
      const lengthByte = reader.uint8();
      if (reader.failed) {
        break;
      }
      if (lengthByte < 192) {
        bodyLength = lengthByte;
      } else if (lengthByte < 224) {
        bodyLength = (lengthByte - 192) * 256 + reader.uint8() + 192;
      } else if (lengthByte === 255) {
        bodyLength = reader.uint32();
      } else {
        break; // a partial length continues in later packets
      }
    } else {
      tag = (first >> 2) & 0x0f;
      const lengthType = first & 0x03;
      if (lengthType === 0) {
        bodyLength = reader.uint8();
      } else if (lengthType === 1) {
        bodyLength = reader.uint16();
      } else if (lengthType === 2) {
        bodyLength = reader.uint32();
      } else {
        // Indeterminate (old format, length type 3): the body runs to the
        // end of what was read.
        packets.push({ tag, start: reader.position, end: reader.end });
        break;
      }
    }
    if (reader.failed || bodyLength > reader.remaining()) {
      // A truncated packet, a length the bytes do not carry or a length
      // byte that could not be read: the read ends here.
      break;
    }
    const start = reader.position;
    reader.take(bodyLength);
    packets.push({ tag, start, end: start + bodyLength });
  }
  return packets;
}

// The subpackets of a v4 signature area (RFC 9580 section 5.2.3), as
// `{type, start, end}` spans. The critical bit of the type byte is not a
// length concern and is stripped by the reader.
function openPgpSubpackets(bytes, start, end) {
  const subpackets = [];
  const reader = new BoundedByteReader(bytes, start, end);
  while (reader.remaining() > 0) {
    const lengthByte = reader.uint8();
    if (reader.failed) {
      break;
    }
    let length;
    if (lengthByte < 192) {
      length = lengthByte;
    } else if (lengthByte < 255) {
      length = (lengthByte - 192) * 256 + reader.uint8() + 192;
    } else {
      length = reader.uint32();
    }
    // The subpacket body counts its type octet; a length the area does
    // not carry ends the read.
    if (reader.failed || length < 1 || length > reader.remaining()) {
      break;
    }
    const typeStart = reader.position;
    reader.take(length);
    if (reader.failed) {
      break;
    }
    subpackets.push({
      type: bytes[typeStart] & 0x7f,
      start: typeStart + 1,
      end: typeStart + length,
    });
  }
  return subpackets;
}

// The packet tags that start a primary key and a subkey, and those of the
// secret forms of both (RFC 9580 section 5).
const OPENPGP_SECRET_KEY_TAG = 5;
const OPENPGP_PRIMARY_TAGS = new Set([OPENPGP_SECRET_KEY_TAG, 6]);
const OPENPGP_SECRET_TAGS = new Set([OPENPGP_SECRET_KEY_TAG, 7]);
const OPENPGP_SUBKEY_TAGS = new Set([7, 14]);
// A keyring of a distribution holds a few hundred keys at most.
const MAX_OPENPGP_KEYS = 1024;
const MAX_OPENPGP_SIGNATURES_PER_KEY = 1024;
// The packets of a user id and of a user attribute, such as a photo.
const OPENPGP_USER_TAGS = new Set([13, 17]);
// Signature types a key is bound to its own facts by: the certifications of
// a user id, the subkey binding and the direct-key signature (RFC 9580
// section 5.2.1).
const OPENPGP_CERTIFICATION_TYPES = new Set([0x10, 0x11, 0x12, 0x13]);
const OPENPGP_DIRECT_KEY_TYPE = 0x1f;
const OPENPGP_SUBKEY_BINDING_TYPE = 0x18;

/**
 * Read every key of an OpenPGP file, armoured or binary: each primary key
 * of a keyring and each of its subkeys, with the algorithm, the size or
 * curve, the key id and fingerprint, the creation time and the expiry the
 * newest self-signature states. A secret key packet is read only as far as
 * its public part and the octet that says whether the rest is encrypted.
 *
 * @param {Buffer} bytes file contents (armoured or binary)
 * @returns {object[]} one `{keyAlgorithmOid, keyCurveOid?, keyBits?, keyId?,
 *   fingerprint?, createdAt?, expiresAt?, secret?, keyEncrypted?, subkey?,
 *   primaryKeyId?}` per key, in file order; a key of a version other than 4
 *   carries its `keyVersion` alone
 */
export function readOpenPgpKeys(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length === 0) {
    return [];
  }
  // An armoured key: the body of its PGP key block is the binary form, and
  // the facts are read from that.
  let binary = bytes;
  const asText = bytes.toString("latin1");
  if (asText.startsWith(PEM_BEGIN)) {
    const block = splitArmouredBlock(asText);
    if (!block) {
      return [];
    }
    binary = block;
  }
  const groups = [];
  let group;
  for (const packet of openPgpPackets(binary)) {
    if (
      OPENPGP_PRIMARY_TAGS.has(packet.tag) ||
      (OPENPGP_SUBKEY_TAGS.has(packet.tag) && group)
    ) {
      if (groups.length >= MAX_OPENPGP_KEYS) {
        break;
      }
      group = { packet, signatures: [], users: 0 };
      groups.push(group);
    } else if (OPENPGP_USER_TAGS.has(packet.tag) && group) {
      group.users += 1;
    } else if (
      packet.tag === 2 &&
      group &&
      group.signatures.length < MAX_OPENPGP_SIGNATURES_PER_KEY
    ) {
      group.signatures.push({ ...packet, user: group.users });
    }
  }
  const keys = [];
  let primary;
  for (const { packet, signatures } of groups) {
    const subkey = OPENPGP_SUBKEY_TAGS.has(packet.tag);
    const facts = openPgpKeyFacts(binary, packet);
    if (!subkey) {
      primary = facts;
    }
    if (!facts) {
      continue;
    }
    // A subkey states its expiry in the binding signature its primary key
    // made over it.
    const signer = subkey ? primary : facts;
    if (facts.fingerprint && signer?.fingerprint) {
      const expiry = openPgpKeyExpiry(
        binary,
        signatures,
        packet,
        signer,
        subkey,
      );
      if (expiry) {
        facts.expiresAt = expiry;
      }
    }
    if (subkey) {
      facts.subkey = true;
      if (primary?.keyId) {
        facts.primaryKeyId = primary.keyId;
      }
    }
    keys.push(facts);
  }
  return keys;
}

/**
 * The facts of the first primary key of an OpenPGP file (see
 * {@link readOpenPgpKeys}).
 *
 * @param {Buffer} bytes file contents (armoured or binary)
 * @returns {object} the facts, empty when no key packet is read
 */
export function readOpenPgpKey(bytes) {
  return readOpenPgpKeys(bytes).find((key) => !key.subkey) || {};
}

// The facts of one key packet, or undefined when its body cannot be read.
// Every read is bounded: a body shorter than its version, creation time,
// algorithm octet or the public key material the algorithm names yields
// unknown, never a partial fact or a throw.
function openPgpKeyFacts(binary, packet) {
  const secret = OPENPGP_SECRET_TAGS.has(packet.tag);
  const reader = new BoundedByteReader(binary, packet.start, packet.end);
  const version = reader.uint8();
  const creationSeconds = reader.uint32();
  const algorithmByte = reader.uint8();
  if (
    reader.failed ||
    version < 3 ||
    version > 6 ||
    packet.end - packet.start < 7
  ) {
    return undefined;
  }
  // Only the v4 layout is decoded: a v3 key carries a validity period
  // before its algorithm, and v5 and v6 keys carry the length of the key
  // material, so the offsets below would read the wrong octets. Such a key
  // is still a key packet and names no facts.
  if (version !== 4) {
    return { keyVersion: version, ...(secret ? { secret } : {}) };
  }
  const createdAt = unixTimeToRfc3339(creationSeconds);
  // The whole body of a public key packet is public, so a key of an algorithm
  // the table does not know still has its key id; where the public part of
  // such a secret key ends is unknown.
  const algorithm = OPENPGP_ALGORITHMS.get(algorithmByte) || {};
  if (secret && !OPENPGP_ALGORITHMS.has(algorithmByte)) {
    return { ...(createdAt ? { createdAt } : {}), secret };
  }
  let keyBits = algorithm.bits;
  let keyCurveOid;
  // The multiprecision integers of the public key that follow, needed to
  // find where the public part of a secret key packet ends.
  let integers = algorithm.integers || 0;
  if (algorithm.curveInKey) {
    // The curve OID is length-prefixed and unaligned (not DER).
    const oidLength = reader.uint8();
    const oidBytes = reader.take(oidLength);
    if (reader.failed) {
      return undefined;
    }
    keyCurveOid = readOID(oidBytes, 0, oidBytes.length);
    keyBits = curveInfo(keyCurveOid)?.bits;
  } else if (algorithm.curveInLegacyKey) {
    reader.take(reader.uint8());
    integers = 1;
  } else if (algorithm.bitsFromKey) {
    // RSA and DSA name their size with the first MPI of the public key: a
    // two-octet bit count and that many big-endian octets.
    const mpiBits = reader.uint16();
    const mpiBytes = reader.take(Math.ceil(mpiBits / 8));
    if (reader.failed || mpiBits === 0) {
      return undefined;
    }
    keyBits = mpintBitLength(mpiBytes);
    integers -= 1;
  }
  if (reader.failed || (keyBits !== undefined && keyBits <= 0)) {
    return undefined;
  }
  // The legacy ECDH curve of RFC 9580 section 9.2 is X25519.
  let oid = algorithm.oid;
  if (algorithmByte === 18 && keyCurveOid === OPENPGP_CURVE25519_OID) {
    oid = "1.3.101.110";
    keyCurveOid = undefined;
    keyBits = 256;
  }
  // A public key packet ends with its public part; a secret one goes on
  // with the secret part, so the end of the public part is counted.
  let publicEnd = packet.end;
  let keyEncrypted;
  if (secret) {
    for (let i = 0; i < integers && !reader.failed; i++) {
      reader.take(Math.ceil(reader.uint16() / 8));
    }
    if (algorithm.kdfParameters) {
      reader.take(reader.uint8());
    }
    if (algorithm.octets) {
      reader.take(algorithm.octets);
    }
    publicEnd = reader.position;
    // The string-to-key usage octet: zero for an unencrypted secret part
    // (RFC 9580 section 5.5.3).
    const usage = reader.uint8();
    if (reader.failed) {
      return undefined;
    }
    keyEncrypted = usage !== 0;
  }
  const body = binary.subarray(packet.start, publicEnd);
  // The v4 fingerprint is SHA-1 over 0x99, the two-octet body length and
  // the public key body (RFC 9580 section 5.5.4); the key id is its last
  // eight octets.
  const fingerprint = createHash("sha1")
    .update(
      Buffer.concat([
        Buffer.from([0x99, body.length >> 8, body.length & 0xff]),
        body,
      ]),
    )
    .digest("hex");
  return {
    ...(oid ? { keyAlgorithmOid: oid } : {}),
    ...(algorithm.name ? { keyAlgorithmName: algorithm.name } : {}),
    ...(algorithmByte === 18 ? { keyAgreement: true } : {}),
    ...(keyCurveOid ? { keyCurveOid } : {}),
    ...(Number.isInteger(keyBits) && keyBits > 0 ? { keyBits } : {}),
    ...(createdAt ? { createdAt } : {}),
    fingerprint,
    keyId: fingerprint.slice(-16).toUpperCase(),
    ...(secret ? { secret, keyEncrypted } : {}),
  };
}

// The key expiry the self-signatures of a key state: the signatures that
// follow its packet, issued by the primary key (its issuer key id, subpacket
// type 16, or its issuer fingerprint, type 33). The expiration time (type 9,
// four octets of seconds after the creation of the key; RFC 9580 section
// 5.2.3) comes from the hashed subpackets. A subkey takes it from its newest
// binding signature. A primary key takes it, as GnuPG does, from its newest
// direct-key signature when that states one, and otherwise from the newest
// user id whose own newest certification states one: a direct-key signature
// often names a revoker only, and says nothing about the expiry. Signature
// bodies are read for their subpacket headers only.
function openPgpKeyExpiry(binary, signatures, keyPacket, signer, subkey) {
  const { keyId, fingerprint } = signer;
  // The newest signature of each kind: one per user id, and one for the key.
  const newest = new Map();
  for (const packet of signatures) {
    const body = binary.subarray(packet.start, packet.end);
    // A v4 signature: the hashed and unhashed subpacket areas follow the
    // four header octets, each led by its two-octet length.
    const certifies = !subkey && OPENPGP_CERTIFICATION_TYPES.has(body[1]);
    const bindsKey =
      body[1] ===
      (subkey ? OPENPGP_SUBKEY_BINDING_TYPE : OPENPGP_DIRECT_KEY_TYPE);
    if (body[0] !== 4 || body.length < 8 || !(certifies || bindsKey)) {
      continue;
    }
    const hashedLength = body.readUInt16BE(4);
    const hashedStart = packet.start + 6;
    const unhashedStart = hashedStart + hashedLength + 2;
    if (unhashedStart > packet.end) {
      continue;
    }
    const hashed = openPgpSubpackets(
      binary,
      hashedStart,
      hashedStart + hashedLength,
    );
    const unhashedLength = binary.readUInt16BE(hashedStart + hashedLength);
    const unhashed = openPgpSubpackets(
      binary,
      unhashedStart,
      Math.min(unhashedStart + unhashedLength, packet.end),
    );
    const issuerOf = (subpacket) => {
      if (subpacket.type === 16 && subpacket.end - subpacket.start === 8) {
        return binary
          .subarray(subpacket.start, subpacket.end)
          .toString("hex")
          .toUpperCase();
      }
      // An issuer fingerprint: one version octet, then the fingerprint.
      if (
        subpacket.type === 33 &&
        subpacket.end - subpacket.start === 1 + fingerprint.length / 2
      ) {
        return binary
          .subarray(subpacket.start + 1, subpacket.end)
          .toString("hex");
      }
      return undefined;
    };
    const issued = [...hashed, ...unhashed]
      .map((subpacket) => issuerOf(subpacket))
      .some((value) => value === fingerprint || value === keyId);
    if (!issued) {
      continue;
    }
    // Subpacket type 2 is the signature creation time.
    const stated = (type) => {
      const found = hashed.find(
        (subpacket) =>
          subpacket.type === type && subpacket.end - subpacket.start === 4,
      );
      return found ? binary.readUInt32BE(found.start) : 0;
    };
    const owner = bindsKey ? "key" : packet.user;
    const signedAt = stated(2);
    if (!newest.has(owner) || signedAt >= newest.get(owner).signedAt) {
      newest.set(owner, { signedAt, expirySeconds: stated(9) });
    }
  }
  let expirySeconds = newest.get("key")?.expirySeconds;
  if (!expirySeconds) {
    newest.delete("key");
    expirySeconds = [...newest.values()]
      .filter((signature) => signature.expirySeconds)
      .sort((a, b) => b.signedAt - a.signedAt)[0]?.expirySeconds;
  }
  if (!expirySeconds) {
    return undefined;
  }
  const creation = binary.readUInt32BE(keyPacket.start + 1);
  return unixTimeToRfc3339(creation + expirySeconds);
}

// An armoured block is decoded by the PEM rules the certificate walk uses
// once the armour headers (`Version: ...`) and the checksum line
// (RFC 9580 section 6.1: `=` and four base64 octets) are taken out of the
// text: the label may carry spaces and hyphens, the body is plain base64.
function splitArmouredBlock(text) {
  const lines = text
    .split(/\r?\n/)
    .filter((line) => !line.includes(":") && !line.startsWith("="));
  const block = splitPemBlocks(lines.join("\n"))[0];
  if (!block) {
    return undefined;
  }
  const data = block.body.replace(/[ \t]/g, "");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(data) || data.length % 4 !== 0) {
    return undefined;
  }
  return Buffer.from(data, "base64");
}
