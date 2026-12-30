// Byte-level readers shared by the certificate readers: a tag-length-value
// reader that accepts BER (non-minimal long-form lengths and indefinite
// lengths, which OpenSSL reads), object identifiers, ASN.1 string decoding
// and the rendering of distinguished names the way Go's pkix.Name.String()
// prints them. Nothing here throws; malformed input yields undefined.
// X.690 (BER/DER) and RFC 5280 section 4.1.2.4 (names).

// An OBJECT IDENTIFIER longer than this is not decoded by readOID: the
// readers that use it have no reference that reads an OID of any length,
// so the cap is what keeps the dotted name it renders bounded. The longest
// form it caters for, a UUID arc (2.25.<128-bit>), is 20 content bytes;
// enterprise policy OIDs stay under 40.
const MAX_OID_BYTES = 64;
// Nesting of indefinite-length constructed encodings that is followed.
const MAX_INDEFINITE_DEPTH = 8;
// Children read from one constructed element.
export const MAX_CHILDREN = 20000;

/**
 * Read one tag-length-value header. Multi-byte tags are rejected (none of
 * the fields walked use them). Long-form lengths of up to four octets are
 * accepted, including non-minimal ones; an indefinite length is followed to
 * its end-of-contents marker.
 *
 * @param {Buffer} der input buffer
 * @param {number} offset start of the TLV
 * @param {number} end exclusive end
 * @param {number} [depth] indefinite-length nesting so far
 * @returns {object|undefined} `{tag, constructed, start, contentStart, contentEnd, next, ber}` or undefined on malformed input; `ber` is true when the encoding is not DER
 */
export function readTLV(der, offset, end, depth = 0) {
  if (offset < 0 || offset + 2 > end) {
    return undefined;
  }
  const tag = der[offset];
  if ((tag & 0x1f) === 0x1f) {
    return undefined;
  }
  const constructed = (tag & 0x20) !== 0;
  const firstLengthByte = der[offset + 1];
  if (firstLengthByte === 0x80) {
    if (!constructed || depth >= MAX_INDEFINITE_DEPTH) {
      return undefined;
    }
    let cursor = offset + 2;
    let children = 0;
    while (cursor + 2 <= end) {
      if (der[cursor] === 0 && der[cursor + 1] === 0) {
        return {
          tag,
          constructed,
          start: offset,
          contentStart: offset + 2,
          contentEnd: cursor,
          next: cursor + 2,
          ber: true,
        };
      }
      if (++children > MAX_CHILDREN) {
        return undefined;
      }
      const child = readTLV(der, cursor, end, depth + 1);
      if (!child) {
        return undefined;
      }
      cursor = child.next;
    }
    return undefined;
  }
  let headerSize = 2;
  let length;
  let ber = false;
  if (firstLengthByte < 0x80) {
    length = firstLengthByte;
  } else {
    const lengthBytes = firstLengthByte & 0x7f;
    if (lengthBytes > 4 || offset + 2 + lengthBytes > end) {
      return undefined;
    }
    length = 0;
    for (let i = 0; i < lengthBytes; i++) {
      length = length * 256 + der[offset + 2 + i];
    }
    headerSize = 2 + lengthBytes;
    // DER (X.690 10.1) wants the shortest form.
    ber = length < 0x80 || der[offset + 2] === 0;
  }
  if (length > end - offset - headerSize) {
    return undefined;
  }
  return {
    tag,
    constructed,
    start: offset,
    contentStart: offset + headerSize,
    contentEnd: offset + headerSize + length,
    next: offset + headerSize + length,
    ber,
  };
}

/**
 * Read the children of a constructed element.
 *
 * @param {Buffer} der input buffer
 * @param {object} parent TLV from readTLV
 * @returns {{items: object[], ok: boolean}} children read before the first
 *   malformed one; ok is false when the content is not a clean run of TLVs
 */
export function readChildren(der, parent) {
  const items = [];
  let cursor = parent.contentStart;
  while (cursor < parent.contentEnd) {
    if (items.length >= MAX_CHILDREN) {
      return { items, ok: false };
    }
    const child = readTLV(der, cursor, parent.contentEnd);
    if (!child) {
      return { items, ok: false };
    }
    items.push(child);
    cursor = child.next;
  }
  return { items, ok: true };
}

// Elements visited by containsBER, as trustinspector's maxCertElements.
const MAX_BER_ELEMENTS = 20000;
// Nesting followed by containsBER (twice trustinspector's maxTLVDepth).
const MAX_BER_DEPTH = 64;

/**
 * Whether an element, or any element inside it, uses a BER-only length form
 * (a non-minimal long form or an indefinite length). Go's parser reads DER
 * only, at every depth, so this is what makes a certificate `non-der-encoding`.
 * Primitive content is not descended into, except the extension values named
 * in `extensionValues`, one `{start, end}` span of extnValue content each:
 * their DER is what the reference reads inside an extension, so a BER length
 * there refuses the certificate the way one anywhere else does. The other
 * primitive OCTET STRINGs and BIT STRINGs of a certificate (a public key, a
 * signature) stay undescended, since they hold no DER the reference reads.
 *
 * @param {Buffer} der input buffer
 * @param {object} element TLV from readTLV
 * @param {object[]} [extensionValues] extnValue content spans to descend into
 * @returns {boolean} true when any visited element is BER-encoded
 */
export function containsBER(der, element, extensionValues) {
  let budget = MAX_BER_ELEMENTS;
  const inside = new Map(
    (extensionValues ?? []).map((span) => [span.start, span.end]),
  );
  const visit = (parent, depth) => {
    if (parent.ber) {
      return true;
    }
    const into =
      parent.constructed ||
      (parent.tag === 0x04 &&
        inside.get(parent.contentStart) === parent.contentEnd);
    if (!into || depth > MAX_BER_DEPTH) {
      return false;
    }
    let cursor = parent.contentStart;
    while (cursor < parent.contentEnd) {
      if (--budget < 0) {
        return false;
      }
      const child = readTLV(der, cursor, parent.contentEnd);
      if (!child) {
        return false;
      }
      if (visit(child, depth + 1)) {
        return true;
      }
      cursor = child.next;
    }
    return false;
  };
  return visit(element, 0);
}

// The value of one base-128 subidentifier, most significant digit first,
// spelled by digits[start:end]. The digits are joined in halves, the high
// digits shifted over the width of the low digits and or-ed with them,
// instead of one shift per digit: a shift per digit allocates a BigInt as
// long as everything read so far, which costs time quadratic in the number
// of digits. Joining in halves touches a linear amount of BigInt per level
// of the recursion, so the join stays close to linear in the digits.
function subidentifierValue(digits, start, end) {
  if (end - start === 1) {
    return BigInt(digits[start]);
  }
  const mid = (start + end) >> 1;
  const low = subidentifierValue(digits, mid, end);
  return (
    (subidentifierValue(digits, start, mid) << BigInt(7 * (end - mid))) | low
  );
}

/**
 * Decode OBJECT IDENTIFIER content octets (X.690 section 8.19). Content
 * longer than `maxBytes` is not decoded. The subidentifier values are
 * joined near-linearly, so even an uncapped read stays close to linear in
 * the content; the cap keeps the dotted name the readers without a
 * reference that reads an OID of any length render bounded.
 *
 * @param {Buffer} der input buffer
 * @param {number} start content start
 * @param {number} end content end
 * @param {number} [maxBytes] longest content decoded, MAX_OID_BYTES by
 *   default; a caller the reference reads OIDs of any length for passes
 *   Infinity
 * @returns {string|undefined} dotted OID
 */
export function readOID(der, start, end, maxBytes = MAX_OID_BYTES) {
  if (start >= end || end - start > maxBytes) {
    return undefined;
  }
  const arcs = [];
  // BigInt: arcs such as UUID OIDs (2.25.<128-bit>) exceed 2^53.
  const digits = [];
  for (let i = start; i < end; i++) {
    const byte = der[i];
    digits.push(byte & 0x7f);
    if (byte & 0x80) {
      continue;
    }
    arcs.push(subidentifierValue(digits, 0, digits.length));
    digits.length = 0;
  }
  if (digits.length > 0 || arcs.length === 0) {
    return undefined;
  }
  // X.690 8.19.4: the first subidentifier packs the first two arcs; the
  // first arc is at most 2, and under 2 the second can exceed 39.
  const first = arcs[0] < 40n ? 0n : arcs[0] < 80n ? 1n : 2n;
  return [first, arcs[0] - first * 40n, ...arcs.slice(1)].join(".");
}

/**
 * Decode OBJECT IDENTIFIER content octets the way the strict reference
 * reads them (ReadASN1ObjectIdentifier with readBase128Int, the vendored
 * cryptobyte): the content is not empty, a subidentifier is at most five
 * base-128 digits, its value stays under 1<<24 before the last shift so it
 * is at most 2^31-1, its first octet is not 0x80, and the last
 * subidentifier is complete.
 *
 * @param {Buffer} der input buffer
 * @param {number} start content start
 * @param {number} end content end
 * @returns {string|undefined} dotted OID
 */
export function readStrictOID(der, start, end) {
  if (start >= end) {
    return undefined;
  }
  const arcs = [];
  let acc = 0;
  let digits = 0;
  for (let i = start; i < end; i++) {
    const byte = der[i];
    if (digits === 5) {
      return undefined;
    }
    if (acc >= 1 << 24) {
      return undefined;
    }
    acc = (acc << 7) | (byte & 0x7f);
    if (digits === 0 && byte === 0x80) {
      return undefined;
    }
    digits++;
    if (byte & 0x80) {
      continue;
    }
    arcs.push(acc);
    acc = 0;
    digits = 0;
  }
  if (digits !== 0 || arcs.length === 0) {
    return undefined;
  }
  // X.690 8.19.4: the first subidentifier packs the first two arcs; the
  // first arc is at most 2, and under 2 the second can exceed 39.
  const first = arcs[0] < 40 ? 0 : arcs[0] < 80 ? 1 : 2;
  return [first, arcs[0] - first * 40, ...arcs.slice(1)].join(".");
}

/**
 * The OID of an OBJECT IDENTIFIER TLV, or of the first element of an
 * AlgorithmIdentifier-like SEQUENCE.
 *
 * @param {Buffer} der input buffer
 * @param {object} tlv OID TLV, or a SEQUENCE whose first element is one
 * @param {number} [maxBytes] longest OID content decoded, passed to
 *   {@link readOID}
 * @returns {string|undefined} dotted OID
 */
export function oidOf(der, tlv, maxBytes = MAX_OID_BYTES) {
  if (!tlv) {
    return undefined;
  }
  if (tlv.tag === 0x06) {
    return readOID(der, tlv.contentStart, tlv.contentEnd, maxBytes);
  }
  if (tlv.tag === 0x30) {
    const first = readTLV(der, tlv.contentStart, tlv.contentEnd);
    return first?.tag === 0x06
      ? readOID(der, first.contentStart, first.contentEnd, maxBytes)
      : undefined;
  }
  return undefined;
}

/**
 * The OID of an OBJECT IDENTIFIER TLV, or of the first element of an
 * AlgorithmIdentifier-like SEQUENCE, decoded the way the strict reference
 * decodes it ({@link readStrictOID}).
 *
 * @param {Buffer} der input buffer
 * @param {object} tlv OID TLV, or a SEQUENCE whose first element is one
 * @returns {string|undefined} dotted OID
 */
export function strictOidOf(der, tlv) {
  if (!tlv) {
    return undefined;
  }
  if (tlv.tag === 0x06) {
    return readStrictOID(der, tlv.contentStart, tlv.contentEnd);
  }
  if (tlv.tag === 0x30) {
    const first = readTLV(der, tlv.contentStart, tlv.contentEnd);
    return first?.tag === 0x06
      ? readStrictOID(der, first.contentStart, first.contentEnd)
      : undefined;
  }
  return undefined;
}

/**
 * Value of an INTEGER's content octets (two's complement).
 *
 * @param {Buffer} der input buffer
 * @param {object} tlv INTEGER TLV
 * @returns {bigint|undefined} the value
 */
export function readInteger(der, tlv) {
  if (tlv?.tag !== 0x02 || tlv.contentEnd <= tlv.contentStart) {
    return undefined;
  }
  const length = tlv.contentEnd - tlv.contentStart;
  if (length > 4096 + 8) {
    return undefined;
  }
  let value = 0n;
  for (let i = tlv.contentStart; i < tlv.contentEnd; i++) {
    value = (value << 8n) | BigInt(der[i]);
  }
  if (der[tlv.contentStart] & 0x80) {
    value -= 1n << BigInt(length * 8);
  }
  return value;
}

/**
 * Significant bit length of a positive INTEGER's content.
 *
 * @param {bigint} value positive value
 * @returns {number} bits
 */
export function bitLength(value) {
  return value > 0n ? value.toString(2).length : 0;
}

// ---------------------------------------------------------------------------
// Strings and names
// ---------------------------------------------------------------------------

const utf8Decoder = new TextDecoder("utf-8", {
  fatal: false,
  ignoreBOM: true,
});
const utf8Strict = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * Decode a directory string the way the shared contract says: UTF8,
 * Printable, IA5, Numeric and Visible strings as UTF-8 with U+FFFD for
 * invalid sequences; T61 as Latin-1; BMP as UTF-16BE with a dangling odd
 * byte as U+FFFD; Universal as UTF-32BE; any other tag as lowercase hex.
 *
 * @param {number} tag ASN.1 tag
 * @param {Buffer} bytes content octets
 * @returns {string} decoded text
 */
export function decodeAsn1String(tag, bytes) {
  switch (tag) {
    case 0x0c:
    case 0x13:
    case 0x16:
    case 0x12:
    case 0x1a:
      return utf8Decoder.decode(bytes);
    case 0x14:
      return bytes.toString("latin1");
    case 0x1e: {
      let out = "";
      // Go drops one trailing U+0000 terminator of an even-length value.
      if (
        bytes.length >= 2 &&
        bytes.length % 2 === 0 &&
        bytes[bytes.length - 1] === 0 &&
        bytes[bytes.length - 2] === 0
      ) {
        bytes = bytes.subarray(0, bytes.length - 2);
      }
      const even = bytes.length - (bytes.length % 2);
      for (let i = 0; i < even; i += 2) {
        out += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
      }
      if (bytes.length % 2) {
        out += "�";
      }
      return out.toWellFormed();
    }
    case 0x1c: {
      let out = "";
      const aligned = bytes.length - (bytes.length % 4);
      for (let i = 0; i < aligned; i += 4) {
        const cp = bytes.readUInt32BE(i);
        out += cp <= 0x10ffff ? String.fromCodePoint(cp) : "�";
      }
      if (bytes.length % 4) {
        out += "�";
      }
      return out.toWellFormed();
    }
    default:
      return bytes.toString("hex");
  }
}

/**
 * Whether a directory string value is valid for its ASN.1 string type, by
 * the rules Go's crypto/x509 applies when it parses a name.
 *
 * @param {number} tag ASN.1 tag
 * @param {Buffer} bytes content octets
 * @returns {boolean} false when a strict parser refuses the value
 */
export function isValidNameString(tag, bytes) {
  switch (tag) {
    case 0x13:
      // Go's isPrintable: letters, digits, space and ' ( ) * + , - . / :
      // = ? plus & and *, which Go lets through although X.680 41.4 does not.
      return bytes.every(
        (b) =>
          (b >= 0x41 && b <= 0x5a) ||
          (b >= 0x61 && b <= 0x7a) ||
          (b >= 0x30 && b <= 0x39) ||
          b === 0x20 ||
          (b >= 0x26 && b <= 0x29) ||
          (b >= 0x2a && b <= 0x2f) ||
          b === 0x3a ||
          b === 0x3d ||
          b === 0x3f,
      );
    case 0x16:
      return bytes.every((b) => b < 0x80);
    case 0x0c:
      // utf8.Valid and nothing else: a NUL is a valid UTF8String character.
      try {
        utf8Strict.decode(bytes);
        return true;
      } catch {
        return false;
      }
    case 0x1e: {
      if (bytes.length % 2) {
        return false;
      }
      // Go refuses surrogates and the noncharacters U+FFFE, U+FFFF and
      // U+FDD0 to U+FDEF; a trailing U+0000 terminator is dropped first.
      let end = bytes.length;
      if (end >= 2 && bytes[end - 1] === 0 && bytes[end - 2] === 0) {
        end -= 2;
      }
      for (let i = 0; i < end; i += 2) {
        const point = (bytes[i] << 8) | bytes[i + 1];
        if (
          point === 0xfffe ||
          point === 0xffff ||
          (point >= 0xfdd0 && point <= 0xfdef) ||
          (point >= 0xd800 && point <= 0xdfff)
        ) {
          return false;
        }
      }
      return true;
    }
    case 0x12:
      return bytes.every((b) => (b >= 0x30 && b <= 0x39) || b === 0x20);
    default:
      return true;
  }
}

// The attribute types Go's pkix gives a short name (attributeTypeNames).
// Every other type prints as its dotted OID: Go has no DC or UID.
const ATTRIBUTE_NAMES = {
  "2.5.4.3": "CN",
  "2.5.4.5": "SERIALNUMBER",
  "2.5.4.6": "C",
  "2.5.4.7": "L",
  "2.5.4.8": "ST",
  "2.5.4.9": "STREET",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
  "2.5.4.17": "POSTALCODE",
};

// The string types Go's parser turns into a Go string: T61String,
// PrintableString, UTF8String, BMPString, IA5String and NumericString. Any
// other value type is kept raw (VisibleString and UniversalString included).
const GO_STRING_TAGS = new Set([0x14, 0x13, 0x0c, 0x1e, 0x16, 0x12]);

// Go's pkix.RDNSequence.String escaping: , + " \ < > ; always, # at the
// start and a space at either end. A NUL is not escaped.
function escapeNameValue(value) {
  let out = "";
  const points = [...value];
  points.forEach((ch, i) => {
    if (',+"\\<>;'.includes(ch)) {
      out += `\\${ch}`;
    } else if (ch === "#" && i === 0) {
      out += "\\#";
    } else if (ch === " " && (i === 0 || i === points.length - 1)) {
      out += "\\ ";
    } else {
      out += ch;
    }
  });
  return out;
}

/**
 * Parse a Name (RFC 5280 section 4.1.2.4) into relative distinguished names.
 *
 * @param {Buffer} der input buffer
 * @param {object} nameTlv the Name SEQUENCE
 * @returns {{rdns: object[][], ok: boolean}} each attribute is
 *   `{oid, tag, bytes, full}` (`full` is the whole value element); ok is
 *   false when the structure is damaged or a type OID does not decode the way
 *   the strict reference reads it (the attributes that can be read are kept)
 */
export function parseName(der, nameTlv) {
  const rdns = [];
  if (nameTlv?.tag !== 0x30) {
    return { rdns, ok: false };
  }
  const sets = readChildren(der, nameTlv);
  let ok = sets.ok;
  for (const set of sets.items) {
    if (set.tag !== 0x31) {
      ok = false;
      break;
    }
    const atvs = readChildren(der, set);
    ok = ok && atvs.ok;
    const rdn = [];
    for (const atv of atvs.items) {
      const parts = atv.tag === 0x30 ? readChildren(der, atv).items : [];
      if (parts.length < 2 || parts[0].tag !== 0x06) {
        ok = false;
        continue;
      }
      ok = ok && strictOidOf(der, parts[0]) !== undefined;
      rdn.push({
        oid: readOID(der, parts[0].contentStart, parts[0].contentEnd),
        tag: parts[1].tag,
        bytes: der.subarray(parts[1].contentStart, parts[1].contentEnd),
        full: der.subarray(parts[1].start, parts[1].next),
      });
    }
    rdns.push(rdn);
  }
  return { rdns, ok };
}

// Go's pkix.Name keeps these attributes in named fields and prints them in a
// fixed order (Name.ToRDNSequence), whatever order the certificate lists them
// in; every other attribute follows in the certificate's order.
const NAMED_ATTRIBUTE_ORDER = [
  "2.5.4.6", // country
  "2.5.4.8", // province
  "2.5.4.7", // locality
  "2.5.4.9", // street address
  "2.5.4.17", // postal code
  "2.5.4.10", // organization
  "2.5.4.11", // organizational unit
];
const COMMON_NAME = "2.5.4.3";
const SERIAL_NUMBER = "2.5.4.5";

/**
 * Render a parsed name like Go's `pkix.Name.String()`: every attribute whose
 * type Go keeps in a named field (country, province, locality, street
 * address, postal code, organization, organizational unit, common name and
 * serial number) is printed in that order, one relative name per type, after
 * the other attributes in the certificate's order; the whole sequence is
 * printed in reverse and joined by commas. Only the nine named types have
 * short names; any other type prints as a dotted OID, with a string value
 * escaped and any other value as `#` and the hex of its DER element. A
 * named attribute whose value is not a string type is not printed. The last
 * common name and serial number win, as in `Name.FillFromRDNSequence`. An
 * attribute whose type OID cannot be decoded is left out.
 *
 * @param {object[][]} rdns result of {@link parseName}
 * @returns {string} rendered name
 */
export function renderName(rdns) {
  const attributes = rdns.flat().filter((atv) => atv.oid);
  const isString = (atv) => GO_STRING_TAGS.has(atv.tag);
  const value = (atv) => decodeAsn1String(atv.tag, atv.bytes);
  const isNamed = (atv) =>
    atv.oid === COMMON_NAME ||
    atv.oid === SERIAL_NUMBER ||
    NAMED_ATTRIBUTE_ORDER.includes(atv.oid);
  const sequence = attributes
    .filter((atv) => !isNamed(atv))
    .map((atv) => [atv]);
  for (const oid of NAMED_ATTRIBUTE_ORDER) {
    const values = attributes.filter((atv) => atv.oid === oid && isString(atv));
    if (values.length) {
      sequence.push(values);
    }
  }
  for (const oid of [COMMON_NAME, SERIAL_NUMBER]) {
    const atv = attributes.findLast(
      (entry) => entry.oid === oid && isString(entry),
    );
    if (atv && value(atv).length) {
      sequence.push([atv]);
    }
  }
  const render = (atv) => {
    const shortName = ATTRIBUTE_NAMES[atv.oid];
    if (shortName) {
      return `${shortName}=${escapeNameValue(value(atv))}`;
    }
    if (isString(atv)) {
      return `${atv.oid}=${escapeNameValue(value(atv))}`;
    }
    // Go has no string for the value: a NULL prints as <nil>, anything else
    // as the hex of its DER encoding.
    return atv.tag === 0x05
      ? `${atv.oid}=<nil>`
      : `${atv.oid}=#${atv.full.toString("hex")}`;
  };
  return sequence
    .reverse()
    .map((rdn) => rdn.map(render).join("+"))
    .join(",");
}
