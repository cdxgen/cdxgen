export declare const MAX_CHILDREN = 20000;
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
export declare function readTLV(der: Buffer, offset: number, end: number, depth?: number): object | undefined;
/**
 * Read the children of a constructed element.
 *
 * @param {Buffer} der input buffer
 * @param {object} parent TLV from readTLV
 * @returns {{items: object[], ok: boolean}} children read before the first
 *   malformed one; ok is false when the content is not a clean run of TLVs
 */
export declare function readChildren(der: Buffer, parent: object): {
    items: object[];
    ok: boolean;
};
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
export declare function containsBER(der: Buffer, element: object, extensionValues?: object[]): boolean;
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
export declare function readOID(der: Buffer, start: number, end: number, maxBytes?: number): string | undefined;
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
export declare function readStrictOID(der: Buffer, start: number, end: number): string | undefined;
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
export declare function oidOf(der: Buffer, tlv: object, maxBytes?: number): string | undefined;
/**
 * The OID of an OBJECT IDENTIFIER TLV, or of the first element of an
 * AlgorithmIdentifier-like SEQUENCE, decoded the way the strict reference
 * decodes it ({@link readStrictOID}).
 *
 * @param {Buffer} der input buffer
 * @param {object} tlv OID TLV, or a SEQUENCE whose first element is one
 * @returns {string|undefined} dotted OID
 */
export declare function strictOidOf(der: Buffer, tlv: object): string | undefined;
/**
 * Value of an INTEGER's content octets (two's complement).
 *
 * @param {Buffer} der input buffer
 * @param {object} tlv INTEGER TLV
 * @returns {bigint|undefined} the value
 */
export declare function readInteger(der: Buffer, tlv: object): bigint | undefined;
/**
 * Significant bit length of a positive INTEGER's content.
 *
 * @param {bigint} value positive value
 * @returns {number} bits
 */
export declare function bitLength(value: bigint): number;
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
export declare function decodeAsn1String(tag: number, bytes: Buffer): string;
/**
 * Whether a directory string value is valid for its ASN.1 string type, by
 * the rules Go's crypto/x509 applies when it parses a name.
 *
 * @param {number} tag ASN.1 tag
 * @param {Buffer} bytes content octets
 * @returns {boolean} false when a strict parser refuses the value
 */
export declare function isValidNameString(tag: number, bytes: Buffer): boolean;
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
export declare function parseName(der: Buffer, nameTlv: object): {
    rdns: object[][];
    ok: boolean;
};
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
export declare function renderName(rdns: object[][]): string;
//# sourceMappingURL=derWalk.d.ts.map