// Adversarial certificate lab for cdxgen issue #4929.
// Every certificate is signed by lab-ca (RSA-2048, sha256WithRSAEncryption);
// the TBS is assembled by hand so one field at a time can be bent.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import { mkdirSync, writeFileSync, existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

const out = process.argv[2] || "lab";
mkdirSync(join(out, "single"), { recursive: true });

// ---- DER builder ----
function len(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag, ...parts) => { const c = Buffer.concat(parts.map((p) => Buffer.isBuffer(p) ? p : Buffer.from(p))); return Buffer.concat([Buffer.from([tag]), len(c.length), c]); };
const seq = (...p) => tlv(0x30, ...p);
const set = (...p) => tlv(0x31, ...p);
const ctx = (n, ...p) => tlv(0xa0 + n, ...p);
const octet = (b) => tlv(0x04, b);
const bitstr = (b, unused = 0) => tlv(0x03, Buffer.from([unused]), b);
const NULL = Buffer.from([0x05, 0x00]);
function oid(dotted) {
  const arcs = dotted.split(".").map((a) => BigInt(a));
  const body = [];
  const enc = (v) => { const out = [Number(v & 0x7fn)]; v >>= 7n; while (v > 0n) { out.unshift(Number(v & 0x7fn) | 0x80); v >>= 7n; } return out; };
  body.push(...enc(arcs[0] * 40n + arcs[1]));
  for (const a of arcs.slice(2)) body.push(...enc(a));
  return tlv(0x06, Buffer.from(body));
}
function intBig(v) {
  v = BigInt(v);
  if (v === 0n) return tlv(0x02, Buffer.from([0]));
  if (v > 0n) {
    let hex = v.toString(16); if (hex.length % 2) hex = "0" + hex;
    let b = Buffer.from(hex, "hex"); if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
    return tlv(0x02, b);
  }
  // two's complement
  let bytes = 1; while (-(1n << BigInt(bytes * 8 - 1)) > v) bytes++;
  const tc = (1n << BigInt(bytes * 8)) + v; let hex = tc.toString(16).padStart(bytes * 2, "0");
  return tlv(0x02, Buffer.from(hex, "hex"));
}
const intRaw = (b) => tlv(0x02, b);
const utf8 = (s) => tlv(0x0c, Buffer.from(s, "utf8"));
const printable = (s) => tlv(0x13, Buffer.from(s, "latin1"));
const ia5 = (s) => tlv(0x16, Buffer.from(s, "latin1"));
const utc = (s) => tlv(0x17, Buffer.from(s, "latin1"));
const gen = (s) => tlv(0x18, Buffer.from(s, "latin1"));
const bool = (v) => tlv(0x01, Buffer.from([v ? 0xff : 0x00]));
const rdn = (type, value) => set(seq(oid(type), value));
const cn = (s) => seq(rdn("2.5.4.3", utf8(s)));
const ext = (id, value, critical) => seq(oid(id), ...(critical === undefined ? [] : [bool(critical)]), octet(value));

// ---- keys ----
const caKey = generateKeyPairSync("rsa", { modulusLength: 2048 });
const caSpki = caKey.publicKey.export({ type: "spki", format: "der" });
const caName = cn("lab-ca");
const sha256WithRSA = seq(oid("1.2.840.113549.1.1.11"), NULL);
const rsaSpki = (n, e, params = NULL) => seq(seq(oid("1.2.840.113549.1.1.1"), ...(params ? [params] : [])), bitstr(seq(intBig(n), intBig(e))));
const rsaKey = generateKeyPairSync("rsa", { modulusLength: 2048 });
const rsaJwk = rsaKey.publicKey.export({ format: "jwk" });
const N = BigInt("0x" + Buffer.from(rsaJwk.n, "base64url").toString("hex"));
const goodRsaSpki = rsaKey.publicKey.export({ type: "spki", format: "der" });
const ecDer = (curve) => generateKeyPairSync("ec", { namedCurve: curve }).publicKey.export({ type: "spki", format: "der" });
const opensslSpki = (keyAlg, opts) => { try { return generateKeyPairSync(keyAlg, opts).publicKey.export({ type: "spki", format: "der" }); } catch { return undefined; } };

const ski = (spki) => createHash("sha1").update(spki).digest();
const caSki = ski(caSpki);
function defaultExts(spki) {
  return [
    ext("2.5.29.19", seq(), true),
    ext("2.5.29.15", bitstr(Buffer.from([0x05]), 0) /* placeholder overwritten */, true),
  ];
}
function tbs({ version = 2, serial = intBig(0x1234567890n), sigAlg = sha256WithRSA, issuer = caName, notBefore = utc("260101000000Z"), notAfter = gen("20361231000000Z"), subject, spki = goodRsaSpki, exts, extra = [] }) {
  const parts = [];
  if (version !== null) parts.push(ctx(0, intBig(version)));
  parts.push(serial, sigAlg, issuer, seq(notBefore, notAfter), subject, spki, ...extra);
  const e = exts === undefined ? [ext("2.5.29.35", seq(tlv(0x80, caSki))), ext("2.5.29.14", octet(ski(spki))), ext("2.5.29.17", seq(tlv(0x82, Buffer.from("lab.example"))))] : exts;
  if (e && e.length) parts.push(ctx(3, seq(...e)));
  return seq(...parts);
}
function certificate(tbsDer, { outerSigAlg = sha256WithRSA } = {}) {
  const sig = sign("sha256", tbsDer, caKey.privateKey);
  return seq(tbsDer, outerSigAlg, bitstr(sig));
}
const pem = (der, label = "CERTIFICATE") => `-----BEGIN ${label}-----\n${der.toString("base64").match(/.{1,64}/g).join("\n")}\n-----END ${label}-----\n`;

const cases = {};
const add = (name, opts, certOpts) => { cases[name] = certificate(tbs({ subject: cn(name), ...opts }), certOpts); };

add("good-rsa", {});
cases["lab-ca"] = certificate(tbs({ subject: caName, spki: caSpki, exts: [ext("2.5.29.19", seq(bool(true)), true), ext("2.5.29.14", octet(caSki))] }));
// RSA key shape
add("rsa-exp-2p64plus1", { spki: rsaSpki(N, (1n << 64n) + 1n) });
add("rsa-exp-2p31plus1", { spki: rsaSpki(N, (1n << 31n) + 1n) });
add("rsa-exp-2p255plus1", { spki: rsaSpki(N, (1n << 255n) + 1n) });
add("rsa-exp-2p256plus1", { spki: rsaSpki(N, (1n << 256n) + 1n) });
add("rsa-exp-3", { spki: rsaSpki(N, 3n) });
add("rsa-exp-1", { spki: rsaSpki(N, 1n) });
add("rsa-exp-even", { spki: rsaSpki(N, 65536n) });
add("rsa-exp-negative", { spki: rsaSpki(N, -65537n) });
add("rsa-no-null", { spki: rsaSpki(N, 65537n, null) });
add("rsa-params-oid", { spki: rsaSpki(N, 65537n, oid("1.2.3.4")) });
add("rsa-modulus-negative", { spki: seq(seq(oid("1.2.840.113549.1.1.1"), NULL), bitstr(seq(intRaw(Buffer.from("ff" + "11".repeat(255), "hex")), intBig(65537)))) });
add("rsa-512", { spki: rsaSpki(BigInt("0x" + "c" + "3".repeat(126) + "5"), 65537n) });
add("rsa-16384", { spki: rsaSpki(BigInt("0x" + "c" + "5".repeat(4094) + "b"), 65537n) });
add("rsa-bitstring-unused-bits", { spki: seq(seq(oid("1.2.840.113549.1.1.1"), NULL), bitstr(seq(intBig(N), intBig(65537)), 1)) });
add("rsa-trailing-in-bitstring", { spki: seq(seq(oid("1.2.840.113549.1.1.1"), NULL), bitstr(Buffer.concat([seq(intBig(N), intBig(65537)), Buffer.from([0, 0])]))) });
// Other key types
const ecSpki = (curveOid, point) => seq(seq(oid("1.2.840.10045.2.1"), oid(curveOid)), bitstr(point));
const p256 = ecDer("prime256v1");
add("ec-p256", { spki: p256 });
for (const [name, curve] of [["ec-brainpoolP256r1", "brainpoolP256r1"], ["ec-brainpoolP384r1", "brainpoolP384r1"], ["ec-brainpoolP512r1", "brainpoolP512r1"], ["ec-secp256k1", "secp256k1"], ["ec-sm2", "SM2"], ["ec-p192", "prime192v1"], ["ec-p224", "secp224r1"]]) {
  const spki = opensslSpki("ec", { namedCurve: curve });
  if (spki) add(name, { spki }); else console.error("skip", name);
}
// Explicit curve parameters: take P-256's point, explicit ECParameters (RFC 3279)
{
  const p = BigInt("0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
  const a = p - 3n;
  const b = BigInt("0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
  const G = Buffer.from("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", "hex");
  const n = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
  const params = seq(intBig(1), seq(oid("1.2.840.10045.1.1"), intBig(p)), seq(octet(Buffer.from(a.toString(16), "hex")), octet(Buffer.from(b.toString(16), "hex"))), octet(G), intBig(n), intBig(1));
  const point = p256.subarray(p256.length - 65);
  add("ec-explicit-p256", { spki: seq(seq(oid("1.2.840.10045.2.1"), params), bitstr(point)) });
  add("ec-unknown-curve-oid", { spki: ecSpki("1.3.6.1.4.1.99999.1", point) });
  add("ec-point-off-curve", { spki: ecSpki("1.2.840.10045.3.1.7", Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 1)])) });
  add("ec-compressed-point", { spki: ecSpki("1.2.840.10045.3.1.7", Buffer.concat([Buffer.from([2]), point.subarray(1, 33)])) });
}
for (const [name, alg, opts] of [["ed25519", "ed25519"], ["ed448", "ed448"], ["x25519", "x25519"], ["x448", "x448"], ["dsa-2048", "dsa", { modulusLength: 2048, divisorLength: 256 }], ["rsa-pss-spki", "rsa-pss", { modulusLength: 2048 }], ["ml-dsa-65", "ml-dsa-65"], ["slh-dsa-sha2-128s", "slh-dsa-sha2-128s"], ["ml-kem-768", "ml-kem-768"]]) {
  const spki = opensslSpki(alg, opts);
  if (spki) add(name, { spki }); else console.error("skip", name);
}
add("gost2012-256", { spki: seq(seq(oid("1.2.643.7.1.1.1.1"), seq(oid("1.2.643.7.1.2.1.1.1"), oid("1.2.643.7.1.1.2.2"))), bitstr(octet(Buffer.alloc(64, 7)))) });
add("unknown-key-oid", { spki: seq(seq(oid("1.3.6.1.4.1.99999.2")), bitstr(Buffer.alloc(32, 9))) });
// Public keys that Go's parser refuses beyond the RSA and EC cases above:
// non-minimal INTEGERs (checkASN1Integer), Ed25519 and X25519 with parameters
// or the wrong length, ML-DSA of the wrong length, and DSA with absent or
// non-positive parameters. Go does not look inside Ed448 and X448 keys, so
// ed448-params is the control that stays parsed.
{
  const modulus = Buffer.from(N.toString(16).padStart(512, "0"), "hex");
  const rsaAlg = seq(oid("1.2.840.113549.1.1.1"), NULL);
  add("rsa-modulus-nonminimal", { spki: seq(rsaAlg, bitstr(seq(intRaw(Buffer.concat([Buffer.from([0, 0]), modulus])), intBig(65537)))) });
  add("rsa-exponent-nonminimal", { spki: seq(rsaAlg, bitstr(seq(intBig(N), intRaw(Buffer.from([0, 1, 0, 1]))))) });
  const edwards = (keyOid, size, params) => seq(seq(oid(keyOid), ...(params ? [params] : [])), bitstr(Buffer.alloc(size, 5)));
  add("ed25519-params", { spki: edwards("1.3.101.112", 32, NULL) });
  add("ed25519-short", { spki: edwards("1.3.101.112", 31) });
  add("x25519-params", { spki: edwards("1.3.101.110", 32, NULL) });
  add("x25519-short", { spki: edwards("1.3.101.110", 31) });
  add("ed448-params", { spki: edwards("1.3.101.113", 57, NULL) });
  add("ml-dsa-65-short", { spki: edwards("2.16.840.1.101.3.4.3.18", 1951) });
  const dsaP = (1n << 2047n) | 0x1234567890abcdefn;
  const dsaQ = (1n << 255n) | 0x10001n;
  const dsaY = (1n << 2040n) | 0xfedcba987654321n;
  const dsa = (params) => seq(seq(oid("1.2.840.10040.4.1"), ...(params ? [params] : [])), bitstr(intBig(dsaY)));
  add("dsa-params-absent", { spki: dsa(null) });
  add("dsa-nonpositive-g", { spki: dsa(seq(intBig(dsaP), intBig(dsaQ), intBig(-2n))) });
}
// Serial number
add("serial-negative", { serial: intBig(-5) });
add("serial-zero", { serial: intBig(0) });
add("serial-21-octets", { serial: intRaw(Buffer.from("01" + "ab".repeat(20), "hex")) });
add("serial-40-octets", { serial: intRaw(Buffer.from("01" + "cd".repeat(39), "hex")) });
add("serial-nonminimal", { serial: intRaw(Buffer.from("0001", "hex")) });
// Version
add("version-1-with-extensions", { version: null });
add("version-1-no-extensions", { version: null, exts: null });
add("version-4", { version: 3 });
add("version-2-explicit", { version: 1, exts: null });
// Validity
add("utctime-no-seconds", { notBefore: utc("2601010000Z") });
add("utctime-offset", { notBefore: utc("260101000000+0100") });
add("generalized-fraction", { notAfter: gen("20361231000000.5Z") });
add("generalized-before-2050", { notBefore: gen("20260101000000Z") });
add("utctime-no-z", { notBefore: utc("260101000000") });
// Names
add("name-printable-at", { subject: seq(rdn("2.5.4.3", printable("bad@printable"))) });
add("name-printable-underscore", { subject: seq(rdn("2.5.4.3", printable("bad_printable"))) });
add("name-utf8-invalid", { subject: seq(rdn("2.5.4.3", tlv(0x0c, Buffer.from([0x62, 0xff, 0xfe, 0x61])))) });
add("name-bmp-odd", { subject: seq(rdn("2.5.4.3", tlv(0x1e, Buffer.from([0, 0x62, 0])))) });
add("name-t61", { subject: seq(rdn("2.5.4.3", tlv(0x14, Buffer.from("t61-name\xe9", "latin1")))) });
add("name-empty-subject", { subject: seq(), exts: [ext("2.5.29.17", seq(tlv(0x82, Buffer.from("empty.example"))), true)] });
add("name-ia5-high", { subject: seq(rdn("1.2.840.113549.1.9.1", tlv(0x16, Buffer.from([0x61, 0xe9, 0x40, 0x62])))) });
// Name strings where Go and a naive reader differ: Go accepts a NUL in a
// UTF8String, '*' and '&' in a PrintableString and a trailing U+0000 in a
// BMPString, and refuses BMP surrogates and noncharacters. Go prints the
// attribute types it has no short name for (DC, UID) as dotted OIDs, prints a
// non-string value of such a type as '#' and the hex of its DER, and leaves a
// non-string value of a named type (O here) out.
add("name-utf8-nul", { subject: seq(rdn("2.5.4.3", tlv(0x0c, Buffer.from("name-utf8-nul\0end", "latin1")))) });
add("name-printable-star-amp", { subject: seq(rdn("2.5.4.3", printable("*.name-printable-star-amp&co"))) });
add("name-bmp-terminated", { subject: seq(rdn("2.5.4.3", tlv(0x1e, Buffer.concat([Buffer.from("name-bmp-terminated", "utf16le").swap16(), Buffer.from([0, 0])])))) });
add("name-bmp-surrogate", { subject: seq(rdn("2.5.4.3", tlv(0x1e, Buffer.from([0, 0x78, 0xd8, 0x00])))) });
add("name-bmp-noncharacter", { subject: seq(rdn("2.5.4.3", tlv(0x1e, Buffer.from([0, 0x78, 0xff, 0xff])))) });
add("name-dc-uid", { subject: seq(rdn("0.9.2342.19200300.100.1.25", ia5("example")), rdn("0.9.2342.19200300.100.1.25", ia5("com")), rdn("0.9.2342.19200300.100.1.1", utf8("u1")), rdn("2.5.4.3", utf8("name-dc-uid"))) });
add("name-nonstring-values", { subject: seq(rdn("1.3.6.1.4.1.99999.5", intBig(5)), rdn("2.5.4.10", intBig(7)), rdn("2.5.4.3", utf8("name-nonstring-values"))) });
// Extensions
const aki = ext("2.5.29.35", seq(tlv(0x80, caSki)));
add("ext-duplicate", { exts: [ext("2.5.29.19", seq(), true), ext("2.5.29.19", seq(), true), aki] });
add("ext-san-ip-5-bytes", { exts: [ext("2.5.29.17", seq(tlv(0x87, Buffer.from([1, 2, 3, 4, 5])))), aki] });
add("ext-san-email-nonascii", { exts: [ext("2.5.29.17", seq(tlv(0x81, Buffer.from([0x61, 0xe9, 0x40, 0x62])))), aki] });
add("ext-san-uri-space", { exts: [ext("2.5.29.17", seq(tlv(0x86, Buffer.from("http://bad uri.example/ x")))), aki] });
add("ext-san-uri-percent", { exts: [ext("2.5.29.17", seq(tlv(0x86, Buffer.from("http://example.com/%zz")))), aki] });
add("ext-san-empty-seq", { exts: [ext("2.5.29.17", seq()), aki] });
add("ext-keyusage-empty", { exts: [ext("2.5.29.15", tlv(0x03, Buffer.alloc(0)), true), aki] });
add("ext-keyusage-bad-unused", { exts: [ext("2.5.29.15", tlv(0x03, Buffer.from([9, 0x80])), true), aki] });
add("ext-basic-constraints-negative", { exts: [ext("2.5.29.19", seq(bool(true), intBig(-1)), true), aki] });
add("ext-critical-false-explicit", { exts: [ext("2.5.29.19", seq(), false), aki] });
add("ext-unknown-critical", { exts: [ext("1.3.6.1.4.1.99999.3", seq(), true), aki] });
add("ext-name-constraints-bad", { exts: [ext("2.5.29.30", seq(ctx(0, seq(tlv(0x87, Buffer.from([1, 2, 3]))))), true), aki] });
add("ext-policy-oid-huge-arc", { exts: [ext("2.5.29.32", seq(seq(oid("1.2.3.18446744073709551617")))), aki] });
add("ext-eku-empty", { exts: [ext("2.5.29.37", seq()), aki] });
add("ext-aia-bad", { exts: [ext("1.3.6.1.5.5.7.1.1", seq(seq(oid("1.3.6.1.5.5.7.48.1"), tlv(0x86, Buffer.from("http://ocsp bad/"))))), aki] });
add("ext-crldp-bad", { exts: [ext("2.5.29.31", octet(Buffer.from("x"))), aki] });
add("ext-not-sequence", { exts: [ext("2.5.29.19", Buffer.from([0x05, 0x00]), true), aki] });
add("ext-ski-not-octet", { exts: [ext("2.5.29.14", Buffer.from([0x05, 0x00])), aki] });
// Signature algorithm mismatch / unknown
add("sigalg-mismatch", {}, { outerSigAlg: seq(oid("1.2.840.113549.1.1.5"), NULL) });
add("sigalg-unknown", { sigAlg: seq(oid("1.3.6.1.4.1.99999.4")) }, { outerSigAlg: seq(oid("1.3.6.1.4.1.99999.4")) });
add("sigalg-no-null", { sigAlg: seq(oid("1.2.840.113549.1.1.11")) }, { outerSigAlg: seq(oid("1.2.840.113549.1.1.11")) });
// BER lengths below the top two levels: inside a Name and inside an extension
// element. Go reads DER only, at every depth (the content of an extension
// value is a separate OCTET STRING and is not looked at).
const berLength = (tag, ...parts) => { const c = Buffer.concat(parts); return Buffer.concat([Buffer.from([tag, 0x81, c.length]), c]); };
add("ber-in-name", { subject: seq(set(seq(oid("2.5.4.3"), berLength(0x0c, Buffer.from("ber-in-name"))))) });
add("ber-in-extension", { exts: [berLength(0x30, oid("2.5.29.19"), bool(true), octet(seq())), ext("2.5.29.35", seq(tlv(0x80, caSki)))] });
// Unique IDs
add("unique-ids", { extra: [tlv(0x81, Buffer.from([0, 1, 2])), tlv(0x82, Buffer.from([0, 3, 4]))] });
// Encoding
{
  const good = certificate(tbs({ subject: cn("trailing-data-in-der") }));
  cases["trailing-data-in-der"] = Buffer.concat([good, Buffer.from([0, 0])]);
  const base = certificate(tbs({ subject: cn("ber-long-length") }));
  // Re-encode outer length with a non-minimal 0x83 form
  const inner = base.subarray(base[1] === 0x82 ? 4 : 2);
  cases["ber-long-length"] = Buffer.concat([Buffer.from([0x30, 0x83, 0, (inner.length >> 8) & 0xff, inner.length & 0xff]), inner]);
  cases["ber-indefinite"] = Buffer.concat([Buffer.from([0x30, 0x80]), inner, Buffer.from([0, 0])]);
}

for (const [name, der] of Object.entries(cases)) {
  writeFileSync(join(out, "single", `${name}.crt`), pem(der));
  writeFileSync(join(out, "single", `${name}.der`), der);
}
writeFileSync(join(out, "manifest.json"), JSON.stringify(Object.fromEntries(Object.entries(cases).map(([k, v]) => [k, createHash("sha256").update(v).digest("hex")])), null, 1));
console.log(Object.keys(cases).length, "certificates");
