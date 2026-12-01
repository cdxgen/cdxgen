// The RSA grid for cdxgen issue 4929: 16 RSA public keys chosen by their
// numbers, each written 8 ways in its SubjectPublicKeyInfo, each way put in 8
// kinds of file. One manifest entry per file says what the file holds, what
// OpenSSL, LibreSSL and pyca/cryptography make of the key on the machine that
// ran this script, and what a CBOM must and must not say of it.
//
//   node generate.mjs [out]
//
// Needs Node.js 26. The containers need OpenSSL 3.2 or later (for -jdktrust)
// and keytool; set OPENSSL, KEYTOOL, OPENSSL4, LIBRESSL and PYCA_PYTHON to
// pick the tools. Every reader that is not found is recorded as "not run".
// The moduli come from a fixed seed, so manifest.json is the same on every
// run except for the tool versions. Only the grid CA key is random, and it is
// never written to disk: the certificates and everything signed by it differ
// from run to run, which no test depends on.
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = process.argv[2] || HERE;
const OPENSSL = process.env.OPENSSL || "openssl";
const KEYTOOL = process.env.KEYTOOL || "keytool";
const SEED = "cdxgen-4929-rsa-grid";

// ---- DER ----
function len(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag, ...parts) => {
  const c = Buffer.concat(parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(p))));
  return Buffer.concat([Buffer.from([tag]), len(c.length), c]);
};
const seq = (...p) => tlv(0x30, ...p);
const set = (...p) => tlv(0x31, ...p);
const ctx = (n, ...p) => tlv(0xa0 + n, ...p);
const octet = (b) => tlv(0x04, b);
const bitstr = (b, unused = 0) => tlv(0x03, Buffer.from([unused]), b);
const NULL = Buffer.from([0x05, 0x00]);
function oid(dotted) {
  const arcs = dotted.split(".").map((a) => BigInt(a));
  const enc = (v) => {
    const out = [Number(v & 0x7fn)];
    v >>= 7n;
    while (v > 0n) {
      out.unshift(Number(v & 0x7fn) | 0x80);
      v >>= 7n;
    }
    return out;
  };
  const body = [...enc(arcs[0] * 40n + arcs[1])];
  for (const a of arcs.slice(2)) body.push(...enc(a));
  return tlv(0x06, Buffer.from(body));
}
// Two's complement content of a positive number, shortest form.
function positiveBytes(v) {
  let hex = v.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  let b = Buffer.from(hex, "hex");
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return b;
}
const intBig = (v) => tlv(0x02, positiveBytes(BigInt(v)));
// The same INTEGER with one redundant leading 0x00 octet (not valid DER).
const intPadded = (v) => tlv(0x02, Buffer.from([0]), positiveBytes(BigInt(v)));
const utf8 = (s) => tlv(0x0c, Buffer.from(s, "utf8"));
const utc = (s) => tlv(0x17, Buffer.from(s, "latin1"));
const gen = (s) => tlv(0x18, Buffer.from(s, "latin1"));
const bool = (v) => tlv(0x01, Buffer.from([v ? 0xff : 0x00]));
const rdn = (type, value) => set(seq(oid(type), value));
const cn = (s) => seq(rdn("2.5.4.3", utf8(s)));
const ext = (id, value, critical) =>
  seq(oid(id), ...(critical === undefined ? [] : [bool(critical)]), octet(value));
const pem = (der, label = "CERTIFICATE") =>
  `-----BEGIN ${label}-----\n${der.toString("base64").match(/.{1,64}/g).join("\n")}\n-----END ${label}-----\n`;
const sha256 = (b) => createHash("sha256").update(b).digest("hex");

// ---- the 16 keys, from their numbers ----
function modulus(bits) {
  let stream = Buffer.alloc(0);
  for (let counter = 0; stream.length * 8 < bits; counter++) {
    stream = Buffer.concat([stream, createHash("sha256").update(`${SEED}:${bits}:${counter}`).digest()]);
  }
  let value = BigInt(`0x${stream.subarray(0, Math.ceil(bits / 8)).toString("hex")}`);
  value >>= BigInt(Math.ceil(bits / 8) * 8 - bits);
  // Exactly `bits` long, with the top two bits set as RSA key generators do,
  // and odd.
  return value | (3n << BigInt(bits - 2)) | 1n;
}
const E_LABELS = [
  ["e1", 1n],
  ["e3", 3n],
  ["e17", 17n],
  ["e65536", 65536n],
  ["e2p31p1", (1n << 31n) + 1n],
  ["e2p32p1", (1n << 32n) + 1n],
  ["e2p64p1", (1n << 64n) + 1n],
  ["e2p255p1", (1n << 255n) + 1n],
  ["e2p256p1", (1n << 256n) + 1n],
];
const KEYS = [
  ...[512, 768, 1024, 2048, 3072, 4096, 8192].map((bits) => ({
    id: `n${bits}-e65537`,
    bits,
    e: 65537n,
  })),
  ...E_LABELS.map(([label, e]) => ({ id: `n2048-${label}`, bits: 2048, e })),
].map((key) => ({ ...key, n: modulus(key.bits) }));

// ---- the 8 ways to write the SubjectPublicKeyInfo ----
const RSA = "1.2.840.113549.1.1.1";
const PSS = "1.2.840.113549.1.1.10";
const rsaKeyBits = (n, e) => bitstr(seq(intBig(n), intBig(e)));
// The SPKI SEQUENCE with its length in the three-octet form (BER, not DER).
const berSeq = (...parts) => {
  const content = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([0x30, 0x83, 0, content.length >> 8, content.length & 0xff]), content]);
};
const WAYS = [
  ["standard", "The standard DER of RFC 5280 and RFC 8017: rsaEncryption with NULL parameters", (k) => seq(seq(oid(RSA), NULL), rsaKeyBits(k.n, k.e))],
  ["params-absent", "rsaEncryption with the parameters left out", (k) => seq(seq(oid(RSA)), rsaKeyBits(k.n, k.e))],
  ["params-oid", "rsaEncryption with an OBJECT IDENTIFIER as parameters", (k) => seq(seq(oid(RSA), oid("1.2.3.4")), rsaKeyBits(k.n, k.e))],
  ["ber-length", "The SubjectPublicKeyInfo SEQUENCE with a non-minimal (BER) length", (k) => berSeq(seq(oid(RSA), NULL), rsaKeyBits(k.n, k.e))],
  ["modulus-leading-zero", "The modulus INTEGER with a redundant leading zero octet", (k) => seq(seq(oid(RSA), NULL), bitstr(seq(intPadded(k.n), intBig(k.e))))],
  ["exponent-leading-zero", "The exponent INTEGER with a redundant leading zero octet", (k) => seq(seq(oid(RSA), NULL), bitstr(seq(intBig(k.n), intPadded(k.e))))],
  ["pss-oid", "The RSASSA-PSS OID (1.2.840.113549.1.1.10) with no parameters", (k) => seq(seq(oid(PSS)), rsaKeyBits(k.n, k.e))],
  ["unused-bits", "A BIT STRING with a non-zero unused-bits octet", (k) => seq(seq(oid(RSA), NULL), bitstr(seq(intBig(k.n), intBig(k.e)), 1))],
];

// ---- the 8 kinds of file ----
const KINDS = [
  ["crt", "crt", "A certificate in PEM"],
  ["der", "der", "A certificate in DER"],
  ["chain", "chain.pem", "A PEM bundle: the case's certificate, then a good one"],
  ["p7b", "p7b", "A PKCS #7 DER file holding the certificate"],
  ["p12", "p12", "A PKCS #12 trust store (password changeit, OpenSSL -jdktrust) holding the certificate"],
  ["jks", "jks", "A Java keystore (password changeit) holding the certificate as a trusted entry"],
  ["spki", "pub", "The key as a PEM PUBLIC KEY (SubjectPublicKeyInfo)"],
  ["openssh", "openssh.pub", "The key as an OpenSSH public key line"],
];
// OpenSSH writes the numbers as RFC 4251 mpints and nothing else: no
// AlgorithmIdentifier, no BIT STRING, no DER lengths. The two leading-zero
// ways can be written in an mpint (RFC 4251 section 5 forbids them).
const OPENSSH_WAYS = new Set(["standard", "modulus-leading-zero", "exponent-leading-zero"]);
const OPENSSH_NOT_APPLICABLE = WAYS.map(([id]) => id).filter((id) => !OPENSSH_WAYS.has(id));

function mpint(value, padded) {
  const body = Buffer.concat([padded ? Buffer.from([0]) : Buffer.alloc(0), positiveBytes(value)]);
  const out = Buffer.alloc(4 + body.length);
  out.writeUInt32BE(body.length, 0);
  body.copy(out, 4);
  return out;
}
function sshString(text) {
  const b = Buffer.from(text, "latin1");
  const out = Buffer.alloc(4 + b.length);
  out.writeUInt32BE(b.length, 0);
  b.copy(out, 4);
  return out;
}
function opensshLine(key, way) {
  const blob = Buffer.concat([
    sshString("ssh-rsa"),
    mpint(key.e, way === "exponent-leading-zero"),
    mpint(key.n, way === "modulus-leading-zero"),
  ]);
  return `ssh-rsa ${blob.toString("base64")} grid\n`;
}

// ---- the grid CA and the certificates ----
const caKey = generateKeyPairSync("rsa", { modulusLength: 2048 });
const caSpki = caKey.publicKey.export({ type: "spki", format: "der" });
const caName = cn("grid-ca");
const sha256WithRSA = seq(oid("1.2.840.113549.1.1.11"), NULL);
const ski = (spki) => createHash("sha1").update(spki).digest();
const caSki = ski(caSpki);
function certificate(name, spki, { ca = false, spkiForSki = spki } = {}) {
  const subject = cn(name);
  const exts = ca
    ? [ext("2.5.29.19", seq(bool(true)), true), ext("2.5.29.14", octet(caSki))]
    : [
        ext("2.5.29.35", seq(tlv(0x80, caSki))),
        ext("2.5.29.14", octet(ski(spkiForSki))),
        ext("2.5.29.17", seq(tlv(0x82, Buffer.from("grid.example")))),
      ];
  const tbs = seq(
    ctx(0, intBig(2)),
    intBig(0x1234567890n),
    sha256WithRSA,
    ca ? subject : caName,
    seq(utc("260101000000Z"), gen("20361231000000Z")),
    subject,
    spki,
    ctx(3, seq(...exts)),
  );
  return seq(tbs, sha256WithRSA, bitstr(sign("sha256", tbs, caKey.privateKey)));
}

// ---- what the readers say ----
function run(command, args, input) {
  const r = spawnSync(command, args, { input, encoding: "utf8", maxBuffer: 1 << 26 });
  return r.error ? { status: -1, stdout: "", stderr: String(r.error.message) } : r;
}
function toolVersion(command, args) {
  const r = run(command, args);
  return r.status === 0 ? `${r.stdout}${r.stderr}`.trim().split("\n")[0] : undefined;
}
const OPENSSL4 = process.env.OPENSSL4 || "/opt/homebrew/opt/openssl@4/bin/openssl";
const LIBRESSL = process.env.LIBRESSL || "/usr/bin/openssl";
const PYCA = process.env.PYCA_PYTHON || "/tmp/pyca/bin/python";
const tools = {
  openssl: { command: OPENSSL4, version: toolVersion(OPENSSL4, ["version"]) },
  libressl: { command: LIBRESSL, version: toolVersion(LIBRESSL, ["version"]) },
};
const pycaVersion = (() => {
  const r = run(PYCA, ["-I", "-c", "import cryptography;print(cryptography.__version__)"]);
  return r.status === 0 ? r.stdout.trim() : undefined;
})();
if (tools.libressl.version && !tools.libressl.version.startsWith("LibreSSL")) {
  tools.libressl.version = undefined;
}

function textOracle(tool, spkiDer, work) {
  if (!tool.version) return "not run";
  const file = join(work, "oracle.der");
  writeFileSync(file, spkiDer);
  const r = run(tool.command, ["pkey", "-pubin", "-inform", "DER", "-in", file, "-text", "-noout"]);
  if (r.status !== 0) return { status: "refused" };
  const bits = /Public-Key: \((\d+) bit/.exec(r.stdout);
  // A small exponent is printed in decimal; a wide one only as hex octets.
  const decimal = /Exponent: (\d+)/.exec(r.stdout);
  const hex = /Exponent:\s*\n((?:\s+[0-9a-f]{2}(?::[0-9a-f]{2})*:?\n)+)/.exec(r.stdout);
  const exponent = decimal
    ? decimal[1]
    : hex
      ? BigInt(`0x${hex[1].replace(/[\s:]/g, "")}`).toString()
      : undefined;
  return {
    status: "read",
    ...(bits ? { bits: Number(bits[1]) } : {}),
    ...(exponent ? { e: exponent } : {}),
  };
}
function pycaOracle(spkiDers) {
  if (!pycaVersion) return spkiDers.map(() => "not run");
  const script = `
import base64, json, sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
out = []
for item in json.load(sys.stdin):
    try:
        key = serialization.load_der_public_key(base64.b64decode(item))
        if isinstance(key, rsa.RSAPublicKey):
            out.append({"status": "read", "bits": key.key_size, "e": str(key.public_numbers().e)})
        else:
            out.append({"status": "read", "type": type(key).__name__})
    except Exception as error:
        out.append({"status": "refused"})
print(json.dumps(out))
`;
  const r = run(PYCA, ["-I", "-c", script], JSON.stringify(spkiDers.map((d) => d.toString("base64"))));
  return r.status === 0 ? JSON.parse(r.stdout) : spkiDers.map(() => "not run");
}
function sshKeygenOracle(file) {
  if (!toolVersion("ssh-keygen", ["-?"]) && run("ssh-keygen", ["-l", "-f", file]).status === -1) return "not run";
  const r = run("ssh-keygen", ["-l", "-f", file]);
  if (r.status !== 0) return { status: "refused" };
  const bits = /^(\d+) /.exec(r.stdout);
  return { status: "read", ...(bits ? { bits: Number(bits[1]) } : {}) };
}

// ---- what a CBOM must say ----
// The codes follow Go's crypto/x509 as the specification lists them: BER first
// (the whole certificate is refused), then the BIT STRING, the NULL
// parameters, non-minimal INTEGERs, and an exponent wider than Go's int.
const INT64_MAX = (1n << 63n) - 1n;
function expectedIssue(key, way) {
  if (way === "ber-length") return "non-der-encoding";
  if (way === "unused-bits") return "invalid-public-key";
  if (way === "params-absent" || way === "params-oid") return "rsa-parameters-not-null";
  if (way === "modulus-leading-zero" || way === "exponent-leading-zero") return "invalid-public-key";
  if (way === "pss-oid") return undefined;
  return key.e > INT64_MAX ? "rsa-exponent-out-of-range" : undefined;
}
// A key file whose numbers are not minimal (the OpenSSH leading-zero ways)
// adds invalid-public-key to the component every file holding the same key
// shares, because the key is rebuilt as the standard SPKI before it is merged.
const sharedKeyIssues = (key) =>
  [...new Set([expectedIssue(key, "standard"), "invalid-public-key"].filter(Boolean))].sort();
// FIPS 186-5 section 5.1 (e) and appendix A.1.1: odd, and 2^16 < e < 2^256.
const cbc008 = (e) => e % 2n === 0n || e <= 1n << 16n || e >= 1n << 256n;
function publicKeyExpectation(key, way, spkiSha256, format) {
  const damaged = way === "unused-bits";
  const keyName = damaged ? "RSA" : way === "pss-oid" ? `RSA-PSS-${key.bits}` : `RSA-${key.bits}`;
  return {
    bomRef: `crypto/public-key/${keyName}@spki-sha256:${spkiSha256}`,
    keyName,
    size: damaged ? null : key.bits,
    exponent: damaged ? null : key.e.toString(),
    format,
    cbc008: damaged ? false : cbc008(key.e),
  };
}

// ---- write everything ----
const work = mkdtempSync(join(tmpdir(), "rsa-grid-"));
const dirOf = Object.fromEntries(KINDS.map(([id]) => [id, id]));
for (const dir of [...Object.values(dirOf), "ca"]) {
  rmSync(join(OUT, dir), { recursive: true, force: true });
  mkdirSync(join(OUT, dir), { recursive: true });
}
const goodKey = KEYS.find((k) => k.id === "n2048-e65537");
const goodSpki = WAYS[0][2](goodKey);
const goodDer = certificate("grid-good", goodSpki);
const caDer = certificate("grid-ca", caSpki, { ca: true });
writeFileSync(join(OUT, "ca", "grid-ca.crt"), pem(caDer));
writeFileSync(join(OUT, "ca", "grid-good.crt"), pem(goodDer));

const cases = [];
const skipped = [];
const wayIds = WAYS.map(([id]) => id);
const spkis = [];
for (const key of KEYS) {
  for (const [way, , build] of WAYS) {
    spkis.push({ key, way, spki: build(key) });
  }
}
const pycaResults = pycaOracle(spkis.map((s) => s.spki));
let spkiIndex = 0;
const kindOf = Object.fromEntries(KINDS.map(([id, ext]) => [id, ext]));
for (const key of KEYS) {
  for (const way of wayIds) {
    const entry = spkis[spkiIndex];
    const standardIndex = spkiIndex - (spkiIndex % WAYS.length);
    const pycaResult = pycaResults[spkiIndex++];
    const spki = entry.spki;
    const spkiSha256 = sha256(spki);
    const id = `${key.id}.${way}`;
    const cert = certificate(id, spki);
    const oracle = {
      spkiSha256,
      openssl: textOracle(tools.openssl, spki, work),
      libressl: textOracle(tools.libressl, spki, work),
      pyca: pycaResult,
    };
    const issue = expectedIssue(key, way);
    const keyFact = { id: key.id, bits: String(key.bits), e: key.e.toString() };
    const certificateExpectation = (name, extra = {}) => ({
      name,
      keyName: undefined,
      readable: true,
      parseIssues: issue ? [issue] : [],
      issuer: "grid-ca",
      cbc009: Boolean(issue),
      ...extra,
    });
    const keyExpectation = publicKeyExpectation(key, way, spkiSha256, "SPKI");
    const mustNot = [
      "unreadable-certificate",
      "code-rejected",
      "file-hash-key-component",
      ...(way === "unused-bits" ? ["key-size", "key-exponent"] : []),
    ];
    const caseBase = { key: keyFact, way, oracle };
    const emit = (kind, file, expect, how, extra = {}) => {
      cases.push({ file: `${dirOf[kind]}/${file}`, kind, ...caseBase, expect, ...extra });
    };
    const certExpect = (certificates, withKey) => ({
      certificates: certificates.map((c) => ({ ...c, keyName: c.keyName ?? keyExpectation.keyName })),
      publicKeys: withKey ? [keyExpectation] : [],
      mustNot,
    });
    const good = { name: "grid-good", keyName: "RSA-2048", readable: true, parseIssues: [], issuer: "grid-ca", cbc009: false };
    const mine = certificateExpectation(id);
    const base = `${id}`;
    writeFileSync(join(OUT, "crt", `${base}.crt`), pem(cert));
    emit("crt", `${base}.crt`, certExpect([mine], true), "The certificate in PEM.");
    writeFileSync(join(OUT, "der", `${base}.der`), cert);
    emit("der", `${base}.der`, certExpect([mine], true), "The certificate in DER.");
    writeFileSync(join(OUT, "chain", `${base}.chain.pem`), pem(cert) + pem(goodDer));
    emit("chain", `${base}.chain.pem`, certExpect([mine, good], true), "The case's certificate, then grid-good.");

    // Containers go through the tools that write them.
    const certPem = join(work, "cert.pem");
    writeFileSync(certPem, pem(cert));
    const p7b = run(OPENSSL, ["crl2pkcs7", "-nocrl", "-certfile", certPem, "-outform", "DER", "-out", join(OUT, "p7b", `${base}.p7b`)]);
    if (p7b.status === 0) {
      emit("p7b", `${base}.p7b`, certExpect([mine], true), "The certificate in a PKCS #7 SignedData with no signer.");
    } else {
      skipped.push({ file: `p7b/${base}.p7b`, reason: "openssl crl2pkcs7 refused the certificate" });
    }
    const p12 = run(OPENSSL, ["pkcs12", "-export", "-nokeys", "-jdktrust", "anyExtendedKeyUsage", "-in", certPem, "-passout", "pass:changeit", "-out", join(OUT, "p12", `${base}.p12`)]);
    if (p12.status === 0) {
      emit(
        "p12",
        `${base}.p12`,
        { ...certExpect([mine], true), keystore: { keystoreReadable: null }, nodeOnly: { certificates: [], publicKeys: [], keystore: { keystoreReadable: "false" } } },
        "A trust store: the Node reader does not open PKCS #12, the plugin lists the certificate.",
      );
    } else {
      skipped.push({ file: `p12/${base}.p12`, reason: "openssl pkcs12 refused the certificate" });
    }
    const jks = join(OUT, "jks", `${base}.jks`);
    const k = run(KEYTOOL, ["-importcert", "-noprompt", "-storetype", "JKS", "-keystore", jks, "-storepass", "changeit", "-alias", "case", "-file", certPem]);
    if (k.status === 0) {
      emit("jks", `${base}.jks`, { ...certExpect([mine], true), keystore: { keystoreReadable: null } }, "The certificate as a trusted entry.");
    } else {
      skipped.push({ file: `jks/${base}.jks`, reason: `keytool refused the certificate: ${`${k.stdout}${k.stderr}`.trim().split("\n")[0].slice(0, 120)}` });
    }
    writeFileSync(join(OUT, "spki", `${base}.pub`), pem(spki, "PUBLIC KEY"));
    emit(
      "spki",
      `${base}.pub`,
      { certificates: [], publicKeys: [{ ...keyExpectation, keyFileFormat: "SPKI", parseIssues: way === "standard" ? sharedKeyIssues(key) : issue ? [issue] : [] }], mustNot: mustNot.filter((m) => m !== "unreadable-certificate") },
      "The SubjectPublicKeyInfo as written, in a PEM PUBLIC KEY block.",
    );
    if (OPENSSH_WAYS.has(way)) {
      const file = join(OUT, "openssh", `${base}.openssh.pub`);
      writeFileSync(file, opensshLine(key, way));
      // The key a reader builds from the numbers is the standard SPKI of
      // them, so its hash is the standard way's, whatever the way.
      const standard = WAYS[0][2](key);
      const standardSha = sha256(standard);
      emit(
        "openssh",
        `${base}.openssh.pub`,
        {
          certificates: [],
          publicKeys: [
            {
              ...publicKeyExpectation(key, "standard", standardSha, "SPKI"),
              keyFileFormat: "OpenSSH",
              parseIssues: sharedKeyIssues(key),
            },
          ],
          mustNot: ["file-hash-key-component"],
        },
        "The numbers as RFC 4251 mpints; the SPKI a reader builds is the standard one.",
        {
          oracle: {
            spkiSha256: standardSha,
            openssl: textOracle(tools.openssl, standard, work),
            libressl: textOracle(tools.libressl, standard, work),
            pyca: pycaResults[standardIndex],
            sshKeygen: sshKeygenOracle(file),
          },
        },
      );
    }
  }
}
// Cases for the CA and the good certificate, so every file has an entry.
for (const [name, der, file] of [["grid-ca", caDer, "grid-ca.crt"], ["grid-good", goodDer, "grid-good.crt"]]) {
  cases.push({
    file: `ca/${file}`,
    kind: "ca",
    how: name === "grid-ca" ? "The grid CA certificate. Its private key is not kept." : "A certificate with a standard 2048-bit key and e = 65537, in every chain file.",
    expect: {
      certificates: [{ name, keyName: "RSA-2048", readable: true, parseIssues: [], issuer: name === "grid-ca" ? null : "grid-ca", cbc009: false }],
      publicKeys: [],
      mustNot: [],
    },
  });
}
rmSync(work, { recursive: true, force: true });

const manifest = {
  about:
    "RSA grid for cdxgen issue 4929: 16 RSA public keys chosen by their numbers, each written 8 ways in its SubjectPublicKeyInfo, each in 8 kinds of file. One entry per file in `cases`. `oracle` is what other readers make of the key as written, on the machine that ran generate.mjs. `expect` is what a CBOM must contain; `expect.nodeOnly` replaces it for a run without the trustinspector plugin. `expect.keystore` is the keystore component of a PKCS #12 or JKS file: `keystoreReadable: null` means the component has no cdx:crypto:keystoreReadable property, which is what a store read completely with no key entries gets.",
  seed: SEED,
  generator: {
    node: process.version,
    openssl: tools.openssl.version || "not run",
    libressl: tools.libressl.version || "not run",
    pyca: pycaVersion ? `cryptography ${pycaVersion}` : "not run",
    containersWrittenBy: toolVersion(OPENSSL, ["version"]) || "not run",
    keytool: toolVersion(KEYTOOL, ["-version"]) || toolVersion(KEYTOOL, ["-J-version"]) || "not run",
  },
  keys: KEYS.map((k) => ({ id: k.id, bits: String(k.bits), e: k.e.toString() })),
  mustNotCodes: {
    "unreadable-certificate": "a certificate component with cdx:crypto:certificateReadable=false",
    "code-rejected": "the parse issue code `rejected`, which means a refusal the code table does not name",
    "file-hash-key-component": "a related-crypto-material public-key component named after the file, with a bom-ref of the form crypto/related-crypto-material/public-key/<file>@sha256:<file hash>",
    "key-size": "a size on the public key",
    "key-exponent": "a cdx:crypto:rsaPublicExponent property on the public key",
  },
  publicKeyFields:
    "`format` is the format of the public-key component, which is SPKI whenever a certificate or an SPKI file holds the key; `keyFileFormat` is the encoding of the key file itself, as listed in cdx:crypto:keyFileFormats; `parseIssues` is the cdx:crypto:parseIssues of the key, which comes from the key files only.",
  ways: WAYS.map(([id, description]) => ({ id, description })),
  kinds: KINDS.map(([id, ext, description]) => ({ id, extension: ext, description })),
  notApplicable: [
    {
      kind: "openssh",
      ways: OPENSSH_NOT_APPLICABLE,
      reason:
        "An OpenSSH public key holds only the two numbers as RFC 4251 mpints. It has no AlgorithmIdentifier, no BIT STRING and no DER lengths, so these ways cannot be written and no file was made for them.",
    },
  ],
  skipped,
  cases,
};
// The header is indented; each case and skipped file is one line, so a diff
// of two runs shows one line per file that changed.
const { cases: caseList, skipped: skippedList, ...header } = manifest;
const lines = (list) => list.map((item) => `  ${JSON.stringify(item)}`).join(",\n");
const headerText = JSON.stringify(header, null, 1).replace(/\n}$/, "");
writeFileSync(
  join(OUT, "manifest.json"),
  `${headerText},\n "skipped": [\n${lines(skippedList)}\n ],\n "cases": [\n${lines(caseList)}\n ]\n}\n`,
);
console.log(`${cases.length} files, ${skipped.length} skipped`);
