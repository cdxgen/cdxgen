// The nonconformant certificate lab (test/data/cbom-nonconformant, issue
// 4929) through the Node reader. The expectations below are the contract
// shared with the trustinspector plugin: the state (a strict parser accepts
// the certificate, refuses it but the structural walk reads it, or nothing
// reads it), the fixed issue code, the key name and size, and the name. They
// come from OpenSSL 4.1.0, Go 1.27.4 crypto/x509 and Node 26.13.1, not from
// the reader under test; the hashes are taken from the files.

import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";

import { assert, describe, it } from "poku";

import { walkCertificate } from "./certificateParse.js";
import {
  CertificateCollector,
  certRecordFromDer,
  classifyCryptoFile,
  kubernetesTlsSecretRecords,
  recordsFromEntries,
} from "./certificates.js";
import { isValidNameString, parseName, renderName } from "./derWalk.js";
import { collectRootfsCertificates } from "./rootfsCerts.js";

const FIXTURES = join("test", "data", "cbom-nonconformant");
const SINGLE = join(FIXTURES, "single");
const CONTAINERS = join(FIXTURES, "containers");

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

// [state, issue codes, key name, key bits, name when it is not the file name]
const RSA = ["RSA-2048", 2048];
const LENIENT = "lenient";
// Go accepts the certificate without looking at its key, and the key does not
// decode.
const UNCHECKED = "unchecked key";
const PARSED = "parsed";
const EXPECTED = {
  "ber-indefinite": [LENIENT, ["non-der-encoding"], ...RSA, "ber-long-length"],
  "ber-long-length": [LENIENT, ["non-der-encoding"], ...RSA],
  "dsa-2048": [PARSED, [], "DSA-2048", 2048],
  "ec-brainpoolP256r1": [
    LENIENT,
    ["ec-unsupported-curve"],
    "ECDSA-brainpoolP256r1",
    256,
  ],
  "ec-brainpoolP384r1": [
    LENIENT,
    ["ec-unsupported-curve"],
    "ECDSA-brainpoolP384r1",
    384,
  ],
  "ec-brainpoolP512r1": [
    LENIENT,
    ["ec-unsupported-curve"],
    "ECDSA-brainpoolP512r1",
    512,
  ],
  "ec-compressed-point": [LENIENT, ["ec-compressed-point"], "ECDSA-P256", 256],
  "ec-explicit-p256": [LENIENT, ["ec-explicit-parameters"], "ECDSA", 256],
  "ec-p192": [LENIENT, ["ec-unsupported-curve"], "ECDSA-P192", 192],
  "ec-p224": [PARSED, [], "ECDSA-P224", 224],
  "ec-p256": [PARSED, [], "ECDSA-P256", 256],
  "ec-point-off-curve": [LENIENT, ["ec-invalid-point"], "ECDSA-P256", 256],
  "ec-secp256k1": [LENIENT, ["ec-unsupported-curve"], "ECDSA-secp256k1", 256],
  "ec-sm2": [LENIENT, ["ec-unsupported-curve"], "SM2", 256],
  "ec-unknown-curve-oid": [LENIENT, ["ec-unsupported-curve"], "ECDSA", 256],
  ed25519: [PARSED, [], "Ed25519", 256],
  ed448: [PARSED, [], "Ed448", 448],
  "ext-aia-bad": [PARSED, [], ...RSA],
  "ext-basic-constraints-negative": [
    LENIENT,
    ["invalid-extension:2.5.29.19"],
    ...RSA,
  ],
  "ext-critical-false-explicit": [PARSED, [], ...RSA],
  "ext-crldp-bad": [LENIENT, ["invalid-extension:2.5.29.31"], ...RSA],
  "ext-duplicate": [LENIENT, ["duplicate-extension:2.5.29.19"], ...RSA],
  "ext-eku-empty": [PARSED, [], ...RSA],
  "ext-keyusage-bad-unused": [LENIENT, ["invalid-extension:2.5.29.15"], ...RSA],
  "ext-keyusage-empty": [LENIENT, ["invalid-extension:2.5.29.15"], ...RSA],
  "ext-name-constraints-bad": [
    LENIENT,
    ["invalid-extension:2.5.29.30"],
    ...RSA,
  ],
  "ext-not-sequence": [LENIENT, ["invalid-extension:2.5.29.19"], ...RSA],
  "ext-policy-oid-huge-arc": [PARSED, [], ...RSA],
  "ext-san-email-nonascii": [LENIENT, ["invalid-extension:2.5.29.17"], ...RSA],
  "ext-san-empty-seq": [PARSED, [], ...RSA],
  "ext-san-ip-5-bytes": [LENIENT, ["invalid-extension:2.5.29.17"], ...RSA],
  "ext-san-uri-percent": [LENIENT, ["invalid-extension:2.5.29.17"], ...RSA],
  "ext-san-uri-space": [LENIENT, ["invalid-extension:2.5.29.17"], ...RSA],
  "ext-ski-not-octet": [LENIENT, ["invalid-extension:2.5.29.14"], ...RSA],
  "ext-unknown-critical": [PARSED, [], ...RSA],
  "generalized-before-2050": [PARSED, [], ...RSA],
  "generalized-fraction": [LENIENT, ["malformed-validity"], ...RSA],
  "good-rsa": [PARSED, [], ...RSA],
  "gost2012-256": [PARSED, [], "1.2.643.7.1.1.1.1", undefined],
  "issue-no-null": [
    LENIENT,
    ["rsa-parameters-not-null"],
    ...RSA,
    "no NULL parameters",
  ],
  "issue-refused-exponent": [
    LENIENT,
    ["rsa-exponent-out-of-range"],
    ...RSA,
    "refused",
  ],
  "lab-ca": [PARSED, [], ...RSA],
  "ml-dsa-65": [PARSED, [], "ML-DSA-65", undefined],
  "ml-kem-768": [PARSED, [], "ML-KEM-768", undefined],
  "name-bmp-odd": [LENIENT, ["invalid-name-string"], ...RSA, "b�"],
  "name-empty-subject": [PARSED, [], ...RSA, "FILE"],
  "name-ia5-high": [LENIENT, ["invalid-name-string"], ...RSA, "a�@b"],
  "name-printable-at": [
    LENIENT,
    ["invalid-name-string"],
    ...RSA,
    "bad@printable",
  ],
  "name-printable-underscore": [
    LENIENT,
    ["invalid-name-string"],
    ...RSA,
    "bad_printable",
  ],
  "name-t61": [PARSED, [], ...RSA, "t61-nameé"],
  "name-utf8-invalid": [LENIENT, ["invalid-name-string"], ...RSA, "b��a"],
  "rsa-16384": [PARSED, [], "RSA-16384", 16384],
  "rsa-512": [PARSED, [], "RSA-512", 512],
  "rsa-bitstring-unused-bits": [
    LENIENT,
    ["invalid-public-key"],
    "RSA",
    undefined,
  ],
  "rsa-exp-1": [PARSED, [], ...RSA],
  "rsa-exp-2p255plus1": [LENIENT, ["rsa-exponent-out-of-range"], ...RSA],
  "rsa-exp-2p256plus1": [LENIENT, ["rsa-exponent-out-of-range"], ...RSA],
  "rsa-exp-2p31plus1": [PARSED, [], ...RSA],
  "rsa-exp-2p64plus1": [LENIENT, ["rsa-exponent-out-of-range"], ...RSA],
  "rsa-exp-3": [PARSED, [], ...RSA],
  "rsa-exp-even": [PARSED, [], ...RSA],
  "rsa-exp-negative": [LENIENT, ["rsa-exponent-not-positive"], ...RSA],
  "rsa-modulus-negative": [
    LENIENT,
    ["rsa-modulus-not-positive"],
    "RSA",
    undefined,
  ],
  "rsa-no-null": [LENIENT, ["rsa-parameters-not-null"], ...RSA],
  "rsa-params-oid": [LENIENT, ["rsa-parameters-not-null"], ...RSA],
  "rsa-pss-spki": [PARSED, [], "RSA-PSS-2048", 2048],
  "rsa-trailing-in-bitstring": [PARSED, [], ...RSA],
  "serial-21-octets": [PARSED, [], ...RSA],
  "serial-40-octets": [PARSED, [], ...RSA],
  "serial-negative": [PARSED, [], ...RSA],
  "serial-nonminimal": [LENIENT, ["malformed-serial"], ...RSA],
  "serial-zero": [PARSED, [], ...RSA],
  "sigalg-mismatch": [LENIENT, ["signature-algorithm-mismatch"], ...RSA],
  "sigalg-no-null": [PARSED, [], ...RSA],
  "sigalg-unknown": [PARSED, [], ...RSA],
  "slh-dsa-sha2-128s": [PARSED, [], "SLH-DSA-SHA2-128s", undefined],
  "trailing-data-in-der": [LENIENT, ["trailing-data"], ...RSA],
  "unique-ids": [PARSED, [], ...RSA],
  "unknown-key-oid": [PARSED, [], "1.3.6.1.4.1.99999.2", undefined],
  "utctime-no-seconds": [PARSED, [], ...RSA],
  "utctime-no-z": [LENIENT, ["malformed-validity"], ...RSA],
  "utctime-offset": [PARSED, [], ...RSA],
  "version-1-no-extensions": [PARSED, [], ...RSA],
  "version-1-with-extensions": [PARSED, [], ...RSA],
  "version-2-explicit": [PARSED, [], ...RSA],
  "version-4": [LENIENT, ["invalid-version"], ...RSA],
  "rsa-modulus-nonminimal": [LENIENT, ["invalid-public-key"], ...RSA],
  "rsa-exponent-nonminimal": [LENIENT, ["invalid-public-key"], ...RSA],
  "ed25519-params": [LENIENT, ["invalid-public-key"], "Ed25519", 256],
  "ed25519-short": [LENIENT, ["invalid-public-key"], "Ed25519", 256],
  "ml-dsa-65-short": [LENIENT, ["invalid-public-key"], "ML-DSA-65", undefined],
  "dsa-params-absent": [LENIENT, ["invalid-public-key"], "DSA", undefined],
  "dsa-nonpositive-g": [LENIENT, ["invalid-public-key"], "DSA-2048", 2048],
  // Go does not look inside X25519 and Ed448 keys: with parameters or a wrong
  // length it parses the certificate, and only the key is invalid.
  "x25519-params": [UNCHECKED, ["invalid-public-key"], "X25519", 256],
  "x25519-short": [UNCHECKED, ["invalid-public-key"], "X25519", 256],
  "ed448-params": [UNCHECKED, ["invalid-public-key"], "Ed448", 448],
  "ber-in-name": [LENIENT, ["non-der-encoding"], ...RSA],
  "ber-in-extension": [LENIENT, ["non-der-encoding"], ...RSA],
  "name-utf8-nul": [PARSED, [], ...RSA, "name-utf8-nul\0end"],
  "name-printable-star-amp": [
    PARSED,
    [],
    ...RSA,
    "*.name-printable-star-amp&co",
  ],
  "name-bmp-terminated": [PARSED, [], ...RSA],
  "name-bmp-surrogate": [LENIENT, ["invalid-name-string"], ...RSA, "x\ufffd"],
  "name-bmp-noncharacter": [
    LENIENT,
    ["invalid-name-string"],
    ...RSA,
    "x\uffff",
  ],
  "name-dc-uid": [PARSED, [], ...RSA],
  "name-nonstring-values": [PARSED, [], ...RSA],
  x25519: [PARSED, [], "X25519", 256],
  x448: [PARSED, [], "X448", 448],
};

const stateOf = (record) =>
  record.readable === false
    ? "unreadable"
    : record.parseIssues?.length
      ? LENIENT
      : PARSED;

const bases = readdirSync(SINGLE)
  .filter((file) => file.endsWith(".crt"))
  .map((file) => file.slice(0, -4))
  .sort();

// The DER of a fixture: for the one whose PEM carries bytes after the
// certificate, only the certificate's own TLV counts.
const certificateBytes = (base) => {
  const derFile = join(SINGLE, `${base}.der`);
  const der = existsSync(derFile)
    ? readFileSync(derFile)
    : Buffer.from(
        readFileSync(join(SINGLE, `${base}.crt`), "latin1")
          .replace(/-----[A-Z ]+-----/g, "")
          .replace(/\s/g, ""),
        "base64",
      );
  return base === "trailing-data-in-der"
    ? der.subarray(0, der.length - 2)
    : der;
};

describe("nonconformant certificate lab", () => {
  it("has an expectation for every fixture and none without a file", () => {
    assert.deepStrictEqual(Object.keys(EXPECTED).sort(), bases);
  });

  for (const base of bases.filter((entry) => EXPECTED[entry])) {
    const [state, issues, keyName, keyBits, name] = EXPECTED[base];
    for (const extension of ["crt", "der"]) {
      if (extension === "der" && !readdirSync(SINGLE).includes(`${base}.der`)) {
        continue;
      }
      it(`${base}.${extension}: ${state}${issues.length ? ` (${issues.join(",")})` : ""}, ${keyName}`, () => {
        const file = `${base}.${extension}`;
        const bytes = readFileSync(join(SINGLE, file));
        const classification = classifyCryptoFile(bytes);
        assert.strictEqual(classification.kind, "certificates");
        assert.strictEqual(classification.entries.length, 1);
        const [record] = recordsFromEntries(classification.entries, {
          location: `/${file}`,
          fileBase: file,
        });
        // A DER file's trailing bytes are not part of the certificate and
        // keep today's behaviour: accepted, no issue.
        const trailingDer =
          extension === "der" && base === "trailing-data-in-der";
        assert.strictEqual(
          stateOf(record),
          trailingDer ? PARSED : state === UNCHECKED ? LENIENT : state,
        );
        assert.deepStrictEqual(
          record.parseIssues || [],
          trailingDer ? [] : issues,
        );
        assert.strictEqual(record.keyName, keyName);
        assert.strictEqual(record.keyBits, keyBits);
        assert.strictEqual(record.name, name === "FILE" ? file : name || base);
        assert.strictEqual(record.certSha256, sha256(certificateBytes(base)));
      });
    }
  }

  it("never throws on any certificate, in any of the three producers", () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-lab-"));
    try {
      const certs = join(work, "etc", "ssl", "certs");
      mkdirSync(certs, { recursive: true });
      const documents = [];
      for (const file of readdirSync(SINGLE)) {
        const bytes = readFileSync(join(SINGLE, file));
        writeFileSync(join(certs, file), bytes);
        if (file.endsWith(".crt")) {
          const pem = bytes.toString("latin1");
          documents.push(
            `apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata:\n  name: ${basename(file, ".crt")}\ndata:\n  tls.crt: ${Buffer.from(pem, "latin1").toString("base64")}\n`,
          );
        }
        if (file.endsWith(".der")) {
          assert.doesNotThrow(() =>
            certRecordFromDer(bytes, { location: file }),
          );
        }
      }
      assert.doesNotThrow(() => {
        const records = kubernetesTlsSecretRecords(documents.join("---\n"), {
          file: "secret.yaml",
        });
        assert.ok(records.length >= bases.length - 3);
      });
      const result = collectRootfsCertificates(work);
      const names = result.components
        .filter((c) => c.cryptoProperties?.assetType === "certificate")
        .map((c) => c.name);
      assert.ok(
        names.includes("good-rsa") && names.includes("ec-brainpoolP256r1"),
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("does not crash on the subjectAltName Node cannot format", () => {
    // Node 26 with OpenSSL 3.5 or 4.1 throws from subjectAltName for this
    // certificate (Node 24 on Windows does not); the record must not depend
    // on which.
    const bytes = readFileSync(join(SINGLE, "ext-san-empty-seq.der"));
    const record = certRecordFromDer(bytes, { location: "/x" });
    assert.strictEqual(record.name, "ext-san-empty-seq");
    assert.strictEqual(record.dnsNames?.length ?? 0, 0);
  });

  it("builds the whole directory into valid components with no duplicates", () => {
    const collector = new CertificateCollector();
    for (const base of bases) {
      const bytes = readFileSync(join(SINGLE, `${base}.crt`));
      collector.addRecords(
        recordsFromEntries(classifyCryptoFile(bytes).entries, {
          location: `/${base}.crt`,
          fileBase: `${base}.crt`,
        }),
      );
    }
    const { components } = collector.build();
    const refs = components.map((component) => component["bom-ref"]);
    assert.strictEqual(new Set(refs).size, refs.length);
    assert.ok(
      components.filter((c) => c.cryptoProperties.assetType === "certificate")
        .length >= 85,
    );
  });
});

const names = (entries, location = "/x") =>
  recordsFromEntries(entries, { location, fileBase: basename(location) }).map(
    (record) => ({
      name: record.name,
      state: stateOf(record),
      accept: record.trustAcceptedPurposes?.join(","),
      reject: record.trustRejectedPurposes?.join(","),
    }),
  );

const container = (file) =>
  classifyCryptoFile(readFileSync(join(CONTAINERS, file)));

// The same four certificates sit in trustinspector's testdata/lenient-san and
// its test pins the same table, so both readers list the same dNSNames: names
// come from a SubjectAltName extension only when the strict parser accepts
// that extension, whatever other reason made the certificate lenient, and
// only as 7-bit (IA5) values.
const LENIENT_SAN = {
  "san-ok-signature-mismatch": [
    ["signature-algorithm-mismatch"],
    ["a.example", "b.example"],
  ],
  "san-non-ascii": [["invalid-extension:2.5.29.17"], []],
  "san-non-ascii-behind-mismatch": [["signature-algorithm-mismatch"], []],
  "san-bad-email-with-dns": [["invalid-extension:2.5.29.17"], []],
};

describe("dNSNames of lenient certificates agree with the plugin", () => {
  for (const [name, [issues, dns]] of Object.entries(LENIENT_SAN)) {
    it(name, () => {
      const bytes = readFileSync(join(FIXTURES, "lenient-san", `${name}.der`));
      const record = certRecordFromDer(bytes, { location: `/${name}.der` });
      assert.deepStrictEqual(record.parseIssues, issues);
      assert.deepStrictEqual(record.dnsNames || [], dns);
    });
  }
});

describe("nonconformant containers", () => {
  const twoCertificates = [
    { name: "rsa-exp-2p64plus1", state: LENIENT },
    { name: "good-rsa", state: PARSED },
  ];
  const keys = (rows) => rows.map(({ name, state }) => ({ name, state }));

  it("reads every certificate of PEM bundles, PKCS#7 and concatenated DER", () => {
    assert.deepStrictEqual(
      keys(names(container("chain.pem").entries)),
      twoCertificates,
    );
    assert.deepStrictEqual(
      keys(names(container("bundle.p7b").entries)),
      twoCertificates,
    );
    assert.deepStrictEqual(
      keys(names(container("bundle-pem.p7b").entries)),
      twoCertificates,
    );
    assert.deepStrictEqual(keys(names(container("concat.der").entries)), [
      { name: "good-rsa", state: PARSED },
      { name: "rsa-no-null", state: LENIENT },
    ]);
    assert.deepStrictEqual(keys(names(container("mixed-bundle.pem").entries)), [
      { name: "ec-brainpoolP256r1", state: LENIENT },
      { name: "rsa-no-null", state: LENIENT },
      { name: "bad@printable", state: LENIENT },
      { name: "ec-p256", state: PARSED },
      { name: "good-rsa", state: PARSED },
    ]);
  });

  it("classifies PKCS#7 in DER and PEM as certificates", () => {
    assert.strictEqual(container("bundle.p7b").kind, "certificates");
    assert.strictEqual(container("bundle-pem.p7b").kind, "certificates");
  });

  it("keeps an unreadable block as a component named after the file and its position", () => {
    const rows = names(
      container("corrupt-middle.pem").entries,
      "/corrupt-middle.pem",
    );
    assert.deepStrictEqual(keys(rows), [
      { name: "good-rsa", state: PARSED },
      { name: "corrupt-middle.pem#2", state: "unreadable" },
      { name: "ec-p256", state: PARSED },
    ]);
    const [entry] = container("corrupt-middle.pem").entries.filter(
      (e) => e.unreadableSha256,
    );
    const text = readFileSync(join(CONTAINERS, "corrupt-middle.pem"), "latin1");
    const start = text.indexOf("-----BEGIN CERTIFICATE-----\nMIIBbroken");
    const end =
      text.indexOf("-----END CERTIFICATE-----", start) +
      "-----END CERTIFICATE-----".length;
    assert.strictEqual(
      entry.unreadableSha256,
      sha256(Buffer.from(text.slice(start, end), "latin1")),
    );
  });

  it("reads the legacy X509 CERTIFICATE label and TRUSTED CERTIFICATE blocks with their trust lists", () => {
    assert.deepStrictEqual(
      keys(names(container("legacy-label-refused.pem").entries)),
      [{ name: "rsa-no-null", state: LENIENT }],
    );
    const good = names(container("trusted-good.pem").entries);
    assert.deepStrictEqual(good, [
      {
        name: "good-rsa",
        state: PARSED,
        accept: "serverAuth",
        reject: undefined,
      },
    ]);
    const refused = names(container("trusted-refused.pem").entries);
    assert.deepStrictEqual(refused, [
      {
        name: "rsa-exp-2p64plus1",
        state: LENIENT,
        accept: "serverAuth",
        reject: "clientAuth",
      },
    ]);
  });

  it("reads JKS and JCEKS trusted entries and reports them complete", () => {
    for (const file of ["truststore.jks", "truststore.jceks"]) {
      const classification = container(file);
      assert.strictEqual(classification.kind, "keystore");
      assert.strictEqual(classification.complete, true);
      assert.strictEqual(classification.privateKeyEntries, 0);
      assert.deepStrictEqual(
        keys(names(classification.entries))
          .map(({ name }) => name)
          .sort(),
        [
          "ec-brainpoolP256r1",
          "ec-p256",
          "good-rsa",
          "rsa-exp-2p64plus1",
          "rsa-no-null",
        ],
      );
    }
  });

  it("leaves every PKCS#12 store to the plugin as one unreadable keystore", () => {
    for (const file of readdirSync(CONTAINERS).filter((f) =>
      f.endsWith(".p12"),
    )) {
      const classification = container(file);
      assert.strictEqual(classification.kind, "keystore", file);
      assert.strictEqual(classification.format, "PKCS12", file);
      assert.strictEqual(classification.entries, undefined, file);
    }
  });
});

// The subject strings Go's pkix.Name.String() gives, the same table as
// subjectRenderings in the plugin's nonconformant_test.go. The first five are
// read from certificates Go parses, the last two from certificates it
// refuses (the plugin renders those with the same code).
const SUBJECTS = {
  "name-dc-uid":
    "CN=name-dc-uid,0.9.2342.19200300.100.1.1=u1,0.9.2342.19200300.100.1.25=com,0.9.2342.19200300.100.1.25=example",
  "name-utf8-nul": "CN=name-utf8-nul\0end",
  "name-printable-star-amp": "CN=*.name-printable-star-amp&co",
  "name-bmp-terminated": "CN=name-bmp-terminated",
  "name-nonstring-values":
    "CN=name-nonstring-values,1.3.6.1.4.1.99999.5=#020105",
  "name-bmp-surrogate": "CN=x\ufffd",
  "name-bmp-noncharacter": "CN=x\uffff",
};

describe("names are rendered and validated like Go", () => {
  for (const [base, subject] of Object.entries(SUBJECTS)) {
    it(`prints the subject of ${base} as Go does`, () => {
      const [record] = recordsFromEntries(
        classifyCryptoFile(readFileSync(join(SINGLE, `${base}.der`))).entries,
        { location: `/${base}.der`, fileBase: `${base}.der` },
      );
      assert.strictEqual(record.subject, subject);
    });
  }

  it("names a certificate with a NUL in its CN with the NUL, as the plugin does", () => {
    const [record] = recordsFromEntries(
      classifyCryptoFile(readFileSync(join(SINGLE, "name-utf8-nul.der")))
        .entries,
      { location: "/x.der", fileBase: "x.der" },
    );
    assert.strictEqual(record.name, "name-utf8-nul\0end");
    assert.ok(!record.name.includes("\\"));
  });

  const valid = (tag, bytes) => isValidNameString(tag, Buffer.from(bytes));
  it("accepts a NUL in a UTF8String and refuses invalid UTF-8", () => {
    assert.ok(valid(0x0c, [0x61, 0, 0x62]));
    assert.ok(!valid(0x0c, [0x61, 0xff]));
    assert.ok(!valid(0x0c, [0xed, 0xa0, 0x80]));
  });
  it("refuses BMP surrogates and noncharacters, and drops a terminator", () => {
    assert.ok(!valid(0x1e, [0xd8, 0x00]));
    assert.ok(!valid(0x1e, [0xdf, 0xff]));
    assert.ok(!valid(0x1e, [0xff, 0xfe]));
    assert.ok(!valid(0x1e, [0xff, 0xff]));
    assert.ok(!valid(0x1e, [0xfd, 0xd0]));
    assert.ok(!valid(0x1e, [0xfd, 0xef]));
    assert.ok(valid(0x1e, [0xfd, 0xcf]));
    assert.ok(valid(0x1e, [0xfd, 0xf0]));
    assert.ok(valid(0x1e, [0x00, 0x61, 0x00, 0x00]));
    assert.ok(!valid(0x1e, [0x00, 0x61, 0x00]));
  });
  it("lets '*' and '&' through a PrintableString, as Go does", () => {
    assert.ok(valid(0x13, Buffer.from("*.example.com & co")));
    assert.ok(!valid(0x13, Buffer.from("a@b")));
    assert.ok(!valid(0x13, Buffer.from("a_b")));
  });
  it("renders what Go renders for types without a short name", () => {
    const der = readFileSync(join(SINGLE, "name-dc-uid.der"));
    const walk = walkCertificate(der);
    const { rdns } = parseName(der, walk.subject);
    assert.ok(!renderName(rdns).includes("DC="));
    assert.ok(!renderName(rdns).includes("UID="));
  });
});

// The recorded report of the fixed plugin is Go's own reading of every
// fixture. The Node reader must give the same name, subject, issuer, issue
// codes, key name and size for each certificate, or one certificate would
// have two names and two bom-refs depending on which reader ran. The recorded
// build has no code for a key Go does not check.
describe("the Node reader agrees with the recorded plugin report", () => {
  const report = JSON.parse(
    readFileSync(
      join(FIXTURES, "plugin-reports", "trustinspector-fix.json"),
      "utf-8",
    ),
  );
  // The plugin lists one material per certificate with every file that holds
  // it, so a certificate that is also in a container has a container path
  // first; the single file is the one read here.
  const singlePaths = (material) =>
    (material.paths || [material.path]).filter((file) =>
      file.startsWith("/single/"),
    );
  const materials = report.materials.filter(
    (material) =>
      material.kind === "certificate" && singlePaths(material).length > 0,
  );
  it("has a material for every certificate file", () => {
    const covered = new Set(
      materials.flatMap((material) =>
        singlePaths(material).map((file) => basename(file)),
      ),
    );
    assert.deepStrictEqual(
      [...covered].sort(),
      readdirSync(SINGLE)
        .filter((file) => /\.(crt|der)$/.test(file))
        .sort(),
    );
  });
  for (const material of materials) {
    it(`${basename(singlePaths(material)[0])}`, () => {
      const file = basename(singlePaths(material)[0]);
      const [record] = recordsFromEntries(
        classifyCryptoFile(readFileSync(join(SINGLE, file))).entries,
        { location: singlePaths(material)[0], fileBase: file },
      );
      assert.strictEqual(record.name, material.name);
      assert.strictEqual(record.subject, material.subject);
      assert.strictEqual(record.issuer, material.issuer);
      assert.strictEqual(record.certSha256, material.certSha256);
      assert.strictEqual(record.keyName, material.keyName);
      assert.strictEqual(record.keyBits, material.keyBits);
      const [state] = EXPECTED[file.replace(/\.(crt|der)$/, "")];
      assert.deepStrictEqual(
        state === UNCHECKED ? [] : record.parseIssues || [],
        material.parseIssues || [],
      );
    });
  }
});
