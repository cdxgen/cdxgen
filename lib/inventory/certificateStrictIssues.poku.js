// The parse issue of a certificate or a public key names the first thing
// Go's crypto/x509 refuses, and after that a key that such a parser does not
// check but that does not decode or that anyone can break. Every case here is
// built from its DER elements, next to a control that has no issue.

import { generateKeyPairSync } from "node:crypto";

import { assert, describe, it } from "poku";

import {
  inspectSpki,
  readCertificateFields,
  strictIssues,
  walkCertificate,
} from "./certificateParse.js";
import { classifyCryptoFile } from "./certificates.js";

const hex = (text) => Buffer.from(text.replace(/\s/g, ""), "hex");
const tlv = (tag, ...parts) => {
  const content = Buffer.concat(parts);
  const size =
    content.length < 0x80
      ? [content.length]
      : content.length < 0x100
        ? [0x81, content.length]
        : [0x82, content.length >> 8, content.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...size]), content]);
};
const seq = (...parts) => tlv(0x30, ...parts);
const oid = (dotted) => {
  const [first, second, ...rest] = dotted.split(".").map(Number);
  const bytes = [first * 40 + second];
  for (const arc of rest) {
    const digits = [arc & 0x7f];
    for (let left = arc >>> 7; left > 0; left >>>= 7) {
      digits.unshift((left & 0x7f) | 0x80);
    }
    bytes.push(...digits);
  }
  return tlv(0x06, Buffer.from(bytes));
};
const NULL = tlv(0x05);
const bits = (key, unused = 0) => tlv(0x03, Buffer.from([unused]), key);
const utf8 = (text) => tlv(0x0c, Buffer.from(text));
const utcTime = (text) => tlv(0x17, Buffer.from(text));
const named = (type, value) => seq(tlv(0x31, seq(type, value)));

const X25519 = "1.3.101.110";
const X448 = "1.3.101.111";
const ED25519 = "1.3.101.112";
const ED448 = "1.3.101.113";
const EC = "1.2.840.10045.2.1";
const RSA = "1.2.840.113549.1.1.1";
const ML_DSA = [17, 18, 19].map((n) => `2.16.840.1.101.3.4.3.${n}`);
const ML_KEM = [1, 2, 3].map((n) => `2.16.840.1.101.3.4.4.${n}`);
const SECP256R1 = "1.2.840.10045.3.1.7";

const spki = (algorithm, key, ...parameters) =>
  seq(seq(oid(algorithm), ...parameters), bits(key));

// Keys of the published test vectors: RFC 7748 sections 6.1 and 6.2 and RFC
// 8032 sections 7.1 and 7.4.
const PUBLISHED = {
  [X25519]: hex(
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
  ),
  [X448]: hex(
    `9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c
     22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0`,
  ),
  [ED25519]: hex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  ),
  [ED448]: hex(
    `5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778
     edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180`,
  ),
};

const GOOD_SPKI = spki(ED25519, PUBLISHED[ED25519]);
const SIGNATURE_ALGORITHM = seq(oid("1.2.840.113549.1.1.11"), NULL);
const NAME = named(oid("2.5.4.3"), utf8("case"));
const TIMES = [utcTime("260101000000Z"), utcTime("270101000000Z")];
const V3 = tlv(0xa0, tlv(0x02, Buffer.from([2])));

const certificate = ({
  version = V3,
  algorithm = SIGNATURE_ALGORITHM,
  issuer = NAME,
  times = TIMES,
  subject = NAME,
  key = GOOD_SPKI,
  tail = [],
  signature = bits(Buffer.alloc(8, 1)),
  after = [],
} = {}) =>
  seq(
    seq(
      version,
      tlv(0x02, Buffer.from([1])),
      algorithm,
      issuer,
      seq(...times),
      subject,
      key,
      ...tail,
    ),
    algorithm,
    signature,
    ...after,
  );

const extension = (id, value, ...rest) =>
  seq(oid(id), tlv(0x04, value), ...rest);
const extensions = (...entries) => tlv(0xa3, seq(...entries));
const withExtension = (id, value) =>
  certificate({ tail: [extensions(extension(id, value))] });

const issuesOf = (der) => {
  const walk = walkCertificate(der);
  assert.ok(walk, "the walk reads the certificate");
  return strictIssues(walk);
};
const issueOf = (der) => {
  const issues = issuesOf(der);
  assert.ok(issues.length <= 1, issues.join());
  return issues[0];
};
// The code of a key, which must be the same in a certificate and in a file of
// its own.
const keyIssueOf = (key) => {
  const issue = issueOf(certificate({ key }));
  assert.strictEqual(inspectSpki(key).issues[0], issue);
  return issue;
};

describe("elliptic curve keys", () => {
  const curves = [
    ["P-224", "1.3.132.0.33", 28],
    ["P-256", SECP256R1, 32],
    ["P-384", "1.3.132.0.34", 48],
    ["P-521", "1.3.132.0.35", 66],
  ];
  for (const [name, curve, size] of curves) {
    const issue = (point) => keyIssueOf(spki(EC, point, oid(curve)));

    it(`accepts generated ${name} keys and no point next to them`, () => {
      // A wrong field prime or coefficient would refuse the runtime's keys.
      for (let i = 0; i < 4; i++) {
        const { publicKey } = generateKeyPairSync("ec", { namedCurve: name });
        const der = publicKey.export({ type: "spki", format: "der" });
        assert.strictEqual(keyIssueOf(der), undefined);
        const point = Buffer.from(der.subarray(der.length - 2 * size - 1));
        point[2 * size] ^= 1;
        assert.strictEqual(issue(point), "ec-invalid-point");
      }
    });

    it(`tells a compressed ${name} point from an invalid one`, () => {
      const zeros = (first, length) =>
        Buffer.concat([Buffer.from(first), Buffer.alloc(length)]);
      const ones = (first, length) =>
        Buffer.concat([Buffer.from(first), Buffer.alloc(length, 0xff)]);
      // The point is not decompressed, so any x of the right length counts.
      assert.strictEqual(issue(zeros([2], size)), "ec-compressed-point");
      assert.strictEqual(issue(ones([3], size)), "ec-compressed-point");
      for (const point of [
        Buffer.alloc(0),
        Buffer.from([0]),
        Buffer.from([4]),
        zeros([2], size - 1),
        zeros([3], size + 1),
        zeros([2], 2 * size),
        zeros([4], 2 * size - 1),
        zeros([4], 2 * size),
        zeros([4], 2 * size + 1),
        ones([4], 2 * size),
        ...[0, 1, 5, 6, 7].map((first) => zeros([first], 2 * size)),
      ]) {
        assert.strictEqual(
          issue(point),
          "ec-invalid-point",
          point.subarray(0, 4).toString("hex"),
        );
      }
    });
  }

  it("refuses a coordinate that is not reduced", () => {
    // P-521 is the curve whose field elements have room for x + p.
    const p = 2n ** 521n - 1n;
    const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-521" });
    const der = publicKey.export({ type: "spki", format: "der" });
    const point = der.subarray(der.length - 133);
    const x = BigInt(`0x${point.subarray(1, 67).toString("hex")}`);
    const shifted = Buffer.concat([
      point.subarray(0, 1),
      Buffer.from((x + p).toString(16).padStart(132, "0"), "hex"),
      point.subarray(67),
    ]);
    assert.strictEqual(
      keyIssueOf(spki(EC, shifted, oid("1.3.132.0.35"))),
      "ec-invalid-point",
    );
  });

  it("reads the parameters before the point", () => {
    const point = Buffer.from([0]);
    const parameters = [
      [[], "invalid-public-key"],
      [[NULL], "invalid-public-key"],
      [[utf8("P-256")], "invalid-public-key"],
      [[tlv(0x06)], "invalid-public-key"],
      // An arc with a leading 0x80, and one that does not end.
      [[tlv(0x06, hex("2a8648ce3d03018007"))], "invalid-public-key"],
      [[tlv(0x06, hex("2a8648ce3d030187"))], "invalid-public-key"],
      [[seq(oid(SECP256R1))], "ec-explicit-parameters"],
      [[oid("1.3.132.0.10")], "ec-unsupported-curve"],
      [[oid("1.2.3.4")], "ec-unsupported-curve"],
      [[oid(SECP256R1)], "ec-invalid-point"],
      // What follows the curve is ignored.
      [[oid(SECP256R1), NULL], "ec-invalid-point"],
    ];
    for (const [params, expected] of parameters) {
      const key = spki(EC, point, ...params);
      assert.strictEqual(keyIssueOf(key), expected, key.toString("hex"));
    }
  });
});

describe("the subjectPublicKey BIT STRING", () => {
  const algorithms = [
    [RSA, []],
    [EC, [seq()]],
    [EC, [oid("1.3.132.0.10")]],
    [EC, [oid(SECP256R1)]],
    [X25519, []],
    [ED25519, []],
    [ML_KEM[1], []],
    ["1.2.3.4", []],
  ];
  it("comes before every other fault of the key", () => {
    const key = Buffer.alloc(32, 0x10);
    for (const [algorithm, params] of algorithms) {
      const identifier = seq(oid(algorithm), ...params);
      for (const bitString of [
        bits(key, 4),
        bits(key, 8),
        bits(Buffer.alloc(0), 1),
        tlv(0x03),
      ]) {
        assert.strictEqual(
          keyIssueOf(seq(identifier, bitString)),
          "invalid-public-key",
          `${algorithm} ${bitString.subarray(0, 3).toString("hex")}`,
        );
      }
      // Without a BIT STRING it is no key at all.
      for (const other of [[], [tlv(0x04, key)]]) {
        const der = seq(identifier, ...other);
        assert.strictEqual(
          issueOf(certificate({ key: der })),
          "invalid-public-key",
        );
        assert.strictEqual(inspectSpki(der), undefined);
      }
    }
  });
});

describe("elements the reference ignores", () => {
  const keyUsage = extension("2.5.29.15", hex("03020780"));
  const badKeyUsage = extension("2.5.29.15", hex("0500"));
  it("are no issue wherever they stand", () => {
    const [identifier, bitString] = [
      seq(oid(ED25519)),
      bits(PUBLISHED[ED25519]),
    ];
    for (const [where, der] of [
      ["the plain certificate", certificate()],
      ["after the signature", certificate({ after: [NULL] })],
      ["stray bytes after the signature", certificate({ after: [hex("ff")] })],
      ["after the key", certificate({ key: seq(identifier, bitString, NULL) })],
      ["after the times", certificate({ times: [...TIMES, NULL] })],
      [
        "after extnValue",
        certificate({
          tail: [extensions(extension("2.5.29.15", hex("03020780"), NULL))],
        }),
      ],
      [
        "after the Extensions",
        certificate({ tail: [tlv(0xa3, seq(keyUsage), NULL)] }),
      ],
      [
        "after [3]",
        certificate({ tail: [extensions(keyUsage), extensions(badKeyUsage)] }),
      ],
      [
        "unique identifiers",
        certificate({
          tail: [
            tlv(0x81, hex("0001")),
            tlv(0x82, hex("0001")),
            extensions(keyUsage),
          ],
        }),
      ],
      // The optional elements are read in one order, so nothing after one
      // that is out of place is read.
      [
        "[4] before [3]",
        certificate({ tail: [tlv(0xa4), extensions(badKeyUsage)] }),
      ],
      [
        "[2] before [1]",
        certificate({ tail: [tlv(0x82), tlv(0x81), extensions(badKeyUsage)] }),
      ],
      [
        "extensions of a v2 certificate",
        certificate({
          version: tlv(0xa0, tlv(0x02, Buffer.from([1]))),
          tail: [extensions(badKeyUsage)],
        }),
      ],
    ]) {
      assert.deepStrictEqual(issuesOf(der), [], where);
    }
  });

  it("do not hide the first [3]", () => {
    const der = certificate({
      tail: [extensions(badKeyUsage), extensions(keyUsage)],
    });
    assert.strictEqual(issueOf(der), "invalid-extension:2.5.29.15");
  });

  it("do not make a private key, a CSR or a PKCS container a certificate", () => {
    const one = tlv(0x02, Buffer.from([1]));
    const key = tlv(0x04, Buffer.alloc(32, 1));
    for (const der of [
      // PKCS #8, encrypted PKCS #8, SEC 1, PKCS #1, CSR, PKCS #7, PKCS #12.
      seq(tlv(0x02, Buffer.from([0])), seq(oid(ED25519)), key),
      seq(seq(oid("1.2.840.113549.1.5.13"), seq()), key),
      seq(one, key, tlv(0xa0, oid(SECP256R1)), tlv(0xa1, bits(key))),
      seq(...Array(9).fill(one)),
      seq(
        seq(tlv(0x02, Buffer.from([0])), NAME, GOOD_SPKI, tlv(0xa0)),
        SIGNATURE_ALGORITHM,
        bits(Buffer.alloc(8)),
        NULL,
      ),
      seq(oid("1.2.840.113549.1.7.2"), tlv(0xa0, seq(one)), NULL),
      seq(tlv(0x02, Buffer.from([3])), seq(oid("1.2.840.113549.1.7.1")), seq()),
    ]) {
      assert.strictEqual(walkCertificate(der), undefined);
      // A PKCS #7 container without certificates gives an empty list.
      assert.deepStrictEqual(classifyCryptoFile(der).entries ?? [], []);
    }
  });
});

describe("the fields before the key", () => {
  it("names a version that is not v1, v2 or v3", () => {
    const integer = (...bytes) => tlv(0xa0, tlv(0x02, Buffer.from(bytes)));
    for (const version of [
      integer(3),
      integer(0xff),
      integer(0, 2),
      integer(),
      tlv(0xa0),
      tlv(0xa0, NULL),
      tlv(0xa0, tlv(0x02, Buffer.from([2])), NULL),
      integer(...Array(20).fill(0x7f)),
    ]) {
      assert.strictEqual(
        issueOf(certificate({ version })),
        "invalid-version",
        version.toString("hex"),
      );
    }
    for (const version of [Buffer.alloc(0), integer(0), integer(1)]) {
      assert.deepStrictEqual(issuesOf(certificate({ version })), []);
    }
  });

  it("names a damaged attribute type or value", () => {
    const cn = oid("2.5.4.3");
    const bad = [
      named(tlv(0x06), utf8("x")),
      named(tlv(0x06, hex("558004")), utf8("x")),
      named(tlv(0x06, hex("5584")), utf8("x")),
      named(NULL, utf8("x")),
      named(cn, tlv(0x13, Buffer.from("a@b"))),
      named(cn, tlv(0x02, hex("0001"))),
      seq(tlv(0x31, seq(cn))),
      seq(seq(seq(cn, utf8("x")))),
    ];
    for (const name of bad) {
      const label = name.toString("hex");
      for (const field of ["issuer", "subject"]) {
        assert.strictEqual(
          issueOf(certificate({ [field]: name })),
          "invalid-name-string",
          `${field} ${label}`,
        );
      }
    }
    for (const value of [
      utf8("x"),
      tlv(0x02, Buffer.from([1])),
      // A string type without a decoder of its own is kept as its bytes.
      tlv(0x1a, Buffer.from("x")),
    ]) {
      assert.deepStrictEqual(
        issuesOf(certificate({ subject: named(cn, value) })),
        [],
      );
    }
    const { subject } = readCertificateFields(
      walkCertificate(certificate({ subject: bad[0] })),
    );
    assert.ok(!String(subject).includes("undefined"), subject);
  });

  it("reads the issuer, the validity and the subject in that order", () => {
    const badName = named(oid("2.5.4.3"), tlv(0x13, Buffer.from("a@b")));
    const badTimes = [utcTime("261301000000Z"), TIMES[1]];
    assert.strictEqual(
      issueOf(certificate({ issuer: badName, times: badTimes })),
      "invalid-name-string",
    );
    assert.strictEqual(
      issueOf(certificate({ times: badTimes, subject: badName })),
      "malformed-validity",
    );
  });

  it("names a time in no accepted format", () => {
    for (const text of [
      "260101000000",
      "260230000000Z",
      "260101240000Z",
      "260101000000+0000",
      "260101000000-0000",
      "260101000000+2500",
    ]) {
      assert.strictEqual(
        issueOf(certificate({ times: [utcTime(text), TIMES[1]] })),
        "malformed-validity",
        text,
      );
    }
    for (const text of ["2601010000Z", "260101000000+0100"]) {
      assert.deepStrictEqual(
        issuesOf(certificate({ times: [utcTime(text), TIMES[1]] })),
        [],
        text,
      );
    }
    assert.strictEqual(
      issueOf(certificate({ times: [TIMES[0]] })),
      "malformed-validity",
    );
  });
});

describe("the fields after the key", () => {
  it("names a damaged signature last", () => {
    const damaged = [
      tlv(0x03),
      bits(Buffer.alloc(0), 1),
      bits(Buffer.from([1]), 1),
      bits(Buffer.alloc(2), 8),
    ];
    for (const signature of damaged) {
      assert.strictEqual(issueOf(certificate({ signature })), "rejected");
    }
    assert.strictEqual(
      issueOf(
        certificate({
          signature: damaged[0],
          tail: [extensions(extension("2.5.29.15", NULL))],
        }),
      ),
      "invalid-extension:2.5.29.15",
    );
    // Padding bits that are zero are allowed in a signature.
    assert.deepStrictEqual(
      issuesOf(certificate({ signature: bits(Buffer.from([2]), 1) })),
      [],
    );
  });

  it("refuses a damaged optional element and an extension without an OID", () => {
    for (const tail of [
      [hex("8105")],
      [tlv(0x81), hex("82ff")],
      [hex("a305")],
      [tlv(0xa3)],
      [tlv(0xa3, NULL)],
      [extensions(seq(tlv(0x06), tlv(0x04)))],
      [extensions(seq(NULL, tlv(0x04)))],
      [extensions(seq(oid("1.2.3.4")))],
    ]) {
      assert.strictEqual(
        issueOf(certificate({ tail })),
        "rejected",
        Buffer.concat(tail).toString("hex"),
      );
    }
  });

  it("reads every extension entry before any value", () => {
    const badValue = extension("2.5.29.15", NULL);
    const critical = (value) =>
      seq(oid("1.2.3.4"), tlv(0x01, value), tlv(0x04));
    for (const [entries, expected] of [
      [[badValue, critical(hex("01"))], "malformed-extension-critical"],
      [[badValue, critical(hex("ff"))], "invalid-extension:2.5.29.15"],
      [
        [badValue, extension("1.2.3.4", NULL), extension("1.2.3.4", NULL)],
        "duplicate-extension:1.2.3.4",
      ],
    ]) {
      assert.strictEqual(
        issueOf(certificate({ tail: [extensions(...entries)] })),
        expected,
      );
    }
  });

  it("reads a certificate with more extensions than usual", () => {
    const unknown = Array.from({ length: 100 }, (_, i) =>
      extension(`1.2.3.${i}`, NULL),
    );
    assert.deepStrictEqual(
      issuesOf(certificate({ tail: [extensions(...unknown)] })),
      [],
    );
    assert.strictEqual(
      issueOf(
        certificate({
          tail: [extensions(...unknown, extension("2.5.29.15", NULL))],
        }),
      ),
      "invalid-extension:2.5.29.15",
    );
  });

  it("reads the values of the policy and distribution point extensions", () => {
    const policy = oid("1.2.3.4");
    const uri = tlv(0x86, Buffer.from("http://crl.example/a.crl"));
    const cases = [
      [
        "2.5.29.31",
        seq(seq(tlv(0xa0, tlv(0xa0, uri)))),
        seq(seq(tlv(0xa0, seq(uri)))),
      ],
      ["2.5.29.33", seq(seq(policy, policy)), seq(seq(policy))],
      [
        "2.5.29.36",
        seq(tlv(0x80, Buffer.from([0]))),
        seq(tlv(0x80, hex("0001"))),
      ],
      ["2.5.29.54", tlv(0x02, Buffer.from([0])), tlv(0x02, hex("0001"))],
    ];
    for (const [id, good, bad] of cases) {
      assert.deepStrictEqual(issuesOf(withExtension(id, good)), [], id);
      assert.strictEqual(
        issueOf(withExtension(id, bad)),
        `invalid-extension:${id}`,
      );
    }
  });
});

// Arithmetic on edwards25519, written from RFC 8032 section 5.1 and
// independent of the code under test: the points of small order are found by
// multiplying points of the curve by the prime L.
const P = 2n ** 255n - 19n;
const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const mod = (value, p = P) => ((value % p) + p) % p;
const power = (base, exponent, p = P) => {
  let result = 1n;
  for (const bit of exponent.toString(2)) {
    result = mod(result * result * (bit === "1" ? base : 1n), p);
  }
  return result;
};
const inverse = (value) => power(mod(value), P - 2n);
const D = mod(-121665n * inverse(121666n));
const pointOf = (y) => {
  const xx = mod((y * y - 1n) * inverse(D * y * y + 1n));
  const root = power(xx, (P + 3n) / 8n);
  for (const x of [root, mod(root * power(2n, (P - 1n) / 4n))]) {
    if (mod(x * x) === xx) {
      return [x, y];
    }
  }
  return undefined;
};
const add = ([x1, y1], [x2, y2]) => {
  const product = D * mod(x1 * x2) * mod(y1 * y2);
  return [
    mod((x1 * y2 + x2 * y1) * inverse(1n + product)),
    mod((y1 * y2 + x1 * x2) * inverse(1n - product)),
  ];
};
const multiply = (scalar, point) => {
  let result = [0n, 1n];
  for (const bit of scalar.toString(2)) {
    result = add(result, result);
    if (bit === "1") {
      result = add(result, point);
    }
  }
  return result;
};
const littleEndian = (value, length) =>
  Buffer.from(value.toString(16).padStart(2 * length, "0"), "hex").reverse();
const withTopBit = (key) => {
  const copy = Buffer.from(key);
  copy[copy.length - 1] |= 0x80;
  return copy;
};

describe("Edwards and Montgomery keys", () => {
  const smallOrder = new Map();
  for (let y = 2n; smallOrder.size < 8; y++) {
    const point = pointOf(y);
    if (point) {
      let torsion = multiply(L, point);
      const step = torsion;
      for (let i = 0; i < 8; i++) {
        smallOrder.set(torsion.join(), torsion);
        torsion = add(torsion, step);
      }
    }
  }
  const smallY = [...new Set([...smallOrder.values()].map(([, y]) => y))];
  const p448 = 2n ** 448n - 2n ** 224n - 1n;
  const issue = (algorithm, key) => keyIssueOf(spki(algorithm, key));
  const low = (algorithm, key) => {
    for (const encoding of [key, withTopBit(key)]) {
      assert.strictEqual(
        issue(algorithm, encoding),
        "low-order-public-key",
        encoding.toString("hex"),
      );
    }
  };

  it("names every Ed25519 point of small order", () => {
    assert.strictEqual(smallOrder.size, 8);
    assert.strictEqual(smallY.length, 5);
    for (const y of smallY) {
      low(ED25519, littleEndian(y, 32));
    }
    // y = 0 and y = 1 written without reducing them.
    low(ED25519, littleEndian(P, 32));
    low(ED25519, littleEndian(P + 1n, 32));
  });

  it("names every X25519 value of small order", () => {
    // The map from edwards25519 is u = (1 + y) / (1 - y), RFC 7748 section
    // 4.1. The identity has no u, and u = -1 is on the twist.
    const values = new Set([
      ...smallY
        .filter((y) => y !== 1n)
        .map((y) => mod((1n + y) * inverse(1n - y))),
      P - 1n,
    ]);
    assert.strictEqual(values.size, 5);
    for (const u of values) {
      low(X25519, littleEndian(u, 32));
      if (u < 19n) {
        low(X25519, littleEndian(u + P, 32));
      }
    }
  });

  it("names the X448 and Ed448 values of small order", () => {
    for (const value of [0n, 1n, p448 - 1n, p448, p448 + 1n]) {
      assert.strictEqual(
        issue(X448, littleEndian(value, 56)),
        "low-order-public-key",
      );
      low(ED448, littleEndian(value, 57));
    }
  });

  it("names an Edwards key that is no point of the curve", () => {
    let y = 2n;
    while (pointOf(y)) {
      y++;
    }
    assert.strictEqual(
      issue(ED25519, littleEndian(y, 32)),
      "invalid-public-key",
    );
    // An unreduced y of a point that is not of small order.
    let small = 2n;
    while (!pointOf(small)) {
      small++;
    }
    assert.ok(small < 19n);
    assert.strictEqual(issue(ED25519, littleEndian(small, 32)), undefined);
    assert.strictEqual(
      issue(ED25519, littleEndian(small + P, 32)),
      "invalid-public-key",
    );
    // x^2 = (y^2 - 1) / (d y^2 - 1) on edwards448, RFC 8032 section 5.2.
    const isPoint448 = (value) => {
      const yy = value * value;
      return (
        power(
          mod((yy - 1n) * (-39081n * yy - 1n), p448),
          (p448 - 1n) / 2n,
          p448,
        ) === 1n
      );
    };
    for (let value = 2n; value < 12n; value++) {
      assert.strictEqual(
        issue(ED448, littleEndian(value, 57)),
        isPoint448(value) ? undefined : "invalid-public-key",
        String(value),
      );
    }
    const high = Buffer.from(PUBLISHED[ED448]);
    high[56] |= 1;
    assert.strictEqual(issue(ED448, high), "invalid-public-key");
  });

  it("accepts published keys, a twist point, unreduced values and a mixed order", () => {
    for (const [algorithm, key] of Object.entries(PUBLISHED)) {
      assert.strictEqual(issue(algorithm, key), undefined, algorithm);
    }
    // v^2 = u^3 + 486662 u^2 + u has no root for a point of the twist.
    let twist = 2n;
    while (
      power(mod(twist ** 3n + 486662n * twist ** 2n + twist), (P - 1n) / 2n) ===
      1n
    ) {
      twist++;
    }
    assert.strictEqual(issue(X25519, littleEndian(twist, 32)), undefined);
    for (let u = 2n; u < 19n; u++) {
      assert.strictEqual(issue(X25519, littleEndian(P + u, 32)), undefined);
    }
    assert.strictEqual(issue(X448, Buffer.alloc(56, 0xff)), undefined);
    const key = PUBLISHED[ED25519];
    const point = pointOf(
      BigInt(`0x${Buffer.from(key).reverse().toString("hex")}`),
    );
    for (const torsion of smallOrder.values()) {
      const [, y] = add(point, torsion);
      assert.strictEqual(issue(ED25519, littleEndian(y, 32)), undefined);
    }
  });
});

describe("post-quantum keys", () => {
  const issue = (algorithm, key) => keyIssueOf(spki(algorithm, key));
  const seed = Buffer.alloc(32, 0xab);

  it("names an ML-KEM key that is all zero or not reduced", () => {
    for (const [index, algorithm] of ML_KEM.entries()) {
      const size = 384 * (index + 2);
      const key = (vector) => Buffer.concat([vector, seed]);
      // The coefficients 3328 and 0 in turn, the largest one FIPS 203 allows.
      const largest = Buffer.alloc(size, hex("000d00"));
      assert.strictEqual(issue(algorithm, key(largest)), undefined);
      const zero = Buffer.alloc(size);
      assert.strictEqual(issue(algorithm, key(zero)), "zero-public-key");
      assert.strictEqual(
        issue(algorithm, Buffer.alloc(size + 32)),
        "zero-public-key",
      );
      // 3329 as the first and as the last coefficient of the vector.
      for (const [at, bytes] of [
        [0, "010d00"],
        [size - 3, "0010d0"],
      ]) {
        const vector = Buffer.from(largest);
        hex(bytes).copy(vector, at);
        assert.strictEqual(
          issue(algorithm, key(vector)),
          "invalid-public-key",
          `${algorithm} at ${at}`,
        );
      }
      // One coefficient of one is enough for a key that is not zero, and the
      // seed takes any value.
      zero[size - 1] = 1;
      assert.strictEqual(issue(algorithm, key(zero)), undefined);
      assert.strictEqual(
        issue(algorithm, Buffer.concat([largest, Buffer.alloc(32, 0xff)])),
        undefined,
      );
    }
  });

  it("names an ML-DSA key whose t1 is zero", () => {
    for (const [index, algorithm] of ML_DSA.entries()) {
      const key = Buffer.concat([seed, Buffer.alloc(320 * [4, 6, 8][index])]);
      assert.strictEqual(issue(algorithm, key), "zero-public-key");
      key[key.length - 1] = 1;
      assert.strictEqual(issue(algorithm, key), undefined);
      seed.fill(0).copy(key);
      assert.strictEqual(issue(algorithm, key), undefined);
      seed.fill(0xab);
    }
  });
});

describe("keys of a fixed length without parameters", () => {
  const slhDsa = [20, 26, 35, 41].flatMap((first) =>
    [32, 32, 48, 48, 64, 64].map((size, index) => [
      `2.16.840.1.101.3.4.3.${first + index}`,
      Buffer.alloc(size, 7),
    ]),
  );
  const sound = [
    ...Object.entries(PUBLISHED),
    ...ML_DSA.map((id, i) => [id, Buffer.alloc([1312, 1952, 2592][i], 1)]),
    ...ML_KEM.map((id, i) => [id, Buffer.alloc([800, 1184, 1568][i], 1)]),
    ...slhDsa,
  ];
  it("have no other length and no parameters", () => {
    assert.strictEqual(sound.length, 34);
    for (const [algorithm, key] of sound) {
      assert.strictEqual(
        keyIssueOf(spki(algorithm, key)),
        undefined,
        algorithm,
      );
      for (const other of [
        spki(algorithm, key.subarray(1)),
        spki(algorithm, Buffer.concat([key, Buffer.from([1])])),
        spki(algorithm, Buffer.alloc(0)),
        spki(algorithm, key, NULL),
      ]) {
        assert.strictEqual(keyIssueOf(other), "invalid-public-key", algorithm);
      }
    }
  });

  it("have a value of any kind under an algorithm without checks", () => {
    assert.strictEqual(
      keyIssueOf(spki("1.2.3.4", Buffer.alloc(5), NULL)),
      undefined,
    );
  });

  it("are reported beside a refusal of the certificate", () => {
    const weak = spki(X25519, Buffer.alloc(32));
    const short = spki(X25519, Buffer.alloc(31, 9));
    const issuesOf = (options, trailing) =>
      strictIssues(walkCertificate(certificate(options)), { trailing });
    const tail = [extensions(extension("2.5.29.15", NULL))];
    assert.deepStrictEqual(issuesOf({ key: weak }), ["low-order-public-key"]);
    assert.deepStrictEqual(issuesOf({ key: weak, tail }), [
      "invalid-extension:2.5.29.15",
      "low-order-public-key",
    ]);
    assert.deepStrictEqual(issuesOf({ key: weak, signature: tlv(0x03) }), [
      "rejected",
      "low-order-public-key",
    ]);
    assert.deepStrictEqual(issuesOf({ key: weak }, true), [
      "low-order-public-key",
      "trailing-data",
    ]);
    // A key that does not decode takes its place in the reading order.
    assert.deepStrictEqual(issuesOf({ key: short, tail }), [
      "invalid-public-key",
    ]);
    assert.deepStrictEqual(issuesOf({ key: short }, true), [
      "invalid-public-key",
      "trailing-data",
    ]);
  });

  it("read a mailbox name constraint like the reference", () => {
    const issueFor = (text) => {
      const name = tlv(0x81, Buffer.from(text, "latin1"));
      return issueOf(
        certificate({
          tail: [
            extensions(
              extension("2.5.29.30", tlv(0x30, tlv(0xa0, tlv(0x30, name)))),
            ),
          ],
        }),
      );
    };
    for (const text of [
      "a@b.example",
      "a.b+c@x",
      '"a b"@x',
      "a\\/b@x",
      '"\\""@x',
      "a@",
    ]) {
      assert.strictEqual(issueFor(text), undefined, text);
    }
    for (const text of [
      "@x",
      ".a@x",
      "a.@x",
      "a..b@x",
      "a b@x",
      '"a@x',
      "a@x.",
      "a@b c",
      "a(b@x",
      "a@b@c",
      "a@x..",
    ]) {
      assert.strictEqual(issueFor(text), "invalid-extension:2.5.29.30", text);
    }
  });
});
