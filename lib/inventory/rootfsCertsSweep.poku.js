// The sweep of collectRootfsCertificates(): which files of a tree it reads,
// how deep it goes and what it reports when a limit is reached. The trees are
// built from the certificates of test/data/cbom-certs.

import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import {
  collectRootfsCertificates,
  deriveCryptoSourceType,
} from "./rootfsCerts.js";

const GENERATED = resolve("test", "data", "cbom-certs", "generated");
const fixture = (name) => readFileSync(join(GENERATED, name), "utf-8");

const PEM = fixture("rootA.crt");
const OTHER_PEM = fixture("rootB.crt");
const SECRET = fixture("tls-secret.yaml");
const ANDROID = fixture("network_security_config.xml");
const PREAMBLE =
  "Bag Attributes\n    friendlyName: demo\nsubject=CN = Demo\n".repeat(4);

// A temporary tree of the given files, removed after `run`.
function withTree(files, run) {
  const dir = mkdtempSync(join(tmpdir(), "rootfs-sweep-"));
  try {
    for (const [target, content] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, target)), { recursive: true });
      writeFileSync(join(dir, target), content);
    }
    return run(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const occurrences = (component) =>
  (component.evidence?.occurrences || []).map((o) => o.location);

// Each location a certificate is listed at, once however many certificates
// the file holds.
const certificateLocations = (result) =>
  [
    ...new Set(
      result.components
        .filter((c) => c.cryptoProperties?.assetType === "certificate")
        .flatMap(occurrences),
    ),
  ].sort();

// The locations of the Android pins, which are listed on public keys.
const pinLocations = (result) =>
  result.components
    .flatMap(occurrences)
    .filter((location) => location.endsWith(".xml"))
    .sort();

describe("the rootfs sweep reads files with a certificate name in full", () => {
  it("finds a PEM after a preamble, whatever the case of the name", () => {
    withTree(
      {
        "data/a.pem": `${PREAMBLE}${PEM}`,
        "data/UP.CER": `${PREAMBLE}${PEM}`,
        "data/cacerts": `${PREAMBLE}${PEM}`,
        // Without such a name only the first bytes are read.
        "data/notes": `${PREAMBLE}${PEM}`,
      },
      (dir) => {
        assert.deepStrictEqual(
          certificateLocations(collectRootfsCertificates(dir)),
          ["/data/UP.CER", "/data/a.pem", "/data/cacerts"],
        );
      },
    );
  });

  it("leaves out the kernel file systems at the root only", () => {
    withTree(
      {
        "proc/1/a.pem": PEM,
        "sys/kernel/a.pem": PEM,
        "app/proc/a.pem": PEM,
        "run/secrets/a.pem": PEM,
      },
      (dir) => {
        assert.deepStrictEqual(
          certificateLocations(collectRootfsCertificates(dir)),
          ["/app/proc/a.pem", "/run/secrets/a.pem"],
        );
      },
    );
  });

  it("names a file below a server directory of the root as its configuration", () => {
    assert.strictEqual(
      deriveCryptoSourceType("etc/letsencrypt/renewal/leaf"),
      "server-config",
    );
    assert.strictEqual(
      deriveCryptoSourceType("app/myetc/nginx/leaf"),
      "generic",
    );
  });

  it("creates no component for text that mentions a certificate", () => {
    const mention =
      "A file starts with -----BEGIN CERTIFICATE----- and ends with -----END CERTIFICATE----- in PEM.\n";
    withTree(
      {
        "data/howto.pem": mention,
        "data/howto.key":
          "Keys start -----BEGIN PRIVATE KEY----- and end -----END PRIVATE KEY----- always.\n",
        "data/README": `${mention}${PEM}`,
        "data/request.pem": `${PREAMBLE}-----BEGIN CERTIFICATE REQUEST-----\nTUlJQg==\n-----END CERTIFICATE REQUEST-----\n`,
        "data/binary.der": "not a certificate",
        "data/empty.yaml":
          "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\ndata:\n  tls.crt: ''\n",
      },
      (dir) => {
        assert.deepStrictEqual(collectRootfsCertificates(dir).components, []);
      },
    );
  });
});

describe("the rootfs walk reads TLS secrets and Android pins anywhere", () => {
  it("reads YAML files of any case and res/xml files of any directory", () => {
    withTree(
      {
        "data/deploy/secret.YML": SECRET,
        "res/xml/network_security_config.xml": ANDROID,
        "usr/local/thing/res/xml/pins.xml": ANDROID,
        // Not under res/xml, so not an Android configuration.
        "usr/local/thing/xml/pins.xml": ANDROID,
        // A PEM file with a YAML name is still read for its content.
        "data/cert.yaml": OTHER_PEM,
      },
      (dir) => {
        const result = collectRootfsCertificates(dir);
        const locations = certificateLocations(result);
        assert.ok(locations.includes("/data/deploy/secret.YML#data.tls.crt"));
        assert.ok(locations.includes("/data/cert.yaml"));
        assert.deepStrictEqual(pinLocations(result), [
          "/res/xml/network_security_config.xml",
          "/usr/local/thing/res/xml/pins.xml",
        ]);
      },
    );
  });

  it("reads Kubernetes JSON and UTF-16 manifests", () => {
    const secret = {
      apiVersion: "v1",
      kind: "List",
      items: [
        {
          kind: "Secret",
          type: "kubernetes.io/tls",
          metadata: { name: "web" },
          data: {
            "tls.crt": Buffer.from(PEM).toString("base64"),
            "tls.key": "cHJpdmF0ZS1rZXktbWF0ZXJpYWw=",
          },
        },
      ],
    };
    const json = JSON.stringify(secret);
    withTree(
      {
        ".k8s/s.json": json,
        "data/ps.yaml": Buffer.from(`\ufeff${json}`, "utf16le"),
        "data/ps.json": Buffer.from(`\ufeff${json}`, "utf16le"),
        "app/package.json": '{"name": "kubernetes.io/tls"}',
      },
      (dir) => {
        const result = collectRootfsCertificates(dir);
        assert.deepStrictEqual(certificateLocations(result), [
          "/.k8s/s.json#data.tls.crt",
          "/data/ps.json#data.tls.crt",
          "/data/ps.yaml#data.tls.crt",
        ]);
        assert.ok(!JSON.stringify(result).includes("cHJpdmF0ZS1rZXk"));
      },
    );
  });

  it("does not count other JSON files against the read limit", () => {
    const files = { "z/s.json": "" };
    for (let i = 0; i < 5; i++) {
      files[`a/${i}.json`] = '{"name": "x"}';
    }
    files["z/s.json"] = JSON.stringify({
      apiVersion: "v1",
      kind: "Secret",
      type: "kubernetes.io/tls",
      stringData: { "tls.crt": PEM },
    });
    withTree(files, (dir) => {
      const result = collectRootfsCertificates(dir, { maxFiles: 1 });
      assert.deepStrictEqual(certificateLocations(result), [
        "/z/s.json#stringData.tls.crt",
      ]);
    });
  });

  it("lists a secret once when a directory symlink leads to it", () => {
    if (process.platform === "win32") {
      return;
    }
    withTree({ "run/secrets/x/tls.yaml": SECRET }, (dir) => {
      const plain = collectRootfsCertificates(dir);
      mkdirSync(join(dir, "var"));
      symlinkSync(join("..", "run"), join(dir, "var", "run"));
      const linked = collectRootfsCertificates(dir);
      assert.ok(certificateLocations(plain).length);
      assert.deepStrictEqual(linked.components, plain.components);
    });
  });

  it("does not throw on malformed or expanding YAML and XML", () => {
    const aliases = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"];
    for (let i = 1; i < 9; i++) {
      aliases.push(
        `a${i}: &a${i} [${Array(10)
          .fill(`*a${i - 1}`)
          .join(", ")}]`,
      );
    }
    withTree(
      {
        "a/broken.yaml": "type: kubernetes.io/tls\n: [ {{{\n",
        "a/bomb.yaml": `# kubernetes.io/tls\n${aliases.join("\n")}\n`,
        "a/deep.yaml": `# kubernetes.io/tls\n${"[".repeat(20000)}\n`,
        "a/res/xml/broken.xml": "<network-security-config><pin-set>",
        "a/res/xml/deep.xml": `<network-security-config>${"<a>".repeat(20000)}${"</a>".repeat(20000)}</network-security-config>`,
        "z/secret.yaml": SECRET,
      },
      (dir) => {
        assert.deepStrictEqual(
          certificateLocations(collectRootfsCertificates(dir)),
          ["/z/secret.yaml#data.tls.crt"],
        );
      },
    );
  });

  it("counts the YAML and XML reads apart from the certificate reads", () => {
    const files = {
      "a/one.pem": PEM,
      "a/two.pem": OTHER_PEM,
      "b/one.yaml": "a: 1\n",
      "b/two.yaml": "a: 2\n",
      "c/res/xml/pins.xml": ANDROID,
    };
    withTree(files, (dir) => {
      // Three YAML and XML reads and two certificate reads: one budget of
      // three or less shared between them would lose a certificate or a pin.
      const both = collectRootfsCertificates(dir, { maxFiles: 3 });
      assert.deepStrictEqual(certificateLocations(both), [
        "/a/one.pem",
        "/a/two.pem",
      ]);
      assert.strictEqual(pinLocations(both).length, 1);
      // With one read each, one certificate and one pin are still read.
      const one = collectRootfsCertificates(dir, { maxFiles: 1 });
      assert.strictEqual(certificateLocations(one).length, 1);
      assert.strictEqual(pinLocations(one).length, 1);
    });
  });
});

describe("the depth limit of the rootfs sweep", () => {
  it("finds files deeper than maxDepth, under candidate directories too", () => {
    const deep = Array(20).fill("d").join("/");
    withTree(
      {
        [`usr/local/app/${deep}/deep.crt`]: PEM,
        [`etc/ssl/certs/${deep}/deeper.crt`]: OTHER_PEM,
      },
      (dir) => {
        assert.deepStrictEqual(
          certificateLocations(collectRootfsCertificates(dir)),
          [
            `/etc/ssl/certs/${deep}/deeper.crt`,
            `/usr/local/app/${deep}/deep.crt`,
          ],
        );
        const limited = collectRootfsCertificates(dir, { maxSweepDepth: 5 });
        assert.deepStrictEqual(certificateLocations(limited), []);
        assert.ok(limited.warnings.includes("depth limit (5) exceeded in /"));
      },
    );
  });
});

describe("the warnings of the rootfs walk", () => {
  it("returns each warning once", () => {
    const files = {};
    for (let i = 0; i < 10; i++) {
      files[`a/${i}.pem`] = PEM;
    }
    withTree(files, (dir) => {
      const { warnings } = collectRootfsCertificates(dir, { maxFiles: 1 });
      assert.deepStrictEqual(warnings, ["file count limit (1) reached"]);
    });
  });

  it("returns at most 100 and says that further ones were left out", () => {
    const files = {};
    for (let i = 0; i < 100; i++) {
      files[`a/${i}.pem`] = PEM;
    }
    withTree(files, (dir) => {
      const limits = { maxFileBytes: 10 };
      const exact = collectRootfsCertificates(dir, limits).warnings;
      assert.strictEqual(exact.length, 100);
      assert.ok(exact.every((w) => w.startsWith("file over 10 bytes")));
      writeFileSync(join(dir, "a", "more.pem"), PEM);
      const capped = collectRootfsCertificates(dir, limits).warnings;
      assert.strictEqual(capped.length, 100);
      assert.strictEqual(capped.at(-1), "further warnings were left out");
    });
  });
});
