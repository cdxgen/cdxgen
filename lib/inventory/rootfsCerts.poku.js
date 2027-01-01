import { spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import {
  collectRootfsCertificates,
  deriveCryptoSourceType,
  isSystemCaStorePath,
  systemTrustDomainForPath,
} from "./rootfsCerts.js";

const ROOTFS = join("test", "data", "cbom-certs", "rootfs");
const GENERATED = join("test", "data", "cbom-certs", "generated");

const certNames = (result) =>
  result.components
    .filter((c) => c.cryptoProperties?.assetType === "certificate")
    .map((c) => c.name)
    .sort();
const locations = (component) =>
  (component.evidence?.occurrences || []).map((o) => o.location);

const withTmp = (fn) => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-rootfs-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

// The system CA store locations of the coverage table, and the shapes that
// are a project's own directories or names and must never match (issue 4977).
const CA_STORE_PATH_CASES = [
  ["/etc/ssl/certs/ca-certificates.crt", true],
  ["/tmp/x/rootfs/etc/ssl/certs/ca.pem", true],
  ["etc/ssl/certs/ca.pem", true],
  ["etc/ssl/certs", true],
  ["/usr/share/ca-certificates/mozilla/one.crt", true],
  ["/usr/local/share/ca-certificates/local.crt", true],
  ["/var/lib/ca-certificates/openssl/one.pem", true],
  ["/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", true],
  ["/usr/share/pki/ca-trust-source/anchors/one.crt", true],
  ["/etc/ssl/cert.pem", true],
  ["etc/ssl/cert.pem", true],
  ["x/rootfs/etc/ssl/cert.pem", true],
  ["C:\\x\\etc\\ssl\\cert.pem", true],
  // The trust store file row answers only when the path names the file,
  // never for a directory that holds the file's name (issue 4977).
  ["etc/ssl/cert.pem/x.pem", false],
  ["etc/ssl/cert.pem/", false],
  ["etc/ssl/cert.pem//", false],
  ["deploy/ca-certificates/ca.pem", false],
  ["ca-certificates/ca.pem", false],
  ["deploy/ca-certificates.crt", false],
  ["x/usr/share/ca-certificates-extra/a.pem", false],
  ["/etc/ssl/cert.pem.bak", false],
];

describe("isSystemCaStorePath()", () => {
  it("matches a system CA store location and never a name like one", () => {
    for (const [path, expected] of CA_STORE_PATH_CASES) {
      assert.strictEqual(isSystemCaStorePath(path), expected, path);
      // The same path with Windows separators, and without a leading slash.
      const backslashed = path.replace(/\//g, "\\");
      assert.strictEqual(
        isSystemCaStorePath(backslashed),
        expected,
        backslashed,
      );
      const unslashed = path.replace(/^\//, "");
      assert.strictEqual(isSystemCaStorePath(unslashed), expected, unslashed);
    }
  });

  it("answers nothing for an empty path", () => {
    assert.strictEqual(isSystemCaStorePath(""), false);
    assert.strictEqual(isSystemCaStorePath(undefined), false);
  });
});

// The repository-keyring rows of the coverage table, with the trust domain
// the plugin's deriveTrustDomain gives each row, and the shapes that are a
// project's own directories and must never match (issue 4977).
const KEYRING_DOMAIN_CASES = [
  ["etc/apt/trusted.gpg.d/x.gpg", "apt"],
  ["/tmp/x/rootfs/usr/share/keyrings/a.gpg", "apt"],
  ["etc/pki/rpm-gpg/k.pem", "rpm"],
  ["/usr/share/distribution-gpg-keys/k.pem", "rpm"],
  ["etc/apk/keys/a.pem", "apk"],
  ["C:\\x\\etc\\apk\\keys\\a.pem", "apk"],
  ["deploy/keyrings/ca.pem", undefined],
  ["keyrings/ca.pem", undefined],
  ["deploy/apt/k.pem", undefined],
  ["deploy/rpm-gpg/ca.pem", undefined],
  ["deploy/distribution-gpg-keys/ca.pem", undefined],
  ["deploy/apk/keys/ca.pem", undefined],
];

describe("systemTrustDomainForPath()", () => {
  it("names the keyring domain of a system location and answers nothing for a project directory", () => {
    for (const [path, expected] of KEYRING_DOMAIN_CASES) {
      assert.strictEqual(systemTrustDomainForPath(path), expected, path);
      // The same path with Windows separators, and without a leading slash.
      const backslashed = path.replace(/\//g, "\\");
      assert.strictEqual(
        systemTrustDomainForPath(backslashed),
        expected,
        backslashed,
      );
      const unslashed = path.replace(/^\//, "");
      assert.strictEqual(
        systemTrustDomainForPath(unslashed),
        expected,
        unslashed,
      );
    }
  });

  it("answers ca-store for the CA store rows and nothing else for them", () => {
    for (const [path, expected] of CA_STORE_PATH_CASES) {
      assert.strictEqual(
        systemTrustDomainForPath(path),
        expected ? "ca-store" : undefined,
        path,
      );
    }
  });

  it("never answers for the other table's rows", () => {
    // A keyring location is not a CA store and a CA store location is not a
    // keyring: the two tables share no row.
    for (const [path, expected] of KEYRING_DOMAIN_CASES) {
      if (expected !== undefined) {
        assert.strictEqual(isSystemCaStorePath(path), false, path);
      }
    }
  });

  it("answers with the table order when a path names rows of two tables", () => {
    // The ca-store rows are read before the keyring rows, and apt before
    // apk, so a path that names a row of each table gets the first answer.
    assert.strictEqual(
      systemTrustDomainForPath("/etc/ssl/certs/usr/share/keyrings/a.gpg"),
      "ca-store",
    );
    assert.strictEqual(
      systemTrustDomainForPath("/etc/apt/trusted.gpg.d/etc/apk/keys/a.pem"),
      "apt",
    );
  });

  it("names the key directories of every package manager", () => {
    for (const [path, expected] of [
      ["etc/apt/trusted.gpg", "apt"],
      ["etc/apt/keyrings/vendor.asc", "apt"],
      ["etc/apt/sources.list.d/a.sources", "apt"],
      ["usr/share/pki/rpm-gpg/RPM-GPG-KEY-a", "rpm"],
      ["usr/lib/rpm/gnupg/keys/a.asc", "rpm"],
      ["usr/lib/rpm/pqkeys/a.pem", "rpm"],
      ["usr/lib/alt-gpgkeys/pubring.gpg", "rpm"],
      ["usr/share/apk/keys/x86_64/a.rsa.pub", "apk"],
      ["usr/lib/apk/keys/a.rsa.pub", "apk"],
      ["etc/pacman.d/gnupg/pubring.gpg", "pacman"],
      ["etc/pacman.d/gnupg/trustdb.gpg", undefined],
      ["var/db/xbps/keys/aa:bb.plist", "xbps"],
      ["var/db/xbps/pkgdb-0.38.plist", undefined],
      ["usr/share/openpgp-keys/gentoo-release.asc", "portage"],
      ["usr/share/openpgp-keys/other.asc", undefined],
    ]) {
      assert.strictEqual(systemTrustDomainForPath(path), expected, path);
    }
  });

  it("tells trusted, distrusted and merely listed CA files apart", () => {
    for (const source of [
      "etc/pki/ca-trust/source",
      "usr/share/pki/ca-trust-source",
      "etc/pki/trust",
      "usr/share/pki/trust",
      "etc/ca-certificates/trust-source",
      "usr/share/ca-certificates/trust-source",
    ]) {
      for (const [file, domain, sourceType] of [
        ["anchors/a.pem", "ca-store", "ca-store"],
        ["blocklist/a.pem", "ca-distrusted", "ca-blocklist"],
        ["blacklist/a.pem", "ca-distrusted", "ca-blocklist"],
        ["blocklist/a.p11-kit", "ca-distrusted", "ca-blocklist"],
        ["a.p11-kit", "ca-store", "ca-store"],
        ["a.pem", undefined, "ca-deselected"],
      ]) {
        const path = `/${source}/${file}`;
        assert.strictEqual(systemTrustDomainForPath(path), domain, path);
        assert.strictEqual(deriveCryptoSourceType(path), sourceType, path);
        assert.strictEqual(
          isSystemCaStorePath(path),
          domain === "ca-store",
          path,
        );
      }
    }
    assert.strictEqual(
      deriveCryptoSourceType("etc/ca-certificates/extracted/a.pem"),
      "ca-store",
    );
  });

  it("answers nothing for an empty path", () => {
    assert.strictEqual(systemTrustDomainForPath(""), undefined);
    assert.strictEqual(systemTrustDomainForPath(undefined), undefined);
  });
});

describe("collectRootfsCertificates()", () => {
  it("finds the CA bundle, the k8s secret and the Android pin", () => {
    const result = collectRootfsCertificates(ROOTFS);
    assert.deepStrictEqual(certNames(result), [
      "Demo Root A",
      "Demo Root B",
      "Shady Issuing CA 1",
      "api.example.test",
    ]);
    const root = result.components.find((c) => c.name === "Demo Root A");
    assert.deepStrictEqual(locations(root), [
      "/etc/ssl/certs/ca-certificates.crt",
    ]);
    const leaf = result.components.find((c) => c.name === "api.example.test");
    assert.ok(
      locations(leaf)[0].startsWith("/var/run/secrets/tls/tls-secret.yaml#"),
    );
    const pinned = result.components.find((c) =>
      locations(c).includes("/app/res/xml/network_security_config.xml"),
    );
    assert.ok(pinned, "the pin lands on a public-key component");
    assert.strictEqual(
      pinned.cryptoProperties.assetType,
      "related-crypto-material",
    );
  });

  it("is deterministic", () => {
    const a = JSON.stringify(collectRootfsCertificates(ROOTFS));
    const b = JSON.stringify(collectRootfsCertificates(ROOTFS));
    assert.strictEqual(a, b);
  });

  it("matches the bom-refs of the on-disk source scan producer", async () => {
    const { createCryptoCertsBom } = await import("../cli/managedBom.js");
    const scan = await createCryptoCertsBom(ROOTFS, {
      multiProject: true,
      allLayersExplodedDir: ROOTFS,
    });
    const scanRefs = scan.bomJson.components
      .filter((c) => c.cryptoProperties?.assetType === "certificate")
      .map((c) => c["bom-ref"])
      .sort();
    const fallbackRefs = collectRootfsCertificates(ROOTFS)
      .components.filter((c) => c.cryptoProperties?.assetType === "certificate")
      .map((c) => c["bom-ref"])
      .sort();
    assert.deepStrictEqual(fallbackRefs, scanRefs);
  });

  it("returns nothing for a missing root", () => {
    assert.deepStrictEqual(
      collectRootfsCertificates("/no/such/root").components,
      [],
    );
  });

  it("does not follow a symlinked file or directory out of the root", () => {
    if (process.platform === "win32") {
      return;
    }
    withTmp((dir) => {
      const outside = join(dir, "outside");
      mkdirSync(outside);
      cpSync(join(GENERATED, "rootA.crt"), join(outside, "host.crt"));
      const root = join(dir, "root");
      mkdirSync(join(root, "etc", "ssl"), { recursive: true });
      symlinkSync(outside, join(root, "etc", "ssl", "certs"));
      mkdirSync(join(root, "usr", "local", "share", "ca-certificates"), {
        recursive: true,
      });
      symlinkSync(
        join(outside, "host.crt"),
        join(root, "usr", "local", "share", "ca-certificates", "link.crt"),
      );
      const result = collectRootfsCertificates(root);
      assert.deepStrictEqual(result.components, []);
    });
  });

  it("skips FIFOs without blocking", () => {
    if (process.platform === "win32") {
      return;
    }
    withTmp((dir) => {
      const certs = join(dir, "etc", "ssl", "certs");
      mkdirSync(certs, { recursive: true });
      const made = spawnSync("mkfifo", [join(certs, "pipe.crt")]);
      if (made.status !== 0) {
        return;
      }
      cpSync(join(GENERATED, "rootA.crt"), join(certs, "ok.crt"));
      const result = collectRootfsCertificates(dir);
      assert.deepStrictEqual(certNames(result), ["Demo Root A"]);
    });
  });

  it("skips oversized files and stops at the file and depth limits", () => {
    withTmp((dir) => {
      const certs = join(dir, "etc", "ssl", "certs");
      mkdirSync(certs, { recursive: true });
      cpSync(join(GENERATED, "rootA.crt"), join(certs, "a.crt"));
      cpSync(join(GENERATED, "rootB.crt"), join(certs, "b.crt"));
      const big = collectRootfsCertificates(dir, { maxFileBytes: 100 });
      assert.deepStrictEqual(certNames(big), []);
      assert.ok(big.warnings.some((w) => w.includes("skipped")));
      const limited = collectRootfsCertificates(dir, { maxFiles: 1 });
      assert.strictEqual(certNames(limited).length, 1);
      assert.ok(limited.warnings.some((w) => w.includes("file count limit")));
      const deep = join(certs, "d1", "d2", "d3");
      mkdirSync(deep, { recursive: true });
      cpSync(join(GENERATED, "intA.crt"), join(deep, "deep.crt"));
      // The sweep reads what lies below the depth of a listed directory.
      const swept = collectRootfsCertificates(dir, { maxDepth: 2 });
      assert.ok(certNames(swept).includes("Shady Issuing CA 1"));
      assert.deepStrictEqual(swept.warnings, []);
      const shallow = collectRootfsCertificates(dir, {
        maxDepth: 2,
        maxSweepDepth: 4,
      });
      assert.ok(!certNames(shallow).includes("Shady Issuing CA 1"));
      assert.ok(shallow.warnings.some((w) => w.includes("depth limit")));
      const entries = collectRootfsCertificates(dir, { maxEntries: 1 });
      assert.ok(entries.warnings.some((w) => w.includes("entry limit")));
    });
  });

  it("names a key under the private-key directories without emitting its body", () => {
    withTmp((dir) => {
      const priv = join(dir, "etc", "ssl", "private");
      mkdirSync(priv, { recursive: true });
      writeFileSync(
        join(priv, "server.pem"),
        "-----BEGIN PRIVATE KEY-----\nQUJDRA==\n-----END PRIVATE KEY-----\n",
      );
      const result = collectRootfsCertificates(dir);
      assert.deepStrictEqual(
        result.components.map((c) => c.evidence.occurrences[0].location),
        ["/etc/ssl/private/server.pem"],
      );
      assert.ok(!JSON.stringify(result).includes("QUJDRA"));
    });
  });

  it("classifies a private key without emitting its body", () => {
    withTmp((dir) => {
      const certs = join(dir, "etc", "nginx");
      mkdirSync(certs, { recursive: true });
      writeFileSync(
        join(certs, "site.key"),
        "-----BEGIN PRIVATE KEY-----\nU0VDUkVULUJPRFk=\n-----END PRIVATE KEY-----\n",
      );
      const result = collectRootfsCertificates(dir);
      const json = JSON.stringify(result);
      assert.ok(json.includes("crypto/related-crypto-material/private-key/"));
      assert.ok(!json.includes("U0VDUkVULUJPRFk"));
      assert.ok(!json.includes(dir));
    });
  });

  it("emits a keystore component for a PKCS#12 truststore", () => {
    withTmp((dir) => {
      const jvm = join(dir, "usr", "lib", "jvm", "java-21", "lib", "security");
      mkdirSync(jvm, { recursive: true });
      cpSync(join(GENERATED, "cacerts.p12"), join(jvm, "cacerts"));
      const result = collectRootfsCertificates(dir);
      const keystore = result.components.find((c) =>
        c["bom-ref"].startsWith("crypto/related-crypto-material/keystore/"),
      );
      assert.ok(keystore);
      assert.ok(existsSync(join(jvm, "cacerts")));
    });
  });
});

describe("collectRootfsCertificates() and ssh public keys", () => {
  it("reads host keys and authorized_keys files, with one component per key", () => {
    withTmp((root) => {
      const keys = join("test", "data", "cbom-public-keys");
      mkdirSync(join(root, "etc", "ssh"), { recursive: true });
      mkdirSync(join(root, "home", "alice", ".ssh"), { recursive: true });
      mkdirSync(join(root, "tmp"), { recursive: true });
      cpSync(
        join(keys, "openssh", "rsa-2048.pub"),
        join(root, "etc", "ssh", "ssh_host_rsa_key.pub"),
      );
      cpSync(
        join(keys, "openssh", "rsa-2048.pub"),
        join(root, "home", "alice", ".ssh", "authorized_keys"),
      );
      // An authorized_keys file outside .ssh and etc/ssh is not read.
      cpSync(
        join(keys, "openssh", "rsa-2048.pub"),
        join(root, "tmp", "authorized_keys"),
      );
      const result = collectRootfsCertificates(root);
      const publicKeys = result.components.filter((c) =>
        c["bom-ref"].startsWith("crypto/public-key/"),
      );
      assert.strictEqual(publicKeys.length, 1);
      assert.deepStrictEqual(locations(publicKeys[0]).sort(), [
        "/etc/ssh/ssh_host_rsa_key.pub",
        "/home/alice/.ssh/authorized_keys",
      ]);
    });
  });
});
