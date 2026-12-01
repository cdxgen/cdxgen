import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import {
  collectRootfsTlsGroupComponents,
  normalizeGroupName,
  parseTlsGroupSettings,
  readTlsConfigInclude,
  tlsGroupConfigComponent,
  tlsGroupConfigSource,
} from "./tlsGroupConfig.js";

const __dirname = fileURLToPath(new URL(".", import.meta.url));
const FIXTURES_DIR = join(
  __dirname,
  "..",
  "..",
  "test",
  "data",
  "cbom-tls-groups",
);

const readFixture = (...parts) =>
  readFileSync(join(FIXTURES_DIR, ...parts), "utf-8");

describe("tlsGroupConfigSource()", () => {
  it("claims the files of each format", () => {
    for (const [file, expected] of [
      ["/etc/nginx/nginx.conf", "nginx"],
      ["/etc/nginx/conf.d/site.conf", "nginx"],
      [join(FIXTURES_DIR, "nginx", "hybrid.conf"), "nginx"],
      ["C:\\app\\nginx\\x.conf", "nginx"],
      ["/etc/httpd/conf.d/ssl.conf", "apache"],
      ["/etc/apache2/apache2.conf", "apache"],
      ["/etc/httpd/conf/httpd.conf", "apache"],
      ["/etc/ssl/openssl.cnf", "openssl-cnf"],
      ["/etc/java-17-openjdk/conf/security/java.security", "java-security"],
    ]) {
      assert.equal(tlsGroupConfigSource(file), expected, file);
    }
  });

  it("leaves files no format claims alone", () => {
    for (const file of [
      "/etc/myapp/server.conf",
      join(FIXTURES_DIR, "random.conf"),
      "/etc/ssl/openssl.cnf.bak",
      "/opt/app/java.security.txt",
      join(FIXTURES_DIR, "nginx", "hybrid.pem"),
    ]) {
      assert.equal(tlsGroupConfigSource(file), undefined, file);
    }
  });
});

describe("normalizeGroupName()", () => {
  it("maps the unambiguous aliases to IANA names", () => {
    for (const [token, expected] of [
      ["prime256v1", "secp256r1"],
      ["P-256", "secp256r1"],
      ["p384", "secp384r1"],
      ["P-521", "secp521r1"],
      ["X25519", "x25519"],
      ["x448", "x448"],
      ["X25519MLKEM768", "X25519MLKEM768"],
      ["x25519mlkem768", "X25519MLKEM768"],
      ["X25519Kyber768Draft00", "X25519Kyber768Draft00"],
      ["?*X25519MLKEM768", "X25519MLKEM768"],
      ["ffdhe2048", "ffdhe2048"],
      ["Curve25519", "x25519"],
    ]) {
      assert.equal(normalizeGroupName(token), expected, token);
    }
  });

  it("keeps an unknown token as written", () => {
    assert.equal(normalizeGroupName("custom-group-42"), "custom-group-42");
  });
});

describe("parseTlsGroupSettings()", () => {
  it("reads the nginx hybrid and classical fixtures", () => {
    const hybrid = parseTlsGroupSettings(
      "nginx",
      readFixture("nginx", "hybrid.conf"),
    );
    assert.deepEqual(hybrid.groups, ["X25519MLKEM768", "x25519", "secp256r1"]);
    assert.equal(hybrid.hybridPq, true);
    assert.equal(hybrid.line, 4);

    const classical = parseTlsGroupSettings(
      "nginx",
      readFixture("nginx", "classical.conf"),
    );
    assert.deepEqual(classical.groups, ["secp256r1", "secp384r1"]);
    assert.equal(classical.hybridPq, false);
    // The commented-out earlier setting is skipped; the effective directive
    // is on line 4.
    assert.equal(classical.line, 4);
  });

  it("treats an nginx auto value as no explicit setting", () => {
    assert.equal(
      parseTlsGroupSettings("nginx", readFixture("nginx.conf")),
      undefined,
    );
  });

  it("ignores a commented-out setting entirely", () => {
    assert.equal(
      parseTlsGroupSettings("nginx", readFixture("nginx", "commented.conf")),
      undefined,
    );
  });

  it("reads the Apache fixtures", () => {
    const hybrid = parseTlsGroupSettings(
      "apache",
      readFixture("apache2", "hybrid.conf"),
    );
    assert.deepEqual(hybrid.groups, ["X25519MLKEM768", "x25519", "secp256r1"]);
    assert.equal(hybrid.hybridPq, true);

    const classical = parseTlsGroupSettings(
      "apache",
      readFixture("apache2", "classical.conf"),
    );
    assert.deepEqual(classical.groups, ["secp384r1", "x25519"]);
    assert.equal(classical.hybridPq, false);
  });

  it("reads only the section the openssl.cnf system_default chain points to", () => {
    const hybrid = parseTlsGroupSettings(
      "openssl-cnf",
      readFixture("openssl-hybrid", "openssl.cnf"),
    );
    assert.deepEqual(hybrid.groups, ["X25519MLKEM768", "x25519"]);
    assert.equal(hybrid.hybridPq, true);
    assert.equal(hybrid.line, 12);

    const classical = parseTlsGroupSettings(
      "openssl-cnf",
      readFixture("openssl-classical", "openssl.cnf"),
    );
    // The commented Groups line is skipped, the effective Curves line wins,
    // and the unreferenced GOST section's Groups is ignored.
    assert.deepEqual(classical.groups, ["secp256r1", "secp384r1"]);
    assert.equal(classical.hybridPq, false);
  });

  it("ignores a section nothing refers to", () => {
    assert.equal(
      parseTlsGroupSettings(
        "openssl-cnf",
        readFixture("openssl-unreferenced", "openssl.cnf"),
      ),
      undefined,
    );
  });

  it("reads java.security", () => {
    const hybrid = parseTlsGroupSettings(
      "java-security",
      readFixture("java-hybrid", "java.security"),
    );
    assert.deepEqual(hybrid.groups, [
      "X25519MLKEM768",
      "x25519",
      "secp256r1",
      "secp384r1",
    ]);
    assert.equal(hybrid.hybridPq, true);
    assert.equal(hybrid.line, 2);

    const classical = parseTlsGroupSettings(
      "java-security",
      readFixture("java-classical", "java.security"),
    );
    // The commented-out line above the effective one stays out.
    assert.deepEqual(classical.groups, ["secp256r1", "secp384r1"]);
    assert.equal(classical.hybridPq, false);
  });

  it("treats a default value as no explicit setting", () => {
    assert.equal(
      parseTlsGroupSettings("java-security", "jdk.tls.namedGroups=null\n"),
      undefined,
    );
    assert.equal(
      parseTlsGroupSettings("nginx", "ssl_ecdh_curve auto;\n"),
      undefined,
    );
    assert.equal(
      parseTlsGroupSettings("java-security", "# only a comment\n"),
      undefined,
    );
  });
});

describe("tlsGroupConfigComponent()", () => {
  it("builds a protocol component with a path-based ref and no host path", () => {
    const parsed = parseTlsGroupSettings(
      "nginx",
      readFixture("nginx", "hybrid.conf"),
    );
    const component = tlsGroupConfigComponent(
      "nginx",
      "nginx/hybrid.conf",
      parsed,
    );
    assert.equal(component.type, "cryptographic-asset");
    assert.equal(component.cryptoProperties.assetType, "protocol");
    assert.equal(component.cryptoProperties.protocolProperties.type, "tls");
    assert.equal(
      component["bom-ref"],
      "crypto/protocol/tls-config/nginx%2Fhybrid.conf",
    );
    const properties = Object.fromEntries(
      component.properties.map((property) => [property.name, property.value]),
    );
    assert.equal(
      properties["cdx:crypto:tls:configuredGroups"],
      "X25519MLKEM768,x25519,secp256r1",
    );
    assert.equal(properties["cdx:crypto:tls:configuredHybridPq"], "true");
    assert.equal(properties["cdx:crypto:tls:configSource"], "nginx");
    assert.equal(
      properties["cdx:crypto:sourceLocation"],
      "nginx/hybrid.conf:4",
    );
    assert.equal(
      component.evidence.occurrences[0].location,
      "nginx/hybrid.conf",
    );
  });
});

describe("OpenSSL group list syntax", () => {
  it("strips the quotes around a list", () => {
    const apache = parseTlsGroupSettings(
      "apache",
      'SSLOpenSSLConfCmd Groups "X25519MLKEM768:X25519"\n',
    );
    assert.deepEqual(apache.groups, ["X25519MLKEM768", "x25519"]);
    assert.equal(apache.hybridPq, true);
    const nginx = parseTlsGroupSettings(
      "nginx",
      "ssl_ecdh_curve 'X25519MLKEM768:prime256v1';\n",
    );
    assert.equal(nginx.hybridPq, true);
  });

  it("reads OpenSSL 3.5 tuples and prefixes", () => {
    const parsed = parseTlsGroupSettings(
      "nginx",
      "ssl_ecdh_curve ?*X25519MLKEM768 / *X25519:?secp256r1 / ffdhe2048;\n",
    );
    assert.deepEqual(parsed.groups, [
      "X25519MLKEM768",
      "x25519",
      "secp256r1",
      "ffdhe2048",
    ]);
    assert.equal(parsed.hybridPq, true);
  });

  it("treats DEFAULT as the library default unless an ML-KEM group is removed", () => {
    assert.equal(
      parseTlsGroupSettings("nginx", "ssl_ecdh_curve DEFAULT:-x448;\n"),
      undefined,
    );
    const removed = parseTlsGroupSettings(
      "nginx",
      "ssl_ecdh_curve DEFAULT:-X25519MLKEM768:secp384r1;\n",
    );
    assert.deepEqual(removed.groups, ["secp384r1"]);
    assert.equal(removed.hybridPq, false);
  });

  it("counts pure ML-KEM and the SM2 hybrid as post-quantum", () => {
    assert.equal(
      parseTlsGroupSettings("nginx", "ssl_ecdh_curve MLKEM1024;\n").hybridPq,
      true,
    );
    assert.equal(
      parseTlsGroupSettings(
        "nginx",
        "ssl_ecdh_curve curveSM2MLKEM768:curveSM2;\n",
      ).hybridPq,
      true,
    );
  });

  it("reports a classical server block that a hybrid one follows", () => {
    const parsed = parseTlsGroupSettings(
      "nginx",
      [
        "server {",
        "  ssl_ecdh_curve secp384r1;",
        "}",
        "server {",
        "  ssl_ecdh_curve X25519MLKEM768:X25519;",
        "}",
      ].join("\n"),
    );
    assert.deepEqual(parsed.groups, ["secp384r1"]);
    assert.equal(parsed.line, 2);
  });

  it("ignores an inline comment in openssl.cnf", () => {
    const parsed = parseTlsGroupSettings(
      "openssl-cnf",
      [
        "openssl_conf = init",
        "[init]",
        "ssl_conf = ssl",
        "[ssl]",
        "system_default = tls",
        "[tls]",
        "Groups = X25519MLKEM768:P-256 # hybrid first",
      ].join("\n"),
    );
    assert.deepEqual(parsed.groups, ["X25519MLKEM768", "secp256r1"]);
  });

  it("joins java.security continuation lines", () => {
    const parsed = parseTlsGroupSettings(
      "java-security",
      "jdk.tls.namedGroups=secp256r1, \\\n    secp384r1\n",
    );
    assert.deepEqual(parsed.groups, ["secp256r1", "secp384r1"]);
    assert.equal(parsed.line, 1);
  });
});

describe("openssl.cnf includes in a root file system", () => {
  const rhelOpensslCnf = [
    "openssl_conf = openssl_init",
    "[openssl_init]",
    "ssl_conf = ssl_module",
    "[ ssl_module ]",
    "system_default = crypto_policy",
    "[ crypto_policy ]",
    ".include = /etc/crypto-policies/back-ends/opensslcnf.config",
    "[ ca ]",
    "default_ca = CA_default",
  ].join("\n");
  const policy = [
    "CipherString = @SECLEVEL=2:kEECDH",
    "Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048",
  ].join("\n");

  it("follows an include through an absolute link inside the root", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-tls-rootfs-"));
    try {
      mkdirSync(join(root, "usr", "share", "crypto-policies", "DEFAULT"), {
        recursive: true,
      });
      mkdirSync(join(root, "etc", "crypto-policies", "back-ends"), {
        recursive: true,
      });
      writeFileSync(
        join(
          root,
          "usr",
          "share",
          "crypto-policies",
          "DEFAULT",
          "opensslcnf.txt",
        ),
        policy,
      );
      const link = join(
        root,
        "etc",
        "crypto-policies",
        "back-ends",
        "opensslcnf.config",
      );
      try {
        symlinkSync("/usr/share/crypto-policies/DEFAULT/opensslcnf.txt", link);
      } catch {
        // Windows without the symlink privilege: a plain copy still tests
        // the include.
        writeFileSync(link, policy);
      }
      const parsed = parseTlsGroupSettings("openssl-cnf", rhelOpensslCnf, {
        readInclude: (includePath) => readTlsConfigInclude(root, includePath),
      });
      assert.deepEqual(parsed.groups, [
        "x25519",
        "secp256r1",
        "x448",
        "secp521r1",
        "secp384r1",
        "ffdhe2048",
      ]);
      assert.equal(parsed.hybridPq, false);
      assert.equal(parsed.line, 2);
      assert.ok(
        parsed.includedFrom.endsWith("opensslcnf.txt") ||
          parsed.includedFrom.endsWith("opensslcnf.config"),
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("does not follow includes without a root to resolve them in", () => {
    assert.equal(
      parseTlsGroupSettings("openssl-cnf", rhelOpensslCnf),
      undefined,
    );
  });

  it("reads nothing an include path names outside the root", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-tls-rootfs-"));
    try {
      assert.deepEqual(readTlsConfigInclude(root, "/../../../etc/passwd"), []);
      assert.deepEqual(readTlsConfigInclude(root, "/missing.cnf"), []);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("collectRootfsTlsGroupComponents()", () => {
  it("reads the image's nginx, Apache, openssl.cnf and JDK settings", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-tls-rootfs-"));
    try {
      const write = (path, text) => {
        mkdirSync(join(root, ...path.split("/").slice(0, -1)), {
          recursive: true,
        });
        writeFileSync(join(root, ...path.split("/")), text);
      };
      write(
        "etc/nginx/sites-enabled/default",
        "server {\n  ssl_ecdh_curve secp384r1;\n}\n",
      );
      write(
        "etc/apache2/mods-enabled/ssl.conf",
        "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n",
      );
      write(
        "etc/pki/tls/openssl.cnf",
        [
          "openssl_conf = init",
          "[init]",
          "ssl_conf = ssl",
          "[ssl]",
          "system_default = tls",
          "[tls]",
          ".include /etc/crypto-policies/back-ends/opensslcnf.config",
        ].join("\n"),
      );
      write(
        "etc/crypto-policies/back-ends/opensslcnf.config",
        "Groups = *X25519:secp256r1\n",
      );
      try {
        mkdirSync(join(root, "etc", "ssl"), { recursive: true });
        symlinkSync(
          "/etc/pki/tls/openssl.cnf",
          join(root, "etc", "ssl", "openssl.cnf"),
        );
      } catch {
        // Without the symlink privilege the duplicate path is simply absent.
      }
      write(
        "opt/java/openjdk/conf/security/java.security",
        "jdk.tls.namedGroups=X25519MLKEM768, x25519\n",
      );
      const components = collectRootfsTlsGroupComponents(root);
      const byLocation = Object.fromEntries(
        components.map((component) => [
          component.evidence.occurrences[0].location,
          component.properties.map((p) => p.value),
        ]),
      );
      assert.deepEqual(Object.keys(byLocation).sort(), [
        "/etc/apache2/mods-enabled/ssl.conf",
        "/etc/nginx/sites-enabled/default",
        "/etc/pki/tls/openssl.cnf",
        "/opt/java/openjdk/conf/security/java.security",
      ]);
      assert.deepEqual(byLocation["/etc/pki/tls/openssl.cnf"], [
        "x25519,secp256r1",
        "false",
        "openssl-cnf",
        "/etc/crypto-policies/back-ends/opensslcnf.config:1",
      ]);
      assert.equal(byLocation["/etc/nginx/sites-enabled/default"][1], "false");
      assert.equal(byLocation["/etc/apache2/mods-enabled/ssl.conf"][1], "true");
      assert.equal(
        byLocation["/opt/java/openjdk/conf/security/java.security"][1],
        "true",
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("crypto-policies back-ends in an image unpacked without links", () => {
  const opensslCnf = [
    "openssl_conf = init",
    "[init]",
    "ssl_conf = ssl",
    "[ssl]",
    "system_default = crypto_policy",
    "[crypto_policy]",
    ".include = /etc/crypto-policies/back-ends/opensslcnf.config",
  ].join("\n");
  const withRoot = (policy, check) => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-tls-policy-"));
    try {
      mkdirSync(join(root, "etc", "crypto-policies", "back-ends"), {
        recursive: true,
      });
      mkdirSync(join(root, "usr", "share", "crypto-policies", "DEFAULT"), {
        recursive: true,
      });
      writeFileSync(join(root, "etc", "crypto-policies", "config"), policy);
      writeFileSync(
        join(
          root,
          "usr",
          "share",
          "crypto-policies",
          "DEFAULT",
          "opensslcnf.txt",
        ),
        "Groups = *X25519:secp256r1:secp384r1\n",
      );
      check(root);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  };

  it("reads the policy file the missing back-end link would name", () => {
    withRoot("DEFAULT\n", (root) => {
      const parsed = parseTlsGroupSettings("openssl-cnf", opensslCnf, {
        readInclude: (includePath) => readTlsConfigInclude(root, includePath),
      });
      assert.deepEqual(parsed.groups, ["x25519", "secp256r1", "secp384r1"]);
      assert.equal(parsed.hybridPq, false);
    });
  });

  it("maps no policy with subpolicies and no other path", () => {
    withRoot("DEFAULT:PQ\n", (root) => {
      assert.equal(
        parseTlsGroupSettings("openssl-cnf", opensslCnf, {
          readInclude: (includePath) => readTlsConfigInclude(root, includePath),
        }),
        undefined,
      );
    });
    withRoot("DEFAULT\n", (root) => {
      assert.deepEqual(
        readTlsConfigInclude(
          root,
          "/etc/crypto-policies/back-ends/../config.config",
        ),
        [],
      );
      assert.deepEqual(
        readTlsConfigInclude(root, "/etc/other/opensslcnf.config"),
        [],
      );
    });
  });
});
