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
  createOpensshIncludeReader,
  hybridCombinerDependencies,
  isIkeCombinerName,
  normalizeGroupName,
  normalizeTlsVersion,
  parseProtocolConfigSettings,
  parseTlsGroupSettings,
  protocolConfigAlgorithmComponents,
  protocolConfigComponent,
  readTlsConfigInclude,
  sessionTicketKeyComponents,
  suiteConstituentNames,
  suiteForwardSecret,
  tlsGroupConfigComponent,
  tlsGroupConfigSource,
  tlsGroupName,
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
const PROTOCOL_FIXTURES_DIR = join(
  __dirname,
  "..",
  "..",
  "test",
  "data",
  "cbom-protocol-config",
);
const readProtocolFixture = (...parts) =>
  readFileSync(join(PROTOCOL_FIXTURES_DIR, ...parts), "utf-8");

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

// The protocol components; the algorithms of their groups stand beside them.
const protocolsOf = (components) =>
  components.filter(
    (component) => component.cryptoProperties.assetType === "protocol",
  );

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
        protocolsOf(components).map((component) => [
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
        "*X25519:secp256r1",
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

describe("protocol configuration settings (#4953, #5006)", () => {
  const prop = (component, name) =>
    component.properties.find((p) => p.name === name)?.value;

  it("claims OpenSSH and IPsec files as protocol sources", () => {
    assert.equal(tlsGroupConfigSource("/etc/ssh/sshd_config"), "openssh");
    assert.equal(
      tlsGroupConfigSource("/etc/ssh/sshd_config.d/10-hardening.conf"),
      "openssh",
    );
    assert.equal(tlsGroupConfigSource("/etc/strongswan/ipsec.conf"), "ipsec");
    assert.equal(tlsGroupConfigSource("/etc/swanctl/swanctl.conf"), "ipsec");
  });

  it("reads nginx protocols, ciphers and the static ticket key", () => {
    const parsed = parseProtocolConfigSettings(
      "nginx",
      readProtocolFixture("etc", "nginx", "nginx.conf"),
    );
    assert.deepEqual(parsed.versions, ["1.0", "1.1", "1.2"]);
    assert.deepEqual(parsed.cipherSuites, [
      "RC4-SHA",
      "DES-CBC3-SHA",
      "AES128-SHA",
    ]);
    assert.equal(parsed.sessionTicketKeyFile, "/etc/nginx/ticket.key");
    assert.deepEqual(suiteConstituentNames("DES-CBC3-SHA"), [
      "des-EDE3-CBC",
      "sha-1",
    ]);
    assert.equal(suiteForwardSecret("AES128-SHA"), false);
    assert.equal(suiteForwardSecret("ECDHE-RSA-AES256-GCM-SHA384"), true);
    assert.equal(suiteForwardSecret("TLS_AES_256_GCM_SHA384"), true);
  });

  it("builds one TLS protocol component with the weakest version and no forward secrecy", () => {
    const groups = parseTlsGroupSettings(
      "nginx",
      readProtocolFixture("etc", "nginx", "nginx.conf"),
    );
    const protocol = parseProtocolConfigSettings(
      "nginx",
      readProtocolFixture("etc", "nginx", "nginx.conf"),
    );
    const component = tlsGroupConfigComponent(
      "nginx",
      "/etc/nginx/nginx.conf",
      {
        ...protocol,
        ...groups,
      },
    );
    const pp = component.cryptoProperties.protocolProperties;
    assert.equal(pp.type, "tls");
    assert.equal(pp.version, "1.0");
    assert.deepEqual(
      pp.cipherSuites.map((s) => s.name),
      ["RC4-SHA", "DES-CBC3-SHA", "AES128-SHA"],
    );
    // Every suite ref resolves to a real constituent component (review B2:
    // a string-spec bug once fabricated `undefined@undefined` refs here).
    const constituentRefs = new Set(
      protocolConfigAlgorithmComponents(
        "nginx",
        "/etc/nginx/nginx.conf",
        protocol,
      ).map((c) => c["bom-ref"]),
    );
    for (const suite of pp.cipherSuites) {
      assert.ok(suite.algorithms.length >= 1, `${suite.name} algorithms`);
      for (const ref of suite.algorithms) {
        assert.ok(!ref.includes("undefined"), `${suite.name} ref ${ref}`);
        assert.ok(
          constituentRefs.has(ref),
          `${suite.name} ref ${ref} resolves to a constituent component`,
        );
      }
    }
    assert.equal(prop(component, "cdx:crypto:tls:forwardSecrecy"), "false");
    assert.equal(prop(component, "cdx:crypto:tls:configuredHybridPq"), "false");
    const constituents = protocolConfigAlgorithmComponents(
      "nginx",
      "/etc/nginx/nginx.conf",
      protocol,
    ).map((c) => c.name);
    assert.ok(constituents.includes("RC4"), constituents.join(","));
    assert.ok(constituents.includes("3DES-CBC"), constituents.join(","));
  });

  it("records the static session ticket key by file name only", () => {
    const parsed = parseProtocolConfigSettings(
      "nginx",
      readProtocolFixture("etc", "nginx", "nginx.conf"),
    );
    const [ticket] = sessionTicketKeyComponents(
      "/etc/nginx/nginx.conf",
      parsed,
    );
    assert.equal(ticket.name, "ticket.key");
    assert.equal(
      ticket.cryptoProperties.relatedCryptoMaterialProperties.type,
      "secret-key",
    );
    assert.equal(
      JSON.stringify(ticket).includes("/etc/nginx/ticket.key"),
      false,
      "the configured path's directory is not key material to copy; only the basename is named",
    );
  });

  it("reads Apache protocols with exclusions applied", () => {
    const parsed = parseProtocolConfigSettings(
      "apache",
      readProtocolFixture("etc", "apache2", "apache2.conf"),
    );
    assert.deepEqual(parsed.versions, ["1.0", "1.1", "1.2", "1.3"]);
    assert.ok(parsed.cipherSuites.includes("RC4-SHA"));
    assert.ok(parsed.cipherSuites.includes("ECDHE-RSA-AES256-GCM-SHA384"));
  });

  it("reads OpenSSH lists and maps their constituents", () => {
    const parsed = parseProtocolConfigSettings(
      "openssh",
      readProtocolFixture("etc", "ssh", "sshd_config"),
    );
    assert.deepEqual(parsed.kexAlgorithms, [
      "diffie-hellman-group1-sha1",
      "diffie-hellman-group14-sha1",
    ]);
    assert.deepEqual(parsed.ciphers, ["aes128-cbc", "3des-cbc"]);
    assert.deepEqual(parsed.macs, ["hmac-md5", "hmac-sha1"]);
    const component = protocolConfigComponent(
      "openssh",
      "/etc/ssh/sshd_config",
      parsed,
    );
    assert.equal(component.cryptoProperties.protocolProperties.type, "ssh");
    assert.equal(
      prop(component, "cdx:crypto:ssh:kexAlgorithms"),
      "diffie-hellman-group1-sha1,diffie-hellman-group14-sha1",
    );
    const constituents = protocolConfigAlgorithmComponents(
      "openssh",
      "/etc/ssh/sshd_config",
      parsed,
    );
    const dh = constituents.find(
      (c) =>
        c.cryptoProperties.algorithmProperties.parameterSetIdentifier ===
        "1024",
    );
    assert.ok(dh, "group1 must appear as a 1024-bit DH constituent");
    assert.ok(constituents.some((c) => c.name === "AES-128-CBC"));
    assert.ok(
      constituents.some((c) => c.name === "HMAC-MD5" || c.name === "hmacMD5"),
    );
  });

  it("keeps OpenSSH removal lists out of the offered names (CBS-011)", async () => {
    const parsed = parseProtocolConfigSettings(
      "openssh",
      readProtocolFixture("conf", "ssh", "sshd_config"),
    );
    assert.equal(parsed.ciphers, undefined);
    assert.deepEqual(parsed.ciphersRemoved, ["aes128-cbc", "3des-cbc"]);
    assert.equal(parsed.ciphersMode, "remove");
    assert.deepEqual(parsed.kexAlgorithmsRemoved, [
      "sntrup761x25519-sha512*",
      "mlkem768x25519-sha256",
    ]);
    const component = protocolConfigComponent(
      "openssh",
      "/etc/ssh/sshd_config",
      parsed,
    );
    assert.equal(prop(component, "cdx:crypto:ssh:ciphers"), undefined);
    assert.equal(
      prop(component, "cdx:crypto:ssh:ciphersRemoved"),
      "aes128-cbc,3des-cbc",
    );
    assert.equal(prop(component, "cdx:crypto:ssh:macsMode"), "remove");
    const names = protocolConfigAlgorithmComponents(
      "openssh",
      "/etc/ssh/sshd_config",
      parsed,
    ).map((c) => c.name);
    assert.ok(!names.includes("AES-128-CBC"), names.join(","));
    assert.ok(!names.some((name) => /HMAC-SHA-?1$/i.test(name)), names.join());
    // The Match block's legacy values apply to one user only.
    assert.ok(!names.some((name) => /3DES|DES-EDE/i.test(name)));
    // sk-* host keys sign with Ed25519 and ECDSA P-256.
    assert.ok(names.includes("Ed25519"), names.join(","));
    assert.equal(
      protocolConfigAlgorithmComponents(
        "openssh",
        "/etc/ssh/sshd_config",
        parsed,
      ).filter((c) => c.cryptoProperties.oid === "1.2.840.10045.2.1").length,
      2,
    );
    const { evaluateRule, loadRules } = await import(
      "../stages/postgen/ruleEngine.js"
    );
    const rules = await loadRules(join(__dirname, "..", "..", "data", "rules"));
    const findings = await evaluateRule(
      rules.find((rule) => rule.id === "CBS-011"),
      {
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        components: [component],
      },
    );
    assert.equal(findings.length, 0, "removing weak names is not weak");
  });

  it("scopes ssh_config Host blocks and maps ECDH and ETM names", () => {
    const parsed = parseProtocolConfigSettings(
      "openssh",
      readProtocolFixture("conf", "ssh", "ssh_config"),
    );
    // `Host legacy.example.com` is one host's value, not the file's.
    assert.deepEqual(parsed.kexAlgorithms, [
      "ecdh-sha2-nistp384",
      "ecdh-sha2-nistp256",
    ]);
    assert.equal(parsed.kexAlgorithmsMode, "prepend");
    assert.equal(parsed.ciphers, undefined);
    const constituents = protocolConfigAlgorithmComponents(
      "openssh",
      "/etc/ssh/ssh_config",
      parsed,
    );
    const names = constituents.map((c) => c.name);
    assert.ok(names.includes("ECDH-P384"), names.join(","));
    assert.ok(names.includes("ECDH-P256"), names.join(","));
    assert.ok(!names.some((name) => /x25519/i.test(name)), names.join(","));
    assert.ok(names.includes("HMAC-SHA-256"), names.join(","));
    assert.ok(names.includes("HMAC-SHA-512"), names.join(","));
  });

  it("reads IPsec proposals", () => {
    const parsed = parseProtocolConfigSettings(
      "ipsec",
      readProtocolFixture("etc", "strongswan", "ipsec.conf"),
    );
    assert.deepEqual(parsed.ikeProposals, ["3des-sha1-modp1024"]);
    assert.deepEqual(parsed.espProposals, ["3des-sha1"]);
    const component = protocolConfigComponent(
      "ipsec",
      "/etc/strongswan/ipsec.conf",
      parsed,
    );
    assert.equal(component.cryptoProperties.protocolProperties.type, "ipsec");
    assert.equal(
      prop(component, "cdx:crypto:ipsec:ikeProposals"),
      "3des-sha1-modp1024",
    );
  });

  it("reads quoted IPsec proposals without their quotes", () => {
    for (const [line, proposals] of [
      ['ike="aes256-sha2;dh24"', ["aes256-sha2;dh24"]],
      ["ike='aes256-sha2;dh14+dh24'", ["aes256-sha2;dh14+dh24"]],
      [
        'ike="aes256-sha256-modp2048, aes128-sha1-dh2!"',
        ["aes256-sha256-modp2048", "aes128-sha1-dh2"],
      ],
      ['ike=""', undefined],
    ]) {
      assert.deepEqual(
        parseProtocolConfigSettings("ipsec", `conn a\n    ${line}`)
          ?.ikeProposals,
        proposals,
        line,
      );
    }
  });

  it("reads Java disabledAlgorithms and OpenSSL MinProtocol/CipherString", () => {
    const java = parseProtocolConfigSettings(
      "java-security",
      readProtocolFixture("conf", "security", "java.security"),
    );
    assert.deepEqual(java.disabledAlgorithms, ["SSLv3"]);
    assert.deepEqual(java.certpathDisabledAlgorithms, ["MD2"]);
    const openssl = parseProtocolConfigSettings(
      "openssl-cnf",
      readProtocolFixture("etc", "ssl", "openssl.cnf"),
    );
    assert.deepEqual(openssl.versions, ["1.1"]);
    assert.deepEqual(openssl.cipherSuites, ["AES128-SHA", "DES-CBC3-SHA"]);
  });

  it("collects the whole fixture tree as a rootfs in both modes' shapes", () => {
    const components = collectRootfsTlsGroupComponents(PROTOCOL_FIXTURES_DIR);
    const byType = new Map();
    for (const c of components) {
      const t = c.cryptoProperties.protocolProperties?.type;
      if (t) byType.set(t, [...(byType.get(t) || []), c]);
    }
    assert.ok(
      (byType.get("tls") || []).length >= 2,
      JSON.stringify([...byType.keys()]),
    );
    assert.equal((byType.get("ssh") || []).length, 1);
    assert.equal((byType.get("ipsec") || []).length, 1);
    const javaTls = (byType.get("tls") || []).find((c) =>
      prop(c, "cdx:crypto:java:tlsDisabledAlgorithms"),
    );
    assert.ok(
      javaTls,
      "java.security disabledAlgorithms reach a protocol component",
    );
    assert.ok(
      components.some((c) => c.name === "ticket.key"),
      "the static ticket key is recorded from the rootfs nginx config",
    );
  });
});

describe("cipher lists, server blocks and IPsec proposals (review fixes)", () => {
  const propOf = (component, name) =>
    component.properties.find((property) => property.name === name)?.value;
  const cbs009 = async (components) => {
    const { evaluateRule, loadRules } = await import(
      "../stages/postgen/ruleEngine.js"
    );
    const rules = await loadRules(join(__dirname, "..", "..", "data", "rules"));
    const findings = await evaluateRule(
      rules.find((rule) => rule.id === "CBS-009"),
      { bomFormat: "CycloneDX", specVersion: "1.7", components },
    );
    return findings.map((finding) => finding._match.name);
  };
  const nginxComponent = (name, text) =>
    protocolConfigComponent(
      "nginx",
      name,
      parseProtocolConfigSettings("nginx", text),
    );

  it("judges IANA and OpenSSL suite names by their key exchange", () => {
    assert.equal(suiteForwardSecret("TLS_RSA_WITH_AES_128_CBC_SHA"), false);
    assert.equal(
      suiteForwardSecret("TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256"),
      false,
    );
    assert.equal(suiteForwardSecret("TLS_PSK_WITH_AES_128_GCM_SHA256"), false);
    assert.equal(suiteForwardSecret("TLS_DH_anon_WITH_AES_128_CBC_SHA"), false);
    assert.equal(
      suiteForwardSecret("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
      true,
    );
    assert.equal(suiteForwardSecret("TLS_AES_128_GCM_SHA256"), true);
    assert.equal(suiteForwardSecret("EDH-RSA-DES-CBC3-SHA"), true);
    assert.equal(suiteForwardSecret("AES128-SHA"), false);
    assert.equal(suiteForwardSecret("HIGH"), undefined);
    assert.equal(suiteForwardSecret("EECDH+AESGCM"), undefined);
  });

  it("fires CBS-009 for an IANA static RSA suite but not for keywords", async () => {
    const iana = nginxComponent(
      "iana.conf",
      "ssl_ciphers TLS_RSA_WITH_AES_128_CBC_SHA;\n",
    );
    assert.equal(propOf(iana, "cdx:crypto:tls:forwardSecrecy"), "false");
    const stock = nginxComponent(
      "stock.conf",
      "server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ciphers HIGH:!aNULL:!MD5;\n}\n",
    );
    assert.equal(propOf(stock, "cdx:crypto:tls:forwardSecrecy"), undefined);
    assert.equal(
      propOf(stock, "cdx:crypto:tls:configuredCipherSuites"),
      "HIGH",
    );
    assert.equal(
      stock.cryptoProperties.protocolProperties.cipherSuites,
      undefined,
    );
    const mixed = nginxComponent(
      "mixed.conf",
      "ssl_ciphers EECDH+AESGCM:AES128-SHA;\n",
    );
    assert.equal(propOf(mixed, "cdx:crypto:tls:forwardSecrecy"), "false");
    assert.deepEqual(await cbs009([iana, stock, mixed]), [
      "iana.conf",
      "mixed.conf",
    ]);
  });

  it("reads multi-line nginx directives and every server block", () => {
    const parsed = parseProtocolConfigSettings(
      "nginx",
      [
        "http {",
        "  ssl_ciphers",
        "      ECDHE-RSA-AES128-GCM-SHA256:",
        "      AES128-SHA;  # static RSA kept for an old client",
        "  server { listen 443 ssl; ssl_protocols TLSv1 TLSv1.1 TLSv1.2; }",
        "  server {",
        "    listen 8443 ssl;",
        "    ssl_protocols TLSv1.3;",
        "  }",
        "}",
      ].join("\n"),
    );
    assert.deepEqual(parsed.cipherSuites, [
      "ECDHE-RSA-AES128-GCM-SHA256",
      "AES128-SHA",
    ]);
    assert.deepEqual(parsed.versions, ["1.0", "1.1", "1.2", "1.3"]);
    assert.deepEqual(parsed.directiveLines, [2, 5, 8]);
    const component = protocolConfigComponent("nginx", "nginx.conf", parsed);
    assert.equal(component.cryptoProperties.protocolProperties.version, "1.0");
    assert.deepEqual(
      component.evidence.occurrences.map((occurrence) => occurrence.line),
      [2, 5, 8],
    );
  });

  it("reads every Apache virtual host and skips the protocol prefix", () => {
    const parsed = parseProtocolConfigSettings(
      "apache",
      [
        "<VirtualHost *:443>",
        "SSLProtocol -all +TLSv1 +TLSv1.2",
        "SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384",
        "</VirtualHost>",
        "<VirtualHost *:8443>",
        "SSLProtocol TLSv1.3",
        'SSLCipherSuite SSL "ECDHE-RSA-AES256-GCM-SHA384:!aNULL"',
        "</VirtualHost>",
      ].join("\n"),
    );
    assert.deepEqual(parsed.versions, ["1.0", "1.2", "1.3"]);
    assert.deepEqual(parsed.cipherSuites, [
      "TLS_AES_256_GCM_SHA384",
      "ECDHE-RSA-AES256-GCM-SHA384",
    ]);
  });

  it("pairs a classical IKE group with ML-KEM (RFC 9370)", () => {
    const read = (...ikeProposals) => {
      const parsed = { protocolType: "ipsec", ikeProposals };
      const components = protocolConfigAlgorithmComponents(
        "ipsec",
        "ipsec.conf",
        parsed,
      );
      const nameOf = new Map(
        components.map((component) => [component["bom-ref"], component.name]),
      );
      const protocol = protocolConfigComponent("ipsec", "ipsec.conf", parsed);
      return {
        pairs: Object.fromEntries(
          hybridCombinerDependencies(components).map(({ ref, dependsOn }) => [
            nameOf.get(ref),
            dependsOn.map((half) => nameOf.get(half)),
          ]),
        ),
        names: [...nameOf.values()],
        offered:
          protocol.cryptoProperties.protocolProperties.relatedCryptographicAssets.map(
            ({ ref }) => nameOf.get(ref),
          ),
      };
    };
    assert.deepEqual(read("aes256-sha256-x25519-ke1_mlkem768"), {
      pairs: { "x25519-ke1_mlkem768": ["x25519", "ML-KEM-768"] },
      names: [
        "AES-256-CBC",
        "HMAC-SHA-256",
        "x25519-ke1_mlkem768",
        "x25519",
        "ML-KEM-768",
      ],
      offered: ["AES-256-CBC", "HMAC-SHA-256", "x25519-ke1_mlkem768"],
    });
    // Every classical group goes with the ML-KEM of any round, dh19 is
    // ecp256, and ML-KEM may also come first.
    assert.deepEqual(read("x25519-ke1_ecp384-ke7_mlkem1024").pairs, {
      "x25519-ke7_mlkem1024": ["x25519", "ML-KEM-1024"],
      "ke1_ecp384-ke7_mlkem1024": ["ECDH-P384", "ML-KEM-1024"],
    });
    assert.deepEqual(read("dh19+dh14-ke1_mlkem768").pairs, {
      "ecp256-ke1_mlkem768": ["ECDH-P256", "ML-KEM-768"],
      "modp2048-ke1_mlkem768": ["FFDH-2048", "ML-KEM-768"],
    });
    assert.deepEqual(read("mlkem768-ke1_x25519").pairs, {
      "mlkem768-ke1_x25519": ["ML-KEM-768", "x25519"],
    });
    // The transforms of one round are alternatives, so these also allow the
    // classical group without ML-KEM.
    for (const proposal of [
      "x25519-mlkem768",
      "x25519-ke1_mlkem768-ke1_none",
      "x25519-ke1_mlkem768-ke1_ecp384",
      "x25519-ke1_ecp384",
    ]) {
      const { pairs, offered } = read(proposal);
      assert.deepEqual(pairs, {}, proposal);
      assert.ok(offered.includes("x25519"), proposal);
    }
    // An optional second ML-KEM exchange stays in the inventory.
    assert.ok(
      read("x25519-ke1_mlkem768-ke2_mlkem1024-ke2_none").names.includes(
        "ML-KEM-1024",
      ),
    );
    // A proposal without ML-KEM names the group itself.
    assert.deepEqual(read("x25519-ke1_mlkem768", "x25519").offered, [
      "x25519-ke1_mlkem768",
      "x25519",
    ]);
    assert.ok(isIkeCombinerName("x25519-ke1_mlkem768"));
    for (const name of [
      "X25519MLKEM768",
      "x25519",
      "aes256-x25519-ke1_mlkem768",
      undefined,
    ]) {
      assert.ok(!isIkeCombinerName(name), `${name}`);
    }
  });

  it("names every transform of a strongSwan or libreswan proposal", () => {
    const names = (proposal) =>
      protocolConfigAlgorithmComponents("ipsec", "swanctl.conf", {
        protocolType: "ipsec",
        ikeProposals: [proposal],
      }).map((component) => component.name);
    assert.deepEqual(names("aes256gcm16-prfsha384-ecp384"), [
      "AES-256-GCM",
      "HMAC-SHA-384",
      "ECDH-P384",
    ]);
    // RFC 5114: the primes of these groups are not safe primes.
    for (const [token, group] of [
      ["modp1024s160", "FFDH-modp22"],
      ["modp2048s224", "FFDH-modp23"],
      ["modp2048s256", "FFDH-modp24"],
      ["dh24", "FFDH-modp24"],
    ]) {
      assert.ok(names(`aes256-sha256-${token}`).includes(group), token);
    }
    assert.deepEqual(names("aes256+aes128-sha2_256+sha1;dh14+dh24"), [
      "AES-256-CBC",
      "AES-128-CBC",
      "HMAC-SHA-256",
      "HMAC-SHA-1",
      "FFDH-2048",
      "FFDH-modp24",
    ]);
    assert.deepEqual(names("aes256-sha2_256-modp2048"), [
      "AES-256-CBC",
      "HMAC-SHA-256",
      "FFDH-2048",
    ]);
    assert.deepEqual(names("aes256-sha256-x25519-ke1_mlkem768"), [
      "AES-256-CBC",
      "HMAC-SHA-256",
      "x25519-ke1_mlkem768",
      "x25519",
      "ML-KEM-768",
    ]);
    assert.deepEqual(names("aes128-sha256-mlkem768"), [
      "AES-128-CBC",
      "HMAC-SHA-256",
      "ML-KEM-768",
    ]);
    assert.deepEqual(names("aes_gcm256-null;dh19"), [
      "AES-256-GCM",
      "ECDH-P256",
    ]);
  });

  it("normalises every TLS version spelling the readers meet", () => {
    for (const [token, expected] of [
      ["TLSv1.2", "1.2"],
      ["TLSv1_2", "1.2"],
      ["TLS1_2", "1.2"],
      ["TLS_1_0", "1.0"],
      ["TLSv1", "1.0"],
      ["1.3", "1.3"],
      ["SSLv3", "ssl3"],
      ["sslv2", "ssl2"],
      ["TLSv2", undefined],
      ["default", undefined],
    ]) {
      assert.equal(normalizeTlsVersion(token), expected, token);
    }
  });

  it("records constituents with the protocol component's source format", () => {
    const [constituent] = protocolConfigAlgorithmComponents(
      "nginx",
      "conf/nginx.conf",
      { protocolType: "tls", cipherSuites: ["AES128-SHA"], line: 4 },
    );
    assert.equal(propOf(constituent, "cdx:crypto:tls:configSource"), "nginx");
    assert.equal(
      propOf(constituent, "cdx:crypto:sourceLocation"),
      "conf/nginx.conf:4",
    );
  });
});

// OpenSSH Include (#5083): sshd and ssh read an Include where it stands, the
// first value of a keyword wins whichever file holds it, and only files
// inside the scanned tree are ever read.
describe("OpenSSH Include", () => {
  const withTree = (files, run) => {
    const parent = mkdtempSync(join(tmpdir(), "cdxgen-ssh-include-"));
    const scan = join(parent, "scan");
    try {
      for (const [name, text] of Object.entries(files)) {
        const target = join(parent, name);
        mkdirSync(join(target, ".."), { recursive: true });
        writeFileSync(target, text);
      }
      mkdirSync(scan, { recursive: true });
      return run(scan, parent);
    } finally {
      rmSync(parent, { recursive: true, force: true });
    }
  };
  const readTree = (scan, relativeConfig, { rootfs = false } = {}) => {
    const configFile = join(scan, relativeConfig);
    return parseProtocolConfigSettings(
      "openssh",
      readFileSync(configFile, "utf-8"),
      {
        readOpensshInclude: createOpensshIncludeReader({
          root: scan,
          rootfs,
          configFile,
        }),
      },
    );
  };

  it("takes the first value in file order, through a glob", () => {
    withTree(
      {
        "scan/etc/ssh/sshd_config":
          "Include /etc/ssh/sshd_config.d/*.conf\nKexAlgorithms curve25519-sha256\n",
        "scan/etc/ssh/sshd_config.d/20-b.conf":
          "KexAlgorithms diffie-hellman-group14-sha256\n",
        "scan/etc/ssh/sshd_config.d/10-a.conf":
          "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
        "scan/etc/ssh/sshd_config.d/notes.txt": "KexAlgorithms none\n",
      },
      (scan) => {
        for (const rootfs of [false, true]) {
          const parsed = readTree(scan, "etc/ssh/sshd_config", { rootfs });
          assert.deepEqual(parsed.kexAlgorithms, [
            "mlkem768x25519-sha256",
            "curve25519-sha256",
          ]);
          assert.match(parsed.includedFrom, /10-a\.conf$/);
          assert.equal(parsed.line, 1);
          assert.equal(parsed.includedFiles.length, 2);
        }
      },
    );
  });

  it("expands glob classes by hand, and a malformed class names nothing", () => {
    withTree(
      {
        "scan/etc/ssh/sshd_config.d/a.conf": "KexAlgorithms a\n",
        "scan/etc/ssh/sshd_config.d/b.conf": "KexAlgorithms b\n",
        "scan/etc/ssh/sshd_config.d/c.txt": "KexAlgorithms c\n",
        "scan/etc/ssh/sshd_config.d/[x.conf": "KexAlgorithms x\n",
        "scan/etc/ssh/sshd_config": "\n",
      },
      (scan) => {
        for (const rootfs of [false, true]) {
          const read = createOpensshIncludeReader({
            root: scan,
            rootfs,
            configFile: join(scan, "etc", "ssh", "sshd_config"),
          });
          const names = (token) =>
            read(token).map((entry) => entry.location.split(/[\\/]/).pop());
          assert.deepEqual(names("sshd_config.d/*.conf"), [
            "[x.conf",
            "a.conf",
            "b.conf",
          ]);
          assert.deepEqual(names("sshd_config.d/[ab].conf"), [
            "a.conf",
            "b.conf",
          ]);
          assert.deepEqual(names("sshd_config.d/[!a].conf"), ["b.conf"]);
          assert.deepEqual(names("sshd_config.d/[^a-b].*"), ["c.txt"]);
          assert.deepEqual(names("sshd_config.d/?.c*"), ["a.conf", "b.conf"]);
          // A class with no closing bracket is a literal `[`.
          assert.deepEqual(names("sshd_config.d/[x.conf"), ["[x.conf"]);
          // A reversed range used to compile into a regular expression that
          // threw; it now matches nothing and the scan goes on.
          assert.deepEqual(names("sshd_config.d/[z-a]*"), []);
          assert.deepEqual(names(`sshd_config.d/${"*".repeat(40)}x`), []);
        }
      },
    );
  });

  it("keeps a value stated before the Include", () => {
    withTree(
      {
        "scan/etc/ssh/sshd_config":
          "KexAlgorithms curve25519-sha256\nInclude sshd_config.d/*.conf\n",
        "scan/etc/ssh/sshd_config.d/10-a.conf":
          "KexAlgorithms mlkem768x25519-sha256\nCiphers aes256-ctr\n",
      },
      (scan) => {
        const parsed = readTree(scan, "etc/ssh/sshd_config");
        assert.deepEqual(parsed.kexAlgorithms, ["curve25519-sha256"]);
        assert.equal(parsed.includedFrom, undefined);
        assert.deepEqual(parsed.ciphers, ["aes256-ctr"], "a relative token");
      },
    );
  });

  it("ends a Match scope with the included file", () => {
    withTree(
      {
        "scan/etc/ssh/sshd_config":
          "Include sshd_config.d/*.conf\nKexAlgorithms curve25519-sha256\n",
        "scan/etc/ssh/sshd_config.d/10-a.conf":
          "Match User backup\nKexAlgorithms diffie-hellman-group1-sha1\n",
      },
      (scan) => {
        assert.deepEqual(readTree(scan, "etc/ssh/sshd_config").kexAlgorithms, [
          "curve25519-sha256",
        ]);
      },
    );
  });

  it("reads each file of an include cycle once", () => {
    withTree(
      {
        "scan/etc/ssh/sshd_config": "Include /etc/ssh/a.conf\n",
        "scan/etc/ssh/a.conf": "Include /etc/ssh/b.conf\nCiphers aes256-ctr\n",
        "scan/etc/ssh/b.conf":
          "Include /etc/ssh/a.conf\nKexAlgorithms curve25519-sha256\n",
      },
      (scan) => {
        const parsed = readTree(scan, "etc/ssh/sshd_config");
        assert.deepEqual(parsed.kexAlgorithms, ["curve25519-sha256"]);
        assert.deepEqual(parsed.ciphers, ["aes256-ctr"]);
        assert.equal(parsed.includedFiles.length, 2);
      },
    );
  });

  it("never reads a file outside the scanned tree", () => {
    withTree(
      {
        "outside.conf": "KexAlgorithms mlkem768x25519-sha256\n",
        "scan/etc/ssh/sshd_config": [
          "Include ../../../outside.conf",
          `Include ${"/".concat("..", "/outside.conf")}`,
          "Include /etc/ssh/link.conf",
          "Include /etc/ssh/linkdir/*.conf",
          "KexAlgorithms curve25519-sha256",
          "",
        ].join("\n"),
      },
      (scan, parent) => {
        symlinkSync(
          join(parent, "outside.conf"),
          join(scan, "etc", "ssh", "link.conf"),
        );
        symlinkSync(parent, join(scan, "etc", "ssh", "linkdir"));
        const parsed = readTree(scan, "etc/ssh/sshd_config");
        assert.deepEqual(parsed.kexAlgorithms, ["curve25519-sha256"]);
        assert.equal(parsed.includedFiles, undefined);
      },
    );
  });

  it("reads nothing without a reader", () => {
    const parsed = parseProtocolConfigSettings(
      "openssh",
      "Include /etc/ssh/sshd_config.d/*.conf\nKexAlgorithms curve25519-sha256\n",
    );
    assert.deepEqual(parsed.kexAlgorithms, ["curve25519-sha256"]);
  });
});

describe("group names from untrusted text", () => {
  it("keeps a token that only names an object member as written", () => {
    for (const token of ["constructor", "__proto__", "toString"]) {
      assert.strictEqual(normalizeGroupName(token), token);
    }
  });

  it("names the IANA code points", () => {
    assert.deepStrictEqual(
      ["26", "0x001F", "33", "41", "4590"].map(tlsGroupName),
      [
        "brainpoolP256r1",
        "brainpoolP256r1tls13",
        "brainpoolP512r1tls13",
        "curveSM2",
        "curveSM2MLKEM768",
      ],
    );
  });
});
