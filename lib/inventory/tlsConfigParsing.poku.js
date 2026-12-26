// How the nginx, Apache, HAProxy, openssl.cnf and java.security readers split
// a file into directives, and which of them take effect (#4962). Expected
// values follow the manuals of each program.

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { createCryptoCertsBom } from "../cli/managedBom.js";
import {
  collectRootfsHaproxyComponents,
  infraCryptoComponents,
} from "./infraCryptoConfig.js";
import {
  applyHybridConstituentProperties,
  applyPqcComponentProperties,
} from "./pqcMigration.js";
import {
  hybridCombinerDependencies,
  parseProtocolConfigSettings,
  parseTlsGroupSettings,
} from "./tlsGroupConfig.js";
import { applyEffectiveKeyExchange } from "./tlsKeyExchange.js";

const read = (source, text) => {
  const groups = parseTlsGroupSettings(source, text);
  const protocol = parseProtocolConfigSettings(source, text);
  return {
    groups: groups?.groups,
    groupLine: groups?.line,
    versions: protocol?.versions,
    suites: protocol?.cipherSuites,
    lines: protocol?.directiveLines,
  };
};
const nginx = (...lines) => read("nginx", lines.join("\n"));

describe("nginx directives", () => {
  it("reads them wherever they stand", () => {
    const one = nginx(
      "http {",
      "  server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve secp384r1; }",
      "}",
    );
    assert.deepStrictEqual(one.groups, ["secp384r1"]);
    assert.strictEqual(one.groupLine, 2);
    assert.deepStrictEqual(one.versions, ["1.3"]);
  });

  it("reads quotes, comments and values over several lines", () => {
    const found = nginx(
      "server {",
      "  ssl_protocols \"TLSv1.2\" 'TLSv1.3'; # ssl_protocols TLSv1;",
      "  # ssl_ecdh_curve secp521r1;",
      "  ssl_ecdh_curve",
      '    "X25519:prime256v1";',
      '  ssl_ciphers "ECDHE-RSA-AES128-GCM-SHA256:!aNULL:#x;{y}";',
      ["  set $a $", "{b};"].join(""),
      "  add_header X 'ssl_protocols TLSv1.1;';",
      "}",
    );
    assert.deepStrictEqual(found.versions, ["1.2", "1.3"]);
    assert.deepStrictEqual(found.groups, ["x25519", "secp256r1"]);
    assert.strictEqual(found.groupLine, 4);
    assert.ok(found.suites.includes("ECDHE-RSA-AES128-GCM-SHA256"));
  });

  it("keeps an http value only where a server inherits it", () => {
    const outer = [
      "http {",
      "  ssl_protocols TLSv1.1;",
      "  ssl_ecdh_curve secp521r1;",
    ];
    const overriding =
      "  server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768; }";
    const redirect = "  server { listen 80; return 301 https://$host; }";
    const all = nginx(...outer, overriding, redirect, "}");
    assert.deepStrictEqual(all.versions, ["1.3"]);
    assert.deepStrictEqual(all.groups, ["X25519MLKEM768"]);
    for (const other of [
      "  server { listen 8443 ssl; }",
      "  include /etc/nginx/conf.d/*.conf;",
    ]) {
      const some = nginx(...outer, overriding, other, "}");
      assert.deepStrictEqual(some.versions, ["1.1", "1.3"], other);
      assert.deepStrictEqual(some.groups, ["secp521r1"], other);
    }
    assert.deepStrictEqual(nginx(...outer, "}").versions, ["1.1"]);
  });

  it("applies ssl_conf_command after the plain directives", () => {
    const found = nginx(
      "server {",
      "  ssl_protocols TLSv1 TLSv1.2 TLSv1.3;",
      "  ssl_ciphers RC4-SHA;",
      "  ssl_ecdh_curve secp521r1;",
      "  ssl_conf_command MinProtocol TLSv1.2;",
      "  ssl_conf_command CipherString ECDHE-RSA-AES256-GCM-SHA384;",
      "  ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;",
      "  ssl_conf_command Curves x448;",
      "}",
    );
    assert.deepStrictEqual(found.versions, ["1.2", "1.3"]);
    assert.deepStrictEqual(found.suites, [
      "ECDHE-RSA-AES256-GCM-SHA384",
      "TLS_AES_128_GCM_SHA256",
    ]);
    assert.deepStrictEqual(found.groups, ["x448"]);
    assert.deepStrictEqual(
      nginx("ssl_conf_command Groups X25519MLKEM768;").groups,
      ["X25519MLKEM768"],
    );
  });

  it("reads the upstream directives", () => {
    for (const prefix of ["proxy", "grpc", "uwsgi"]) {
      const found = nginx(
        `location / { ${prefix}_ssl_protocols TLSv1.1; ${prefix}_ssl_ciphers AES128-SHA; ${prefix}_ssl_conf_command Groups secp384r1; }`,
      );
      assert.deepStrictEqual(found.versions, ["1.1"], prefix);
      assert.deepStrictEqual(found.suites, ["AES128-SHA"], prefix);
      assert.deepStrictEqual(found.groups, ["secp384r1"], prefix);
    }
    assert.strictEqual(
      nginx("fastcgi_ssl_protocols TLSv1; my_ssl_ecdh_curve x25519;").versions,
      undefined,
    );
  });
});

describe("line handling of the other readers", () => {
  it("joins continued Apache lines and drops the quotes of its words", () => {
    const found = read(
      "apache",
      [
        'SSLProtocol "all -TLSv1 -TLSv1.1"',
        "SSLOpenSSLConfCmd Groups \\",
        '  "X25519:secp384r1"',
        "# SSLProtocol TLSv1 \\",
        "SSLCipherSuite RC4-SHA",
      ].join("\n"),
    );
    assert.deepStrictEqual(found.versions, ["1.2", "1.3"]);
    assert.deepStrictEqual(found.groups, ["x25519", "secp384r1"]);
    assert.strictEqual(found.groupLine, 2);
    assert.strictEqual(found.suites, undefined);
  });

  it("joins continued openssl.cnf lines", () => {
    const found = read(
      "openssl-cnf",
      [
        "openssl_conf = init",
        "[init]",
        "ssl_conf = ssl",
        "[ssl]",
        "system_default = tls",
        "[tls]",
        "Groups = X25519:\\",
        "secp256r1",
        "MinProtocol = TLSv1.2",
      ].join("\n"),
    );
    assert.deepStrictEqual(found.groups, ["x25519", "secp256r1"]);
    assert.strictEqual(found.groupLine, 7);
  });

  it("reads java.security separators and does not continue a comment", () => {
    const found = parseProtocolConfigSettings(
      "java-security",
      [
        "# a path ends in \\",
        "jdk.tls.disabledAlgorithms: SSLv3, RC4",
        "jdk.certpath.disabledAlgorithms MD5",
      ].join("\n"),
    );
    assert.deepStrictEqual(found.disabledAlgorithms, ["SSLv3", "RC4"]);
    assert.deepStrictEqual(found.certpathDisabledAlgorithms, ["MD5"]);
    assert.deepStrictEqual(
      read("java-security", "# x \\\njdk.tls.namedGroups=x25519").groups,
      ["x25519"],
    );
  });
});

const haproxy = (...lines) =>
  infraCryptoComponents("haproxy", "haproxy.cfg", lines.join("\n"))
    .filter((component) => component.cryptoProperties.assetType === "protocol")
    .map((component) => {
      const value = (name) =>
        component.properties.find((property) => property.name === name)?.value;
      return {
        scope: value("cdx:crypto:haproxy:scope"),
        versions: value("cdx:crypto:tls:configuredVersions"),
        disabled: value("cdx:crypto:tls:disabledVersions"),
        groups: value("cdx:crypto:tls:configuredGroups"),
        sigalgs: value("cdx:crypto:tls:configuredSignatureAlgorithms"),
      };
    });

describe("HAProxy TLS settings", () => {
  it("reads the version options of every line kind", () => {
    const grid = [
      ["ssl-max-ver TLSv1.2", "1.2", undefined],
      ["ssl-min-ver TLSv1.0 ssl-max-ver TLSv1.2", "1.0,1.1,1.2", undefined],
      ["no-tlsv13", "1.2", "1.3"],
      ["no-tlsv12", "1.3", "1.2"],
      ["no-sslv3 no-tlsv10 no-tlsv11", "1.2,1.3", "ssl3,1.0,1.1"],
      ["no-sslv3", undefined, "ssl3"],
      ["no-tlsv10 ssl-min-ver TLSv1.0", "1.0", "1.0"],
      ["force-tlsv11", "1.1", undefined],
      ["force-sslv3", "ssl3", undefined],
    ];
    for (const [options, versions, disabled] of grid) {
      for (const line of [
        `bind :443 ssl crt a.pem ${options}`,
        `server s 10.0.0.1:443 ssl ${options}`,
        `default-server ssl ${options}`,
        `ssl-default-bind-options ${options}`,
        `ssl-default-server-options ${options}`,
      ]) {
        const [found] = haproxy(line);
        assert.strictEqual(found?.versions, versions, line);
        assert.strictEqual(found?.disabled, disabled, line);
      }
    }
  });

  it("reads ecdhe, curves and sigalgs", () => {
    assert.strictEqual(
      haproxy("bind :443 ssl ecdhe secp384r1")[0].groups,
      "secp384r1",
    );
    assert.strictEqual(
      haproxy("bind :443 ssl ecdhe secp384r1 curves X25519:P-256")[0].groups,
      "x25519,secp256r1",
    );
    // The default curve list makes a line's ecdhe unused.
    assert.deepStrictEqual(
      haproxy(
        "ssl-default-bind-curves X25519",
        "bind :443 ssl ecdhe secp384r1",
      ).map((found) => found.groups),
      ["x25519"],
    );
    for (const line of [
      "bind :443 ssl sigalgs RSA+SHA256:ECDSA+SHA256",
      "server s h:443 ssl sigalgs RSA+SHA256:ECDSA+SHA256",
      "ssl-default-bind-sigalgs RSA+SHA256:ECDSA+SHA256",
      "ssl-default-server-sigalgs RSA+SHA256:ECDSA+SHA256",
    ]) {
      assert.strictEqual(
        haproxy(line)[0].sigalgs,
        "RSA+SHA256,ECDSA+SHA256",
        line,
      );
    }
  });

  it("inherits the default versions into a line that switches one off", () => {
    const [, bind] = haproxy(
      "ssl-default-bind-options ssl-min-ver TLSv1.1",
      "bind :443 ssl ssl-max-ver TLSv1.2",
    );
    assert.strictEqual(bind.versions, "1.1,1.2");
  });

  it("leaves comments, quoted words and other keywords alone", () => {
    for (const line of [
      "# bind :443 ssl force-tlsv10",
      "bind :443 ssl crt a.pem # no-tlsv13",
      'http-request set-header X "bind ssl-max-ver TLSv1.0"',
      "server s h:80 check",
      "acl old ssl_fc_protocol TLSv1",
    ]) {
      assert.deepStrictEqual(haproxy(line), [], line);
    }
  });
});

describe("where HAProxy files are read", () => {
  const CONFIG = "frontend f\n    bind :443 ssl ssl-min-ver TLSv1.1\n";
  const withTree = async (files, use) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-haproxy-"));
    try {
      for (const name of files) {
        mkdirSync(join(dir, name, ".."), { recursive: true });
        writeFileSync(join(dir, name), CONFIG);
      }
      return await use(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  it("takes haproxy*.cfg anywhere and a haproxy directory, not other cfg files", async () => {
    await withTree(
      [
        "haproxy.cfg",
        "deploy/haproxy-edge.cfg",
        "haproxy/site.cfg",
        "deploy/setup.cfg",
        "deploy/myhaproxy.cfg",
      ],
      async (dir) => {
        const { bomJson } = await createCryptoCertsBom(dir, {
          specVersion: 1.7,
          multiProject: true,
        });
        const files = bomJson.components
          .filter(
            (component) => component.cryptoProperties.assetType === "protocol",
          )
          .map((component) => component.evidence.occurrences[0].location)
          .sort();
        assert.deepStrictEqual(files, [
          "deploy/haproxy-edge.cfg",
          "haproxy.cfg",
          "haproxy/site.cfg",
        ]);
      },
    );
  });

  it("reads /etc/haproxy of a root file system", async () => {
    await withTree(["etc/haproxy/haproxy.cfg", "etc/other/site.cfg"], (dir) => {
      assert.deepStrictEqual(
        collectRootfsHaproxyComponents(dir).map(
          (component) => component.evidence.occurrences[0].location,
        ),
        ["/etc/haproxy/haproxy.cfg"],
      );
    });
  });
});

describe("the newest TLS version a file allows", () => {
  const nginxNewest = (text) => protocolOf("nginx", text);
  const protocolOf = (source, text) =>
    parseProtocolConfigSettings(source, text)?.maxVersion;
  const infra = (format, text) =>
    infraCryptoComponents(format, "conf", text)
      .filter(
        ({ cryptoProperties }) => cryptoProperties.assetType === "protocol",
      )
      .map(
        ({ properties }) =>
          properties.find(({ name }) => name === "cdx:crypto:tls:maxVersion")
            ?.value,
      );

  it("is known for nginx when every TLS server states it", () => {
    const grid = [
      ["server { listen 443 ssl; ssl_protocols TLSv1 TLSv1.2; }", "1.2"],
      ["server { listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3; }", "1.3"],
      [
        "server { listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3; ssl_conf_command MaxProtocol TLSv1.2; }",
        "1.2",
      ],
      [
        "http { ssl_protocols TLSv1.2; server { listen 443 ssl; } server { listen 80; } }",
        "1.2",
      ],
      [
        "server { listen 443 ssl; ssl_protocols TLSv1.2; } server { listen 444 ssl; }",
        undefined,
      ],
      [
        "http { ssl_protocols TLSv1.2; server { listen 443 ssl; include tls.conf; } }",
        undefined,
      ],
      [
        "server { listen 443 ssl; location / { proxy_ssl_protocols TLSv1.2; } }",
        undefined,
      ],
      [
        "server { listen 443 ssl; ssl_protocols TLSv1.2; proxy_ssl_conf_command Groups X25519MLKEM768; }",
        undefined,
      ],
      ["ssl_protocols TLSv1.2;", "1.2"],
    ];
    for (const [text, expected] of grid) {
      assert.strictEqual(nginxNewest(text), expected, text);
    }
  });

  it("is known for Apache when every TLS host states or inherits it", () => {
    const host = (...lines) =>
      ["<VirtualHost *:443>", "SSLEngine on", ...lines, "</VirtualHost>"].join(
        "\n",
      );
    const grid = [
      ["SSLProtocol -all +TLSv1.2", "1.2"],
      ["SSLProtocol all -TLSv1.3", "1.2"],
      ["SSLProtocol all", "1.3"],
      [`SSLProtocol -all +TLSv1.2\n${host()}`, "1.2"],
      [`SSLProtocol -all +TLSv1.2\n${host("SSLProtocol all")}`, "1.3"],
      [`${host("SSLProtocol TLSv1.2")}\n${host()}`, undefined],
      [`SSLProtocol TLSv1.2\n${host("Include conf/tls.conf")}`, undefined],
      [
        `SSLProtocol all\n${host("SSLOpenSSLConfCmd MaxProtocol TLSv1.2")}`,
        "1.2",
      ],
    ];
    for (const [text, expected] of grid) {
      assert.strictEqual(protocolOf("apache", text), expected, text);
    }
  });

  it("reads the OpenSSL commands of Apache over its own directives", () => {
    const parsed = parseProtocolConfigSettings(
      "apache",
      [
        "SSLProtocol all",
        "SSLCipherSuite AES128-SHA",
        "SSLOpenSSLConfCmd MinProtocol TLSv1.2",
        "SSLOpenSSLConfCmd CipherString ECDHE-RSA-AES256-GCM-SHA384",
      ].join("\n"),
    );
    assert.deepStrictEqual(parsed.versions, ["1.2", "1.3"]);
    assert.deepStrictEqual(parsed.cipherSuites, [
      "ECDHE-RSA-AES256-GCM-SHA384",
    ]);
  });

  it("reads openssl.cnf and java.security", () => {
    const openssl = (...keys) =>
      parseProtocolConfigSettings(
        "openssl-cnf",
        [
          "openssl_conf = c",
          "[c]",
          "ssl_conf = s",
          "[s]",
          "system_default = d",
          "[d]",
          ...keys,
        ].join("\n"),
      );
    const both = openssl("MinProtocol = TLSv1.1", "MaxProtocol = TLSv1.2");
    assert.deepStrictEqual(both.versions, ["1.1", "1.2"]);
    assert.strictEqual(both.maxVersion, "1.2");
    assert.strictEqual(openssl("MinProtocol = TLSv1.2").maxVersion, undefined);
    assert.strictEqual(openssl("MaxProtocol = TLSv1.2").maxVersion, "1.2");
    // OpenSSL skips what precedes the first dot of a command name, which is
    // how a RHEL crypto policy sets the TLS and DTLS bounds side by side.
    const policy = openssl(
      "TLS.MinProtocol = TLSv1.2",
      "TLS.MaxProtocol = TLSv1.2",
      "DTLS.MinProtocol = DTLSv1.2",
      "DTLS.MaxProtocol = DTLSv1.2",
    );
    assert.deepStrictEqual(policy.versions, ["1.2"]);
    assert.strictEqual(policy.maxVersion, "1.2");
    const java = (list) =>
      protocolOf("java-security", `jdk.tls.disabledAlgorithms=${list}`);
    assert.strictEqual(java("SSLv3, TLSv1, TLSv1.1"), undefined);
    assert.strictEqual(java("SSLv3, TLSv1.3"), "1.2");
  });

  it("reads HAProxy, OpenVPN and Kubernetes files", () => {
    for (const [options, expected] of [
      ["ssl-max-ver TLSv1.2", "1.2"],
      ["force-tlsv12", "1.2"],
      ["no-tlsv13", "1.2"],
      ["ssl-min-ver TLSv1.2", undefined],
      ["no-tlsv11", undefined],
    ]) {
      assert.deepStrictEqual(
        infra("haproxy", `bind :443 ssl curves X25519MLKEM768 ${options}`),
        [expected],
        options,
      );
    }
    assert.deepStrictEqual(
      infra(
        "haproxy",
        "ssl-default-bind-options no-tlsv13\nbind :443 ssl force-tlsv13",
      ),
      ["1.2", undefined],
    );
    assert.deepStrictEqual(
      infra("openvpn", "tls-version-min 1.0\ntls-version-max 1.2"),
      ["1.2"],
    );
    const context = (params) =>
      `- common_tls_context: {tls_params: {tls_minimum_protocol_version: TLSv1_2${params}}}`;
    const limited = context(", tls_maximum_protocol_version: TLSv1_2");
    assert.deepStrictEqual(infra("yaml", limited), ["1.2"]);
    assert.deepStrictEqual(infra("yaml", `${limited}\n${context("")}`), [
      undefined,
    ]);
  });

  it("makes a hybrid list of a TLS 1.2 server classical", () => {
    const facts = (options) => {
      const components = infraCryptoComponents(
        "haproxy",
        "haproxy.cfg",
        `bind :443 ssl curves X25519MLKEM768 ${options}`,
      );
      const bom = {
        components,
        dependencies: hybridCombinerDependencies(components),
      };
      applyPqcComponentProperties(bom);
      applyHybridConstituentProperties(bom);
      applyEffectiveKeyExchange(bom);
      const value = (component, name) =>
        component.properties.find((property) => property.name === name)?.value;
      return [
        value(
          components.find(({ name }) => name === "haproxy.cfg"),
          "cdx:crypto:tls:effectiveKeyExchange",
        ),
        Boolean(
          value(
            components.find(({ name }) => name === "x25519"),
            "cdx:crypto:pqc:hybridConstituent",
          ),
        ),
      ];
    };
    assert.deepStrictEqual(facts("ssl-min-ver TLSv1.3"), ["hybrid-pq", true]);
    assert.deepStrictEqual(facts("ssl-max-ver TLSv1.2"), ["classical", false]);
  });
});
