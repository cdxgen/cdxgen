import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { infraCryptoComponents } from "./infraCryptoConfig.js";

const fixtureDir = join(
  fileURLToPath(new URL(".", import.meta.url)),
  "..",
  "..",
  "test",
  "data",
  "cbom-infra",
);
const readFixture = (...parts) =>
  readFileSync(join(fixtureDir, ...parts), "utf-8");

describe("infraCryptoComponents() terraform (#4966)", () => {
  const components = infraCryptoComponents(
    "terraform",
    "main.tf",
    readFixture("main.tf"),
  );
  const byName = new Map(components.map((c) => [c.name, c]));

  it("reads tls_private_key algorithms and sizes", () => {
    const rsa = byName.get("RSA-2048");
    assert.ok(rsa, components.map((c) => c.name).join(","));
    assert.strictEqual(
      rsa.cryptoProperties.algorithmProperties.parameterSetIdentifier,
      "2048",
    );
    const ec = components.find(
      (c) =>
        c.cryptoProperties.algorithmProperties?.ellipticCurve === "nist/P-256",
    );
    assert.ok(ec, "ECDSA P256 key");
  });

  it("reads the KMS ECC key spec", () => {
    const p384 = components.find(
      (c) =>
        c.cryptoProperties.algorithmProperties?.ellipticCurve === "nist/P-384",
    );
    assert.ok(p384, components.map((c) => c.name).join(","));
  });

  it("expands the 2016-08 ELB policy to TLS 1.0 with static suites", () => {
    const protocols = components.filter(
      (c) => c.cryptoProperties.assetType === "protocol",
    );
    const legacy = protocols.find(
      (c) => c.cryptoProperties.protocolProperties.version === "1.0",
    );
    assert.ok(legacy, JSON.stringify(protocols.map((c) => c.name)));
    const prop = (name) =>
      legacy.properties.find((p) => p.name === name)?.value;
    assert.strictEqual(prop("cdx:crypto:tls:forwardSecrecy"), "false");
    assert.strictEqual(
      prop("cdx:crypto:tls:cloudPolicy"),
      "ELBSecurityPolicy-2016-08",
    );
  });

  it("expands the PQ policy to the hybrid group", () => {
    const protocols = components.filter(
      (c) => c.cryptoProperties.assetType === "protocol",
    );
    const pq = protocols.find(
      (c) =>
        c.properties.find((p) => p.name === "cdx:crypto:tls:cloudPolicy")
          ?.value === "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
    );
    assert.ok(pq);
    assert.strictEqual(
      pq.properties.find((p) => p.name === "cdx:crypto:tls:configuredGroups")
        ?.value,
      "X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024,x25519,secp256r1,secp384r1,secp521r1",
    );
    // TLS 1.3 suites plus the ECDHE TLS 1.2 suites, no static RSA.
    assert.strictEqual(
      pq.cryptoProperties.protocolProperties.cipherSuites.length,
      11,
    );
    assert.strictEqual(
      pq.properties.find((p) => p.name === "cdx:crypto:tls:configuredHybridPq")
        ?.value,
      "true",
    );
  });
});

describe("infraCryptoComponents() yaml/vpn (#4966)", () => {
  it("reads ingress annotations and the cert-manager key", () => {
    const components = infraCryptoComponents(
      "yaml",
      "k8s.yaml",
      readFixture("k8s.yaml"),
    );
    const protocol = components.find(
      (c) => c.cryptoProperties.assetType === "protocol",
    );
    assert.ok(protocol, JSON.stringify(components.map((c) => c.name)));
    assert.strictEqual(
      protocol.cryptoProperties.protocolProperties.version,
      "1.2",
    );
    assert.ok(
      components.some((c) => c.name === "RSA-3072"),
      components.map((c) => c.name).join(","),
    );
  });

  it("reads OpenVPN version, ciphers and curve", () => {
    const components = infraCryptoComponents(
      "openvpn",
      "client.ovpn",
      readFixture("client.ovpn"),
    );
    const protocol = components.find(
      (c) => c.cryptoProperties.assetType === "protocol",
    );
    assert.ok(protocol);
    assert.strictEqual(
      protocol.cryptoProperties.protocolProperties.version,
      "1.2",
    );
    assert.ok(
      protocol.properties.some(
        (p) =>
          p.name === "cdx:crypto:tls:configuredGroups" &&
          p.value === "secp384r1",
      ),
    );
  });

  it("keeps OpenVPN data-channel ciphers out of the TLS suites", () => {
    const text = readFixture("client.ovpn");
    const components = infraCryptoComponents("openvpn", "client.ovpn", text);
    const protocol = components.find(
      (c) => c.cryptoProperties.assetType === "protocol",
    );
    const prop = (name) =>
      protocol.properties.find((p) => p.name === name)?.value;
    assert.strictEqual(
      prop("cdx:crypto:tls:configuredCipherSuites"),
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_AES_256_GCM_SHA384",
    );
    assert.strictEqual(
      prop("cdx:crypto:openvpn:dataCiphers"),
      "AES-256-GCM,AES-128-GCM",
    );
    assert.ok(
      components.some(
        (c) =>
          c.name === "AES-128-GCM" &&
          c.evidence.occurrences[0].symbol === "openvpn:data-channel",
      ),
      components.map((c) => c.name).join(","),
    );
    // A data-cipher-only file states nothing about TLS forward secrecy.
    const dataOnly = infraCryptoComponents(
      "openvpn",
      "d.ovpn",
      "client\ndata-ciphers AES-256-GCM:CHACHA20-POLY1305\n",
    );
    const dataProtocol = dataOnly.find(
      (c) => c.cryptoProperties.assetType === "protocol",
    );
    assert.strictEqual(
      dataProtocol.cryptoProperties.protocolProperties.cipherSuites,
      undefined,
    );
    assert.ok(
      !dataProtocol.properties.some(
        (p) => p.name === "cdx:crypto:tls:forwardSecrecy",
      ),
    );
    // The inline tls-crypt key never reaches the output.
    assert.ok(
      !JSON.stringify(components).includes(
        "6f70656e76706e2d746c732d63727970742d746573742d6f6e6c79",
      ),
    );
  });

  it("reads HAProxy bind defaults", () => {
    const components = infraCryptoComponents(
      "haproxy",
      "haproxy.cfg",
      readFixture("haproxy.cfg"),
    );
    const protocol = components.find(
      (c) => c.cryptoProperties.assetType === "protocol",
    );
    assert.ok(protocol);
    assert.strictEqual(
      protocol.cryptoProperties.protocolProperties.version,
      "1.2",
    );
  });

  it("keeps HAProxy bind, server and per-bind settings apart", () => {
    const components = infraCryptoComponents(
      "haproxy",
      "haproxy-scopes.cfg",
      readFixture("haproxy-scopes.cfg"),
    );
    const byScope = new Map(
      components
        .filter((c) => c.cryptoProperties.assetType === "protocol")
        .map((c) => [
          c.properties.find((p) => p.name === "cdx:crypto:haproxy:scope")
            ?.value,
          c,
        ]),
    );
    assert.deepStrictEqual([...byScope.keys()].sort(), [
      "bind",
      "bind-defaults",
      "server-defaults",
    ]);
    const bindDefaults = byScope.get("bind-defaults");
    assert.strictEqual(
      bindDefaults.cryptoProperties.protocolProperties.version,
      "1.2",
    );
    assert.strictEqual(
      bindDefaults.properties.find(
        (p) => p.name === "cdx:crypto:tls:configuredCipherSuites",
      )?.value,
      "ECDHE-ECDSA-AES128-GCM-SHA256,ECDHE-RSA-AES128-GCM-SHA256,TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384",
    );
    assert.strictEqual(
      byScope.get("server-defaults").cryptoProperties.protocolProperties
        .version,
      "1.0",
    );
    const bind = byScope.get("bind");
    assert.strictEqual(bind.cryptoProperties.protocolProperties.version, "1.0");
    assert.strictEqual(
      bind.properties.find((p) => p.name === "cdx:crypto:tls:forwardSecrecy")
        ?.value,
      "false",
    );
    assert.strictEqual(bind.evidence.occurrences[0].line, 9);
  });

  it("leaves forward secrecy unknown for cipher keywords", () => {
    const components = infraCryptoComponents(
      "haproxy",
      "h.cfg",
      "global\n  ssl-default-bind-ciphers HIGH:!aNULL:!MD5:EECDH+AESGCM\n",
    );
    const protocol = components[0];
    assert.strictEqual(
      protocol.properties.find(
        (p) => p.name === "cdx:crypto:tls:configuredCipherSuites",
      )?.value,
      "HIGH,EECDH+AESGCM",
    );
    assert.ok(
      !protocol.properties.some(
        (p) => p.name === "cdx:crypto:tls:forwardSecrecy",
      ),
    );
  });

  it("reads the ingress-nginx ConfigMap and cert-manager ECDSA default", () => {
    const components = infraCryptoComponents(
      "yaml",
      "ingress-configmap.yaml",
      readFixture("ingress-configmap.yaml"),
    );
    const protocol = components.find(
      (c) => c.cryptoProperties.assetType === "protocol",
    );
    const prop = (name) =>
      protocol.properties.find((p) => p.name === name)?.value;
    assert.strictEqual(prop("cdx:crypto:tls:configuredVersions"), "1.0,1.2");
    assert.strictEqual(prop("cdx:crypto:tls:configuredCipherSuites"), "HIGH");
    assert.strictEqual(prop("cdx:crypto:tls:forwardSecrecy"), undefined);
    assert.strictEqual(prop("cdx:crypto:tls:configuredHybridPq"), "true");
    assert.ok(
      components.some((c) => c.name === "ECDSA-P256"),
      components.map((c) => c.name).join(","),
    );
  });

  it("splits Envoy equal-preference cipher groups", () => {
    const components = infraCryptoComponents(
      "yaml",
      "envoy.yaml",
      readFixture("envoy.yaml"),
    );
    const protocol = components.find(
      (c) => c.cryptoProperties.assetType === "protocol",
    );
    assert.deepStrictEqual(
      protocol.cryptoProperties.protocolProperties.cipherSuites.map(
        (s) => s.name,
      ),
      [
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-CHACHA20-POLY1305",
        "ECDHE-RSA-AES256-GCM-SHA384",
      ],
    );
    assert.strictEqual(
      protocol.properties.find(
        (p) => p.name === "cdx:crypto:tls:forwardSecrecy",
      )?.value,
      "true",
    );
  });

  it("counts WireGuard pre-shared keys per peer, any key case", () => {
    const text = readFixture("wireguard", "wg1.conf");
    const components = infraCryptoComponents("wireguard", "wg1.conf", text);
    assert.strictEqual(components.length, 1);
    const prop = (name) =>
      components[0].properties.find((p) => p.name === name)?.value;
    assert.strictEqual(prop("cdx:crypto:wireguard:presharedKey"), "false");
    assert.strictEqual(prop("cdx:crypto:wireguard:peers"), "2");
    assert.strictEqual(prop("cdx:crypto:wireguard:presharedKeyPeers"), "1");
    const output = JSON.stringify(components);
    for (const secret of [
      "d2lyZWd1YXJkLXRlc3Qta2V5LW5vdC1yZWFs",
      "cHNrLXZhbHVlLWZvci10ZXN0cy1vbmx5",
    ]) {
      assert.strictEqual(output.includes(secret), false);
    }
  });

  it("records WireGuard by algorithm fact only, never the key value", () => {
    const text = readFixture("wireguard", "wg0.conf");
    const components = infraCryptoComponents("wireguard", "wg0.conf", text);
    assert.strictEqual(components.length, 1);
    assert.strictEqual(components[0].cryptoProperties.oid, "1.3.101.110");
    assert.strictEqual(
      components[0].properties.find(
        (p) => p.name === "cdx:crypto:wireguard:presharedKey",
      )?.value,
      "false",
    );
    assert.strictEqual(
      JSON.stringify(components).includes(
        "c2VjcmV0a2V5bWF0ZXJpYWxmb3J0ZXN0aW5n",
      ),
      false,
    );
  });
});

describe("infraCryptoComponents() nested Terraform and cloud key specs", () => {
  const components = infraCryptoComponents(
    "terraform",
    "cloud.tf",
    readFixture("cloud.tf"),
  );
  const names = components.map((c) => c.name);
  const protocols = components.filter(
    (c) => c.cryptoProperties.assetType === "protocol",
  );
  const prop = (component, name) =>
    component.properties.find((p) => p.name === name)?.value;

  it("reads attributes inside nested blocks", () => {
    const cloudfront = protocols.find(
      (c) => c.evidence.occurrences[0].line === 1,
    );
    assert.ok(cloudfront, JSON.stringify(names));
    assert.strictEqual(
      cloudfront.cryptoProperties.protocolProperties.version,
      "1.0",
    );
    assert.ok(names.includes("ECDSA-P384"), names.join(","));
    assert.ok(names.includes("RSA-3072"), names.join(","));
  });

  it("reads list literals and TLS_1_0 spellings", () => {
    const sslPolicy = protocols.find(
      (c) =>
        prop(c, "cdx:crypto:tls:configuredCipherSuites") ===
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    );
    assert.ok(sslPolicy, JSON.stringify(protocols.map((c) => c.properties)));
    assert.strictEqual(
      sslPolicy.cryptoProperties.protocolProperties.version,
      "1.0",
    );
  });

  it("maps ACM, Azure and KMS key-spec names", () => {
    assert.ok(names.includes("ECDSA-P256"), names.join(","));
    assert.ok(names.includes("ECDSA-secp256k1"), names.join(","));
    assert.ok(!names.some((n) => n === "ECDSA-P-256K"), names.join(","));
    const secp256k1 = components.find((c) => c.name === "ECDSA-secp256k1");
    assert.strictEqual(secp256k1.evidence.occurrences.length, 2);
  });

  it("never records a referenced value as a policy or algorithm", () => {
    const policies = protocols
      .map((c) => prop(c, "cdx:crypto:tls:cloudPolicy"))
      .filter(Boolean);
    assert.deepStrictEqual(policies, ["ELBSecurityPolicy-TLS-1-2-2017-01"]);
    assert.ok(!names.includes("RSA"), names.join(","));
  });

  it("expands ELBSecurityPolicy-TLS-1-2-2017-01 to its twelve suites", () => {
    const strict = protocols.find(
      (c) =>
        prop(c, "cdx:crypto:tls:cloudPolicy") ===
        "ELBSecurityPolicy-TLS-1-2-2017-01",
    );
    assert.strictEqual(
      strict.cryptoProperties.protocolProperties.cipherSuites.length,
      12,
    );
    assert.strictEqual(
      strict.cryptoProperties.protocolProperties.version,
      "1.2",
    );
    assert.strictEqual(prop(strict, "cdx:crypto:tls:forwardSecrecy"), "false");
  });
});

describe("infrastructure config-source format", () => {
  const propOf = (component, name) =>
    component.properties.find((property) => property.name === name)?.value;
  it("names the reader in configSource and the resource in the occurrence", () => {
    const components = infraCryptoComponents(
      "terraform",
      "infra/main.tf",
      [
        'resource "tls_private_key" "signer" {',
        '  algorithm = "RSA"',
        "  rsa_bits  = 3072",
        "}",
        'resource "aws_lb_listener" "web" {',
        '  ssl_policy = "ELBSecurityPolicy-TLS-1-2-2017-01"',
        "}",
      ].join("\n"),
    );
    const key = components.find(
      (component) => component.cryptoProperties.assetType === "algorithm",
    );
    assert.equal(propOf(key, "cdx:crypto:tls:configSource"), "infra:terraform");
    assert.equal(key.evidence.occurrences[0].symbol, "tls_private_key.signer");
    const listener = components.find(
      (component) => component.cryptoProperties.assetType === "protocol",
    );
    assert.equal(
      propOf(listener, "cdx:crypto:tls:configSource"),
      "infra:terraform",
    );
    // The 2017-01 policy keeps static RSA suites, so forward secrecy is
    // judged false exactly as for a server configuration file.
    assert.equal(propOf(listener, "cdx:crypto:tls:forwardSecrecy"), "false");
    for (const constituent of components.filter(
      (component) =>
        component.cryptoProperties.assetType === "algorithm" &&
        component !== key,
    )) {
      assert.equal(
        propOf(constituent, "cdx:crypto:tls:configSource"),
        "infra:terraform",
      );
    }
  });
});

describe("repeated infrastructure keys in one file", () => {
  it("keeps the line of each repeat", () => {
    const [key] = infraCryptoComponents(
      "terraform",
      "main.tf",
      [
        'resource "tls_private_key" "a" {',
        '  algorithm = "RSA"',
        "  rsa_bits  = 2048",
        "}",
        'resource "tls_private_key" "b" {',
        '  algorithm = "RSA"',
        "  rsa_bits  = 2048",
        "}",
      ].join("\n"),
    );
    assert.deepEqual(
      key.properties
        .filter((property) => property.name === "cdx:crypto:sourceLocation")
        .map((property) => property.value),
      ["main.tf:1", "main.tf:5"],
    );
    assert.equal(key.evidence.occurrences.length, 2);
  });
});
