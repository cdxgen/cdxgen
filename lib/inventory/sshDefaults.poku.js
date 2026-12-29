import { readFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { dirNameStr } from "../core/paths.js";
import { OS_PACKAGE_PURL_TYPES } from "./osPackagePurl.js";
import { applySshKeyExchangeDefaults, matchSshDefault } from "./sshDefaults.js";
import { applyEffectiveKeyExchange } from "./tlsKeyExchange.js";

describe("matchSshDefault() (#5007)", () => {
  it("decides OpenSSH versions from the cited table", () => {
    assert.equal(
      matchSshDefault({
        name: "openssh-server",
        version: "10.0p2",
        purl: "pkg:deb/ubuntu/openssh-server@1%3A10.0p2",
      })?.id,
      "openssh@>=10.0",
    );
    assert.equal(
      matchSshDefault({
        name: "openssh",
        purl: "pkg:deb/debian/openssh-client@9.9p1-3?arch=amd64",
      })?.defaultKex,
      "sntrup761x25519-sha512",
    );
    assert.equal(
      matchSshDefault({
        name: "openssh-server",
        version: "8.9",
        purl: "pkg:deb/ubuntu/openssh-server@1%3A8.9p1",
      })?.class,
      "classical",
    );
    assert.equal(
      matchSshDefault({ name: "dropbear", version: "2024.84" }),
      undefined,
      "an implementation with no cited row claims nothing",
    );
    assert.equal(
      matchSshDefault({ name: "openssh-server" }),
      undefined,
      "no version, no default",
    );
  });

  // A version on each side of every band edge, with the key exchange the
  // release notes of the band's citing release put first (issue #5083).
  it("gives the first-preference default on each side of every band edge", () => {
    const expectations = [
      ["5.6p1", undefined],
      ["5.7p1", "ecdh-sha2-nistp256"],
      ["6.4p2", "ecdh-sha2-nistp256"],
      ["6.5p1", "curve25519-sha256@libssh.org"],
      ["7.3p2", "curve25519-sha256@libssh.org"],
      ["7.4p1", "curve25519-sha256"],
      ["8.2p1", "curve25519-sha256"],
      ["8.8p1", "curve25519-sha256"],
      ["8.9p1", "curve25519-sha256"],
      ["9.0p1", "sntrup761x25519-sha512@openssh.com"],
      ["9.8p1", "sntrup761x25519-sha512@openssh.com"],
      ["9.9p1", "sntrup761x25519-sha512"],
      ["9.9p2", "sntrup761x25519-sha512"],
      ["10.0p1", "mlkem768x25519-sha256"],
      ["10.1p1", "mlkem768x25519-sha256"],
    ];
    for (const [version, expectedKex] of expectations) {
      const entry = matchSshDefault({
        name: "openssh-server",
        purl: `pkg:deb/ubuntu/openssh-server@1%3A${version}`,
      });
      assert.equal(
        entry?.defaultKex,
        expectedKex,
        `OpenSSH ${version} defaults to ${expectedKex ?? "nothing claimed"}`,
      );
    }
  });

  // #5083: the OpenSSH defaults are for operating-system packages and the
  // upstream identity, not for any component that shares the name.
  it("matches operating-system packages and the upstream identity only", () => {
    for (const type of ["deb", "rpm", "apk", "alpm", "brew"]) {
      assert.ok(
        matchSshDefault({
          name: "openssh-server",
          purl: `pkg:${type}/openssh-server@1%3A9.6p1`,
        }),
        `a ${type} openssh-server keeps the OpenSSH defaults`,
      );
    }
    assert.equal(
      matchSshDefault({
        name: "openssh-server",
        version: "9.6",
        purl: "pkg:pypi/openssh-server@9.6",
      }),
      undefined,
      "a PyPI openssh-server gains no SSH defaults",
    );
    assert.equal(
      matchSshDefault({
        name: "openssh-server",
        version: "1.0.0",
        purl: "pkg:npm/%40misc/openssh-server@1.0.0",
      }),
      undefined,
      "an npm openssh-server gains no SSH defaults",
    );
    assert.equal(
      matchSshDefault({
        name: "openssh-portable",
        version: "9.6p1",
        purl: "pkg:github/openssh/openssh-portable@V_9_6_P1",
      })?.id,
      "openssh@>=9.0,<9.9",
      "the upstream project's namespace is the upstream identity",
    );
    assert.equal(
      matchSshDefault({
        name: "openssh-portable",
        version: "8.2p1",
        purl: "pkg:generic/openssh-portable@8.2p1",
      })?.id,
      "openssh@>=7.4,<8.9",
      "the upstream release name is the upstream identity",
    );
    assert.equal(
      matchSshDefault({
        name: "openssh-portable",
        version: "9.6",
        purl: "pkg:pypi/openssh-portable@9.6",
      }),
      undefined,
      "the upstream identity needs a source or generic purl type",
    );
  });

  it("decides golang.org/x/crypto/ssh from its module version", () => {
    assert.equal(
      matchSshDefault({
        name: "crypto",
        version: "0.38.0",
        purl: "pkg:golang/golang.org/x/crypto@v0.38.0",
      })?.class,
      "hybrid-pq",
    );
    assert.equal(
      matchSshDefault({
        name: "crypto",
        version: "0.31.0",
        purl: "pkg:golang/golang.org/x/crypto@v0.31.0",
      })?.id,
      "x/crypto/ssh@>=0.1.0,<0.38.0",
    );
    // #5007 done-when: an old x/crypto shows its classical default.
    const old = matchSshDefault({
      name: "crypto",
      purl: "pkg:golang/golang.org/x/crypto@v0.17.0",
    });
    assert.equal(old?.defaultKex, "curve25519-sha256");
    assert.equal(old?.class, "classical");
    assert.equal(
      matchSshDefault({
        name: "crypto",
        purl: "pkg:golang/golang.org/x/crypto@v0.0.0-20210921155107-089bfa567519",
      }),
      undefined,
      "pseudo-versions before v0.1.0 have no row",
    );
  });

  it("reads Debian and Ubuntu epochs and the OpenSSH portable suffix", () => {
    assert.equal(
      matchSshDefault({
        name: "openssh-server",
        purl: "pkg:deb/ubuntu/openssh-server@1%3A9.6p1-3ubuntu13.5?arch=amd64",
      })?.id,
      "openssh@>=9.0,<9.9",
    );
    assert.equal(
      matchSshDefault({
        name: "openssh-server",
        version: "1:9.6p1-3ubuntu13",
        purl: "pkg:deb/ubuntu/openssh-server@1%3A9.6p1-3ubuntu13",
      })?.id,
      "openssh@>=9.0,<9.9",
    );
    assert.equal(
      matchSshDefault({
        name: "openssh-client",
        version: "1:8.9p1-3",
        purl: "pkg:deb/ubuntu/openssh-client@1%3A8.9p1-3",
      })?.id,
      "openssh@>=8.9,<9.0",
    );
    assert.equal(
      matchSshDefault({
        name: "openssh",
        version: "9.9p2",
        purl: "pkg:apk/alpine-base/openssh@9.9p2-r0",
      })?.id,
      "openssh@>=9.9,<10.0",
    );
  });

  it("applySshKeyExchangeDefaults() writes the default facts once", () => {
    const bom = {
      components: [
        {
          name: "openssh-server",
          version: "8.9",
          purl: "pkg:deb/ubuntu/openssh-server@1%3A8.9p1",
          properties: [],
        },
        { name: "curl", version: "8.0", properties: [] },
      ],
    };
    applySshKeyExchangeDefaults(bom);
    assert.deepEqual(
      bom.components[0].properties.map((p) => [p.name, p.value]),
      [
        ["cdx:crypto:ssh:defaultKeyExchange", "curve25519-sha256"],
        ["cdx:crypto:ssh:defaultHybridPq", "false"],
        ["cdx:crypto:ssh:defaultSource", "openssh@>=8.9,<9.0"],
        ["cdx:crypto:ssh:hybridPqFrom", "9.0"],
        ["cdx:crypto:ssh:hybridPqSource", "openssh@>=9.0,<9.9"],
        [
          "cdx:crypto:ssh:hybridPqSourceUrl",
          "https://www.openssh.com/txt/release-9.0",
        ],
      ],
    );
    assert.deepEqual(bom.components[1].properties, []);
    applySshKeyExchangeDefaults(bom);
    assert.equal(bom.components[0].properties.length, 6);
  });

  // #5083: a classical default names the version that changes it, and a
  // hybrid default carries no move.
  it("writes the hybrid-from fact only for a classical default", () => {
    const classical = {
      name: "openssh-server",
      purl: "pkg:deb/ubuntu/openssh-server@1%3A8.9p1",
      properties: [],
    };
    const hybrid = {
      name: "openssh-server",
      purl: "pkg:deb/ubuntu/openssh-server@1%3A10.0p2",
      properties: [],
    };
    const golang = {
      name: "crypto",
      purl: "pkg:golang/golang.org/x/crypto@v0.31.0",
      properties: [],
    };
    applySshKeyExchangeDefaults({
      components: [classical, hybrid, golang],
    });
    const propertyOf = (component, name) =>
      component.properties?.find((property) => property.name === name)?.value;
    assert.equal(propertyOf(classical, "cdx:crypto:ssh:hybridPqFrom"), "9.0");
    assert.equal(
      propertyOf(classical, "cdx:crypto:ssh:hybridPqSource"),
      "openssh@>=9.0,<9.9",
    );
    assert.equal(
      propertyOf(hybrid, "cdx:crypto:ssh:hybridPqFrom"),
      undefined,
      "a hybrid default needs no upgrade",
    );
    assert.equal(
      propertyOf(golang, "cdx:crypto:ssh:hybridPqFrom"),
      "0.38.0",
      "the classical x/crypto row names its first hybrid release",
    );
  });

  // The ML-KEM hybrid of x/crypto/ssh is built only with Go 1.24 or later
  // (https://go.dev/blog/go-256ecc-pqc), so the hybrid row claims nothing
  // while the BOM's toolchain facts leave the build toolchain unknown.
  it("claims the x/crypto hybrid only when the toolchain is known to be 1.24 or later", () => {
    const module = (version) => ({
      name: "crypto",
      purl: `pkg:golang/golang.org/x/crypto@${version}`,
      properties: [],
    });
    const bomWith = (rootProperties, components = []) => ({
      metadata: {
        component: {
          "bom-ref": "pkg:golang/example.com/app",
          type: "application",
          name: "example.com/app",
          properties: (rootProperties ?? []).map(([name, value]) => ({
            name,
            value,
          })),
        },
      },
      components: [module("v0.38.0"), ...components],
    });
    const claimed = (bom) => {
      applySshKeyExchangeDefaults(bom);
      return Boolean(
        bom.components[0].properties?.some(
          (property) => property.name === "cdx:crypto:ssh:defaultHybridPq",
        ),
      );
    };
    // A resolved toolchain decides by itself.
    assert.ok(
      claimed(
        bomWith([
          ["cdx:go:goDirective", "1.22"],
          ["cdx:go:resolvedToolchain", "1.24.2"],
        ]),
      ),
      "resolved go1.24.2 claims the hybrid default",
    );
    assert.ok(
      !claimed(
        bomWith([
          ["cdx:go:goDirective", "1.26"],
          ["cdx:go:resolvedToolchain", "1.23.10"],
        ]),
      ),
      "resolved go1.23.10 claims nothing",
    );
    // Without a resolved toolchain, only a lower bound at or above 1.24
    // proves the toolchain.
    assert.ok(
      claimed(bomWith([["cdx:go:goDirective", "1.26"]])),
      "a go line at 1.26 lower-bounds the toolchain past 1.24",
    );
    assert.ok(
      !claimed(bomWith([["cdx:go:goDirective", "1.22"]])),
      "a go line below 1.24 leaves the toolchain unknown",
    );
    assert.ok(!claimed(bomWith(undefined)), "no go facts at all claim nothing");
    // A container scan shows the toolchains of the binaries the modules
    // came from; a mixed set cannot decide which one built this module.
    assert.ok(
      !claimed(
        bomWith(undefined, [
          {
            type: "file",
            name: "app",
            properties: [{ name: "cdx:go:buildVersion", value: "go1.23.5" }],
          },
          {
            type: "file",
            name: "other",
            properties: [{ name: "cdx:go:buildVersion", value: "go1.26.1" }],
          },
        ]),
      ),
      "mixed binary toolchains claim nothing",
    );
    assert.ok(
      claimed(
        bomWith(undefined, [
          {
            type: "file",
            name: "app",
            properties: [{ name: "cdx:go:buildVersion", value: "go1.24.0" }],
          },
          {
            type: "file",
            name: "other",
            properties: [{ name: "cdx:go:buildVersion", value: "go1.27.5" }],
          },
        ]),
      ),
      "every binary at 1.24 or later claims the hybrid default",
    );
    // The classical row has no minGoToolchain: it decides from the version
    // alone, whatever toolchain built it.
    const old = {
      name: "crypto",
      purl: "pkg:golang/golang.org/x/crypto@v0.31.0",
      properties: [],
    };
    applySshKeyExchangeDefaults({ components: [old] });
    assert.ok(
      old.properties.some(
        (property) => property.name === "cdx:crypto:ssh:defaultHybridPq",
      ),
      "the classical x/crypto row needs no toolchain fact",
    );
  });
});

describe("applyEffectiveKeyExchange() (#5009)", () => {
  it("reads a TLS version ceiling below 1.3 as classical", () => {
    const effective = (properties) => {
      const component = {
        type: "cryptographic-asset",
        name: "TLS",
        cryptoProperties: {
          assetType: "protocol",
          protocolProperties: { type: "tls" },
        },
        properties: Object.entries(properties).map(([name, value]) => ({
          name: `cdx:crypto:tls:${name}`,
          value,
        })),
      };
      const library = {
        type: "library",
        name: "rustls",
        properties: [
          { name: "cdx:crypto:tls:defaultKeyExchange", value: "hybrid-pq" },
        ],
      };
      applyEffectiveKeyExchange({ components: [component, library] });
      return Object.fromEntries(
        component.properties
          .filter((p) => p.name.startsWith("cdx:crypto:tls:effective"))
          .map((p) => [p.name.split(":").pop(), p.value]),
      );
    };
    // The hybrid groups are TLS 1.3 only, whether listed or a default
    for (const version of ["1.2", "tls1.0", "ssl3.0"]) {
      const facts = effective({
        configuredHybridPq: "true",
        maxVersion: version,
      });
      assert.strictEqual(facts.effectiveKeyExchange, "classical", version);
      assert.strictEqual(facts.effectiveSource, "configured");
      assert.strictEqual(facts.effectiveConflict, "true");
      assert.strictEqual(
        effective({ maxVersion: version }).effectiveKeyExchange,
        "classical",
      );
    }
    assert.strictEqual(
      effective({ configuredHybridPq: "true", maxVersion: "1.3" })
        .effectiveKeyExchange,
      "hybrid-pq",
    );
    assert.strictEqual(effective({}).effectiveSource, "default");
  });

  const prop = (holder, name) =>
    holder.properties?.find((p) => p.name === name)?.value;
  const protocol = (properties) => ({
    type: "cryptographic-asset",
    name: "nginx.conf",
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: { type: "tls" },
    },
    properties,
  });

  it("configured classical beats a hybrid default, as a conflict", () => {
    const bom = {
      components: [
        {
          name: "openssl",
          version: "3.5.0",
          properties: [
            {
              name: "cdx:crypto:tls:defaultKeyExchange",
              value: "hybrid-pq",
            },
          ],
        },
        protocol([
          {
            name: "cdx:crypto:tls:configuredHybridPq",
            value: "false",
          },
        ]),
      ],
    };
    applyEffectiveKeyExchange(bom);
    const server = bom.components[1];
    assert.equal(
      prop(server, "cdx:crypto:tls:effectiveKeyExchange"),
      "classical",
    );
    assert.equal(prop(server, "cdx:crypto:tls:effectiveSource"), "configured");
    assert.equal(prop(server, "cdx:crypto:tls:effectiveConflict"), "true");
  });

  it("falls back to the single default, and says nothing between two defaults", () => {
    const bom = {
      components: [
        {
          name: "openssl",
          version: "3.5.0",
          properties: [
            {
              name: "cdx:crypto:tls:defaultKeyExchange",
              value: "hybrid-pq",
            },
          ],
        },
        protocol([]),
      ],
    };
    applyEffectiveKeyExchange(bom);
    assert.equal(
      prop(bom.components[1], "cdx:crypto:tls:effectiveSource"),
      "default",
    );
    const ambiguous = {
      components: [
        {
          name: "a",
          properties: [
            {
              name: "cdx:crypto:tls:defaultKeyExchange",
              value: "hybrid-pq",
            },
          ],
        },
        {
          name: "b",
          properties: [
            {
              name: "cdx:crypto:tls:defaultKeyExchange",
              value: "classical",
            },
          ],
        },
        protocol([]),
      ],
    };
    applyEffectiveKeyExchange(ambiguous);
    assert.equal(
      prop(ambiguous.components[2], "cdx:crypto:tls:effectiveKeyExchange"),
      undefined,
    );
  });

  it("observed negotiation decides client services, role-scoped", () => {
    const bom = {
      components: [
        {
          name: "openssl",
          version: "3.5.0",
          properties: [
            {
              name: "cdx:crypto:tls:defaultKeyExchange",
              value: "hybrid-pq",
            },
          ],
        },
        protocol([
          {
            name: "cdx:crypto:tls:configuredHybridPq",
            value: "false",
          },
        ]),
      ],
      services: [
        {
          name: "client",
          properties: [
            { name: "cdx:crypto:tls:pqOutcome", value: "negotiated" },
            {
              name: "cdx:crypto:tls:negotiatedGroup",
              value: "X25519MLKEM768",
            },
          ],
        },
      ],
    };
    applyEffectiveKeyExchange(bom);
    // The client's observed hybrid does not override the server's
    // configured classical list: different roles, different connections.
    assert.equal(
      prop(bom.components[1], "cdx:crypto:tls:effectiveKeyExchange"),
      "classical",
    );
    assert.equal(
      prop(bom.services[0], "cdx:crypto:tls:effectiveKeyExchange"),
      "hybrid-pq",
    );
    assert.equal(
      prop(bom.services[0], "cdx:crypto:tls:effectiveSource"),
      "observed",
    );
    assert.equal(
      prop(bom.services[0], "cdx:crypto:tls:effectiveConflict"),
      undefined,
    );
  });
});

describe("applyEffectiveKeyExchange() for SSH (#5007, #5009)", () => {
  const prop = (holder, name) =>
    holder.properties?.find((p) => p.name === name)?.value;
  const sshProtocol = (properties) => ({
    type: "cryptographic-asset",
    name: "sshd_config",
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: { type: "ssh" },
    },
    properties,
  });
  const server = (version) => {
    const bom = {
      components: [
        {
          name: "openssh-server",
          version,
          purl: `pkg:deb/ubuntu/openssh-server@1%3A${version}`,
          properties: [],
        },
      ],
    };
    applySshKeyExchangeDefaults(bom);
    return bom.components[0];
  };

  it("resolves +, ^ and - lists against the default row", () => {
    const append = sshProtocol([
      {
        name: "cdx:crypto:ssh:kexAlgorithms",
        value: "diffie-hellman-group14-sha256",
      },
      { name: "cdx:crypto:ssh:kexAlgorithmsMode", value: "append" },
    ]);
    const removeOne = sshProtocol([
      { name: "cdx:crypto:ssh:kexAlgorithmsMode", value: "remove" },
      {
        name: "cdx:crypto:ssh:kexAlgorithmsRemoved",
        value: "mlkem768x25519-sha256",
      },
    ]);
    const removeAll = sshProtocol([
      { name: "cdx:crypto:ssh:kexAlgorithmsMode", value: "remove" },
      {
        name: "cdx:crypto:ssh:kexAlgorithmsRemoved",
        value: "sntrup761x25519-sha512*,mlkem768x25519-sha256",
      },
    ]);
    const bom = {
      components: [server("10.0p2"), append, removeOne, removeAll],
    };
    applyEffectiveKeyExchange(bom);
    // Appending a classical group keeps the hybrid default offered.
    assert.equal(
      prop(append, "cdx:crypto:ssh:effectiveKeyExchange"),
      "hybrid-pq",
    );
    assert.equal(prop(append, "cdx:crypto:ssh:effectiveSource"), "configured");
    // OpenSSH 10 still offers sntrup761 after mlkem768 is removed.
    assert.equal(
      prop(removeOne, "cdx:crypto:ssh:effectiveKeyExchange"),
      "hybrid-pq",
    );
    assert.equal(
      prop(removeAll, "cdx:crypto:ssh:effectiveKeyExchange"),
      "classical",
    );
    assert.equal(prop(removeAll, "cdx:crypto:ssh:effectiveConflict"), "true");
  });

  it("leaves a modifier list unresolved without a default row", () => {
    const removeAll = sshProtocol([
      { name: "cdx:crypto:ssh:kexAlgorithmsMode", value: "remove" },
      {
        name: "cdx:crypto:ssh:kexAlgorithmsRemoved",
        value: "sntrup761x25519-sha512@openssh.com",
      },
    ]);
    const bom = { components: [removeAll] };
    applyEffectiveKeyExchange(bom);
    assert.equal(
      prop(removeAll, "cdx:crypto:ssh:effectiveKeyExchange"),
      undefined,
    );
    assert.match(
      prop(removeAll, "cdx:crypto:ssh:defaultUnknown") || "",
      /modifies the built-in default/,
      "the unknown default says why it is unknown",
    );
  });

  // #5083 done-when: an sshd_config with no implementation in the BOM says
  // so, and the unknown default is never written as a value.
  it("names the unknown default of a lone configuration without a list", () => {
    const bare = sshProtocol([]);
    const bom = { components: [bare] };
    applyEffectiveKeyExchange(bom);
    applyEffectiveKeyExchange(bom);
    assert.equal(
      prop(bare, "cdx:crypto:ssh:effectiveKeyExchange"),
      undefined,
      "no effective value exists to write",
    );
    assert.match(
      prop(bare, "cdx:crypto:ssh:defaultUnknown") || "",
      /states no KexAlgorithms/,
    );
    assert.equal(
      bare.properties.filter((p) => p.name === "cdx:crypto:ssh:defaultUnknown")
        .length,
      1,
      "a second run replaces the fact",
    );
  });

  it("writes SSH facts, never the TLS effective facts", () => {
    const configured = sshProtocol([
      {
        name: "cdx:crypto:ssh:kexAlgorithms",
        value: "curve25519-sha256",
      },
    ]);
    const unset = sshProtocol([]);
    const bom = { components: [server("9.6"), configured, unset] };
    applyEffectiveKeyExchange(bom);
    applyEffectiveKeyExchange(bom);
    assert.equal(
      prop(configured, "cdx:crypto:ssh:effectiveKeyExchange"),
      "classical",
    );
    assert.equal(prop(configured, "cdx:crypto:ssh:effectiveConflict"), "true");
    assert.equal(prop(unset, "cdx:crypto:ssh:effectiveSource"), "default");
    assert.equal(
      prop(unset, "cdx:crypto:ssh:effectiveKeyExchange"),
      "hybrid-pq",
    );
    for (const component of [configured, unset]) {
      assert.ok(
        !component.properties.some((p) =>
          p.name.startsWith("cdx:crypto:tls:effective"),
        ),
      );
      assert.equal(
        component.properties.filter(
          (p) => p.name === "cdx:crypto:ssh:effectiveSource",
        ).length,
        1,
        "a second run replaces the facts",
      );
    }
  });
});

describe("SSH defaults table shape and packaging (#5083)", () => {
  const table = JSON.parse(
    readFileSync(
      join(dirNameStr, "data", "ssh-key-exchange-defaults.json"),
      "utf-8",
    ),
  );

  it("keeps the OpenSSH rows' ecosystems equal to the OS package types", () => {
    for (const row of table.libraries) {
      if (row.implementation === "openssh") {
        assert.deepEqual(
          [...row.ecosystems].sort(),
          [...OS_PACKAGE_PURL_TYPES].sort(),
          `${row.id} covers exactly the operating-system package types`,
        );
      } else {
        const os = [...OS_PACKAGE_PURL_TYPES];
        const ecosystems = {
          "x/crypto": ["golang"],
          paramiko: ["pypi"],
          asyncssh: ["pypi"],
          jsch: ["maven"],
          "mina-sshd": ["maven"],
          libssh: [...os, "generic"],
          dropbear: os,
          russh: ["cargo"],
          ssh2: ["npm"],
        };
        assert.deepEqual(row.ecosystems, ecosystems[row.implementation]);
      }
    }
  });

  it("matches the client and sub-package names of rpm and Alpine", () => {
    for (const purl of [
      "pkg:rpm/fedora/openssh-clients@9.6p1-1.fc40",
      "pkg:rpm/redhat/openssh-server@9.6p1-1.el10",
      "pkg:apk/alpine/openssh-client-default@9.6_p1-r0",
      "pkg:apk/alpine/openssh-client-common@9.6_p1-r0",
      "pkg:apk/alpine/openssh-server-common@9.6_p1-r0",
      "pkg:apk/alpine/openssh-server-pam@9.6_p1-r0",
    ]) {
      const name = purl.split("/")[2].split("@")[0];
      assert.equal(
        matchSshDefault({ name, purl })?.id,
        "openssh@>=9.0,<9.9",
        `${purl} gets the OpenSSH 9.6 row`,
      );
    }
  });

  it("gives 8.9 its own row that still lists the hybrid it offers", () => {
    const row = matchSshDefault({
      name: "openssh-server",
      purl: "pkg:deb/ubuntu/openssh-server@1%3A8.9p1-3",
    });
    assert.equal(row.id, "openssh@>=8.9,<9.0");
    assert.equal(row.class, "classical");
    assert.deepEqual(row.defaultHybridKex, [
      "sntrup761x25519-sha512@openssh.com",
    ]);
  });

  it("does not give the Debian source package the facts", () => {
    const bom = {
      components: [
        {
          name: "openssh",
          version: "1:8.9p1-3",
          purl: "pkg:deb/ubuntu/openssh@1%3A8.9p1-3?arch=source",
          properties: [],
        },
        {
          name: "openssh-server",
          version: "1:8.9p1-3",
          purl: "pkg:deb/ubuntu/openssh-server@1%3A8.9p1-3?arch=amd64",
          properties: [],
        },
      ],
    };
    applySshKeyExchangeDefaults(bom);
    assert.equal(bom.components[0].properties.length, 0);
    assert.ok(bom.components[1].properties.length > 0);
  });
});

describe("SSH effective default sources (#5083)", () => {
  const prop = (holder, name) =>
    holder.properties?.find((p) => p.name === name)?.value;
  const sshProtocol = (properties = []) => ({
    type: "cryptographic-asset",
    name: "sshd_config",
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: { type: "ssh" },
    },
    properties,
  });
  const pkg = (name, purl) => ({ name, purl, properties: [] });

  it("never takes an sshd default from golang.org/x/crypto", () => {
    for (const version of ["v0.31.0", "v0.40.0"]) {
      const bare = sshProtocol();
      const bom = {
        components: [
          pkg("crypto", `pkg:golang/golang.org/x/crypto@${version}`),
          bare,
        ],
      };
      applySshKeyExchangeDefaults(bom);
      applyEffectiveKeyExchange(bom);
      assert.equal(
        prop(bare, "cdx:crypto:ssh:effectiveKeyExchange"),
        undefined,
        `x/crypto ${version} gives the sshd_config no value`,
      );
      assert.match(
        prop(bare, "cdx:crypto:ssh:defaultUnknown") || "",
        /no component in this BOM names the OpenSSH implementation/,
      );
    }
  });

  it("says the choice is ambiguous when OpenSSH defaults differ", () => {
    const bare = sshProtocol();
    const modifies = sshProtocol([
      {
        name: "cdx:crypto:ssh:kexAlgorithms",
        value: "diffie-hellman-group14-sha256",
      },
      { name: "cdx:crypto:ssh:kexAlgorithmsMode", value: "append" },
    ]);
    const bom = {
      components: [
        pkg("openssh-server", "pkg:deb/debian/openssh-server@1%3A8.4p1-5"),
        pkg("openssh-client", "pkg:deb/debian/openssh-client@1%3A9.6p1-1"),
        bare,
        modifies,
      ],
    };
    applySshKeyExchangeDefaults(bom);
    applyEffectiveKeyExchange(bom);
    for (const holder of [bare, modifies]) {
      assert.equal(
        prop(holder, "cdx:crypto:ssh:effectiveKeyExchange"),
        undefined,
      );
      assert.match(
        prop(holder, "cdx:crypto:ssh:defaultUnknown") || "",
        /several OpenSSH implementations .* ambiguous/,
      );
      assert.doesNotMatch(
        prop(holder, "cdx:crypto:ssh:defaultUnknown") || "",
        /no component in this BOM names/,
      );
    }
  });

  it("uses a single OpenSSH default even with a library row beside it", () => {
    const bare = sshProtocol();
    const bom = {
      components: [
        pkg("openssh-server", "pkg:deb/debian/openssh-server@1%3A9.6p1-1"),
        pkg("crypto", "pkg:golang/golang.org/x/crypto@v0.31.0"),
        bare,
      ],
    };
    applySshKeyExchangeDefaults(bom);
    applyEffectiveKeyExchange(bom);
    assert.equal(
      prop(bare, "cdx:crypto:ssh:effectiveKeyExchange"),
      "hybrid-pq",
    );
  });

  it("reads the default of an OpenSSH subject component", () => {
    const bare = sshProtocol();
    const bom = {
      metadata: {
        component: pkg(
          "openssh-portable",
          "pkg:github/openssh/openssh-portable@V_9_6_P1",
        ),
      },
      components: [bare],
    };
    bom.metadata.component.version = "9.6p1";
    applySshKeyExchangeDefaults(bom);
    applyEffectiveKeyExchange(bom);
    assert.equal(
      prop(bare, "cdx:crypto:ssh:effectiveKeyExchange"),
      "hybrid-pq",
    );
  });

  it("resolves -curve25519-sha256 on 8.9 against the hybrid it still offers", () => {
    const removes = sshProtocol([
      { name: "cdx:crypto:ssh:kexAlgorithmsMode", value: "remove" },
      {
        name: "cdx:crypto:ssh:kexAlgorithmsRemoved",
        value: "curve25519-sha256,curve25519-sha256@libssh.org",
      },
    ]);
    const bom = {
      components: [
        pkg("openssh-server", "pkg:deb/ubuntu/openssh-server@1%3A8.9p1-3"),
        removes,
      ],
    };
    applySshKeyExchangeDefaults(bom);
    applyEffectiveKeyExchange(bom);
    assert.equal(
      prop(removes, "cdx:crypto:ssh:effectiveKeyExchange"),
      "hybrid-pq",
    );
  });

  it("does not state the upstream default for an rpm package", () => {
    const bare = sshProtocol();
    const configured = sshProtocol([
      { name: "cdx:crypto:ssh:kexAlgorithms", value: "curve25519-sha256" },
    ]);
    const server = pkg(
      "openssh-server",
      "pkg:rpm/redhat/openssh-server@8.7p1-38.el9",
    );
    const bom = { components: [server, bare, configured] };
    applySshKeyExchangeDefaults(bom);
    applyEffectiveKeyExchange(bom);
    assert.equal(
      prop(server, "cdx:crypto:ssh:cryptoPolicyMayOverride"),
      "true",
    );
    assert.equal(prop(bare, "cdx:crypto:ssh:effectiveKeyExchange"), undefined);
    assert.match(
      prop(bare, "cdx:crypto:ssh:defaultUnknown") || "",
      /crypto-policies.*may replace the upstream default/,
    );
    assert.equal(
      prop(configured, "cdx:crypto:ssh:effectiveKeyExchange"),
      "classical",
      "a configured list is still the configured list",
    );
    const deb = pkg(
      "openssh-server",
      "pkg:deb/debian/openssh-server@1%3A9.6p1-1",
    );
    applySshKeyExchangeDefaults({ components: [deb] });
    assert.equal(
      prop(deb, "cdx:crypto:ssh:cryptoPolicyMayOverride"),
      undefined,
    );
  });
});

// The rows of the other implementations (#5054). Each expectation is the first
// entry of the default list in the tagged source the row cites.
describe("SSH defaults of other implementations (#5054)", () => {
  const match = (purl) =>
    matchSshDefault({ name: purl.split("/").pop().split("@")[0], purl });
  const kexOf = (purl) => match(purl)?.defaultKex;
  const bands = [
    // [purl without version, [version, default, needs a provider]...]
    [
      "pkg:pypi/paramiko",
      ["2.4.3", undefined],
      ["2.5.0", "curve25519-sha256@libssh.org"],
      ["3.5.1", "curve25519-sha256@libssh.org"],
      ["5.0.1", "curve25519-sha256@libssh.org"],
      ["5.1.0", "mlkem768x25519-sha256", true],
    ],
    [
      "pkg:pypi/asyncssh",
      ["2.6.0", undefined],
      ["2.11.1", "curve25519-sha256"],
      ["2.12.0", "sntrup761x25519-sha512@openssh.com", true],
      ["2.17.0", "sntrup761x25519-sha512@openssh.com", true],
      ["2.18.0", "mlkem768x25519-sha256", true],
      ["2.24.0", "mlkem768x25519-sha256", true],
      ["2.25.0", "mlkem768x25519-sha256", true],
    ],
    [
      "pkg:maven/com.github.mwiede/jsch",
      ["0.1.60", undefined],
      ["0.2.24", "curve25519-sha256"],
      ["0.2.25", "mlkem768x25519-sha256", true],
      ["2.28.10", "mlkem768x25519-sha256", true],
    ],
    [
      "pkg:maven/org.apache.sshd/sshd-core",
      ["2.7.0", undefined],
      ["2.8.0", "curve25519-sha256"],
      ["2.12.1", "curve25519-sha256"],
      ["2.13.0", "sntrup761x25519-sha512", true],
      ["3.0.0-M8", "sntrup761x25519-sha512", true],
    ],
    [
      "pkg:generic/libssh",
      ["0.8.9", undefined],
      ["0.9.0", "curve25519-sha256"],
      ["0.11.4", "curve25519-sha256"],
      ["0.12.0", "mlkem768x25519-sha256"],
      ["0.12.2", "mlkem768x25519-sha256"],
    ],
    [
      "pkg:deb/debian/libssh-4",
      ["0.10.6-0%2Bdeb12u1", "curve25519-sha256"],
      ["1%3A0.12.0-1", "mlkem768x25519-sha256"],
    ],
    [
      "pkg:apk/alpine/libssh",
      ["0.11.3-r0", "curve25519-sha256"],
      ["0.12.2-r0", "mlkem768x25519-sha256"],
    ],
    [
      "pkg:deb/debian/dropbear",
      ["2016.74-5", undefined],
      ["2022.83-1%2Bdeb12u3", "curve25519-sha256"],
      ["2024.86-2", "curve25519-sha256"],
      ["2025.87-1", "sntrup761x25519-sha512"],
      ["2025.88-2", "sntrup761x25519-sha512"],
    ],
    [
      "pkg:apk/alpine/dropbear",
      ["2024.86-r0", "curve25519-sha256"],
      ["2025.88-r0", "sntrup761x25519-sha512"],
    ],
    [
      "pkg:cargo/russh",
      ["0.44.0", undefined],
      ["0.54.5", "curve25519-sha256"],
      ["0.54.6", "mlkem768x25519-sha256"],
      ["0.67.1", "mlkem768x25519-sha256"],
    ],
    [
      "pkg:npm/ssh2",
      ["0.8.9", undefined],
      ["1.17.0", "curve25519-sha256@libssh.org"],
      ["2.0.0", "mlkem768x25519-sha256", true],
    ],
  ];

  it("gives the default on each side of every band edge", () => {
    for (const [base, ...versions] of bands) {
      for (const [version, kex, requires] of versions) {
        const entry = match(`${base}@${version}`);
        assert.equal(entry?.defaultKex, kex, `${base}@${version}`);
        assert.equal(
          Boolean(entry?.requires),
          Boolean(requires),
          `${base}@${version} requires`,
        );
      }
    }
    assert.equal(
      kexOf("pkg:deb/ubuntu/dropbear-bin@2025.89-1"),
      "sntrup761x25519-sha512",
    );
  });

  it("matches the distribution packages and upstream builds", () => {
    const expected = [
      [
        "pkg:deb/debian/python3-paramiko@3.5.1-3",
        "curve25519-sha256@libssh.org",
      ],
      [
        "pkg:deb/ubuntu/python3-paramiko@4.0.0-1ubuntu2",
        "curve25519-sha256@libssh.org",
      ],
      [
        "pkg:rpm/fedora/python3-paramiko@5.1.0-1.fc45",
        "mlkem768x25519-sha256",
        true,
      ],
      [
        "pkg:rpm/opensuse/python313-paramiko@3.5.1-2",
        "curve25519-sha256@libssh.org",
      ],
      [
        "pkg:rpm/redhat/python3.12-paramiko@3.4.0-1.el9",
        "curve25519-sha256@libssh.org",
      ],
      ["pkg:apk/alpine/py3-paramiko@3.5.1-r0", "curve25519-sha256@libssh.org"],
      ["pkg:alpm/arch/python-paramiko@5.1.0-1", "mlkem768x25519-sha256", true],
      [
        "pkg:deb/debian/python3-asyncssh@2.24.0-2",
        "mlkem768x25519-sha256",
        true,
      ],
      ["pkg:apk/alpine/py3-asyncssh@2.11.1-r0", "curve25519-sha256"],
      [
        "pkg:deb/debian/libmina-sshd-java@2.13.2-2",
        "sntrup761x25519-sha512",
        true,
      ],
      ["pkg:deb/debian/libjsch-java@0.2.19-1", "curve25519-sha256"],
      ["pkg:deb/debian/librust-russh-dev@0.57.1-2", "mlkem768x25519-sha256"],
      ["pkg:rpm/opensuse/libssh4@0.11.3-1", "curve25519-sha256"],
      ["pkg:generic/dropbear@2025.88", "sntrup761x25519-sha512"],
      ["pkg:generic/dropbear@2024.86", "curve25519-sha256"],
      ["pkg:github/mkj/dropbear@DROPBEAR_2025.87", "sntrup761x25519-sha512"],
      ["pkg:github/mkj/dropbear@2022.83", "curve25519-sha256"],
    ];
    for (const [purl, kex, requires] of expected) {
      const entry = match(purl);
      assert.equal(entry?.defaultKex, kex, purl);
      assert.equal(Boolean(entry?.requires), Boolean(requires), purl);
    }
    for (const purl of [
      // com.jcraft's JSch, as Debian shipped it up to 0.1.55.
      "pkg:deb/debian/libjsch-java@0.1.55-1",
      "pkg:deb/debian/libssh-config@0.11.5-1",
      "pkg:rpm/fedora/libssh-config@0.12.2-1",
      "pkg:deb/debian/libssh2-1@1.11.1-1",
      "pkg:deb/debian/dropbear-initramfs@2025.89-1",
      "pkg:deb/debian/dropbear-run@2022.83-1",
      "pkg:deb/debian/python-paramiko-doc@3.5.1-3",
      "pkg:apk/alpine/py3-paramiko-pyc@3.5.1-r0",
      "pkg:deb/debian/python2-paramiko@2.0.0-1",
      "pkg:rpm/fedora/libmina-sshd-java@2.13.2",
      "pkg:pypi/python3-paramiko@3.5.1",
      "pkg:generic/someone/dropbear@2025.88",
      "pkg:github/someone/dropbear@2025.88",
    ]) {
      assert.equal(match(purl), undefined, purl);
    }
  });

  it("claims nothing for a pre-release of a band edge", () => {
    for (const purl of [
      "pkg:pypi/paramiko@5.1.0rc1",
      "pkg:pypi/asyncssh@2.18.0b1",
      "pkg:npm/ssh2@2.0.0-beta.1",
      "pkg:cargo/russh@0.54.6-rc.1",
      "pkg:generic/libssh@0.12.0~rc1",
      "pkg:maven/org.apache.sshd/sshd-core@2.13.0-M1",
      "pkg:deb/debian/libssh-4@0.12.0%7Erc1-1",
    ]) {
      assert.equal(match(purl.replace("%7E", "~")), undefined, purl);
    }
    // A pre-release between edges is not the release of either one.
    assert.equal(
      kexOf("pkg:cargo/russh@0.63.0-beta.1"),
      "mlkem768x25519-sha256",
    );
    assert.equal(
      kexOf("pkg:pypi/paramiko@5.1.0.post1"),
      "mlkem768x25519-sha256",
    );
  });

  it("matches no other package of a similar name", () => {
    for (const purl of [
      "pkg:maven/com.jcraft/jsch@0.1.55",
      "pkg:maven/com.example/sshd-core@2.15.0",
      "pkg:pypi/ssh2-python@1.0.0",
      "pkg:pypi/libssh@0.12.0",
      "pkg:npm/ssh2-sftp-client@11.0.0",
      "pkg:npm/%40types/ssh2@1.15.0",
      "pkg:npm/paramiko@3.5.1",
      "pkg:deb/debian/libssh2-1@1.11.1-1",
      "pkg:deb/debian/libssh2@1.11.1-1",
      "pkg:apk/alpine/libssh2@1.11.1-r0",
      "pkg:cargo/thrussh@0.35.0",
      "pkg:golang/github.com/example/russh@v0.60.0",
    ]) {
      assert.equal(match(purl), undefined, purl);
    }
    assert.equal(
      matchSshDefault({ name: "paramiko", version: "3.5.1" }),
      undefined,
    );
  });

  const enrich = (purl) => {
    const component = { name: purl.split("/").pop().split("@")[0], purl };
    applySshKeyExchangeDefaults({ components: [component] });
    applySshKeyExchangeDefaults({ components: [component] });
    return Object.fromEntries(
      (component.properties || []).map(({ name, value }) => [
        name.replace("cdx:crypto:ssh:", ""),
        value,
      ]),
    );
  };

  it("claims no default when the hybrid needs a run-time provider", () => {
    for (const purl of [
      "pkg:pypi/paramiko@5.1.0",
      "pkg:pypi/asyncssh@2.25.0",
      "pkg:maven/com.github.mwiede/jsch@2.28.0",
      "pkg:maven/org.apache.sshd/sshd-core@2.15.0",
      "pkg:npm/ssh2@2.0.0",
    ]) {
      const facts = enrich(purl);
      assert.deepEqual(
        Object.keys(facts).sort(),
        ["defaultRequires", "defaultSource"],
        purl,
      );
    }
  });

  it("names the hybrid version and its requirement on a classical default", () => {
    const facts = enrich("pkg:npm/ssh2@1.17.0");
    assert.equal(facts.defaultHybridPq, "false");
    assert.equal(facts.hybridPqFrom, "2.0.0");
    assert.equal(facts.hybridPqRequires, "Node.js 24.7.0 or later");
    assert.equal(
      facts.hybridPqSourceUrl,
      "https://github.com/mscdex/ssh2/blob/v2.0.0/lib/protocol/constants.js",
    );
    const russh = enrich("pkg:cargo/russh@0.50.0");
    assert.equal(russh.hybridPqFrom, "0.54.6");
    assert.equal(russh.hybridPqRequires, undefined);
    assert.equal(
      enrich("pkg:rpm/fedora/libssh@0.11.3-1.fc42").cryptoPolicyMayOverride,
      "true",
    );
    assert.equal(
      enrich("pkg:deb/debian/libssh-4@0.11.2-1").cryptoPolicyMayOverride,
      undefined,
    );
  });

  it("matches no row for a package named like an Object.prototype member", () => {
    for (const name of ["constructor", "__proto__", "toString"]) {
      for (const type of ["npm", "nuget", "deb"]) {
        assert.equal(
          matchSshDefault({
            name,
            version: "1.0.0",
            purl: `pkg:${type}/${name}@1.0.0`,
          }),
          undefined,
        );
      }
    }
  });

  it("keeps every row cited and in one piece", () => {
    const { libraries } = JSON.parse(
      readFileSync(
        join(dirNameStr, "data", "ssh-key-exchange-defaults.json"),
        "utf-8",
      ),
    );
    const ids = new Set(libraries.map((row) => row.id));
    for (const row of libraries) {
      assert.ok(row.source.startsWith("https://"), row.id);
      assert.ok(ids.has(row.hybridPqFromSource), row.id);
      assert.equal(
        row.class === "hybrid-pq",
        /mlkem|sntrup/.test(row.defaultKex),
        row.id,
      );
    }
  });
});
