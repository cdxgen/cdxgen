import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import {
  applyTlsKeyExchangeDefaults,
  comparableVersion,
  matchTlsKeyExchangeEntry,
  tlsKeyExchangeProperties,
} from "./tlsKeyExchange.js";

const __dirname = fileURLToPath(new URL(".", import.meta.url));

const emptyContext = { providers: new Set() };
const awsLcRsContext = { providers: new Set(["aws-lc-rs"]) };
const ringContext = { providers: new Set(["ring"]) };

// A component with properties as name/value pairs.
const withProperties = (properties, extra = {}) => ({
  type: "library",
  name: extra.name ?? "component",
  properties: properties.map(([name, value]) => ({ name, value })),
  ...extra,
});

const propertyValue = (component, name) =>
  component.properties?.find((property) => property.name === name)?.value;

const firstSource = (component) =>
  propertyValue(component, "cdx:crypto:tls:defaultSource");

describe("comparableVersion()", () => {
  it("reads the upstream version out of distro version strings", () => {
    assert.deepEqual(comparableVersion("3.5.1-1+deb13u1"), [3, 5, 1]);
    assert.deepEqual(comparableVersion("3.0.2-0ubuntu1.7"), [3, 0, 2]);
    assert.deepEqual(comparableVersion("1:3.5.8-1.el9_8"), [3, 5, 8]);
    assert.deepEqual(comparableVersion("3.5.9-r0"), [3, 5, 9]);
    assert.deepEqual(comparableVersion("1.8.0_392"), [1, 8, 0, 392]);
    assert.deepEqual(comparableVersion("25.0.5+12"), [25, 0, 5, 12]);
    assert.deepEqual(comparableVersion("go1.24.2"), [1, 24, 2]);
    assert.deepEqual(comparableVersion("131.0.6778.85"), [131, 0, 6778, 85]);
  });

  it("refuses a version it cannot compare", () => {
    assert.equal(comparableVersion("unknown-pre-1.18"), undefined);
    assert.equal(comparableVersion(""), undefined);
    assert.equal(comparableVersion(undefined), undefined);
    assert.equal(comparableVersion("latest"), undefined);
  });
});

describe("data file integrity", () => {
  const data = JSON.parse(
    readFileSync(
      join(__dirname, "..", "..", "data", "tls-key-exchange-defaults.json"),
      "utf-8",
    ),
  );
  const classes = new Set(["hybrid-pq", "pre-standard-hybrid", "classical"]);

  it("gives every entry an id, a class and a source URL", () => {
    for (const [library, definition] of Object.entries(data.libraries)) {
      assert.ok(definition.entries.length, `${library} has entries`);
      for (const entry of definition.entries) {
        assert.ok(entry.id, `${library} entry without id`);
        assert.ok(
          classes.has(entry.class),
          `${entry.id}: unknown class ${entry.class}`,
        );
        assert.match(
          entry.source ?? "",
          /^https?:\/\//,
          `${entry.id}: source is not a URL`,
        );
        assert.ok(
          entry.groups !== undefined,
          `${entry.id}: no groups list (an empty list is allowed)`,
        );
        if (entry.minVersion) {
          assert.ok(
            comparableVersion(entry.minVersion),
            `${entry.id}: minVersion does not parse`,
          );
        }
        if (entry.maxVersion) {
          assert.ok(
            comparableVersion(entry.maxVersion),
            `${entry.id}: maxVersion does not parse`,
          );
        }
      }
    }
  });
});

describe("Go matching", () => {
  const goAt = (properties) =>
    withProperties(properties, { name: "test-project" });

  it("matches every boundary of the default change", () => {
    // 1.22: classical. 1.23: draft hybrid. 1.25: standardized hybrid. 1.26:
    // three hybrid groups.
    for (const [version, source, keyExchange] of [
      ["1.22", "go@<1.23.0", "classical"],
      ["1.23", "go@>=1.23.0,<1.24.0", "pre-standard-hybrid"],
      ["1.24", "go@>=1.24.0,<1.26.0", "hybrid-pq"],
      ["1.25.2", "go@>=1.24.0,<1.26.0", "hybrid-pq"],
      ["1.26.0", "go@>=1.26.0", "hybrid-pq"],
      ["1.27.4", "go@>=1.26.0", "hybrid-pq"],
    ]) {
      const component = goAt([["cdx:go:resolvedToolchain", version]]);
      const entry = matchTlsKeyExchangeEntry(component, emptyContext);
      assert.ok(entry, `go ${version} matches an entry`);
      assert.equal(entry.id, source, `go ${version} entry`);
      assert.equal(entry.class, keyExchange, `go ${version} class`);
    }
  });

  it("prefers the resolved toolchain over the go directive", () => {
    const component = goAt([
      ["cdx:go:goDirective", "1.22"],
      ["cdx:go:resolvedToolchain", "1.26.1"],
    ]);
    assert.equal(
      firstSource(component),
      undefined,
      "nothing matched yet before enrichment",
    );
    const entry = matchTlsKeyExchangeEntry(component, emptyContext);
    assert.equal(entry.id, "go@>=1.26.0");
  });

  it("matches a binary build version", () => {
    const entry = matchTlsKeyExchangeEntry(
      goAt([["cdx:go:buildVersion", "go1.23.4"]]),
      emptyContext,
    );
    assert.equal(entry.id, "go@>=1.23.0,<1.24.0");
    assert.equal(entry.class, "pre-standard-hybrid");
  });

  it("claims nothing for a binary without a comparable version", () => {
    assert.equal(
      matchTlsKeyExchangeEntry(
        goAt([["cdx:go:buildVersion", "unknown-pre-1.18"]]),
        emptyContext,
      ),
      undefined,
    );
  });

  it("turns classical under the tlsmlkem=0 godebug override", () => {
    const entry = matchTlsKeyExchangeEntry(
      goAt([
        ["cdx:go:resolvedToolchain", "1.24.0"],
        ["cdx:go:godebug", "tlsmlkem=0"],
      ]),
      emptyContext,
    );
    assert.equal(entry.id, "go@tlsmlkem-off");
    assert.equal(entry.class, "classical");
    const properties = tlsKeyExchangeProperties(
      goAt([
        ["cdx:go:resolvedToolchain", "1.24.0"],
        ["cdx:go:godebug", "tlsmlkem=0"],
      ]),
      emptyContext,
    );
    assert.equal(
      propertyValue({ properties }, "cdx:crypto:tls:defaultOverride"),
      "godebug:tlsmlkem=0",
    );
    assert.equal(
      propertyValue({ properties }, "cdx:crypto:tls:defaultKeyExchange"),
      "classical",
    );
  });

  it("turns classical under the 1.23 tlskyber=0 override", () => {
    const entry = matchTlsKeyExchangeEntry(
      goAt([
        ["cdx:go:goDirective", "1.23"],
        ["cdx:go:godebug", "tlskyber=0"],
      ]),
      emptyContext,
    );
    assert.equal(entry.id, "go@tlskyber-off");
    assert.equal(entry.class, "classical");
  });

  it("keeps a hybrid default under the tlssecpmlkem=0 override", () => {
    const entry = matchTlsKeyExchangeEntry(
      goAt([
        ["cdx:go:resolvedToolchain", "1.26.1"],
        ["cdx:go:godebug", "tlssecpmlkem=0"],
      ]),
      emptyContext,
    );
    assert.equal(entry.id, "go@tlssecpmlkem-off");
    assert.equal(entry.class, "hybrid-pq");
  });

  it("ignores a godebug override its version does not know", () => {
    // tlsmlkem did not exist before Go 1.24.
    const entry = matchTlsKeyExchangeEntry(
      goAt([
        ["cdx:go:goDirective", "1.23"],
        ["cdx:go:godebug", "tlsmlkem=0"],
      ]),
      emptyContext,
    );
    assert.equal(entry.id, "go@>=1.23.0,<1.24.0");
  });
});

describe("OpenSSL matching", () => {
  it("matches deb, rpm and apk distro version strings", () => {
    for (const [component, expected] of [
      [
        withProperties([], {
          purl: "pkg:deb/debian/libssl3t64@4.1.0-1?arch=amd64&distro=debian-14",
          name: "libssl3t64",
        }),
        "openssl@>=4.0.0",
      ],
      [
        withProperties([], {
          purl: "pkg:deb/debian/libssl3@3.5.1-1+deb13u1?arch=amd64&distro=debian-13",
          name: "libssl3",
        }),
        "openssl@>=3.5.0,<4.0.0",
      ],
      [
        withProperties([], {
          purl: "pkg:rpm/alma/openssl-libs@3.5.8-1.el9_8?arch=x86_64&distro=alma-9.8&epoch=1",
          name: "openssl-libs",
        }),
        "openssl@>=3.5.0,<4.0.0",
      ],
      [
        withProperties([], {
          purl: "pkg:apk/alpine/libssl3@3.5.9-r0?arch=x86_64&distro=3.24.3",
          name: "libssl3",
        }),
        "openssl@>=3.5.0,<4.0.0",
      ],
      [
        withProperties([], {
          purl: "pkg:apk/alpine/libcrypto3@3.0.7-r0?arch=x86_64&distro=3.17.3",
          name: "libcrypto3",
        }),
        "openssl@>=3.0.0,<3.5.0",
      ],
      [
        withProperties([], {
          purl: "pkg:apk/alpine/libssl1.1@1.1.1t-r0?arch=x86_64&distro=3.15.0",
          name: "libssl1.1",
        }),
        "openssl@>=1.1.0,<3.0.0",
      ],
      [
        withProperties([], { version: "3.0.2-0ubuntu1.7", name: "libssl3" }),
        "openssl@>=3.0.0,<3.5.0",
      ],
    ]) {
      const entry = matchTlsKeyExchangeEntry(component, emptyContext);
      assert.ok(entry, `${component.purl ?? component.name} matches`);
      assert.equal(entry.id, expected);
    }
  });

  it("matches a traced crypto library component", () => {
    const entry = matchTlsKeyExchangeEntry(
      withProperties([["cdx:dynamic:cryptoLibrary", "OpenSSL"]], {
        name: "libssl.so.3",
        version: "3.0.13",
      }),
      emptyContext,
    );
    assert.equal(entry.id, "openssl@>=3.0.0,<3.5.0");
    assert.equal(entry.class, "classical");
  });

  it("claims nothing when the version is not comparable", () => {
    assert.equal(
      matchTlsKeyExchangeEntry(
        withProperties([], {
          purl: "pkg:deb/debian/libssl3@UNKNOWN",
          name: "libssl3",
        }),
        emptyContext,
      ),
      undefined,
    );
  });
});

describe("rustls matching", () => {
  const rustls = (version, features) =>
    withProperties(
      features ? [["cdx:cargo:resolvedFeatures", features.join(",")]] : [],
      { purl: `pkg:cargo/rustls@${version}`, name: "rustls" },
    );

  it("claims nothing without provider evidence", () => {
    assert.equal(
      matchTlsKeyExchangeEntry(rustls("0.23.28"), emptyContext),
      undefined,
    );
  });

  it("claims nothing for an unparseable version with a provider", () => {
    assert.equal(
      matchTlsKeyExchangeEntry(rustls("unknown"), {
        providers: new Set(["aws-lc-rs"]),
      }),
      undefined,
    );
  });

  it("prefers post-quantum with aws-lc-rs from 0.23.27", () => {
    for (const version of ["0.23.27", "0.23.46", "0.24.0"]) {
      const entry = matchTlsKeyExchangeEntry(rustls(version), awsLcRsContext);
      assert.equal(entry.id, "rustls@>=0.23.27+aws-lc-rs", version);
      assert.deepEqual(entry.groups, [
        "X25519MLKEM768",
        "x25519",
        "secp256r1",
        "secp384r1",
      ]);
    }
  });

  it("keeps X25519MLKEM768 last before 0.23.27 without the feature", () => {
    const entry = matchTlsKeyExchangeEntry(rustls("0.23.25"), awsLcRsContext);
    assert.equal(entry.id, "rustls@>=0.23.22+aws-lc-rs");
    assert.equal(entry.groups.at(-1), "X25519MLKEM768");
  });

  it("prefers post-quantum before 0.23.27 when the feature was recorded on", () => {
    const entry = matchTlsKeyExchangeEntry(
      rustls("0.23.24", ["std", "prefer-post-quantum"]),
      awsLcRsContext,
    );
    assert.equal(entry.id, "rustls@>=0.23.22,<0.23.27+prefer-post-quantum");
    assert.equal(entry.groups[0], "X25519MLKEM768");
  });

  it("keeps X25519MLKEM768 last from 0.23.27 when the features are recorded off", () => {
    const entry = matchTlsKeyExchangeEntry(
      rustls("0.23.30", ["std", "tls12"]),
      awsLcRsContext,
    );
    assert.equal(entry.id, "rustls@>=0.23.27+aws-lc-rs+no-prefer-post-quantum");
    assert.equal(entry.groups.at(-1), "X25519MLKEM768");
  });

  it("is classical with the ring provider at any version", () => {
    for (const version of ["0.23.20", "0.23.46"]) {
      const entry = matchTlsKeyExchangeEntry(rustls(version), ringContext);
      assert.equal(entry.id, "rustls@ring", version);
      assert.equal(entry.class, "classical");
    }
  });

  it("is classical before 0.23.22", () => {
    const entry = matchTlsKeyExchangeEntry(rustls("0.23.21"), awsLcRsContext);
    assert.equal(entry.id, "rustls@<0.23.22");
    assert.equal(entry.class, "classical");
  });
});

describe("Chromium, Electron and Node.js matching", () => {
  it("matches the Chromium boundaries through OS packages", () => {
    for (const [version, source, keyExchange] of [
      ["120.0.6099.5-1", "chromium@<124.0", "classical"],
      ["124.0.6367.60", "chromium@>=124.0,<131.0", "pre-standard-hybrid"],
      ["130.0.6723.44", "chromium@>=124.0,<131.0", "pre-standard-hybrid"],
      ["131.0.6778.85-1", "chromium@>=131.0", "hybrid-pq"],
    ]) {
      const entry = matchTlsKeyExchangeEntry(
        withProperties([], {
          purl: `pkg:deb/debian/chromium@${version}?arch=amd64`,
          name: "chromium",
        }),
        emptyContext,
      );
      assert.ok(entry, `chromium ${version} matches`);
      assert.equal(entry.id, source, `chromium ${version} entry`);
      assert.equal(entry.class, keyExchange, `chromium ${version} class`);
    }
  });

  it("maps Electron majors through their Chromium", () => {
    for (const [version, source] of [
      ["29.4.6", "electron@<30.0"],
      ["30.1.2", "electron@>=30.0,<34.0"],
      ["33.4.11", "electron@>=30.0,<34.0"],
      ["34.0.0", "electron@>=34.0"],
    ]) {
      const entry = matchTlsKeyExchangeEntry(
        withProperties([], {
          purl: `pkg:npm/electron@${version}`,
          name: "electron",
          version,
        }),
        emptyContext,
      );
      assert.equal(entry.id, source, `electron ${version}`);
    }
  });

  it("matches the Node.js boundaries the release lines carry", () => {
    for (const [version, source, keyExchange] of [
      ["20.20.2", "node@<22.20.0", "classical"],
      ["22.19.0", "node@<22.20.0", "classical"],
      ["22.20.0", "node@>=22.20.0,<23.0.0", "hybrid-pq"],
      ["23.11.0", "node@>=23.0.0,<24.5.0", "classical"],
      ["24.4.1", "node@>=23.0.0,<24.5.0", "classical"],
      ["24.5.0", "node@>=24.5.0,<25.0.0", "hybrid-pq"],
      ["25.9.0", "node@>=25.0.0,<26.0.0", "hybrid-pq"],
      ["26.0.0", "node@>=26.0.0", "hybrid-pq"],
    ]) {
      const entry = matchTlsKeyExchangeEntry(
        withProperties([], { type: "platform", name: "node", version }),
        emptyContext,
      );
      assert.ok(entry, `node ${version} matches`);
      assert.equal(entry.id, source, `node ${version} entry`);
      assert.equal(entry.class, keyExchange, `node ${version} class`);
    }
  });
});

describe("JDK matching", () => {
  it("is classical before the post-quantum backports", () => {
    for (const version of [
      "1.8.0_392",
      "17",
      "21.0.7",
      "24",
      "25.0.4",
      "26.0.1",
    ]) {
      const entry = matchTlsKeyExchangeEntry(
        withProperties([], { type: "platform", name: "java", version }),
        emptyContext,
      );
      assert.equal(entry.id, "jdk@<27.0.0", version);
      assert.equal(entry.class, "classical");
    }
  });

  it("prefers X25519MLKEM768 from JDK 27 and the 25.0.5 backport", () => {
    for (const version of ["25.0.5", "27", "27.0.1+12"]) {
      const entry = matchTlsKeyExchangeEntry(
        withProperties([], { type: "platform", name: "java", version }),
        emptyContext,
      );
      assert.equal(entry.class, "hybrid-pq", version);
    }
  });

  it("matches an OS package carrying the upstream java version", () => {
    const entry = matchTlsKeyExchangeEntry(
      withProperties([["cdx:java:version", "25.0.5"]], {
        purl: "pkg:deb/debian/openjdk-25-jre-headless@25.0.5+12-1",
        name: "openjdk-25-jre-headless",
        version: "25.0.5+12-1",
      }),
      emptyContext,
    );
    assert.equal(entry.class, "hybrid-pq");
  });
});

describe("applyTlsKeyExchangeDefaults()", () => {
  it("adds the properties to the existing component and nothing else", () => {
    const bomJson = {
      components: [
        withProperties([["cdx:go:resolvedToolchain", "1.24.0"]], {
          name: "app",
        }),
        { type: "library", name: "lodash", purl: "pkg:npm/lodash@4.17.21" },
      ],
    };
    applyTlsKeyExchangeDefaults(bomJson);
    assert.equal(bomJson.components.length, 2, "no new components");
    assert.equal(
      propertyValue(bomJson.components[0], "cdx:crypto:tls:defaultKeyExchange"),
      "hybrid-pq",
    );
    assert.equal(
      propertyValue(bomJson.components[0], "cdx:crypto:tls:defaultSource"),
      "go@>=1.24.0,<1.26.0",
    );
    assert.deepEqual(bomJson.components[1].properties, undefined);
  });

  it("is idempotent", () => {
    const component = withProperties([["cdx:go:resolvedToolchain", "1.24.0"]], {
      name: "app",
    });
    const bomJson = { components: [component] };
    applyTlsKeyExchangeDefaults(bomJson);
    const count = component.properties.length;
    applyTlsKeyExchangeDefaults(bomJson);
    assert.equal(component.properties.length, count);
  });

  it("returns a BOM without components unchanged", () => {
    assert.deepEqual(applyTlsKeyExchangeDefaults({}), {});
    assert.deepEqual(applyTlsKeyExchangeDefaults({ components: [] }), {
      components: [],
    });
  });

  it("decides rustls from the provider crates elsewhere in the BOM", () => {
    const bomJson = {
      components: [
        {
          type: "library",
          name: "aws-lc-rs",
          purl: "pkg:cargo/aws-lc-rs@1.13.0",
          properties: [],
        },
        {
          type: "library",
          name: "rustls",
          purl: "pkg:cargo/rustls@0.23.46",
          properties: [],
        },
      ],
    };
    applyTlsKeyExchangeDefaults(bomJson);
    assert.equal(
      propertyValue(bomJson.components[1], "cdx:crypto:tls:defaultKeyExchange"),
      "hybrid-pq",
    );
  });
});
