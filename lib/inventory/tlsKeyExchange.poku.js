import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { collectRootfsHaproxyComponents } from "./infraCryptoConfig.js";
import { opensslGroupListOutcome } from "./opensslGroupNames.js";
import { pqcMigrationGroups } from "./pqcView.js";
import { collectRootfsTlsGroupComponents } from "./tlsGroupConfig.js";
import {
  applyEffectiveKeyExchange,
  applyTlsKeyExchangeDefaults,
  comparableVersion,
  matchTlsKeyExchangeEntry,
  tlsKeyExchangeProperties,
} from "./tlsKeyExchange.js";

const __dirname = fileURLToPath(new URL(".", import.meta.url));

const emptyContext = {};

// A component with properties as name/value pairs.
const withProperties = (properties, extra = {}) => ({
  type: "library",
  name: extra.name ?? "component",
  properties: properties.map(([name, value]) => ({ name, value })),
  ...extra,
});

const propertyValue = (component, name) =>
  component.properties?.find((property) => property.name === name)?.value;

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
    // three hybrid groups. 1.26.12: P-384 and P-521 ahead of X25519 and
    // P-256. 1.27.5: the same backport. 1.28: it ships in the release. The
    // go line matches the toolchain here.
    for (const [version, source, keyExchange] of [
      ["1.22", "go@<1.23.0", "classical"],
      ["1.23", "go@>=1.23.0,<1.24.0", "pre-standard-hybrid"],
      ["1.24", "go@>=1.24.0,<1.26.0", "hybrid-pq"],
      ["1.25.2", "go@>=1.24.0,<1.26.0", "hybrid-pq"],
      ["1.26.0", "go@>=1.26.0,<1.26.12", "hybrid-pq"],
      ["1.27.0", "go@>=1.27.0,<1.27.5", "hybrid-pq"],
      ["1.27.4", "go@>=1.27.0,<1.27.5", "hybrid-pq"],
      ["1.27.5", "go@>=1.27.5", "hybrid-pq"],
      ["1.28.0", "go@>=1.27.5", "hybrid-pq"],
    ]) {
      const component = goAt([
        ["cdx:go:goDirective", version],
        ["cdx:go:resolvedToolchain", version],
      ]);
      const entry = matchTlsKeyExchangeEntry(component, emptyContext);
      assert.ok(entry, `go ${version} matches an entry`);
      assert.equal(entry.id, source, `go ${version} entry`);
      assert.equal(entry.class, keyExchange, `go ${version} class`);
    }
  });

  it("keeps the hybrid off for a go line older than 1.24 under a new toolchain", () => {
    // internal/godebugs: tlsmlkem changed in 1.24 with old value 0, so a
    // main module whose go line is 1.22 runs with tlsmlkem=0.
    const properties = tlsKeyExchangeProperties(
      goAt([
        ["cdx:go:goDirective", "1.22"],
        ["cdx:go:resolvedToolchain", "1.26.1"],
      ]),
      emptyContext,
    );
    assert.equal(
      propertyValue({ properties }, "cdx:crypto:tls:defaultKeyExchange"),
      "classical",
    );
    assert.equal(
      propertyValue({ properties }, "cdx:crypto:tls:defaultSource"),
      "go@tlsmlkem-off",
    );
    assert.equal(
      propertyValue({ properties }, "cdx:crypto:tls:defaultOverride"),
      "go-directive:go1.22",
    );
  });

  it("decides from the go line alone when every newer toolchain agrees", () => {
    const entryOf = (goLine) =>
      matchTlsKeyExchangeEntry(
        goAt([["cdx:go:goDirective", goLine]]),
        emptyContext,
      );
    assert.equal(entryOf("1.24").class, "hybrid-pq");
    assert.equal(entryOf("1.21").class, "classical");
    // go 1.23 means the draft hybrid under Go 1.23 and classical under
    // 1.24 or later: the BOM does not say which toolchain built it.
    assert.equal(entryOf("1.23"), undefined);
  });

  it("moves the group order at the 1.26.12 and 1.27.5 backports, in binaries and source modules", () => {
    // Go 1.26.12, 1.27.5 and 1.28 put P-384 and P-521 ahead of X25519 and
    // P-256 whatever go line the main module declares
    // (https://go.dev/blog/go-256ecc-pqc); the lines before them keep the
    // Go 1.26 order. The binary path names the toolchain through
    // cdx:go:buildVersion, the source path through cdx:go:resolvedToolchain.
    for (const [toolchain, source, fourth] of [
      ["1.26.11", "go@>=1.26.0,<1.26.12", "x25519"],
      ["1.26.12", "go@>=1.26.12,<1.27.0", "secp384r1"],
      ["1.26.15", "go@>=1.26.12,<1.27.0", "secp384r1"],
      ["1.27.4", "go@>=1.27.0,<1.27.5", "x25519"],
      ["1.27.5", "go@>=1.27.5", "secp384r1"],
      ["1.28.0", "go@>=1.27.5", "secp384r1"],
    ]) {
      const binary = matchTlsKeyExchangeEntry(
        goAt([["cdx:go:buildVersion", `go${toolchain}`]]),
        emptyContext,
      );
      assert.ok(binary, `go${toolchain} binary matches an entry`);
      assert.equal(binary.id, source, `go${toolchain} binary entry`);
      // The demoted order puts P-384 right after the hybrids; the old one
      // puts X25519 there.
      assert.deepEqual(binary.groups[3], fourth, `go${toolchain} order`);
      const sourceModule = matchTlsKeyExchangeEntry(
        goAt([
          ["cdx:go:goDirective", "1.26"],
          ["cdx:go:resolvedToolchain", toolchain],
        ]),
        emptyContext,
      );
      assert.ok(sourceModule, `go${toolchain} source module matches`);
      assert.equal(sourceModule.id, source, `go${toolchain} source entry`);
      assert.deepEqual(
        sourceModule.groups[3],
        fourth,
        `go${toolchain} source order`,
      );
    }
  });

  it("keeps the old order under tlsdemote256ecc=0 and records the override", () => {
    for (const component of [
      goAt([
        ["cdx:go:buildVersion", "go1.26.12"],
        ["cdx:go:godebug", "tlsdemote256ecc=0"],
      ]),
      goAt([
        ["cdx:go:goDirective", "1.26"],
        ["cdx:go:resolvedToolchain", "1.27.5"],
        ["cdx:go:godebug", "tlsdemote256ecc=0"],
      ]),
    ]) {
      const properties = tlsKeyExchangeProperties(component, emptyContext);
      assert.equal(
        propertyValue({ properties }, "cdx:crypto:tls:defaultSource"),
        "go@tlsdemote256ecc-off",
      );
      assert.equal(
        propertyValue({ properties }, "cdx:crypto:tls:defaultOverride"),
        "godebug:tlsdemote256ecc=0",
      );
      assert.deepEqual(
        properties
          .find((p) => p.name === "cdx:crypto:tls:defaultGroups")
          .value.split(","),
        [
          "X25519MLKEM768",
          "SecP256r1MLKEM768",
          "SecP384r1MLKEM1024",
          "x25519",
          "secp256r1",
          "secp384r1",
          "secp521r1",
        ],
      );
    }
  });

  it("keeps the old order when tlsdemote256ecc=0 joins tlsmlkem=0 or tlssecpmlkem=0", () => {
    const groupsOf = (godebug) =>
      propertyValue(
        {
          properties: tlsKeyExchangeProperties(
            goAt([
              ["cdx:go:buildVersion", "go1.27.5"],
              ["cdx:go:godebug", godebug],
            ]),
            emptyContext,
          ),
        },
        "cdx:crypto:tls:defaultGroups",
      );
    assert.equal(
      groupsOf("tlsdemote256ecc=0,tlsmlkem=0"),
      "x25519,secp256r1,secp384r1,secp521r1",
    );
    assert.equal(
      groupsOf("tlsmlkem=0"),
      "secp384r1,secp521r1,x25519,secp256r1",
    );
    assert.equal(
      groupsOf("tlsdemote256ecc=0,tlssecpmlkem=0"),
      "X25519MLKEM768,x25519,secp256r1,secp384r1,secp521r1",
    );
    assert.equal(
      groupsOf("tlssecpmlkem=0"),
      "X25519MLKEM768,secp384r1,secp521r1,x25519,secp256r1",
    );
  });

  it("claims nothing for a pre-release toolchain and reads past build experiments", () => {
    assert.equal(comparableVersion("go1.28rc1"), undefined);
    assert.equal(comparableVersion("go1.27beta2"), undefined);
    assert.deepEqual(
      comparableVersion("go1.26.10 X:boringcrypto"),
      [1, 26, 10],
    );
    const properties = tlsKeyExchangeProperties(
      goAt([["cdx:go:buildVersion", "go1.28rc1"]]),
      emptyContext,
    );
    assert.equal(
      propertyValue({ properties }, "cdx:crypto:tls:defaultSource"),
      undefined,
    );
  });

  it("follows the Go 1.27.5 group order unless tlsdemote256ecc=0", () => {
    const entryOf = (properties) =>
      matchTlsKeyExchangeEntry(goAt(properties), emptyContext);
    const reordered = entryOf([["cdx:go:buildVersion", "go1.27.5"]]);
    assert.equal(reordered.id, "go@>=1.27.5");
    assert.deepEqual(reordered.groups.slice(3), [
      "secp384r1",
      "secp521r1",
      "x25519",
      "secp256r1",
    ]);
    assert.equal(
      entryOf([
        ["cdx:go:buildVersion", "go1.27.5"],
        ["cdx:go:godebug", "tlsdemote256ecc=0"],
      ]).id,
      "go@tlsdemote256ecc-off",
    );
    // The go line does not hold the order back: only the setting does.
    assert.equal(
      entryOf([
        ["cdx:go:goDirective", "1.22"],
        ["cdx:go:godebug", "tlsmlkem=1,tlssecpmlkem=1"],
        ["cdx:go:resolvedToolchain", "1.27.5"],
      ]).id,
      "go@>=1.27.5",
    );
    // A go 1.26 module whose toolchain is only bounded below still has a
    // known default: both orders offer the same groups.
    const bounded = entryOf([["cdx:go:goDirective", "1.26"]]);
    assert.equal(bounded.class, "hybrid-pq");
    // The same with the go line spelled as go.mod writes a point release:
    // the lowest toolchain picks the pre-backport row, the newest picks the
    // demoted one, and the group sets still agree.
    const boundedAtPointRelease = entryOf([["cdx:go:goDirective", "1.26.0"]]);
    assert.ok(boundedAtPointRelease, "go 1.26.0 with no resolved toolchain");
    assert.equal(boundedAtPointRelease.class, "hybrid-pq");
    assert.equal(
      boundedAtPointRelease.id,
      "go@>=1.26.0,<1.26.12",
      "the lowest toolchain's entry decides",
    );
  });

  it("follows the godebug default line and explicit settings", () => {
    const entryOf = (properties) =>
      matchTlsKeyExchangeEntry(goAt(properties), emptyContext);
    assert.equal(
      entryOf([
        ["cdx:go:goDirective", "1.21"],
        ["cdx:go:godebug", "default=go1.26"],
        ["cdx:go:resolvedToolchain", "1.27.1"],
      ]).id,
      "go@>=1.27.0,<1.27.5",
    );
    assert.equal(
      entryOf([
        ["cdx:go:goDirective", "1.22"],
        ["cdx:go:godebug", "tlsmlkem=1"],
        ["cdx:go:resolvedToolchain", "1.25.0"],
      ]).id,
      "go@>=1.24.0,<1.26.0",
    );
  });

  it("matches a binary build version", () => {
    const entry = matchTlsKeyExchangeEntry(
      goAt([["cdx:go:buildVersion", "go1.23.4"]]),
      emptyContext,
    );
    assert.equal(entry.id, "go@>=1.23.0,<1.24.0");
    assert.equal(entry.class, "pre-standard-hybrid");
  });

  it("reads a binary's DefaultGODEBUG settings", () => {
    const properties = tlsKeyExchangeProperties(
      goAt([
        ["cdx:go:buildVersion", "go1.27.4"],
        ["cdx:go:godebug", "tlsmlkem=0,tlssecpmlkem=0"],
      ]),
      emptyContext,
    );
    assert.equal(
      propertyValue({ properties }, "cdx:crypto:tls:defaultKeyExchange"),
      "classical",
    );
    assert.equal(
      propertyValue({ properties }, "cdx:crypto:tls:defaultOverride"),
      "godebug:tlsmlkem=0",
    );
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

  it("claims nothing for a dependency module's own go line", () => {
    assert.equal(
      matchTlsKeyExchangeEntry(
        goAt([["cdx:go:moduleGoVersion", "1.25"]]),
        emptyContext,
      ),
      undefined,
    );
  });

  it("turns classical under the tlsmlkem=0 godebug override", () => {
    const properties = tlsKeyExchangeProperties(
      goAt([
        ["cdx:go:goDirective", "1.24"],
        ["cdx:go:resolvedToolchain", "1.24.0"],
        ["cdx:go:godebug", "tlsmlkem=0"],
      ]),
      emptyContext,
    );
    assert.equal(
      propertyValue({ properties }, "cdx:crypto:tls:defaultSource"),
      "go@tlsmlkem-off",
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
        ["cdx:go:goDirective", "1.26"],
        ["cdx:go:resolvedToolchain", "1.26.1"],
        ["cdx:go:godebug", "tlssecpmlkem=0"],
      ]),
      emptyContext,
    );
    assert.equal(entry.id, "go@tlssecpmlkem-off");
    assert.equal(entry.class, "hybrid-pq");
  });

  it("ignores a godebug setting the toolchain does not know", () => {
    // tlsmlkem did not exist before Go 1.24.
    const entry = matchTlsKeyExchangeEntry(
      goAt([
        ["cdx:go:goDirective", "1.23"],
        ["cdx:go:resolvedToolchain", "1.23.5"],
        ["cdx:go:godebug", "tlsmlkem=0"],
      ]),
      emptyContext,
    );
    assert.equal(entry.id, "go@>=1.23.0,<1.24.0");
  });

  it("narrows the groups under tlskex=no256ecc and keeps the class", () => {
    const properties = tlsKeyExchangeProperties(
      goAt([
        ["cdx:go:buildVersion", "go1.27.5"],
        ["cdx:go:godebug", "tlskex=no256ecc"],
      ]),
      emptyContext,
    );
    assert.equal(
      propertyValue({ properties }, "cdx:crypto:tls:defaultKeyExchange"),
      "hybrid-pq",
    );
    assert.deepEqual(
      properties
        .find((p) => p.name === "cdx:crypto:tls:defaultGroups")
        .value.split(","),
      [
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "secp384r1",
        "secp521r1",
      ],
    );
    assert.equal(
      propertyValue({ properties }, "cdx:crypto:tls:defaultOverride"),
      "godebug:tlskex=no256ecc",
    );
    // The hybrids that contain X25519 or P-256 stay, on the restored order
    // too.
    const restored = tlsKeyExchangeProperties(
      goAt([
        ["cdx:go:buildVersion", "go1.26.12"],
        ["cdx:go:godebug", "tlsdemote256ecc=0,tlskex=no256ecc"],
      ]),
      emptyContext,
    );
    assert.deepEqual(
      restored
        .find((p) => p.name === "cdx:crypto:tls:defaultGroups")
        .value.split(","),
      [
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "secp384r1",
        "secp521r1",
      ],
    );
  });

  it("keeps only the hybrid groups under tlskex=pq", () => {
    const properties = tlsKeyExchangeProperties(
      goAt([
        ["cdx:go:goDirective", "1.26"],
        ["cdx:go:resolvedToolchain", "1.28.0"],
        ["cdx:go:godebug", "tlskex=pq"],
      ]),
      emptyContext,
    );
    assert.equal(
      propertyValue({ properties }, "cdx:crypto:tls:defaultKeyExchange"),
      "hybrid-pq",
    );
    assert.deepEqual(
      properties
        .find((p) => p.name === "cdx:crypto:tls:defaultGroups")
        .value.split(","),
      ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"],
    );
    assert.equal(
      propertyValue({ properties }, "cdx:crypto:tls:defaultOverride"),
      "godebug:tlskex=pq",
    );
  });

  it("claims nothing when tlskex=pq leaves no hybrid group", () => {
    // tlsmlkem=0 removes every hybrid, so tlskex=pq allows no key exchange
    // and the program could not run as built: the BOM does not guess.
    assert.equal(
      matchTlsKeyExchangeEntry(
        goAt([
          ["cdx:go:buildVersion", "go1.27.5"],
          ["cdx:go:godebug", "tlsmlkem=0,tlskex=pq"],
        ]),
        emptyContext,
      ),
      undefined,
    );
  });

  it("ignores tlskex on the toolchains that do not have the setting", () => {
    // tlskex and tlsauth shipped with Go 1.26.12, 1.27.5 and 1.28
    // (https://go.dev/doc/godebug); an older toolchain knows no such setting
    // and runs with the full default list.
    const entry = matchTlsKeyExchangeEntry(
      goAt([
        ["cdx:go:goDirective", "1.26"],
        ["cdx:go:resolvedToolchain", "1.26.5"],
        ["cdx:go:godebug", "tlskex=no256ecc"],
      ]),
      emptyContext,
    );
    assert.equal(entry.id, "go@>=1.26.0,<1.26.12");
    assert.deepEqual(entry.groups.length, 7);
  });

  it("claims nothing when only a newer toolchain would honour tlskex", () => {
    // The go line bounds the toolchain from below only, and the lowest and
    // newest candidates disagree about tlskex: the 1.26.5 floor ignores it,
    // a backported toolchain honours it, so the BOM says nothing.
    assert.equal(
      matchTlsKeyExchangeEntry(
        goAt([
          ["cdx:go:goDirective", "1.26.5"],
          ["cdx:go:godebug", "tlskex=no256ecc"],
        ]),
        emptyContext,
      ),
      undefined,
    );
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

  it("matches a generic-purl OpenSSL a binary scan identified (#5010)", () => {
    // blint naming a statically linked OpenSSL 3.0 inside a vendor binary
    // yields a pkg:generic/openssl component; the npm openssl package keeps
    // its npm purl and stays out.
    const entry = matchTlsKeyExchangeEntry(
      withProperties([], {
        purl: "pkg:generic/openssl@3.0.13",
        name: "openssl",
      }),
      emptyContext,
    );
    assert.equal(entry.id, "openssl@>=3.0.0,<3.5.0");
    assert.equal(entry.class, "classical");
    assert.equal(
      matchTlsKeyExchangeEntry(
        withProperties([], {
          purl: "pkg:npm/openssl@3.0.13",
          name: "openssl",
        }),
        emptyContext,
      ),
      undefined,
    );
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
      features ? [["cdx:cargo:resolvedFeatures", features.join(", ")]] : [],
      {
        purl: `pkg:cargo/rustls@${version}`,
        name: "rustls",
        "bom-ref": `pkg:cargo/rustls@${version}`,
      },
    );
  // The dependency graph lists the provider crates under rustls.
  const graphContext = (version, ...providers) => ({
    providerByRef: new Map(
      providers.map((provider) => [`pkg:cargo/${provider}@1.0.0`, provider]),
    ),
    dependsOn: new Map([
      [
        `pkg:cargo/rustls@${version}`,
        providers.map((provider) => `pkg:cargo/${provider}@1.0.0`),
      ],
    ]),
  });

  it("claims nothing without provider evidence", () => {
    assert.equal(
      matchTlsKeyExchangeEntry(rustls("0.23.28"), emptyContext),
      undefined,
    );
    assert.equal(
      matchTlsKeyExchangeEntry(
        rustls("0.23.28", ["std", "tls12"]),
        emptyContext,
      ),
      undefined,
    );
  });

  it("claims nothing when both providers are built in", () => {
    assert.equal(
      matchTlsKeyExchangeEntry(
        rustls("0.23.28"),
        graphContext("0.23.28", "aws-lc-rs", "ring"),
      ),
      undefined,
    );
    assert.equal(
      matchTlsKeyExchangeEntry(
        rustls("0.23.28", ["aws_lc_rs", "ring", "std"]),
        emptyContext,
      ),
      undefined,
    );
  });

  it("claims nothing for an unparseable version with a provider", () => {
    assert.equal(
      matchTlsKeyExchangeEntry(rustls("unknown", ["aws_lc_rs"]), emptyContext),
      undefined,
    );
  });

  it("prefers post-quantum with aws-lc-rs from 0.23.27", () => {
    for (const version of ["0.23.27", "0.23.46", "0.24.0"]) {
      const entry = matchTlsKeyExchangeEntry(
        rustls(version),
        graphContext(version, "aws-lc-rs"),
      );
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
    const entry = matchTlsKeyExchangeEntry(
      rustls("0.23.25"),
      graphContext("0.23.25", "aws-lc-rs"),
    );
    assert.equal(entry.id, "rustls@>=0.23.22+aws-lc-rs");
    assert.equal(entry.groups.at(-1), "X25519MLKEM768");
  });

  it("prefers post-quantum before 0.23.27 when the feature was recorded on", () => {
    const entry = matchTlsKeyExchangeEntry(
      rustls("0.23.24", ["aws_lc_rs", "prefer-post-quantum", "std"]),
      emptyContext,
    );
    assert.equal(entry.id, "rustls@>=0.23.22,<0.23.27+prefer-post-quantum");
    assert.equal(entry.groups[0], "X25519MLKEM768");
  });

  it("keeps X25519MLKEM768 last from 0.23.27 when the features are recorded off", () => {
    const entry = matchTlsKeyExchangeEntry(
      rustls("0.23.30", ["aws-lc-rs", "std", "tls12"]),
      emptyContext,
    );
    assert.equal(entry.id, "rustls@>=0.23.27+aws-lc-rs+no-prefer-post-quantum");
    assert.equal(entry.groups.at(-1), "X25519MLKEM768");
  });

  it("is classical with the ring provider at any version", () => {
    for (const version of ["0.23.20", "0.23.46"]) {
      const entry = matchTlsKeyExchangeEntry(
        rustls(version, ["ring", "std"]),
        emptyContext,
      );
      assert.equal(entry.id, "rustls@ring", version);
      assert.equal(entry.class, "classical");
    }
  });

  it("is classical before 0.23.22", () => {
    const entry = matchTlsKeyExchangeEntry(
      rustls("0.23.21"),
      graphContext("0.23.21", "aws-lc-rs"),
    );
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
  it("reads a library nested in another component", () => {
    const nested = {
      type: "library",
      name: "openssl",
      version: "3.4.0",
      purl: "pkg:generic/openssl@3.4.0",
    };
    const flat = structuredClone(nested);
    applyTlsKeyExchangeDefaults({ components: [flat] });
    applyTlsKeyExchangeDefaults({
      components: [{ type: "application", name: "app", components: [nested] }],
    });
    assert.ok(propertyValue(flat, "cdx:crypto:tls:defaultKeyExchange"));
    assert.deepEqual(nested, flat);
  });

  it("adds the properties to the existing component and nothing else", () => {
    const bomJson = {
      components: [
        withProperties(
          [
            ["cdx:go:goDirective", "1.24"],
            ["cdx:go:resolvedToolchain", "1.24.0"],
          ],
          {
            name: "app",
          },
        ),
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
    const component = withProperties(
      [
        ["cdx:go:goDirective", "1.24"],
        ["cdx:go:resolvedToolchain", "1.24.0"],
      ],
      {
        name: "app",
      },
    );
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

  it("decides rustls from the provider crate the graph lists under it", () => {
    const bomJson = {
      components: [
        {
          type: "library",
          name: "aws-lc-rs",
          purl: "pkg:cargo/aws-lc-rs@1.13.0",
          "bom-ref": "pkg:cargo/aws-lc-rs@1.13.0",
        },
        {
          type: "library",
          name: "ring",
          purl: "pkg:cargo/ring@0.17.14",
          "bom-ref": "pkg:cargo/ring@0.17.14",
        },
        {
          type: "library",
          name: "rustls",
          purl: "pkg:cargo/rustls@0.23.46",
          "bom-ref": "pkg:cargo/rustls@0.23.46",
        },
      ],
      dependencies: [
        {
          ref: "pkg:cargo/rustls@0.23.46",
          dependsOn: ["pkg:cargo/aws-lc-rs@1.13.0"],
        },
      ],
    };
    applyTlsKeyExchangeDefaults(bomJson);
    assert.equal(
      propertyValue(bomJson.components[2], "cdx:crypto:tls:defaultKeyExchange"),
      "hybrid-pq",
      "ring elsewhere in the BOM does not decide this rustls",
    );
  });

  it("enriches the Go main module in metadata.component", () => {
    const bomJson = {
      metadata: {
        component: withProperties(
          [
            ["cdx:go:goDirective", "1.25"],
            ["cdx:go:resolvedToolchain", "1.25.4"],
          ],
          { name: "app" },
        ),
      },
      components: [
        withProperties([["cdx:go:moduleGoVersion", "1.25"]], {
          name: "golang.org/x/net",
        }),
      ],
    };
    applyTlsKeyExchangeDefaults(bomJson);
    assert.equal(
      propertyValue(
        bomJson.metadata.component,
        "cdx:crypto:tls:defaultKeyExchange",
      ),
      "hybrid-pq",
    );
    assert.equal(
      propertyValue(bomJson.components[0], "cdx:crypto:tls:defaultKeyExchange"),
      undefined,
    );
  });
});

describe("migration target: the first hybrid-pq default (#4958)", () => {
  it("names go 1.24 for a go 1.22 module and cites the entry", () => {
    const component = withProperties([
      ["cdx:go:goDirective", "1.22"],
      ["cdx:go:toolchainDirective", "1.22.0"],
    ]);
    const properties = tlsKeyExchangeProperties(component, emptyContext);
    assert.strictEqual(
      properties.find((p) => p.name === "cdx:crypto:tls:defaultKeyExchange")
        .value,
      "classical",
    );
    assert.strictEqual(
      properties.find((p) => p.name === "cdx:crypto:tls:hybridPqFrom").value,
      "1.24.0",
    );
    assert.strictEqual(
      properties.find((p) => p.name === "cdx:crypto:tls:hybridPqSource").value,
      "go@>=1.24.0,<1.26.0",
    );
  });

  it("names 27 for a JDK 26 platform component, past the 25.0.5 backport", () => {
    const component = withProperties([["cdx:java:version", "26.0.1"]], {
      name: "java",
      type: "platform",
      version: "26.0.1",
    });
    const properties = tlsKeyExchangeProperties(component, emptyContext);
    assert.strictEqual(
      properties.find((p) => p.name === "cdx:crypto:tls:hybridPqFrom").value,
      "27.0.0",
    );
    assert.strictEqual(
      properties.find((p) => p.name === "cdx:crypto:tls:hybridPqSource").value,
      "jdk@>=27.0.0",
    );
  });

  it("names 3.5.0 for an OpenSSL 3.0 package", () => {
    const component = withProperties([], {
      name: "libssl3",
      purl: "pkg:deb/debian/libssl3@3.0.13-1",
    });
    const properties = tlsKeyExchangeProperties(component, emptyContext);
    assert.strictEqual(
      properties.find((p) => p.name === "cdx:crypto:tls:hybridPqFrom").value,
      "3.5.0",
    );
    assert.strictEqual(
      properties.find((p) => p.name === "cdx:crypto:tls:hybridPqSource").value,
      "openssl@>=3.5.0,<4.0.0",
    );
  });

  it("says never for a rustls ring build, which has no hybrid at any version", () => {
    const rustls = withProperties([], {
      name: "rustls",
      purl: "pkg:cargo/rustls@0.23.20",
      "bom-ref": "pkg:cargo/rustls@0.23.20",
    });
    const context = {
      providerByRef: new Map([["pkg:cargo/ring@0.17.0", "ring"]]),
      dependsOn: new Map([
        ["pkg:cargo/rustls@0.23.20", ["pkg:cargo/ring@0.17.0"]],
      ]),
    };
    const properties = tlsKeyExchangeProperties(rustls, context);
    assert.strictEqual(
      properties.find((p) => p.name === "cdx:crypto:tls:defaultKeyExchange")
        .value,
      "classical",
    );
    assert.strictEqual(
      properties.find((p) => p.name === "cdx:crypto:tls:hybridPqFrom").value,
      "never",
    );
    assert.strictEqual(
      properties.some((p) => p.name === "cdx:crypto:tls:hybridPqSource"),
      false,
    );
  });

  it("names 1.24.0 for a go binary pinned to tlsmlkem=0, the override being the setting", () => {
    const component = withProperties([
      ["cdx:go:buildVersion", "go1.25.0"],
      ["cdx:go:godebug", "tlsmlkem=0"],
    ]);
    const properties = tlsKeyExchangeProperties(component, emptyContext);
    assert.strictEqual(
      properties.find((p) => p.name === "cdx:crypto:tls:defaultKeyExchange")
        .value,
      "classical",
    );
    assert.strictEqual(
      properties.find((p) => p.name === "cdx:crypto:tls:defaultOverride").value,
      "godebug:tlsmlkem=0",
    );
    assert.strictEqual(
      properties.find((p) => p.name === "cdx:crypto:tls:hybridPqFrom").value,
      "1.24.0",
    );
  });

  it("gives a component already at hybrid-pq no target", () => {
    const component = withProperties([
      ["cdx:go:goDirective", "1.25"],
      ["cdx:go:toolchainDirective", "1.25.0"],
    ]);
    const properties = tlsKeyExchangeProperties(component, emptyContext);
    assert.strictEqual(
      properties.find((p) => p.name === "cdx:crypto:tls:defaultKeyExchange")
        .value,
      "hybrid-pq",
    );
    assert.strictEqual(
      properties.some((p) => p.name === "cdx:crypto:tls:hybridPqFrom"),
      false,
    );
  });
});

describe("more TLS stacks and OS-linked runtimes (#4959)", () => {
  const property = (component, name) =>
    component.properties?.find((p) => p.name === name)?.value;

  const apply = (components) =>
    applyTlsKeyExchangeDefaults({
      components,
      metadata: { component: components[0] },
    }).components;

  it("matches each new stack at its boundary versions", () => {
    const cases = [
      // bctls (Bouncy Castle JSSE): hybrid from 1.87.
      [
        {
          name: "bctls-jdk18on",
          purl: "pkg:maven/org.bouncycastle/bctls-jdk18on@1.86",
        },
        undefined,
      ],
      [
        {
          name: "bctls-jdk18on",
          purl: "pkg:maven/org.bouncycastle/bctls-jdk18on@1.87",
        },
        "hybrid-pq",
      ],
      // NSS: hybrid from 3.118.
      [
        { name: "libnss3", purl: "pkg:deb/debian/libnss3@3.117-1" },
        "classical",
      ],
      [
        { name: "libnss3", purl: "pkg:deb/debian/libnss3@3.118-1" },
        "hybrid-pq",
      ],
      // LibreSSL: hybrid preferred from 4.4.0; 4.3.0 only added support.
      [
        { name: "libressl", purl: "pkg:apk/alpine/libressl@4.3.0" },
        "classical",
      ],
      [
        { name: "libressl", purl: "pkg:apk/alpine/libressl@4.4.0" },
        "hybrid-pq",
      ],
      // Envoy: hybrid from 1.40.
      [{ name: "envoy", purl: "pkg:deb/getenvoy/envoy@1.39.0" }, "classical"],
      [{ name: "envoy", purl: "pkg:deb/getenvoy/envoy@1.40.0" }, "hybrid-pq"],
      // Caddy: hybrid from 2.10.
      [{ name: "caddy", purl: "pkg:deb/caddyserver/caddy@2.9.0" }, "classical"],
      [
        { name: "caddy", purl: "pkg:deb/caddyserver/caddy@2.10.0" },
        "hybrid-pq",
      ],
      // Apple: hybrid from the OS 26 releases.
      [
        { name: "macOS", type: "operating-system", version: "15.5" },
        "classical",
      ],
      [
        { name: "macOS", type: "operating-system", version: "26.1" },
        "hybrid-pq",
      ],
      [{ name: "iOS", type: "operating-system", version: "26.0" }, "hybrid-pq"],
      // HAProxy with AWS-LC: classical at any version, and never a hybrid
      // default. A distribution's haproxy package has no row of its own.
      [
        { name: "haproxy-awslc", purl: "pkg:deb/debian/haproxy-awslc@3.3.0" },
        "classical",
      ],
      [{ name: "haproxy", purl: "pkg:deb/debian/haproxy@3.3.0" }, undefined],
    ];
    for (const [component, expected] of cases) {
      const properties = tlsKeyExchangeProperties(component, emptyContext);
      assert.strictEqual(
        properties?.find((p) => p.name === "cdx:crypto:tls:defaultKeyExchange")
          ?.value,
        expected,
        `${component.name}@${component.version ?? component.purl}`,
      );
    }
  });

  it("gives HAProxy the never target its classical-only default implies", () => {
    const haproxy = {
      name: "haproxy-awslc",
      purl: "pkg:deb/debian/haproxy-awslc@3.3.0",
    };
    const properties = tlsKeyExchangeProperties(haproxy, emptyContext);
    assert.strictEqual(
      property({ properties }, "cdx:crypto:tls:hybridPqFrom"),
      "never",
    );
  });

  it("inherits the OpenSSL row for a Python runtime on the same image", () => {
    const libssl = {
      name: "libssl3",
      purl: "pkg:deb/debian/libssl3@3.0.13-1+deb12u1",
      "bom-ref": "pkg:deb/debian/libssl3@3.0.13-1+deb12u1",
    };
    const python = { name: "python3", type: "platform", version: "3.12.6" };
    const components = apply([libssl, python]);
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:defaultKeyExchange"),
      "classical",
    );
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:defaultSource"),
      "pkg:deb/debian/libssl3@3.0.13-1+deb12u1",
    );
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:defaultInherited"),
      "openssl",
    );
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:hybridPqFrom"),
      "3.5.0",
    );
  });

  it("shows hybrid-pq for the same runtime on an OpenSSL 3.5 image", () => {
    const libssl = {
      name: "libssl3t64",
      purl: "pkg:deb/debian/libssl3t64@3.5.1-1",
      "bom-ref": "pkg:deb/debian/libssl3t64@3.5.1-1",
    };
    const python = { name: "python3", type: "platform", version: "3.13.2" };
    const components = apply([libssl, python]);
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:defaultKeyExchange"),
      "hybrid-pq",
    );
  });

  it("inherits for an interpreter an image builds into /usr/local/bin", () => {
    // The official python images compile Python against the image's libssl
    // and install it unpackaged, so the scan lists it as a file.
    const executable = (name, path) => ({
      name,
      type: "file",
      purl: `pkg:generic/${name}`,
      "bom-ref": `pkg:generic/${name}`,
      properties: [
        { name: "internal:SrcFile", value: path },
        { name: "internal:is_executable", value: "true" },
      ],
    });
    for (const [version, expected] of [
      ["3.0.22-1~deb12u2", "classical"],
      ["3.5.9-1~deb13u1", "hybrid-pq"],
    ]) {
      const libssl = {
        name: "libssl3",
        purl: `pkg:deb/debian/libssl3@${version}`,
        "bom-ref": `pkg:deb/debian/libssl3@${version}`,
      };
      const components = apply([
        libssl,
        executable("python3.12", "/usr/local/bin/python3.12"),
        executable("python3.12-config", "/usr/local/bin/python3.12-config"),
        // An interpreter outside the system directories (uv, pyenv, /opt)
        // may carry its own OpenSSL.
        executable("python3.13", "/opt/python/bin/python3.13"),
      ]);
      assert.strictEqual(
        property(components[1], "cdx:crypto:tls:defaultKeyExchange"),
        expected,
      );
      assert.strictEqual(
        property(components[1], "cdx:crypto:tls:defaultInherited"),
        "openssl",
      );
      assert.strictEqual(
        property(components[2], "cdx:crypto:tls:defaultKeyExchange"),
        undefined,
      );
      assert.strictEqual(
        property(components[3], "cdx:crypto:tls:defaultKeyExchange"),
        undefined,
      );
    }
  });

  it("inherits for the other OS-linked runtimes and services", () => {
    for (const name of ["ruby", "php", "dotnet", "nginx", "curl"]) {
      const libssl = {
        name: "libssl3",
        purl: "pkg:deb/debian/libssl3@3.5.1-1",
        "bom-ref": "pkg:deb/debian/libssl3@3.5.1-1",
      };
      const runtime = { name, type: "platform", version: "1.0.0" };
      const components = apply([libssl, runtime]);
      assert.strictEqual(
        property(components[1], "cdx:crypto:tls:defaultKeyExchange"),
        "hybrid-pq",
        name,
      );
    }
  });

  it("lets a distribution Node.js defer to the system OpenSSL it depends on", () => {
    const libssl = {
      name: "libssl3t64",
      purl: "pkg:deb/debian/libssl3t64@3.5.1-1",
      "bom-ref": "pkg:deb/debian/libssl3t64@3.5.1-1",
    };
    const libnode = {
      name: "libnode115",
      purl: "pkg:deb/debian/libnode115@22.19.0",
      "bom-ref": "pkg:deb/debian/libnode115@22.19.0",
    };
    const node = {
      name: "nodejs",
      purl: "pkg:deb/debian/nodejs@22.19.0",
      "bom-ref": "pkg:deb/debian/nodejs@22.19.0",
    };
    const components = applyTlsKeyExchangeDefaults({
      components: [libssl, libnode, node],
      dependencies: [
        { ref: node["bom-ref"], dependsOn: [libnode["bom-ref"]] },
        { ref: libnode["bom-ref"], dependsOn: [libssl["bom-ref"]] },
      ],
    }).components;
    assert.strictEqual(
      property(components[2], "cdx:crypto:tls:defaultKeyExchange"),
      "hybrid-pq",
    );
    assert.strictEqual(
      property(components[2], "cdx:crypto:tls:defaultSource"),
      "pkg:deb/debian/libssl3t64@3.5.1-1",
    );
  });

  it("claims nothing for a distribution Node.js the graph does not link to OpenSSL", () => {
    const libssl = {
      name: "libssl3t64",
      purl: "pkg:deb/debian/libssl3t64@3.5.1-1",
      "bom-ref": "pkg:deb/debian/libssl3t64@3.5.1-1",
    };
    const node = {
      name: "nodejs",
      purl: "pkg:deb/debian/nodejs@22.19.0",
      "bom-ref": "pkg:deb/debian/nodejs@22.19.0",
    };
    const components = apply([libssl, node]);
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:defaultKeyExchange"),
      undefined,
    );
  });

  it("decides a NodeSource build by its bundled OpenSSL, not the system one", () => {
    const libssl = {
      name: "libssl3",
      purl: "pkg:deb/debian/libssl3@3.0.17-1~deb12u2",
      "bom-ref": "pkg:deb/debian/libssl3@3.0.17-1~deb12u2",
    };
    const node = {
      name: "nodejs",
      version: "22.20.0-1nodesource1",
      purl: "pkg:deb/debian/nodejs@22.20.0-1nodesource1",
      "bom-ref": "pkg:deb/debian/nodejs@22.20.0-1nodesource1",
    };
    const components = applyTlsKeyExchangeDefaults({
      components: [libssl, node],
      dependencies: [{ ref: node["bom-ref"], dependsOn: [libssl["bom-ref"]] }],
    }).components;
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:defaultInherited"),
      undefined,
    );
    assert.ok(
      property(components[1], "cdx:crypto:tls:defaultSource")?.startsWith(
        "node@",
      ),
      "the node rows decide a NodeSource build",
    );
  });

  it("names the first hybrid row as the target of an inherited classical default", () => {
    // Debian 12 ships OpenSSL 3.0; the first OpenSSL release with a hybrid
    // default is 3.5.0.
    const libssl = {
      name: "libssl3",
      purl: "pkg:deb/debian/libssl3@3.0.17-1~deb12u2",
      "bom-ref": "pkg:deb/debian/libssl3@3.0.17-1~deb12u2",
    };
    const python = {
      name: "python3",
      purl: "pkg:deb/debian/python3@3.11.2-1%2Bb1",
      "bom-ref": "pkg:deb/debian/python3@3.11.2-1+b1",
    };
    const components = apply([libssl, python]);
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:hybridPqFrom"),
      "3.5.0",
    );
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:hybridPqSource"),
      "openssl@>=3.5.0,<4.0.0",
    );
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:defaultSource"),
      "pkg:deb/debian/libssl3@3.0.17-1~deb12u2",
    );
  });

  it("writes no migration target on a runtime that inherits a hybrid default", () => {
    const libssl = {
      name: "libssl3t64",
      purl: "pkg:deb/debian/libssl3t64@3.5.1-1",
      "bom-ref": "pkg:deb/debian/libssl3t64@3.5.1-1",
    };
    const python = { name: "python3", type: "platform", version: "3.13.2" };
    const components = apply([libssl, python]);
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:hybridPqFrom"),
      undefined,
    );
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:hybridPqSource"),
      undefined,
    );
  });

  it("marks a default inherited from LibreSSL as libressl", () => {
    const libressl = {
      name: "libressl",
      purl: "pkg:apk/alpine/libressl@4.1.0-r0",
      "bom-ref": "pkg:apk/alpine/libressl@4.1.0-r0",
    };
    const python = {
      name: "python3",
      purl: "pkg:apk/alpine/python3@3.12.9-r0",
      "bom-ref": "pkg:apk/alpine/python3@3.12.9-r0",
    };
    const components = apply([libressl, python]);
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:defaultInherited"),
      "libressl",
    );
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:defaultSource"),
      "pkg:apk/alpine/libressl@4.1.0-r0",
    );
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:hybridPqSource"),
      "libressl@>=4.4.0",
    );
  });

  // Two OpenSSL packages on one image: the dependency graph names the one
  // python3 uses, whichever order the packages are listed in.
  for (const order of ["old first", "new first"]) {
    it(`inherits from the OpenSSL package the runtime depends on (${order})`, () => {
      const old = {
        name: "libssl1.1",
        purl: "pkg:deb/debian/libssl1.1@1.1.1w-0+deb11u1",
        "bom-ref": "pkg:deb/debian/libssl1.1@1.1.1w-0+deb11u1",
      };
      const current = {
        name: "libssl3t64",
        purl: "pkg:deb/debian/libssl3t64@3.5.1-1",
        "bom-ref": "pkg:deb/debian/libssl3t64@3.5.1-1",
      };
      const stdlib = {
        name: "libpython3.13-stdlib",
        purl: "pkg:deb/debian/libpython3.13-stdlib@3.13.5-2",
        "bom-ref": "pkg:deb/debian/libpython3.13-stdlib@3.13.5-2",
      };
      const python = {
        name: "python3",
        purl: "pkg:deb/debian/python3@3.13.5-1",
        "bom-ref": "pkg:deb/debian/python3@3.13.5-1",
      };
      const packages = order === "old first" ? [old, current] : [current, old];
      const bom = applyTlsKeyExchangeDefaults({
        components: [...packages, stdlib, python],
        dependencies: [
          { ref: python["bom-ref"], dependsOn: [stdlib["bom-ref"]] },
          { ref: stdlib["bom-ref"], dependsOn: [current["bom-ref"]] },
        ],
      });
      assert.strictEqual(
        property(python, "cdx:crypto:tls:defaultKeyExchange"),
        "hybrid-pq",
      );
      assert.strictEqual(
        property(python, "cdx:crypto:tls:defaultSource"),
        current.purl,
      );
      assert.ok(bom);
    });

    it(`claims nothing when unlinked OpenSSL packages disagree (${order})`, () => {
      const old = {
        name: "libssl1.1",
        purl: "pkg:deb/debian/libssl1.1@1.1.1w-0+deb11u1",
        "bom-ref": "pkg:deb/debian/libssl1.1@1.1.1w-0+deb11u1",
      };
      const current = {
        name: "libssl3t64",
        purl: "pkg:deb/debian/libssl3t64@3.5.1-1",
        "bom-ref": "pkg:deb/debian/libssl3t64@3.5.1-1",
      };
      const python = { name: "python3", type: "platform", version: "3.13.5" };
      const packages = order === "old first" ? [old, current] : [current, old];
      applyTlsKeyExchangeDefaults({ components: [...packages, python] });
      assert.strictEqual(
        property(python, "cdx:crypto:tls:defaultKeyExchange"),
        undefined,
      );
    });
  }

  it("recognises versioned and suffixed runtime package names", () => {
    for (const name of [
      "python3.11",
      "python3.12",
      "ruby3.1",
      "php8.2-cli",
      "php83",
      "php-cli",
    ]) {
      const libssl = {
        name: "libssl3",
        purl: "pkg:deb/debian/libssl3@3.5.1-1",
        "bom-ref": "pkg:deb/debian/libssl3@3.5.1-1",
      };
      const runtime = {
        name,
        purl: `pkg:deb/debian/${name}@1.0.0-1`,
        "bom-ref": `pkg:deb/debian/${name}@1.0.0-1`,
      };
      const components = apply([libssl, runtime]);
      assert.strictEqual(
        property(components[1], "cdx:crypto:tls:defaultKeyExchange"),
        "hybrid-pq",
        name,
      );
    }
    // A library that only starts with a runtime name is not the runtime.
    const libssl = {
      name: "libssl3",
      purl: "pkg:deb/debian/libssl3@3.5.1-1",
      "bom-ref": "pkg:deb/debian/libssl3@3.5.1-1",
    };
    const other = {
      name: "python3-requests",
      purl: "pkg:deb/debian/python3-requests@2.32.3-1",
    };
    const components = apply([libssl, other]);
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:defaultKeyExchange"),
      undefined,
    );
  });

  it("recognises the SUSE and Alpine OpenSSL package names", () => {
    for (const library of [
      {
        name: "libopenssl3",
        purl: "pkg:rpm/opensuse/libopenssl3@3.5.0-1.1?distro=opensuse-tumbleweed",
      },
      {
        name: "libssl3",
        purl: "pkg:apk/alpine/libssl3@3.5.4-r0?arch=x86_64&distro=3.23.0",
      },
    ]) {
      const properties = tlsKeyExchangeProperties(library, {});
      assert.strictEqual(
        property({ properties }, "cdx:crypto:tls:defaultKeyExchange"),
        "hybrid-pq",
        library.name,
      );
    }
  });

  it("does not let a source-scan runtime inherit from a traced or file OpenSSL", () => {
    const traced = {
      name: "libssl.so.3",
      version: "3.0.13",
      properties: [{ name: "cdx:dynamic:cryptoLibrary", value: "openssl" }],
    };
    const python = { name: "python3", type: "platform", version: "3.12.6" };
    const components = apply([traced, python]);
    assert.strictEqual(
      property(components[1], "cdx:crypto:tls:defaultKeyExchange"),
      undefined,
    );
  });

  it("keeps a bundled-OpenSSL Node on its own row without a system OpenSSL", () => {
    const node = {
      name: "nodejs",
      purl: "pkg:deb/debian/nodejs@22.19.0",
    };
    const components = apply([node]);
    // No OpenSSL package in the BOM: the distribution build cannot be
    // resolved, so nothing is claimed.
    assert.strictEqual(
      property(components[0], "cdx:crypto:tls:defaultKeyExchange"),
      undefined,
    );
  });

  it("does not claim a system default for a runtime without a system TLS package", () => {
    const python = { name: "python3", type: "platform", version: "3.12.6" };
    const components = apply([python]);
    assert.strictEqual(
      property(components[0], "cdx:crypto:tls:defaultKeyExchange"),
      undefined,
    );
  });
});

describe("applyEffectiveKeyExchange() scope and observed groups", () => {
  const prop = (holder, name) =>
    holder.properties?.find((property) => property.name === name)?.value;
  const tlsProtocol = (ref, source) => ({
    type: "cryptographic-asset",
    name: ref,
    "bom-ref": ref,
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: { type: "tls" },
    },
    properties: [{ name: "cdx:crypto:tls:configSource", value: source }],
  });
  const service = (name, outcome, groups = []) => ({
    name,
    properties: [
      { name: "cdx:crypto:tls:pqOutcome", value: outcome },
      ...groups.map((value) => ({
        name: "cdx:crypto:tls:negotiatedGroup",
        value,
      })),
    ],
  });

  it("applies the library default only to components a local stack serves", () => {
    const bom = {
      components: [
        {
          type: "library",
          name: "openssl",
          properties: [
            { name: "cdx:crypto:tls:defaultKeyExchange", value: "hybrid-pq" },
          ],
        },
        tlsProtocol("nginx", "nginx"),
        tlsProtocol("listener", "infra:terraform"),
        tlsProtocol("client", "transport-config:yaml"),
      ],
    };
    applyEffectiveKeyExchange(bom);
    const byRef = new Map(bom.components.map((c) => [c["bom-ref"], c]));
    assert.equal(
      prop(byRef.get("nginx"), "cdx:crypto:tls:effectiveKeyExchange"),
      "hybrid-pq",
    );
    for (const ref of ["listener", "client"]) {
      assert.equal(
        prop(byRef.get(ref), "cdx:crypto:tls:effectiveKeyExchange"),
        undefined,
        ref,
      );
    }
  });

  it("reads negotiated outcomes without a group and hex code points", () => {
    const bom = {
      components: [],
      services: [
        service("no-group", "negotiated"),
        service("hex-hybrid", "negotiated", ["0x11EC"]),
        service("hex-classical", "not-offered", ["0x001D"]),
        service("decimal-hybrid", "negotiated", ["4588"]),
        service("named", "negotiated", ["x25519mlkem768"]),
      ],
    };
    applyEffectiveKeyExchange(bom);
    const effective = Object.fromEntries(
      bom.services.map((entry) => [
        entry.name,
        prop(entry, "cdx:crypto:tls:effectiveKeyExchange"),
      ]),
    );
    assert.deepEqual(effective, {
      "no-group": "hybrid-pq",
      "hex-hybrid": "hybrid-pq",
      "hex-classical": "classical",
      "decimal-hybrid": "hybrid-pq",
      named: "hybrid-pq",
    });
  });
});

// The effective key exchange of the servers of an image (cdxgen/cdxgen#5231),
// read from small root file systems.

const NGINX_LIST = {
  classical: "ssl_ecdh_curve X25519:prime256v1;",
  hybrid: "ssl_ecdh_curve X25519MLKEM768:X25519;",
};
const HTTPD_LIST = {
  classical: "SSLOpenSSLConfCmd Groups X25519:P-256",
  hybrid: "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519",
};
const nginxServer = (groups = "", versions = "TLSv1.2 TLSv1.3") => `server {
    listen 8443 ssl;
    ssl_protocols ${versions};
    ${groups}
}
`;
const nginxConf = (body) => `events {}\nhttp {\n${body}}\n`;
const httpdVhost = (groups = "") => `Listen 8443
<VirtualHost *:8443>
    SSLEngine on
    SSLCipherSuite PROFILE=SYSTEM
    ${groups}
</VirtualHost>
`;
const haproxyCfg = `global
    ssl-default-bind-options ssl-min-ver TLSv1.2
frontend lab
    bind :8443 ssl crt /etc/lab/server.pem
`;
const opensslCnf = (body) => `openssl_conf = default_conf
[default_conf]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
${body}
`;
const POLICY_CLASSICAL = "Groups = X25519:secp256r1:secp384r1:ffdhe2048";
const POLICY_HYBRID =
  "Groups = ?*X25519MLKEM768:?SecP256r1MLKEM768 / ?*X25519:?secp256r1";

const osPackage = (purl, extra = {}) => ({
  type: "library",
  name: purl.slice(purl.lastIndexOf("/") + 1, purl.indexOf("@")),
  purl,
  "bom-ref": purl,
  ...extra,
});
const DISTROS = {
  debian13: {
    conf: "/etc/ssl/openssl.cnf",
    tls: "pkg:deb/debian/libssl3t64@3.5.4-1~deb13u1?distro=debian-13",
    haproxy: "pkg:deb/debian/haproxy@3.0.11-1?distro=debian-13",
  },
  debian12: {
    conf: "/etc/ssl/openssl.cnf",
    tls: "pkg:deb/debian/libssl3@3.0.17-1~deb12u2?distro=debian-12",
    haproxy: "pkg:deb/debian/haproxy@2.6.12-1?distro=debian-12",
  },
  rhel9: {
    conf: "/etc/pki/tls/openssl.cnf",
    tls: "pkg:rpm/redhat/openssl-libs@3.5.1-3.el9?distro=redhat-9.7",
    haproxy: "pkg:rpm/redhat/haproxy@2.8.14-1.el9?distro=redhat-9.7",
  },
  rhel10: {
    conf: "/etc/pki/tls/openssl.cnf",
    tls: "pkg:rpm/redhat/openssl-libs@3.5.1-4.el10?distro=redhat-10.1",
    haproxy: "pkg:rpm/redhat/haproxy@3.0.5-1.el10?distro=redhat-10.1",
  },
};

// Writes the files into a temporary root file system, runs the rootfs
// collectors and both passes, and returns the BOM.
function imageBom({
  files = {},
  links = {},
  distro = "debian13",
  packages,
  dependencies = [],
  extra = [],
}) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-kex-"));
  try {
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), text);
    }
    for (const [path, target] of Object.entries(links)) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      symlinkSync(target, join(root, path));
    }
    const bom = {
      components: [
        ...(packages ?? [osPackage(DISTROS[distro].tls)]),
        ...extra,
        ...collectRootfsTlsGroupComponents(root),
        ...collectRootfsHaproxyComponents(root),
      ],
      dependencies,
    };
    applyTlsKeyExchangeDefaults(bom);
    applyEffectiveKeyExchange(bom);
    return bom;
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const tlsComponentOf = (bom, path) =>
  bom.components.find(
    (component) =>
      component.cryptoProperties?.assetType === "protocol" &&
      component.evidence.occurrences[0].location === path,
  );
const fact = (component, name) =>
  propertyValue(component, `cdx:crypto:tls:${name}`);
const answerOf = (bom, path) => {
  const component = tlsComponentOf(bom, path);
  return [
    fact(component, "effectiveKeyExchange"),
    fact(component, "effectiveSource"),
    fact(component, "effectiveFrom"),
  ];
};

describe("applyEffectiveKeyExchange() in the images of cdxgen/cdxgen#5231", () => {
  const nginx = (own = "", versions = undefined) => ({
    "etc/nginx/nginx.conf": nginxConf(nginxServer(NGINX_LIST[own], versions)),
  });
  const httpd = (own = "") => ({
    "etc/httpd/conf.d/ssl.conf": httpdVhost(HTTPD_LIST[own]),
  });
  const cnf = (distro, body) => ({
    [DISTROS[distro].conf.slice(1)]: opensslCnf(body),
  });
  const nginxElsewhere = (own) => ({
    "etc/nginx/nginx.conf": nginxConf(
      `    ${NGINX_LIST[own]}\n    include /etc/nginx/conf.d/lab.conf;\n`,
    ),
    "etc/nginx/conf.d/lab.conf": nginxServer(),
  });
  const httpdElsewhere = (own) => ({
    ...httpd(),
    "etc/httpd/conf.d/groups.conf": `${HTTPD_LIST[own]}\n`,
  });
  const nginxPath = "/etc/nginx/nginx.conf";
  const sitePath = "/etc/nginx/conf.d/lab.conf";
  const httpdPath = "/etc/httpd/conf.d/ssl.conf";
  const groupsConf = "/etc/httpd/conf.d/groups.conf";

  // name, distro, files, server file, class, source, from
  const cases = [
    [
      "ubi9-httpd",
      "rhel9",
      { ...httpd(), ...cnf("rhel9", POLICY_CLASSICAL) },
      httpdPath,
      "classical",
      "configured",
      "/etc/pki/tls/openssl.cnf",
    ],
    [
      "ubi10-httpd",
      "rhel10",
      { ...httpd(), ...cnf("rhel10", POLICY_HYBRID) },
      httpdPath,
      "hybrid-pq",
      "configured",
      "/etc/pki/tls/openssl.cnf",
    ],
    [
      "ubi9-nginx",
      "rhel9",
      { ...nginx(), ...cnf("rhel9", POLICY_CLASSICAL) },
      nginxPath,
      "classical",
      "configured",
      "/etc/pki/tls/openssl.cnf",
    ],
    [
      "ubi10-nginx",
      "rhel10",
      { ...nginx(), ...cnf("rhel10", POLICY_HYBRID) },
      nginxPath,
      "hybrid-pq",
      "configured",
      "/etc/pki/tls/openssl.cnf",
    ],
    [
      "al2023-nginx",
      "rhel9",
      { ...nginx(), ...cnf("rhel9", POLICY_CLASSICAL) },
      nginxPath,
      "classical",
      "configured",
      "/etc/pki/tls/openssl.cnf",
    ],
    [
      "al2023-httpd",
      "rhel9",
      { ...httpd(), ...cnf("rhel9", POLICY_CLASSICAL) },
      httpdPath,
      "classical",
      "configured",
      "/etc/pki/tls/openssl.cnf",
    ],
    ["debian13-nginx", "debian13", nginx(), nginxPath, "hybrid-pq", "default"],
    ["debian12-nginx", "debian12", nginx(), nginxPath, "classical", "default"],
    ["alpine-nginx", "debian13", nginx(), nginxPath, "hybrid-pq", "default"],
    [
      "ubi9-nginx-policy-pq",
      "rhel9",
      { ...nginx(), ...cnf("rhel9", POLICY_HYBRID) },
      nginxPath,
      "hybrid-pq",
      "configured",
      "/etc/pki/tls/openssl.cnf",
    ],
    [
      "ubi9-nginx-own-hybrid",
      "rhel9",
      { ...nginx("hybrid"), ...cnf("rhel9", POLICY_CLASSICAL) },
      nginxPath,
      "hybrid-pq",
      "configured",
    ],
    [
      "ubi9-httpd-own-hybrid",
      "rhel9",
      { ...httpd("hybrid"), ...cnf("rhel9", POLICY_CLASSICAL) },
      httpdPath,
      "hybrid-pq",
      "configured",
    ],
    [
      "debian13-nginx-own-classical",
      "debian13",
      nginx("classical"),
      nginxPath,
      "classical",
      "configured",
    ],
    [
      "debian13-nginx-openssl-cnf",
      "debian13",
      { ...nginx(), ...cnf("debian13", "Groups = X25519:P-256") },
      nginxPath,
      "classical",
      "configured",
      "/etc/ssl/openssl.cnf",
    ],
    [
      "debian13-nginx-cnf-typo",
      "debian13",
      { ...nginx(), ...cnf("debian13", "Groups = X25519:P256") },
      nginxPath,
      "hybrid-pq",
      "default",
    ],
    [
      "debian13-nginx-tls12",
      "debian13",
      nginx("", "TLSv1.2"),
      nginxPath,
      "classical",
      "configured",
    ],
    [
      "debian13-nginx-http-classical",
      "debian13",
      nginxElsewhere("classical"),
      sitePath,
      "classical",
      "configured",
      nginxPath,
    ],
    [
      "ubi9-nginx-http-hybrid",
      "rhel9",
      { ...nginxElsewhere("hybrid"), ...cnf("rhel9", POLICY_CLASSICAL) },
      sitePath,
      "hybrid-pq",
      "configured",
      nginxPath,
    ],
    [
      "ubi10-httpd-file-classical",
      "rhel10",
      { ...httpdElsewhere("classical"), ...cnf("rhel10", POLICY_HYBRID) },
      httpdPath,
      "classical",
      "configured",
      groupsConf,
    ],
    [
      "ubi9-httpd-file-hybrid",
      "rhel9",
      { ...httpdElsewhere("hybrid"), ...cnf("rhel9", POLICY_CLASSICAL) },
      httpdPath,
      "hybrid-pq",
      "configured",
      groupsConf,
    ],
  ];
  for (const [name, distro, files, path, klass, source, from] of cases) {
    it(`answers ${name}`, () => {
      const bom = imageBom({ distro, files });
      assert.deepEqual(answerOf(bom, path), [klass, source, from]);
    });
  }

  // name, distro, openssl.cnf body, class
  const haproxyCases = [
    ["debian12-haproxy", "debian12", undefined, "classical", "default"],
    ["debian13-haproxy", "debian13", undefined, "hybrid-pq", "default"],
    ["ubuntu2604-haproxy", "debian13", undefined, "hybrid-pq", "default"],
    ["alpine-haproxy", "debian13", undefined, "hybrid-pq", "default"],
    ["almalinux10-haproxy", "rhel10", POLICY_HYBRID, "hybrid-pq", "configured"],
    [
      "almalinux9-haproxy",
      "rhel9",
      POLICY_CLASSICAL,
      "classical",
      "configured",
    ],
  ];
  for (const [name, distro, policy, klass, source] of haproxyCases) {
    it(`answers ${name}`, () => {
      const { tls, haproxy } = DISTROS[distro];
      const bom = imageBom({
        distro,
        files: {
          "etc/haproxy/haproxy.cfg": haproxyCfg,
          ...(policy && cnf(distro, policy)),
        },
        packages: [osPackage(tls), osPackage(haproxy)],
        dependencies: [{ ref: haproxy, dependsOn: [tls] }],
      });
      assert.deepEqual(answerOf(bom, "/etc/haproxy/haproxy.cfg").slice(0, 2), [
        klass,
        source,
      ]);
      const pkg = bom.components[1];
      assert.equal(fact(pkg, "defaultInherited"), "openssl");
      assert.equal(fact(pkg, "defaultSource"), tls);
    });
  }
});

describe("applyEffectiveKeyExchange() inheritance scope", () => {
  const nginxPath = "/etc/nginx/nginx.conf";
  const sitePath = "/etc/nginx/conf.d/lab.conf";

  it("marks an inherited list that contradicts the library default", () => {
    const bom = imageBom({
      files: {
        "etc/nginx/nginx.conf": nginxConf(
          `    ${NGINX_LIST.classical}\n    include conf.d/*.conf;\n`,
        ),
        "etc/nginx/conf.d/lab.conf": nginxServer(),
      },
    });
    const server = tlsComponentOf(bom, sitePath);
    assert.equal(fact(server, "effectiveConflict"), "true");
    // The classical server is migration work.
    const tls = pqcMigrationGroups(bom).find(({ id }) => id === "tls");
    assert.ok(tls.items.some((item) => JSON.stringify(item).includes("lab")));
    // A second run, as evinse does, changes nothing.
    const once = JSON.stringify(bom);
    applyTlsKeyExchangeDefaults(bom);
    applyEffectiveKeyExchange(bom);
    assert.equal(JSON.stringify(bom), once);
  });

  it("inherits no list of one server, stream or upstream block", () => {
    const bom = imageBom({
      files: {
        "etc/nginx/nginx.conf": `events {}
http {
    server {
        listen 443 ssl;
        ssl_ecdh_curve X25519;
        proxy_ssl_conf_command Groups X25519;
    }
}
stream {
    ssl_ecdh_curve X25519;
}
`,
        "etc/nginx/conf.d/lab.conf": nginxServer(),
      },
    });
    assert.deepEqual(answerOf(bom, sitePath), [
      "hybrid-pq",
      "default",
      undefined,
    ]);
  });

  it("inherits no Apache list of a virtual host, and looks through IfModule", () => {
    const vhostOnly = imageBom({
      files: {
        "etc/httpd/conf.d/a.conf": httpdVhost(HTTPD_LIST.classical),
        "etc/httpd/conf.d/b.conf": httpdVhost(),
      },
    });
    assert.equal(
      answerOf(vhostOnly, "/etc/httpd/conf.d/b.conf")[0],
      "hybrid-pq",
    );
    const wrapped = imageBom({
      files: {
        "etc/httpd/conf.d/a.conf": `<IfModule mod_ssl.c>\n${HTTPD_LIST.classical}\n</IfModule>\n`,
        "etc/httpd/conf.d/b.conf": httpdVhost(),
      },
    });
    assert.equal(answerOf(wrapped, "/etc/httpd/conf.d/b.conf")[0], "classical");
  });

  it("keeps nginx and Apache lists apart", () => {
    const bom = imageBom({
      files: {
        "etc/httpd/conf.d/groups.conf": `${HTTPD_LIST.classical}\n`,
        "etc/nginx/nginx.conf": nginxConf(nginxServer()),
      },
    });
    assert.equal(answerOf(bom, nginxPath)[0], "hybrid-pq");
  });

  it("claims nothing when a file that may be enabled would change the answer", () => {
    const files = {
      "etc/nginx/nginx.conf": nginxConf(nginxServer()),
      "etc/nginx/sites-available/old": `${NGINX_LIST.classical}\n`,
    };
    assert.equal(answerOf(imageBom({ files }), nginxPath)[0], undefined);
    // Linked into sites-enabled, it is inherited.
    const enabled = imageBom({
      files,
      links: { "etc/nginx/sites-enabled/old": "../sites-available/old" },
    });
    assert.deepEqual(answerOf(enabled, nginxPath), [
      "classical",
      "configured",
      "/etc/nginx/sites-available/old",
    ]);
  });

  it("claims nothing when inherited lists disagree", () => {
    const bom = imageBom({
      files: {
        "etc/nginx/nginx.conf": nginxConf(nginxServer()),
        "etc/nginx/conf.d/a.conf": `${NGINX_LIST.classical}\n`,
        "etc/nginx/conf.d/b.conf": `${NGINX_LIST.hybrid}\n`,
      },
    });
    assert.equal(answerOf(bom, nginxPath)[0], undefined);
  });

  it("claims nothing when openssl.cnf caps the version of a server that states none", () => {
    const bom = imageBom({
      files: {
        "etc/httpd/conf.d/ssl.conf": httpdVhost(),
        "etc/ssl/openssl.cnf": opensslCnf("MaxProtocol = TLSv1.2"),
      },
    });
    assert.equal(answerOf(bom, "/etc/httpd/conf.d/ssl.conf")[0], undefined);
    assert.equal(answerOf(bom, "/etc/ssl/openssl.cnf")[0], "classical");
  });

  it("claims nothing when two openssl.cnf lists disagree", () => {
    const bom = imageBom({
      files: {
        "etc/nginx/nginx.conf": nginxConf(nginxServer()),
        "etc/ssl/openssl.cnf": opensslCnf(POLICY_CLASSICAL),
        "usr/local/ssl/openssl.cnf": opensslCnf(POLICY_HYBRID),
      },
    });
    assert.equal(answerOf(bom, nginxPath)[0], undefined);
  });

  it("takes each source's default from the library that serves it", () => {
    const jdk = {
      type: "platform",
      name: "java",
      version: "21.0.2",
      "bom-ref": "java",
    };
    const bom = imageBom({
      files: {
        "etc/nginx/nginx.conf": nginxConf(nginxServer()),
        "opt/java/openjdk/conf/security/java.security":
          "jdk.tls.disabledAlgorithms=SSLv3\n",
      },
      extra: [jdk],
    });
    assert.deepEqual(answerOf(bom, nginxPath).slice(0, 2), [
      "hybrid-pq",
      "default",
    ]);
    assert.deepEqual(
      answerOf(bom, "/opt/java/openjdk/conf/security/java.security").slice(
        0,
        2,
      ),
      ["classical", "default"],
    );
  });

  it("lets no image's policy decide for the servers of another", () => {
    const bom = imageBom({
      files: {
        "etc/nginx/nginx.conf": nginxConf(nginxServer()),
        "etc/pki/tls/openssl.cnf": opensslCnf(POLICY_CLASSICAL),
      },
      packages: [osPackage(DISTROS.rhel9.tls), osPackage(DISTROS.debian13.tls)],
    });
    assert.equal(answerOf(bom, nginxPath)[0], undefined);
    // Without a list anywhere, libraries that agree still decide.
    const agreed = imageBom({
      files: { "etc/nginx/nginx.conf": nginxConf(nginxServer()) },
      packages: [osPackage(DISTROS.rhel9.tls), osPackage(DISTROS.debian13.tls)],
    });
    assert.equal(answerOf(agreed, nginxPath)[0], "hybrid-pq");
  });
});

describe("HAProxy package defaults", () => {
  const { tls, haproxy } = DISTROS.rhel9;
  const systemd = "pkg:rpm/redhat/systemd@252?distro=redhat-9.7";
  const defaultOf = (packages, dependencies) => {
    const bom = imageBom({ packages, dependencies });
    return fact(bom.components[0], "defaultSource");
  };

  it("inherits only through a direct dependency", () => {
    assert.equal(
      defaultOf(
        [osPackage(haproxy), osPackage(systemd), osPackage(tls)],
        [
          { ref: haproxy, dependsOn: [systemd] },
          { ref: systemd, dependsOn: [tls] },
        ],
      ),
      undefined,
    );
  });

  it("takes the AWS-LC row for a build that depends on aws-lc", () => {
    const awsLc = "pkg:rpm/redhat/aws-lc-libs@1.60?distro=redhat-9.7";
    assert.equal(
      defaultOf(
        [osPackage(haproxy), osPackage(awsLc), osPackage(tls)],
        [{ ref: haproxy, dependsOn: [awsLc, tls] }],
      ),
      "haproxy@classical",
    );
  });
});

describe("opensslGroupListOutcome()", () => {
  const outcome = (list, ...version) => {
    const result = opensslGroupListOutcome(list, version);
    return result.accepted ? (result.hybridPq ? "hybrid" : "classical") : "no";
  };

  it("drops a list for one name the release does not know", () => {
    assert.equal(outcome("X25519:P256", 3, 5), "no");
    assert.equal(outcome("X25519MLKEM768:X25519", 3, 0), "no");
    assert.equal(outcome("x25519mlkem768", 3, 5), "hybrid");
    assert.equal(outcome("P-256:p-384", 3, 0), "no");
    assert.equal(outcome("x25519", 1, 1, 1), "no");
    assert.equal(outcome("X25519:P-256", 1, 1, 1), "classical");
    assert.equal(outcome("X25519:", 3, 5), "no");
  });

  it("skips a ? name only from 3.3", () => {
    assert.equal(outcome("?P256:X25519", 3, 0), "no");
    assert.equal(outcome("?P256:X25519", 3, 3), "classical");
    assert.equal(outcome("?X25519MLKEM768:X25519", 3, 3), "classical");
    assert.equal(outcome("P-256:prime256v1", 3, 0), "no");
    assert.equal(outcome("P-256:prime256v1", 3, 3), "classical");
    assert.equal(outcome("*X25519/secp256r1", 3, 4), "no");
  });

  it("reads DEFAULT and removals from 3.5", () => {
    assert.equal(outcome("DEFAULT", 3, 5), "hybrid");
    assert.equal(outcome("DEFAULT:-X25519MLKEM768", 3, 5), "classical");
  });
});

describe("a dropped openssl.cnf list", () => {
  const conf = "/etc/ssl/openssl.cnf";
  const files = {
    "etc/ssl/openssl.cnf": opensslCnf("Groups = X25519:P256"),
  };

  it("is not reported as a classical configuration", () => {
    const component = tlsComponentOf(imageBom({ files }), conf);
    assert.equal(fact(component, "configuredGroupsIgnored"), "true");
    assert.equal(fact(component, "configuredHybridPq"), undefined);
    assert.equal(fact(component, "effectiveKeyExchange"), "hybrid-pq");
    assert.equal(fact(component, "effectiveSource"), "default");
  });

  it("claims nothing when no release is known and it would matter", () => {
    const hybrid = imageBom({
      files: {
        "etc/ssl/openssl.cnf": opensslCnf("Groups = X25519MLKEM768:X25519"),
      },
      packages: [],
    });
    assert.equal(
      fact(tlsComponentOf(hybrid, conf), "effectiveKeyExchange"),
      undefined,
    );
    const classical = imageBom({
      files: { "etc/ssl/openssl.cnf": opensslCnf("Groups = X25519:P-256") },
      packages: [],
    });
    assert.equal(
      fact(tlsComponentOf(classical, conf), "effectiveKeyExchange"),
      "classical",
    );
  });
});
