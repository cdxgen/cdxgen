import { assert, describe, it } from "poku";

import { goStdlibComponent } from "./goToolchain.js";
import {
  applyPqLibraryReadiness,
  goStdlibReadinessVersion,
  matchPqLibrary,
  parseLibraryVersion,
  pqLibraryUpgradeTarget,
  versionHasPqApi,
} from "./pqLibraryVersions.js";

describe("matchPqLibrary() (#5008)", () => {
  it("decides Bouncy Castle by artifact and version", () => {
    const before = {
      name: "bcprov-jdk18on",
      version: "1.70",
      purl: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.70",
    };
    assert.strictEqual(matchPqLibrary(before)?.firstPqVersion, "1.79");
    assert.strictEqual(
      matchPqLibrary({ ...before, purl: "pkg:npm/bcprov-jdk18on@1.70" }),
      undefined,
      "an npm package of the same name is not Bouncy Castle",
    );
  });

  it("decides pyca/cryptography and the Go toolchain", () => {
    assert.strictEqual(
      matchPqLibrary({
        name: "cryptography",
        version: "47.0.0",
        purl: "pkg:pypi/cryptography@47.0.0",
      })?.firstPqVersion,
      "48.0.0",
    );
    assert.strictEqual(
      matchPqLibrary({ name: "go", version: "1.22.0" })?.id,
      "go@1.24",
    );
    assert.strictEqual(
      matchPqLibrary({ name: "lodash", version: "4.0.0" }),
      undefined,
    );
  });

  it("decides golang.org/x/crypto by its module namespace", () => {
    // v0.38.0 is the first release whose published module offers a
    // post-quantum API, the mlkem768x25519-sha256 key exchange
    // (https://go.dev/blog/go-256ecc-pqc).
    assert.strictEqual(
      matchPqLibrary({
        name: "crypto",
        purl: "pkg:golang/golang.org/x/crypto@v0.38.0",
      })?.id,
      "x/crypto@0.38.0",
    );
    const readinessOf = (version) => {
      const component = {
        name: "crypto",
        purl: `pkg:golang/golang.org/x/crypto@${version}`,
        properties: [],
      };
      applyPqLibraryReadiness({ components: [component] });
      return component.properties.find(
        (property) => property.name === "cdx:crypto:pqc:libraryHasPqApi",
      )?.value;
    };
    assert.strictEqual(readinessOf("v0.40.0"), "true");
    assert.strictEqual(readinessOf("v0.37.0"), "false");
    assert.strictEqual(
      matchPqLibrary({
        name: "net",
        purl: "pkg:golang/golang.org/x/net@v0.38.0",
      }),
      undefined,
      "a sibling module of the same namespace is not x/crypto",
    );
  });

  it("applyPqLibraryReadiness() states ready-from and has-api", () => {
    const bom = {
      components: [
        {
          name: "bcprov-jdk18on",
          version: "1.80",
          purl: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.80",
          properties: [],
        },
        {
          name: "bcprov-jdk18on",
          version: "1.70",
          purl: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.70",
          properties: [],
        },
      ],
    };
    applyPqLibraryReadiness(bom);
    const byVersion = new Map(bom.components.map((c) => [c.version, c]));
    const has = (c, name) => c.properties.find((p) => p.name === name)?.value;
    assert.strictEqual(
      has(byVersion.get("1.80"), "cdx:crypto:pqc:libraryHasPqApi"),
      "true",
    );
    assert.strictEqual(
      has(byVersion.get("1.70"), "cdx:crypto:pqc:libraryHasPqApi"),
      "false",
    );
    assert.strictEqual(
      has(byVersion.get("1.70"), "cdx:crypto:pqc:libraryReadyFrom"),
      "1.79",
    );
    applyPqLibraryReadiness(bom);
    assert.strictEqual(byVersion.get("1.70").properties.length, 4);
  });
});

// #5083: the Go standard library's readiness follows the version of the
// stdlib component itself, which nativeBom.js derives from the declared
// toolchain, and records where that version came from. The scanner host's Go
// never decides it; the generated-BOM checks for go-1.22, go-toolchain and
// go-work are in cryptoPqReadiness.poku.js.
describe("Go standard library readiness version (#5083)", () => {
  const root = (properties) => ({
    "bom-ref": "pkg:golang/example.com/x",
    type: "application",
    name: "example.com/x",
    properties,
  });

  it("reads the component's own version and the source the scan recorded", () => {
    for (const source of ["toolchain-directive", "go-directive", "go-env"]) {
      assert.deepStrictEqual(
        goStdlibReadinessVersion(
          root([{ name: "cdx:go:stdlibVersionSource", value: source }]),
          "v1.24.0",
        ),
        { version: "v1.24.0", source },
      );
    }
  });

  it("ignores the scanner's resolved toolchain and the directives themselves", () => {
    assert.deepStrictEqual(
      goStdlibReadinessVersion(
        root([
          { name: "cdx:go:resolvedToolchain", value: "1.27.4" },
          { name: "cdx:go:toolchainDirective", value: "go1.25.0" },
          { name: "cdx:go:goDirective", value: "1.22" },
          { name: "cdx:go:stdlibVersionSource", value: "go-directive" },
        ]),
        "v1.22.0",
      ),
      { version: "v1.22.0", source: "go-directive" },
    );
  });

  it("calls a stdlib no module derived a component version", () => {
    assert.deepStrictEqual(goStdlibReadinessVersion(root([]), "v1.22.0"), {
      version: "v1.22.0",
      source: "component-version",
    });
    assert.deepStrictEqual(goStdlibReadinessVersion(undefined, "v1.22.0"), {
      version: "v1.22.0",
      source: "component-version",
    });
  });

  it("does not let a resolved toolchain make a go 1.22 stdlib ready", () => {
    const stdlib = goStdlibComponent("go1.22.0");
    applyPqLibraryReadiness({
      metadata: {
        component: root([
          { name: "cdx:go:resolvedToolchain", value: "1.27.4" },
          { name: "cdx:go:stdlibVersionSource", value: "go-directive" },
        ]),
      },
      components: [stdlib],
    });
    const has = (name) =>
      stdlib.properties.find((property) => property.name === name)?.value;
    assert.strictEqual(has("cdx:crypto:pqc:libraryHasPqApi"), "false");
    assert.strictEqual(
      has("cdx:crypto:pqc:libraryVersionSource"),
      "go-directive",
    );
  });
});

describe("library readiness edge cases (review)", () => {
  const readiness = (component) => {
    applyPqLibraryReadiness({ components: [component] });
    return component.properties?.find(
      (property) => property.name === "cdx:crypto:pqc:libraryHasPqApi",
    )?.value;
  };

  it("matches the Go standard library and toolchain purls", () => {
    assert.strictEqual(readiness(goStdlibComponent("go1.25.1")), "true");
    assert.strictEqual(readiness(goStdlibComponent("go1.23.4")), "false");
    assert.strictEqual(
      readiness({ name: "go", purl: "pkg:generic/go@1.25.1" }),
      "true",
    );
    assert.strictEqual(
      readiness({ name: "go", purl: "pkg:golang/go@v1.25.1" }),
      "true",
    );
    assert.strictEqual(
      matchPqLibrary({
        name: "go",
        purl: "pkg:golang/github.com/example/go@v1.30.0",
      }),
      undefined,
      "a Go module that happens to be named go is not the toolchain",
    );
  });

  it("does not count a prerelease of the first version", () => {
    for (const purl of [
      "pkg:golang/go@1.24rc1",
      "pkg:pypi/cryptography@48.0.0rc1",
      "pkg:pypi/cryptography@48.0.0.dev1",
      "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.79-SNAPSHOT?type=jar",
    ]) {
      const name = purl.split("/").pop().split("@")[0];
      assert.strictEqual(readiness({ name, purl }), "false", purl);
    }
    assert.strictEqual(versionHasPqApi("49.0.0rc1", "48.0.0"), true);
    assert.strictEqual(versionHasPqApi("go1.24.0", "1.24"), true);
    assert.strictEqual(versionHasPqApi("unknown", "1.24"), undefined);
    assert.deepStrictEqual(parseLibraryVersion("v1.24.1"), {
      core: "1.24.1",
      prerelease: false,
    });
  });

  it("matches Bouncy Castle only under its Maven group", () => {
    assert.strictEqual(
      matchPqLibrary({
        name: "bcprov-jdk18on",
        purl: "pkg:maven/evil.group/bcprov-jdk18on@1.80",
      }),
      undefined,
    );
    assert.strictEqual(
      matchPqLibrary({
        name: "bcprov-jdk18on",
        group: "evil.group",
        version: "1.80",
      }),
      undefined,
    );
    assert.strictEqual(
      matchPqLibrary({
        name: "bcprov-jdk18on",
        group: "org.bouncycastle",
        version: "1.80",
      })?.id,
      "bcprov@1.79",
    );
  });

  it("reads the version from the purl, the package's identity", () => {
    assert.strictEqual(
      readiness({
        name: "bcprov-jdk18on",
        version: "1.80",
        purl: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.70",
      }),
      "false",
    );
  });

  it("moves bcprov-jdk15on to bcprov-jdk18on", () => {
    assert.deepStrictEqual(
      pqLibraryUpgradeTarget({
        name: "bcprov-jdk15on",
        purl: "pkg:maven/org.bouncycastle/bcprov-jdk15on@1.70",
      }),
      { name: "bcprov-jdk18on", version: "1.79" },
    );
    assert.deepStrictEqual(
      pqLibraryUpgradeTarget({
        name: "cryptography",
        purl: "pkg:pypi/cryptography@46.0.0",
      }),
      { name: "cryptography", version: "48.0.0" },
    );
  });

  it("reaches nested components", () => {
    const inner = {
      name: "cryptography",
      purl: "pkg:pypi/cryptography@47.0.0",
    };
    applyPqLibraryReadiness({
      components: [{ name: "app", components: [inner] }],
    });
    assert.ok(
      inner.properties.some(
        (property) =>
          property.name === "cdx:crypto:pqc:libraryHasPqApi" &&
          property.value === "false",
      ),
    );
  });

  // #5083: the successor package reaches the BOM, so a consumer reading it
  // sees the right artifact beside the target version.
  it("writes the successor purl beside the target version", () => {
    const discontinued = {
      name: "bcprov-jdk15on",
      purl: "pkg:maven/org.bouncycastle/bcprov-jdk15on@1.70?type=jar",
      properties: [],
    };
    const current = {
      name: "bcprov-jdk18on",
      purl: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1",
      properties: [],
    };
    applyPqLibraryReadiness({ components: [discontinued, current] });
    const propertyOf = (component, name) =>
      component.properties?.find((property) => property.name === name)?.value;
    assert.strictEqual(
      propertyOf(discontinued, "cdx:crypto:pqc:librarySuccessorPurl"),
      "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.79?type=jar",
    );
    assert.strictEqual(
      propertyOf(discontinued, "cdx:crypto:pqc:libraryReadyFrom"),
      "1.79",
    );
    assert.strictEqual(
      propertyOf(current, "cdx:crypto:pqc:librarySuccessorPurl"),
      undefined,
      "a package that was not discontinued names no successor",
    );
  });
});

// #5083: every version spelling an OS package or a release carries parses
// to the core the readiness comparison means, and an unreadable version
// leaves the answer unset instead of false.
describe("parseLibraryVersion() and readiness over version forms (#5083)", () => {
  // The first release with the facts each library's rows name: the OpenSSL
  // hybrid default (data/tls-key-exchange-defaults.json, openssl@>=3.5.0),
  // Bouncy Castle 1.79 and Go 1.24 (data/crypto-pq-library-versions.json).
  // BoringSSL has no first-version row, so its rows check the ordering of
  // the date-based spellings themselves, not a history claim.
  const expectations = [
    // [library, version, firstVersion, expected readiness]
    ["OpenSSL", "1:3.5.0-2ubuntu1.1", "3.5.0", true],
    ["OpenSSL", "3.0.2-0ubuntu1.18", "3.5.0", false],
    ["OpenSSL", "3.5.4-r0", "3.5.0", true],
    ["OpenSSL", "3.5.0-beta1", "3.5.0", false],
    ["OpenSSL", "3.5.0~rc1-1ubuntu1", "3.5.0", false],
    ["OpenSSL", "1:3.5.0~alpha1-2", "3.5.0", false],
    ["OpenSSL", "3.5.0~git20250101-1", "3.5.0", false],
    ["OpenSSL", "3.5.1~rc1-1", "3.5.0", true],
    ["OpenSSL", "3.5.0~dfsg-1", "3.5.0", true],
    ["OpenSSL", "1.1.1w", "3.5.0", false],
    ["OpenSSL", "3.5.0", "3.5.0", true],
    ["BoringSSL", "0.20250926.1", "0.20250127.0", true],
    ["BoringSSL", "1:0.20241209.0-r1", "0.20250127.0", false],
    ["BoringSSL", "0.20250127.0-rc1", "0.20250127.0", false],
    ["Bouncy Castle", "1:1.79b", "1.79", true],
    ["Bouncy Castle", "1.70", "1.79", false],
    ["Bouncy Castle", "1.79rc1", "1.79", false],
    ["Bouncy Castle", "1.79~b1", "1.79", false],
    ["Bouncy Castle", "1.80~b1", "1.79", true],
    ["Bouncy Castle", "2%3A1.80", "1.79", true],
    ["Go standard library", "go1.24", "1.24", true],
    ["Go standard library", "v1.22.0", "1.24", false],
    ["Go standard library", "1.27.5", "1.24", true],
    ["Go standard library", "1.23rc1", "1.24", false],
  ];

  it("reads each form and answers the readiness it means", () => {
    for (const [library, version, firstVersion, expected] of expectations) {
      assert.strictEqual(
        versionHasPqApi(version, firstVersion),
        expected,
        `${library} ${version} against ${firstVersion}`,
      );
    }
  });

  it("shows the parsed cores the readiness answers rest on", () => {
    assert.deepStrictEqual(parseLibraryVersion("1:1.79b"), {
      core: "1.79",
      prerelease: false,
    });
    assert.deepStrictEqual(parseLibraryVersion("3.0.2-0ubuntu1.18"), {
      core: "3.0.2",
      prerelease: false,
    });
    assert.deepStrictEqual(parseLibraryVersion("3.5.4-r0"), {
      core: "3.5.4",
      prerelease: false,
    });
    assert.deepStrictEqual(parseLibraryVersion("1.1.1w"), {
      core: "1.1.1",
      prerelease: false,
    });
    assert.deepStrictEqual(parseLibraryVersion("1%3A1.79b"), {
      core: "1.79",
      prerelease: false,
    });
    assert.deepStrictEqual(parseLibraryVersion("3.5.0~rc1-1ubuntu1"), {
      core: "3.5.0",
      prerelease: true,
    });
    assert.deepStrictEqual(parseLibraryVersion("1.79rc1"), {
      core: "1.79",
      prerelease: true,
    });
  });

  it("leaves an unreadable version without a readiness answer", () => {
    assert.strictEqual(parseLibraryVersion(""), undefined);
    assert.strictEqual(parseLibraryVersion("unknown"), undefined);
    assert.strictEqual(versionHasPqApi("unknown", "1.79"), undefined);
    // The enrichment stays unset for a version it cannot read.
    const component = {
      name: "bcprov-jdk18on",
      version: "unknown",
      purl: "pkg:maven/org.bouncycastle/bcprov-jdk18on@unknown",
    };
    applyPqLibraryReadiness({ components: [component] });
    assert.strictEqual(component.properties, undefined);
  });
});
