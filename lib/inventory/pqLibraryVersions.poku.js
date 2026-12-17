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

// #5083: the Go standard library's readiness version follows the toolchain,
// resolved toolchain first, then the directives, then the component version,
// and the source used is recorded.
describe("Go standard library readiness version (#5083)", () => {
  const root = (properties) => ({
    "bom-ref": "pkg:golang/example.com/x",
    type: "application",
    name: "example.com/x",
    properties,
  });

  it("reads the resolved toolchain first", () => {
    const answer = goStdlibReadinessVersion(
      goStdlibComponent("go1.22.0"),
      root([
        { name: "cdx:go:resolvedToolchain", value: "1.27.4" },
        { name: "cdx:go:toolchainDirective", value: "go1.24.0" },
        { name: "cdx:go:goDirective", value: "1.22" },
      ]),
      "v1.22.0",
    );
    assert.deepStrictEqual(answer, {
      version: "1.27.4",
      source: "resolved-toolchain",
    });
  });

  it("falls back to the toolchain directive, then the go directive", () => {
    assert.deepStrictEqual(
      goStdlibReadinessVersion(
        goStdlibComponent("go1.22.0"),
        root([
          { name: "cdx:go:toolchainDirective", value: "go1.24.0" },
          { name: "cdx:go:goDirective", value: "1.22" },
        ]),
        "v1.22.0",
      ),
      { version: "1.24.0", source: "toolchain-directive" },
    );
    assert.deepStrictEqual(
      goStdlibReadinessVersion(
        goStdlibComponent("go1.22.0"),
        root([{ name: "cdx:go:goDirective", value: "1.22" }]),
        "v1.22.0",
      ),
      { version: "1.22.0", source: "go-directive" },
    );
    assert.deepStrictEqual(
      goStdlibReadinessVersion(
        goStdlibComponent("go1.22.0"),
        root([{ name: "cdx:go:workToolchainDirective", value: "go1.25.1" }]),
        "v1.22.0",
      ),
      { version: "1.25.1", source: "toolchain-directive" },
    );
  });

  it("uses the component version when no toolchain fact exists", () => {
    assert.deepStrictEqual(
      goStdlibReadinessVersion(
        goStdlibComponent("go1.22.0"),
        root([{ name: "cdx:go:stdlibVersionSource", value: "go-directive" }]),
        "v1.22.0",
      ),
      { version: "v1.22.0", source: "component-version" },
    );
  });

  it("states ready for go 1.22 under a go1.24.0 toolchain directive", () => {
    const stdlib = goStdlibComponent("go1.22.0");
    const bom = {
      metadata: {
        component: root([
          { name: "cdx:go:toolchainDirective", value: "go1.24.0" },
          { name: "cdx:go:goDirective", value: "1.22" },
        ]),
      },
      components: [stdlib],
    };
    applyPqLibraryReadiness(bom);
    const has = (name) =>
      stdlib.properties.find((property) => property.name === name)?.value;
    assert.strictEqual(has("cdx:crypto:pqc:libraryHasPqApi"), "true");
    assert.strictEqual(
      has("cdx:crypto:pqc:libraryVersionSource"),
      "toolchain-directive",
    );
  });

  it("states not ready for a go 1.22 module with no newer toolchain known", () => {
    const stdlib = goStdlibComponent("go1.22.0");
    const bom = {
      metadata: {
        component: root([
          { name: "cdx:go:goDirective", value: "1.22" },
          { name: "cdx:go:stdlibVersionSource", value: "go-directive" },
        ]),
      },
      components: [stdlib],
    };
    applyPqLibraryReadiness(bom);
    const has = (name) =>
      stdlib.properties.find((property) => property.name === name)?.value;
    assert.strictEqual(has("cdx:crypto:pqc:libraryHasPqApi"), "false");
    assert.strictEqual(
      has("cdx:crypto:pqc:libraryVersionSource"),
      "go-directive",
    );
  });

  it("leaves the go toolchain component's own version in charge", () => {
    const bom = {
      metadata: {
        component: root([
          { name: "cdx:go:resolvedToolchain", value: "1.27.4" },
        ]),
      },
      components: [
        { name: "go", purl: "pkg:golang/go@v1.22.0", properties: [] },
      ],
    };
    applyPqLibraryReadiness(bom);
    const component = bom.components[0];
    const has = (name) =>
      component.properties.find((property) => property.name === name)?.value;
    assert.strictEqual(has("cdx:crypto:pqc:libraryHasPqApi"), "false");
    assert.strictEqual(
      has("cdx:crypto:pqc:libraryVersionSource"),
      "component-version",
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
});
