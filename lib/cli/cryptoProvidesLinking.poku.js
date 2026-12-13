// Crypto assets found in the subject's own tree provide the subject
// (metadata.component), crypto material carried by an installed library
// provides that library's component, and below CycloneDX 1.6 no `provides`
// wiring happens at all (issue 5032). The BOM stays validator-clean in every
// case.

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { assert, describe, it } from "poku";

import {
  specVersionAllowsProvides,
  subjectCryptoProvidesRow,
} from "../inventory/depsUtils.js";
import { validateBom, validateRefs } from "../validator/bomValidator.js";
import { dedupeBom } from "./bomAssembly.js";
import { createBom } from "./index.js";
import { createCryptoCertsBom } from "./managedBom.js";

const JOSE_FIXTURE = resolve("test", "data", "cbom-js-jose");
const MATERIAL_FIXTURE = resolve("test", "data", "cbom-node-modules-material");

const cryptoComponentsOf = (bomJson) =>
  (bomJson.components || []).filter(
    (component) => component.type === "cryptographic-asset",
  );

describe("crypto asset ownership in dependencies", () => {
  it("links the source algorithms of a JS scan to the subject component", async () => {
    const bomData = await createBom(JOSE_FIXTURE, {
      projectType: ["js"],
      includeCrypto: true,
      specVersion: 1.7,
      evidence: true,
      deep: true,
      installDeps: false,
    });
    const bomJson = bomData.bomJson;
    const subjectRef = bomJson.metadata?.component?.["bom-ref"];
    assert.ok(subjectRef, "the scan has a subject component");
    const algorithms = cryptoComponentsOf(bomJson).filter(
      (component) => component.cryptoProperties?.assetType === "algorithm",
    );
    assert.ok(algorithms.length > 0, "the scan found algorithm assets");
    const subjectRow = (bomJson.dependencies || []).find(
      (dependency) => dependency.ref === subjectRef,
    );
    assert.ok(subjectRow?.provides?.length, "the subject provides crypto");
    for (const algorithm of algorithms) {
      assert.ok(
        subjectRow.provides.includes(algorithm["bom-ref"]),
        `the subject provides ${algorithm["bom-ref"]}`,
      );
    }
    assert.equal(await validateBom(bomJson), true);
  });

  it("attributes key material inside node_modules to the owning package", async () => {
    const result = await createCryptoCertsBom(MATERIAL_FIXTURE, {
      multiProject: true,
      deep: true,
      includeCrypto: true,
      specVersion: 1.7,
      evidence: true,
      includeNodeModulesDir: true,
      includeCryptoNodeModules: true,
    });
    const libraryRow = (result.dependencies || []).find(
      (dependency) => dependency.ref === "pkg:npm/leftpad@2.1.0",
    );
    assert.ok(libraryRow, "the installed library has a dependency row");
    const inLibrary = cryptoComponentsOf(result.bomJson).filter((component) =>
      (component.evidence?.occurrences || []).some((occurrence) =>
        String(occurrence.location).includes("node_modules/"),
      ),
    );
    assert.ok(inLibrary.length > 0, "crypto material was found in the library");
    for (const component of inLibrary) {
      assert.ok(
        libraryRow.provides.includes(component["bom-ref"]),
        `the library provides ${component["bom-ref"]}`,
      );
    }
    // A tree with no installed library attributes nothing.
    const bare = await createCryptoCertsBom(JOSE_FIXTURE, {
      multiProject: false,
      deep: true,
      includeCrypto: true,
      specVersion: 1.7,
      evidence: true,
    });
    for (const dependency of bare.dependencies || []) {
      assert.ok(
        !dependency.provides?.some((ref) => ref.startsWith("pkg:npm/")),
        "no library attribution without an installed library",
      );
    }
  });

  it("reads the test scope relative to the scan root, not the working directory", () => {
    // The fixture sits under test/, so a location read against the working
    // directory would mark every component of the scan as test scope.
    const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-test-scope-"));
    try {
      const outFile = join(tempDir, "bom.json");
      const result = spawnSync(
        process.execPath,
        [
          join("bin", "cdxgen.js"),
          "-t",
          "js",
          "--include-crypto",
          "--no-install-deps",
          "-o",
          outFile,
          join("test", "data", "cbom-js-jose"),
        ],
        { encoding: "utf8", env: { ...process.env, CDXGEN_DEBUG_MODE: "" } },
      );
      assert.strictEqual(result.status, 0, result.stderr);
      const scan = { bomJson: JSON.parse(readFileSync(outFile, "utf8")) };
      const marked = cryptoComponentsOf(scan.bomJson).filter((component) =>
        (component.properties || []).some(
          (property) => property.name === "cdx:crypto:testOnly",
        ),
      );
      assert.deepStrictEqual(
        marked.map((component) => component["bom-ref"]),
        [],
      );
    } finally {
      rmSync(tempDir, { force: true, recursive: true });
    }
  });

  it("keeps provides off below CycloneDX 1.6 and wires them at 1.6", async () => {
    // The component-type gate turns the crypto pass off below 1.6, so the
    // builder returns no assets and no rows at all.
    const builder = await createCryptoCertsBom(JOSE_FIXTURE, {
      multiProject: false,
      deep: true,
      includeCrypto: true,
      specVersion: 1.5,
      evidence: true,
    });
    assert.equal(cryptoComponentsOf(builder.bomJson).length, 0);
    for (const dependency of builder.dependencies || []) {
      assert.ok(!dependency.provides, "no provides row below 1.6");
    }
    const bomData = await createBom(JOSE_FIXTURE, {
      projectType: ["js"],
      includeCrypto: true,
      specVersion: 1.5,
      evidence: true,
      deep: true,
      installDeps: false,
    });
    for (const dependency of bomData.bomJson.dependencies || []) {
      assert.ok(!dependency.provides, "no provides row below 1.6");
    }
    // CycloneDX 1.6 is the first version with `provides`, so the wiring
    // applies there. The full-schema check stays at 1.7: the source analysis
    // carries algorithmProperties.algorithmFamily, a 1.7 field, on every
    // version, which the 1.6 schema rejects independently of this change.
    // The references the wiring adds are checked against the 1.6 document.
    const bomData16 = await createBom(JOSE_FIXTURE, {
      projectType: ["js"],
      includeCrypto: true,
      specVersion: 1.6,
      evidence: true,
      deep: true,
      installDeps: false,
    });
    const subjectRef16 = bomData16.bomJson.metadata?.component?.["bom-ref"];
    const row16 = (bomData16.bomJson.dependencies || []).find(
      (dependency) => dependency.ref === subjectRef16,
    );
    assert.ok(row16?.provides?.length, "the subject provides crypto at 1.6");
    assert.equal(validateRefs(bomData16.bomJson), true);
  });

  it("gates the wiring on the spec version the same way everywhere", () => {
    assert.equal(specVersionAllowsProvides(1.5), false);
    assert.equal(specVersionAllowsProvides(1.6), true);
    assert.equal(specVersionAllowsProvides(1.7), true);
    assert.equal(
      specVersionAllowsProvides(undefined),
      true,
      "an unset version is the default spec version",
    );
    const components = [{ type: "cryptographic-asset", "bom-ref": "crypto/a" }];
    assert.equal(
      subjectCryptoProvidesRow("app", components, [], 1.5),
      undefined,
    );
    assert.deepStrictEqual(
      subjectCryptoProvidesRow("app", components, [], undefined),
      { ref: "app", provides: ["crypto/a"] },
    );
  });

  it("lists only the crypto assets, once each, on the single-type route", async () => {
    for (const specVersion of [1.6, 1.7]) {
      const bomData = await createBom(JOSE_FIXTURE, {
        projectType: ["js"],
        includeCrypto: true,
        specVersion,
        evidence: true,
        deep: true,
        installDeps: false,
      });
      const bomJson = bomData.bomJson;
      const subjectRef = bomJson.metadata?.component?.["bom-ref"];
      const cryptoRefs = new Set(
        cryptoComponentsOf(bomJson).map((component) => component["bom-ref"]),
      );
      const rows = (bomJson.dependencies || []).filter(
        (dependency) => dependency.ref === subjectRef,
      );
      assert.equal(rows.length, 1, `one subject row at ${specVersion}`);
      const provides = rows[0].provides || [];
      assert.equal(
        new Set(provides).size,
        provides.length,
        "no ref is listed twice",
      );
      for (const ref of provides) {
        assert.ok(cryptoRefs.has(ref), `${ref} is a crypto asset`);
      }
    }
  });

  it("lists only the crypto assets, once each, on the multi-type route", () => {
    const components = [
      { type: "library", "bom-ref": "pkg:npm/dep@1.0.0", name: "dep" },
      { type: "cryptographic-asset", "bom-ref": "crypto/a", name: "a" },
      { type: "cryptographic-asset", "bom-ref": "crypto/b", name: "b" },
      { type: "cryptographic-asset", "bom-ref": "crypto/c", name: "c" },
    ];
    const parentComponent = {
      type: "application",
      "bom-ref": "pkg:npm/app@1.0.0",
      name: "app",
    };
    const dependencies = [
      { ref: "pkg:npm/dep@1.0.0", provides: ["crypto/c"] },
      { ref: "pkg:npm/app@1.0.0", dependsOn: ["pkg:npm/dep@1.0.0"] },
    ];
    const run = (specVersion) =>
      dedupeBom(
        { includeCrypto: true, specVersion },
        structuredClone(components),
        parentComponent,
        structuredClone(dependencies),
      ).bomJson.dependencies.find(
        (dependency) => dependency.ref === "pkg:npm/app@1.0.0",
      );
    for (const specVersion of [1.6, 1.7, undefined]) {
      assert.deepStrictEqual(
        [...run(specVersion).provides].sort(),
        ["crypto/a", "crypto/b"],
        `the subject provides what no library does at ${specVersion}`,
      );
    }
    assert.ok(!run(1.5).provides, "no provides row at 1.5");
  });
});
