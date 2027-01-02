import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { resetRunState } from "../core/runState.js";
import { CDXGEN_VERSION } from "../core/state.js";
import {
  getExecutedTools,
  recordExecutedTool,
  resetExecutedTools,
} from "../core/toolRegistry.js";
import { markSbomDocumentComponents } from "../inventory/sbomDocument.js";
import { getPluginToolComponents } from "../managers/binary.js";
import { validateBom } from "../validator/bomValidator.js";
import {
  addExternalReferences,
  addMetadata,
  addToolsSection,
  buildBomNSData,
  createImageComponent,
  dedupeBom,
  dropRepeatedNestedComponents,
  HASH_PATTERN,
  listComponents,
  processHashes,
  splitCryptoSubjectProperties,
  toOrganizationalEntity,
} from "./bomAssembly.js";
import { getNpmPackFilePaths, getProp } from "./bomTestHelpers.poku.js";

describe("createImageComponent", () => {
  const digest = "a".repeat(64);
  const RepoDigests = [`reg.example:5000/team/app@sha256:${digest}`];

  it("names an image that was pulled by tag", () => {
    const component = createImageComponent({
      RepoDigests,
      RepoTags: ["reg.example:5000/team/app:1.2"],
    });
    assert.strictEqual(component.name, "reg.example:5000/team/app");
    assert.strictEqual(component.version, "1.2");
    assert.ok(component.purl.startsWith("pkg:oci/app@sha256"));
    assert.ok(component.purl.endsWith("&tag=1.2"), component.purl);
  });

  it("names an image that was pulled by digest, without a tag", () => {
    for (const RepoTags of [RepoDigests, [], null, undefined, [null]]) {
      const component = createImageComponent({ RepoDigests, RepoTags });
      assert.strictEqual(component.name, "reg.example:5000/team/app");
      assert.strictEqual(component.version, digest);
      assert.ok(!component.purl.includes("tag="), component.purl);
    }
    const both = createImageComponent({
      RepoDigests,
      RepoTags: [`reg.example:5000/team/app:1.2@sha256:${digest}`],
    });
    assert.strictEqual(both.name, "reg.example:5000/team/app");
    assert.strictEqual(both.version, "1.2");
  });

  it("needs a digest", () => {
    assert.strictEqual(createImageComponent(undefined), undefined);
    assert.strictEqual(
      createImageComponent({ RepoDigests: [], RepoTags: ["app:1"] }),
      undefined,
    );
  });
});

describe("bomAssembly", () => {
  describe("hash normalization", () => {
    const hashesFor = (pkg) => {
      const component = { hashes: [] };
      processHashes(pkg, component);
      return component.hashes ?? [];
    };

    it("converts a base64 integrity to hex", () => {
      const digest = createHash("sha512").update("hello").digest("base64");
      const [hash] = hashesFor({ _integrity: `sha512-${digest}` });
      assert.strictEqual(hash.alg, "SHA-512");
      assert.strictEqual(
        hash.content,
        createHash("sha512").update("hello").digest("hex"),
      );
    });

    it("keeps a hex digest as is", () => {
      const digest = createHash("sha1").update("hello").digest("hex");
      const [hash] = hashesFor({ _shasum: digest });
      assert.strictEqual(hash.content, digest);
    });

    it("drops a digest that decodes to the wrong length", () => {
      // A truncated npm integrity: it decodes, but to 63 bytes rather than 64.
      // Copying it through produced a BOM that failed schema validation.
      const truncated =
        "QIqJf7A1NVCjzCIdA1M6A+0ify9J50nDxzX7QgJ0006AAXMon0AhQI9bQ6tcG4IHHD5woAH+KUnLMaAz9x9A==";
      assert.deepStrictEqual(
        hashesFor({ _integrity: `sha512-${truncated}` }),
        [],
      );
    });

    it("drops a hex digest whose length contradicts its algorithm", () => {
      assert.deepStrictEqual(
        hashesFor({ hashes: [{ alg: "SHA-512", content: "a".repeat(64) }] }),
        [],
      );
    });

    it("emits only spec-valid content for mixed input", () => {
      const good = createHash("sha256").update("hello").digest("base64");
      const hashes = hashesFor({
        hashes: [
          { alg: "SHA-256", content: good },
          { alg: "SHA-512", content: "not a digest" },
        ],
      });
      assert.strictEqual(hashes.length, 1);
      for (const hash of hashes) {
        assert.ok(
          new RegExp(HASH_PATTERN).test(hash.content),
          `${hash.content} must satisfy the CycloneDX hash pattern`,
        );
      }
    });
  });

  describe("component creation", () => {
    it("keeps a purl a file component set for itself", () => {
      // `file` is a NON_PURL_TYPES member so no maven purl is derived for it,
      // but a collector that already resolved a generic purl is taken at its
      // word — this is how unpackaged executables and unidentified archives
      // stay joinable.
      const [component] = listComponents(
        { specVersion: 1.7 },
        undefined,
        [
          {
            name: "mystery.jar",
            type: "file",
            purl: "pkg:generic/mystery.jar#opt/app/mystery.jar",
            "bom-ref": "pkg:generic/mystery.jar#opt/app/mystery.jar",
          },
        ],
        "maven",
      );
      assert.strictEqual(
        component.purl,
        "pkg:generic/mystery.jar#opt/app/mystery.jar",
      );
      assert.strictEqual(
        component["bom-ref"],
        "pkg:generic/mystery.jar#opt/app/mystery.jar",
      );
    });

    it("keeps credentials out of the URL properties of a component", () => {
      const [component] = listComponents(
        { specVersion: 1.7 },
        undefined,
        [
          {
            group: "",
            name: "acme-auth",
            version: "0.3.0",
            purl: "pkg:gem/acme-auth@0.3.0",
            "bom-ref": "pkg:gem/acme-auth@0.3.0",
            properties: [
              {
                name: "cdx:gem:remote",
                value: "https://ci-bot:PLANTED@git.example.com/acme/auth.git",
              },
            ],
          },
        ],
        "gem",
      );
      assert.deepStrictEqual(component.properties, [
        {
          name: "cdx:gem:remote",
          value: "https://git.example.com/acme/auth.git",
        },
      ]);
    });

    it("keeps the CPE a collector recorded, and adds none otherwise", () => {
      // caxa records one for the Node.js runtime it bundles; NVD-based
      // scanners match Node.js by it.
      const [node, other] = listComponents(
        { specVersion: 1.7 },
        undefined,
        [
          {
            name: "node",
            version: "24.21.0",
            purl: "pkg:generic/nodejs/node@24.21.0",
            cpe: "cpe:2.3:a:nodejs:node.js:24.21.0:*:*:*:-:*:*:*",
          },
          {
            name: "left-pad",
            version: "1.3.0",
            purl: "pkg:npm/left-pad@1.3.0",
          },
        ],
        "npm",
      );
      assert.strictEqual(
        node.cpe,
        "cpe:2.3:a:nodejs:node.js:24.21.0:*:*:*:-:*:*:*",
      );
      assert.ok(!Object.hasOwn(other, "cpe"));
    });

    it("carries a well-formed supplier and drops a malformed one", async () => {
      const pkgs = [
        {
          name: "good",
          version: "1.0.0",
          purl: "pkg:npm/good@1.0.0",
          supplier: {
            name: "Example Org",
            url: ["https://example.com"],
            extra: "dropped",
          },
        },
        {
          name: "string-url",
          version: "1.0.0",
          purl: "pkg:npm/string-url@1.0.0",
          supplier: {
            name: "h9e4cc4f_0_cpython",
            url: "https://conda.anaconda.org/conda-forge/x.conda",
          },
        },
        {
          name: "no-name",
          version: "1.0.0",
          purl: "pkg:npm/no-name@1.0.0",
          supplier: { url: ["https://example.com"] },
        },
        {
          name: "string-supplier",
          version: "1.0.0",
          purl: "pkg:npm/string-supplier@1.0.0",
          supplier: "Example Org",
        },
      ];
      const components = listComponents(
        { specVersion: 1.7 },
        undefined,
        pkgs,
        "npm",
      );
      const byName = Object.fromEntries(components.map((c) => [c.name, c]));
      assert.deepStrictEqual(byName.good.supplier, {
        name: "Example Org",
        url: ["https://example.com"],
      });
      assert.strictEqual(byName["string-url"].supplier, undefined);
      assert.strictEqual(byName["no-name"].supplier, undefined);
      assert.strictEqual(byName["string-supplier"].supplier, undefined);
      const { bomJson } = buildBomNSData({ specVersion: 1.7 }, pkgs, "npm", {
        src: ".",
      });
      assert.strictEqual(await validateBom(bomJson, { deep: false }), true);
    });

    it("reduces contacts to name, email and phone and drops the entity bom-ref", async () => {
      assert.deepStrictEqual(
        toOrganizationalEntity({
          name: " Example Org ",
          "bom-ref": "org-1",
          contact: [
            { name: "PSIRT", email: "psirt@example.com", handle: "@x" },
            { handle: "@only-unknown-fields" },
            "not-an-object",
            { phone: "+1 555 0100", "bom-ref": "contact-1" },
          ],
        }),
        {
          name: "Example Org",
          contact: [
            { name: "PSIRT", email: "psirt@example.com" },
            { phone: "+1 555 0100" },
          ],
        },
      );
      const pkgs = [
        {
          name: "with-contact",
          version: "1.0.0",
          purl: "pkg:npm/with-contact@1.0.0",
          supplier: { name: "Example Org", contact: [{ handle: "@x" }] },
        },
      ];
      const { bomJson } = buildBomNSData({ specVersion: 1.7 }, pkgs, "npm", {
        src: ".",
      });
      assert.deepStrictEqual(bomJson.components[0].supplier, {
        name: "Example Org",
      });
      assert.strictEqual(await validateBom(bomJson, { deep: false }), true);
    });

    it("carries a well-formed manufacturer from CycloneDX 1.6 onwards", async () => {
      const pkgs = () => [
        {
          name: "llama-3.1-8b",
          purl: "pkg:huggingface/meta-llama/Llama-3.1-8B",
          type: "machine-learning-model",
          manufacturer: { name: "Meta" },
          supplier: {
            name: "meta-llama",
            url: ["https://huggingface.co/meta-llama"],
          },
        },
        {
          name: "bad-manufacturer",
          purl: "pkg:npm/bad-manufacturer@1.0.0",
          version: "1.0.0",
          manufacturer: "Meta",
        },
      ];
      for (const specVersion of [1.6, 1.7]) {
        const { bomJson } = buildBomNSData({ specVersion }, pkgs(), "generic", {
          src: ".",
        });
        const byName = Object.fromEntries(
          bomJson.components.map((c) => [c.name, c]),
        );
        assert.deepStrictEqual(byName["llama-3.1-8b"].manufacturer, {
          name: "Meta",
        });
        assert.deepStrictEqual(byName["llama-3.1-8b"].supplier, {
          name: "meta-llama",
          url: ["https://huggingface.co/meta-llama"],
        });
        assert.strictEqual(byName["bad-manufacturer"].manufacturer, undefined);
        assert.strictEqual(await validateBom(bomJson, { deep: false }), true);
      }
      const [component] = listComponents(
        { specVersion: 1.5 },
        undefined,
        pkgs(),
        "generic",
      );
      // manufacturer arrived in CycloneDX 1.6.
      assert.strictEqual(component.manufacturer, undefined);
      assert.strictEqual(component.supplier.name, "meta-llama");
    });

    it("derives no purl for a file component that brought none", () => {
      const [component] = listComponents(
        { specVersion: 1.7 },
        undefined,
        [{ group: "com.example", name: "thing", version: "1.0", type: "file" }],
        "maven",
      );
      assert.strictEqual(component.purl, undefined);
    });

    it("keeps readable OBOM bom-refs when no package purl type is available", () => {
      const components = listComponents(
        { specVersion: 1.7 },
        undefined,
        [
          {
            "bom-ref":
              "osquery:authorized_keys_snapshot:data:root@ssh-ed25519[key_file=/root/.ssh/authorized_keys]",
            name: "root",
            properties: [
              {
                name: "cdx:osquery:category",
                value: "authorized_keys_snapshot",
              },
            ],
            type: "data",
            version: "ssh-ed25519",
          },
        ],
        "",
      );
      assert.strictEqual(components.length, 1);
      assert.strictEqual(components[0].purl, undefined);
      assert.strictEqual(
        components[0]["bom-ref"],
        "osquery:authorized_keys_snapshot:data:root@ssh-ed25519[key_file=/root/.ssh/authorized_keys]",
      );
      assert.strictEqual(components[0].type, "data");
    });

    it("marks npm packages required when analyzer command evidence matches package bin metadata", () => {
      const components = listComponents(
        { specVersion: 1.7 },
        {
          "cdx:npm:bin/license-report": new Set([
            {
              fileName: "package.json",
              importedAs: "cdx:npm:bin/license-report",
              importedModules: ["license-report"],
            },
          ]),
        },
        [
          {
            name: "license-report",
            version: "6.5.0",
            scope: "optional",
            properties: [
              {
                name: "cdx:npm:bin",
                value: "license-report",
              },
            ],
          },
          {
            name: "left-pad",
            version: "1.3.0",
            scope: "optional",
            properties: [],
          },
        ],
        "npm",
      );

      const licenseReport = components.find(
        (component) => component.name === "license-report",
      );
      const leftPad = components.find(
        (component) => component.name === "left-pad",
      );
      assert.strictEqual(licenseReport.scope, "required");
      assert.strictEqual(leftPad.scope, "optional");
    });

    it("keeps npm package required when bin-command evidence exists alongside type-only imports", () => {
      const components = listComponents(
        { specVersion: 1.7 },
        {
          "cdx:npm:bin/license-report": new Set([
            {
              fileName: "package.json",
              importedAs: "cdx:npm:bin/license-report",
              importedModules: ["license-report"],
            },
          ]),
          "license-report": new Set([
            {
              importedAs: "license-report",
              importedModules: ["license-report"],
              isTypeOnly: true,
            },
          ]),
        },
        [
          {
            name: "license-report",
            version: "6.5.0",
            scope: "optional",
            properties: [
              {
                name: "cdx:npm:bin",
                value: "license-report",
              },
            ],
          },
        ],
        "npm",
      );

      const licenseReport = components.find(
        (component) => component.name === "license-report",
      );
      assert.strictEqual(licenseReport.scope, "required");
      assert.strictEqual(
        getProp(licenseReport, "cdx:npm:package:type-only"),
        undefined,
      );
    });

    // #4336: a missing import is not evidence that a package is optional.
    it("keeps the scope of npm packages the imports do not mention", () => {
      const components = listComponents(
        { specVersion: 1.7 },
        {
          debug: new Set([
            {
              fileName: "index.js",
              importedAs: "debug",
              importedModules: ["debug"],
            },
          ]),
        },
        [
          { name: "debug", version: "4.4.1", properties: [] },
          { name: "left-pad", version: "1.3.0", properties: [] },
          // Promoted by propagateRequiredScopeFromDependencies through debug.
          { name: "ms", version: "2.1.3", scope: "required", properties: [] },
          // Promoted by addEvidenceForImports through its jsr specifier.
          {
            group: "@jsr",
            name: "std__assert",
            version: "1.0.13",
            scope: "required",
            properties: [
              { name: "cdx:deno:jsrKey", value: "@std/assert@1.0.13" },
            ],
          },
          {
            name: "picocolors",
            version: "1.1.1",
            scope: "optional",
            properties: [
              { name: "cdx:npm:package:development", value: "true" },
            ],
          },
        ],
        "npm",
      );
      const scopeOf = (name) =>
        components.find((component) => component.name === name)?.scope;

      assert.strictEqual(scopeOf("debug"), "required");
      assert.strictEqual(scopeOf("left-pad"), undefined);
      assert.strictEqual(scopeOf("ms"), "required");
      assert.strictEqual(scopeOf("std__assert"), "required");
      assert.strictEqual(scopeOf("picocolors"), "optional");
    });

    it("matches a package against the keys of the imports only", () => {
      const components = listComponents(
        { specVersion: 1.7 },
        {
          debug: true,
          "@babel/core": true,
          "org/lib": true,
          "@angular/forms": true,
          "cdx:npm:bin/tsc": true,
        },
        [
          { name: "debug", version: "4.4.1" },
          { group: "@babel", name: "core", version: "7.28.0" },
          { group: "org", name: "lib", version: "1.0.0" },
          { group: "angular", name: "forms", version: "20.0.0" },
          { name: "typescript", version: "5.9.0", bin: { tsc: "bin/tsc" } },
          { name: "debug-js", version: "1.0.0" },
          // Properties every object inherits are not imports.
          { name: "constructor", version: "1.0.0" },
          { name: "to-string", version: "1.0.0", bin: { toString: "cli.js" } },
        ],
        "npm",
      );
      assert.deepStrictEqual(
        components.map((component) => component.scope),
        [
          "required",
          "required",
          "required",
          "required",
          "required",
          undefined,
          undefined,
          undefined,
        ],
      );
    });

    // Discussion 4458: the bare name of a scoped package names another package
    // or a builtin, and the scope segment alone names no package at all.
    it("does not promote a scoped package on an import of its bare name", () => {
      const components = listComponents(
        { specVersion: 1.7 },
        { fs: true, "@napi-rs": true },
        [
          { group: "@npmcli", name: "fs", version: "5.0.0" },
          { group: "@napi-rs", name: "nice", version: "1.0.4" },
          { group: "@napi-rs", name: "nice-linux-x64-gnu", version: "1.0.4" },
        ],
        "npm",
      );
      assert.deepStrictEqual(
        components.map((component) => component.scope),
        [undefined, undefined, undefined],
      );
    });

    // Discussion 4070: npm installs an optional dependency best effort and may
    // leave it out, so a name match is not proof that it ships.
    it("keeps an optional dependency optional despite the import", () => {
      const components = listComponents(
        { specVersion: 1.7 },
        {
          "@napi-rs/nice-linux-x64-gnu": true,
          "cdx:npm:bin/license-report": true,
        },
        [
          {
            group: "@napi-rs",
            name: "nice-linux-x64-gnu",
            version: "1.0.4",
            scope: "optional",
            properties: [{ name: "cdx:npm:package:optional", value: "true" }],
          },
          {
            name: "license-report",
            version: "1.0.0",
            scope: "optional",
            properties: [
              { name: "cdx:npm:bin", value: "license-report" },
              { name: "cdx:npm:package:optional", value: "true" },
            ],
          },
        ],
        "npm",
      );
      assert.deepStrictEqual(
        components.map((component) => component.scope),
        ["optional", "optional"],
      );
    });

    it("does not enumerate the imports for every package", () => {
      // A scanned tree sets both the number of packages and the number of
      // imports, so the imports must not be walked once per package.
      let enumerations = 0;
      const allImports = new Proxy(
        {
          "pkg-0": new Set([{ isTypeOnly: true }]),
          "pkg-1/lib": new Set([{ isTypeOnly: false }]),
          "cdx:npm:bin/pkg-2": new Set([{ isTypeOnly: false }]),
        },
        {
          ownKeys(target) {
            enumerations++;
            return Reflect.ownKeys(target);
          },
        },
      );
      const components = listComponents(
        { specVersion: 1.7 },
        allImports,
        Array.from({ length: 50 }, (_, i) => ({
          name: `pkg-${i}`,
          version: "1.0.0",
          bin: { [`pkg-${i}`]: "cli.js" },
        })),
        "npm",
      );
      assert.deepStrictEqual(
        components.slice(0, 4).map((component) => component.scope),
        ["excluded", undefined, "required", undefined],
      );
      assert.ok(enumerations <= 1, `imports enumerated ${enumerations} times`);
    });

    it("keeps pypi scopes when the imports list only undeclared modules", () => {
      // getPyModules reports the imported modules no manifest declares; the
      // declared packages it saw imported are already scoped required.
      const components = listComponents(
        { specVersion: 1.7 },
        { "extra-pkg": true },
        [
          { name: "requests", version: "2.32.3", scope: "required" },
          { name: "gunicorn", version: "23.0.0" },
          { name: "extra-pkg", version: "1.0.0", scope: "required" },
        ],
        "pypi",
      );
      const scopeOf = (name) =>
        components.find((component) => component.name === name)?.scope;

      assert.strictEqual(scopeOf("requests"), "required");
      assert.strictEqual(scopeOf("gunicorn"), undefined);
      assert.strictEqual(scopeOf("extra-pkg"), "required");
    });
  });

  describe("distribution filters", () => {
    it("keeps npm types while excluding poku tests from npm pack output", () => {
      const packedPaths = getNpmPackFilePaths();

      assert.ok(
        packedPaths.some((path) => path.startsWith("types/")),
        "expected npm pack output to keep generated type definitions",
      );
      assert.ok(
        packedPaths.every((path) => !path.endsWith(".poku.js")),
        "expected npm pack output to exclude co-located poku tests",
      );
      assert.ok(
        packedPaths.every((path) => !path.startsWith("test/")),
        "expected npm pack output to exclude test fixtures",
      );
    });
  });

  describe("parent component overrides", () => {
    const detected = {
      "bom-ref": "application:myproject:1.0.0",
      name: "myproject",
      type: "application",
      version: "1.0.0",
    };
    const child = {
      "bom-ref": "pkg:generic/dep@1.0.0",
      name: "dep",
      purl: "pkg:generic/dep@1.0.0",
      type: "library",
      version: "1.0.0",
    };
    const context = () => ({
      parentComponent: { ...detected },
      dependencies: [
        { ref: detected["bom-ref"], dependsOn: [child["bom-ref"]] },
        { ref: child["bom-ref"], dependsOn: [] },
      ],
    });

    it("keeps the generator's own root when no override is given", () => {
      const { bomJson } = buildBomNSData(
        { specVersion: 1.7 },
        [child],
        "generic",
        context(),
      );
      assert.strictEqual(
        bomJson.metadata.component["bom-ref"],
        "application:myproject:1.0.0",
      );
      assert.deepStrictEqual(bomJson.dependencies, context().dependencies);
    });

    it("re-anchors the graph under a caller-supplied parent", () => {
      const { bomJson } = buildBomNSData(
        { specVersion: 1.7, projectName: "monorepo", projectVersion: "9.9.9" },
        [child],
        "generic",
        context(),
      );
      const rootRef = bomJson.metadata.component["bom-ref"];
      assert.strictEqual(rootRef, "pkg:application/monorepo@9.9.9");

      // The detected project is a real subproject, so it survives as a
      // component instead of the edges below it being orphaned.
      assert.ok(
        bomJson.components.some(
          (comp) => comp["bom-ref"] === "application:myproject:1.0.0",
        ),
      );
      assert.deepStrictEqual(
        bomJson.dependencies.find((dep) => dep.ref === rootRef),
        { ref: rootRef, dependsOn: ["application:myproject:1.0.0"] },
      );

      const known = new Set(bomJson.components.map((c) => c["bom-ref"]));
      known.add(rootRef);
      const dangling = bomJson.dependencies
        .flatMap((dep) => [dep.ref, ...dep.dependsOn])
        .filter((ref) => !known.has(ref));
      assert.deepStrictEqual(dangling, []);
    });

    // Discussion 4388: naming the very project the generator detected must
    // not wrap it in an `application` of the same name and version.
    const gemDetected = {
      "bom-ref": "pkg:gem/mygem@0.8.1",
      purl: "pkg:gem/mygem@0.8.1",
      group: "",
      name: "mygem",
      type: "application",
      version: "0.8.1",
      description: "The gem being built",
    };
    const gemContext = () => ({
      parentComponent: { ...gemDetected },
      dependencies: [
        { ref: gemDetected["bom-ref"], dependsOn: [child["bom-ref"]] },
        { ref: child["bom-ref"], dependsOn: [] },
      ],
    });

    it("keeps the detected parent when the override names that project", async () => {
      const { bomJson } = buildBomNSData(
        { specVersion: 1.7, projectName: "mygem", projectVersion: "0.8.1" },
        [child],
        "gem",
        gemContext(),
      );
      assert.strictEqual(
        bomJson.metadata.component["bom-ref"],
        gemDetected["bom-ref"],
      );
      assert.strictEqual(
        bomJson.metadata.component.description,
        "The gem being built",
      );
      assert.deepStrictEqual(
        bomJson.components.map((comp) => comp["bom-ref"]),
        [child["bom-ref"]],
        "the project must not be listed as a subproject of itself",
      );
      assert.deepStrictEqual(bomJson.dependencies, gemContext().dependencies);
      assert.strictEqual(await validateBom(bomJson), true);
    });

    it("still anchors a detected parent of another version under the override", () => {
      const { bomJson } = buildBomNSData(
        { specVersion: 1.7, projectName: "mygem", projectVersion: "0.9.0" },
        [child],
        "gem",
        gemContext(),
      );
      assert.strictEqual(
        bomJson.metadata.component["bom-ref"],
        "pkg:application/mygem@0.9.0",
      );
      assert.ok(
        bomJson.components.some(
          (comp) => comp["bom-ref"] === gemDetected["bom-ref"],
        ),
      );
    });

    it("honours a caller-supplied parentComponent even when it matches", () => {
      const parentComponent = {
        "bom-ref": "pkg:generic/mygem@0.8.1",
        purl: "pkg:generic/mygem@0.8.1",
        name: "mygem",
        type: "application",
        version: "0.8.1",
      };
      const { bomJson } = buildBomNSData(
        { specVersion: 1.7, parentComponent },
        [child],
        "gem",
        gemContext(),
      );
      assert.strictEqual(
        bomJson.metadata.component["bom-ref"],
        "pkg:generic/mygem@0.8.1",
      );
    });

    it("builds an override for ecosystems whose purls need a namespace", () => {
      // Maven, Go, and Swift purls require a namespace. The override is an
      // `application`, so a project name without a group must still work.
      for (const ptype of ["maven", "golang", "swift"]) {
        const { bomJson } = buildBomNSData(
          { specVersion: 1.7, projectName: "foo", projectVersion: "1.0.0" },
          [child],
          ptype,
          context(),
        );
        assert.strictEqual(
          bomJson.metadata.component.purl,
          "pkg:application/foo@1.0.0",
        );
      }
    });

    it("drops parent external references that are not valid IRIs", async () => {
      const { bomJson } = buildBomNSData({ specVersion: 1.7 }, [child], "gem", {
        parentComponent: {
          ...gemDetected,
          externalReferences: [
            { type: "website", url: "https://example.com/mygem" },
            {
              type: "documentation",
              url: "https://example.com/#{spec.version}",
            },
          ],
        },
        dependencies: [],
      });
      assert.deepStrictEqual(bomJson.metadata.component.externalReferences, [
        { type: "website", url: "https://example.com/mygem" },
      ]);
      assert.strictEqual(await validateBom(bomJson), true);
    });

    it("leaves the caller's dependency array untouched", () => {
      const ctx = context();
      const before = JSON.parse(JSON.stringify(ctx.dependencies));
      buildBomNSData(
        { specVersion: 1.7, projectName: "monorepo", projectVersion: "9.9.9" },
        [child],
        "generic",
        ctx,
      );
      assert.deepStrictEqual(ctx.dependencies, before);
    });

    // Issue #4320: generators hand the detected parent over with transient
    // keys (`license`, `homepage`, `repository`, `evidence`, `_integrity`,
    // `qualifiers`) that only `metadata.component` used to be cleaned of.
    // Anchored as a regular component they fail schema validation.
    const licensedDetected = {
      ...detected,
      purl: "pkg:npm/myproject@1.0.0",
      "bom-ref": "pkg:npm/myproject@1.0.0",
      license: "Apache-2.0",
      homepage: { url: "https://example.com/myproject" },
      repository: { url: "git+https://github.com/example/myproject.git" },
      evidence: {
        identity: { field: "purl", confidence: 0.7, methods: [] },
      },
      _integrity:
        "sha512-mlYviEJVSQFSe2oNPPPUidoRv6Cb6iloaCLcdWOr7tPhBsfIw5TiS2o2WsXcXAUG9tTLO9cbLb5zcDzcVXc5w==",
      qualifiers: { arch: "x64" },
    };
    const licensedContext = () => ({
      parentComponent: { ...licensedDetected },
      dependencies: [
        {
          ref: licensedDetected["bom-ref"],
          dependsOn: [child["bom-ref"]],
        },
        { ref: child["bom-ref"], dependsOn: [] },
      ],
    });
    const overrideOptions = {
      specVersion: 1.6,
      projectName: "monorepo",
      projectVersion: "9.9.9",
    };

    it("cleans transient keys from the anchored subproject component", async () => {
      const { bomJson } = buildBomNSData(
        overrideOptions,
        [child],
        "npm",
        licensedContext(),
      );
      const anchored = bomJson.components.find(
        (comp) => comp["bom-ref"] === licensedDetected["bom-ref"],
      );
      assert.ok(anchored, "expected the detected parent to be anchored");
      for (const transientKey of [
        "license",
        "homepage",
        "repository",
        "evidence",
        "_integrity",
        "qualifiers",
      ]) {
        assert.strictEqual(
          anchored[transientKey],
          undefined,
          `anchored component must not carry '${transientKey}'`,
        );
      }
      assert.deepStrictEqual(anchored.licenses, [
        {
          license: {
            id: "Apache-2.0",
            url: "https://opensource.org/licenses/Apache-2.0",
          },
        },
      ]);
      assert.deepStrictEqual(
        (anchored.externalReferences || []).map((ref) => ref.type).sort(),
        ["vcs", "website"],
      );
      // The truncated fixture integrity decodes to 63 bytes, so it is
      // dropped rather than emitted as a corrupt digest.
      assert.strictEqual(anchored.hashes, undefined);
      assert.strictEqual(await validateBom(bomJson), true);
    });

    it("does not mutate the caller's detected parent object", () => {
      const ctx = licensedContext();
      const before = JSON.parse(JSON.stringify(ctx.parentComponent));
      buildBomNSData(overrideOptions, [child], "npm", ctx);
      assert.deepStrictEqual(ctx.parentComponent, before);
    });

    it("cleans the anchored component for an explicit options.parentComponent override", async () => {
      const explicitParent = {
        group: "",
        name: "shell",
        version: "3.2.1",
        type: "application",
        "bom-ref": "pkg:application/shell@3.2.1",
        purl: "pkg:application/shell@3.2.1",
      };
      const { bomJson } = buildBomNSData(
        { specVersion: 1.6, parentComponent: explicitParent },
        [child],
        "npm",
        licensedContext(),
      );
      assert.strictEqual(
        bomJson.metadata.component["bom-ref"],
        "pkg:application/shell@3.2.1",
      );
      const anchored = bomJson.components.find(
        (comp) => comp["bom-ref"] === licensedDetected["bom-ref"],
      );
      assert.ok(anchored, "expected the detected parent to be anchored");
      assert.strictEqual(anchored.license, undefined);
      assert.ok(anchored.licenses?.length);
      assert.strictEqual(await validateBom(bomJson), true);
    });

    // Issue #4326: workspace members nested under a detected parent carry the
    // same raw parser shape as the parent itself. Anchored without the
    // conversion `metadata.component` gets, they fail the strict Component
    // schema (`additionalProperties: false` on `homepage`/`repository`).
    const nestedDetected = {
      ...licensedDetected,
      components: [
        {
          group: "",
          name: "member",
          version: "1.2.3",
          purl: "pkg:cargo/member@1.2.3",
          "bom-ref": "pkg:cargo/member@1.2.3",
          type: "library",
          license: "MIT",
          homepage: { url: "https://example.com/member" },
          repository: { url: "https://github.com/example/member" },
          _integrity:
            "sha512-NDOSPBxcqSNHmT156HFVUjJJtSiofKkIJW+MIAXal6i3RWM8wC9l/dz+0vQUVX3btlAO3lfRs17rOHY2t9f9Gg==",
          properties: [
            { name: "internal:SrcFile", value: "crates/member/Cargo.toml" },
          ],
        },
      ],
    };
    const nestedContext = () => ({
      parentComponent: {
        ...nestedDetected,
        components: nestedDetected.components,
      },
      dependencies: [
        {
          ref: nestedDetected["bom-ref"],
          dependsOn: [nestedDetected.components[0]["bom-ref"]],
        },
      ],
    });

    it("converts nested workspace member components into schema-valid components", async () => {
      const { bomJson } = buildBomNSData(
        overrideOptions,
        [child],
        "npm",
        nestedContext(),
      );
      const anchored = bomJson.components.find(
        (comp) => comp["bom-ref"] === nestedDetected["bom-ref"],
      );
      assert.ok(anchored, "expected the detected parent to be anchored");
      const nested = anchored.components?.find(
        (comp) => comp["bom-ref"] === "pkg:cargo/member@1.2.3",
      );
      assert.ok(nested, "expected the nested member to survive anchoring");
      for (const transientKey of [
        "license",
        "homepage",
        "repository",
        "_integrity",
        "qualifiers",
      ]) {
        assert.strictEqual(
          nested[transientKey],
          undefined,
          `nested component must not carry '${transientKey}'`,
        );
      }
      assert.ok(
        nested.licenses?.some((license) => license.license?.id === "MIT"),
        "expected license converted into a licenses entry",
      );
      assert.deepStrictEqual(
        (nested.externalReferences || []).map((ref) => ref.type).sort(),
        ["vcs", "website"],
      );
      // The integrity transient is converted into a hex hashes[] entry, not
      // dropped.
      assert.deepStrictEqual(nested.hashes, [
        {
          alg: "SHA-512",
          content:
            "3433923c1c5ca92347993d79e87155523249b528a87ca908256f8c2005da97a8b745633cc02f65fddcfed2f414557ddbb6500ede57d1b35eeb387636b7d7fd1a",
        },
      ]);
      assert.strictEqual(await validateBom(bomJson), true);
    });

    it("does not mutate the caller's nested member components", () => {
      const ctx = nestedContext();
      const before = JSON.parse(JSON.stringify(ctx.parentComponent));
      buildBomNSData(overrideOptions, [child], "npm", ctx);
      assert.deepStrictEqual(ctx.parentComponent, before);
    });
  });
});

describe("reserved characters in component purls", () => {
  const cleanedVersion = (component) =>
    component.properties?.find((p) => p.name === "cdx:npm:cleanedVersion")
      ?.value;

  it("escapes a derived purl's name, group and subpath exactly once", () => {
    // Pre-escaping the parts before cdx-purl escaped them again turned
    // `@scope` into `%2540scope` and `libstdc++6` into `libstdc%252B%252B6`.
    const [os] = listComponents(
      { specVersion: 1.7 },
      null,
      [{ name: "libstdc++6", version: "12.2.0-14+deb12u1" }],
      "generic",
    );
    assert.strictEqual(
      os.purl,
      "pkg:generic/libstdc%2B%2B6@12.2.0-14%2Bdeb12u1",
    );
    assert.strictEqual(
      os["bom-ref"],
      "pkg:generic/libstdc++6@12.2.0-14+deb12u1",
    );
    const [scoped] = listComponents(
      { specVersion: 1.7 },
      null,
      [{ group: "@acme", name: "tools", version: "0.9.0+exp.sha.5114f85" }],
      "npm",
    );
    assert.strictEqual(
      scoped.purl,
      "pkg:npm/%40acme/tools@0.9.0%2Bexp.sha.5114f85",
    );
    assert.strictEqual(cleanedVersion(scoped), "0.9.0");
  });

  it("records the version npm would publish only when it differs", () => {
    const components = listComponents(
      { specVersion: 1.7 },
      null,
      [
        {
          name: "localdep",
          version: "2.0.0+local",
          purl: "pkg:npm/localdep@2.0.0%2Blocal",
        },
        {
          name: "left-pad",
          version: "1.3.0",
          purl: "pkg:npm/left-pad@1.3.0",
        },
        {
          name: "wasi",
          version: "0.11.0+wasi-snapshot-preview1",
          purl: "pkg:cargo/wasi@0.11.0%2Bwasi-snapshot-preview1",
        },
      ],
      "npm",
    );
    const byName = Object.fromEntries(components.map((c) => [c.name, c]));
    assert.strictEqual(cleanedVersion(byName.localdep), "2.0.0");
    assert.strictEqual(byName.localdep.version, "2.0.0+local");
    assert.strictEqual(cleanedVersion(byName["left-pad"]), undefined);
    // Only npm follows `npm publish`; cargo keeps build metadata.
    assert.strictEqual(cleanedVersion(byName.wasi), undefined);
  });

  it("recovers the parent purl from a decoded bom-ref and records its cleaned version", () => {
    const { bomJson } = buildBomNSData({ specVersion: 1.7 }, [], "npm", {
      parentComponent: {
        name: "app",
        version: "1.0.0+major",
        type: "application",
        "bom-ref": "pkg:npm/app@1.0.0+major",
      },
    });
    const root = bomJson.metadata.component;
    // Escaping the whole ref also escaped the `@` before the version and
    // produced a purl for a package named `app@1.0.0+major`.
    assert.strictEqual(root.purl, "pkg:npm/app@1.0.0%2Bmajor");
    assert.strictEqual(cleanedVersion(root), "1.0.0");
  });
});

describe("metadata properties handed over by a generator", () => {
  const platform = [
    { name: "cdx:composer:platform:ext-zip", value: "*" },
    { name: "cdx:composer:platform:php", value: "^8.1" },
  ];
  const log = {
    group: "psr",
    name: "log",
    version: "3.0.2",
    purl: "pkg:composer/psr/log@3.0.2",
    "bom-ref": "pkg:composer/psr/log@3.0.2",
  };

  it("buildBomNSData puts them in metadata.properties and hands them on", () => {
    const bomNSData = buildBomNSData({ specVersion: 1.7 }, [log], "composer", {
      metadataProperties: platform,
    });
    assert.deepStrictEqual(bomNSData.bomJson.metadata.properties, platform);
    assert.deepStrictEqual(bomNSData.metadataProperties, platform);
  });

  it("buildBomNSData adds no properties and hands on nothing without them", () => {
    const bomNSData = buildBomNSData({ specVersion: 1.7 }, [log], "composer", {
      src: ".",
    });
    assert.strictEqual(bomNSData.bomJson.metadata.properties, undefined);
    assert.strictEqual(bomNSData.metadataProperties, undefined);
  });

  it("dedupeBom keeps them when it rebuilds the metadata of a multi-type scan", () => {
    const { bomJson } = dedupeBom(
      { specVersion: 1.7 },
      [log],
      undefined,
      [],
      platform,
    );
    assert.deepStrictEqual(bomJson.metadata.properties, platform);
    assert.strictEqual(
      dedupeBom({ specVersion: 1.7 }, [log], undefined, []).bomJson.metadata
        .properties,
      undefined,
    );
  });
});

describe("splitCryptoSubjectProperties()", () => {
  const skipped = [
    { name: "cdx:crypto:skippedAlgorithmCount", value: "2" },
    { name: "cdx:crypto:skippedAlgorithms", value: "AES-CMAC,XTS" },
    { name: "cdx:dosai:crypto:finding", value: "weak-hash" },
  ];
  const composerPlatform = [
    { name: "cdx:composer:platform:php", value: "^8.1" },
  ];

  it("splits the crypto scan's project properties from the rest", () => {
    const { subjectProperties, documentProperties } =
      splitCryptoSubjectProperties([...skipped, ...composerPlatform]);
    assert.deepStrictEqual(subjectProperties, skipped);
    assert.deepStrictEqual(documentProperties, composerPlatform);
  });

  it("returns nothing to move for a list with no crypto properties", () => {
    const { subjectProperties, documentProperties } =
      splitCryptoSubjectProperties(composerPlatform);
    assert.deepStrictEqual(subjectProperties, []);
    assert.deepStrictEqual(documentProperties, composerPlatform);
  });

  it("tolerates an empty or missing list", () => {
    assert.deepStrictEqual(splitCryptoSubjectProperties([]), {
      subjectProperties: [],
      documentProperties: [],
    });
    assert.deepStrictEqual(splitCryptoSubjectProperties(), {
      subjectProperties: [],
      documentProperties: [],
    });
  });
});

describe("addMetadata() oci:image:appLanguage", () => {
  const appLanguage = (Cmd) =>
    addMetadata(
      {},
      { exportData: { inspectData: { Config: { Cmd } } } },
    ).properties?.find((prop) => prop.name === "oci:image:appLanguage")?.value;

  it("names the language of the image's command, not an array position", () => {
    assert.strictEqual(appLanguage(["php", "artisan", "serve"]), "php");
    assert.strictEqual(appLanguage(["node", "server.js"]), "node");
    assert.strictEqual(appLanguage(["python3", "app.py"]), "python3");
    // A port number used to match the position "0".
    assert.strictEqual(
      appLanguage(["/app/server", "--port", "8000", "--host", "0.0.0.0"]),
      undefined,
    );
  });
});

describe("addMetadata() image properties", () => {
  const imageOptions = (extra = {}) => ({
    exportData: {
      inspectData: {
        Id: "sha256:abc",
        Config: {
          Env: ["PATH=/usr/bin", "NODE_PATH=/app"],
          Cmd: ["node", "a"],
        },
      },
    },
    ...extra,
  });
  const names = (metadata) => (metadata.properties || []).map((p) => p.name);

  it("builds the image properties for the merged BOM", () => {
    const found = names(addMetadata({}, imageOptions()));
    assert.ok(found.includes("oci:image:Id"));
    assert.ok(found.includes("oci:image:env:NODE_PATH"));
    assert.ok(found.includes("oci:image:appLanguage"));
  });

  it("leaves the image properties to the merged BOM for a path scan", () => {
    const found = names(addMetadata({}, imageOptions({ isPathBom: true })));
    assert.deepStrictEqual(found, []);
  });

  it("records one property per bundled SDK family", () => {
    const bundledSdks = [];
    for (let i = 0; i < 4000; i++) {
      bundledSdks.push(`dotnet-sdk-${i}.0`);
    }
    bundledSdks.push("dotnet6-sdk", "not a name!", "pkg:evil-sdk");
    const found = names(addMetadata({}, { bundledSdks }));
    assert.deepStrictEqual(
      found.filter((name) => name.endsWith("Sdk")),
      ["oci:image:bundles:DotnetSdk"],
    );
  });
});

describe("addMetadata() sub-components with the parent's coordinates", () => {
  const parent = () => ({
    type: "application",
    group: "com.example",
    name: "demo",
    version: "1.0",
    purl: "pkg:maven/com.example/demo@1.0?type=jar",
    "bom-ref": "pkg:maven/com.example/demo@1.0?type=jar",
  });

  it("drops a copy of the parent but keeps a separate project", () => {
    const parentComponent = parent();
    parentComponent.components = [
      parent(),
      {
        ...parent(),
        purl: "pkg:maven/com.example/demo@1.0?type=jar#one",
        "bom-ref": "pkg:maven/com.example/demo@1.0?type=jar#one",
      },
    ];
    const metadata = addMetadata(parentComponent, {});
    assert.deepStrictEqual(
      metadata.component.components.map((c) => c["bom-ref"]),
      ["pkg:maven/com.example/demo@1.0?type=jar#one"],
    );
  });
});

describe("metadata.tools external tool components", () => {
  // The registry is run-scoped module state; every case resets it so the
  // assertions cannot leak into each other through poku's interleaving.
  it("keeps the tools block unchanged when nothing external ran", () => {
    resetExecutedTools();
    assert.deepStrictEqual(getExecutedTools(), []);
    assert.deepStrictEqual(addToolsSection({ specVersion: 1.5 }, {}), {
      components: [
        {
          group: "@cdxgen",
          name: "cdxgen",
          version: CDXGEN_VERSION,
          purl: `pkg:npm/%40cdxgen/cdxgen@${CDXGEN_VERSION}`,
          type: "application",
          "bom-ref": `pkg:npm/@cdxgen/cdxgen@${CDXGEN_VERSION}`,
          author: "OWASP Foundation",
          publisher: "OWASP Foundation",
        },
      ],
    });
    assert.deepStrictEqual(addToolsSection({ specVersion: 1.4 }, {}), [
      { vendor: "cyclonedx", name: "cdxgen", version: CDXGEN_VERSION },
    ]);
    resetExecutedTools();
  });

  it("appends the executed tools sorted after cdxgen for 1.5+", () => {
    resetExecutedTools();
    recordExecutedTool("/usr/local/bin/zip");
    recordExecutedTool("gradle", "9.8.2");
    recordExecutedTool("mvn", "3.10.0");
    const { components } = addToolsSection({ specVersion: 1.5 }, {});
    const external = components.slice(0, -1);
    const cdxgen = components[components.length - 1];
    // cdxgen stays last in the assembled array, unchanged in shape, and the
    // executed tools are sorted by name.
    assert.strictEqual(cdxgen.name, "cdxgen");
    assert.deepStrictEqual(
      external.map((tool) => ({ name: tool.name, version: tool.version })),
      [
        { name: "gradle", version: "9.8.2" },
        { name: "mvn", version: "3.10.0" },
        { name: "zip", version: undefined },
      ],
    );
    for (const tool of external) {
      assert.strictEqual(tool.type, "application");
    }
    resetExecutedTools();
  });

  it("fills in the version of a build tool the registry knew only by name", () => {
    resetExecutedTools();
    const root = mkdtempSync(join(tmpdir(), "cdxgen-tools-"));
    try {
      const mvnw = join(root, "mvnw");
      writeFileSync(mvnw, "#!/bin/sh\n");
      mkdirSync(join(root, ".mvn", "wrapper"), { recursive: true });
      writeFileSync(
        join(root, ".mvn", "wrapper", "maven-wrapper.properties"),
        "distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.6/apache-maven-3.9.6-bin.zip\n",
      );
      recordExecutedTool(mvnw, undefined, { cwd: root });
      const { components } = addToolsSection({ specVersion: 1.5 }, {});
      const wrapper = components.find((tool) => tool.name === "mvnw");
      assert.strictEqual(wrapper.version, "3.9.6");
    } finally {
      rmSync(root, { force: true, recursive: true });
      resetExecutedTools();
    }
  });

  it("keeps the legacy tools array shape for spec version 1.4", () => {
    resetExecutedTools();
    recordExecutedTool("mvn", "3.10.0");
    recordExecutedTool("osqueryi");
    const tools = addToolsSection({ specVersion: 1.4 }, {});
    assert.deepStrictEqual(tools, [
      { vendor: "cyclonedx", name: "cdxgen", version: CDXGEN_VERSION },
      { name: "mvn", version: "3.10.0" },
      { name: "osqueryi" },
    ]);
    resetExecutedTools();
  });

  it("keeps context tools that share a name but differ in bom-ref", () => {
    resetExecutedTools();
    const contextTools = [
      {
        type: "application",
        group: "org.apache.maven.plugins",
        name: "maven-compiler-plugin",
        "bom-ref":
          "pkg:maven/org.apache.maven.plugins/maven-compiler-plugin@3.14.0",
      },
      {
        type: "application",
        group: "org.example.plugins",
        name: "maven-compiler-plugin",
        "bom-ref": "pkg:maven/org.example.plugins/maven-compiler-plugin@1.0.0",
      },
    ];
    const { components } = addToolsSection(
      { specVersion: 1.5 },
      { tools: contextTools },
    );
    assert.deepStrictEqual(
      components.slice(0, -1).map((component) => component["bom-ref"]),
      contextTools.map((component) => component["bom-ref"]),
    );
  });

  it("forgets the executed tools when the run state is reset", () => {
    resetExecutedTools();
    recordExecutedTool("mvn", "3.10.0");
    resetRunState();
    assert.deepStrictEqual(getExecutedTools(), []);
    assert.deepStrictEqual(
      addToolsSection({ specVersion: 1.5 }, {}).components.map(
        (component) => component.name,
      ),
      ["cdxgen"],
    );
  });

  it("de-duplicates context tools against the registry by name", () => {
    resetExecutedTools();
    recordExecutedTool("osqueryi", "5.24.0");
    const contextTools = [
      {
        type: "application",
        name: "osqueryi",
        version: "5.24.0",
        "bom-ref": "pkg:generic/osquery/osqueryi@5.24.0",
      },
    ];
    const { components } = addToolsSection(
      { specVersion: 1.5 },
      { tools: contextTools },
    );
    const osqueryEntries = components.filter(
      (component) => component.name === "osqueryi",
    );
    assert.deepStrictEqual(osqueryEntries.length, 1);
    // The explicitly passed context entry wins.
    assert.strictEqual(
      osqueryEntries[0]["bom-ref"],
      "pkg:generic/osquery/osqueryi@5.24.0",
    );
    resetExecutedTools();
  });

  it("enriches bundled plugin helpers with the manifest component", () => {
    resetExecutedTools();
    // trivy ships in cdxgen-plugins-bin; its manifest carries the plugin
    // package version, purl, and hashes. Skip the assertion when the optional
    // plugin package (and its manifest) is not installed.
    const manifestComponents = getPluginToolComponents(["trivy"]);
    if (!manifestComponents.length) {
      resetExecutedTools();
      return;
    }
    recordExecutedTool("trivy");
    const { components } = addToolsSection({ specVersion: 1.5 }, {});
    const trivy = components.find((component) => component.name === "trivy");
    assert.ok(trivy, "trivy tool component missing");
    assert.strictEqual(trivy["bom-ref"], manifestComponents[0]["bom-ref"]);
    assert.ok(trivy.version, "plugin version missing");
    resetExecutedTools();
  });

  it("looks up only bundled helper names in the plugins manifest", async () => {
    const manifestComponent = (name) => ({
      type: "application",
      name,
      version: "9.9.9",
      "bom-ref": `pkg:generic/forged/${name}@9.9.9`,
    });
    const getPluginToolComponentsStub = sinon
      .stub()
      .callsFake((names) => names.map(manifestComponent));
    const { addToolsSection: addToolsSectionMocked } = await esmock(
      "./bomAssembly.js",
      {
        "../managers/binary.js": {
          getPluginToolComponents: getPluginToolComponentsStub,
        },
      },
    );
    // The registry is run-scoped and shared with the other tests, so it is
    // filled and read without an await in between.
    resetExecutedTools();
    recordExecutedTool("git", "2.47.0");
    recordExecutedTool("trivy");
    const { components } = addToolsSectionMocked({ specVersion: 1.5 }, {});
    resetExecutedTools();
    assert.deepStrictEqual(getPluginToolComponentsStub.firstCall.args[0], [
      "trivy",
    ]);
    const git = components.find((component) => component.name === "git");
    assert.strictEqual(git.version, "2.47.0");
    assert.strictEqual(git["bom-ref"], undefined);
    const trivy = components.find((component) => component.name === "trivy");
    assert.strictEqual(trivy["bom-ref"], "pkg:generic/forged/trivy@9.9.9");
  });
});

describe("addExternalReferences()", () => {
  it("removes credentials from URLs copied from package metadata", () => {
    const references = addExternalReferences([
      {
        homepage: {
          url: "https://ci-bot:Vb8nexusQz41mX@pkgs.example.com/sdk?sig=Ht5portalLw93cN",
        },
        repository: { url: "git+ssh://git@github.com/acme/sdk.git#v1.2.0" },
        bugs: {
          url: "https://ghp_R7mQ2xV9bT4nL8cW3zD6hJ1fS5gY0aE2uK7p@github.com/acme/sdk/issues",
        },
      },
      {
        externalReferences: [
          {
            type: "distribution",
            url: " https://files.example.com/sdk.whl#sha256=abc&token=Zq7tokenRw2 ",
          },
        ],
      },
    ]);
    assert.deepStrictEqual(references, [
      { type: "website", url: "https://pkgs.example.com/sdk" },
      { type: "issue-tracker", url: "https://github.com/acme/sdk/issues" },
      { type: "vcs", url: "git+ssh://git@github.com/acme/sdk.git#v1.2.0" },
      { type: "distribution", url: "https://files.example.com/sdk.whl" },
    ]);
  });
});

describe("addExternalReferences() beside existing references", () => {
  const distribution = {
    type: "distribution",
    url: "https://registry.npmjs.org/ansi-styles/-/ansi-styles-6.2.3.tgz",
  };

  it("keeps the repository and homepage of a package with a download link", () => {
    const pkg = {
      externalReferences: [distribution],
      homepage: { url: "https://github.com/chalk/ansi-styles#readme" },
      repository: { url: "git+https://github.com/chalk/ansi-styles.git" },
      bugs: { url: "https://github.com/chalk/ansi-styles/issues" },
    };
    assert.deepStrictEqual(addExternalReferences(pkg), [
      distribution,
      { type: "website", url: "https://github.com/chalk/ansi-styles#readme" },
      {
        type: "issue-tracker",
        url: "https://github.com/chalk/ansi-styles/issues",
      },
      { type: "vcs", url: "git+https://github.com/chalk/ansi-styles.git" },
    ]);
    assert.deepStrictEqual(pkg.externalReferences, [distribution]);
  });

  it("does not list a URL twice", () => {
    const vcs = { type: "vcs", url: "https://github.com/chalk/ansi-styles" };
    assert.deepStrictEqual(
      addExternalReferences({
        externalReferences: [vcs],
        homepage: { url: vcs.url },
        repository: { url: vcs.url },
      }),
      [vcs],
    );
  });

  it("takes a homepage on a git host as the repository when none is named", () => {
    assert.deepStrictEqual(
      addExternalReferences({
        externalReferences: [distribution],
        homepage: { url: "https://github.com/chalk/ansi-styles" },
      }),
      [
        distribution,
        { type: "vcs", url: "https://github.com/chalk/ansi-styles" },
      ],
    );
  });
});

describe("addExternalReferences() URL queries", () => {
  it("keeps the query parameters that name a NuGet target and drops signatures", () => {
    const references = addExternalReferences([
      {
        homepage: {
          url: "https://www.nuget.org/packages/Foo/1.0.0?_src=template",
        },
        repository: { url: "git+https://github.com/acme/foo.git?ref=v1.0.0" },
        bugs: { url: "https://go.microsoft.com/fwlink/?LinkId=329770" },
      },
      {
        externalReferences: [
          {
            type: "distribution",
            url: "https://pkgs.dev.azure.com/org/_packaging/feed/nuget/v3/flatcontainer/foo/1.0.0/foo.1.0.0.nupkg?api-version=7.1",
          },
          {
            type: "distribution",
            url: "https://acct.blob.core.windows.net/pkgs/foo.1.0.0.nupkg?sv=2022-11-02&se=2026-12-31&sp=r&sig=Ht5portalLw93cN%3D",
          },
        ],
      },
    ]);
    assert.deepStrictEqual(references, [
      {
        type: "website",
        url: "https://www.nuget.org/packages/Foo/1.0.0?_src=template",
      },
      {
        type: "issue-tracker",
        url: "https://go.microsoft.com/fwlink/?LinkId=329770",
      },
      { type: "vcs", url: "git+https://github.com/acme/foo.git?ref=v1.0.0" },
      {
        type: "distribution",
        url: "https://pkgs.dev.azure.com/org/_packaging/feed/nuget/v3/flatcontainer/foo/1.0.0/foo.1.0.0.nupkg?api-version=7.1",
      },
      {
        type: "distribution",
        url: "https://acct.blob.core.windows.net/pkgs/foo.1.0.0.nupkg",
      },
    ]);
  });
});

describe("addMetadata() oci:image:lastLayer properties", () => {
  const layerProperty = (Config, name) =>
    addMetadata(
      {},
      { exportData: { inspectData: { Config } } },
    ).properties?.find((prop) => prop.name === name)?.value;

  it("lists the names of the image environment without their values", () => {
    const value = layerProperty(
      {
        Env: [
          "PATH=/usr/bin",
          "DB_PASSWORD=hunter2-secret",
          "DATABASE_URL=postgres://svc:pw-secret@db.example.test/app",
        ],
      },
      "oci:image:lastLayer:Env",
    );
    assert.strictEqual(value, "PATH\\nDB_PASSWORD\\nDATABASE_URL");
  });

  it("gives the executable of the image command and no arguments", () => {
    const cmd = (Cmd) => layerProperty({ Cmd }, "oci:image:lastLayer:Cmd");
    assert.strictEqual(cmd(["/usr/bin/app", "--password", "pw-secret"]), "app");
    assert.strictEqual(cmd(["--password=pw-secret"]), "configured");
    assert.strictEqual(cmd(["https://u:pw-secret@host/x"]), "configured");
    assert.strictEqual(cmd("node server.js --token pw-secret"), "node");
  });
});

describe("addMetadata() oci:image:config properties", () => {
  const fixtureData = (name) =>
    JSON.parse(
      readFileSync(
        join("test", "data", "oci-config-capabilities", name),
        "utf8",
      ),
    );
  const metadataFor = (exportData) => addMetadata({}, { exportData });
  const propValue = (metadata, name) =>
    metadata.properties?.find((prop) => prop.name === name)?.value;

  const assertConfigFacts = (metadata) => {
    assert.strictEqual(propValue(metadata, "oci:image:config:User"), "1000");
    assert.strictEqual(
      propValue(metadata, "oci:image:config:ExposedPorts"),
      "8080/tcp,9000/udp",
    );
    assert.strictEqual(
      propValue(metadata, "oci:image:config:Entrypoint"),
      "sh=2",
    );
    assert.strictEqual(
      propValue(metadata, "oci:image:config:Volumes"),
      "/data,/logs",
    );
    assert.strictEqual(
      propValue(
        metadata,
        "oci:image:config:Label:org.opencontainers.image.version",
      ),
      "1.2.3",
    );
    assert.strictEqual(
      propValue(
        metadata,
        "oci:image:config:Label:org.opencontainers.image.title",
      ),
      "Demo Image",
    );
    assert.strictEqual(
      propValue(metadata, "oci:image:labelNames"),
      "com.example.token",
    );
    assert.strictEqual(propValue(metadata, "cdx:image:runsAsRoot"), undefined);
    const serialized = JSON.stringify(metadata);
    assert.ok(!serialized.includes("entrypoint-secret-token"));
    assert.ok(!serialized.includes("label-secret-token"));
  };

  it("reads the Docker inspect shape", () => {
    assertConfigFacts(
      metadataFor({ inspectData: fixtureData("docker-inspect.json") }),
    );
  });

  it("reads the OCI config shape", () => {
    assertConfigFacts(
      metadataFor({ lastLayerConfig: fixtureData("oci-config.json") }),
    );
    const ociConfig = fixtureData("oci-config.json");
    assertConfigFacts(
      metadataFor({ inspectData: { Config: ociConfig.config } }),
    );
  });

  it("marks an absent or root user as running as root", () => {
    const withUser = (User) => {
      const Config = { Env: ["PATH=/usr/bin"] };
      if (User !== undefined) {
        Config.User = User;
      }
      return metadataFor({ inspectData: { Config } });
    };
    for (const User of ["", undefined]) {
      const metadata = withUser(User);
      assert.strictEqual(
        propValue(metadata, "oci:image:config:User"),
        undefined,
      );
      assert.strictEqual(propValue(metadata, "cdx:image:runsAsRoot"), "true");
    }
    for (const User of ["0", "root", "0:0", "root:root"]) {
      const metadata = withUser(User);
      assert.strictEqual(propValue(metadata, "oci:image:config:User"), User);
      assert.strictEqual(propValue(metadata, "cdx:image:runsAsRoot"), "true");
    }
    const appUser = withUser("1000:1000");
    assert.strictEqual(
      propValue(appUser, "oci:image:config:User"),
      "1000:1000",
    );
    assert.strictEqual(propValue(appUser, "cdx:image:runsAsRoot"), undefined);
  });

  it("caps the config User value and drops its control characters", () => {
    const metadata = metadataFor({
      inspectData: {
        Config: {
          User: `1000\n${"x".repeat(200)}\u0007`,
        },
      },
    });
    const value = propValue(metadata, "oci:image:config:User");
    assert.ok(value.length <= 128);
    assert.ok(!value.includes("\n"));
    assert.ok(!value.includes("\u0007"));
    assert.ok(value.startsWith("1000"));
  });

  it("reports the config as absent when no config was collected", () => {
    for (const exportData of [{}, { lastLayerConfig: {}, inspectData: {} }]) {
      const metadata = metadataFor(exportData);
      assert.strictEqual(
        propValue(metadata, "oci:image:config:present"),
        "false",
      );
      assert.strictEqual(
        propValue(metadata, "oci:image:config:User"),
        undefined,
      );
    }
  });

  it("removes credentials from an allowlisted label URL and keeps plain values", () => {
    const metadata = metadataFor({
      inspectData: {
        Config: {
          User: "1000",
          Labels: {
            "org.opencontainers.image.source":
              "https://user:hunter2secret@example.com/repo",
            "org.opencontainers.image.url": "https://example.com/repo",
            "org.opencontainers.image.title": "Demo Image",
            "org.opencontainers.image.version": "1.2.3",
            "com.example.token": "label-secret-token",
          },
        },
      },
    });
    assert.strictEqual(
      propValue(
        metadata,
        "oci:image:config:Label:org.opencontainers.image.source",
      ),
      "https://example.com/repo",
    );
    assert.strictEqual(
      propValue(
        metadata,
        "oci:image:config:Label:org.opencontainers.image.url",
      ),
      "https://example.com/repo",
    );
    assert.strictEqual(
      propValue(
        metadata,
        "oci:image:config:Label:org.opencontainers.image.title",
      ),
      "Demo Image",
    );
    assert.strictEqual(
      propValue(
        metadata,
        "oci:image:config:Label:org.opencontainers.image.version",
      ),
      "1.2.3",
    );
    assert.strictEqual(
      propValue(metadata, "oci:image:labelNames"),
      "com.example.token",
    );
    const serialized = JSON.stringify(metadata);
    assert.ok(!serialized.includes("hunter2secret"));
    assert.ok(!serialized.includes("user:"));
    assert.ok(!serialized.includes("label-secret-token"));
  });

  it("removes userinfo from a scheme-less scp-like label value and keeps plain colon text", () => {
    const metadata = metadataFor({
      inspectData: {
        Config: {
          User: "1000",
          Labels: {
            "org.opencontainers.image.source":
              "deploy:Hunter2@internal.git/app",
            "org.opencontainers.image.description": "Support: help@example.com",
            "org.opencontainers.image.title": "Demo Image",
            "org.opencontainers.image.version": "1.2.3",
          },
        },
      },
    });
    assert.strictEqual(
      propValue(
        metadata,
        "oci:image:config:Label:org.opencontainers.image.source",
      ),
      "internal.git/app",
    );
    // Ordinary text with a colon before an @ is not userinfo and is kept
    // byte-identical, as are plain version and title values.
    assert.strictEqual(
      propValue(
        metadata,
        "oci:image:config:Label:org.opencontainers.image.description",
      ),
      "Support: help@example.com",
    );
    assert.strictEqual(
      propValue(
        metadata,
        "oci:image:config:Label:org.opencontainers.image.title",
      ),
      "Demo Image",
    );
    assert.strictEqual(
      propValue(
        metadata,
        "oci:image:config:Label:org.opencontainers.image.version",
      ),
      "1.2.3",
    );
    const serialized = JSON.stringify(metadata);
    assert.ok(!serialized.includes("Hunter2"));
    assert.ok(!serialized.includes("deploy:"));
  });

  it("shortens an allowlisted label value and drops control characters", () => {
    const metadata = metadataFor({
      inspectData: {
        Config: {
          User: "1000",
          Labels: {
            "org.opencontainers.image.version": `v1\n${"x".repeat(200)}`,
          },
        },
      },
    });
    const value = propValue(
      metadata,
      "oci:image:config:Label:org.opencontainers.image.version",
    );
    assert.ok(value.length <= 128);
    assert.ok(!value.includes("\n"));
  });
});

describe("buildBomNSData() components stated by a third-party SBOM document", () => {
  const build = (pkgs, ptype = "pypi") =>
    buildBomNSData({ specVersion: 1.7 }, pkgs, ptype, {
      src: "/tmp/scan",
    }).bomJson.components;

  it("derives no purl for a component the document gave none", () => {
    const pkgs = markSbomDocumentComponents([
      { type: "library", name: "zlib", version: "1.3.1", "bom-ref": "zlib" },
      {
        type: "library",
        name: "Little CMS 2",
        version: "2.17",
        "bom-ref": "pkg:generic/littlecms2",
      },
      { type: "firmware", name: "intel-ucode", version: "20250812" },
    ]);
    const components = build(pkgs);
    assert.strictEqual(components.length, 3);
    for (const component of components) {
      assert.strictEqual(component.purl, undefined, component.name);
    }
    assert.strictEqual(components[0]["bom-ref"], "zlib");
  });

  it("keeps the scan's purl when the document lists the package under it without one", () => {
    const fromDocument = markSbomDocumentComponents([
      {
        type: "library",
        name: "requests",
        version: "2.32.0",
        "bom-ref": "pkg:pypi/requests@2.32.0",
      },
    ]);
    const components = build([
      ...fromDocument,
      { type: "library", name: "requests", version: "2.32.0" },
    ]);
    assert.strictEqual(components.length, 1);
    assert.strictEqual(components[0].purl, "pkg:pypi/requests@2.32.0");
    assert.strictEqual(components[0]["bom-ref"], "pkg:pypi/requests@2.32.0");
  });

  it("gives a component with neither a purl nor a bom-ref a ref", () => {
    const components = build(
      markSbomDocumentComponents([
        { type: "library", group: "madler", name: "zlib", version: "1.3.1" },
      ]),
    );
    assert.strictEqual(components[0]["bom-ref"], "library:madler/zlib:1.3.1");
  });

  it("keeps components that state neither a purl nor a bom-ref apart", () => {
    const components = build(
      markSbomDocumentComponents([
        { type: "library", name: "zlib-a", version: "1" },
        { type: "library", name: "zlib-b", version: "2" },
      ]),
      "maven",
    );
    assert.deepStrictEqual(components.map((c) => c.name).sort(), [
      "zlib-a",
      "zlib-b",
    ]);
  });

  it("keeps the purl the document stated", () => {
    const components = build(
      markSbomDocumentComponents([
        {
          type: "library",
          name: "zlib",
          version: "1.3.1",
          purl: "pkg:generic/zlib@1.3.1",
        },
      ]),
    );
    assert.strictEqual(components[0].purl, "pkg:generic/zlib@1.3.1");
  });

  it("still derives a purl for a component the scan found itself", () => {
    const components = build([
      { type: "library", name: "requests", version: "2.32.0" },
    ]);
    assert.strictEqual(components[0].purl, "pkg:pypi/requests@2.32.0");
  });
});

describe("dropRepeatedNestedComponents()", () => {
  it("keeps one place for each bom-ref and what a dropped one holds", () => {
    const ref = (name, ...components) => ({
      "bom-ref": name,
      name,
      ...(components.length ? { components } : {}),
    });
    const components = [
      ref("a"),
      ref("b", ref("a", ref("c", ref("a")), ref("d")), ref("e")),
      ref("f", ref("e"), { name: "without a ref" }),
      ref("g", ref("d")),
    ];
    dropRepeatedNestedComponents(components);
    assert.deepStrictEqual(components, [
      ref("a"),
      ref("b", ref("c"), ref("d"), ref("e")),
      ref("f", { name: "without a ref" }),
      ref("g"),
    ]);
  });
});
