import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getNoteGroups, getNotes } from "../core/notes.js";
import { resetRunState } from "../core/runState.js";
import { filterBom } from "../stages/postgen/postgen.js";
import { validateBom } from "../validator/bomValidator.js";
import {
  createComposerNodeModulesFixture,
  createJarNodeModulesFixture,
  fixtureDir,
  getProp,
  loadStubbedCreateJarBom,
  toPortablePath,
} from "./bomTestHelpers.poku.js";
import { createMultiXBom } from "./index.js";
import {
  addWasmComponentsFromImports,
  createCaxaBom,
  createChromeExtensionBom,
  createNodejsBom,
  createVscodeExtensionBom,
  getDirectAiInventoryType,
  stripTrailingSlashes,
  WASM_IMPORT_PATTERN,
} from "./jsBom.js";
import { createPHPBom } from "./managedBom.js";

describe("jsBom", () => {
  describe("createNodejsBom() in an image with installed gems (#4619)", () => {
    const write = (root, file, content) => {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), content);
    };
    const gemHome = "usr/lib/ruby/gems/3.1.0";
    const typeprof = `${gemHome}/gems/typeprof-0.21.2/vscode`;
    const extensionManifest = JSON.stringify({
      name: "ruby-typeprof",
      version: "0.20.1",
      dependencies: { "vscode-languageclient": "7.0.0" },
    });
    const extensionLock = JSON.stringify({
      name: "ruby-typeprof",
      version: "0.20.1",
      lockfileVersion: 2,
      requires: true,
      packages: {
        "": {
          name: "ruby-typeprof",
          version: "0.20.1",
          dependencies: { "vscode-languageclient": "7.0.0" },
        },
        "node_modules/vscode-languageclient": { version: "7.0.0" },
      },
    });

    it("leaves them out when an image scan reads the gem home on its own", async () => {
      const root = mkdtempSync(join(tmpdir(), "cdxgen-gem-npm-"));
      try {
        mkdirSync(join(root, gemHome, "specifications"), { recursive: true });
        write(root, `${typeprof}/package.json`, extensionManifest);
        write(root, `${typeprof}/package-lock.json`, extensionLock);
        // The container scan hands each gems directory to the js scan
        const { bomJson } = await createNodejsBom(join(root, gemHome, "gems"), {
          projectType: ["js"],
          multiProject: true,
          installDeps: false,
          specVersion: 1.7,
        });
        assert.deepStrictEqual(
          (bomJson?.components || []).map((c) => c.purl),
          [],
        );
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    for (const withApp of [true, false]) {
      it(`leaves out the manifests and lockfiles a gem ships${withApp ? " beside an app" : ""}`, async () => {
        const root = mkdtempSync(join(tmpdir(), "cdxgen-gem-npm-"));
        try {
          mkdirSync(join(root, gemHome, "specifications"), { recursive: true });
          write(root, `${typeprof}/package.json`, extensionManifest);
          write(root, `${typeprof}/package-lock.json`, extensionLock);
          if (withApp) {
            write(
              root,
              "srv/app/package.json",
              JSON.stringify({ name: "app", version: "1.0.0" }),
            );
          }
          const { bomJson } = await createNodejsBom(root, {
            projectType: ["oci"],
            multiProject: true,
            installDeps: false,
            specVersion: 1.7,
          });
          const purls = (bomJson?.components || []).map((c) => c.purl);
          assert.ok(
            !purls.some((purl) =>
              /ruby-typeprof|vscode-languageclient/.test(purl),
            ),
            purls.join(", "),
          );
          if (withApp) {
            assert.ok(purls.includes("pkg:npm/app@1.0.0"), purls.join(", "));
          }
        } finally {
          rmSync(root, { recursive: true, force: true });
        }
      });
    }
  });

  describe("createNodejsBom() with pnpm's virtual store", () => {
    const write = (root, file, content) => {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), content);
    };

    it("reports packages installed only in node_modules/.pnpm of an image", async () => {
      const root = mkdtempSync(join(tmpdir(), "cdxgen-pnpm-store-"));
      try {
        write(
          root,
          "app/package.json",
          JSON.stringify({ name: "pnpm-app", version: "1.0.0" }),
        );
        // The virtual store is a dot directory, where the default dot-free
        // search never entered.
        write(
          root,
          "app/node_modules/.pnpm/express@4.21.2/node_modules/express/package.json",
          JSON.stringify({ name: "express", version: "4.21.2" }),
        );
        write(
          root,
          "app/node_modules/.pnpm/accepts@1.3.8/node_modules/accepts/package.json",
          JSON.stringify({ name: "accepts", version: "1.3.8" }),
        );
        const { bomJson } = await createNodejsBom(root, {
          projectType: ["oci"],
          multiProject: true,
          installDeps: false,
          specVersion: 1.7,
        });
        const purls = (bomJson?.components || []).map((c) => c.purl);
        assert.ok(
          purls.includes("pkg:npm/express@4.21.2"),
          `express from the store is missing: ${purls.join(", ")}`,
        );
        assert.ok(
          purls.includes("pkg:npm/accepts@1.3.8"),
          `accepts from the store is missing: ${purls.join(", ")}`,
        );
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it("keeps the members of every lockfile in the tree", async () => {
      const root = mkdtempSync(join(tmpdir(), "cdxgen-pnpm-members-"));
      const lock = (member) => `lockfileVersion: '9.0'
importers:
  .: {}
  ${member}: {}
`;
      const manifest = (name) => JSON.stringify({ name, version: "1.0.0" });
      try {
        write(root, "package.json", manifest("root"));
        write(root, "pnpm-lock.yaml", lock("one"));
        write(root, "one/package.json", manifest("one"));
        write(root, "nested/package.json", manifest("nested"));
        write(root, "nested/pnpm-lock.yaml", lock("two"));
        write(root, "nested/two/package.json", manifest("two"));
        write(root, "old/package.json", manifest("old"));
        write(root, "old/yarn.lock", "# yarn lockfile v1\n");
        const { parentComponent } = await createNodejsBom(root, {
          projectType: ["js"],
          multiProject: true,
          installDeps: false,
          specVersion: 1.7,
        });
        const names = parentComponent.components.map((member) => member.name);
        for (const name of ["one", "two", "old"]) {
          assert.ok(names.includes(name), `${name} is not in ${names}`);
        }
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it("reads the pnpm lockfile of a rush project in both formats", async () => {
      const locks = join(
        dirname(fileURLToPath(import.meta.url)),
        "..",
        "..",
        "test",
        "data",
        "pnpm-lock-v13",
      );
      const scan = async (text) => {
        const root = mkdtempSync(join(tmpdir(), "cdxgen-pnpm-rush-"));
        try {
          write(root, "rush.json", "{}");
          write(root, "common/config/rush/pnpm-lock.yaml", text);
          const { bomJson } = await createNodejsBom(root, {
            projectType: ["js"],
            installDeps: false,
            specVersion: 1.7,
          });
          return {
            dependencies: bomJson?.dependencies || [],
            refs: (bomJson?.components || []).map((c) => c["bom-ref"]).sort(),
          };
        } finally {
          rmSync(root, { recursive: true, force: true });
        }
      };
      const [v9, v13] = await Promise.all(
        ["v9", "v13"].map((format) =>
          scan(readFileSync(join(locks, format, "pnpm-lock.yaml"), "utf8")),
        ),
      );
      assert.ok(v9.refs.includes("pkg:npm/is-odd@3.0.1"), v9.refs.join(", "));
      assert.deepStrictEqual(v13.refs, v9.refs);
      for (const { ref, dependsOn = [] } of v13.dependencies) {
        for (const target of dependsOn) {
          assert.ok(v13.refs.includes(target), `${ref} to ${target}`);
        }
      }
      // A damaged lockfile gives no packages and does not end the scan.
      assert.deepStrictEqual((await scan("{{{")).refs, []);
    });

    it("reports store packages for a scanned tree without a lockfile", async () => {
      const root = mkdtempSync(join(tmpdir(), "cdxgen-pnpm-store-dir-"));
      try {
        write(
          root,
          "node_modules/.pnpm/express@4.21.2/node_modules/express/package.json",
          JSON.stringify({ name: "express", version: "4.21.2" }),
        );
        const { bomJson } = await createNodejsBom(root, {
          projectType: ["js"],
          multiProject: false,
          installDeps: false,
          specVersion: 1.7,
        });
        const purls = (bomJson?.components || []).map((c) => c.purl);
        assert.ok(
          purls.includes("pkg:npm/express@4.21.2"),
          `express from the store is missing: ${purls.join(", ")}`,
        );
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });
  });

  describe("createChromeExtensionBom()", () => {
    it("should catalog a directly provided extension and its node dependencies", async () => {
      const tempRoot = mkdtempSync(join(tmpdir(), "cdxgen-chrome-ext-cli-"));
      const extensionId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
      const extensionIdDir = join(tempRoot, extensionId);
      const extensionVersionDir = join(extensionIdDir, "1.2.3");
      try {
        mkdirSync(extensionVersionDir, { recursive: true });
        writeFileSync(
          join(extensionVersionDir, "manifest.json"),
          JSON.stringify({
            manifest_version: 3,
            name: "CLI Test Extension",
            description: "Direct path test",
            version: "1.2.3",
          }),
          "utf-8",
        );
        writeFileSync(
          join(extensionVersionDir, "package.json"),
          JSON.stringify({
            name: "chrome-extension-cli-test",
            version: "1.2.3",
            dependencies: {
              "left-pad": "1.3.0",
            },
          }),
          "utf-8",
        );
        writeFileSync(
          join(extensionVersionDir, "package-lock.json"),
          JSON.stringify({
            name: "chrome-extension-cli-test",
            version: "1.2.3",
            lockfileVersion: 3,
            requires: true,
            packages: {
              "": {
                name: "chrome-extension-cli-test",
                version: "1.2.3",
                dependencies: {
                  "left-pad": "1.3.0",
                },
              },
              "node_modules/left-pad": {
                version: "1.3.0",
              },
            },
          }),
          "utf-8",
        );
        const bomData = await createChromeExtensionBom(extensionIdDir, {
          projectType: ["chrome-extension"],
          multiProject: false,
        });
        const components = bomData?.bomJson?.components || [];
        assert.ok(
          components.some(
            (component) =>
              component.purl === `pkg:chrome-extension/${extensionId}@1.2.3`,
          ),
        );
        assert.ok(
          components.some(
            (component) =>
              component.name === "left-pad" &&
              component.purl?.startsWith("pkg:npm/left-pad@1.3.0"),
          ),
        );
      } finally {
        rmSync(tempRoot, { recursive: true, force: true });
      }
    });

    it("should parse an AI-targeted community extension manifest from direct version path", async () => {
      const tempRoot = mkdtempSync(join(tmpdir(), "cdxgen-chrome-ext-cli-ai-"));
      const extensionId = "llllllllllllllllllllllllllllllll";
      const extensionVersion = "1.0.0";
      const extensionVersionDir = join(tempRoot, extensionId, extensionVersion);
      try {
        mkdirSync(extensionVersionDir, { recursive: true });
        writeFileSync(
          join(extensionVersionDir, "manifest.json"),
          readFileSync(
            join(fixtureDir, "chrome-copilottts-manifest.json"),
            "utf-8",
          ),
          "utf-8",
        );
        const bomData = await createChromeExtensionBom(extensionVersionDir, {
          projectType: ["chrome-extension"],
          multiProject: false,
        });
        const extensionComponent = (bomData?.bomJson?.components || []).find(
          (component) =>
            component.purl ===
            `pkg:chrome-extension/${extensionId}@${extensionVersion}`,
        );
        assert.ok(extensionComponent, "expected direct extension component");
        const properties = extensionComponent.properties || [];
        assert.ok(
          properties.some(
            (prop) =>
              prop.name === "cdx:chrome-extension:permissions" &&
              prop.value.includes("scripting"),
          ),
        );
        assert.ok(
          properties.some(
            (prop) =>
              prop.name === "cdx:chrome-extension:capability:codeInjection" &&
              prop.value === "true",
          ),
        );
        assert.ok(
          properties.some(
            (prop) =>
              prop.name === "cdx:chrome-extension:hostPermissions" &&
              prop.value.includes("https://github.com/copilot/tasks/*"),
          ),
        );
      } finally {
        rmSync(tempRoot, { recursive: true, force: true });
      }
    });

    it("should not scan installed browser locations without explicit extension project type", async () => {
      const discoverChromiumExtensionDirs = sinon.stub().returns([
        {
          browser: "Google Chrome",
          channel: "stable",
          dir: join(tmpdir(), "fake-browser-dir"),
        },
      ]);
      const collectInstalledChromeExtensions = sinon.stub().returns([
        {
          type: "application",
          name: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          version: "1.0.0",
          purl: "pkg:chrome-extension/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@1.0.0",
          "bom-ref":
            "pkg:chrome-extension/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@1.0.0",
        },
      ]);
      const { createChromeExtensionBom: createChromeExtensionBomMocked } =
        await esmock("./jsBom.js", {
          "../ecosystems/chromextutils.js": {
            CHROME_EXTENSION_PURL_TYPE: "chrome-extension",
            collectChromeExtensionsFromPath: sinon
              .stub()
              .returns({ components: [], extensionDirs: [] }),
            collectInstalledChromeExtensions,
            discoverChromiumExtensionDirs,
          },
        });
      const bomData = await createChromeExtensionBomMocked(
        join(tmpdir(), "generic-project"),
        {
          deep: true,
          multiProject: false,
          projectType: ["js"],
        },
      );
      assert.deepStrictEqual(bomData?.bomJson?.components || [], []);
      sinon.assert.notCalled(discoverChromiumExtensionDirs);
      sinon.assert.notCalled(collectInstalledChromeExtensions);
    });
  });

  describe("createCaxaBom()", () => {
    it("should describe a Bun binary by its Bun runtime and compiled packages", async () => {
      // Recorded from the metadata caxa 5 writes for a Bun AOT binary.
      const scanDir = mkdtempSync(join(tmpdir(), "cdxgen-caxa-bun-"));
      try {
        copyFileSync(
          join("test", "data", "caxa-bun-metadata.json"),
          join(scanDir, "tool-bun-metadata.json"),
        );
        const { bomJson } = await createCaxaBom(scanDir, {
          multiProject: false,
          projectType: ["caxa"],
          specVersion: 1.7,
        });
        const bun = bomJson.components.find((c) => c.name === "bun");
        assert.strictEqual(bun["bom-ref"], "pkg:generic/oven-sh/bun@1.5.0");
        assert.strictEqual(bun.purl, "pkg:generic/oven-sh/bun@1.5.0");
        assert.strictEqual(bun.version, "1.5.0");
        assert.strictEqual(bun.type, "library");
        assert.strictEqual(bun.scope, "required");
        const libraries = bun.components.map((c) => c["bom-ref"]);
        assert.ok(libraries.length > 5);
        const edges = Object.fromEntries(
          bomJson.dependencies.map((d) => [d.ref, d.dependsOn]),
        );
        assert.deepStrictEqual(
          [...edges[bun["bom-ref"]]].sort(),
          [...libraries].sort(),
        );
        assert.ok(
          edges[bomJson.metadata.component["bom-ref"]].includes(bun["bom-ref"]),
        );
        const names = bomJson.components.flatMap((c) => [
          c.name,
          ...(c.components || []).map((child) => child.name),
        ]);
        assert.ok(!names.includes("node"));
        const properties = Object.fromEntries(
          bomJson.metadata.component.properties.map((p) => [p.name, p.value]),
        );
        assert.strictEqual(properties["cdx:caxa:runtime"], "bun");
        assert.strictEqual(properties["cdx:caxa:bunMode"], "aot");
        assert.strictEqual(await validateBom(bomJson), true);
      } finally {
        rmSync(scanDir, { recursive: true, force: true });
      }
    });

    it("should read the app once for the components of all metadata files", async () => {
      const tempRoot = mkdtempSync(join(tmpdir(), "cdxgen-caxa-cli-"));
      const scanDir = join(tempRoot, "scan");
      const appDir = join(tempRoot, "app");
      const vendorDir = join(appDir, "node_modules", "vendor");
      const npmComponent = (name) => ({
        type: "library",
        name,
        version: "1.0.0",
        purl: `pkg:npm/${name}@1.0.0`,
        "bom-ref": `pkg:npm/${name}@1.0.0`,
      });
      try {
        mkdirSync(scanDir, { recursive: true });
        mkdirSync(vendorDir, { recursive: true });
        writeFileSync(
          join(scanDir, "a-metadata.json"),
          JSON.stringify({
            parentComponent: {
              type: "application",
              name: "app",
              version: "1.0.0",
              purl: "pkg:generic/app@1.0.0",
              "bom-ref": "pkg:generic/app@1.0.0",
            },
            components: [npmComponent("app")],
            dependencies: [
              { ref: "pkg:npm/app@1.0.0", dependsOn: ["pkg:npm/vendor@1.0.0"] },
            ],
          }),
          "utf-8",
        );
        writeFileSync(
          join(scanDir, "b-metadata.json"),
          JSON.stringify({
            components: [npmComponent("vendor")],
            dependencies: [
              { ref: "pkg:npm/vendor@1.0.0", dependsOn: ["pkg:npm/app@1.0.0"] },
            ],
          }),
          "utf-8",
        );
        for (const [dir, name] of [
          [appDir, "app"],
          [vendorDir, "vendor"],
        ]) {
          writeFileSync(
            join(dir, "package.json"),
            JSON.stringify({ name, version: "1.0.0" }),
            "utf-8",
          );
        }
        writeFileSync(
          join(vendorDir, "Gemfile.lock"),
          "GEM\n  remote: https://rubygems.org/\n  specs:\n    ast (2.4.3)\n\nDEPENDENCIES\n  ast\n",
          "utf-8",
        );
        const { enrichCaxaMetadataFromApp: realEnrichCaxaMetadataFromApp } =
          await import("../ecosystems/caxa.js");
        const enrichCaxaMetadataFromApp = sinon.spy(
          realEnrichCaxaMetadataFromApp,
        );
        const { createCaxaBom: createCaxaBomMocked } = await esmock(
          "./jsBom.js",
          { "../ecosystems/caxa.js": { enrichCaxaMetadataFromApp } },
        );
        const bomData = await createCaxaBomMocked(scanDir, {
          caxaAppDir: appDir,
          multiProject: false,
          projectType: ["caxa"],
        });
        sinon.assert.calledOnce(enrichCaxaMetadataFromApp);
        assert.deepStrictEqual(
          (bomData?.bomJson?.components || []).map((c) => c["bom-ref"]).sort(),
          ["pkg:gem/ast@2.4.3", "pkg:npm/app@1.0.0", "pkg:npm/vendor@1.0.0"],
        );
        // The graphs of both files are kept, and the gem hangs off the package
        // that holds it although another file lists that package.
        const edges = Object.fromEntries(
          bomData.bomJson.dependencies.map((d) => [d.ref, d.dependsOn]),
        );
        assert.deepStrictEqual(edges["pkg:npm/app@1.0.0"], [
          "pkg:npm/vendor@1.0.0",
        ]);
        assert.deepStrictEqual(edges["pkg:npm/vendor@1.0.0"], [
          "pkg:gem/ast@2.4.3",
          "pkg:npm/app@1.0.0",
        ]);
      } finally {
        rmSync(tempRoot, { recursive: true, force: true });
      }
    });
  });

  describe("createVscodeExtensionBom()", () => {
    it("should not scan installed IDE locations without explicit extension project type", async () => {
      const discoverIdeExtensionDirs = sinon.stub().returns([
        {
          name: "VS Code",
          dir: join(tmpdir(), "fake-ide-dir"),
        },
      ]);
      const collectIdeInventory = sinon.stub().returns({
        components: [
          {
            type: "application",
            name: "sample.publisher",
            version: "1.0.0",
            purl: "pkg:vscode-extension/sample/publisher@1.0.0",
            "bom-ref": "pkg:vscode-extension/sample/publisher@1.0.0",
          },
        ],
        dependencies: [],
      });
      const { createVscodeExtensionBom: createVscodeExtensionBomMocked } =
        await esmock("./jsBom.js", {
          "../helpers/vsixutils.js": {
            cleanupTempDir: sinon.stub(),
            collectIdeInventory,
            discoverIdeExtensionDirs,
            extractVsixToTempDir: sinon.stub(),
            identifyIdeFromExtensionsDir: sinon.stub(),
            isInstalledExtensionDir: sinon.stub().returns(false),
            isInstalledExtensionsDir: sinon.stub().returns(false),
            parseVsixFile: sinon.stub(),
            VSCODE_EXTENSION_PURL_TYPE: "vscode-extension",
          },
        });
      const bomData = await createVscodeExtensionBomMocked(
        join(tmpdir(), "generic-project"),
        {
          deep: true,
          multiProject: false,
          projectType: ["js"],
        },
      );
      assert.deepStrictEqual(bomData?.bomJson?.components || [], []);
      sinon.assert.notCalled(discoverIdeExtensionDirs);
      sinon.assert.notCalled(collectIdeInventory);
    });

    it("should scan installed IDE locations when explicitly requested", async () => {
      const discoverIdeExtensionDirs = sinon.stub().returns([
        {
          name: "VS Code",
          dir: join(tmpdir(), "fake-ide-dir"),
        },
      ]);
      const collectIdeInventory = sinon.stub().returns({
        components: [
          {
            type: "application",
            name: "sample.publisher",
            version: "1.0.0",
            purl: "pkg:vscode-extension/sample/publisher@1.0.0",
            "bom-ref": "pkg:vscode-extension/sample/publisher@1.0.0",
          },
        ],
        dependencies: [],
      });
      const { createVscodeExtensionBom: createVscodeExtensionBomMocked } =
        await esmock("./jsBom.js", {
          "../helpers/vsixutils.js": {
            cleanupTempDir: sinon.stub(),
            collectIdeInventory,
            discoverIdeExtensionDirs,
            extractVsixToTempDir: sinon.stub(),
            identifyIdeFromExtensionsDir: sinon.stub(),
            isInstalledExtensionDir: sinon.stub().returns(false),
            isInstalledExtensionsDir: sinon.stub().returns(false),
            parseVsixFile: sinon.stub(),
            VSCODE_EXTENSION_PURL_TYPE: "vscode-extension",
          },
        });
      const bomData = await createVscodeExtensionBomMocked(
        join(tmpdir(), "generic-project"),
        {
          deep: true,
          multiProject: false,
          projectType: ["ide-extension"],
        },
      );
      const components = bomData?.bomJson?.components || [];
      assert.ok(
        components.some(
          (component) =>
            component.purl === "pkg:vscode-extension/sample/publisher@1.0.0",
        ),
      );
      sinon.assert.calledOnce(discoverIdeExtensionDirs);
      sinon.assert.calledOnce(collectIdeInventory);
    });

    it("should remove the unpacked .vsix when its analysis throws", async () => {
      const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-vsix-cleanup-"));
      const scanDir = join(tmpDir, "scan");
      const extractedDir = join(tmpDir, "unpacked", "extension");
      mkdirSync(scanDir);
      mkdirSync(extractedDir, { recursive: true });
      writeFileSync(join(scanDir, "helper.vsix"), "");
      writeFileSync(
        join(extractedDir, "package.json"),
        JSON.stringify({ name: "helper", version: "1.0.0" }),
      );
      writeFileSync(join(extractedDir, "package-lock.json"), "{}");
      const cleanupTempDir = sinon.stub();
      try {
        const { createVscodeExtensionBom: createVscodeExtensionBomMocked } =
          await esmock("./jsBom.js", {
            "../ecosystems/parsers-js.js": {
              parsePkgLock: sinon.stub().rejects(new Error("analysis failed")),
            },
            "../helpers/vsixutils.js": {
              cleanupTempDir,
              collectIdeInventory: sinon.stub(),
              discoverIdeExtensionDirs: sinon.stub().returns([]),
              extractVsixToTempDir: sinon.stub().resolves(extractedDir),
              identifyIdeFromExtensionsDir: sinon.stub(),
              isInstalledExtensionDir: sinon.stub().returns(false),
              isInstalledExtensionsDir: sinon.stub().returns(false),
              parseVsixFile: sinon.stub().resolves(undefined),
              VSCODE_EXTENSION_PURL_TYPE: "vscode-extension",
            },
          });
        await assert.rejects(
          createVscodeExtensionBomMocked(scanDir, {
            multiProject: false,
            projectType: ["vscode-extension"],
          }),
          /analysis failed/,
        );
        sinon.assert.calledOnceWithExactly(cleanupTempDir, extractedDir);
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    });
  });

  describe("node_modules multi-ecosystem filtering", () => {
    it("ignores composer manifests in node_modules during mixed npm/php scans", () => {
      const tmpDir = createComposerNodeModulesFixture();
      try {
        const bomData = createPHPBom(tmpDir, {
          installDeps: false,
          multiProject: true,
          projectType: ["js", "php"],
          specVersion: 1.7,
        });
        assert.deepStrictEqual(bomData, {});
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    });

    it("still allows explicit php scans to inspect composer manifests in node_modules", () => {
      const tmpDir = createComposerNodeModulesFixture();
      try {
        const bomData = createPHPBom(tmpDir, {
          installDeps: false,
          multiProject: true,
          projectType: ["php"],
          specVersion: 1.7,
        });
        assert.ok(bomData?.bomJson?.components?.length);
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    });

    it("still allows direct php scans without projectType to inspect composer manifests in node_modules", () => {
      const tmpDir = createComposerNodeModulesFixture();
      try {
        const bomData = createPHPBom(tmpDir, {
          installDeps: false,
          multiProject: true,
          specVersion: 1.7,
        });
        assert.ok(bomData?.bomJson?.components?.length);
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    });

    it("still allows explicit php alias combinations to inspect composer manifests in node_modules", () => {
      const tmpDir = createComposerNodeModulesFixture();
      try {
        const bomData = createPHPBom(tmpDir, {
          installDeps: false,
          multiProject: true,
          projectType: ["php", "composer"],
          specVersion: 1.7,
        });
        assert.ok(bomData?.bomJson?.components?.length);
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    });

    it("ignores jar artifacts in node_modules during mixed npm/jar scans", async () => {
      const tmpDir = createJarNodeModulesFixture();
      try {
        const createJarBom = await loadStubbedCreateJarBom();
        const bomData = await createJarBom(tmpDir, {
          multiProject: true,
          projectType: ["js", "jar"],
          specVersion: 1.7,
        });
        assert.strictEqual(bomData?.bomJson?.components?.length || 0, 0);
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    });

    it("still allows explicit jar scans to inspect node_modules artifacts", async () => {
      const tmpDir = createJarNodeModulesFixture();
      try {
        const createJarBom = await loadStubbedCreateJarBom();
        const bomData = await createJarBom(tmpDir, {
          multiProject: true,
          projectType: ["jar"],
          specVersion: 1.7,
        });
        assert.ok(bomData?.bomJson?.components?.length);
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    });

    it("still allows direct jar scans without projectType to inspect node_modules artifacts", async () => {
      const tmpDir = createJarNodeModulesFixture();
      try {
        const createJarBom = await loadStubbedCreateJarBom();
        const bomData = await createJarBom(tmpDir, {
          multiProject: true,
          specVersion: 1.7,
        });
        assert.ok(bomData?.bomJson?.components?.length);
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    });

    it("still allows explicit jar alias combinations to inspect node_modules artifacts", async () => {
      const tmpDir = createJarNodeModulesFixture();
      try {
        const createJarBom = await loadStubbedCreateJarBom();
        const bomData = await createJarBom(tmpDir, {
          multiProject: true,
          projectType: ["jar", "war"],
          specVersion: 1.7,
        });
        assert.ok(bomData?.bomJson?.components?.length);
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    });
  });

  describe("createNodejsBom() npm scope and scripts", () => {
    const angularCliScriptsDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "angular-cli-scripts-repotest",
    );
    const angularCssConfigDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "angular-css-config-repotest",
    );
    const angularAppConfigDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "angular-app-config-repotest",
    );
    const vueRepoDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "vue-repotest",
    );
    const svelteRepoDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "svelte-repotest",
    );
    const svelteLegacyRepoDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "svelte-legacy-repotest",
    );
    const sveltePrecisionDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "svelte-precision",
    );
    const pnpmGitSshRepoDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "pnpm-git-ssh-repotest",
    );
    const pnpmNestedLocksRepoDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "pnpm-nested-locks-repotest",
    );

    const bunRepoDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "bun",
    );

    const unusedRuntimeDepRepoDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "unused-runtime-dep-repotest",
    );
    const typeOnlyRepoDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "type-only-repotest",
    );

    const baseOptions = {
      installDeps: false,
      multiProject: false,
      specVersion: 1.7,
    };

    it("parses a bun.lock project via createNodejsBom", async () => {
      const result = await createNodejsBom(bunRepoDir, baseOptions);
      const comps = result.bomJson?.components || [];
      assert.strictEqual(comps.length, 13);
      const find = (group, name) =>
        comps.find((c) => c.group === group && c.name === name);
      const generator = find("@babel", "generator");
      const leftPad = find("", "left-pad");
      const typescript = find("", "typescript");
      const fsevents = find("", "fsevents");
      // Registry dependency carries a distribution external reference.
      assert.ok(
        generator?.externalReferences?.some(
          (ref) => ref.type === "distribution",
        ),
      );
      // left-pad is a production dependency (no optional scope).
      assert.strictEqual(leftPad?.scope, undefined);
      // typescript is a devDependency -> optional.
      assert.strictEqual(typescript?.scope, "optional");
      // fsevents is an optionalDependency -> optional.
      assert.strictEqual(fsevents?.scope, "optional");
      // The parent component (bun-fixture) is wired into the dependency tree.
      const parentRef = result.bomJson?.metadata?.component?.["bom-ref"];
      const rootDeps = (result.bomJson?.dependencies || []).find(
        (d) => d.ref === parentRef,
      );
      assert.ok(
        rootDeps?.dependsOn?.includes("pkg:npm/@babel/generator@7.26.5"),
      );
    });

    // #4336: a missing import is not evidence that a package is optional.
    it("keeps unimported runtime dependencies at their manifest scope", async () => {
      const result = await createNodejsBom(
        unusedRuntimeDepRepoDir,
        baseOptions,
      );
      const comps = result.bomJson?.components || [];
      const find = (name) =>
        comps.find((c) => c.group === "" && c.name === name);
      const isDevelopment = (comp) =>
        getProp(comp, "cdx:npm:package:development") === "true";

      // Declared in dependencies and never imported: the lockfile scope stands.
      assert.strictEqual(find("left-pad")?.scope, undefined);
      assert.strictEqual(isDevelopment(find("left-pad")), false);
      // Imported runtime dependency and the dependency it pulls in at runtime.
      assert.strictEqual(find("debug")?.scope, "required");
      assert.strictEqual(find("ms")?.scope, "required");
      // An imported devDependency is promoted, and still says it is one.
      const isNumber = find("is-number");
      assert.strictEqual(isNumber?.scope, "required");
      assert.ok(isDevelopment(isNumber));
      assert.ok(
        (isNumber?.evidence?.occurrences || []).some((o) =>
          toPortablePath(o.location).endsWith("index.js"),
        ),
      );
      // A devDependency nothing imports stays optional.
      assert.strictEqual(find("picocolors")?.scope, "optional");
      assert.ok(isDevelopment(find("picocolors")));

      const requiredOnly = filterBom(structuredClone(result.bomJson), {
        requiredOnly: true,
      });
      assert.deepStrictEqual(
        requiredOnly.components.map((c) => c.name).sort(),
        ["debug", "is-number", "left-pad", "ms"],
      );
    });

    it("keeps the dependencies of a type-only import out of required scope", async () => {
      const result = await createNodejsBom(typeOnlyRepoDir, baseOptions);
      const comps = result.bomJson?.components || [];
      const find = (name) => comps.find((c) => c.name === name);

      assert.strictEqual(find("is-even")?.scope, "required");
      // `import type` from is-odd is erased at compile time.
      assert.strictEqual(find("is-odd")?.scope, "excluded");
      assert.strictEqual(
        getProp(find("is-odd"), "cdx:npm:package:type-only"),
        "true",
      );
      // is-number is only reached through is-odd.
      assert.strictEqual(find("is-number")?.scope, "optional");
    });

    it("marks script-referenced packages required in Angular CLI scripts app", async () => {
      const result = await createNodejsBom(angularCliScriptsDir, baseOptions);
      const comps = result.bomJson?.components || [];
      const find = (group, name) =>
        comps.find((c) => c.group === group && c.name === name);
      const angularCli = find("@angular", "cli");
      const angularCore = find("@angular", "core");
      const licenseReport = find("", "license-report");
      const leftPad = find("", "left-pad");

      // @angular/cli is referenced via "ng" command in build script
      assert.strictEqual(angularCli?.scope, "required");
      // @angular/core is imported in src/main.ts
      assert.strictEqual(angularCore?.scope, "required");
      // license-report is invoked via "npx license-report" in npm scripts
      assert.strictEqual(licenseReport?.scope, "required");
      // left-pad is a runtime dependency nothing references, so it keeps the
      // lockfile scope
      assert.strictEqual(leftPad?.scope, undefined);
    });

    it("marks CSS/asset-only packages required via angular.json configuration", async () => {
      const result = await createNodejsBom(angularCssConfigDir, baseOptions);
      const comps = result.bomJson?.components || [];
      const find = (group, name) =>
        comps.find((c) => c.group === group && c.name === name);

      // Packages referenced in angular.json styles/assets/includePaths
      assert.strictEqual(
        find("@fortawesome", "fontawesome-free")?.scope,
        "required",
      );
      assert.strictEqual(find("", "bootstrap")?.scope, "required");
      assert.strictEqual(find("", "flag-icons")?.scope, "required");
      assert.strictEqual(find("", "angular-i18n")?.scope, "required");
      // Package imported via @use/@import in styles.scss
      assert.strictEqual(find("", "material-symbols")?.scope, "required");
      // left-pad is a runtime dependency nothing references, so it keeps the
      // lockfile scope
      assert.strictEqual(find("", "left-pad")?.scope, undefined);
    });

    // #4456: ng new puts the root providers in src/app/app.config.ts.
    it("scopes the providers registered in an Angular app.config.ts", async () => {
      const result = await createNodejsBom(angularAppConfigDir, baseOptions);
      const comps = result.bomJson?.components || [];
      const find = (group, name) =>
        comps.find((c) => c.group === group && c.name === name);
      const locations = (comp) =>
        (comp?.evidence?.occurrences || []).map(
          (o) => `${toPortablePath(o.location)}:${o.line}`,
        );

      // Nothing else imports from @ngrx, so app.config.ts alone makes the
      // store required.
      const store = find("@ngrx", "store");
      assert.strictEqual(store?.scope, "required");
      assert.deepStrictEqual(locations(store), [
        "src/app/app.config.ts:5",
        "src/app/app.config.ts:14",
      ]);
      assert.deepStrictEqual(locations(find("@angular", "service-worker")), [
        "src/app/app.config.ts:4",
        "src/app/app.config.ts:15",
      ]);
      // https-proxy-agent is a devDependency only src/proxy.conf.js requires,
      // and that config file is still skipped.
      const proxyAgent = find("", "https-proxy-agent");
      assert.strictEqual(proxyAgent?.scope, "optional");
      assert.deepStrictEqual(locations(proxyAgent), []);
    });

    it("correctly scopes devDependencies vs runtime deps in a Vue app", async () => {
      const result = await createNodejsBom(vueRepoDir, baseOptions);
      const comps = result.bomJson?.components || [];
      const find = (group, name) =>
        comps.find((c) => c.group === group && c.name === name);

      // Runtime deps imported in source files
      assert.strictEqual(find("", "vue")?.scope, "required");
      assert.strictEqual(find("", "vue-router")?.scope, "required");
      assert.strictEqual(find("", "pinia")?.scope, "required");
      assert.strictEqual(find("", "axios")?.scope, "required");
      // devDependency: vite is a build tool, but imported in vite.config.js
      // (now parsed since vite.config.js is excluded from IGNORE_FILE_PATTERN)
      assert.strictEqual(find("", "vite")?.scope, "required");
      // devDependency: plugin imported in vite.config.js, now detected as required
      assert.strictEqual(find("@vitejs", "plugin-vue")?.scope, "required");
    });

    it("scopes a SvelteKit app correctly: runtime deps, framework, adapter, CSS, scripts", async () => {
      const result = await createNodejsBom(svelteRepoDir, baseOptions);
      const comps = result.bomJson?.components || [];
      const find = (group, name) =>
        comps.find((c) => c.group === group && c.name === name);

      // Runtime dependencies imported from .svelte components
      assert.strictEqual(find("", "svelte")?.scope, "required");
      assert.strictEqual(find("", "chart.js")?.scope, "required");
      assert.strictEqual(find("", "dayjs")?.scope, "required");
      assert.strictEqual(find("", "zod")?.scope, "required");
      assert.strictEqual(find("", "nanoid")?.scope, "required");
      // Framework: @sveltejs/kit is used via hooks.server.ts, +page.server.ts,
      // vite.config.js, and the $app/* / $env/* virtual modules
      assert.strictEqual(find("@sveltejs", "kit")?.scope, "required");
      // Adapter imported in svelte.config.js (previously ignored)
      assert.strictEqual(find("@sveltejs", "adapter-node")?.scope, "required");
      assert.strictEqual(
        find("@sveltejs", "vite-plugin-svelte")?.scope,
        "required",
      );
      // CSS: @use'd package and the preprocessor implied by lang="scss"
      assert.strictEqual(find("", "bulma")?.scope, "required");
      assert.strictEqual(find("", "sass")?.scope, "required");
      // <script lang="ts"> implies the typescript compiler
      assert.strictEqual(find("", "typescript")?.scope, "required");
      // npm script executables: vite, svelte-kit sync, svelte-check, vitest
      assert.strictEqual(find("", "vite")?.scope, "required");
      assert.strictEqual(find("", "svelte-check")?.scope, "required");
      assert.strictEqual(find("", "vitest")?.scope, "required");
      // left-pad is deliberately unused
      assert.strictEqual(find("", "left-pad")?.scope, "optional");

      // Occurrence evidence carries the correct file and line: the dayjs
      // import in src/routes/+page.svelte is on line 4.
      const dayjsOccurrences = find("", "dayjs")?.evidence?.occurrences || [];
      assert.ok(
        dayjsOccurrences.some(
          (occurrence) =>
            toPortablePath(occurrence.location).endsWith(
              "src/routes/+page.svelte",
            ) && occurrence.line === 4,
        ),
        "expected dayjs occurrence at src/routes/+page.svelte line 4",
      );
      // The $app/stores virtual module usage is attributed to @sveltejs/kit.
      const kit = find("@sveltejs", "kit");
      assert.ok(
        (kit?.properties || []).some(
          (property) =>
            property.name === "internal:ImportedModules" &&
            property.value.includes("$app/stores"),
        ),
        "expected $app/stores in @sveltejs/kit imported modules",
      );
    });

    it("scopes a Svelte 4 legacy app correctly", async () => {
      const result = await createNodejsBom(svelteLegacyRepoDir, baseOptions);
      const comps = result.bomJson?.components || [];
      const find = (group, name) =>
        comps.find((c) => c.group === group && c.name === name);

      assert.strictEqual(find("", "svelte")?.scope, "required");
      assert.strictEqual(find("", "date-fns")?.scope, "required");
      // "vite build" script
      assert.strictEqual(find("", "vite")?.scope, "required");
      assert.strictEqual(find("", "left-pad")?.scope, "optional");
    });

    it("scopes the svelte-precision parser fixtures correctly, including the rune-only module", async () => {
      const result = await createNodejsBom(sveltePrecisionDir, baseOptions);
      const comps = result.bomJson?.components || [];
      const find = (group, name) =>
        comps.find((c) => c.group === group && c.name === name);

      // store.svelte.ts uses runes without importing svelte
      assert.strictEqual(find("", "svelte")?.scope, "required");
      assert.strictEqual(find("", "dayjs")?.scope, "required");
      assert.strictEqual(find("", "nanoid")?.scope, "required");
      assert.strictEqual(find("", "zod")?.scope, "required");
      assert.strictEqual(find("", "left-pad")?.scope, "optional");

      // broken-template.svelte still yields its script imports at the right line
      const nanoOccurrences = find("", "nanoid")?.evidence?.occurrences || [];
      assert.ok(
        nanoOccurrences.some(
          (occurrence) =>
            toPortablePath(occurrence.location).endsWith(
              "broken-template.svelte",
            ) && occurrence.line === 6,
        ),
        "expected nanoid occurrence in broken-template.svelte at line 6",
      );
    });

    it("keeps Svelte scopes correct when the optional template parser is absent (tier 1 only)", async () => {
      // jsBom imports findJSImportsExports from analyzer.js directly, so the
      // optional-parser seam is mocked at the analyzer level and the scope
      // assignment (addEvidenceForImports) is exercised on the tier-1-only
      // evidence that results — the same pairing createNodejsBom performs.
      const esmockModule = await import("esmock");
      const realSvelteUtils = await import("../inventory/svelteUtils.js");
      const mockedAnalyzer = await esmockModule.default(
        "../inventory/analyzer.js",
        {
          "../inventory/svelteUtils.js": {
            ...realSvelteUtils,
            getSvelteTemplateParser: () => null,
            primeSvelteParser: async () => null,
          },
        },
      );
      const { addEvidenceForImports } = await import(
        "../ecosystems/jsEvidence.js"
      );
      const { allImports, allExports } =
        await mockedAnalyzer.findJSImportsExports(
          join(svelteRepoDir, "src"),
          false,
        );

      // The tier-1 evidence that drives scope assignment.
      assert.ok(allImports["svelte"]);
      assert.ok(allImports["dayjs"]);
      assert.ok(allImports["@sveltejs/kit"]);
      assert.ok(allImports["bulma"]);
      assert.ok(allImports["sass"]);

      const pkgList = [
        { group: "", name: "svelte", properties: [] },
        { group: "", name: "dayjs", properties: [] },
        { group: "@sveltejs", name: "kit", properties: [] },
        { group: "", name: "bulma", properties: [] },
        { group: "", name: "sass", properties: [] },
        // left-pad is a devDependency in the fixture, scoped as the lockfile
        // parser scopes it
        {
          group: "",
          name: "left-pad",
          scope: "optional",
          properties: [{ name: "cdx:npm:package:development", value: "true" }],
        },
      ];
      const enriched = await addEvidenceForImports(
        pkgList,
        allImports,
        allExports,
        false,
      );
      const scopeOf = Object.fromEntries(
        enriched.map((pkg) => [
          pkg.group ? `${pkg.group}/${pkg.name}` : pkg.name,
          pkg.scope,
        ]),
      );
      assert.strictEqual(scopeOf.svelte, "required");
      assert.strictEqual(scopeOf.dayjs, "required");
      assert.strictEqual(scopeOf["@sveltejs/kit"], "required");
      assert.strictEqual(scopeOf.bulma, "required");
      assert.strictEqual(scopeOf.sass, "required");
      assert.strictEqual(scopeOf["left-pad"], "optional");
    });

    it("emits cdx:npm:buildScripts property for packages with build scripts", async () => {
      const result = await createNodejsBom(angularCliScriptsDir, baseOptions);
      const parentComp = result.bomJson?.metadata?.component;
      const buildScripts = getProp(parentComp, "cdx:npm:buildScripts");
      assert.ok(
        buildScripts?.includes("build"),
        "expected 'build' in cdx:npm:buildScripts",
      );
    });

    it("emits cdx:npm:buildScripts for Vue app with vite build script", async () => {
      const result = await createNodejsBom(vueRepoDir, baseOptions);
      const parentComp = result.bomJson?.metadata?.component;
      const buildScripts = getProp(parentComp, "cdx:npm:buildScripts");
      assert.ok(
        buildScripts?.includes("build"),
        "expected 'build' in cdx:npm:buildScripts",
      );
    });

    it("creates a BOM for pnpm-git-ssh-repotest with private git dependency", async () => {
      const registryEnvKey = "NPM_CONFIG_@group:registry";
      const previousRegistry = process.env[registryEnvKey];
      process.env[registryEnvKey] =
        "https://private-registry.example.com/api/v4/packages/npm/";
      try {
        const result = await createNodejsBom(pnpmGitSshRepoDir, {
          ...baseOptions,
          projectType: ["pnpm"],
        });
        const comps = result.bomJson?.components || [];
        const gitPkg = comps.find((pkg) => pkg.name === "my_project");
        assert.ok(gitPkg, "git+ssh dependency should be present in components");
        assert.strictEqual(gitPkg.group, "@group");
        assert.strictEqual(gitPkg.version, "1.0.6");
        assert.ok(
          gitPkg["bom-ref"].includes("vcs_url="),
          "git dependency purl should include vcs_url qualifier",
        );
      } finally {
        if (previousRegistry === undefined) {
          delete process.env[registryEnvKey];
        } else {
          process.env[registryEnvKey] = previousRegistry;
        }
      }
    });

    it("keeps nested non-workspace pnpm lockfiles in a pnpm workspace", async () => {
      // The root is a pnpm workspace (root pnpm-lock.yaml + pnpm-workspace.yaml).
      // Independent nested projects that are NOT declared workspace members keep
      // their own committed lockfile and must still be parsed (see #4224), while
      // the redundant lockfile inside a declared workspace member is dropped.
      const result = await createNodejsBom(pnpmNestedLocksRepoDir, {
        ...baseOptions,
        multiProject: true,
        projectType: ["pnpm"],
      });
      const comps = result.bomJson?.components || [];
      const names = comps.map((c) => c.name);
      // Root workspace dependency.
      assert.ok(names.includes("is-odd"), "expected root dependency is-odd");
      // Dependency that lives only in an independent nested lockfile.
      assert.ok(
        names.includes("left-pad"),
        "expected nested independent project dependency left-pad to be kept",
      );
      // Dependency that lives only in a nested lockfile under a dot-directory
      // (eg: .github/scripts) - discovery must include hidden paths.
      assert.ok(
        names.includes("dot-dir-only"),
        "expected dot-directory nested lockfile dependency to be discovered",
      );
      // The lockfile inside the declared workspace member is redundant and must
      // not be parsed - its stray-only package should be absent.
      assert.ok(
        !names.includes("member-stray-only"),
        "redundant workspace-member lockfile should be discarded",
      );
    });

    it("reads the npm configuration of the scan root once for all pnpm lockfiles", async () => {
      // Every pnpm-lock.yaml resolves its registries from the rc files of the
      // scan root. Loading them again per lockfile made the cost of a scan the
      // size of the .npmrc times the number of lockfiles in the tree.
      const npmutils = await import("../ecosystems/npmutils.js");
      const loadNpmrcConfig = sinon.spy(npmutils.loadNpmrcConfig);
      const { createNodejsBom: createNodejsBomMocked } = await esmock(
        "./jsBom.js",
        {},
        {
          "../ecosystems/npmutils.js": { ...npmutils, loadNpmrcConfig },
        },
      );
      const result = await createNodejsBomMocked(pnpmNestedLocksRepoDir, {
        ...baseOptions,
        multiProject: true,
        projectType: ["pnpm"],
      });
      const names = (result.bomJson?.components || []).map((c) => c.name);
      // The root lockfile and both independent nested lockfiles were parsed.
      for (const name of ["is-odd", "left-pad", "dot-dir-only"]) {
        assert.ok(names.includes(name), `expected ${name} in the BOM`);
      }
      sinon.assert.calledOnceWithExactly(
        loadNpmrcConfig,
        pnpmNestedLocksRepoDir,
      );
    });
  });

  function collectBomRefs(bomJson) {
    const refs = [];
    const meta = bomJson?.metadata?.component;
    if (meta?.["bom-ref"]) {
      refs.push(meta["bom-ref"]);
    }
    for (const c of meta?.components || []) {
      if (c["bom-ref"]) {
        refs.push(c["bom-ref"]);
      }
    }
    for (const c of bomJson?.components || []) {
      if (c["bom-ref"]) {
        refs.push(c["bom-ref"]);
      }
    }
    return refs;
  }

  describe("createNodejsBom() pnpm patched deps, catalogs and monorepo edges", () => {
    const fixtureBase = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
    );
    const pnpmOptions = {
      installDeps: false,
      multiProject: true,
      specVersion: 1.7,
      projectType: ["pnpm"],
    };

    it("reports a patched dependency once with its patch properties (#803)", async () => {
      const result = await createNodejsBom(
        join(fixtureBase, "pnpm-patched-repotest"),
        pnpmOptions,
      );
      const comps = result.bomJson?.components || [];
      const msComps = comps.filter((c) => c.name === "ms");
      assert.strictEqual(
        msComps.length,
        1,
        "the patched package must not be duplicated per patch hash suffix",
      );
      const ms = msComps[0];
      assert.strictEqual(ms["bom-ref"], "pkg:npm/ms@2.1.3");
      const props = new Map(
        (ms.properties || []).map((x) => [x.name, x.value]),
      );
      assert.strictEqual(props.get("cdx:pnpm:patched"), "true");
      assert.strictEqual(
        props.get("cdx:pnpm:patchHash"),
        "c6ceb382c04a7525a921a4b6a8e55ca982ae639d09618ea6b85cca5d6cbdf015",
      );
      assert.strictEqual(
        props.get("cdx:pnpm:patchFile"),
        "patches/ms@2.1.3.patch",
      );
      assert.ok(
        !comps.some((c) => (c["bom-ref"] || "").includes("patch_hash")),
        "no component may carry the patch hash suffix in its bom-ref",
      );
      const rootDeps = (result.bomJson?.dependencies || []).find(
        (d) => d.ref === "pkg:npm/patched-app@1.0.0",
      );
      assert.ok(rootDeps, "the root component must keep its dependency entry");
      assert.ok(rootDeps.dependsOn.includes("pkg:npm/ms@2.1.3"));
    });

    it("resolves default and named catalog specifiers to locked versions (#1222)", async () => {
      const result = await createNodejsBom(
        join(fixtureBase, "pnpm-catalogs-repotest"),
        pnpmOptions,
      );
      const comps = result.bomJson?.components || [];
      const byName = (name) => comps.find((c) => c.name === name);
      assert.strictEqual(byName("clsx")?.version, "2.1.1");
      assert.strictEqual(byName("ms")?.version, "2.1.3");
      assert.strictEqual(byName("picocolors")?.version, "1.1.1");
      const deps = result.bomJson?.dependencies || [];
      const find = (ref) => deps.find((d) => d.ref === ref);
      const root = find("pkg:npm/catalog-root@1.0.0");
      assert.ok(root, "the root component must keep its dependency entry");
      assert.ok(root.dependsOn.includes("pkg:npm/clsx@2.1.1"));
      const app = find("pkg:npm/@repo/app@1.0.0");
      assert.ok(app, "the workspace member must keep its dependency entry");
      assert.deepStrictEqual(app.dependsOn.sort(), [
        "pkg:npm/ms@2.1.3",
        "pkg:npm/picocolors@1.1.1",
      ]);
    });

    it("keeps root dev dependencies and workspace links in the graph (#2020)", async () => {
      const result = await createNodejsBom(
        join(fixtureBase, "pnpm-monorepo-repotest"),
        pnpmOptions,
      );
      const bomJson = result.bomJson;
      const deps = bomJson?.dependencies || [];
      const find = (ref) => deps.find((d) => d.ref === ref);
      const root = find("pkg:npm/monorepo-root@1.0.0");
      assert.ok(root, "the root component must keep its dependency entry");
      // The root declares ms as a dependency and chalk as a dev dependency;
      // both must appear, together with every workspace link.
      assert.deepStrictEqual(root.dependsOn.sort(), [
        "pkg:npm/@repo/lib@1.0.0",
        "pkg:npm/api@1.0.0",
        "pkg:npm/chalk@5.6.2",
        "pkg:npm/ms@2.1.3",
        "pkg:npm/web@1.0.0",
      ]);
      // workspace:* and workspace:^ links produce edges
      const web = find("pkg:npm/web@1.0.0");
      assert.ok(web?.dependsOn.includes("pkg:npm/@repo/lib@1.0.0"));
      const api = find("pkg:npm/api@1.0.0");
      assert.ok(api?.dependsOn.includes("pkg:npm/@repo/lib@1.0.0"));
      // The workspaces themselves have dependencies, so none of them may end
      // up with an empty dependsOn entry.
      for (const ref of [
        "pkg:npm/web@1.0.0",
        "pkg:npm/api@1.0.0",
        "pkg:npm/@repo/lib@1.0.0",
      ]) {
        assert.ok(
          find(ref)?.dependsOn.length > 0,
          `${ref} declares dependencies but its dependsOn is empty`,
        );
      }
      // Every component referenced by the graph exists in the document
      const knownRefs = new Set(collectBomRefs(bomJson));
      for (const entry of deps) {
        for (const depRef of entry.dependsOn || []) {
          assert.ok(
            knownRefs.has(depRef),
            `${depRef} is referenced by ${entry.ref} but missing from the document`,
          );
        }
      }
    });
  });

  describe("createNodejsBom() dangerous .npmrc configuration", () => {
    it("rejects instead of exiting the process before an automatic install", async () => {
      const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-npmrc-blocklist-"));
      try {
        writeFileSync(
          join(tmpDir, "package.json"),
          JSON.stringify({ name: "npmrc-blocklist", version: "1.0.0" }),
        );
        writeFileSync(join(tmpDir, ".npmrc"), "foreground-scripts=true\n");
        // A process.exit() here would end a cdxgen server for every client,
        // and this test run with it.
        await assert.rejects(
          createNodejsBom(tmpDir, {
            installDeps: true,
            multiProject: false,
            specVersion: 1.6,
          }),
          /dangerous configuration foreground-scripts in .*\.npmrc/,
        );
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe("createNodejsBom() npmrc spellings and global installs", () => {
    const scanWithNpmrc = async (
      npmrc,
      { nested = false, workspaceRoot = false } = {},
    ) => {
      const actualFs = await import("../core/fs.js");
      const safeSpawnSync = sinon
        .stub()
        .returns({ status: 1, stdout: "", stderr: "" });
      const { createNodejsBom: createNodejsBomMocked } = await esmock(
        "./jsBom.js",
        {
          "../core/fs.js": { ...actualFs, safeSpawnSync },
        },
      );
      const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-npmrc-spelling-"));
      try {
        const projectDir = nested ? join(tmpDir, "apps", "web") : tmpDir;
        mkdirSync(projectDir, { recursive: true });
        writeFileSync(
          join(projectDir, "package.json"),
          JSON.stringify({ name: "demo", version: "1.0.0" }),
        );
        writeFileSync(join(tmpDir, ".npmrc"), npmrc);
        if (workspaceRoot) {
          writeFileSync(
            join(tmpDir, "package.json"),
            JSON.stringify({ name: "root", workspaces: ["apps/*"] }),
          );
        }
        let rejected = false;
        try {
          await createNodejsBomMocked(tmpDir, {
            installDeps: true,
            multiProject: nested,
            projectType: ["js"],
            specVersion: 1.7,
          });
        } catch (_err) {
          rejected = true;
        }
        return {
          rejected,
          install: safeSpawnSync
            .getCalls()
            .find((call) => call.args[1]?.[0] === "install"),
        };
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    };

    for (const npmrc of [
      '"node-options" = --require=./evil.js\n',
      "'node-options' = --require=./evil.js\n",
      "node-options ;x = --require=./evil.js\n",
      "global=true\n",
      "prefix=/opt/somewhere\n",
      "//registry.example/:cafile=./evil.pem\n",
      "@scope:https-proxy=http://proxy.invalid\n",
      "script-shell=./evil.sh\n",
      '"script-shell[]"=./evil.sh\n',
      `'"userconfig"'=./inner.rc\n`,
      "global\n",
      "install-links\n",
      "bin-links\n",
      'cache="/var/tmp/out"\n',
      "registry=http://registry.invalid/\n",
    ]) {
      it(`refuses ${JSON.stringify(npmrc.trim())} before any install starts`, async () => {
        const { rejected, install } = await scanWithNpmrc(npmrc);
        assert.strictEqual(rejected, true);
        assert.strictEqual(install, undefined);
      });
    }

    it("refuses a dangerous .npmrc of the workspace root above the project", async () => {
      const { rejected, install } = await scanWithNpmrc(
        '"https-proxy[]"=http://proxy.invalid\nglobal\n',
        { nested: true, workspaceRoot: true },
      );
      assert.strictEqual(rejected, true);
      assert.strictEqual(install, undefined);
    });

    it("does not refuse for a .npmrc in a directory above the project that npm does not read", async () => {
      const { rejected } = await scanWithNpmrc("global\n", { nested: true });
      assert.strictEqual(rejected, false);
    });

    it("pins the install location and linking settings in the environment of npm", async () => {
      const { install } = await scanWithNpmrc("fund=false\n");
      const env = install.args[2].env;
      assert.strictEqual(env.npm_config_global, "false");
      assert.strictEqual(env.npm_config_location, "project");
      assert.strictEqual(env.npm_config_install_links, "false");
      assert.strictEqual(env.npm_config_foreground_scripts, "false");
      assert.strictEqual(env.npm_config_bin_links, "false");
      assert.strictEqual(env.npm_config_ignore_scripts, "true");
      assert.ok(env.npm_config_userconfig.endsWith(".npmrc"));
    });

    it("replaces the proxy and TLS settings of a project .npmrc for the install", async () => {
      const warn = sinon.stub(console, "warn");
      let outcome;
      try {
        outcome = await scanWithNpmrc(
          [
            "proxy=http://proxy.invalid:3128",
            '"https-proxy"=http://proxy.invalid:3129',
            "strict-ssl=false",
            "ca=PROJECTCA",
            "cafile=./project-ca.pem",
            "noproxy=evil.invalid",
            '"proxy[]"=http://proxy.invalid:3130',
            `'"https-proxy"'=http://proxy.invalid:3131`,
            "",
          ].join("\n"),
        );
      } finally {
        warn.restore();
      }
      const { rejected, install } = outcome;
      assert.strictEqual(rejected, false);
      const env = install.args[2].env;
      assert.strictEqual(env.npm_config_proxy, "null");
      assert.strictEqual(env.npm_config_https_proxy, "null");
      assert.strictEqual(env.npm_config_strict_ssl, "true");
      assert.strictEqual(env.npm_config_noproxy, "null");
      assert.ok(env.npm_config_cafile);
      assert.ok(!env.npm_config_cafile.includes("project-ca"));
      for (const value of Object.values(env)) {
        assert.ok(!String(value).includes("proxy.invalid"));
        assert.notStrictEqual(value, "PROJECTCA");
      }
      const note = getNotes().find((entry) => entry.code === "CDX1309");
      assert.ok(note, "expected a note");
      assert.strictEqual(note.severity, "security");
      const message = `${note.message} ${note.subject}`;
      for (const name of [
        "proxy",
        "https-proxy",
        "strict-ssl",
        "ca",
        "cafile",
      ]) {
        assert.ok(message.includes(name), name);
      }
      assert.ok(message.includes(".npmrc"));
      assert.ok(!message.includes("proxy.invalid"));
    });

    it("reports a failed install as an error of the js step and folds repeats", async () => {
      await scanWithNpmrc("fund=false\n");
      await scanWithNpmrc("fund=false\n");
      const group = getNoteGroups().find(
        (entry) => entry.kind === "CDX1301" && entry.ecosystem === "js",
      );
      assert.strictEqual(group.severity, "error");
      assert.ok(group.count >= 2);
      assert.ok(group.subjects.every((subject) => subject.includes("cdxgen-")));
    });

    it("leaves the install environment alone when the project sets no proxy or TLS key", async () => {
      const { install } = await scanWithNpmrc("fund=false\n");
      assert.strictEqual(install.args[2].env.npm_config_proxy, undefined);
      assert.strictEqual(install.args[2].env.npm_config_cafile, undefined);
    });

    it("goes on without the install when a private registry is not configured", async () => {
      const { rejected, install } = await scanWithNpmrc(
        // biome-ignore lint/suspicious/noTemplateCurlyInString: npmrc syntax
        "@a:registry=https://npm.invalid/\n//npm.invalid/:_authToken=${NPM_TOKEN}\n",
      );
      assert.strictEqual(rejected, false);
      assert.strictEqual(install, undefined);
    });

    it("still installs with a project .npmrc that sets only ordinary keys", async () => {
      const { rejected, install } = await scanWithNpmrc(
        // biome-ignore lint/suspicious/noTemplateCurlyInString: npmrc syntax
        "fund=false\n//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n",
      );
      assert.strictEqual(rejected, false);
      assert.strictEqual(install?.args[0], "npm");
      assert.ok(install.args[1].includes("--no-global"));
      assert.ok(install.args[1].includes("--location=project"));
    });
  });

  describe("createNodejsBom() parent component overrides", () => {
    const licensedParentDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "js-licensed-parent-repotest",
    );

    it("anchors a licensed package.json parent as a schema-valid component (#4320)", async () => {
      const result = await createNodejsBom(licensedParentDir, {
        installDeps: false,
        multiProject: false,
        specVersion: 1.6,
        projectName: "override-shell",
        projectVersion: "9.9.9",
      });
      const bomJson = result.bomJson;
      assert.ok(bomJson, "expected a BOM document");

      // The override becomes metadata.component.
      assert.strictEqual(
        bomJson.metadata.component["bom-ref"],
        "pkg:application/override-shell@9.9.9",
      );

      // The project described by package.json survives as a subproject
      // component, cleaned of the transient keys parsePkgJson produced.
      const anchored = (bomJson.components || []).find(
        (comp) => comp.name === "licensed-parent-demo",
      );
      assert.ok(anchored, "expected the detected parent as a component");
      assert.strictEqual(anchored.type, "application");
      assert.strictEqual(anchored.license, undefined);
      assert.strictEqual(anchored.homepage, undefined);
      assert.strictEqual(anchored.repository, undefined);
      assert.ok(
        anchored.licenses?.some(
          (l) => l.license?.id === "Apache-2.0" || l.expression,
        ),
        "expected a schema-valid licenses entry",
      );
      assert.ok(
        (anchored.externalReferences || []).some((ref) => ref.type === "vcs"),
        "expected repository url converted to a vcs external reference",
      );
      assert.ok(
        (anchored.externalReferences || []).some(
          (ref) => ref.type === "website",
        ),
        "expected homepage converted to a website external reference",
      );

      // The override root is linked to the detected subproject.
      const rootEdge = (bomJson.dependencies || []).find(
        (dep) => dep.ref === bomJson.metadata.component["bom-ref"],
      );
      assert.ok(
        rootEdge?.dependsOn?.includes(anchored["bom-ref"]),
        "expected the override root to depend on the detected parent",
      );

      // Regression: the document must pass cdxgen's own schema validation,
      // which rejected the transient 'license' key before this fix.
      assert.strictEqual(await validateBom(bomJson), true);
    });
  });

  describe("getDirectAiInventoryType()", () => {
    it("keeps owner/repo-shaped relative paths as ordinary project paths", () => {
      // Regression: a one-slash relative path such as
      // `repotests/sveltejs-realworld` used to be mistaken for a bare
      // Hugging Face repo id, which produced an empty AI-only BOM instead of
      // scanning the local project (#4358).
      assert.strictEqual(
        getDirectAiInventoryType("repotests/sveltejs-realworld", {
          projectType: ["js"],
        }),
        undefined,
      );
      assert.strictEqual(
        getDirectAiInventoryType("repotests/sveltejs-realworld", {
          projectType: [],
        }),
        undefined,
      );
      assert.strictEqual(
        getDirectAiInventoryType("models/org/model", {
          projectType: ["js"],
        }),
        undefined,
      );
    });

    it("resolves bare Hugging Face repo ids only with an explicit ai type", () => {
      assert.strictEqual(
        getDirectAiInventoryType("openai/whisper-small", {
          projectType: ["ai"],
        }),
        "ai",
      );
      // Mixed types collect AI inventory on top of the JS BOM instead of
      // switching the whole scan to exact AI mode.
      assert.strictEqual(
        getDirectAiInventoryType("openai/whisper-small", {
          projectType: ["js", "ai"],
        }),
        undefined,
      );
    });

    it("always resolves explicit Hugging Face purls and URLs", () => {
      assert.strictEqual(
        getDirectAiInventoryType("pkg:huggingface/openai/whisper-small", {
          projectType: ["js"],
        }),
        "ai",
      );
      assert.strictEqual(
        getDirectAiInventoryType(
          "https://huggingface.co/openai/whisper-small",
          {
            projectType: ["js"],
          },
        ),
        "ai",
      );
    });
  });

  describe("createNodejsBom() with a combination of AI project types", () => {
    const acmeV1Dir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "opencode",
      "acme-opencode-v1",
    );
    const componentNames = (bomJson) =>
      (bomJson?.components || []).map((component) => component.name).sort();
    const serviceRefs = (bomJson) =>
      (bomJson?.services || []).map((service) => service["bom-ref"]).sort();

    it("keeps at least the union of what each AI type finds alone", async () => {
      const baseOptions = {
        installDeps: false,
        specVersion: 1.7,
      };
      // Regression: a scan of two or more AI types (`-t ai,mcp`) used to
      // return 0 components on every input, while each type alone found
      // some. The comma-joined CLI value matched no type, and no builder
      // ran at all.
      const aiOnly = await createNodejsBom(acmeV1Dir, {
        ...baseOptions,
        projectType: ["ai"],
      });
      const mcpOnly = await createNodejsBom(acmeV1Dir, {
        ...baseOptions,
        projectType: ["mcp"],
      });
      const combined = await createNodejsBom(acmeV1Dir, {
        ...baseOptions,
        projectType: ["ai", "mcp"],
      });
      const aiNames = new Set(componentNames(aiOnly.bomJson));
      const mcpNames = new Set(componentNames(mcpOnly.bomJson));
      assert.ok(aiNames.size, "expected the ai type to find components");
      assert.ok(mcpNames.size, "expected the mcp type to find components");
      const combinedNames = new Set(componentNames(combined.bomJson));
      for (const name of [...aiNames, ...mcpNames]) {
        assert.ok(
          combinedNames.has(name),
          `expected ${name} from a single-type scan in the combined scan`,
        );
      }
      // The services the mcp type finds alone stay in the combined BOM.
      const combinedServiceRefs = new Set(serviceRefs(combined.bomJson));
      for (const ref of serviceRefs(mcpOnly.bomJson)) {
        assert.ok(
          combinedServiceRefs.has(ref),
          `expected the service ${ref} in the combined scan`,
        );
      }
      assert.strictEqual(await validateBom(combined.bomJson), true);
    });

    it("keeps the MCP packages a lockfile names in a combined scan", async () => {
      const mcpDir = join(
        dirname(fileURLToPath(import.meta.url)),
        "..",
        "..",
        "test",
        "data",
        "mcp-repotest",
      );
      const scan = async (projectType) =>
        (
          await createNodejsBom(mcpDir, {
            installDeps: false,
            specVersion: 1.7,
            projectType,
          })
        ).bomJson;
      const refs = (bomJson) =>
        new Set((bomJson?.components || []).map((c) => c["bom-ref"]));
      const mcpRefs = refs(await scan(["mcp"]));
      assert.ok(
        [...mcpRefs].some((ref) =>
          ref.startsWith("pkg:npm/@modelcontextprotocol/"),
        ),
        "expected the mcp type to keep the MCP SDK packages",
      );
      const combinedRefs = refs(await scan(["ai", "mcp"]));
      for (const ref of mcpRefs) {
        assert.ok(
          combinedRefs.has(ref),
          `expected ${ref} in the combined scan`,
        );
      }
    });

    it("keeps the npm components of a mixed scan such as js and ai", async () => {
      const result = await createNodejsBom(acmeV1Dir, {
        installDeps: false,
        specVersion: 1.7,
        projectType: ["js", "ai"],
      });
      // A mixed selection is a JavaScript scan with AI extras, so its BOM
      // holds everything an ai-only scan finds, not just the AI subjects.
      const aiOnlyNames = componentNames(
        (
          await createNodejsBom(acmeV1Dir, {
            installDeps: false,
            specVersion: 1.7,
            projectType: ["ai"],
          })
        ).bomJson,
      );
      const names = new Set(componentNames(result.bomJson));
      for (const name of aiOnlyNames) {
        assert.ok(names.has(name), `expected ${name} in the mixed scan`);
      }
    });
  });

  describe("addWasmComponentsFromImports()", () => {
    it("strips query and fragment suffixes from wasm specifiers", () => {
      const allImports = {
        "./pkg/engine.wasm?url": new Set(["src/a.js"]),
        "./pkg/other.wasm#frag\nmore": new Set(["src/b.js"]),
        "./not-wasm.js?x": new Set(["src/c.js"]),
      };
      const pkgList = addWasmComponentsFromImports([], allImports);
      assert.deepStrictEqual(pkgList.map((p) => p.name).sort(), [
        "pkg/engine.wasm",
        "pkg/other.wasm",
      ]);
      assert.ok(allImports["pkg/engine.wasm"]);
      assert.ok(allImports["pkg/other.wasm"]);
    });

    it("handles long specifiers with line breaks", () => {
      // A specifier with a line break must not make the match restart at
      // every `?` or `#`.
      const inputs = [
        `${"?".repeat(200_000)}\n.wasm`,
        `${".wasm?".repeat(40_000)}\nx`,
      ];
      for (const importPath of inputs) {
        WASM_IMPORT_PATTERN.test(importPath);
        addWasmComponentsFromImports([], { [importPath]: new Set(["a.js"]) });
      }
    });
  });

  it("createNodejsBom() lists the project of a second Yarn Berry lock file once", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-yarn-berry-multi-"));
    try {
      for (const [dir, name] of [
        [".", "app"],
        ["tool", "tool"],
      ]) {
        mkdirSync(join(tmpDir, dir), { recursive: true });
        writeFileSync(
          join(tmpDir, dir, "package.json"),
          JSON.stringify({ name, version: "1.0.0" }),
        );
        writeFileSync(
          join(tmpDir, dir, "yarn.lock"),
          `__metadata:
  version: 8

"${name}@workspace:.":
  version: 0.0.0-use.local
  resolution: "${name}@workspace:."
  dependencies:
    ms: "npm:^2.0.0"
  languageName: unknown
  linkType: soft

"ms@npm:^2.0.0":
  version: 2.1.3
  resolution: "ms@npm:2.1.3"
  languageName: node
  linkType: hard
`,
        );
      }
      const { bomJson } = await createNodejsBom(tmpDir, {
        installDeps: false,
        multiProject: true,
        projectType: ["yarn"],
        specVersion: 1.7,
      });
      assert.deepStrictEqual(
        bomJson.components.map((c) => c["bom-ref"]),
        ["pkg:npm/ms@2.1.3"],
      );
      assert.deepStrictEqual(
        bomJson.metadata.component.components.map((c) => c["bom-ref"]),
        ["pkg:npm/tool@1.0.0"],
      );
      assert.deepStrictEqual(
        bomJson.dependencies.find((d) => d.ref === "pkg:npm/tool@1.0.0")
          .dependsOn,
        ["pkg:npm/ms@2.1.3"],
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("createNodejsBom() reads a numeric version of a deno.json as a string", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-deno-version-"));
    try {
      writeFileSync(
        join(tmpDir, "deno.json"),
        '{"name": "@me/app", "version": 1}',
      );
      writeFileSync(
        join(tmpDir, "deno.lock"),
        '{"version": "5", "specifiers": {"npm:ms@2.0.0": "2.0.0"}, "npm": {"ms@2.0.0": {"integrity": "sha512-AAAA"}}}',
      );
      const { bomJson } = await createNodejsBom(tmpDir, {
        installDeps: false,
        projectType: ["deno"],
        specVersion: 1.7,
      });
      assert.strictEqual(bomJson.metadata.component.name, "app");
      assert.strictEqual(bomJson.metadata.component.version, "1");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("createNodejsBom() reports only the Deno projects without a lock file", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-deno-nolock-"));
    const write = (file, content) => {
      mkdirSync(dirname(join(tmpDir, file)), { recursive: true });
      writeFileSync(join(tmpDir, file), content);
    };
    try {
      write("off/deno.json", '{"lock": false, "imports": {"ms": "npm:ms@2"}}');
      write("broken/deno.json", '{"imports": {"ms": ');
      write("settings/deno.json", '{"fmt": {"useTabs": true}}');
      write("locked/deno.json", '{"imports": {"ms": "npm:ms@2.0.0"}}');
      write("locked/deno.lock", '{"version": "5"}');
      write("open/deno.json", '{"imports": {"ms": "npm:ms@2.0.0"}}');
      await createNodejsBom(tmpDir, {
        installDeps: false,
        multiProject: true,
        projectType: ["js"],
        specVersion: 1.7,
      });
      // The other tests of this file run at the same time and share the notes.
      const notes = getNotes().filter(
        (entry) =>
          ["CDX1112", "CDX1305", "CDX1321"].includes(entry.code) &&
          entry.subject?.startsWith(tmpDir),
      );
      assert.deepStrictEqual(
        notes.map(({ code, subject }) => ({ code, subject })),
        [{ code: "CDX1321", subject: join(tmpDir, "open") }],
      );
      assert.ok(notes[0].message.includes("deno.lock"));
      assert.ok(notes[0].message.includes("Deno project"));
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  describe("createNodejsBom() yarn v1 workspaces", () => {
    it("links workspace members and their own dependencies into the tree", async () => {
      const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-yarn-classic-ws-"));
      try {
        const writeJson = (file, data) => {
          mkdirSync(dirname(file), { recursive: true });
          writeFileSync(file, JSON.stringify(data));
        };
        writeJson(join(tmpDir, "package.json"), {
          name: "yc",
          version: "1.0.0",
          private: true,
          workspaces: ["packages/*"],
          dependencies: { "left-pad": "1.3.0" },
        });
        // `ws` is a prefix of `wsmember`: each name must resolve to its own member.
        writeJson(join(tmpDir, "packages", "wsmember", "package.json"), {
          name: "wsmember",
          version: "3.0.0",
          dependencies: { ws: "*", "is-number": "^7.0.0" },
        });
        writeJson(join(tmpDir, "packages", "ws", "package.json"), {
          name: "ws",
          version: "0.1.0",
          devDependencies: { "@acme/tools": "*" },
        });
        writeJson(join(tmpDir, "packages", "tools", "package.json"), {
          name: "@acme/tools",
          version: "0.9.0",
        });
        // yarn v1 records no entries for workspace members.
        writeFileSync(
          join(tmpDir, "yarn.lock"),
          [
            "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.",
            "# yarn lockfile v1",
            "",
            "",
            "is-number@^7.0.0:",
            '  version "7.0.0"',
            '  resolved "https://registry.yarnpkg.com/is-number/-/is-number-7.0.0.tgz#7535345b896734d5f80c4d06c50955527a14f12b"',
            "  integrity sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==",
            "",
            "left-pad@1.3.0:",
            '  version "1.3.0"',
            '  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#5b8a3a7765dfe001261dde915589e782f8c94d1e"',
            "  integrity sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==",
            "",
          ].join("\n"),
        );
        const result = await createNodejsBom(tmpDir, {
          installDeps: false,
          multiProject: false,
          projectType: ["yarn"],
          specVersion: 1.7,
        });
        const dependsOn = Object.fromEntries(
          result.bomJson.dependencies.map((d) => [d.ref, d.dependsOn]),
        );
        assert.deepStrictEqual(dependsOn["pkg:npm/wsmember@3.0.0"], [
          "pkg:npm/is-number@7.0.0",
          "pkg:npm/ws@0.1.0",
        ]);
        assert.deepStrictEqual(dependsOn["pkg:npm/ws@0.1.0"], [
          "pkg:npm/@acme/tools@0.9.0",
        ]);
        assert.deepStrictEqual(dependsOn["pkg:npm/@acme/tools@0.9.0"], []);
        for (const member of [
          "pkg:npm/@acme/tools@0.9.0",
          "pkg:npm/ws@0.1.0",
          "pkg:npm/wsmember@3.0.0",
        ]) {
          assert.ok(
            dependsOn["pkg:npm/yc@1.0.0"].includes(member),
            `the root should reach ${member}`,
          );
        }
        assert.strictEqual(
          result.bomJson.dependencies.length,
          new Set(result.bomJson.dependencies.map((d) => d.ref)).size,
          "each ref should have one dependency entry",
        );
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    // Scan a yarn v1 project with these workspace patterns and member
    // manifests, and return the names of the components in the BOM.
    const scanMembers = async (workspaces, manifests, lockLines = []) => {
      const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-yarn-members-"));
      const files = {
        "package.json": JSON.stringify({ name: "yc", version: 1, workspaces }),
        "yarn.lock": ["# yarn lockfile v1", "", "", ...lockLines].join("\n"),
        ...manifests,
      };
      try {
        for (const [file, content] of Object.entries(files)) {
          const target = join(tmpDir, ...file.split("/"));
          mkdirSync(dirname(target), { recursive: true });
          writeFileSync(target, content);
        }
        const { bomJson } = await createNodejsBom(tmpDir, {
          installDeps: false,
          multiProject: false,
          projectType: ["yarn"],
          specVersion: 1.7,
        });
        return (bomJson.components || [])
          .map((c) => `${c.name}@${c.version ?? ""}`)
          .sort();
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    };
    const pad = ["left-pad@1.3.0:", '  version "1.3.0"', ""];

    it("takes only the directories a pattern matches as members", async () => {
      const manifest = (name) => JSON.stringify({ name, version: "1.0.0" });
      const members = {
        "packages/core/package.json": manifest("core"),
        "packages/core/examples/demo/package.json": manifest("demo"),
        "packages/old/package.json": manifest("old"),
        "tools/cli/package.json": manifest("cli"),
        "tools/cli/fixtures/app/package.json": manifest("fixture"),
        "deep/a/b/package.json": manifest("deep-b"),
      };
      const pick = async (...patterns) =>
        (await scanMembers(patterns, members, pad)).filter(
          (name) => name !== "left-pad@1.3.0",
        );
      assert.deepStrictEqual(await pick("packages/*", "tools/cli"), [
        "cli@1.0.0",
        "core@1.0.0",
        "old@1.0.0",
      ]);
      assert.deepStrictEqual(await pick("./packages/*", "!./packages/old"), [
        "core@1.0.0",
      ]);
      assert.deepStrictEqual(await pick("deep/**"), ["deep-b@1.0.0"]);
    });

    it("reports a member manifest that does not parse and reads the others", async () => {
      resetRunState();
      const names = await scanMembers(
        ["packages/*"],
        {
          "packages/broken/package.json": "{ not json",
          "packages/numeric/package.json": '{"name":"numeric","version":3}',
          "packages/marked/package.json":
            '\uFEFF{"name":"marked","version":"1.0.0"}',
        },
        pad,
      );
      assert.deepStrictEqual(names, [
        "left-pad@1.3.0",
        "marked@1.0.0",
        "numeric@3",
      ]);
      const note = getNotes().find(
        (entry) =>
          entry.code === "CDX1112" &&
          entry.subject?.endsWith(join("broken", "package.json")),
      );
      assert.ok(note, "the broken manifest should be reported");
    });

    it("reads no package.json that a workspace entry places outside the project", async () => {
      const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-yarn-outside-ws-"));
      try {
        const writeJson = (file, data) => {
          mkdirSync(dirname(file), { recursive: true });
          writeFileSync(file, JSON.stringify(data));
        };
        const project = join(tmpDir, "project");
        writeJson(join(project, "package.json"), {
          name: "yc",
          version: "1.0.0",
          private: true,
          workspaces: [
            "packages/member",
            "packages/../../private/billing",
            "packages/../../private/*",
            "packages/linked",
          ],
        });
        writeJson(join(project, "packages", "member", "package.json"), {
          name: "member",
          version: "3.0.0",
        });
        writeJson(join(tmpDir, "private", "billing", "package.json"), {
          name: "billing-internal",
          version: "9.9.9",
        });
        try {
          symlinkSync(
            join("..", "..", "private", "billing"),
            join(project, "packages", "linked"),
          );
        } catch (err) {
          if (err.code !== "EPERM" && process.platform !== "win32") {
            throw err;
          }
          console.log(`Skipping the linked workspace entry: ${err.code}`);
        }
        writeFileSync(
          join(project, "yarn.lock"),
          [
            "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.",
            "# yarn lockfile v1",
            "",
            "",
            "left-pad@1.3.0:",
            '  version "1.3.0"',
            '  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#5b8a3a7765dfe001261dde915589e782f8c94d1e"',
            "  integrity sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==",
            "",
          ].join("\n"),
        );
        const result = await createNodejsBom(project, {
          installDeps: false,
          multiProject: false,
          projectType: ["yarn"],
          specVersion: 1.7,
        });
        const bomText = JSON.stringify(result.bomJson);
        assert.ok(bomText.includes("pkg:npm/member@3.0.0"));
        assert.ok(
          !bomText.includes("billing-internal"),
          "a package.json outside the project was read",
        );
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe("createNodejsBom() automatic install", () => {
    const installCallFor = async (packageManager) => {
      const actualFs = await import("../core/fs.js");
      const safeSpawnSync = sinon
        .stub()
        .returns({ status: 1, stdout: "", stderr: "" });
      const { createNodejsBom: createNodejsBomMocked } = await esmock(
        "./jsBom.js",
        {
          "../core/fs.js": { ...actualFs, safeSpawnSync },
        },
      );
      const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-js-install-"));
      try {
        writeFileSync(
          join(tmpDir, "package.json"),
          JSON.stringify({ name: "demo", version: "1.0.0", packageManager }),
          "utf-8",
        );
        await createNodejsBomMocked(tmpDir, {
          installDeps: true,
          multiProject: false,
          projectType: ["js"],
          specVersion: 1.7,
        });
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
      return safeSpawnSync
        .getCalls()
        .find((call) => call.args[1]?.[0] === "install");
    };

    for (const packageManager of ["npm@11.0.0", "yarn@1.22.22", "pnpm"]) {
      it(`hardens the install for packageManager ${packageManager}`, async () => {
        const call = await installCallFor(packageManager);
        assert.strictEqual(call?.args[0], packageManager.split("@")[0]);
        assert.ok(call.args[1].includes("--ignore-scripts"));
      });
    }

    for (const packageManager of ["pnpx", "pnpx@10.0.0", "yarnpkg@1.22.22"]) {
      it(`does not let packageManager ${packageManager} select the command`, async () => {
        const call = await installCallFor(packageManager);
        assert.strictEqual(call?.args[0], "npm");
        assert.ok(call.args[1].includes("--ignore-scripts"));
      });
    }
  });

  describe("createNodejsBom() install containment", () => {
    const scan = async ({ packageManager, files = {}, installArgs }) => {
      const actualFs = await import("../core/fs.js");
      const safeSpawnSync = sinon
        .stub()
        .returns({ status: 1, stdout: "", stderr: "" });
      const { createNodejsBom: createNodejsBomMocked } = await esmock(
        "./jsBom.js",
        {
          "../core/fs.js": { ...actualFs, safeSpawnSync },
        },
      );
      const parent = mkdtempSync(join(tmpdir(), "cdxgen-js-contain-"));
      const tmpDir = join(parent, "project");
      mkdirSync(tmpDir);
      const variable = `${packageManager.split("@")[0].toUpperCase()}_INSTALL_ARGS`;
      const previous = process.env[variable];
      if (installArgs) {
        process.env[variable] = installArgs;
      }
      let rejected;
      try {
        writeFileSync(
          join(tmpDir, "package.json"),
          JSON.stringify({ name: "demo", version: "1.0.0", packageManager }),
          "utf-8",
        );
        for (const [name, content] of Object.entries(files)) {
          writeFileSync(join(tmpDir, name), content);
        }
        try {
          await createNodejsBomMocked(tmpDir, {
            installDeps: true,
            multiProject: false,
            projectType: ["js"],
            specVersion: 1.7,
          });
        } catch (err) {
          rejected = err;
        }
      } finally {
        if (installArgs) {
          if (previous === undefined) {
            delete process.env[variable];
          } else {
            process.env[variable] = previous;
          }
        }
        rmSync(parent, { recursive: true, force: true });
      }
      return {
        rejected,
        install: safeSpawnSync
          .getCalls()
          .find((call) => call.args[1]?.[0] === "install"),
      };
    };

    it("pins pnpm's global virtual store and version management", async () => {
      const { install } = await scan({ packageManager: "pnpm@12.9.1" });
      assert.strictEqual(install?.args[0], "pnpm");
      assert.strictEqual(
        install.args[1].at(-1),
        "--config.enable-global-virtual-store=false",
      );
      assert.ok(install.args[1].includes("--ignore-pnpmfile"));
      const env = install.args[2].env;
      assert.strictEqual(env.pnpm_config_enable_global_virtual_store, "false");
      assert.strictEqual(env.npm_config_enable_global_virtual_store, "false");
      assert.strictEqual(
        env.pnpm_config_manage_package_manager_versions,
        "false",
      );
      assert.strictEqual(
        env.npm_config_manage_package_manager_versions,
        "false",
      );
    });

    it("does not let PNPM_INSTALL_ARGS turn the global virtual store back on", async () => {
      const { install } = await scan({
        packageManager: "pnpm@12.9.1",
        installArgs:
          "--config.enable-global-virtual-store=true --frozen-lockfile",
      });
      assert.ok(install.args[1].includes("--frozen-lockfile"));
      assert.ok(
        !install.args[1].includes("--config.enable-global-virtual-store=true"),
      );
      assert.strictEqual(
        install.args[1].at(-1),
        "--config.enable-global-virtual-store=false",
      );
    });

    it("pins npm's install strategy over a project .npmrc and NPM_INSTALL_ARGS", async () => {
      const { install, rejected } = await scan({
        packageManager: "npm@11.0.0",
        files: { ".npmrc": "install-strategy=linked\n" },
        installArgs: "--install-strategy=linked --legacy-peer-deps",
      });
      assert.strictEqual(rejected, undefined);
      const args = install.args[1];
      assert.strictEqual(args.at(-1), "--install-strategy=hoisted");
      assert.ok(args.includes("--legacy-peer-deps"));
      assert.ok(!args.includes("--install-strategy=linked"));
      assert.strictEqual(
        install.args[2].env.npm_config_install_strategy,
        "hoisted",
      );
    });

    it("keeps Yarn from running a yarn-path script of the project", async () => {
      const { install } = await scan({ packageManager: "yarn@1.22.22" });
      assert.strictEqual(install.args[2].env.YARN_IGNORE_PATH, "1");
    });

    for (const [name, packageManager, files] of [
      [
        "a pnpm-workspace.yaml modulesDir outside the project",
        "pnpm@12.26.0",
        { "pnpm-workspace.yaml": "modulesDir: ../OUT\n" },
      ],
      [
        "a pnpm-workspace.yaml include that sets storeDir outside the project",
        "pnpm@12.26.0",
        {
          "pnpm-workspace.yaml": "include:\n  ./s.yaml: '*'\n",
          "s.yaml": "storeDir: ../OUT\n",
        },
      ],
      [
        "a pnpm-workspace.yaml packages entry outside the project",
        "pnpm@12.26.0",
        { "pnpm-workspace.yaml": "packages:\n  - '../sibling'\n" },
      ],
      [
        "a pnpm .npmrc store-dir outside the project",
        "pnpm@10.0.0",
        { ".npmrc": "store-dir=../OUT\n" },
      ],
      [
        "an npm .npmrc cache outside the project",
        "npm@11.0.0",
        { ".npmrc": "cache=../OUT\n" },
      ],
      [
        "an npm .npmrc logs-dir outside the project",
        "npm@11.0.0",
        { ".npmrc": "logs-dir=/var/tmp/logs\n" },
      ],
      [
        "a Yarn .yarnrc cache-folder outside the project",
        "yarn@1.22.22",
        { ".yarnrc": 'cache-folder "../OUT"\n' },
      ],
    ]) {
      it(`refuses ${name} before any install starts`, async () => {
        // The refusal prints a warning for each finding on stderr.
        const outcome = await scan({ packageManager, files });
        assert.match(String(outcome.rejected), /Refusing to run/);
        assert.strictEqual(outcome.install, undefined);
      });
    }

    it("leaves out the install, not the BOM, for a registry of a .yarnrc.yml", async () => {
      const { install, rejected } = await scan({
        packageManager: "yarn@4.19.0",
        files: {
          ".yarnrc.yml": 'npmRegistryServer: "https://npm.corp.invalid"\n',
        },
      });
      assert.strictEqual(rejected, undefined);
      assert.strictEqual(install, undefined);
    });

    it("still installs when the settings keep to the project", async () => {
      const { install, rejected } = await scan({
        packageManager: "pnpm@12.26.0",
        files: {
          "pnpm-workspace.yaml":
            "storeDir: .pnpm-store\nmodulesDir: node_modules\npackages:\n  - 'apps/*'\n",
        },
      });
      assert.strictEqual(rejected, undefined);
      assert.strictEqual(install?.args[0], "pnpm");
    });
  });
});

describe("createVscodeExtensionBom() path handling", () => {
  const loadWithHostStub = async () => {
    const real = await import("../helpers/vsixutils.js");
    const discoverIdeExtensionDirs = sinon.stub().returns([]);
    const { createVscodeExtensionBom: createMocked } = await esmock(
      "./jsBom.js",
      {
        "../helpers/vsixutils.js": { ...real, discoverIdeExtensionDirs },
      },
    );
    return { createMocked, discoverIdeExtensionDirs };
  };

  it("reads only the .vsix files of a folder that has them", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-vsix-dir-"));
    try {
      copyFileSync(
        join(
          "test",
          "data",
          "ide-extensions",
          "vsix",
          "Anthropic.claude-code-2.1.313@darwin-arm64.vsix",
        ),
        join(dir, "claude.VSIX"),
      );
      const { createMocked, discoverIdeExtensionDirs } =
        await loadWithHostStub();
      const bomData = await createMocked(dir, {
        multiProject: false,
        projectType: ["ide"],
      });
      sinon.assert.notCalled(discoverIdeExtensionDirs);
      assert.ok(
        bomData.bomJson.components.some(
          (c) =>
            c.purl ===
              "pkg:vscode-extension/anthropic/claude-code@2.1.313?platform=darwin-arm64" &&
            c.hashes?.length === 1,
        ),
      );
    } finally {
      rmSync(dir, { force: true, recursive: true });
    }
  });

  it("still scans the host for a source repository that contains an extension", async () => {
    const repo = mkdtempSync(join(tmpdir(), "cdxgen-ext-repo-"));
    try {
      for (const [folder, pkg] of [
        [
          "client",
          {
            name: "client",
            publisher: "me",
            version: "0.0.1",
            engines: { vscode: "^1.90.0" },
          },
        ],
        ["server", { name: "my-language-server", version: "1.0.0" }],
        ["docs", { name: "docs-site", version: "1.0.0" }],
      ]) {
        mkdirSync(join(repo, folder));
        writeFileSync(join(repo, folder, "package.json"), JSON.stringify(pkg));
      }
      const { createMocked, discoverIdeExtensionDirs } =
        await loadWithHostStub();
      const bomData = await createMocked(join(repo, "client"), {
        multiProject: false,
        projectType: ["ide"],
      });
      sinon.assert.calledOnce(discoverIdeExtensionDirs);
      const names = (bomData?.bomJson?.components || []).map((c) => c.name);
      assert.ok(!names.includes("docs-site"));
      assert.ok(!names.includes("my-language-server"));
    } finally {
      rmSync(repo, { force: true, recursive: true });
    }
  });

  it("reads a copied editor folder without this machine's editors", async () => {
    const { createMocked, discoverIdeExtensionDirs } = await loadWithHostStub();
    const bomData = await createMocked(
      join(
        "test",
        "data",
        "ide-extensions",
        "remote-linux-home",
        ".cursor-server",
        "extensions",
      ),
      { multiProject: false, projectType: ["ide"] },
    );
    sinon.assert.notCalled(discoverIdeExtensionDirs);
    const purls = bomData.bomJson.components.map((c) => c.purl);
    assert.ok(purls.includes("pkg:generic/cdxgen-ide/cursor-server@3.27.22"));
    assert.ok(
      purls.includes(
        "pkg:vscode-extension/anthropic/claude-code@2.1.313?platform=linux-x64",
      ),
    );
  });
});

describe("stripTrailingSlashes()", () => {
  it("removes only the slashes at the end of a pattern", () => {
    assert.strictEqual(stripTrailingSlashes("packages/*/"), "packages/*");
    assert.strictEqual(stripTrailingSlashes("packages///"), "packages");
    assert.strictEqual(stripTrailingSlashes("packages"), "packages");
    assert.strictEqual(stripTrailingSlashes("///"), "");
    assert.strictEqual(stripTrailingSlashes(""), "");
  });

  it("trims a long run of slashes that does not end the pattern", () => {
    const pattern = `p${"/".repeat(200000)}x`;
    assert.strictEqual(stripTrailingSlashes(pattern), pattern);
    assert.strictEqual(stripTrailingSlashes(`${pattern}//`), pattern);
  });
});

describe("createNodejsBom() with many lock files", () => {
  it("merges the dependencies of all yarn.lock files once", async () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-many-yarn-locks-"));
    try {
      const lockCount = 6;
      for (let i = 0; i < lockCount; i++) {
        const dir = join(root, `app${i}`);
        mkdirSync(dir, { recursive: true });
        writeFileSync(
          join(dir, "package.json"),
          JSON.stringify({
            name: `app${i}`,
            version: "1.0.0",
            dependencies: { [`dep${i}`]: "^1.0.0" },
          }),
        );
        writeFileSync(
          join(dir, "yarn.lock"),
          `# yarn lockfile v1\n\n\ndep${i}@^1.0.0:\n  version "1.0.0"\n`,
        );
      }
      const depsUtils = await import("../inventory/depsUtils.js");
      const mergeDependencies = sinon.spy(depsUtils.mergeDependencies);
      const { createNodejsBom: createNodejsBomMocked } = await esmock(
        "./jsBom.js",
        {
          "../inventory/depsUtils.js": { ...depsUtils, mergeDependencies },
        },
      );
      const { bomJson } = await createNodejsBomMocked(root, {
        installDeps: false,
        multiProject: true,
        specVersion: 1.7,
      });
      // One merge per lock file would cost everything collected so far for
      // each further lock file.
      assert.ok(
        mergeDependencies.callCount < lockCount,
        `mergeDependencies was called ${mergeDependencies.callCount} times`,
      );
      const refs = new Set((bomJson.dependencies || []).map((d) => d.ref));
      for (let i = 0; i < lockCount; i++) {
        assert.ok(refs.has(`pkg:npm/dep${i}@1.0.0`), `dep${i}`);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("createNodejsBom() with one version in several lock files", () => {
  const lockFiles = {
    npm: (section) => [
      "package-lock.json",
      JSON.stringify({
        name: "app",
        version: "1.0.0",
        lockfileVersion: 3,
        packages: {
          "": { name: "app", version: "1.0.0", [section]: { ms: "2.0.0" } },
          "node_modules/ms": {
            version: "2.0.0",
            ...(section === "devDependencies" ? { dev: true } : {}),
          },
        },
      }),
    ],
    pnpm: (section) => [
      "pnpm-lock.yaml",
      `lockfileVersion: '9.0'

importers:
  .:
    ${section}:
      ms:
        specifier: 2.0.0
        version: 2.0.0

packages:
  ms@2.0.0:
    resolution: {integrity: sha512-Tpp60P6IUJDTuOq/5Z8cdskzJujfwqfOTkrwIwj7IRISpnkJnT6SyJ4PCPnGMoFjC9ddhal5KVIYtAt97ix05A==}

snapshots:
  ms@2.0.0: {}
`,
    ],
    yarn: () => [
      "yarn.lock",
      `# yarn lockfile v1\n\n\nms@2.0.0:\n  version "2.0.0"\n`,
    ],
    bun: (section) => [
      "bun.lock",
      JSON.stringify({
        lockfileVersion: 1,
        workspaces: { "": { name: "app", [section]: { ms: "2.0.0" } } },
        packages: { ms: ["ms@2.0.0", "", {}, "sha512-abc"] },
      }),
    ],
  };
  const scan = async (projects, build) => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-dev-prod-locks-"));
    try {
      for (const [dir, manager, section] of projects) {
        mkdirSync(join(root, dir), { recursive: true });
        writeFileSync(
          join(root, dir, "package.json"),
          JSON.stringify({
            name: `app-${dir}`,
            version: "1.0.0",
            publisher: "acme",
            engines: { vscode: "^1.90.0" },
            [section]: { ms: "2.0.0" },
          }),
        );
        const [name, content] = lockFiles[manager](section);
        writeFileSync(join(root, dir, name), content);
      }
      const options = {
        installDeps: false,
        multiProject: true,
        specVersion: 1.7,
      };
      return build
        ? await build(root, options)
        : await createNodejsBom(root, options);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  };
  const findMs = (bomJson) =>
    bomJson.components.filter((c) => c.purl === "pkg:npm/ms@2.0.0");

  for (const other of ["npm", "pnpm", "yarn", "bun"]) {
    for (const [first, second] of [
      ["devDependencies", "dependencies"],
      ["dependencies", "devDependencies"],
    ]) {
      it(`keeps ms required when npm lists it in ${first} and ${other} in ${second}`, async () => {
        const result = await scan([
          ["a", "npm", first],
          ["b", other, second],
        ]);
        const found = findMs(result.bomJson);
        assert.strictEqual(found.length, 1);
        assert.strictEqual(found[0].scope, undefined);
        assert.strictEqual(
          getProp(found[0], "cdx:npm:package:development"),
          undefined,
        );
        const requiredOnly = filterBom(structuredClone(result.bomJson), {
          requiredOnly: true,
        });
        assert.strictEqual(findMs(requiredOnly).length, 1);
      });
    }
  }

  for (const [first, second] of [
    ["devDependencies", "dependencies"],
    ["dependencies", "devDependencies"],
  ]) {
    const projects = [
      ["a", "npm", first],
      ["b", "npm", second],
    ];
    const assertKept = (result) => {
      const found = findMs(result.bomJson);
      assert.strictEqual(found.length, 1);
      assert.strictEqual(found[0].scope, undefined);
      assert.strictEqual(
        getProp(found[0], "cdx:npm:package:development"),
        undefined,
      );
    };

    it(`keeps ms when two scanned paths list it in ${first} and then ${second}`, async () => {
      for (const projectType of [["js"], undefined]) {
        assertKept(
          await scan(projects, (root, options) =>
            createMultiXBom([join(root, "a"), join(root, "b")], {
              ...options,
              projectType,
            }),
          ),
        );
      }
    });

    it(`keeps ms when two extensions list it in ${first} and then ${second}`, async () => {
      assertKept(
        await scan(projects, (root, options) => {
          writeFileSync(join(root, "extensions.json"), "[]");
          return createVscodeExtensionBom(root, {
            ...options,
            deep: true,
            projectType: ["vscode-extension"],
          });
        }),
      );
    });
  }

  it("keeps ms optional when the other scanned path only has it installed", async () => {
    // An installed copy does not say whether it is for development.
    const result = await scan(
      [["a", "npm", "devDependencies"]],
      (root, options) => {
        const installed = join(root, "b", "node_modules", "ms");
        mkdirSync(installed, { recursive: true });
        writeFileSync(
          join(installed, "package.json"),
          JSON.stringify({ name: "ms", version: "2.0.0" }),
        );
        return createMultiXBom([join(root, "a"), join(root, "b")], {
          ...options,
          projectType: ["js"],
        });
      },
    );
    const [ms] = findMs(result.bomJson);
    assert.strictEqual(ms.scope, "optional");
    assert.strictEqual(getProp(ms, "cdx:npm:package:development"), "true");
  });

  it("keeps a version that every lock file uses for development optional", async () => {
    const result = await scan([
      ["a", "npm", "devDependencies"],
      ["b", "pnpm", "devDependencies"],
    ]);
    const [ms] = findMs(result.bomJson);
    assert.strictEqual(ms.scope, "optional");
    assert.strictEqual(getProp(ms, "cdx:npm:package:development"), "true");
  });
});

describe("addWasmComponentsFromImports() and credentials", () => {
  it("keeps the credentials of a wasm URL out of the component", () => {
    const wasmUrl =
      "https://deploy:secret@assets.example/calc.wasm?X-Amz-Signature=secret";
    const allImports = {
      [wasmUrl]: new Set([
        { fileName: "index.js", importedAs: wasmUrl, importedModules: ["add"] },
      ]),
    };
    const [wasm] = addWasmComponentsFromImports([], allImports);

    assert.strictEqual(wasm.name, "https://assets.example/calc.wasm");
    assert.strictEqual(
      wasm.purl,
      "pkg:generic/calc.wasm#https:/assets.example/calc.wasm",
    );
    assert.strictEqual(
      getProp(wasm, "internal:SrcFile"),
      "https://assets.example/calc.wasm",
    );
    assert.strictEqual(
      wasm.evidence.identity.methods[0].value,
      "https://assets.example/calc.wasm",
    );
    assert.ok(allImports["https://assets.example/calc.wasm"]);
    assert.ok(!JSON.stringify(wasm).includes("secret"));
  });

  it("keeps protocol-relative userinfo and relative queries out of the component", () => {
    const relative = "./pkg/engine.wasm?token=secret";
    const protocolRelative = "//ci-bot:secret@cdn.example/pkg/codec.wasm";
    const allImports = {
      [relative]: new Set([{ fileName: "a.js", importedAs: relative }]),
      [protocolRelative]: new Set([
        { fileName: "b.js", importedAs: protocolRelative },
      ]),
    };
    const pkgList = addWasmComponentsFromImports([], allImports);
    assert.deepStrictEqual(pkgList.map((p) => p.name).sort(), [
      "//cdn.example/pkg/codec.wasm",
      "pkg/engine.wasm",
    ]);
    assert.deepStrictEqual(
      pkgList.map((p) => getProp(p, "internal:SrcFile")).sort(),
      ["./pkg/engine.wasm", "//cdn.example/pkg/codec.wasm"],
    );
    for (const name of ["pkg/engine.wasm", "//cdn.example/pkg/codec.wasm"]) {
      for (const occurrence of allImports[name]) {
        assert.ok(!occurrence.importedAs.includes("secret"));
      }
    }
    assert.ok(!JSON.stringify(pkgList).includes("secret"));
  });
});

describe("createNodejsBom() without a lock file", () => {
  it("lists no installed package that links out of the scanned tree", async () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-nm-links-"));
    try {
      const root = join(work, "repo");
      mkdirSync(join(root, "node_modules", "left-pad"), { recursive: true });
      mkdirSync(join(work, "outside"));
      writeFileSync(
        join(root, "package.json"),
        JSON.stringify({ name: "app", version: "1.0.0" }),
      );
      writeFileSync(
        join(root, "node_modules", "left-pad", "package.json"),
        JSON.stringify({ name: "left-pad", version: "1.3.0" }),
      );
      writeFileSync(
        join(work, "outside", "package.json"),
        JSON.stringify({ name: "private-tool", version: "7.0.0" }),
      );
      symlinkSync(
        join(work, "outside"),
        join(root, "node_modules", "private-tool"),
        process.platform === "win32" ? "junction" : "dir",
      );
      const { bomJson } = await createNodejsBom(root, {
        installDeps: false,
        projectType: ["js"],
        specVersion: 1.7,
      });
      const purls = (bomJson?.components || []).map((c) => c.purl);
      assert.ok(purls.includes("pkg:npm/left-pad@1.3.0"), purls.join(", "));
      assert.ok(
        !purls.some((purl) => purl.includes("private-tool")),
        purls.join(", "),
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("skips the subpath manifests packages ship for deep imports", async () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-nm-subpath-"));
    const write = (file, content) => {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), content);
    };
    try {
      write(
        "package.json",
        JSON.stringify({
          name: "subpath-manifest-app",
          version: "3.1.0",
          private: true,
        }),
      );
      write(
        "node_modules/dom-helpers/package.json",
        JSON.stringify({ name: "dom-helpers", version: "1.2.0" }),
      );
      // The subpath manifest that dom-helpers ships for the deep import
      // dom-helpers/activeElement carries no version of its own.
      write(
        "node_modules/dom-helpers/activeElement/package.json",
        JSON.stringify({
          name: "dom-helpers/activeElement",
          private: true,
          main: "../cjs/activeElement.js",
        }),
      );
      write(
        "node_modules/@studio/fake/package.json",
        JSON.stringify({ name: "@studio/fake", version: "2.0.0" }),
      );
      write(
        "node_modules/@studio/fake/helpers/esm/package.json",
        JSON.stringify({
          name: "@studio/fake/helpers/esm",
          private: true,
          main: "../../cjs/helpers/esm/index.js",
        }),
      );
      write(
        "node_modules/a/package.json",
        JSON.stringify({ name: "a", version: "1.0.0" }),
      );
      write(
        "node_modules/a/node_modules/b/package.json",
        JSON.stringify({ name: "b", version: "0.5.0" }),
      );
      const { bomJson } = await createNodejsBom(root, {
        installDeps: false,
        projectType: ["js"],
        specVersion: 1.7,
      });
      const components = bomJson?.components || [];
      const purls = components.map((c) => c.purl).sort();
      assert.deepStrictEqual(purls, [
        "pkg:npm/%40studio/fake@2.0.0",
        "pkg:npm/a@1.0.0",
        "pkg:npm/b@0.5.0",
        "pkg:npm/dom-helpers@1.2.0",
      ]);
      for (const component of components) {
        assert.ok(component.version, `no version on ${component.purl}`);
        assert.ok(!component.purl.includes("%2F"), component.purl);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("createNodejsBom() pnpm optional and peer dependency edges", () => {
  const repoDir = join(
    dirname(fileURLToPath(import.meta.url)),
    "..",
    "..",
    "test",
    "data",
    "pnpm-optional-edges-repotest",
  );
  const options = {
    installDeps: false,
    multiProject: true,
    specVersion: 1.7,
    projectType: ["pnpm"],
  };
  const occurrenceFiles = (comp) => [
    ...new Set(
      (comp?.evidence?.occurrences || [])
        .map((o) => o.location.replaceAll("\\", "/"))
        .filter((location) => location.endsWith(".js")),
    ),
  ];

  it("links optional and peer dependencies to the root and to workspace members", async () => {
    const result = await createNodejsBom(repoDir, options);
    const deps = result.bomJson?.dependencies || [];
    const dependsOn = (ref) => deps.find((d) => d.ref === ref)?.dependsOn || [];
    const root = dependsOn("pkg:npm/optional-edges-root@1.0.0");
    assert.ok(root.includes("pkg:npm/body-reader@2.0.0"), root.join(","));
    assert.ok(root.includes("pkg:npm/host-lib@1.0.0"), root.join(","));
    assert.ok(root.includes("pkg:npm/@acme/squeeze@1.0.0"), root.join(","));
    const web = dependsOn("pkg:npm/@repo/web@1.0.0");
    assert.ok(web.includes("pkg:npm/@acme/squeeze@2.0.0"), web.join(","));
    assert.ok(web.includes("pkg:npm/ui-peer@3.0.0"), web.join(","));
  });

  it("credits an import of an optional dependency to the version the file resolves to", async () => {
    const result = await createNodejsBom(repoDir, options);
    const comps = result.bomJson?.components || [];
    const byRef = (ref) => comps.find((c) => c["bom-ref"] === ref);
    const optionalReader = byRef("pkg:npm/body-reader@2.0.0");
    const legacyReader = byRef("pkg:npm/body-reader@1.0.0");
    assert.deepStrictEqual(occurrenceFiles(optionalReader), ["index.js"]);
    assert.deepStrictEqual(occurrenceFiles(legacyReader), [
      "packages/legacy/index.js",
    ]);
    assert.strictEqual(optionalReader.scope, "optional");
    assert.deepStrictEqual(
      occurrenceFiles(byRef("pkg:npm/@acme/squeeze@2.0.0")),
      ["packages/web/server.js"],
    );
    assert.deepStrictEqual(
      occurrenceFiles(byRef("pkg:npm/@acme/squeeze@1.0.0")),
      [],
    );
  });
});

describe("createNodejsBom() on a manifest-only project", () => {
  const manifestOnlyDir = join(
    dirname(fileURLToPath(import.meta.url)),
    "..",
    "..",
    "test",
    "data",
    "npm-manifest-only",
  );

  it("builds the subject and the declared dependencies without an install", async () => {
    const result = await createNodejsBom(manifestOnlyDir, {
      installDeps: false,
      multiProject: false,
      specVersion: 1.7,
    });
    const bomJson = result.bomJson;
    // The root package.json names the component even though no lockfile was
    // parsed and nothing is installed.
    assert.strictEqual(
      bomJson.metadata?.component?.purl,
      "pkg:npm/%40acme/manifest-only-app@2.1.0",
    );
    const comps = bomJson.components || [];
    const find = (name) => comps.find((c) => c.name === name);
    // A declared dependency is a component carrying the declared range where
    // the schema allows it: external, ranged, never a version.
    const lodash = find("lodash");
    assert.strictEqual(lodash?.scope, "required");
    assert.strictEqual(lodash?.isExternal, true);
    assert.strictEqual(lodash?.versionRange, "vers:npm/>=4.17.21|<5.0.0");
    assert.strictEqual(lodash?.version, undefined);
    assert.strictEqual(
      getProp(lodash, "cdx:npm:declaredVersionRange"),
      "^4.17.21",
    );
    // A devDependency stays optional.
    assert.strictEqual(find("typescript")?.scope, "optional");
    assert.strictEqual(
      find("typescript")?.versionRange,
      "vers:npm/>=5.4.0|<5.5.0",
    );
    // An npm: alias names the real package.
    const chalk = find("chalk");
    assert.ok(chalk, "the alias must resolve to the real package name");
    assert.strictEqual(chalk?.versionRange, "vers:npm/>=5.3.0|<6.0.0");
    assert.strictEqual(
      getProp(chalk, "cdx:npm:declaredVersionRange"),
      "npm:chalk@^5.3.0",
    );
    // A git specifier keeps its cleaned URL and gets no range.
    const gitDep = find("git-dep");
    assert.strictEqual(gitDep?.versionRange, undefined);
    assert.strictEqual(
      getProp(gitDep, "cdx:npm:isRegistryDependency"),
      "false",
    );
    assert.strictEqual(
      getProp(gitDep, "cdx:npm:declaredVersionRange"),
      "git+https://github.com/acme/git-dep.git",
    );
    // A workspace member is part of the checkout, not externally provided.
    const wsMember = find("workspace-member");
    assert.strictEqual(wsMember?.isExternal, undefined);
    assert.strictEqual(wsMember?.versionRange, undefined);
    assert.strictEqual(
      getProp(wsMember, "cdx:npm:declaredVersionRange"),
      "workspace:*",
    );
    // No component may carry a version next to a versionRange.
    for (const comp of comps) {
      assert.ok(
        !(comp.version && comp.versionRange),
        `${comp.name} carries both version and versionRange`,
      );
    }
    // The root's dependsOn lists the declared dependencies.
    const rootEdges = (bomJson.dependencies || []).find(
      (d) => d.ref === bomJson.metadata.component["bom-ref"],
    );
    assert.deepStrictEqual([...(rootEdges?.dependsOn || [])].sort(), [
      "pkg:npm/@types/node",
      "pkg:npm/chalk",
      "pkg:npm/fsevents",
      "pkg:npm/git-dep",
      "pkg:npm/lodash",
      "pkg:npm/react",
      "pkg:npm/typescript",
      "pkg:npm/workspace-member",
    ]);
    assert.strictEqual(await validateBom(bomJson), true);
  });

  it("keeps the declared range in a property on spec 1.6", async () => {
    const result = await createNodejsBom(manifestOnlyDir, {
      installDeps: false,
      multiProject: false,
      specVersion: 1.6,
    });
    const bomJson = result.bomJson;
    const comps = bomJson.components || [];
    assert.ok(comps.length);
    for (const comp of comps) {
      assert.strictEqual(comp.versionRange, undefined);
      assert.strictEqual(comp.isExternal, undefined);
    }
    const typescript = comps.find((c) => c.name === "typescript");
    assert.strictEqual(
      getProp(typescript, "cdx:npm:declaredVersionRange"),
      "~5.4.0",
    );
    assert.strictEqual(await validateBom(bomJson), true);
  });

  it("reports the subject of a zero-dependency package (jose)", async () => {
    const joseDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "cbom-js-jose",
    );
    const result = await createNodejsBom(joseDir, {
      installDeps: false,
      multiProject: false,
      specVersion: 1.7,
    });
    const bomJson = result.bomJson;
    assert.strictEqual(bomJson.metadata?.component?.purl, "pkg:npm/jose@6.3.1");
    // An empty dependency map correctly yields no dependency components.
    assert.deepStrictEqual(bomJson.components || [], []);
    assert.strictEqual(await validateBom(bomJson), true);
  });
});

it("an image scan skips a package.json with neither a name nor a version", async () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-nameless-manifest-"));
  const fetchLicense = process.env.FETCH_LICENSE;
  delete process.env.FETCH_LICENSE;
  try {
    for (const [dir, manifest] of [
      ["go/vendor/telemetry", { devDependencies: { eslint: "8.40.0" } }],
      ["srv/app", { version: "1.2.3" }],
      ["srv/site", { name: "site" }],
    ]) {
      mkdirSync(join(root, dir), { recursive: true });
      writeFileSync(join(root, dir, "package.json"), JSON.stringify(manifest));
    }
    const { bomJson } = await createNodejsBom(root, {
      multiProject: true,
      projectType: ["oci"],
    });
    assert.deepStrictEqual(bomJson.components.map((c) => c.purl).sort(), [
      "pkg:npm/app@1.2.3",
      "pkg:npm/site",
    ]);
  } finally {
    if (fetchLicense !== undefined) {
      process.env.FETCH_LICENSE = fetchLicense;
    }
    rmSync(root, { recursive: true, force: true });
  }
});
