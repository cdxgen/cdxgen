/**
 * How createMultiXBom runs and merges the per-ecosystem builders for a path.
 * Most tests replace every builder with a stub, so they cover the merge rules
 * of the step list in createMultiXBom without any real project on disk. The
 * final test runs the real ruby and c builders to check the options object
 * the steps share.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { PROJECT_TYPE_ALIASES } from "../core/env.js";

const purlOf = (name) => `pkg:generic/${name}@1.0.0`;
const component = (name) => ({
  type: "library",
  name,
  version: "1.0.0",
  purl: purlOf(name),
  "bom-ref": purlOf(name),
});

/**
 * Loads index.js with every builder stubbed. Each stub records its call,
 * then sets options.parentComponent the way builders that force their own
 * project do, and returns what resultFor gives for its ecosystem and path
 * (resultFor may be async, to finish the paths in a chosen order).
 */
const loadWithStubs = async (resultFor, otherMocks = {}) => {
  const calls = [];
  const stub = (eco) => async (path, options) => {
    calls.push({ eco, path, parent: options.parentComponent?.["bom-ref"] });
    options.parentComponent = { "bom-ref": `forced-by-${eco}` };
    return structuredClone((await resultFor(eco, path)) || {});
  };
  const builders = {
    "./jsBom.js": {
      createAsarBom: "asar",
      createCaxaBom: "caxa",
      createChromeExtensionBom: "chrome-extension",
      createNodejsBom: "js",
      createVscodeExtensionBom: "vscode-extension",
    },
    "./jvmBom.js": { createJarBom: "jar", createJavaBom: "java" },
    "./managedBom.js": {
      createCloudBuildBom: "cloudbuild",
      createCryptoCertsBom: "cbom",
      createCsharpBom: "csharp",
      createGitHubBom: "github",
      createHelmBom: "helm",
      createJenkinsBom: "jenkins",
      createPHPBom: "php",
      createPerlBom: "perl",
      createPythonBom: "py",
      createRBom: "r",
      createRubyBom: "ruby",
      createTerraformBom: "terraform",
    },
    "./nativeBom.js": {
      createBloodBom: "blood",
      createClojureBom: "clojure",
      createCocoaBom: "cocoa",
      createCppBom: "c",
      createCrystalBom: "crystal",
      createDartBom: "dart",
      createElixirBom: "elixir",
      createElmBom: "elm",
      createErlangBom: "erlang",
      createGleamBom: "gleam",
      createGoBom: "go",
      createHaskellBom: "haskell",
      createJuliaBom: "julia",
      createLuaBom: "lua",
      createNimBom: "nim",
      createNixBom: "nix",
      createOCamlBom: "ocaml",
      createRustBom: "rust",
      createSpackBom: "spack",
      createSwiftBom: "swift",
      createZigBom: "zig",
    },
  };
  const mocks = {};
  for (const [module, functions] of Object.entries(builders)) {
    mocks[module] = Object.fromEntries(
      Object.entries(functions).map(([fn, eco]) => [fn, stub(eco)]),
    );
  }
  const { createMultiXBom } = await esmock("./index.js", {
    ...mocks,
    ...otherMocks,
  });
  return { calls, createMultiXBom };
};

const withProjectDir = async (fn) => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-multix-steps-"));
  try {
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

/** Runs fn with several empty project directories under one temp root. */
const withProjectDirs = async (count, fn) =>
  withProjectDir(async (root) => {
    const dirs = [];
    for (let i = 0; i < count; i++) {
      const dir = join(root, `project-${i}`);
      mkdirSync(dir);
      dirs.push(dir);
    }
    return fn(dirs, root);
  });

const scan = (createMultiXBom, projectType, extra = {}) =>
  withProjectDir((dir) =>
    createMultiXBom([dir], { projectType, multiProject: true, ...extra }),
  );

describe("createMultiXBom() per-ecosystem steps", () => {
  it("runs the builders in order, each from the caller's parent component", async () => {
    const { calls, createMultiXBom } = await loadWithStubs(() => ({}));
    await withProjectDir((dir) =>
      createMultiXBom([dir], {
        multiProject: true,
        specVersion: 1.6,
        includeCrypto: true,
        parentComponent: { "bom-ref": "pkg:generic/caller@1.0.0" },
      }),
    );
    assert.deepStrictEqual(
      calls.map((c) => c.eco),
      [
        "js",
        "java",
        "py",
        "go",
        "rust",
        "php",
        "ruby",
        "csharp",
        "dart",
        "haskell",
        "elixir",
        "c",
        "clojure",
        "github",
        "cloudbuild",
        "swift",
        "jar",
        "cocoa",
        "nix",
        "blood",
        "zig",
        "gleam",
        "julia",
        "erlang",
        "ocaml",
        "elm",
        "crystal",
        "nim",
        "lua",
        "spack",
        "r",
        "perl",
        "terraform",
        "cbom",
      ],
    );
    for (const call of calls) {
      assert.strictEqual(call.parent, "pkg:generic/caller@1.0.0", call.eco);
    }
  });

  it("has a step for every type that reads a project directory", async () => {
    // These types read one file, a cache, the host or a running command
    // instead of a project directory, or repeat the scan for other types.
    const withoutStep = [
      "agentic",
      "ai-provenance",
      "android",
      "binary",
      "cargo-cache",
      "dynamic",
      "gradle-index",
      "hbom",
      "helm-index",
      "maven-index",
      "oci",
      "oci-dir",
      "os",
      "sbt-index",
      "universal",
    ];
    // The builder of this type is not stubbed, so it answers for itself.
    const notStubbed = ["firmware"];
    const { calls, createMultiXBom } = await loadWithStubs(() => ({}));
    const missing = [];
    await withProjectDir(async (dir) => {
      for (const type of Object.keys(PROJECT_TYPE_ALIASES)) {
        if (notStubbed.includes(type)) {
          continue;
        }
        calls.length = 0;
        await createMultiXBom([dir], {
          multiProject: true,
          projectType: [PROJECT_TYPE_ALIASES[type][0]],
        });
        if (!calls.length) {
          missing.push(type);
        }
      }
    });
    assert.deepStrictEqual(
      missing.filter((type) => !withoutStep.includes(type)),
      [],
    );
  });

  it("runs the helm and jenkins builders only when they are asked for", async () => {
    const { calls, createMultiXBom } = await loadWithStubs(() => ({}));
    await scan(createMultiXBom, ["helm", "jenkins"]);
    assert.deepStrictEqual(
      calls.map((c) => c.eco),
      ["jenkins", "helm"],
    );
  });

  const javaResult = (eco) =>
    eco === "java"
      ? {
          bomJson: {
            components: [component("guava"), component("lib")],
            dependencies: [],
          },
          parentComponent: {
            ...component("multi-demo"),
            components: [component("app"), component("lib")],
          },
        }
      : {};
  const subComponentNames = (result) =>
    (result.bomJson.metadata.component.components || []).map((c) => c.name);

  // One test for both settings: the tests in this file run concurrently and
  // the setting is read from the environment.
  it("moves gradle sub-projects that are also components unless GRADLE_RESOLVE_FROM_NODE is false", async () => {
    const saved = process.env.GRADLE_RESOLVE_FROM_NODE;
    try {
      delete process.env.GRADLE_RESOLVE_FROM_NODE;
      let { createMultiXBom } = await loadWithStubs(javaResult);
      let result = await withProjectDir((dir) =>
        createMultiXBom([dir], { projectType: ["java", "js"] }),
      );
      assert.deepStrictEqual(subComponentNames(result), ["app"]);
      process.env.GRADLE_RESOLVE_FROM_NODE = "false";
      ({ createMultiXBom } = await loadWithStubs(javaResult));
      result = await withProjectDir((dir) =>
        createMultiXBom([dir], { projectType: ["java", "js"] }),
      );
      assert.deepStrictEqual(subComponentNames(result).sort(), ["app", "lib"]);
    } finally {
      if (saved === undefined) {
        delete process.env.GRADLE_RESOLVE_FROM_NODE;
      } else {
        process.env.GRADLE_RESOLVE_FROM_NODE = saved;
      }
    }
  });

  it("keeps a csharp project that uses no packages", async () => {
    const { createMultiXBom } = await loadWithStubs((eco) =>
      eco === "csharp"
        ? {
            bomJson: {
              components: [],
              dependencies: [{ ref: purlOf("console-app"), dependsOn: [] }],
            },
            parentComponent: component("console-app"),
          }
        : {},
    );
    const result = await withProjectDir((dir) =>
      createMultiXBom([dir], { projectType: ["csharp", "js"] }),
    );
    assert.strictEqual(
      result.bomJson.metadata.component["bom-ref"],
      purlOf("console-app"),
    );
  });

  it("keeps the subject a builder detected from a manifest it resolved no packages from", async () => {
    // A package.json with no lockfile and no dependencies: the npm builder
    // names the project and resolves nothing from it (issue 5032). The
    // builder's parent must stay a parent candidate even though the result
    // has no component to merge, or the BOM loses its subject.
    const npmParent = {
      type: "application",
      name: "jose",
      version: "6.3.1",
      purl: "pkg:npm/jose@6.3.1",
      "bom-ref": "pkg:npm/jose@6.3.1",
    };
    const { createMultiXBom } = await loadWithStubs((eco) =>
      eco === "js"
        ? {
            bomJson: { components: [], dependencies: [] },
            parentComponent: npmParent,
          }
        : {},
    );
    const result = await withProjectDir((dir) => {
      writeFileSync(join(dir, "package.json"), "{}");
      return createMultiXBom([dir], { specVersion: 1.6, multiProject: true });
    });
    assert.strictEqual(result.parentComponent?.purl, "pkg:npm/jose@6.3.1");
    assert.strictEqual(
      result.bomJson.metadata.component?.purl,
      "pkg:npm/jose@6.3.1",
    );
  });

  it("gives a path without any manifest no subject a builder invented", async () => {
    // The python, ruby, C#, C/C++ and jar builders answer with a project
    // named after the directory when they find nothing. That candidate is
    // not a project the scan detected, so a path without any manifest keeps
    // producing a BOM without a subject.
    const { createMultiXBom } = await loadWithStubs((eco) =>
      eco === "py"
        ? {
            bomJson: { components: [], dependencies: [] },
            parentComponent: {
              type: "application",
              name: "emptydir",
              version: "latest",
              purl: "pkg:pypi/emptydir@latest",
              "bom-ref": "pkg:pypi/emptydir@latest",
            },
          }
        : {},
    );
    const result = await withProjectDir((dir) =>
      createMultiXBom([dir], { specVersion: 1.6, multiProject: true }),
    );
    assert.strictEqual(result.bomJson.metadata.component, undefined);
  });

  it("does not throw when a js builder returns components without a parent component", async () => {
    const { createMultiXBom } = await loadWithStubs((eco) =>
      eco === "js"
        ? { bomJson: { components: [component("left-pad")], dependencies: [] } }
        : {},
    );
    const result = await withProjectDir((dir) =>
      createMultiXBom([dir], { projectType: ["js", "java"] }),
    );
    assert.ok(
      result.bomJson.components.some((c) => c.name === "left-pad"),
      "the js components are kept",
    );
  });
  it("runs the extension and archive builders in order", async () => {
    const { calls, createMultiXBom } = await loadWithStubs(() => ({}));
    await scan(createMultiXBom, [
      "terraform",
      "chrome-extension",
      "vscode-extension",
      "asar",
      "caxa",
    ]);
    assert.deepStrictEqual(
      calls.map((c) => c.eco),
      ["caxa", "asar", "vscode-extension", "chrome-extension", "terraform"],
    );
  });

  it("drops ruby dependency edges that point back at the ruby project", async () => {
    const { createMultiXBom } = await loadWithStubs((eco) =>
      eco === "ruby"
        ? {
            bomJson: {
              components: [component("rack"), component("rake")],
              dependencies: [
                {
                  ref: purlOf("rack"),
                  dependsOn: [purlOf("rails-app"), purlOf("rake")],
                },
              ],
            },
            parentComponent: component("rails-app"),
          }
        : {},
    );
    const result = await scan(createMultiXBom, ["ruby", "js"]);
    const rack = result.bomJson.dependencies.find(
      (d) => d.ref === purlOf("rack"),
    );
    assert.deepStrictEqual(rack.dependsOn, [purlOf("rake")]);
  });

  it("merges the crypto scan's own dependencies and does not keep its parent", async () => {
    const { createMultiXBom } = await loadWithStubs((eco) =>
      eco === "cbom"
        ? {
            bomJson: { components: [component("rsa-key")] },
            dependencies: [{ ref: purlOf("rsa-key"), dependsOn: [] }],
            parentComponent: component("crypto-root"),
          }
        : {},
    );
    const result = await scan(createMultiXBom, ["js"], {
      specVersion: 1.6,
      includeCrypto: true,
    });
    assert.ok(
      result.bomJson.dependencies.some((d) => d.ref === purlOf("rsa-key")),
      "the crypto dependencies are merged",
    );
    assert.ok(
      !JSON.stringify(result.bomJson.metadata).includes("crypto-root"),
      "the crypto scan's parent is not a sub-component",
    );
  });

  it("keeps php platform properties when the lock lists no packages", async () => {
    const { createMultiXBom } = await loadWithStubs((eco) =>
      eco === "php"
        ? {
            bomJson: { components: [], dependencies: [] },
            metadataProperties: [
              { name: "cdx:php:platform:php", value: "8.4" },
            ],
          }
        : {},
    );
    const result = await scan(createMultiXBom, ["php", "js"]);
    assert.ok(
      JSON.stringify(result.bomJson.metadata).includes("cdx:php:platform:php"),
      "the platform property reaches the metadata",
    );
  });

  it("places the crypto scan's project properties on the subject", async () => {
    // The skipped-algorithm counts describe the project the subject names,
    // the same place attachCryptoAssets puts them for a single type (issue
    // 5032). The properties of other generators stay on the document.
    const npmParent = {
      type: "application",
      name: "jose",
      version: "6.3.1",
      purl: "pkg:npm/jose@6.3.1",
      "bom-ref": "pkg:npm/jose@6.3.1",
    };
    const { createMultiXBom } = await loadWithStubs((eco) => {
      if (eco === "js") {
        return {
          bomJson: { components: [], dependencies: [] },
          parentComponent: npmParent,
        };
      }
      if (eco === "cbom") {
        return {
          bomJson: { components: [component("aes")] },
          metadataProperties: [
            { name: "cdx:crypto:skippedAlgorithmCount", value: "2" },
            { name: "cdx:crypto:skippedAlgorithms", value: "AES-CMAC,XTS" },
            { name: "cdx:php:platform:php", value: "8.4" },
          ],
        };
      }
      return {};
    });
    const result = await withProjectDir((dir) => {
      writeFileSync(join(dir, "package.json"), "{}");
      return createMultiXBom([dir], {
        specVersion: 1.6,
        multiProject: true,
        includeCrypto: true,
      });
    });
    const subjectProps = (
      result.bomJson.metadata.component?.properties || []
    ).map((p) => p.name);
    assert.ok(
      subjectProps.includes("cdx:crypto:skippedAlgorithmCount"),
      "the skipped count sits on the subject",
    );
    assert.ok(
      subjectProps.includes("cdx:crypto:skippedAlgorithms"),
      "the skipped names sit on the subject",
    );
    const docProps = (result.bomJson.metadata.properties || []).map(
      (p) => p.name,
    );
    assert.ok(
      docProps.includes("cdx:php:platform:php"),
      "the properties of other generators stay on the document metadata",
    );
    assert.ok(
      !docProps.includes("cdx:crypto:skippedAlgorithmCount"),
      "the skipped count is not duplicated on the document metadata",
    );
  });

  it("keeps the crypto scan's project properties on the metadata when the BOM has no subject", async () => {
    const { createMultiXBom } = await loadWithStubs((eco) =>
      eco === "cbom"
        ? {
            bomJson: { components: [component("aes")] },
            metadataProperties: [
              { name: "cdx:crypto:skippedAlgorithmCount", value: "2" },
              { name: "cdx:crypto:skippedAlgorithms", value: "AES-CMAC,XTS" },
            ],
          }
        : {},
    );
    const result = await withProjectDir((dir) =>
      createMultiXBom([dir], {
        specVersion: 1.6,
        multiProject: true,
        includeCrypto: true,
      }),
    );
    const docProps = (result.bomJson.metadata.properties || []).map(
      (p) => p.name,
    );
    assert.ok(
      docProps.includes("cdx:crypto:skippedAlgorithmCount"),
      "without a subject the skipped count stays on the document metadata",
    );
    assert.strictEqual(
      result.bomJson.metadata.component,
      undefined,
      "no subject was invented",
    );
  });

  it("keeps python and c formulation when no components are found", async () => {
    const { createMultiXBom } = await loadWithStubs((eco) =>
      ["py", "c"].includes(eco)
        ? {
            bomJson: { components: [], dependencies: [] },
            formulationList: [component(`${eco}-toolchain`)],
          }
        : {},
    );
    const result = await scan(createMultiXBom, ["python", "c"]);
    assert.deepStrictEqual(
      result.formulationList.map((c) => c.name),
      ["py-toolchain", "c-toolchain"],
    );
  });

  it("orders the formulation of concurrently scanned paths by path", async () => {
    // The paths must really run at the same time for the order to be at
    // risk, so the test sets the concurrency itself and checks that the py
    // builders overlapped. With paths scanned one at a time, for example in
    // debug mode, it fails instead of passing without testing anything.
    const saved = process.env.CDXGEN_MAX_PATH_SCANS;
    process.env.CDXGEN_MAX_PATH_SCANS = "3";
    let running = 0;
    let mostRunning = 0;
    try {
      const { createMultiXBom } = await loadWithStubs(async (eco, path) => {
        if (eco !== "py") {
          return {};
        }
        const index = Number(path.slice(-1));
        running += 1;
        mostRunning = Math.max(mostRunning, running);
        // the first path finishes last
        await new Promise((r) => setTimeout(r, index === 0 ? 60 : 5));
        running -= 1;
        return {
          bomJson: { components: [], dependencies: [] },
          formulationList: [component(`toolchain-${index}`)],
        };
      });
      const result = await withProjectDirs(3, (dirs) =>
        createMultiXBom(dirs, { projectType: ["python", "js"] }),
      );
      assert.ok(mostRunning > 1, "the py builders of the paths overlapped");
      assert.deepStrictEqual(
        result.formulationList.map((c) => c.name),
        ["toolchain-0", "toolchain-1", "toolchain-2"],
      );
    } finally {
      if (saved === undefined) {
        delete process.env.CDXGEN_MAX_PATH_SCANS;
      } else {
        process.env.CDXGEN_MAX_PATH_SCANS = saved;
      }
    }
  });

  it("merges the services a js project defines", async () => {
    const { createMultiXBom } = await loadWithStubs((eco) =>
      eco === "js"
        ? {
            bomJson: {
              components: [component("express")],
              dependencies: [],
              services: [
                {
                  "bom-ref": "urn:service:api:1.0.0",
                  name: "api",
                  version: "1.0.0",
                },
              ],
            },
            parentComponent: component("web-app"),
          }
        : {},
    );
    const result = await scan(createMultiXBom, ["js", "java"]);
    assert.ok(
      result.bomJson.services?.some((s) => s.name === "api"),
      "the js service is kept",
    );
  });

  it("does not merge dependencies and services again for each path that adds none", async () => {
    // Both merges rebuild everything collected so far, and an image decides
    // how many of its directories are scanned, so the number of merges must
    // not follow the number of paths.
    const depsUtils = await import("../inventory/depsUtils.js");
    const scanPaths = async (pathCount) => {
      const merges = { dependencies: 0, services: 0 };
      const { createMultiXBom } = await loadWithStubs(
        (eco, path) =>
          eco === "js" && path.endsWith("project-0")
            ? {
                bomJson: {
                  components: [component("express"), component("qs")],
                  dependencies: [
                    { ref: purlOf("express"), dependsOn: [purlOf("qs")] },
                  ],
                },
              }
            : {},
        {
          "../inventory/depsUtils.js": {
            mergeDependencies: (...args) => {
              merges.dependencies += 1;
              return depsUtils.mergeDependencies(...args);
            },
            mergeServices: (...args) => {
              merges.services += 1;
              return depsUtils.mergeServices(...args);
            },
          },
        },
      );
      const { bomJson } = await withProjectDirs(pathCount, (dirs) =>
        createMultiXBom(dirs, {
          projectType: ["js"],
          multiProject: true,
          services: [{ name: "db", version: "1.0.0" }],
        }),
      );
      return {
        merges,
        dependencies: bomJson.dependencies,
        services: bomJson.services,
      };
    };
    const fewPaths = await scanPaths(2);
    assert.deepStrictEqual(
      fewPaths.dependencies.find((d) => d.ref === purlOf("express"))?.dependsOn,
      [purlOf("qs")],
    );
    assert.deepStrictEqual(
      fewPaths.services?.map((s) => s.name),
      ["db"],
    );
    assert.deepStrictEqual(await scanPaths(12), fewPaths);
  });

  it("scans the host's chrome extensions once, and every explicit extension path", async () => {
    const { calls, createMultiXBom } = await loadWithStubs(() => ({}));
    await withProjectDirs(3, (dirs) => {
      writeFileSync(join(dirs[2], "manifest.json"), "{}");
      return createMultiXBom(dirs, {
        projectType: ["chrome-extension"],
        multiProject: true,
      });
    });
    const chromeCalls = calls.filter((c) => c.eco === "chrome-extension");
    assert.strictEqual(chromeCalls.length, 2);
    assert.ok(
      chromeCalls.some((c) => c.path.endsWith("project-2")),
      "the explicit extension path is scanned",
    );
  });

  it("keeps cocoa components when the result has no dependency list", async () => {
    const { createMultiXBom } = await loadWithStubs((eco) =>
      eco === "cocoa"
        ? {
            bomJson: { components: [component("AFNetworking")] },
            parentComponent: component("ios-app"),
          }
        : {},
    );
    const result = await scan(createMultiXBom, ["cocoa", "js"]);
    assert.ok(
      result.bomJson.components.some((c) => c.name === "AFNetworking"),
      "the cocoa components are kept",
    );
  });

  it("keeps a csharp project whose result has dependencies but no components list", async () => {
    const { createMultiXBom } = await loadWithStubs((eco) =>
      eco === "csharp"
        ? {
            bomJson: {
              dependencies: [{ ref: purlOf("console-app"), dependsOn: [] }],
            },
            parentComponent: component("console-app"),
          }
        : {},
    );
    const result = await scan(createMultiXBom, ["csharp", "js"]);
    assert.strictEqual(
      result.bomJson.metadata.component["bom-ref"],
      purlOf("console-app"),
    );
  });
});

describe("createMultiXBom() with the real ruby and c builders", () => {
  // The ruby step widens includeNodeModulesDir for its own gem search, and
  // the c step reads the same options object when it looks for vendored
  // code, so node_modules must stay out of that search.
  it("does not report node_modules directories as vendored code", async () => {
    const { createMultiXBom } = await import("./index.js");
    const MIT =
      "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\n";
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-multix-node-modules-"));
    try {
      writeFileSync(
        join(dir, "package.json"),
        JSON.stringify({ name: "web-app", license: "Apache-2.0" }),
      );
      mkdirSync(join(dir, "node_modules", "debug"), { recursive: true });
      writeFileSync(join(dir, "node_modules", "debug", "LICENSE"), MIT);
      mkdirSync(join(dir, "third_party", "json"), { recursive: true });
      writeFileSync(join(dir, "third_party", "json", "LICENSE"), MIT);
      const result = await createMultiXBom([dir], {
        projectType: ["ruby", "c"],
        specVersion: 1.6,
      });
      const purls = (result.bomJson.components || []).map((c) => c.purl);
      assert.ok(
        !purls.some(
          (p) => p?.startsWith("pkg:generic/") && p.includes("#node_modules/"),
        ),
        purls.join(", "),
      );
      assert.ok(
        purls.includes("pkg:generic/json#third_party/json"),
        purls.join(", "),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
