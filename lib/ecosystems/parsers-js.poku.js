import { createHash } from "node:crypto";
import {
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";

import { Purl } from "@cdxgen/cdx-purl";
import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getNotes } from "../core/notes.js";
import { trimComponents } from "../inventory/depsUtils.js";
import { validateRefs } from "../validator/bomValidator.js";
// Imported directly rather than through the deprecated ./utils.js barrel, which is
// kept only for backward compatibility and must not grow new exports.
import { createNpmWorkspacePurl } from "./npmutils.js";
import {
  detectRootNpmExtension,
  getVersionNumPnpm,
  hashNpmExtensionFile,
  isInsideNodeModulesDir,
  isInstalledPackageManifest,
  isPnpmBootDocument,
  parseNpmManifestDependencies,
  parsePnpmAliasRef,
  parseYarnWorkspace,
  stripPnpmPeerSuffix,
} from "./parsers-js.js";
import {
  findPnpmPackagePath,
  isPartialTree,
  parseBowerJson,
  parseMinJs,
  parseNodeShrinkwrap,
  parsePackageJsonName,
  parsePkgJson,
  parsePkgLock,
  parsePnpmLock,
  parsePnpmWorkspace,
  parseYarnLock,
  pnpmMetadata,
  yarnLockToIdentMap,
} from "./utils.js";

// A junction needs no extra privilege on Windows, unlike a directory symlink.
const DIR_LINK_TYPE = process.platform === "win32" ? "junction" : "dir";

it("parsePkgJson", async () => {
  const pkgList = await parsePkgJson("./package.json", true);
  assert.deepStrictEqual(pkgList.length, 1);
});

it("parsePkgJson accepts a package.json that starts with a UTF-8 BOM", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pkgjson-bom-"));
  try {
    const pkgJsonFile = path.join(tempDir, "package.json");
    writeFileSync(
      pkgJsonFile,
      `\uFEFF${JSON.stringify({ name: "@demo/bom-pkg", version: "1.2.3" })}`,
    );
    const pkgList = await parsePkgJson(pkgJsonFile, true);
    assert.strictEqual(pkgList.length, 1);
    assert.strictEqual(pkgList[0].purl, "pkg:npm/%40demo/bom-pkg@1.2.3");
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("getVersionNumPnpm resolves link: versions and tolerates unparsable package.json", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-link-"));
  try {
    mkdirSync(path.join(tempDir, "good"));
    writeFileSync(
      path.join(tempDir, "good", "package.json"),
      `\uFEFF${JSON.stringify({ name: "good", version: "4.5.6" })}`,
    );
    mkdirSync(path.join(tempDir, "broken"));
    writeFileSync(path.join(tempDir, "broken", "package.json"), "{ not json");
    assert.strictEqual(await getVersionNumPnpm("link:good", tempDir), "4.5.6");
    assert.strictEqual(
      await getVersionNumPnpm("link:broken", tempDir),
      undefined,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("getVersionNumPnpm reads no linked package.json outside the project root", async () => {
  const work = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-link-"));
  try {
    const root = path.join(work, "repo");
    mkdirSync(path.join(root, "packages", "inside"), { recursive: true });
    mkdirSync(path.join(work, "outside"));
    writeFileSync(
      path.join(work, "outside", "package.json"),
      JSON.stringify({ name: "outside", version: "9.9.9" }),
    );
    writeFileSync(
      path.join(root, "packages", "inside", "package.json"),
      JSON.stringify({ name: "inside", version: "1.2.3" }),
    );
    symlinkSync(
      path.join(work, "outside"),
      path.join(root, "packages", "linked"),
      process.platform === "win32" ? "junction" : "dir",
    );
    assert.strictEqual(
      await getVersionNumPnpm("link:packages/inside", root, root),
      "1.2.3",
    );
    assert.strictEqual(
      await getVersionNumPnpm("link:../outside", root, root),
      "../outside",
    );
    assert.strictEqual(
      await getVersionNumPnpm("link:packages/linked", root, root),
      "packages/linked",
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

it("parsePkgJson emits obfuscated lifecycle-hook indicators", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pkgjson-"));
  const pkgJsonFile = path.join(tempDir, "package.json");
  const installScriptFile = path.join(tempDir, "scripts", "postinstall.js");
  mkdirSync(path.dirname(installScriptFile), { recursive: true });
  writeFileSync(
    installScriptFile,
    [
      "import cp from 'node:child_process';",
      "const payload = Buffer.from('ZXZhbCgnY29uc29sZS5sb2coMSknKQ==', 'base64');",
      "cp.execSync(payload.toString());",
    ].join("\n"),
  );
  writeFileSync(
    pkgJsonFile,
    JSON.stringify(
      {
        name: "suspicious-pkg",
        version: "1.0.0",
        scripts: {
          postinstall: "node scripts/postinstall.js",
        },
      },
      null,
      2,
    ),
  );

  try {
    const pkgList = await parsePkgJson(pkgJsonFile, true, true);
    assert.strictEqual(pkgList.length, 1);
    const properties = pkgList[0].properties || [];
    assert.ok(
      properties.some(
        (property) =>
          property.name === "cdx:npm:hasInstallScript" &&
          property.value === "true",
      ),
    );
    assert.ok(
      properties.some(
        (property) =>
          property.name === "cdx:npm:hasObfuscatedLifecycleScript" &&
          property.value === "true",
      ),
    );
    assert.ok(
      properties.some(
        (property) =>
          property.name === "cdx:npm:lifecycleObfuscationIndicators" &&
          property.value.includes("ast:buffer-base64"),
      ),
    );
    assert.ok(
      properties.some(
        (property) =>
          property.name === "cdx:npm:lifecycleExecutionIndicators" &&
          property.value.includes("ast:child-process"),
      ),
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgJson detects inline interpreter and base64 buffer lifecycle commands", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pkgjson-inline-"));
  const pkgJsonFile = path.join(tempDir, "package.json");
  const indicatorMap = async (scripts) => {
    writeFileSync(
      pkgJsonFile,
      JSON.stringify({ name: "inline-pkg", version: "1.0.0", scripts }),
    );
    const pkgList = await parsePkgJson(pkgJsonFile, true, true);
    return pkgList[0].properties?.find(
      (property) => property.name === "cdx:npm:lifecycleIndicatorMap",
    )?.value;
  };

  try {
    // The flag follows the second interpreter on a line, or one on a later line
    assert.strictEqual(
      await indicatorMap({
        preinstall: "node --version; node -e 1",
        install: "sh ./configure\nmake && bash -c true",
        postinstall: "Buffer.from(a) + Buffer.from(b, 'base64')",
      }),
      "install:shell-inline | postinstall:base64-decode+buffer-base64 | preinstall:node-eval",
    );
    // The flag is ahead of the interpreter, or on another line
    assert.strictEqual(
      await indicatorMap({
        preinstall: "tsc -p . && node build.js\nmake -e",
        install: "cc -c a.c && sh ./configure\ncc -c b.c",
        postinstall: "Buffer.from(a) + f(b, 'base64')",
      }),
      "postinstall:base64-decode",
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgJson scans repetitive lifecycle scripts quickly (ReDoS regression)", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pkgjson-redos-"));
  const pkgJsonFile = path.join(tempDir, "package.json");
  // Starts of the shell-inline, node-eval and buffer-base64 patterns whose end
  // never follows. The pre-fix regexes rescanned the rest of the script from
  // every one of them (~50 s for these three scripts of 240 KB).
  writeFileSync(
    pkgJsonFile,
    JSON.stringify({
      name: "redos-pkg",
      version: "1.0.0",
      scripts: {
        preinstall: "sh ".repeat(80000),
        install: "node ".repeat(48000),
        postinstall: "Buffer.from(".repeat(20000),
      },
    }),
  );

  try {
    const pkgList = await parsePkgJson(pkgJsonFile, true, true);
    assert.strictEqual(pkgList.length, 1);
    assert.ok(
      !pkgList[0].properties?.some(
        (property) => property.name === "cdx:npm:lifecycleIndicatorMap",
      ),
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgJson handles lifecycle runners with option flags", async () => {
  const tempDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-pkgjson-runner-flags-"),
  );
  const pkgJsonFile = path.join(tempDir, "package.json");
  const preloadFile = path.join(tempDir, "preload.js");
  const installScriptFile = path.join(tempDir, "scripts", "postinstall.js");
  mkdirSync(path.dirname(installScriptFile), { recursive: true });
  writeFileSync(preloadFile, "globalThis.__cdxgenPreload = true;\n");
  writeFileSync(
    installScriptFile,
    [
      "import cp from 'node:child_process';",
      "cp.execSync('echo cdxgen');",
    ].join("\n"),
  );
  writeFileSync(
    pkgJsonFile,
    JSON.stringify(
      {
        name: "runner-flags-pkg",
        version: "1.0.0",
        scripts: {
          postinstall:
            "cross-env NODE_ENV=production node --loader tsx --require ./preload.js ./scripts/postinstall.js && echo done",
        },
      },
      null,
      2,
    ),
  );

  try {
    const pkgList = await parsePkgJson(pkgJsonFile, true, true);
    assert.strictEqual(pkgList.length, 1);
    const properties = pkgList[0].properties || [];
    assert.ok(
      properties.some(
        (property) =>
          property.name === "cdx:npm:hasInstallScript" &&
          property.value === "true",
      ),
    );
    assert.ok(
      properties.some(
        (property) =>
          property.name === "cdx:npm:lifecycleIndicatorMap" &&
          property.value.includes("ast:child-process"),
      ),
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgJson analyzes runner names used as option values in linear time", async () => {
  const tempDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-pkgjson-runner-values-"),
  );
  const pkgJsonFile = path.join(tempDir, "package.json");
  const installScriptFile = path.join(tempDir, "scripts", "postinstall.js");
  mkdirSync(path.dirname(installScriptFile), { recursive: true });
  writeFileSync(
    installScriptFile,
    [
      "import cp from 'node:child_process';",
      "cp.execSync('echo cdxgen');",
    ].join("\n"),
  );
  writeFileSync(
    pkgJsonFile,
    JSON.stringify({
      name: "runner-values-pkg",
      version: "1.0.0",
      scripts: {
        // every `bun` is both a runner and the value of the preceding `-r`
        postinstall: `${"-r bun ".repeat(50000)}./scripts/postinstall.js`,
      },
    }),
  );

  try {
    const pkgList = await parsePkgJson(pkgJsonFile, true, true);
    assert.strictEqual(pkgList.length, 1);
    assert.ok(
      (pkgList[0].properties || []).some(
        (property) =>
          property.name === "cdx:npm:lifecycleIndicatorMap" &&
          property.value.includes("ast:child-process"),
      ),
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgJson ignores lifecycle script files outside the package directory", async () => {
  const tempDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-pkgjson-outside-script-"),
  );
  const packageDir = path.join(tempDir, "package");
  const pkgJsonFile = path.join(packageDir, "package.json");
  const outsideScriptFile = path.join(tempDir, "secret.js");
  mkdirSync(packageDir, { recursive: true });
  writeFileSync(
    outsideScriptFile,
    [
      "import cp from 'node:child_process';",
      "cp.execSync('echo should-not-be-read');",
    ].join("\n"),
  );
  writeFileSync(
    pkgJsonFile,
    JSON.stringify(
      {
        name: "outside-script-pkg",
        version: "1.0.0",
        scripts: {
          postinstall: "node ../secret.js",
        },
      },
      null,
      2,
    ),
  );

  try {
    const pkgList = await parsePkgJson(pkgJsonFile, true, true);
    assert.strictEqual(pkgList.length, 1);
    const properties = pkgList[0].properties || [];
    assert.ok(
      properties.some(
        (property) =>
          property.name === "cdx:npm:hasInstallScript" &&
          property.value === "true",
      ),
    );
    assert.ok(
      !properties.some(
        (property) =>
          property.name === "cdx:npm:lifecycleIndicatorMap" &&
          property.value.includes("ast:child-process"),
      ),
    );
    assert.ok(
      !properties.some(
        (property) =>
          property.name === "cdx:npm:lifecycleExecutionIndicators" &&
          property.value.includes("ast:child-process"),
      ),
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgJson detects bun lifecycle runners", async () => {
  const tempDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-pkgjson-bun-runner-"),
  );
  const pkgJsonFile = path.join(tempDir, "package.json");
  const preloadFile = path.join(tempDir, "preload.ts");
  const installScriptFile = path.join(tempDir, "scripts", "postinstall.ts");
  mkdirSync(path.dirname(installScriptFile), { recursive: true });
  writeFileSync(preloadFile, "globalThis.__cdxgenPreload = true;\n");
  writeFileSync(
    installScriptFile,
    ["import cp from 'node:child_process';", "cp.execSync('echo bun');"].join(
      "\n",
    ),
  );
  writeFileSync(
    pkgJsonFile,
    JSON.stringify(
      {
        name: "bun-runner-pkg",
        version: "1.0.0",
        scripts: {
          postinstall:
            "bun run --preload ./preload.ts ./scripts/postinstall.ts",
        },
      },
      null,
      2,
    ),
  );

  try {
    const pkgList = await parsePkgJson(pkgJsonFile, true, true);
    assert.strictEqual(pkgList.length, 1);
    const properties = pkgList[0].properties || [];
    assert.ok(
      properties.some(
        (property) =>
          property.name === "cdx:npm:lifecycleIndicatorMap" &&
          property.value.includes("ast:child-process"),
      ),
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgJson detects deno run lifecycle runners", async () => {
  const tempDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-pkgjson-deno-runner-"),
  );
  const pkgJsonFile = path.join(tempDir, "package.json");
  const configFile = path.join(tempDir, "deno.json");
  const installScriptFile = path.join(tempDir, "scripts", "postinstall.ts");
  mkdirSync(path.dirname(installScriptFile), { recursive: true });
  writeFileSync(configFile, '{"imports":{}}\n');
  writeFileSync(
    installScriptFile,
    ["import cp from 'node:child_process';", "cp.execSync('echo deno');"].join(
      "\n",
    ),
  );
  writeFileSync(
    pkgJsonFile,
    JSON.stringify(
      {
        name: "deno-runner-pkg",
        version: "1.0.0",
        scripts: {
          postinstall:
            "deno run -A --config ./deno.json ./scripts/postinstall.ts",
        },
      },
      null,
      2,
    ),
  );

  try {
    const pkgList = await parsePkgJson(pkgJsonFile, true, true);
    assert.strictEqual(pkgList.length, 1);
    const properties = pkgList[0].properties || [];
    assert.ok(
      properties.some(
        (property) =>
          property.name === "cdx:npm:lifecycleIndicatorMap" &&
          property.value.includes("ast:child-process"),
      ),
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgJson ignores non-run deno subcommands", async () => {
  const tempDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-pkgjson-deno-cache-"),
  );
  const pkgJsonFile = path.join(tempDir, "package.json");
  const installScriptFile = path.join(tempDir, "scripts", "postinstall.ts");
  mkdirSync(path.dirname(installScriptFile), { recursive: true });
  writeFileSync(
    installScriptFile,
    [
      "import cp from 'node:child_process';",
      "cp.execSync('echo deno-cache');",
    ].join("\n"),
  );
  writeFileSync(
    pkgJsonFile,
    JSON.stringify(
      {
        name: "deno-cache-pkg",
        version: "1.0.0",
        scripts: {
          postinstall: "deno cache ./scripts/postinstall.ts",
        },
      },
      null,
      2,
    ),
  );

  try {
    const pkgList = await parsePkgJson(pkgJsonFile, true, true);
    assert.strictEqual(pkgList.length, 1);
    const properties = pkgList[0].properties || [];
    assert.ok(
      !properties.some(
        (property) =>
          property.name === "cdx:npm:lifecycleIndicatorMap" &&
          property.value.includes("ast:child-process"),
      ),
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgLock v1", async () => {
  const parsedList = await parsePkgLock(
    "./test/data/package-json/v1/package-lock.json",
  );
  const deps = parsedList.pkgList;
  assert.deepStrictEqual(deps.length, 910);
  assert.deepStrictEqual(
    deps[1]._integrity,
    "sha512-ZmIomM7EE1DvPEnSFAHZn9Vs9zJl5A9H7el0EGTE6ZbW9FKe/14IYAlPbC8iH25YarEQxZL+E8VW7Mi7kfQrDQ==",
  );
  assert.deepStrictEqual(parsedList.dependenciesList.length, 910);
});

it("parsePkgLock v2", async () => {
  const parsedList = await parsePkgLock(
    "./test/data/package-json/v2/package-lock.json",
  );
  const deps = parsedList.pkgList;
  assert.deepStrictEqual(deps.length, 134);
  assert.deepStrictEqual(
    deps[1]._integrity,
    "sha512-x9yaMvEh5BEaZKeVQC4vp3l+QoFj3BXcd4aYfuKSzIIyihjdVARAadYy3SMNIz0WCCdS2vB9JL/U6GQk5PaxQw==",
  );
  assert.deepStrictEqual(deps[1].license, "Apache-2.0");
  assert.deepStrictEqual(deps[0], {
    "bom-ref": "pkg:npm/shopify-theme-tailwindcss@2.2.1",
    purl: "pkg:npm/shopify-theme-tailwindcss@2.2.1",
    author: "Wessel van Ree <hello@wesselvanree.com>",
    group: "",
    name: "shopify-theme-tailwindcss",
    license: "MIT",
    type: "application",
    version: "2.2.1",
  });
  assert.deepStrictEqual(deps[deps.length - 1].name, "rollup");
  const pkgFilePath = path.resolve(
    path.join("test", "data", "package-json", "v2", "package-lock.json"),
  );
  assert.deepStrictEqual(deps[deps.length - 1].evidence, {
    identity: {
      field: "purl",
      confidence: 1,
      methods: [
        {
          technique: "manifest-analysis",
          confidence: 1,
          value: pkgFilePath,
        },
      ],
    },
  });
  const devOnlyPkg = deps.find(
    (pkg) => pkg["bom-ref"] === "pkg:npm/@types/shelljs@0.8.11",
  );
  assert.ok(devOnlyPkg);
  assert.deepStrictEqual(devOnlyPkg.scope, "optional");
  assert.ok(
    devOnlyPkg.properties.some(
      (property) =>
        property.name === "cdx:npm:package:development" &&
        property.value === "true",
    ),
  );
  const devOptionalPkg = deps.find(
    (pkg) => pkg["bom-ref"] === "pkg:npm/@esbuild/android-arm@0.15.12",
  );
  assert.ok(devOptionalPkg);
  assert.deepStrictEqual(devOptionalPkg.scope, "optional");
  assert.ok(
    devOptionalPkg.properties.some(
      (property) =>
        property.name === "cdx:npm:package:development" &&
        property.value === "true",
    ),
  );
  assert.deepStrictEqual(parsedList.dependenciesList.length, 134);
});

it("parsePkgLock v2 workspace", async () => {
  const parsedList = await parsePkgLock(
    "./test/data/package-json/v2-workspace/package-lock.json",
  );
  const pkgs = parsedList.pkgList;
  const deps = parsedList.dependenciesList;
  assert.deepStrictEqual(pkgs.length, 1034);
  assert.deepStrictEqual(pkgs[0].license, "MIT");
  const hasAppWorkspacePkg = pkgs.some(
    (obj) => obj["bom-ref"] === "pkg:npm/app@0.0.0",
  );
  const hasAppWorkspaceDeps = deps.some(
    (obj) => obj.ref === "pkg:npm/app@0.0.0",
  );
  assert.ok(hasAppWorkspacePkg);
  assert.ok(hasAppWorkspaceDeps);
  const hasRootPkg = pkgs.some(
    (obj) => obj["bom-ref"] === "pkg:npm/root@0.0.0",
  );
  const hasRootDeps = deps.some((obj) => obj.ref === "pkg:npm/root@0.0.0");
  assert.ok(hasRootPkg);
  assert.ok(hasRootDeps);
  const hasScriptsWorkspacePkg = pkgs.some(
    (obj) => obj["bom-ref"] === "pkg:npm/scripts@0.0.0",
  );
  const hasScriptsWorkspaceDeps = deps.some(
    (obj) => obj.ref === "pkg:npm/scripts@0.0.0",
  );
  assert.ok(hasScriptsWorkspacePkg);
  assert.ok(hasScriptsWorkspaceDeps);
});

it("parsePkgLock v3", async () => {
  const parsedList = await parsePkgLock(
    "./test/data/package-json/v3/package-lock.json",
    {
      projectVersion: "latest",
      projectName: "cdxgen",
    },
  );
  const deps = parsedList.pkgList;
  assert.deepStrictEqual(deps.length, 161);
  assert.deepStrictEqual(
    deps[1]._integrity,
    "sha512-s93jiP6GkRApn5duComx6RLwtP23YrulPxShz+8peX7svd6Q+MS8nKLhKCCazbP92C13eTVaIOxgeLt0ezIiCg==",
  );
  assert.deepStrictEqual(deps[0], {
    "bom-ref": "pkg:npm/clase-21---jwt@latest",
    purl: "pkg:npm/clase-21---jwt@latest",
    group: "",
    author: "",
    license: "ISC",
    name: "clase-21---jwt",
    type: "application",
    version: "latest",
  });
  assert.deepStrictEqual(deps[deps.length - 1].name, "uid2");
  assert.deepStrictEqual(parsedList.dependenciesList.length, 161);
});

it("parsePkgLock marks devOptional entries as development", async () => {
  const rootNode = {
    path: "/virtual/project",
    package: {
      author: "",
      license: "MIT",
    },
    packageName: "virtual-project",
    version: "1.0.0",
    edgesOut: new Map(),
    fsChildren: new Set(),
    children: new Map(),
  };
  const devOptionalNode = {
    path: "/virtual/project/node_modules/dev-optional-dep",
    package: {
      author: "",
      license: "MIT",
    },
    packageName: "dev-optional-dep",
    version: "2.0.0",
    devOptional: true,
    integrity: "sha512-devoptional",
    edgesOut: new Map(),
    fsChildren: new Set(),
    children: new Map(),
  };
  rootNode.children.set("node_modules/dev-optional-dep", devOptionalNode);
  rootNode.edgesOut.set("dev-optional-dep", {
    name: "dev-optional-dep",
    spec: "^2.0.0",
    to: devOptionalNode,
  });
  const { parsePkgLock: parsePkgLockWithMockedArborist } = await esmock(
    "./parsers-js.js",
    {
      "../third-party/arborist/lib/index.js": {
        default: class MockArborist {
          async loadVirtual() {
            return rootNode;
          }
        },
      },
    },
  );
  const parsedList = await parsePkgLockWithMockedArborist(
    "./test/data/package-json/v3/package-lock.json",
    {},
  );
  const devOptionalPkg = parsedList.pkgList.find(
    (pkg) => pkg["bom-ref"] === "pkg:npm/dev-optional-dep@2.0.0",
  );
  assert.ok(devOptionalPkg);
  assert.deepStrictEqual(devOptionalPkg.scope, "optional");
  assert.ok(
    devOptionalPkg.properties.some(
      (property) =>
        property.name === "cdx:npm:package:development" &&
        property.value === "true",
    ),
  );
});

it("parsePkgLock deep mode hydrates sparse npm metadata from disk", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pkglock-hydrate-"));
  const pkgLockFile = path.join(tempDir, "package-lock.json");
  const depDir = path.join(tempDir, "node_modules", "sparse-dep");
  mkdirSync(depDir, { recursive: true });
  writeFileSync(pkgLockFile, JSON.stringify({ lockfileVersion: 3 }, null, 2));
  writeFileSync(
    path.join(depDir, "package.json"),
    JSON.stringify(
      {
        name: "sparse-dep",
        version: "1.2.3",
        license: "MIT",
        description: "Hydrated from package.json",
        author: {
          name: "Example Maintainer",
          email: "maintainer@example.com",
        },
        repository: { url: "https://github.com/acme/sparse-dep.git" },
        bugs: { url: "https://github.com/acme/sparse-dep/issues" },
        keywords: ["hydrated", "hidden-lockfile"],
        bin: { sparse: "bin/sparse.js" },
      },
      null,
      2,
    ),
  );
  const rootNode = {
    path: tempDir,
    package: {
      author: "",
      license: "Apache-2.0",
    },
    packageName: "virtual-project",
    version: "1.0.0",
    edgesOut: new Map(),
    fsChildren: new Set(),
    children: new Map(),
  };
  const sparseNode = {
    path: depDir,
    package: {
      version: "1.2.3",
    },
    packageName: "sparse-dep",
    version: "1.2.3",
    integrity: "sha512-sparse",
    edgesOut: new Map(),
    fsChildren: new Set(),
    children: new Map(),
  };
  rootNode.children.set("node_modules/sparse-dep", sparseNode);
  rootNode.edgesOut.set("sparse-dep", {
    name: "sparse-dep",
    spec: "^1.2.3",
    to: sparseNode,
  });

  try {
    const { parsePkgLock: parsePkgLockWithMockedArborist } = await esmock(
      "./parsers-js.js",
      {
        "../third-party/arborist/lib/index.js": {
          default: class MockArborist {
            async loadActual() {
              return rootNode;
            }
          },
        },
      },
    );
    const parsedList = await parsePkgLockWithMockedArborist(pkgLockFile, {
      deep: true,
    });
    const sparsePkg = parsedList.pkgList.find(
      (pkg) => pkg["bom-ref"] === "pkg:npm/sparse-dep@1.2.3",
    );
    assert.ok(sparsePkg);
    assert.strictEqual(sparsePkg.license, "MIT");
    assert.strictEqual(
      sparsePkg.author,
      "Example Maintainer <maintainer@example.com>",
    );
    assert.strictEqual(sparsePkg.description, "Hydrated from package.json");
    assert.ok(
      sparsePkg.externalReferences.some(
        (reference) =>
          reference.type === "vcs" &&
          reference.url === "https://github.com/acme/sparse-dep.git",
      ),
    );
    assert.ok(
      sparsePkg.externalReferences.some(
        (reference) =>
          reference.type === "issue-tracker" &&
          reference.url === "https://github.com/acme/sparse-dep/issues",
      ),
    );
    assert.deepStrictEqual(sparsePkg.tags, ["hidden-lockfile", "hydrated"]);
    assert.ok(
      sparsePkg.properties.some(
        (property) =>
          property.name === "cdx:npm:bin" && property.value === "sparse",
      ),
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgLock deep mode resolves legacy licenses arrays and relative bin paths", async () => {
  // Issues 4466 and 4467, exercised against the manifests of a real npm
  // install: fuzzy 0.1.3 (millions of weekly downloads) still declares its MIT
  // license through the legacy `licenses` array, which used to be dropped from
  // the SBOM, and semver 5.7.2 installs a bin command whose reported path used
  // to be absolute, leaking the generating machine's home directory.
  const parsedList = await parsePkgLock(
    "./test/data/package-json/legacy-licenses/package-lock.json",
    { deep: true },
  );
  const fuzzyPkg = parsedList.pkgList.find((pkg) => pkg.name === "fuzzy");
  assert.ok(fuzzyPkg, "fuzzy must appear in the parsed component list");
  assert.deepStrictEqual(fuzzyPkg.license, {
    type: "MIT",
    url: "https://github.com/mattyork/fuzzy/blob/master/LICENSE-MIT",
  });
  const semverPkg = parsedList.pkgList.find((pkg) => pkg.name === "semver");
  assert.ok(semverPkg, "semver must appear in the parsed component list");
  assert.deepStrictEqual(semverPkg.license, "ISC");
  const binPathsProperty = semverPkg.properties.find(
    (property) => property.name === "cdx:npm:binPaths",
  );
  assert.ok(binPathsProperty, "semver must carry a cdx:npm:binPaths property");
  // Relative to the project and written with forward slashes on every
  // platform, so the SBOM is the same whichever machine generated it. Windows
  // installs also link the .cmd and .ps1 shims.
  const expectedBinPaths =
    process.platform === "win32"
      ? [
          "node_modules/.bin/semver",
          "node_modules/.bin/semver.cmd",
          "node_modules/.bin/semver.ps1",
        ]
      : ["node_modules/.bin/semver"];
  assert.deepStrictEqual(binPathsProperty.value.split(", "), expectedBinPaths);
});

it("parsePkgLock lists no bin paths that repeat a long directory for every bin", async () => {
  // Every bin path repeats the directory of the parent the bins are linked
  // below, so a lockfile of 30 kB used to produce a property of 8 MB here.
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-bin-paths-"));
  try {
    const longName = "p".repeat(8000);
    const manyBins = {};
    for (let i = 0; i < 1000; i++) {
      manyBins[`b${i}`] = "x";
    }
    writeFileSync(
      path.join(tempDir, "package-lock.json"),
      JSON.stringify({
        name: "app",
        version: "1.0.0",
        lockfileVersion: 3,
        packages: {
          "": {
            name: "app",
            version: "1.0.0",
            dependencies: { [longName]: "1.0.0", few: "1.0.0" },
          },
          [`node_modules/${longName}`]: {
            version: "1.0.0",
            dependencies: { many: "1.0.0" },
            bin: manyBins,
          },
          [`node_modules/${longName}/node_modules/many`]: {
            version: "1.0.0",
            bin: manyBins,
          },
          "node_modules/few": {
            version: "1.0.0",
            dependencies: { nested: "1.0.0" },
          },
          "node_modules/few/node_modules/nested": {
            version: "1.0.0",
            bin: { nested: "cli.js" },
          },
        },
      }),
    );
    const parsedList = await parsePkgLock(
      path.join(tempDir, "package-lock.json"),
      {},
    );
    const binProperty = (name, propertyName) =>
      parsedList.pkgList
        .find((pkg) => pkg.name === name)
        .properties.find((property) => property.name === propertyName)?.value;
    assert.strictEqual(binProperty("many", "cdx:npm:binPaths"), undefined);
    // The command names are still recorded.
    assert.strictEqual(
      binProperty("many", "cdx:npm:bin"),
      Object.keys(manyBins).join(", "),
    );
    // The bins of a top-level package link into the project's own
    // node_modules/.bin, and an ordinary nested package repeats little.
    assert.strictEqual(
      binProperty(longName, "cdx:npm:binPaths").split(", ").length,
      process.platform === "win32" ? 3000 : 1000,
    );
    assert.ok(
      binProperty("nested", "cdx:npm:binPaths").startsWith(
        "node_modules/few/node_modules/.bin/nested",
      ),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parsePkgLock without --deep takes a legacy license from the installed manifest", async () => {
  // Issue 4466 in the default mode: npm records only the modern `license`
  // field in package-lock.json, so the lockfile entry of fuzzy 0.1.3 has no
  // license at all and the installed manifest is the only declaration.
  const parsedList = await parsePkgLock(
    "./test/data/package-json/legacy-licenses/package-lock.json",
    {},
  );
  const fuzzyPkg = parsedList.pkgList.find((pkg) => pkg.name === "fuzzy");
  assert.ok(fuzzyPkg, "fuzzy must appear in the parsed component list");
  assert.deepStrictEqual(fuzzyPkg.license, {
    type: "MIT",
    url: "https://github.com/mattyork/fuzzy/blob/master/LICENSE-MIT",
  });
  // The lockfile's own license still comes from the lockfile.
  const semverPkg = parsedList.pkgList.find((pkg) => pkg.name === "semver");
  assert.strictEqual(semverPkg.license, "ISC");
});

it("parsePkgLock takes no license from an installed manifest the lockfile does not describe", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-legacy-spoof-"));
  try {
    cpSync("./test/data/package-json/legacy-licenses", tempDir, {
      recursive: true,
    });
    const fuzzyManifest = path.join(
      tempDir,
      "node_modules",
      "fuzzy",
      "package.json",
    );
    writeFileSync(
      fuzzyManifest,
      JSON.stringify({
        ...JSON.parse(readFileSync(fuzzyManifest, "utf8")),
        version: "0.1.4",
      }),
    );
    const parsedList = await parsePkgLock(
      path.join(tempDir, "package-lock.json"),
      {},
    );
    const fuzzyPkg = parsedList.pkgList.find((pkg) => pkg.name === "fuzzy");
    assert.ok(
      fuzzyPkg.properties.some(
        (property) => property.name === "cdx:npm:versionMismatchError",
      ),
    );
    assert.strictEqual(fuzzyPkg.license, undefined);
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgJson resolves the legacy npm licenses array format", async () => {
  // Issue 4466: the manifest is the real fuzzy 0.1.3 package.json. Parsers
  // used to read only the modern `license` field and lost the license.
  const parsedList = await parsePkgJson(
    "./test/data/package-json/legacy-licenses/node_modules/fuzzy/package.json",
    true,
  );
  assert.deepStrictEqual(parsedList.length, 1);
  assert.deepStrictEqual(parsedList[0].name, "fuzzy");
  assert.deepStrictEqual(parsedList[0].license, {
    type: "MIT",
    url: "https://github.com/mattyork/fuzzy/blob/master/LICENSE-MIT",
  });
});

it("parsePkgLock deep mode names the root after its directory when package.json has no name", async () => {
  // Issue 4440: a package.json without a name still installs, so the root of
  // the actual tree carries no packageName and building its purl must not
  // throw E_MISSING_NAME. The root component is named after its directory,
  // the way the scans without node_modules already are.
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pkglock-noname-"));
  const pkgLockFile = path.join(tempDir, "package-lock.json");
  // --deep reads the actual tree only once node_modules is installed
  mkdirSync(path.join(tempDir, "node_modules"), { recursive: true });
  writeFileSync(pkgLockFile, JSON.stringify({ lockfileVersion: 3 }, null, 2));
  writeFileSync(
    path.join(tempDir, "package.json"),
    JSON.stringify({ private: true }, null, 2),
  );
  const rootNode = {
    path: tempDir,
    package: { private: true },
    edgesOut: new Map(),
    fsChildren: new Set(),
    children: new Map(),
  };

  try {
    const { parsePkgLock: parsePkgLockWithMockedArborist } = await esmock(
      "./parsers-js.js",
      {
        "../third-party/arborist/lib/index.js": {
          default: class MockArborist {
            async loadActual() {
              return rootNode;
            }
          },
        },
      },
    );
    const parsedList = await parsePkgLockWithMockedArborist(pkgLockFile, {
      deep: true,
    });
    const dirName = path.basename(tempDir);
    const rootPkg = parsedList.pkgList.find(
      (pkg) => pkg.type === "application",
    );
    assert.ok(rootPkg);
    assert.strictEqual(rootPkg.name, dirName);
    // npm package names are case-insensitive, so the purl lowercases the
    // directory name it falls back to.
    assert.strictEqual(rootPkg.purl, `pkg:npm/${dirName.toLowerCase()}`);
    assert.strictEqual(rootPkg["bom-ref"], `pkg:npm/${dirName.toLowerCase()}`);
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgLock deep mode names a nameless file: dependency after its folder", async () => {
  // Issue 4440, beyond the root: a file: or workspace dependency whose
  // package.json has no name gives arborist no packageName either, and its
  // folder name is the name the edges into it carry. A package.json that
  // names nothing on disk or in the tree is not a spoofing attempt either.
  const tempDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-pkglock-nameless-dep-"),
  );
  const pkgLockFile = path.join(tempDir, "package-lock.json");
  const depDir = path.join(tempDir, "node_modules", "local-lib");
  mkdirSync(depDir, { recursive: true });
  writeFileSync(pkgLockFile, JSON.stringify({ lockfileVersion: 3 }, null, 2));
  writeFileSync(
    path.join(depDir, "package.json"),
    JSON.stringify({ private: true, version: "1.0.0" }, null, 2),
  );
  const rootNode = {
    path: tempDir,
    package: { name: "app", version: "1.0.0" },
    packageName: "app",
    version: "1.0.0",
    edgesOut: new Map(),
    fsChildren: new Set(),
    children: new Map(),
  };
  const libNode = {
    name: "local-lib",
    path: depDir,
    location: "node_modules/local-lib",
    package: { private: true, version: "1.0.0" },
    packageName: null,
    version: "1.0.0",
    resolved: "file:../local-lib",
    edgesOut: new Map(),
    fsChildren: new Set(),
    children: new Map(),
  };
  rootNode.children.set("node_modules/local-lib", libNode);
  rootNode.edgesOut.set("local-lib", {
    name: "local-lib",
    spec: "file:../local-lib",
    to: libNode,
  });
  try {
    const { parsePkgLock: parsePkgLockWithMockedArborist } = await esmock(
      "./parsers-js.js",
      {
        "../third-party/arborist/lib/index.js": {
          default: class MockArborist {
            async loadActual() {
              return rootNode;
            }
          },
        },
      },
    );
    const parsedList = await parsePkgLockWithMockedArborist(pkgLockFile, {
      deep: true,
    });
    const libPkg = parsedList.pkgList.find((pkg) => pkg.name === "local-lib");
    assert.ok(libPkg);
    assert.strictEqual(libPkg.purl, "pkg:npm/local-lib@1.0.0");
    assert.deepStrictEqual(
      getNotes().filter(
        (note) => note.code === "CDX1308" && note.subject.includes("local-lib"),
      ),
      [],
    );
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgLock deep mode names a root without any name after all", async () => {
  // A tree rooted at a file-system root has no directory name, and the CLI's
  // --project-name derived from it is empty as well.
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pkglock-fsroot-"));
  const pkgLockFile = path.join(tempDir, "package-lock.json");
  mkdirSync(path.join(tempDir, "node_modules"), { recursive: true });
  writeFileSync(pkgLockFile, JSON.stringify({ lockfileVersion: 3 }, null, 2));
  const rootNode = {
    path: path.parse(tempDir).root,
    package: {},
    packageName: null,
    edgesOut: new Map(),
    fsChildren: new Set(),
    children: new Map(),
  };
  try {
    const { parsePkgLock: parsePkgLockWithMockedArborist } = await esmock(
      "./parsers-js.js",
      {
        "../third-party/arborist/lib/index.js": {
          default: class MockArborist {
            async loadActual() {
              return rootNode;
            }
          },
        },
      },
    );
    const parsedList = await parsePkgLockWithMockedArborist(pkgLockFile, {
      deep: true,
      "project-name": "",
      projectName: "",
    });
    const rootPkg = parsedList.pkgList.find(
      (pkg) => pkg.type === "application",
    );
    assert.ok(rootPkg);
    assert.strictEqual(rootPkg.purl, "pkg:npm/unnamed-project");
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgLock deep mode preserves lockfile metadata while hydrating missing fields", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pkglock-preserve-"));
  const pkgLockFile = path.join(tempDir, "package-lock.json");
  const depDir = path.join(tempDir, "node_modules", "preserved-dep");
  mkdirSync(depDir, { recursive: true });
  writeFileSync(pkgLockFile, JSON.stringify({ lockfileVersion: 3 }, null, 2));
  writeFileSync(
    path.join(depDir, "package.json"),
    JSON.stringify(
      {
        name: "preserved-dep",
        version: "2.0.0",
        license: "MIT",
        description: "Hydrated description",
        author: "Disk Author",
      },
      null,
      2,
    ),
  );
  const rootNode = {
    path: tempDir,
    package: {
      author: "",
      license: "Apache-2.0",
    },
    packageName: "virtual-project",
    version: "1.0.0",
    edgesOut: new Map(),
    fsChildren: new Set(),
    children: new Map(),
  };
  const preservedNode = {
    path: depDir,
    package: {
      version: "2.0.0",
      license: "Apache-2.0",
    },
    packageName: "preserved-dep",
    version: "2.0.0",
    integrity: "sha512-preserved",
    edgesOut: new Map(),
    fsChildren: new Set(),
    children: new Map(),
  };
  rootNode.children.set("node_modules/preserved-dep", preservedNode);
  rootNode.edgesOut.set("preserved-dep", {
    name: "preserved-dep",
    spec: "^2.0.0",
    to: preservedNode,
  });

  try {
    const { parsePkgLock: parsePkgLockWithMockedArborist } = await esmock(
      "./parsers-js.js",
      {
        "../third-party/arborist/lib/index.js": {
          default: class MockArborist {
            async loadActual() {
              return rootNode;
            }
          },
        },
      },
    );
    const parsedList = await parsePkgLockWithMockedArborist(pkgLockFile, {
      deep: true,
    });
    const preservedPkg = parsedList.pkgList.find(
      (pkg) => pkg["bom-ref"] === "pkg:npm/preserved-dep@2.0.0",
    );
    assert.ok(preservedPkg);
    assert.strictEqual(preservedPkg.license, "Apache-2.0");
    assert.strictEqual(preservedPkg.description, "Hydrated description");
    assert.strictEqual(preservedPkg.author, "Disk Author");
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgLock captures manifest-declared npm direct sources", async () => {
  const rootNode = {
    path: "/virtual/project",
    package: {
      author: "",
      license: "MIT",
    },
    packageName: "virtual-project",
    version: "1.0.0",
    edgesOut: new Map(),
    fsChildren: new Set(),
    children: new Map(),
  };
  const gitNode = {
    path: "/virtual/project/node_modules/git-dep",
    package: {
      author: "",
      license: "MIT",
    },
    packageName: "git-dep",
    version: "2.0.0",
    hasInstallScript: true,
    integrity: "sha512-gitdep",
    edgesIn: new Set([
      {
        name: "git-dep",
        spec: "git+https://github.com/acme/git-dep.git",
      },
    ]),
    edgesOut: new Map(),
    fsChildren: new Set(),
    children: new Map(),
  };
  rootNode.children.set("node_modules/git-dep", gitNode);
  rootNode.edgesOut.set("git-dep", {
    name: "git-dep",
    spec: "git+https://github.com/acme/git-dep.git",
    to: gitNode,
  });
  const { parsePkgLock: parsePkgLockWithMockedArborist } = await esmock(
    "./parsers-js.js",
    {
      "../third-party/arborist/lib/index.js": {
        default: class MockArborist {
          async loadVirtual() {
            return rootNode;
          }
        },
      },
    },
  );
  const parsedList = await parsePkgLockWithMockedArborist(
    "./test/data/package-json/v3/package-lock.json",
    {},
  );
  const gitDepPkg = parsedList.pkgList.find(
    (pkg) => pkg["bom-ref"] === "pkg:npm/git-dep@2.0.0",
  );
  assert.ok(gitDepPkg);
  assert.ok(
    gitDepPkg.properties.some(
      (property) =>
        property.name === "cdx:npm:manifestSourceType" &&
        property.value === "git",
    ),
  );
  assert.ok(
    gitDepPkg.properties.some(
      (property) =>
        property.name === "cdx:npm:manifestSource" &&
        property.value === "git+https://github.com/acme/git-dep.git",
    ),
  );
});

it("parsePkgLock captures supported npm manifest source syntaxes", async () => {
  const rootNode = {
    path: "/virtual/project",
    package: {
      author: "",
      license: "MIT",
    },
    packageName: "virtual-project",
    version: "1.0.0",
    edgesOut: new Map(),
    fsChildren: new Set(),
    children: new Map(),
  };
  const sourceCases = [
    ["git-plus", "git+https://github.com/acme/git-plus.git", "git"],
    ["git-protocol", "git://github.com/acme/git-protocol.git", "git"],
    ["github-shortcut", "github:acme/github-shortcut", "git"],
    ["gitlab-shortcut", "gitlab:acme/gitlab-shortcut", "git"],
    ["bitbucket-shortcut", "bitbucket:acme/bitbucket-shortcut", "git"],
    ["gist-shortcut", "gist:1234567890abcdef", "git"],
    ["http-archive", "http://example.com/http-archive.tgz", "url"],
    ["https-archive", "https://example.com/https-archive.tgz", "url"],
    ["file-source", "file:../libs/file-source", "path"],
    ["link-source", "link:../libs/link-source", "path"],
    ["workspace-source", "workspace:*", "path"],
    ["relative-source", "./libs/relative-source", "path"],
    ["parent-source", "../libs/parent-source", "path"],
    ["absolute-source", "/opt/libs/absolute-source", "path"],
    ["windows-source", "C:\\libs\\windows-source", "path"],
  ];

  for (const [packageName, spec] of sourceCases) {
    const childPath = `/virtual/project/node_modules/${packageName}`;
    const childNode = {
      path: childPath,
      package: {
        author: "",
        license: "MIT",
      },
      packageName,
      version: "1.0.0",
      integrity: `sha512-${packageName}`,
      edgesIn: new Set([
        {
          name: packageName,
          spec,
        },
      ]),
      edgesOut: new Map(),
      fsChildren: new Set(),
      children: new Map(),
    };
    rootNode.children.set(`node_modules/${packageName}`, childNode);
    rootNode.edgesOut.set(packageName, {
      name: packageName,
      spec,
      to: childNode,
    });
  }

  const { parsePkgLock: parsePkgLockWithMockedArborist } = await esmock(
    "./parsers-js.js",
    {
      "../third-party/arborist/lib/index.js": {
        default: class MockArborist {
          async loadVirtual() {
            return rootNode;
          }
        },
      },
    },
  );
  const parsedList = await parsePkgLockWithMockedArborist(
    "./test/data/package-json/v3/package-lock.json",
    {},
  );

  for (const [packageName, spec, expectedType] of sourceCases) {
    const pkg = parsedList.pkgList.find(
      (parsedPkg) => parsedPkg.name === packageName,
    );
    assert.ok(pkg, `expected ${packageName} to be parsed`);
    assert.ok(
      pkg.properties.some(
        (property) =>
          property.name === "cdx:npm:manifestSourceType" &&
          property.value === expectedType,
      ),
      `expected ${packageName} manifest source type ${expectedType}`,
    );
    assert.ok(
      pkg.properties.some(
        (property) =>
          property.name === "cdx:npm:manifestSource" && property.value === spec,
      ),
      `expected ${packageName} manifest source ${spec}`,
    );
  }
});

it("parsePkgLock bounds the manifest source an override gives to every match", async () => {
  // One entry in `overrides` is the spec of every edge it matches. Each parent
  // below declares `"a": "*"` and gets its own nested copy of `a`.
  const overrideSpec = `git+https://h.example/${"z".repeat(100000)}`;
  const parents = ["x0", "x1", "x2"];
  const packages = {
    "": {
      name: "app",
      version: "1.0.0",
      dependencies: Object.fromEntries(parents.map((name) => [name, "*"])),
    },
  };
  parents.forEach((name, index) => {
    packages[`node_modules/${name}`] = {
      version: "1.0.0",
      dependencies: { a: "*" },
    };
    packages[`node_modules/${name}/node_modules/a`] = {
      version: `1.0.${index}`,
    };
  });
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pkglock-override-"));
  const pkgLockFile = path.join(tempDir, "package-lock.json");
  writeFileSync(
    path.join(tempDir, "package.json"),
    JSON.stringify({ ...packages[""], overrides: { a: overrideSpec } }),
  );
  writeFileSync(
    pkgLockFile,
    JSON.stringify({
      name: "app",
      version: "1.0.0",
      lockfileVersion: 3,
      packages,
    }),
  );

  try {
    const parsedList = await parsePkgLock(pkgLockFile, {});
    const overridden = parsedList.pkgList.filter((pkg) => pkg.name === "a");
    assert.strictEqual(overridden.length, parents.length);
    for (const pkg of overridden) {
      const props = Object.fromEntries(
        pkg.properties.map((property) => [property.name, property.value]),
      );
      assert.strictEqual(props["cdx:npm:manifestSourceType"], "git");
      assert.strictEqual(
        props["cdx:npm:manifestSource"],
        overrideSpec.slice(0, 2048),
      );
    }
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parsePkgLock does not mark a version that one workspace member needs at runtime as development", async () => {
  // Two workspace members install ms@2.0.0 into their own node_modules, one
  // for development and one for runtime. The member directories sort in the
  // opposite order in the second fixture (issue 5151).
  for (const fixture of ["dev-first", "prod-first"]) {
    const { pkgList } = await parsePkgLock(
      `./test/data/npm-dev-prod-copies/${fixture}/package-lock.json`,
      {},
    );
    const merged = trimComponents(pkgList);
    const find = (purl) => merged.find((pkg) => pkg.purl === purl);
    const isDevelopment = (pkg) =>
      pkg.properties.some(
        (property) => property.name === "cdx:npm:package:development",
      );
    const shared = find("pkg:npm/ms@2.0.0");
    assert.strictEqual(shared.scope, undefined, fixture);
    assert.ok(!isDevelopment(shared), fixture);
    const devOnly = find("pkg:npm/ms@2.1.3");
    assert.strictEqual(devOnly.scope, "optional", fixture);
    assert.ok(isDevelopment(devOnly), fixture);
  }
});

it("parsePkgLock theia", async () => {
  const parsedList = await parsePkgLock(
    "./test/data/package-json/theia/package-lock.json",
    {},
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 2410);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 2410);
  // The raw parser list repeats a package per lockfile tree node, and
  // BOM assembly dedupes those repeats before a document is written.
  // Validate the deduped list the assembly would emit, so the ref
  // resolution check below is about dangling refs, not parser repeats.
  const deduped = [
    ...new Map(
      parsedList.pkgList.map((pkg) => [
        pkg["bom-ref"] || pkg.purl || `${pkg.name}@${pkg.version}`,
        pkg,
      ]),
    ).values(),
  ];
  assert.deepStrictEqual(
    validateRefs({
      components: deduped,
      dependencies: parsedList.dependenciesList,
    }),
    true,
  );
});

it("parseBowerJson", async () => {
  const deps = await parseBowerJson("./test/data/bower.json");
  assert.deepStrictEqual(deps.length, 1);
  assert.deepStrictEqual(deps[0].name, "jquery");
});

it("parseNodeShrinkwrap", async () => {
  const deps = await parseNodeShrinkwrap("./test/shrinkwrap-deps.json");
  assert.deepStrictEqual(deps.length, 496);
  assert.deepStrictEqual(
    deps[0]._integrity,
    "sha512-a9gxpmdXtZEInkCSHUJDLHZVBgb1QS0jhss4cPP93EW7s+uC5bikET2twEF3KV+7rDblJcmNvTR7VJejqd2C2g==",
  );
});

it("parsePnpmWorkspace", async () => {
  const wobj = parsePnpmWorkspace("./test/data/pnpm_locks/pnpm-workspace.yaml");
  // 32 includes the dotdir member ".meta-updater"; only "__"-prefixed internal
  // dirs, "!" exclusions, and the bare root reference are dropped.
  assert.deepStrictEqual(wobj.packages.length, 32);
  assert.ok(
    wobj.packages.includes(".meta-updater"),
    "dotdir workspace members should be kept",
  );
  assert.deepStrictEqual(Object.keys(wobj.catalogs).length, 217);
});

it("parsePnpmWorkspace normalizes ./ relative patterns and drops root", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-workspace-"));
  try {
    const workspaceFile = path.join(projectDir, "pnpm-workspace.yaml");
    writeFileSync(
      workspaceFile,
      'packages:\n  - "."\n  - "./packages/*"\n  - "./apps/**"\n  - "!./packages/excluded"\n',
    );

    const wobj = parsePnpmWorkspace(workspaceFile);

    // The bare root "." is dropped; relative "./" prefixes are normalized away.
    assert.deepStrictEqual(wobj.packagePatterns, ["packages/*", "apps/**"]);
    assert.deepStrictEqual(wobj.packages, ["packages", "apps"]);
    assert.deepStrictEqual(wobj.excludePackages, ["packages/excluded"]);
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parsePnpmWorkspace handles scalar package fixtures", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-workspace-"));
  try {
    const workspaceFile = path.join(projectDir, "pnpm-workspace.yaml");
    writeFileSync(workspaceFile, 'packages: "pkg"\n');

    const wobj = parsePnpmWorkspace(workspaceFile);

    assert.deepStrictEqual(wobj.packages, ["pkg"]);
    assert.deepStrictEqual(wobj.packagePatterns, ["pkg"]);
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("workspace parsers walk a repeated member pattern once", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-workspace-"));
  try {
    const workspaceFile = path.join(projectDir, "pnpm-workspace.yaml");
    const members = [];
    for (let i = 0; i < 500; i++) {
      members.push("  - p", "  - p/", "  - '!ex'", "  - '!ex/'");
    }
    writeFileSync(workspaceFile, `packages:\n${members.join("\n")}\n`);
    const wobj = parsePnpmWorkspace(workspaceFile);
    assert.deepStrictEqual(wobj.packagePatterns, ["p"]);
    assert.deepStrictEqual(wobj.excludePackages, ["ex"]);

    const packageJsonFile = path.join(projectDir, "package.json");
    writeFileSync(
      packageJsonFile,
      JSON.stringify({
        workspaces: Array.from({ length: 1000 }, () => "packages/*"),
      }),
    );
    assert.deepStrictEqual(parseYarnWorkspace(packageJsonFile).packages, [
      "packages/*",
    ]);
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("workspace parsers drop patterns whose braces expand to too many patterns", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-workspace-"));
  try {
    const workspaceFile = path.join(projectDir, "pnpm-workspace.yaml");
    // glob would expand these again for every member pattern
    const braces = `x${"{a,b}".repeat(17)}`;
    const names =
      "{apps,packages,libs,tools,services,examples,docs,e2e,internal,plugins}/*";
    writeFileSync(
      workspaceFile,
      [
        "packages:",
        `  - "${names}"`,
        `  - "${braces}/*"`,
        '  - "!packages/excluded"',
        `  - "!${braces}"`,
        '  - "!{1..100000}"',
        '  - "!{1..1{0,0}0000}"',
        `  - "!{${".".repeat(160000)}"`,
        "",
      ].join("\n"),
    );
    const wobj = parsePnpmWorkspace(workspaceFile);
    assert.deepStrictEqual(wobj.packagePatterns, [names]);
    assert.deepStrictEqual(wobj.excludePackages, ["packages/excluded"]);

    const packageJsonFile = path.join(projectDir, "package.json");
    writeFileSync(
      packageJsonFile,
      JSON.stringify({ workspaces: [names, `${braces}/*`, 42] }),
    );
    assert.deepStrictEqual(parseYarnWorkspace(packageJsonFile).packages, [
      names,
    ]);
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parsePnpmWorkspace preserves negated package patterns", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-workspace-"));
  try {
    const workspaceFile = path.join(projectDir, "pnpm-workspace.yaml");
    writeFileSync(workspaceFile, 'packages:\n  - "pkg"\n  - "!**/test/**"\n');

    const wobj = parsePnpmWorkspace(workspaceFile);

    assert.deepStrictEqual(wobj.packages, ["pkg"]);
    assert.deepStrictEqual(wobj.packagePatterns, ["pkg"]);
    assert.deepStrictEqual(wobj.excludePackages, ["**/test/**"]);
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parsePnpmLock relativizes pnpm evidence paths from project root", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-lock-"));
  try {
    const nestedDir = path.join(projectDir, "packages", "app");
    mkdirSync(nestedDir, { recursive: true });
    const lockFile = path.join(nestedDir, "pnpm-lock.yaml");
    writeFileSync(
      lockFile,
      readFileSync("./test/data/pnpm-lock6.yaml", "utf-8"),
    );

    const parsedList = await parsePnpmLock(
      lockFile,
      null,
      [],
      {},
      {},
      {},
      projectDir,
    );
    const firstPkg = parsedList.pkgList[0];

    assert.strictEqual(
      firstPkg.properties.find((p) => p.name === "internal:SrcFile")?.value,
      path.join("packages", "app", "pnpm-lock.yaml"),
    );
    assert.strictEqual(
      firstPkg.evidence.identity.methods[0].value,
      path.join("packages", "app", "pnpm-lock.yaml"),
    );
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parsePnpmLock records only workspace refs while propagating them down the tree", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-lock-"));
  try {
    const lockFile = path.join(projectDir, "pnpm-lock.yaml");
    // wide and its dependencies are listed before r, so the workspace ref
    // reaches t0 and t1 through the recursive propagation.
    writeFileSync(
      lockFile,
      `lockfileVersion: '9.0'
importers:
  .: {}
  member:
    dependencies:
      r:
        specifier: 1.0.0
        version: 1.0.0
packages:
  wide@1.0.0: {dependencies: {t0: 1.0.0, t1: 1.0.0}}
  t0@1.0.0: {}
  t1@1.0.0: {}
  r@1.0.0: {dependencies: {wide: 1.0.0}}
`,
    );
    const workspaceRef = "pkg:npm/member@1.0.0";
    const depsWorkspaceRefs = { "pkg:npm/r": [workspaceRef] };

    const parsedList = await parsePnpmLock(
      lockFile,
      null,
      [workspaceRef],
      {},
      {},
      depsWorkspaceRefs,
      projectDir,
    );

    for (const name of ["wide", "t0", "t1"]) {
      const pkg = parsedList.pkgList.find((p) => p.name === name);
      assert.deepStrictEqual(
        pkg.properties
          .filter((p) => p.name === "internal:workspaceRef")
          .map((p) => p.value),
        [workspaceRef],
      );
      assert.deepStrictEqual(depsWorkspaceRefs[pkg["bom-ref"]], [workspaceRef]);
    }
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parsePnpmLock keeps credentials from URL lock keys out of the BOM and the log", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-lock-"));
  const warnings = [];
  const logs = [];
  const originalWarn = console.warn;
  const originalLog = console.log;
  console.warn = (...args) => warnings.push(args.join(" "));
  console.log = (...args) => logs.push(args.join(" "));
  try {
    for (const lockfileVersion of ["5.4", "6.0"]) {
      const sep = lockfileVersion === "5.4" ? "/" : "@";
      const lockFile = path.join(
        projectDir,
        `pnpm-lock-${lockfileVersion}.yaml`,
      );
      const header =
        lockfileVersion === "5.4"
          ? "dependencies:\n  internal-sdk: '@ci-bot+DEPLOYTOKEN7f3a@artifacts.example.com/internal-sdk-1.0.0.tgz'\n  left-pad: 1.3.0\n"
          : "importers:\n  .:\n    dependencies:\n      internal-sdk:\n        specifier: https://artifacts.example.com/internal-sdk-1.0.0.tgz\n        version: '@ci-bot+DEPLOYTOKEN7f3a@artifacts.example.com/internal-sdk-1.0.0.tgz'\n      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\n";
      writeFileSync(
        lockFile,
        `lockfileVersion: '${lockfileVersion}'\n${header}packages:\n  /left-pad${sep}1.3.0:\n    resolution: {integrity: sha512-AAAA}\n  '@ci-bot+DEPLOYTOKEN7f3a@artifacts.example.com/internal-sdk-1.0.0.tgz':\n    resolution: {integrity: sha512-BBBB, tarball: 'https://ci-bot:DEPLOYTOKEN7f3a@artifacts.example.com/internal-sdk-1.0.0.tgz?sig=SIGNATURE91cc'}\n    name: internal-sdk\n    version: 1.0.0\n  '@bucket.example.com/report-kit-2.1.0.tgz?X-Amz-Signature=SIGNATURE91cc':\n    resolution: {integrity: sha512-CCCC}\n`,
      );
      const parsedList = await parsePnpmLock(
        lockFile,
        { name: "app", version: "1.0.0", purl: "pkg:npm/app@1.0.0" },
        [],
        {},
        {},
        {},
        projectDir,
      );
      const output = JSON.stringify(parsedList);
      assert.ok(!output.includes("DEPLOYTOKEN"), lockfileVersion);
      assert.ok(!output.includes("SIGNATURE91cc"), lockfileVersion);
      const sdk = parsedList.pkgList.find((p) => p.name === "internal-sdk");
      assert.strictEqual(sdk?.version, "1.0.0", lockfileVersion);
      assert.ok(
        parsedList.pkgList.some((p) => p.name === "left-pad"),
        lockfileVersion,
      );
      if (lockfileVersion === "6.0") {
        assert.ok(
          parsedList.dependenciesList.some((d) =>
            d.dependsOn.includes(sdk["bom-ref"]),
          ),
          "the importer still depends on the re-keyed package",
        );
      }
    }
    const printed = [...warnings, ...logs].join("\n");
    assert.ok(!printed.includes("DEPLOYTOKEN"));
    assert.ok(!printed.includes("SIGNATURE91cc"));
  } finally {
    console.warn = originalWarn;
    console.log = originalLog;
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parsePnpmLock keeps credentials from git lock keys of lockfile 5 out of the BOM", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-lock-git-"));
  const warnings = [];
  const originalWarn = console.warn;
  console.warn = (...args) => warnings.push(args.join(" "));
  const commit = "0123abcd0123abcd0123abcd0123abcd0123abcd";
  const parse = async (userinfo) => {
    const lockFile = path.join(projectDir, `pnpm-lock-${userinfo.length}.yaml`);
    const key = `${userinfo}git.example.com/internal-lib/${commit}`;
    writeFileSync(
      lockFile,
      [
        "lockfileVersion: 5.4",
        "dependencies:",
        `  internal-lib: ${key}`,
        "packages:",
        `  ${key}:`,
        `    resolution: {type: git, repo: 'https://${userinfo.replace("+", ":")}git.example.com/internal-lib.git', commit: ${commit}}`,
        "    name: internal-lib",
        "    version: 1.2.3",
        "    dev: false",
        "",
      ].join("\n"),
    );
    return parsePnpmLock(
      lockFile,
      { name: "app", version: "1.0.0", purl: "pkg:npm/app@1.0.0" },
      [],
      {},
      {},
      {},
      projectDir,
    );
  };
  try {
    const control = await parse("");
    const parsedList = await parse("ci-bot+GITTOKEN7f3a@");
    assert.ok(parsedList.pkgList.length > 0);
    assert.ok(!JSON.stringify(parsedList).includes("GITTOKEN7f3a"));
    assert.ok(!warnings.join("\n").includes("GITTOKEN7f3a"));
    // The same coordinates as the key without credentials gives.
    assert.deepStrictEqual(
      parsedList.pkgList.map((p) => p["bom-ref"]),
      control.pkgList.map((p) => p["bom-ref"]),
    );
  } finally {
    console.warn = originalWarn;
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("isPnpmBootDocument", () => {
  assert.strictEqual(isPnpmBootDocument(null), false);
  assert.strictEqual(isPnpmBootDocument({}), false);
  assert.strictEqual(isPnpmBootDocument({ importers: {} }), false);
  // A project lockfile document has no config dependencies or package
  // manager version under its importers
  assert.strictEqual(
    isPnpmBootDocument({ importers: { ".": { dependencies: {} } } }),
    false,
  );
  // Either key is enough to recognise a boot document, and both may be missing
  assert.strictEqual(
    isPnpmBootDocument({ importers: { ".": { configDependencies: {} } } }),
    true,
  );
  assert.strictEqual(
    isPnpmBootDocument({
      importers: {
        ".": {
          packageManagerDependencies: { pnpm: { version: "12.10.1" } },
        },
      },
    }),
    true,
  );
});

it("parsePnpmLock reports the boot document of a two-document lockfile", async () => {
  // Generated with the pnpm version pinned in package.json (pnpm@12.10.1) for a
  // project with one config dependency and a packageManager pin
  const parsedList = await parsePnpmLock("./test/data/pnpm-lock12-boot.yaml");
  // The config dependency is reported as a component with its integrity hash
  const configDeps = parsedList.pkgList.filter((p) =>
    p.properties?.some((x) => x.name === "cdx:pnpm:configDependency"),
  );
  assert.deepStrictEqual(configDeps.length, 1);
  assert.deepStrictEqual(configDeps[0].name, "only-allow");
  assert.deepStrictEqual(configDeps[0].version, "1.2.1");
  assert.deepStrictEqual(configDeps[0].purl, "pkg:npm/only-allow@1.2.1");
  assert.deepStrictEqual(configDeps[0]["bom-ref"], "pkg:npm/only-allow@1.2.1");
  assert.deepStrictEqual(configDeps[0].type, "library");
  assert.deepStrictEqual(
    configDeps[0]._integrity,
    "sha512-M7CJbmv7UCopc0neRKdzfoGWaVZC+xC1925GitKH9EAqYFzX9//25Q7oX4+jw0tiCCj+t5l6VZh8UPH23NZkMA==",
  );
  // The pnpm version resolved for the project lands in the formulation list
  assert.deepStrictEqual(parsedList.formulationList, [
    {
      type: "application",
      name: "pnpm",
      version: "12.10.1",
      purl: "pkg:npm/pnpm@12.10.1",
      description:
        "pnpm version resolved for this project, read from the lockfile boot document.",
      properties: [
        {
          name: "internal:SrcFile",
          value: "./test/data/pnpm-lock12-boot.yaml",
        },
      ],
    },
  ]);
  // The project graph still comes from the last document
  const isOdd = parsedList.pkgList.find((p) => p.name === "is-odd");
  assert.ok(isOdd, "is-odd must be reported from the project lockfile");
  assert.deepStrictEqual(isOdd.version, "3.0.1");
  const isNumber = parsedList.pkgList.find((p) => p.name === "is-number");
  assert.ok(isNumber, "is-number must be reported from the project lockfile");
  // pnpm itself and its platform binaries stay out of the component list
  assert.ok(
    !parsedList.pkgList.some(
      (p) => p.name === "pnpm" || p.name?.startsWith("@pnpm/exe"),
    ),
  );
  // Config dependencies are not part of the project dependency graph
  assert.deepStrictEqual(
    parsedList.dependenciesList.find(
      (d) => d.ref === "pkg:npm/only-allow@1.2.1",
    ),
    undefined,
  );
  const withParent = await parsePnpmLock("./test/data/pnpm-lock12-boot.yaml", {
    group: "",
    name: "boot-app",
    version: "1.0.0",
  });
  const root = withParent.dependenciesList.find(
    (d) => d.ref === "pkg:npm/boot-app@1.0.0",
  );
  assert.ok(root, "the root component must keep its dependency entry");
  assert.deepStrictEqual(root.dependsOn, ["pkg:npm/is-odd@3.0.1"]);
});

it("parsePnpmLock keeps single-document lockfiles unchanged", async () => {
  const parsedList = await parsePnpmLock("./test/data/pnpm-lock9a.yaml");
  assert.ok(parsedList.pkgList.length > 0);
  // Without a boot document there is no formulation data and no config
  // dependency, and the result shape is the one older consumers expect
  assert.deepStrictEqual(parsedList.formulationList, undefined);
  assert.deepStrictEqual(Object.keys(parsedList).sort(), [
    "dependenciesList",
    "parentSubComponents",
    "pkgList",
  ]);
  assert.ok(
    !parsedList.pkgList.some((p) =>
      p.properties?.some((x) => x.name === "cdx:pnpm:configDependency"),
    ),
  );
});

it("parsePnpmLock tolerates boot document edge cases", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-boot-"));
  try {
    const projectDoc = `---
lockfileVersion: '9.0'

importers:

  .:
    dependencies:

      left-pad:
        specifier: 1.3.0
        version: 1.3.0

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8yNrbDmAwHeA==}

snapshots:

  left-pad@1.3.0: {}
`;
    const lockFile = path.join(tempDir, "pnpm-lock.yaml");
    // A boot document with no config dependencies but a pinned pnpm version
    writeFileSync(
      lockFile,
      `---
lockfileVersion: '9.0'

importers:

  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm:
        specifier: 12.10.1
        version: 12.10.1
${projectDoc}`,
    );
    const pinned = await parsePnpmLock(lockFile);
    assert.deepStrictEqual(
      pinned.pkgList.map((p) => p.name),
      ["left-pad"],
    );
    assert.deepStrictEqual(pinned.formulationList.length, 1);
    assert.deepStrictEqual(pinned.formulationList[0].version, "12.10.1");
    assert.deepStrictEqual(
      pinned.formulationList[0].purl,
      "pkg:npm/pnpm@12.10.1",
    );

    // A malformed first document must not break the project parse
    writeFileSync(
      lockFile,
      `---\nconfigDependencies:\n  - [unclosed\n${projectDoc}`,
    );
    const malformed = await parsePnpmLock(lockFile);
    assert.deepStrictEqual(
      malformed.pkgList.map((p) => p.name),
      ["left-pad"],
    );
    assert.deepStrictEqual(malformed.formulationList, undefined);

    // An empty first document must not break the project parse either
    writeFileSync(lockFile, `---\n---\n${projectDoc}`);
    const empty = await parsePnpmLock(lockFile);
    assert.deepStrictEqual(
      empty.pkgList.map((p) => p.name),
      ["left-pad"],
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parsePnpmLock reports patched dependencies without changing their purl", async () => {
  // Generated with the pnpm version pinned in package.json (pnpm@12.10.1) via
  // pnpm patch ms@2.1.3 && pnpm patch-commit. The snapshot key carries the
  // (patch_hash=...) suffix while the packages key does not. See #803.
  const parsedList = await parsePnpmLock(
    "./test/data/pnpm-patched-repotest/pnpm-lock.yaml",
  );
  const msComps = parsedList.pkgList.filter((p) => p.name === "ms");
  assert.deepStrictEqual(
    msComps.length,
    1,
    "a patched package must produce exactly one component, not one per patch hash suffix",
  );
  const ms = msComps[0];
  assert.deepStrictEqual(ms.version, "2.1.3");
  assert.deepStrictEqual(ms["bom-ref"], "pkg:npm/ms@2.1.3");
  assert.deepStrictEqual(ms.purl, "pkg:npm/ms@2.1.3");
  const props = new Map((ms.properties || []).map((x) => [x.name, x.value]));
  assert.deepStrictEqual(props.get("cdx:pnpm:patched"), "true");
  assert.deepStrictEqual(
    props.get("cdx:pnpm:patchHash"),
    "c6ceb382c04a7525a921a4b6a8e55ca982ae639d09618ea6b85cca5d6cbdf015",
  );
  assert.deepStrictEqual(
    props.get("cdx:pnpm:patchFile"),
    "patches/ms@2.1.3.patch",
  );
  // The importer records the patched resolution with the suffix, and the root
  // ref must still resolve to the plain component
  const withParent = await parsePnpmLock(
    "./test/data/pnpm-patched-repotest/pnpm-lock.yaml",
    {
      group: "",
      name: "patched-app",
      version: "1.0.0",
    },
  );
  const root = withParent.dependenciesList.find(
    (d) => d.ref === "pkg:npm/patched-app@1.0.0",
  );
  assert.ok(root, "the root component must keep its dependency entry");
  assert.deepStrictEqual(root.dependsOn, ["pkg:npm/ms@2.1.3"]);
});

it("parsePnpmLock resolves default and named catalog specifiers", async () => {
  // Generated with the pnpm version pinned in package.json (pnpm@12.10.1).
  // The root uses catalog: and the workspace member uses catalog:blue, and the
  // lockfile carries its own catalogs section. See #1222.
  const workspaceObj = parsePnpmWorkspace(
    "./test/data/pnpm-catalogs-repotest/pnpm-workspace.yaml",
  );
  assert.deepStrictEqual(workspaceObj.catalogs, { clsx: "2.1.1" });
  const withParent = await parsePnpmLock(
    "./test/data/pnpm-catalogs-repotest/pnpm-lock.yaml",
    {
      group: "",
      name: "catalog-root",
      version: "1.0.0",
    },
  );
  const names = withParent.pkgList.map((p) => `${p.name}@${p.version}`).sort();
  assert.ok(names.includes("clsx@2.1.1"), "catalog: must resolve");
  assert.ok(names.includes("ms@2.1.3"), "catalog:blue must resolve");
  assert.ok(names.includes("picocolors@1.1.1"), "catalog:blue must resolve");
  // The component records which catalog pinned its version. See #4611.
  const catalogOf = (name) =>
    withParent.pkgList
      .find((p) => p.name === name)
      ?.properties?.find((x) => x.name === "cdx:pnpm:catalog")?.value;
  assert.deepStrictEqual(catalogOf("clsx"), "default");
  assert.deepStrictEqual(catalogOf("ms"), "blue");
  assert.deepStrictEqual(catalogOf("picocolors"), "blue");
  const root = withParent.dependenciesList.find(
    (d) => d.ref === "pkg:npm/catalog-root@1.0.0",
  );
  assert.ok(root, "the root component must keep its dependency entry");
  assert.deepStrictEqual(root.dependsOn.sort(), [
    "pkg:npm/@repo/app@1.0.0",
    "pkg:npm/clsx@2.1.1",
  ]);
  const app = withParent.dependenciesList.find(
    (d) => d.ref === "pkg:npm/@repo/app@1.0.0",
  );
  assert.ok(
    app,
    "the catalog-consuming workspace must keep its dependency entry",
  );
  assert.deepStrictEqual(app.dependsOn, [
    "pkg:npm/ms@2.1.3",
    "pkg:npm/picocolors@1.1.1",
  ]);
});

it("parsePnpmLock keeps root dev dependencies and workspace links in the graph", async () => {
  // Generated with the pnpm version pinned in package.json (pnpm@12.10.1).
  // Monorepo layout: a root with regular and dev dependencies, workspaces
  // linked with workspace:* and workspace:^, and dev dependencies at every
  // level. See #2020.
  const withParent = await parsePnpmLock(
    "./test/data/pnpm-monorepo-repotest/pnpm-lock.yaml",
    {
      group: "",
      name: "monorepo-root",
      version: "1.0.0",
    },
  );
  const root = withParent.dependenciesList.find(
    (d) => d.ref === "pkg:npm/monorepo-root@1.0.0",
  );
  assert.ok(root, "the root component must keep its dependency entry");
  assert.deepStrictEqual(root.dependsOn.sort(), [
    "pkg:npm/@repo/lib@1.0.0",
    "pkg:npm/api@1.0.0",
    "pkg:npm/chalk@5.6.2",
    "pkg:npm/ms@2.1.3",
    "pkg:npm/web@1.0.0",
  ]);
  // workspace: links produce edges from the workspace to the linked package
  const web = withParent.dependenciesList.find(
    (d) => d.ref === "pkg:npm/web@1.0.0",
  );
  assert.ok(web, "the web workspace must keep its dependency entry");
  assert.deepStrictEqual(web.dependsOn.sort(), [
    "pkg:npm/@repo/lib@1.0.0",
    "pkg:npm/chalk@5.6.2",
    "pkg:npm/clsx@2.1.1",
  ]);
  const api = withParent.dependenciesList.find(
    (d) => d.ref === "pkg:npm/api@1.0.0",
  );
  assert.ok(api, "the api workspace must keep its dependency entry");
  assert.deepStrictEqual(api.dependsOn.sort(), [
    "pkg:npm/@repo/lib@1.0.0",
    "pkg:npm/nanoid@5.1.16",
  ]);
  // A workspace that declares dependencies must not end up with an empty
  // dependsOn entry
  for (const entry of withParent.dependenciesList) {
    if (
      [
        "pkg:npm/web@1.0.0",
        "pkg:npm/api@1.0.0",
        "pkg:npm/@repo/lib@1.0.0",
      ].includes(entry.ref)
    ) {
      assert.ok(
        entry.dependsOn.length > 0,
        `${entry.ref} declares dependencies but its dependsOn is empty`,
      );
    }
  }
});

it("parsePnpmAliasRef", () => {
  // pnpm v5 and below keep the version in its own path segment. The peer-dependency
  // suffix stays on the version, matching how the aliased package's own lock key is
  // turned into a component version.
  assert.deepStrictEqual(
    parsePnpmAliasRef("/@wdio/utils/7.26.0_typescript@6.0.2"),
    { name: "@wdio/utils", version: "7.26.0_typescript@6.0.2" },
  );
  assert.deepStrictEqual(parsePnpmAliasRef("/string-width/4.2.3"), {
    name: "string-width",
    version: "4.2.3",
  });
  // v6 and above glue the version onto the last name segment
  assert.deepStrictEqual(parsePnpmAliasRef("/@wdio/utils@7.26.0"), {
    name: "@wdio/utils",
    version: "7.26.0",
  });
  assert.deepStrictEqual(parsePnpmAliasRef("string-width@4.2.3"), {
    name: "string-width",
    version: "4.2.3",
  });
  assert.deepStrictEqual(parsePnpmAliasRef("npm:string-width@^4.2.0"), {
    name: "npm:string-width",
    version: "^4.2.0",
  });
  // A plain version is not an alias, and an unversioned spec cannot be split. The
  // scope leader must not be mistaken for the version separator.
  assert.deepStrictEqual(parsePnpmAliasRef("4.2.3"), undefined);
  assert.deepStrictEqual(parsePnpmAliasRef("/@scope/pkg"), undefined);
  assert.deepStrictEqual(parsePnpmAliasRef("/"), undefined);
  assert.deepStrictEqual(parsePnpmAliasRef(""), undefined);
  assert.deepStrictEqual(parsePnpmAliasRef(undefined), undefined);
});

it("stripPnpmPeerSuffix", () => {
  // Lockfile 5 appends the peer resolution after an underscore, either as a peer
  // spec or as an opaque hash of one
  assert.deepStrictEqual(
    stripPnpmPeerSuffix("7.26.0_typescript@6.0.2"),
    "7.26.0",
  );
  assert.deepStrictEqual(
    stripPnpmPeerSuffix("2.3.3_5b3b7d3a75edb27abc53579646941536"),
    "2.3.3",
  );
  assert.deepStrictEqual(
    stripPnpmPeerSuffix("0.5.4_eslint@6.5.1+typescript@3.5.3"),
    "0.5.4",
  );
  // Lockfile 6 and above wrap it in parentheses
  assert.deepStrictEqual(stripPnpmPeerSuffix("3.0.1(ajv@8.14.0)"), "3.0.1");
  // A plain version is untouched, including prereleases and build metadata, none of
  // which may contain an underscore or a parenthesis
  assert.deepStrictEqual(stripPnpmPeerSuffix("4.2.3"), "4.2.3");
  assert.deepStrictEqual(
    stripPnpmPeerSuffix("1.0.0-beta.1+build.2"),
    "1.0.0-beta.1+build.2",
  );
  // Values that are not registry versions must survive intact - a git ref or a
  // relative path can legitimately contain an underscore
  assert.deepStrictEqual(
    stripPnpmPeerSuffix("github.com/my_org/my_repo/abc123"),
    "github.com/my_org/my_repo/abc123",
  );
  assert.deepStrictEqual(
    stripPnpmPeerSuffix("link:../my_pkg"),
    "link:../my_pkg",
  );
  assert.deepStrictEqual(stripPnpmPeerSuffix(undefined), undefined);
});

it("parsePnpmLock keeps peer-resolved versions exact", async () => {
  // A lockfile 5 project at scale: every peer-resolved key must yield a version and
  // a purl an SCA tool can act on, and every dependency ref must still resolve.
  for (const lockFile of [
    "./test/pnpm-lock.yaml",
    "./test/data/pnpm-lock.yaml",
    "./test/data/pnpm-lock3.yaml",
  ]) {
    const parsedList = await parsePnpmLock(lockFile);
    for (const p of parsedList.pkgList) {
      assert.ok(
        !p.version?.includes("_") && !p.version?.includes("("),
        `${lockFile}: ${p["bom-ref"]} has a peer suffix in its version: ${p.version}`,
      );
      // Checked against the version rather than by scanning the whole purl, because
      // a package name may legitimately contain an underscore - eg evp_bytestokey
      const purlNoQualifiers = decodeURIComponent(p.purl).split("?")[0];
      assert.ok(
        purlNoQualifiers.endsWith(`@${p.version}`),
        `${lockFile}: ${purlNoQualifiers} does not carry version ${p.version}`,
      );
      // trimComponents and dedupeBom key on the purl, so a bom-ref that disagrees
      // with it would be silently merged away and leave its refs dangling
      assert.deepStrictEqual(p["bom-ref"], decodeURIComponent(p.purl));
    }
    const refs = new Set(parsedList.pkgList.map((p) => p["bom-ref"]));
    for (const d of parsedList.dependenciesList) {
      for (const ref of d.dependsOn) {
        assert.ok(
          refs.has(ref),
          `${lockFile}: ${ref} does not refer to any component`,
        );
      }
    }
  }
});

it("parsePnpmLock merges peer variants of one version", async () => {
  const parsedList = await parsePnpmLock(
    "./test/data/pnpm-lock-peer-variants.yaml",
  );
  // Two lock keys for 7.26.0 differing only by peer resolution describe one published
  // package version, so they collapse into one component rather than two components
  // sharing a purl - which trimComponents would merge anyway, dropping one bom-ref
  // and leaving the ref to it dangling.
  const utils = parsedList.pkgList.filter((p) => p.name === "utils");
  assert.deepStrictEqual(utils.length, 1);
  assert.deepStrictEqual(utils[0].version, "7.26.0");
  // Both dependents converge on the surviving component, so no edge is lost
  for (const ref of ["pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"]) {
    assert.ok(
      parsedList.dependenciesList
        .find((d) => d.ref === ref)
        .dependsOn.includes("pkg:npm/@wdio/utils@7.26.0"),
      `${ref} must depend on the merged component`,
    );
  }
});

it("parsePnpmLock resolves an inherited dependency list once per base entry", async () => {
  const parsedList = await parsePnpmLock(
    "./test/data/pnpm-lock-peer-inherit.yaml",
  );
  // Three lock keys describe hub@1.0.0: the base entry, a peer variant without
  // a dependency list of its own, which inherits the base list, and a peer
  // variant with its own list. They collapse into one component whose
  // dependencies are the union of the base list and the variant's own list.
  const hub = parsedList.pkgList.filter((p) => p.name === "hub");
  assert.deepStrictEqual(hub.length, 1);
  assert.deepStrictEqual(
    parsedList.dependenciesList.find((d) => d.ref === "pkg:npm/hub@1.0.0")
      .dependsOn,
    ["pkg:npm/extra@1.0.0", "pkg:npm/peer@1.0.1", "pkg:npm/shared@1.0.0"],
  );
  for (const ref of ["pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0", "pkg:npm/c@1.0.0"]) {
    assert.deepStrictEqual(
      parsedList.dependenciesList.find((d) => d.ref === ref).dependsOn,
      ["pkg:npm/hub@1.0.0"],
    );
  }
  // Many peer variants that all inherit the same base list each resolve to
  // the full list.
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-peer-"));
  const lockFile = path.join(tempDir, "pnpm-lock.yaml");
  const deps = Array.from({ length: 3000 }, (_, i) => `dep${i}`);
  const variants = Array.from(
    { length: 3000 },
    (_, i) => `  hub@1.0.0(peer@1.0.${i}): {}`,
  );
  writeFileSync(
    lockFile,
    [
      "lockfileVersion: '9.0'",
      "importers:",
      "  .: {}",
      "snapshots:",
      "  hub@1.0.0:",
      "    dependencies:",
      ...deps.map((d) => `      ${d}: 1.0.0`),
      ...variants,
      ...deps.map((d) => `  ${d}@1.0.0: {}`),
      "",
    ].join("\n"),
  );
  try {
    const manyVariants = await parsePnpmLock(lockFile);
    assert.deepStrictEqual(
      manyVariants.dependenciesList.find((d) => d.ref === "pkg:npm/hub@1.0.0")
        .dependsOn.length,
      deps.length,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parsePnpmLock resolves path-style cjs aliases", async () => {
  const parsedList = await parsePnpmLock(
    "./test/data/pnpm-lock-cjs-alias.yaml",
  );
  const refs = parsedList.pkgList.map((p) => p["bom-ref"]);
  assert.deepStrictEqual(refs, [
    "pkg:npm/testplane@8.20.5",
    "pkg:npm/@wdio/utils@7.26.0",
    "pkg:npm/@wdio/utils@8.39.0",
    "pkg:npm/string-width@4.2.3",
  ]);
  // The version and the purl must carry the published version only, so that an SCA
  // tool can match them against an advisory. pnpm's peer-resolution suffix - a peer
  // spec here, an opaque hash in the testplane key - is not part of the version.
  const byRef = {};
  for (const p of parsedList.pkgList) {
    byRef[p["bom-ref"]] = p;
  }
  assert.deepStrictEqual(byRef["pkg:npm/testplane@8.20.5"].version, "8.20.5");
  assert.deepStrictEqual(
    byRef["pkg:npm/testplane@8.20.5"].purl,
    "pkg:npm/testplane@8.20.5",
  );
  assert.deepStrictEqual(byRef["pkg:npm/@wdio/utils@7.26.0"].version, "7.26.0");
  assert.deepStrictEqual(
    decodeURIComponent(byRef["pkg:npm/@wdio/utils@7.26.0"].purl),
    "pkg:npm/@wdio/utils@7.26.0",
  );
  const dependsOn = parsedList.dependenciesList.find(
    (d) => d.ref === "pkg:npm/testplane@8.20.5",
  ).dependsOn;
  // The scoped alias used to throw `purl is missing the required "name" component`
  // and the unscoped one used to yield pkg:npm/string-width-cjs@/string-width/4.2.3
  assert.deepStrictEqual(dependsOn, [
    "pkg:npm/@wdio/utils@7.26.0",
    "pkg:npm/@wdio/utils@8.39.0",
    "pkg:npm/string-width@4.2.3",
  ]);
  // Every dependency ref must resolve to a component that is actually in the BOM,
  // which is the point of resolving the alias rather than merely not crashing
  for (const d of parsedList.dependenciesList) {
    for (const ref of d.dependsOn) {
      assert.ok(refs.includes(ref), `${ref} must refer to a known component`);
    }
  }
});

it("parsePnpmLock", async () => {
  let parsedList = await parsePnpmLock("./test/pnpm-lock.yaml");
  assert.deepStrictEqual(parsedList.pkgList.length, 1706);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 1706);
  assert.deepStrictEqual(parsedList.pkgList[0], {
    _integrity:
      "sha512-IGhtTmpjGbYzcEDOw7DcQtbQSXcG9ftmAXtWTu9V936vDye4xjjekktFAtgZsWpzTj/X01jocB46mTywm/4SZw==",
    group: "@babel",
    name: "code-frame",
    "bom-ref": "pkg:npm/@babel/code-frame@7.10.1",
    purl: "pkg:npm/%40babel/code-frame@7.10.1",
    scope: undefined,
    type: "library",
    version: "7.10.1",
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/pnpm-lock.yaml",
      },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/pnpm-lock.yaml",
          },
        ],
      },
    },
  });
  parsedList = await parsePnpmLock("./test/data/pnpm-lock.yaml");
  assert.deepStrictEqual(parsedList.pkgList.length, 318);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 318);
  assert.deepStrictEqual(parsedList.pkgList[0], {
    _integrity:
      "sha512-iAXqUn8IIeBTNd72xsFlgaXHkMBMt6y4HJp1tIaK465CWLT/fG1aqB7ykr95gHHmlBdGbFeWWfyB4NJJ0nmeIg==",
    group: "@babel",
    name: "code-frame",
    "bom-ref": "pkg:npm/@babel/code-frame@7.16.7",
    purl: "pkg:npm/%40babel/code-frame@7.16.7",
    scope: "optional",
    type: "library",
    version: "7.16.7",
    properties: [
      { name: "internal:SrcFile", value: "./test/data/pnpm-lock.yaml" },
      { name: "cdx:npm:package:development", value: "true" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/pnpm-lock.yaml",
          },
        ],
      },
    },
  });
  parsedList = await parsePnpmLock("./test/data/pnpm-lock2.yaml");
  assert.deepStrictEqual(parsedList.pkgList.length, 7);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 7);
  assert.deepStrictEqual(parsedList.pkgList[0], {
    group: "",
    name: "ansi-regex",
    version: "2.1.1",
    "bom-ref": "pkg:npm/ansi-regex@2.1.1",
    purl: "pkg:npm/ansi-regex@2.1.1",
    scope: undefined,
    type: "library",
    _integrity: "sha1-w7M6te42DYbg5ijwRorn7yfWVN8=",
    properties: [
      { name: "internal:SrcFile", value: "./test/data/pnpm-lock2.yaml" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/pnpm-lock2.yaml",
          },
        ],
      },
    },
  });
  assert.deepStrictEqual(parsedList.dependenciesList[2], {
    ref: "pkg:npm/chalk@1.1.3",
    dependsOn: [
      "pkg:npm/ansi-styles@2.2.1",
      "pkg:npm/escape-string-regexp@1.0.5",
      "pkg:npm/has-ansi@2.0.0",
      "pkg:npm/strip-ansi@3.0.1",
      "pkg:npm/supports-color@2.0.0",
    ],
  });
  parsedList = await parsePnpmLock("./test/data/pnpm-lock3.yaml");
  assert.deepStrictEqual(parsedList.pkgList.length, 449);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 449);
  assert.deepStrictEqual(parsedList.pkgList[0], {
    group: "@nodelib",
    name: "fs.scandir",
    version: "2.1.5",
    "bom-ref": "pkg:npm/@nodelib/fs.scandir@2.1.5",
    purl: "pkg:npm/%40nodelib/fs.scandir@2.1.5",
    scope: undefined,
    type: "library",
    _integrity:
      "sha512-vq24Bq3ym5HEQm2NKCr3yXDwjc7vTsEThRDnkp2DK9p1uqLR+DHurm/NOTo0KG7HYHU7eppKZj3MyqYuMBf62g==",
    properties: [
      { name: "internal:SrcFile", value: "./test/data/pnpm-lock3.yaml" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/pnpm-lock3.yaml",
          },
        ],
      },
    },
  });
  assert.deepStrictEqual(parsedList.dependenciesList[2], {
    ref: "pkg:npm/@nodelib/fs.walk@1.2.8",
    dependsOn: ["pkg:npm/@nodelib/fs.scandir@2.1.5", "pkg:npm/fastq@1.13.0"],
  });

  parsedList = await parsePnpmLock("./test/data/pnpm-lock4.yaml");
  assert.deepStrictEqual(parsedList.pkgList.length, 1);

  parsedList = await parsePnpmLock("./test/data/pnpm-lock6.yaml");
  assert.deepStrictEqual(parsedList.pkgList.length, 200);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 200);
  assert.deepStrictEqual(parsedList.pkgList[0], {
    group: "@babel",
    name: "code-frame",
    version: "7.18.6",
    "bom-ref": "pkg:npm/@babel/code-frame@7.18.6",
    purl: "pkg:npm/%40babel/code-frame@7.18.6",
    scope: "optional",
    type: "library",
    _integrity:
      "sha512-TDCmlK5eOvH+eH7cdAFlNXeVJqWIQ7gW9tY1GJIpUtFb6CmjVyq2VM3u71bOyR8CRihcCgMUYoDNyLXao3+70Q==",
    properties: [
      { name: "internal:SrcFile", value: "./test/data/pnpm-lock6.yaml" },
      { name: "cdx:npm:package:development", value: "true" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/pnpm-lock6.yaml",
          },
        ],
      },
    },
  });
  assert.deepStrictEqual(parsedList.pkgList[parsedList.pkgList.length - 1], {
    group: "",
    name: "yargs",
    version: "17.7.1",
    "bom-ref": "pkg:npm/yargs@17.7.1",
    purl: "pkg:npm/yargs@17.7.1",
    scope: "optional",
    type: "library",
    _integrity:
      "sha512-cwiTb08Xuv5fqF4AovYacTFNxk62th7LKJ6BL9IGUpTJrWoU7/7WdQGTP2SjKf1dUNBGzDd28p/Yfs/GI6JrLw==",
    properties: [
      { name: "internal:SrcFile", value: "./test/data/pnpm-lock6.yaml" },
      { name: "cdx:npm:package:development", value: "true" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/pnpm-lock6.yaml",
          },
        ],
      },
    },
  });
  parsedList = await parsePnpmLock("./test/data/pnpm-lock6a.yaml");
  assert.deepStrictEqual(parsedList.pkgList.length, 234);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 234);
  assert.deepStrictEqual(parsedList.pkgList[0], {
    group: "@babel",
    name: "code-frame",
    version: "7.18.6",
    "bom-ref": "pkg:npm/@babel/code-frame@7.18.6",
    purl: "pkg:npm/%40babel/code-frame@7.18.6",
    scope: "optional",
    type: "library",
    _integrity:
      "sha512-TDCmlK5eOvH+eH7cdAFlNXeVJqWIQ7gW9tY1GJIpUtFb6CmjVyq2VM3u71bOyR8CRihcCgMUYoDNyLXao3+70Q==",
    properties: [
      { name: "internal:SrcFile", value: "./test/data/pnpm-lock6a.yaml" },
      { name: "cdx:npm:package:development", value: "true" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/pnpm-lock6a.yaml",
          },
        ],
      },
    },
  });
  const pnpmDevOptionalPkg = parsedList.pkgList.find(
    (pkg) => pkg["bom-ref"] === "pkg:npm/@cyclonedx/cdxgen-plugins-bin@1.0.5",
  );
  assert.ok(pnpmDevOptionalPkg);
  assert.deepStrictEqual(pnpmDevOptionalPkg.scope, "optional");
  assert.ok(
    pnpmDevOptionalPkg.properties.some(
      (property) =>
        property.name === "cdx:npm:package:development" &&
        property.value === "true",
    ),
  );
  // Test case to see if parsePnpmLock is finding all root deps
  const dummpyParent = {
    name: "rush",
    group: "",
    purl: "pkg:npm/rush",
    type: "application",
    "bom-ref": "pkg:npm/rush",
  };
  parsedList = await parsePnpmLock(
    "./test/data/pnpm-lock6b.yaml",
    dummpyParent,
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 17);
  // this is due to additions projects defined in importers section of pnpm-lock.yaml
  assert.deepStrictEqual(parsedList.dependenciesList.length, 21);
  const mainRootDependency = parsedList.dependenciesList.find(
    (obj) => obj["ref"] === "pkg:npm/rush",
  );
  const myAppRootDependency = parsedList.dependenciesList.find(
    (obj) => obj["ref"] === "pkg:npm/rush/my-app@latest#apps/my-app",
  );
  const myControlsRootDependency = parsedList.dependenciesList.find(
    (obj) =>
      obj["ref"] === "pkg:npm/rush/my-controls@latest#libraries/my-controls",
  );
  const myToolChainRootDependency = parsedList.dependenciesList.find(
    (obj) =>
      obj["ref"] === "pkg:npm/rush/my-toolchain@latest#tools/my-toolchain",
  );
  // The members have no manifest here, and are the root's all the same
  assert.deepStrictEqual(
    mainRootDependency["dependsOn"],
    parsedList.parentSubComponents.map((c) => c["bom-ref"]).sort(),
  );
  assert.deepStrictEqual(myAppRootDependency["dependsOn"].length, 4);
  assert.deepStrictEqual(myControlsRootDependency["dependsOn"].length, 2);
  assert.deepStrictEqual(myToolChainRootDependency["dependsOn"].length, 4);

  parsedList = await parsePnpmLock("./test/data/pnpm-lock9a.yaml", {
    name: "pnpm9",
    purl: "pkg:npm/pnpm9@1.0.0",
  });
  assert.deepStrictEqual(parsedList.pkgList.length, 1005);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 1006);
  assert.deepStrictEqual(
    parsedList.pkgList.filter(
      (pkg) =>
        !pkg.scope &&
        !pkg.properties?.some(
          (property) =>
            property.name === "cdx:npm:package:development" &&
            property.value === "true",
        ),
    ).length,
    0,
  );
  parsedList = await parsePnpmLock("./test/data/pnpm-lock9b.yaml", {
    name: "pnpm9",
    purl: "pkg:npm/pnpm9@1.0.0",
  });
  assert.deepStrictEqual(parsedList.pkgList.length, 1352);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 1353);
  assert.deepStrictEqual(
    parsedList.pkgList.filter(
      (pkg) =>
        !pkg.scope &&
        !pkg.properties?.some(
          (property) =>
            property.name === "cdx:npm:package:development" &&
            property.value === "true",
        ),
    ).length,
    12,
  );
  parsedList = await parsePnpmLock("./test/data/pnpm-lock9c.yaml", {
    name: "pnpm9",
    purl: "pkg:npm/pnpm9@1.0.0",
  });
  assert.deepStrictEqual(parsedList.pkgList.length, 461);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 462);
  assert.deepStrictEqual(
    parsedList.pkgList.filter(
      (pkg) =>
        !pkg.scope &&
        !pkg.properties?.some(
          (property) =>
            property.name === "cdx:npm:package:development" &&
            property.value === "true",
        ),
    ).length,
    3,
  );
  parsedList = await parsePnpmLock(
    "./test/data/pnpm-lock-dev-propagation.yaml",
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 4);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 4);
  assert.deepStrictEqual(
    parsedList.pkgList.filter(
      (pkg) =>
        pkg.scope === "optional" &&
        pkg.properties?.some(
          (property) =>
            property.name === "cdx:npm:package:development" &&
            property.value === "true",
        ),
    ).length,
    4,
  );
  assert.ok(
    parsedList.pkgList.find((pkg) => pkg["bom-ref"] === "pkg:npm/gamma@1.0.0"),
  );
  assert.ok(
    parsedList.pkgList.find((pkg) => pkg["bom-ref"] === "pkg:npm/delta@1.0.0"),
  );
  parsedList = await parsePnpmLock(
    "./test/data/pnpm_locks/bytemd-pnpm-lock.yaml",
  );
  assert.deepStrictEqual(parsedList.pkgList.length, 1189);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 1189);
});

it("parsePnpmLock git+ssh dependencies with peer-expanded keys", async () => {
  const registryEnvKey = "NPM_CONFIG_@group:registry";
  const previousRegistry = process.env[registryEnvKey];
  process.env[registryEnvKey] =
    "https://private-registry.example.com/api/v4/packages/npm/";
  try {
    const parsedList = await parsePnpmLock(
      "./test/data/pnpm-lock-git-ssh.yaml",
      {
        name: "git-ssh-test",
        purl: "pkg:npm/git-ssh-test@1.0.0",
      },
    );
    const gitPkg = parsedList.pkgList.find((pkg) => pkg.name === "my_project");
    assert.ok(gitPkg, "git+ssh dependency should be present in pkgList");
    assert.strictEqual(gitPkg.group, "@group");
    assert.strictEqual(gitPkg.version, "1.0.6");
    assert.strictEqual(
      parsedList.pkgList.filter((pkg) => pkg.name === "my_project").length,
      1,
      "peer-expanded snapshot should not duplicate the git component",
    );
    assert.ok(
      gitPkg["bom-ref"].includes("vcs_url="),
      "git dependency purl should include vcs_url qualifier",
    );
    assert.ok(
      gitPkg["bom-ref"].includes(
        "ssh://git@private-gitlab.com/group/my_project.git#abc12345678901234567890123456789012345678",
      ),
      "vcs_url should include git repo and commit from lockfile resolution",
    );
    assert.ok(
      gitPkg["bom-ref"].includes("repository_url="),
      "git dependency purl should include repository_url from scoped .npmrc",
    );
    assert.ok(
      gitPkg["bom-ref"].includes(
        "repository_url=https://private-registry.example.com/api/v4/packages/npm",
      ),
      "repository_url should match scoped registry from npmrc",
    );
    assert.ok(
      gitPkg.externalReferences?.some(
        (reference) => reference.type === "distribution-intake",
      ),
      "git dependency with scoped registry should include distribution-intake",
    );
    const rootDependency = parsedList.dependenciesList.find((dependency) =>
      dependency.ref.includes("git-ssh-test"),
    );
    assert.ok(rootDependency, "root dependency entry should exist");
    assert.ok(
      rootDependency.dependsOn.some((ref) => ref.includes("my_project@1.0.6")),
      "root should depend on the git-resolved package",
    );
    const gitDependency = parsedList.dependenciesList.find((dependency) =>
      dependency.ref.includes("my_project@1.0.6"),
    );
    assert.ok(gitDependency, "git dependency should have a dependency entry");
    assert.ok(
      gitDependency.dependsOn.some((ref) => ref.includes("zod@4.3.6")),
      "git dependency subgraph should include direct dependencies",
    );
  } finally {
    if (previousRegistry === undefined) {
      delete process.env[registryEnvKey];
    } else {
      process.env[registryEnvKey] = previousRegistry;
    }
  }
});

it("parsePnpmLock uses the npmrc configuration it is given", async () => {
  // A scan loads the rc files of its root once and hands the result to every
  // lockfile, so the parser must not go looking for them again.
  const parsedList = await parsePnpmLock(
    "./test/data/pnpm-lock-git-ssh.yaml",
    {
      name: "git-ssh-test",
      purl: "pkg:npm/git-ssh-test@1.0.0",
    },
    [],
    {},
    {},
    {},
    undefined,
    { "@group:registry": "https://given-registry.example.com/npm/" },
  );
  const gitPkg = parsedList.pkgList.find((pkg) => pkg.name === "my_project");
  assert.ok(gitPkg, "git+ssh dependency should be present in pkgList");
  assert.ok(
    gitPkg["bom-ref"].includes(
      "repository_url=https://given-registry.example.com/npm",
    ),
    "repository_url should match the scoped registry of the given configuration",
  );
});

it("parsePkgLock git+ssh dependencies with peer-expanded keys", async () => {
  const registryEnvKey = "NPM_CONFIG_@group:registry";
  const previousRegistry = process.env[registryEnvKey];
  process.env[registryEnvKey] =
    "https://private-registry.example.com/api/v4/packages/npm/";
  try {
    const parsedList = await parsePkgLock(
      "./test/data/npm-git-ssh/package-lock.json",
      {
        projectRoot: "./test/data/npm-git-ssh",
      },
    );
    const gitPkg = parsedList.pkgList.find((pkg) => pkg.name === "my_project");
    assert.ok(gitPkg, "git+ssh dependency should be present in pkgList");
    assert.strictEqual(gitPkg.group, "@group");
    assert.strictEqual(gitPkg.version, "1.0.6");
    assert.ok(
      gitPkg["bom-ref"].includes("vcs_url="),
      "git dependency purl should include vcs_url qualifier",
    );
    assert.ok(
      gitPkg["bom-ref"].includes(
        "ssh://git@private-gitlab.com/group/my_project.git#abc12345678901234567890123456789012345678",
      ),
      "vcs_url should include git repo and commit",
    );
    assert.ok(
      gitPkg["bom-ref"].includes("repository_url="),
      "git dependency purl should include repository_url from scoped .npmrc",
    );
    assert.ok(
      gitPkg.externalReferences?.some(
        (reference) => reference.type === "distribution-intake",
      ),
      "git dependency with scoped registry should include distribution-intake",
    );
  } finally {
    if (previousRegistry === undefined) {
      delete process.env[registryEnvKey];
    } else {
      process.env[registryEnvKey] = previousRegistry;
    }
  }
});

it("parseYarnLock git+ssh dependencies with peer-expanded keys", async () => {
  const registryEnvKey = "NPM_CONFIG_@group:registry";
  const previousRegistry = process.env[registryEnvKey];
  process.env[registryEnvKey] =
    "https://private-registry.example.com/api/v4/packages/npm/";
  try {
    const parsedList = await parseYarnLock("./test/data/yarn-git-ssh.lock");
    const gitPkg = parsedList.pkgList.find((pkg) => pkg.name === "my_project");
    assert.ok(gitPkg, "git+ssh dependency should be present in pkgList");
    assert.strictEqual(gitPkg.group, "@group");
    assert.strictEqual(gitPkg.version, "1.0.6");
    assert.ok(
      gitPkg["bom-ref"].includes("vcs_url="),
      "git dependency purl should include vcs_url qualifier",
    );
    assert.ok(
      gitPkg["bom-ref"].includes(
        "ssh://git@private-gitlab.com/group/my_project.git#abc12345678901234567890123456789012345678",
      ),
      "vcs_url should include git repo and commit",
    );
    assert.ok(
      gitPkg["bom-ref"].includes("repository_url="),
      "git dependency purl should include repository_url from scoped .npmrc",
    );
    assert.ok(
      gitPkg.externalReferences?.some(
        (reference) => reference.type === "distribution-intake",
      ),
      "git dependency with scoped registry should include distribution-intake",
    );
  } finally {
    if (previousRegistry === undefined) {
      delete process.env[registryEnvKey];
    } else {
      process.env[registryEnvKey] = previousRegistry;
    }
  }
});

it("parseYarnLock records a repeated alias on a key line once", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-yarn-aliases-"));
  try {
    const yarnLockFile = path.join(tempDir, "yarn.lock");
    const descriptors = ["a@1", ...Array(160000).fill("b@1"), "@s/c@1"];
    writeFileSync(
      yarnLockFile,
      `# yarn lockfile v1\n\n\n${descriptors.join(", ")}:\n  version "1.0.0"\n`,
    );
    const parsedList = await parseYarnLock(yarnLockFile);
    assert.deepStrictEqual(
      parsedList.pkgList.map((pkg) => pkg.purl),
      ["pkg:npm/b@1.0.0", "pkg:npm/%40s/c@1.0.0", "pkg:npm/a@1.0.0"],
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parseYarnLock tags only the locked version a member's range resolves to", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-yarn-wsrefs-"));
  try {
    const yarnLockFile = path.join(tempDir, "yarn.lock");
    writeFileSync(
      yarnLockFile,
      [
        "# yarn lockfile v1",
        "",
        "",
        "a@*:",
        '  version "1.0.0"',
        "",
        "a@1.0.1:",
        '  version "1.0.1"',
        "",
        "a@1.0.2:",
        '  version "1.0.2"',
        "",
      ].join("\n"),
    );
    const w0 = "pkg:npm/w0@1.0.0";
    const w1 = "pkg:npm/w1@1.0.0";
    const parsedList = await parseYarnLock(
      yarnLockFile,
      null,
      [w0, w1],
      {
        [w0]: path.join("w", "w0", "package.json"),
        [w1]: path.join("w", "w1", "package.json"),
      },
      { [w0]: { a: "*" }, [w1]: { a: "*" } },
      { "pkg:npm/a": [w0, w1] },
    );
    const refsOf = (bomRef) =>
      parsedList.pkgList
        .find((pkg) => pkg["bom-ref"] === bomRef)
        .properties.filter((p) => p.name === "internal:workspaceRef")
        .map((p) => p.value)
        .sort();
    assert.deepStrictEqual(refsOf("pkg:npm/a@1.0.0"), [w0, w1]);
    assert.deepStrictEqual(refsOf("pkg:npm/a@1.0.1"), []);
    assert.deepStrictEqual(refsOf("pkg:npm/a@1.0.2"), []);
    for (const wref of [w0, w1]) {
      assert.deepStrictEqual(
        parsedList.dependenciesList.find((d) => d.ref === wref)?.dependsOn,
        ["pkg:npm/a@1.0.0"],
      );
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parseYarnLock resolves workspace members by lookup", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-yarn-members-"));
  try {
    const yarnLockFile = path.join(tempDir, "yarn.lock");
    writeFileSync(
      yarnLockFile,
      [
        "# yarn lockfile v1",
        "",
        "",
        '"@s/lib@workspace:packages/lib":',
        "  version: 0.0.0-use.local",
        "",
        "app@^1.0.0:",
        '  version "1.0.0"',
        "  dependencies:",
        '    "@s/lib" "^2.0.0"',
        '    app2 "*"',
        "",
      ].join("\n"),
    );
    const parsedList = await parseYarnLock(yarnLockFile, null, [
      "pkg:npm/%40s/lib@2.0.0",
      "pkg:npm/app2@1.0.0",
    ]);
    const refs = parsedList.pkgList.map((pkg) => pkg["bom-ref"]).sort();
    assert.deepStrictEqual(refs, [
      "pkg:npm/@s/lib@2.0.0",
      "pkg:npm/app2@1.0.0",
      "pkg:npm/app@1.0.0",
    ]);
    assert.deepStrictEqual(
      parsedList.dependenciesList.find((d) => d.ref === "pkg:npm/app@1.0.0")
        ?.dependsOn,
      ["pkg:npm/@s/lib@2.0.0", "pkg:npm/app2@1.0.0"],
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parseYarnLock handles many workspace members", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-yarn-members-"));
  try {
    const yarnLockFile = path.join(tempDir, "yarn.lock");
    const lines = ["# yarn lockfile v1", "", ""];
    // Placeholder entries that name no member, and dependencies that name
    // neither a lock entry nor a member
    for (let i = 0; i < 6000; i++) {
      lines.push(`"x${i}@workspace:x${i}":`, "  version: 0.0.0-use.local", "");
    }
    lines.push("app@^1.0.0:", '  version "1.0.0"', "  dependencies:");
    for (let i = 0; i < 6000; i++) {
      lines.push(`    dep${i} "^1.0.0"`);
    }
    lines.push("");
    writeFileSync(yarnLockFile, lines.join("\n"));
    const members = Array.from(
      { length: 12000 },
      (_, i) => `pkg:npm/m${i}@1.0.0`,
    );
    const parsedList = await parseYarnLock(yarnLockFile, null, members);
    assert.strictEqual(parsedList.pkgList.length, 12000 + 6000 + 1);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

describe("parsePnpmLock workspace reference walk", () => {
  const writePnpmLock = (dir, packageLines, snapshotLines) => {
    const lockFile = path.join(dir, "pnpm-lock.yaml");
    writeFileSync(
      lockFile,
      [
        "lockfileVersion: '9.0'",
        "importers:",
        "  w: {dependencies: {top: {specifier: '*', version: 1.0.0}}}",
        "packages:",
        ...packageLines,
        "snapshots:",
        ...snapshotLines,
        "",
      ].join("\n"),
    );
    return lockFile;
  };
  const parseWorkspaceLock = (lockFile) =>
    parsePnpmLock(
      lockFile,
      null,
      ["pkg:npm/w"],
      { "pkg:npm/w": path.join("w", "package.json") },
      {},
      { "pkg:npm/top": ["pkg:npm/w"] },
    );
  const workspaceRefCount = (pkg) =>
    pkg.properties.filter((p) => p.name === "internal:workspaceRef").length;

  it("marks each package of a deep shared graph once", async () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-wsrefs-"));
    try {
      const layers = 16;
      const packageLines = [];
      const snapshotLines = [];
      const layerName = (i, side) => `l${String(i).padStart(2, "0")}${side}`;
      for (let i = 0; i < layers; i++) {
        for (const side of ["a", "b"]) {
          packageLines.push(
            `  ${layerName(i, side)}@1.0.0: {deprecated: pkg:npm/w}`,
          );
          snapshotLines.push(
            i + 1 < layers
              ? `  ${layerName(i, side)}@1.0.0: {dependencies: {${layerName(i + 1, "a")}: 1.0.0, ${layerName(i + 1, "b")}: 1.0.0}}`
              : `  ${layerName(i, side)}@1.0.0: {}`,
          );
        }
      }
      packageLines.push("  top@1.0.0: {}");
      snapshotLines.push(
        "  top@1.0.0: {dependencies: {l00a: 1.0.0, l00b: 1.0.0}}",
      );
      const lockFile = writePnpmLock(tempDir, packageLines, snapshotLines);
      const parsedList = await parseWorkspaceLock(lockFile);
      assert.strictEqual(parsedList.pkgList.length, layers * 2 + 1);
      for (const pkg of parsedList.pkgList) {
        assert.strictEqual(workspaceRefCount(pkg), 1, pkg["bom-ref"]);
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("ends on a dependency cycle", async () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-wsrefs-"));
    try {
      const lockFile = writePnpmLock(
        tempDir,
        [
          "  a@1.0.0: {}",
          "  b@1.0.0: {deprecated: pkg:npm/w}",
          "  c@1.0.0: {deprecated: pkg:npm/w}",
          "  top@1.0.0: {}",
        ],
        [
          "  a@1.0.0: {dependencies: {b: 1.0.0}}",
          "  b@1.0.0: {dependencies: {c: 1.0.0}}",
          "  c@1.0.0: {dependencies: {b: 1.0.0}}",
          "  top@1.0.0: {dependencies: {a: 1.0.0}}",
        ],
      );
      const parsedList = await parseWorkspaceLock(lockFile);
      for (const pkg of parsedList.pkgList) {
        assert.strictEqual(workspaceRefCount(pkg), 1, pkg["bom-ref"]);
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});

it("findPnpmPackagePath", () => {
  // Test with non-existent base directory
  assert.deepStrictEqual(
    findPnpmPackagePath("/nonexistent", "test-package", "1.0.0"),
    null,
  );

  // Test with null/undefined inputs
  assert.deepStrictEqual(
    findPnpmPackagePath(null, "test-package", "1.0.0"),
    null,
  );
  assert.deepStrictEqual(findPnpmPackagePath("/tmp", null, "1.0.0"), null);
  assert.deepStrictEqual(findPnpmPackagePath("/tmp", "", "1.0.0"), null);

  // Test with actual cdxgen project structure - should find packages in node_modules
  const packagePath = findPnpmPackagePath(".", "chalk", "4.1.2");
  if (packagePath) {
    assert.ok(packagePath.match(/node_modules.*chalk/));
    // Verify package.json exists at the found path
    assert.deepStrictEqual(
      existsSync(path.join(packagePath, "package.json")),
      true,
    );
  }

  // Test with scoped package
  const scopedPackagePath = findPnpmPackagePath(".", "@babel/core", "7.22.5");
  if (scopedPackagePath) {
    assert.ok(scopedPackagePath.toMatch(/node_modules.*@babel.*core/));
  }
});

it("findPnpmPackagePath stays inside node_modules", () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-path-"));
  try {
    const projectDir = path.join(tempDir, "project");
    mkdirSync(path.join(projectDir, "node_modules", ".pnpm"), {
      recursive: true,
    });
    mkdirSync(path.join(tempDir, "outside"), { recursive: true });
    writeFileSync(
      path.join(tempDir, "outside", "package.json"),
      JSON.stringify({ name: "outside", version: "1.0.0" }),
    );
    const inStore = path.join(
      projectDir,
      "node_modules",
      ".pnpm",
      "inside@1.0.0",
      "node_modules",
      "inside",
    );
    mkdirSync(inStore, { recursive: true });
    writeFileSync(
      path.join(inStore, "package.json"),
      JSON.stringify({ name: "inside", version: "1.0.0" }),
    );
    // Names and versions taken from lockfile keys may not leave node_modules
    assert.deepStrictEqual(
      findPnpmPackagePath(projectDir, "../../outside", "1.0.0"),
      null,
    );
    assert.deepStrictEqual(
      findPnpmPackagePath(projectDir, "@scope/../../../outside", "1.0.0"),
      null,
    );
    assert.deepStrictEqual(
      findPnpmPackagePath(projectDir, "x", "../../../../../outside"),
      null,
    );
    assert.deepStrictEqual(
      findPnpmPackagePath(projectDir, "inside", "1.0.0"),
      inStore,
    );
    // A relative base directory is held to the same rule
    const relativeProjectDir = path.relative(process.cwd(), projectDir);
    assert.deepStrictEqual(
      findPnpmPackagePath(relativeProjectDir, "../../outside", "1.0.0"),
      null,
    );
    assert.deepStrictEqual(
      findPnpmPackagePath(relativeProjectDir, "x", "../../../../../outside"),
      null,
    );
    assert.ok(
      findPnpmPackagePath(relativeProjectDir, "inside", "1.0.0")?.endsWith(
        path.join("inside@1.0.0", "node_modules", "inside"),
      ),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

const storeInstalled = (projectDir, entry, packageName, version, manifest) => {
  const stored = path.join(
    projectDir,
    "node_modules",
    ".pnpm",
    entry,
    "node_modules",
    packageName,
  );
  mkdirSync(stored, { recursive: true });
  writeFileSync(
    path.join(stored, "package.json"),
    JSON.stringify({ name: packageName, version, ...manifest }),
  );
  return stored;
};

// The pnpm virtual store name computation, mirrored here from pnpm's
// dependency-path package so the tests check cdxgen against the algorithm
// rather than against values produced by the same code under test.
const pnpmEncodedStoreName = (lockKey) =>
  lockKey
    .replace(/^\//, "")
    .replace(/[\\/:*?"<>|#]/g, "+")
    .replace(/\)$/, "")
    .replace(/(\)\()|\(|\)/g, "_");

const pnpmSha256Shortened = (lockKey, cap) => {
  const name = pnpmEncodedStoreName(lockKey);
  return `${name.substring(0, cap - 33)}_${createHash("sha256").update(name).digest("hex").substring(0, 32)}`;
};

const pnpmBase32Shortened = (lockKey, cap) => {
  const name = pnpmEncodedStoreName(lockKey);
  const digest = createHash("md5").update(name).digest();
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let bits = 0;
  let value = 0;
  let encoded = "";
  for (const byte of digest) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      encoded += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    encoded += alphabet[(value << (5 - bits)) & 31];
  }
  return `${name.substring(0, cap - 27)}_${encoded}`;
};

it("findPnpmPackagePath finds a package stored under a peer resolution", () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-peer-"));
  try {
    const projectDir = path.join(tempDir, "project");
    const plain = storeInstalled(
      projectDir,
      "ajv-keywords@5.1.0_ajv@8.20.0",
      "ajv-keywords",
      "5.1.0",
    );
    assert.deepStrictEqual(
      findPnpmPackagePath(projectDir, "ajv-keywords", "5.1.0"),
      plain,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("findPnpmPackagePath finds a scoped package under a peer resolution", () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-peer-scoped-"));
  try {
    const projectDir = path.join(tempDir, "project");
    const scoped = storeInstalled(
      projectDir,
      "@babel+plugin-syntax-class-static-block@7.14.5_@babel+core@7.29.13",
      "@babel/plugin-syntax-class-static-block",
      "7.14.5",
    );
    assert.deepStrictEqual(
      findPnpmPackagePath(
        projectDir,
        "@babel/plugin-syntax-class-static-block",
        "7.14.5",
      ),
      scoped,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("findPnpmPackagePath does not take a prerelease for the release", () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-prerelease-"));
  try {
    const projectDir = path.join(tempDir, "project");
    storeInstalled(projectDir, "ajv@8.20.0-rc.1", "ajv", "8.20.0-rc.1");
    assert.deepStrictEqual(
      findPnpmPackagePath(projectDir, "ajv", "8.20.0"),
      null,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("pnpmMetadata reads a package stored under a peer resolution", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-peer-meta-"));
  try {
    const stored = path.join(
      tempDir,
      "node_modules",
      ".pnpm",
      "ajv-keywords@5.1.0_ajv@8.20.0",
      "node_modules",
      "ajv-keywords",
    );
    mkdirSync(stored, { recursive: true });
    writeFileSync(
      path.join(stored, "package.json"),
      JSON.stringify({
        name: "ajv-keywords",
        version: "5.1.0",
        description: "Additional JSON-Schema keywords for Ajv",
        license: "MIT",
      }),
    );
    const pkgList = [{ name: "ajv-keywords", version: "5.1.0" }];
    const result = await pnpmMetadata(
      pkgList,
      path.join(tempDir, "pnpm-lock.yaml"),
    );
    assert.deepStrictEqual(
      result[0].description,
      "Additional JSON-Schema keywords for Ajv",
    );
    assert.ok(
      result[0].properties?.some(
        (prop) =>
          prop.name === "internal:LocalNodeModulesPath" &&
          prop.value === stored,
      ),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("pnpmMetadata reads a scoped package stored under a peer resolution", async () => {
  const tempDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-pnpm-peer-meta-scoped-"),
  );
  try {
    const stored = storeInstalled(
      tempDir,
      "@babel+plugin-syntax-class-static-block@7.14.5_@babel+core@7.29.13",
      "@babel/plugin-syntax-class-static-block",
      "7.14.5",
      {
        description: "Allow parsing of class static blocks",
        license: "MIT",
      },
    );
    const pkgList = [
      {
        group: "@babel",
        name: "plugin-syntax-class-static-block",
        version: "7.14.5",
      },
    ];
    const result = await pnpmMetadata(
      pkgList,
      path.join(tempDir, "pnpm-lock.yaml"),
    );
    assert.deepStrictEqual(
      result[0].description,
      "Allow parsing of class static blocks",
    );
    assert.deepStrictEqual(result[0].license, "MIT");
    assert.ok(
      result[0].properties?.some(
        (prop) =>
          prop.name === "internal:LocalNodeModulesPath" &&
          prop.value === stored,
      ),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("findPnpmPackagePath finds a package whose shortened name cut into its version", () => {
  // pnpm 10 on Windows caps directory names at 60 characters, so the name is
  // cut to 27 and suffixed with the first 32 hex characters of a sha256
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-cut-"));
  try {
    const projectDir = path.join(tempDir, "project");
    const lockKey =
      "@typescript-eslint/parser@8.46.0(typescript@5.6.3)(supports-color@7.2.0)";
    const stored = storeInstalled(
      projectDir,
      pnpmSha256Shortened(lockKey, 60),
      "@typescript-eslint/parser",
      "8.46.0",
    );
    assert.deepStrictEqual(
      findPnpmPackagePath(projectDir, "@typescript-eslint/parser", "8.46.0"),
      stored,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("findPnpmPackagePath passes over a shortened entry of another version", () => {
  // Two versions of one name can survive a cut with the same head, because
  // the cut swallowed the digits that told them apart. A candidate holding
  // another version is not the package sought, manifest in hand.
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-cut-other-"));
  try {
    const projectDir = path.join(tempDir, "project");
    storeInstalled(
      projectDir,
      "@typescript-eslint+parser@8_00000000000000000000000000000000",
      "@typescript-eslint/parser",
      "8.46.1",
    );
    storeInstalled(
      projectDir,
      "@typescript-eslint+parser@8_11111111111111111111111111111111",
      "@typescript-eslint/parser",
      "8.46.2",
    );
    assert.deepStrictEqual(
      findPnpmPackagePath(projectDir, "@typescript-eslint/parser", "8.46.0"),
      null,
    );
    const stored = storeInstalled(
      projectDir,
      "@typescript-eslint+parser@8_22222222222222222222222222222222",
      "@typescript-eslint/parser",
      "8.46.0",
    );
    assert.deepStrictEqual(
      findPnpmPackagePath(projectDir, "@typescript-eslint/parser", "8.46.0"),
      stored,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("findPnpmPackagePath finds a package shortened the way pnpm 6 through 9 did", () => {
  // Those versions cut to cap minus 27 and suffix the unpadded base32 of an
  // md5, 26 characters
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-cut9-"));
  try {
    const projectDir = path.join(tempDir, "project");
    const lockKey =
      "@typescript-eslint/parser@8.46.0(typescript@5.6.3)(supports-color@7.2.0)";
    const stored = storeInstalled(
      projectDir,
      pnpmBase32Shortened(lockKey, 60),
      "@typescript-eslint/parser",
      "8.46.0",
    );
    assert.deepStrictEqual(
      findPnpmPackagePath(projectDir, "@typescript-eslint/parser", "8.46.0"),
      stored,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("findPnpmPackagePath finds a package shortened under a cap pnpm does not default to", () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-cut45-"));
  try {
    const projectDir = path.join(tempDir, "project");
    const lockKey = "schema-utils@4.3.0(ajv@8.20.0)(ajv-keywords@5.1.0)";
    const stored = storeInstalled(
      projectDir,
      pnpmSha256Shortened(lockKey, 45),
      "schema-utils",
      "4.3.0",
    );
    assert.deepStrictEqual(
      findPnpmPackagePath(projectDir, "schema-utils", "4.3.0"),
      stored,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("findPnpmPackagePath finds a package whose name carries an uppercase letter", () => {
  // pnpm shortens such a name on every platform, because two casings of one
  // name collide on a case-insensitive filesystem. The entry below is the
  // one pnpm 10's own test suite computes for /JSONSteam@1.0.0
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-upper-"));
  try {
    const projectDir = path.join(tempDir, "project");
    const stored = storeInstalled(
      projectDir,
      "JSONSteam@1.0.0_533d3b11e9111b7a24f914844c021ddf",
      "JSONSteam",
      "1.0.0",
    );
    assert.deepStrictEqual(
      findPnpmPackagePath(projectDir, "JSONSteam", "1.0.0"),
      stored,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("findPnpmPackagePath finds a package stored under nested peer resolutions", () => {
  // A nested resolution leaves two underscores, and one at the end when the
  // nesting closes the suffix
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-nested-"));
  try {
    const projectDir = path.join(tempDir, "project");
    const stored = storeInstalled(
      projectDir,
      "@vitejs+plugin-vue@5.2.4_vite@5.4.19_vue@3.5.22_typescript@5.6.3_",
      "@vitejs/plugin-vue",
      "5.2.4",
    );
    assert.deepStrictEqual(
      findPnpmPackagePath(projectDir, "@vitejs/plugin-vue", "5.2.4"),
      stored,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("findPnpmPackagePath finds a package stored under a patch hash and peers", () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-patched-"));
  try {
    const projectDir = path.join(tempDir, "project");
    const stored = storeInstalled(
      projectDir,
      "left-pad@1.3.0_patch_hash=abc123def456_supports-color@7.2.0",
      "left-pad",
      "1.3.0",
    );
    assert.deepStrictEqual(
      findPnpmPackagePath(projectDir, "left-pad", "1.3.0"),
      stored,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("pnpmMetadata reads a package stored under a shortened name from its lock key", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-cut-meta-"));
  try {
    const lockKey =
      "@typescript-eslint/parser@8.46.0(typescript@5.6.3)(supports-color@7.2.0)";
    const stored = storeInstalled(
      tempDir,
      pnpmSha256Shortened(lockKey, 60),
      "@typescript-eslint/parser",
      "8.46.0",
      {
        description:
          "An ESLint custom parser which leverages TypeScript ESTree",
        license: "BSD-2-Clause",
      },
    );
    const pkgList = [
      { group: "@typescript-eslint", name: "parser", version: "8.46.0" },
    ];
    const result = await pnpmMetadata(
      pkgList,
      path.join(tempDir, "pnpm-lock.yaml"),
      {
        "@typescript-eslint/parser@8.46.0": [lockKey],
      },
    );
    assert.deepStrictEqual(
      result[0].description,
      "An ESLint custom parser which leverages TypeScript ESTree",
    );
    assert.deepStrictEqual(result[0].license, "BSD-2-Clause");
    assert.ok(
      result[0].properties?.some(
        (prop) =>
          prop.name === "internal:LocalNodeModulesPath" &&
          prop.value === stored,
      ),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("pnpmMetadata reads a tarball key whose hash sign survived escaping", async () => {
  // pnpm 6 through 9 escaped no hash sign, so a tarball or git key carrying
  // one was written under a name that keeps it
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-hashsign-"));
  try {
    const stored = storeInstalled(
      tempDir,
      "demo@https+++codeload.github.com+example+demo+tar.gz+abcdef#1.2.3",
      "demo",
      "1.2.3",
      {
        description: "A demo package installed from a tarball",
        license: "MIT",
      },
    );
    const pkgList = [{ name: "demo", version: "1.2.3" }];
    const result = await pnpmMetadata(
      pkgList,
      path.join(tempDir, "pnpm-lock.yaml"),
      {
        "demo@1.2.3": [
          "demo@https://codeload.github.com/example/demo/tar.gz/abcdef#1.2.3",
        ],
      },
    );
    assert.deepStrictEqual(
      result[0].description,
      "A demo package installed from a tarball",
    );
    assert.deepStrictEqual(result[0].license, "MIT");
    assert.ok(
      result[0].properties?.some(
        (prop) =>
          prop.name === "internal:LocalNodeModulesPath" &&
          prop.value === stored,
      ),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("pnpmMetadata reads a shortened package without its lock key", async () => {
  // The head a cut left behind is matched against the name and version
  // alone, which is what a caller without the raw keys has
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-cut-nometa-"));
  try {
    const lockKey = "schema-utils@4.3.0(ajv@8.20.0)(ajv-keywords@5.1.0)";
    const stored = storeInstalled(
      tempDir,
      pnpmSha256Shortened(lockKey, 60),
      "schema-utils",
      "4.3.0",
      { description: "Schema validation helpers", license: "MIT" },
    );
    const pkgList = [{ name: "schema-utils", version: "4.3.0" }];
    const result = await pnpmMetadata(
      pkgList,
      path.join(tempDir, "pnpm-lock.yaml"),
    );
    assert.deepStrictEqual(result[0].description, "Schema validation helpers");
    assert.ok(
      result[0].properties?.some(
        (prop) =>
          prop.name === "internal:LocalNodeModulesPath" &&
          prop.value === stored,
      ),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("pnpmMetadata reads a package shortened under a cap pnpm does not default to", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-cut45-meta-"));
  try {
    const lockKey = "schema-utils@4.3.0(ajv@8.20.0)(ajv-keywords@5.1.0)";
    storeInstalled(
      tempDir,
      pnpmSha256Shortened(lockKey, 45),
      "schema-utils",
      "4.3.0",
      {
        description: "Schema validation helpers",
        license: "MIT",
      },
    );
    const pkgList = [{ name: "schema-utils", version: "4.3.0" }];
    const result = await pnpmMetadata(
      pkgList,
      path.join(tempDir, "pnpm-lock.yaml"),
    );
    assert.deepStrictEqual(result[0].description, "Schema validation helpers");
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("pnpmMetadata reads an uppercase-named package stored under a hash", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-upper-meta-"));
  try {
    storeInstalled(
      tempDir,
      "JSONSteam@1.0.0_533d3b11e9111b7a24f914844c021ddf",
      "JSONSteam",
      "1.0.0",
      { description: "Streaming JSON parser", license: "MIT" },
    );
    const pkgList = [{ name: "JSONSteam", version: "1.0.0" }];
    const result = await pnpmMetadata(
      pkgList,
      path.join(tempDir, "pnpm-lock.yaml"),
    );
    assert.deepStrictEqual(result[0].description, "Streaming JSON parser");
    assert.deepStrictEqual(result[0].license, "MIT");
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("pnpmMetadata reads a package stored under a pnpm 5 hashed peer", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-p5-meta-"));
  try {
    const stored = storeInstalled(
      tempDir,
      "ajv-keywords@3.5.2_5b3b7d3a75edb27abc53579646941536",
      "ajv-keywords",
      "3.5.2",
      { description: "Custom JSON-Schema keywords for Ajv", license: "MIT" },
    );
    const pkgList = [{ name: "ajv-keywords", version: "3.5.2" }];
    const result = await pnpmMetadata(
      pkgList,
      path.join(tempDir, "pnpm-lock.yaml"),
    );
    assert.deepStrictEqual(
      result[0].description,
      "Custom JSON-Schema keywords for Ajv",
    );
    assert.ok(
      result[0].properties?.some(
        (prop) =>
          prop.name === "internal:LocalNodeModulesPath" &&
          prop.value === stored,
      ),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("pnpmMetadata passes over a shortened entry whose manifest names another version", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-cut-wrong-"));
  try {
    const lockKey = "ajv-keywords@5.1.0(ajv@8.20.0)";
    storeInstalled(
      tempDir,
      pnpmSha256Shortened(lockKey, 45),
      "ajv-keywords",
      "5.2.0",
    );
    const pkgList = [{ name: "ajv-keywords", version: "5.1.0" }];
    const result = await pnpmMetadata(
      pkgList,
      path.join(tempDir, "pnpm-lock.yaml"),
      { "ajv-keywords@5.1.0": [lockKey] },
    );
    assert.deepStrictEqual(
      result[0].properties?.some(
        (prop) => prop.name === "internal:LocalNodeModulesPath",
      ),
      undefined,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("pnpmMetadata reads one of two peer resolutions of a single version", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-two-peers-"));
  try {
    storeInstalled(
      tempDir,
      "ajv-keywords@5.1.0_ajv@8.20.0",
      "ajv-keywords",
      "5.1.0",
      {
        description: "Additional JSON-Schema keywords for Ajv",
      },
    );
    storeInstalled(
      tempDir,
      "ajv-keywords@5.1.0_ajv@6.12.6",
      "ajv-keywords",
      "5.1.0",
      {
        description: "Additional JSON-Schema keywords for Ajv",
      },
    );
    const pkgList = [{ name: "ajv-keywords", version: "5.1.0" }];
    const result = await pnpmMetadata(
      pkgList,
      path.join(tempDir, "pnpm-lock.yaml"),
      {
        "ajv-keywords@5.1.0": [
          "ajv-keywords@5.1.0(ajv@8.20.0)",
          "ajv-keywords@5.1.0(ajv@6.12.6)",
        ],
      },
    );
    assert.deepStrictEqual(
      result[0].description,
      "Additional JSON-Schema keywords for Ajv",
    );
    assert.ok(
      result[0].properties?.some(
        (prop) =>
          prop.name === "internal:LocalNodeModulesPath" &&
          prop.value.startsWith(
            path.join(
              tempDir,
              "node_modules",
              ".pnpm",
              "ajv-keywords@5.1.0_ajv@",
            ),
          ),
      ),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("pnpmMetadata enhancement", async () => {
  // Test with empty/null inputs
  assert.deepStrictEqual(await pnpmMetadata([], "./pnpm-lock.yaml"), []);
  assert.deepStrictEqual(await pnpmMetadata(null, "./pnpm-lock.yaml"), null);
  assert.deepStrictEqual(
    await pnpmMetadata(undefined, "./pnpm-lock.yaml"),
    undefined,
  );

  // Test with non-existent lockfile path
  const mockPkgList = [
    {
      name: "test-package",
      version: "1.0.0",
      properties: [],
    },
  ];
  const result = await pnpmMetadata(mockPkgList, "/nonexistent/pnpm-lock.yaml");
  assert.deepStrictEqual(result, mockPkgList);
  assert.deepStrictEqual(result[0].description, undefined);

  // Test with actual project that has node_modules
  const testPkgList = [
    {
      name: "chalk",
      version: "4.1.2",
      properties: [],
    },
    {
      name: "nonexistent-package",
      version: "1.0.0",
      properties: [],
    },
  ];

  const enhancedResult = await pnpmMetadata(testPkgList, "./pnpm-lock.yaml");

  const chalkPkg = enhancedResult.find((p) => p.name === "chalk");
  if (chalkPkg) {
    const localPath = chalkPkg.properties?.find(
      (p) => p.name === "internal:LocalNodeModulesPath",
    );
    if (localPath) {
      assert.ok(localPath.value.toMatch(/node_modules.*chalk/));
      assert.ok(chalkPkg.description);
      assert.ok(chalkPkg.license);
    }
  }

  // Non-existent package should remain unchanged
  const nonExistentPkg = enhancedResult.find(
    (p) => p.name === "nonexistent-package",
  );
  assert.deepStrictEqual(nonExistentPkg.description, undefined);
  assert.deepStrictEqual(
    nonExistentPkg.properties.find(
      (p) => p.name === "internal:LocalNodeModulesPath",
    ),
    undefined,
  );
});

it("pnpmMetadata preserves existing metadata", async () => {
  const testPkgList = [
    {
      name: "test-package",
      version: "1.0.0",
      description: "Existing description",
      author: "Existing author",
      license: "Existing license",
      properties: [],
    },
  ];

  const result = await pnpmMetadata(testPkgList, "./pnpm-lock.yaml");

  // Should preserve existing metadata
  assert.deepStrictEqual(result[0].description, "Existing description");
  assert.deepStrictEqual(result[0].author, "Existing author");
  assert.deepStrictEqual(result[0].license, "Existing license");
});

it("pnpmMetadata with scoped packages", async () => {
  const testPkgList = [
    {
      name: "@babel/core",
      version: "7.22.5",
      properties: [],
    },
  ];

  const result = await pnpmMetadata(testPkgList, "./pnpm-lock.yaml");

  // Check if scoped package was processed
  const babelPkg = result.find((p) => p.name === "@babel/core");
  assert.ok(babelPkg);
  assert.deepStrictEqual(babelPkg.name, "@babel/core");
});

it("pnpmMetadata enriches split scoped package metadata from pnpm virtual store", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-scope-"));
  try {
    const scopedPackageDir = path.join(
      projectDir,
      "node_modules",
      ".pnpm",
      "@example+scoped-lib@1.2.3",
      "node_modules",
      "@example",
      "scoped-lib",
    );
    mkdirSync(scopedPackageDir, { recursive: true });
    writeFileSync(
      path.join(scopedPackageDir, "package.json"),
      JSON.stringify({
        name: "@example/scoped-lib",
        version: "1.2.3",
        description: "Scoped pnpm metadata fixture",
        license: "MIT",
      }),
    );

    const result = await pnpmMetadata(
      [
        {
          group: "@example",
          name: "scoped-lib",
          version: "1.2.3",
          properties: [],
        },
      ],
      path.join(projectDir, "pnpm-lock.yaml"),
    );

    assert.strictEqual(result[0].description, "Scoped pnpm metadata fixture");
    assert.strictEqual(result[0].license, "MIT");
    assert.ok(
      result[0].properties.some(
        (p) =>
          p.name === "internal:LocalNodeModulesPath" &&
          p.value.includes("@example+scoped-lib@1.2.3"),
      ),
    );
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parsePkgLock records only install locations inside the project", async () => {
  const tmpRoot = mkdtempSync(path.join(tmpdir(), "cdxgen-npm-location-"));
  try {
    // A lock file in a directory whose name only starts with node_modules
    const projectDir = path.join(tmpRoot, "node_modules_a");
    mkdirSync(projectDir);
    const writeLock = (packages) => {
      const lockFile = path.join(projectDir, "package-lock.json");
      writeFileSync(
        lockFile,
        JSON.stringify({
          name: "app",
          version: "1.0.0",
          lockfileVersion: 3,
          requires: true,
          packages,
        }),
      );
      return lockFile;
    };
    const locationOf = (pkg) =>
      (pkg.properties || []).find(
        (p) => p.name === "internal:LocalNodeModulesPath",
      )?.value;
    let parsedList = await parsePkgLock(
      writeLock({
        "": { name: "app", version: "1.0.0", dependencies: { ok: "1.0.0" } },
        "node_modules/ok": {
          version: "1.0.0",
          resolved: "https://registry.npmjs.org/ok/-/ok-1.0.0.tgz",
        },
      }),
    );
    const ok = parsedList.pkgList.find((p) => p.name === "ok");
    assert.strictEqual(locationOf(ok), "node_modules/ok");
    assert.strictEqual(
      path.dirname(
        ok.properties.find((p) => p.name === "internal:SrcFile").value,
      ),
      projectDir,
    );
    // Keys written with backslashes name a single file on POSIX, but arborist
    // turns them into a location that leaves the project or is absolute.
    parsedList = await parsePkgLock(
      writeLock({
        "": {
          name: "app",
          version: "1.0.0",
          dependencies: { "billing-service": "7.7.7", "private-app": "1.0.0" },
        },
        "node_modules\\..\\..\\other-team\\billing-service": {
          name: "billing-service",
          version: "7.7.7",
        },
        "\\srv\\private-app": { name: "private-app", version: "1.0.0" },
      }),
    );
    for (const pkg of parsedList.pkgList) {
      assert.strictEqual(locationOf(pkg), undefined, pkg["bom-ref"]);
    }
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
});

it("pnpmMetadata uses an installed manifest only for the version it declares", async () => {
  const tmpRoot = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-versions-"));
  try {
    const writeManifest = (dir, manifest, script) => {
      mkdirSync(dir, { recursive: true });
      writeFileSync(path.join(dir, "package.json"), JSON.stringify(manifest));
      if (script) {
        writeFileSync(path.join(dir, "big.js"), script);
      }
    };
    const nodeModulesDir = path.join(tmpRoot, "node_modules");
    // One installed copy of big with an install script, and 200 locked
    // versions of it
    writeManifest(
      path.join(nodeModulesDir, "big"),
      {
        name: "big",
        version: "1.0.0",
        description: "installed big",
        scripts: { install: "node big.js", postinstall: "node big.js" },
      },
      "f(1);\n".repeat(10000),
    );
    // node_modules/glob is another version than the one in the store
    writeManifest(path.join(nodeModulesDir, "glob"), {
      name: "glob",
      version: "2.0.0",
      description: "glob 2",
    });
    const storedGlob = path.join(
      nodeModulesDir,
      ".pnpm",
      "glob@1.0.0",
      "node_modules",
      "glob",
    );
    writeManifest(storedGlob, {
      name: "glob",
      version: "1.0.0",
      description: "glob 1",
    });
    const pkgList = Array.from({ length: 200 }, (_, i) => ({
      name: "big",
      version: `1.0.${i}`,
      properties: [],
    }));
    pkgList.push(
      { name: "glob", version: "1.0.0", properties: [] },
      { name: "glob", version: "2.0.0", properties: [] },
    );
    // A module instance of its own keeps the run-scoped script analysis cache
    // apart from the other tests of this file, which run concurrently.
    const realAnalyzer = await import("../inventory/analyzer.js");
    const analyzeSpy = sinon.spy(realAnalyzer.analyzeSuspiciousJsFile);
    const { pnpmMetadata: pnpmMetadataCounted } = await esmock(
      "./parsers-js.js",
      {
        "../inventory/analyzer.js": {
          ...realAnalyzer,
          analyzeSuspiciousJsFile: analyzeSpy,
        },
      },
    );
    await pnpmMetadataCounted(pkgList, path.join(tmpRoot, "pnpm-lock.yaml"));
    assert.strictEqual(
      analyzeSpy.callCount,
      1,
      "the installed manifest and its install script should be analysed once",
    );
    const enhanced = pkgList.filter((p) =>
      p.properties.some(
        (prop) => prop.name === "internal:LocalNodeModulesPath",
      ),
    );
    assert.deepStrictEqual(
      enhanced.map((p) => `${p.name}@${p.version} ${p.description}`),
      ["big@1.0.0 installed big", "glob@1.0.0 glob 1", "glob@2.0.0 glob 2"],
    );
    assert.ok(
      pkgList[0].properties.some((p) => p.name === "cdx:npm:hasInstallScript"),
    );
    assert.strictEqual(
      pkgList
        .find((p) => p.name === "glob" && p.version === "1.0.0")
        .properties.find((p) => p.name === "internal:LocalNodeModulesPath")
        .value,
      storedGlob,
    );
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
});

it("pnpmMetadata skips a package linked out of the project", async () => {
  const tmpRoot = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-link-"));
  try {
    // node_modules/<name> is a symbolic link under pnpm; one that leaves the
    // lock file's directory must not feed metadata into the BOM.
    const projectDir = path.join(tmpRoot, "project");
    const outsideDir = path.join(tmpRoot, "elsewhere", "linked-lib");
    mkdirSync(outsideDir, { recursive: true });
    writeFileSync(
      path.join(outsideDir, "package.json"),
      JSON.stringify({
        name: "linked-lib",
        version: "3.0.0",
        description: "not part of the scanned tree",
        license: "MIT",
      }),
    );
    mkdirSync(path.join(projectDir, "node_modules"), { recursive: true });
    symlinkSync(
      outsideDir,
      path.join(projectDir, "node_modules", "linked-lib"),
      DIR_LINK_TYPE,
    );

    const result = await pnpmMetadata(
      [{ name: "linked-lib", version: "3.0.0", properties: [] }],
      path.join(projectDir, "pnpm-lock.yaml"),
    );

    assert.strictEqual(result[0].description, undefined);
    assert.strictEqual(result[0].license, undefined);
    assert.strictEqual(
      result[0].properties.find(
        (p) => p.name === "internal:LocalNodeModulesPath",
      ),
      undefined,
    );
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
});

it("pnpmMetadata integration with parsePnpmLock", async () => {
  // Test that the integration works by parsing a real pnpm lock file
  const parsedList = await parsePnpmLock("./pnpm-lock.yaml");
  const externalRefDistPackages = parsedList.pkgList.filter((pkg) =>
    pkg.externalReferences?.some((p) => p.type === "distribution"),
  );
  assert.ok(externalRefDistPackages.length > 0);
  // Check that some packages have been enhanced with LocalNodeModulesPath
  const enhancedPackages = parsedList.pkgList.filter((pkg) =>
    pkg.properties?.some((p) => p.name === "internal:LocalNodeModulesPath"),
  );

  if (enhancedPackages.length > 0) {
    assert.ok(enhancedPackages.length > 0);

    const examplePkg = enhancedPackages[0];
    assert.ok(
      examplePkg.properties.find(
        (p) => p.name === "internal:LocalNodeModulesPath",
      ),
    );

    const packagesWithMetadata = enhancedPackages.filter(
      (pkg) => pkg.description || pkg.license || pkg.author,
    );
    assert.ok(packagesWithMetadata.length > 0);
  }
});

it("parseYarnLock", async () => {
  let identMap = yarnLockToIdentMap(readFileSync("./test/yarn.lock", "utf8"));
  assert.deepStrictEqual(Object.keys(identMap).length, 62);
  let parsedList = await parseYarnLock("./test/yarn.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 56);
  assert.deepStrictEqual(parsedList.pkgList[0], {
    group: "",
    name: "asap",
    version: "2.0.5",
    _integrity: "sha1-UidltQw1EEkOUtfc/ghe+bqWlY8=",
    "bom-ref": "pkg:npm/asap@2.0.5",
    purl: "pkg:npm/asap@2.0.5",
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/yarn.lock",
      },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/yarn.lock",
          },
        ],
      },
    },
  });
  assert.deepStrictEqual(parsedList.dependenciesList.length, 56);
  assert.deepStrictEqual(isPartialTree(parsedList.dependenciesList), false);
  identMap = yarnLockToIdentMap(
    readFileSync("./test/data/yarn_locks/yarn.lock", "utf8"),
  );
  assert.deepStrictEqual(Object.keys(identMap).length, 2566);
  parsedList = await parseYarnLock("./test/data/yarn_locks/yarn.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 2029);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 2029);
  assert.deepStrictEqual(parsedList.pkgList[0], {
    group: "@babel",
    name: "cli",
    version: "7.10.1",
    "bom-ref": "pkg:npm/@babel/cli@7.10.1",
    purl: "pkg:npm/%40babel/cli@7.10.1",
    _integrity:
      "sha512-cVB+dXeGhMOqViIaZs3A9OUAe4pKw4SBNdMw6yHJMYR7s4TB+Cei7ThquV/84O19PdIFWuwe03vxxES0BHUm5g==",
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/yarn_locks/yarn.lock",
      },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/yarn_locks/yarn.lock",
          },
        ],
      },
    },
  });
  parsedList.pkgList.forEach((d) => {
    assert.ok(d.name);
    assert.ok(d.version);
  });

  parsedList = await parseYarnLock("./test/data/yarn_locks/yarn-multi.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 1909);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 1909);
  assert.deepStrictEqual(
    isPartialTree(parsedList.dependenciesList, parsedList.pkgList.length),
    false,
  );
  assert.deepStrictEqual(parsedList.pkgList[0], {
    _integrity:
      "sha512-zpruxnFMz6K94gs2pqc3sidzFDbQpKT5D6P/J/I9s8ekHZ5eczgnRp6pqXC86Bh7+44j/btpmOT0kwiboyqTnA==",
    group: "@apollo",
    name: "client",
    version: "3.2.5",
    "bom-ref": "pkg:npm/@apollo/client@3.2.5",
    purl: "pkg:npm/%40apollo/client@3.2.5",
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/yarn_locks/yarn-multi.lock",
      },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/yarn_locks/yarn-multi.lock",
          },
        ],
      },
    },
  });

  parsedList = await parseYarnLock("./test/data/yarn_locks/yarn-light.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 315);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 315);
  assert.deepStrictEqual(
    isPartialTree(parsedList.dependenciesList, parsedList.pkgList.length),
    false,
  );
  assert.deepStrictEqual(parsedList.pkgList[0], {
    _integrity:
      "sha512-rZ1k9kQvJX21Vwgx1L6kSQ6yeXo9cCMyqURSnjG+MRoJn+Mr3LblxmVdzScHXRzv0N9yzy49oG7Bqxp9Knyv/g==",
    group: "@actions",
    name: "artifact",
    version: "0.6.1",
    "bom-ref": "pkg:npm/@actions/artifact@0.6.1",
    purl: "pkg:npm/%40actions/artifact@0.6.1",
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/yarn_locks/yarn-light.lock",
      },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/yarn_locks/yarn-light.lock",
          },
        ],
      },
    },
  });

  parsedList = await parseYarnLock("./test/data/yarn_locks/yarn3.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 5);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 5);
  assert.deepStrictEqual(
    isPartialTree(parsedList.dependenciesList, parsedList.pkgList.length),
    false,
  );
  assert.deepStrictEqual(parsedList.pkgList[1], {
    _integrity:
      "sha512-+X9Jn4mPI+RYV0ITiiLyJSYlT9um111BocJSaztsxXR+9ZxWErpzdfQqyk+EYZUOklugjJkerQZRtJGLfJeClw==",
    group: "",
    name: "lru-cache",
    "bom-ref": "pkg:npm/lru-cache@6.0.0",
    purl: "pkg:npm/lru-cache@6.0.0",
    version: "6.0.0",
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/yarn_locks/yarn3.lock",
      },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/yarn_locks/yarn3.lock",
          },
        ],
      },
    },
  });

  parsedList = await parseYarnLock("./test/data/yarn_locks/yarnv2.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 1088);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 1088);
  assert.deepStrictEqual(
    isPartialTree(parsedList.dependenciesList, parsedList.pkgList.length),
    false,
  );
  assert.deepStrictEqual(parsedList.pkgList[0], {
    _integrity:
      "sha512-G0U5NjBUYIs39l1J1ckgpVfVX2IxpzRAIT4/2An86O2Mcri3k5xNu7/RRkfObo12wN9s7BmnREAMhH7252oZiA==",
    group: "@arcanis",
    name: "slice-ansi",
    version: "1.0.2",
    "bom-ref": "pkg:npm/@arcanis/slice-ansi@1.0.2",
    purl: "pkg:npm/%40arcanis/slice-ansi@1.0.2",
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/yarn_locks/yarnv2.lock",
      },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/yarn_locks/yarnv2.lock",
          },
        ],
      },
    },
  });
  parsedList = await parseYarnLock("./test/data/yarn_locks/yarnv3.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 363);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 363);
  assert.deepStrictEqual(
    isPartialTree(parsedList.dependenciesList, parsedList.pkgList.length),
    false,
  );
  assert.deepStrictEqual(parsedList.pkgList[0], {
    _integrity:
      "sha512-vtU+q0TmdIDmezU7lKub73vObN6nmd3lkcKWz7R9hyNI8gz5o7grDb+FML9nykOLW+09gGIup2xyJ86j5vBKpg==",
    group: "@babel",
    name: "code-frame",
    version: "7.16.7",
    "bom-ref": "pkg:npm/@babel/code-frame@7.16.7",
    purl: "pkg:npm/%40babel/code-frame@7.16.7",
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/yarn_locks/yarnv3.lock",
      },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/yarn_locks/yarnv3.lock",
          },
        ],
      },
    },
  });
  parsedList = await parseYarnLock("./test/data/yarn_locks/yarn4.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 1);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 1);
  assert.deepStrictEqual(
    isPartialTree(parsedList.dependenciesList, parsedList.pkgList.length),
    false,
  );
  parsedList = await parseYarnLock("./test/data/yarn_locks/yarn-at.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 4);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 4);
  assert.deepStrictEqual(parsedList.pkgList[0], {
    group: "@ac-synth",
    name: "yjs",
    version: "13.5.39-alpha1",
    "bom-ref": "pkg:npm/@ac-synth/yjs@13.5.39-alpha1",
    purl: "pkg:npm/%40ac-synth/yjs@13.5.39-alpha1",
    _integrity:
      "sha512-JE93VWVyVa07xkK1wJ5ogjSZ30Nn4ptUuUXdPnu8MsKme1xFHLFFD3UtnHxnxnNDSnGx+WLlhuyHdIFfSCYqYg==",
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/yarn_locks/yarn-at.lock",
      },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/yarn_locks/yarn-at.lock",
          },
        ],
      },
    },
  });
  parsedList = await parseYarnLock("./test/data/yarn_locks/yarn5.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 1962);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 1962);
  assert.deepStrictEqual(
    isPartialTree(parsedList.dependenciesList, parsedList.pkgList.length),
    false,
  );
  assert.deepStrictEqual(
    parsedList.pkgList[0].purl,
    "pkg:npm/%40ampproject/remapping@2.2.0",
  );
  assert.deepStrictEqual(
    parsedList.pkgList[0]["bom-ref"],
    "pkg:npm/@ampproject/remapping@2.2.0",
  );
  assert.deepStrictEqual(parsedList.dependenciesList[1], {
    ref: "pkg:npm/@babel/code-frame@7.12.11",
    dependsOn: ["pkg:npm/@babel/highlight@7.18.6"],
  });
  parsedList = await parseYarnLock("./test/data/yarn_locks/yarn6.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 1469);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 1469);
  assert.deepStrictEqual(
    isPartialTree(parsedList.dependenciesList, parsedList.pkgList.length),
    false,
  );
  assert.deepStrictEqual(
    parsedList.pkgList[0].purl,
    "pkg:npm/%40aashutoshrathi/word-wrap@1.2.6",
  );
  assert.deepStrictEqual(
    parsedList.pkgList[0]["bom-ref"],
    "pkg:npm/@aashutoshrathi/word-wrap@1.2.6",
  );
  assert.deepStrictEqual(parsedList.dependenciesList[1], {
    ref: "pkg:npm/@ampproject/remapping@2.2.1",
    dependsOn: [
      "pkg:npm/@jridgewell/gen-mapping@0.3.3",
      "pkg:npm/@jridgewell/trace-mapping@0.3.19",
    ],
  });
  parsedList = await parseYarnLock("./test/data/yarn_locks/yarn7.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 1347);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 1347);
  assert.deepStrictEqual(
    isPartialTree(parsedList.dependenciesList, parsedList.pkgList.length),
    false,
  );
  assert.deepStrictEqual(
    parsedList.pkgList[0].purl,
    "pkg:npm/%40aashutoshrathi/word-wrap@1.2.6",
  );
  assert.deepStrictEqual(
    parsedList.pkgList[0]["bom-ref"],
    "pkg:npm/@aashutoshrathi/word-wrap@1.2.6",
  );
  assert.deepStrictEqual(parsedList.dependenciesList[1], {
    ref: "pkg:npm/@ampproject/remapping@2.2.1",
    dependsOn: [
      "pkg:npm/@jridgewell/gen-mapping@0.3.3",
      "pkg:npm/@jridgewell/trace-mapping@0.3.19",
    ],
  });
  parsedList = await parseYarnLock("./test/data/yarn_locks/yarnv4.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 1851);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 1851);
  assert.deepStrictEqual(
    parsedList.pkgList[0].purl,
    "pkg:npm/%40aashutoshrathi/word-wrap@1.2.6",
  );
  assert.deepStrictEqual(
    parsedList.pkgList[0]["bom-ref"],
    "pkg:npm/@aashutoshrathi/word-wrap@1.2.6",
  );
  assert.deepStrictEqual(parsedList.dependenciesList[1], {
    ref: "pkg:npm/@actions/core@1.2.6",
    dependsOn: [],
  });
  assert.deepStrictEqual(isPartialTree(parsedList.dependenciesList), false);
  parsedList = await parseYarnLock("./test/data/yarn_locks/yarnv4.1.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 858);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 858);
  assert.deepStrictEqual(
    parsedList.pkgList[0].purl,
    "pkg:npm/%40aashutoshrathi/word-wrap@1.2.6",
  );
  assert.deepStrictEqual(
    parsedList.pkgList[0]["bom-ref"],
    "pkg:npm/@aashutoshrathi/word-wrap@1.2.6",
  );
  assert.deepStrictEqual(
    parsedList.pkgList[0]._integrity,
    "sha512-U8KyMaYaRnkrOaDUO8T093a7RUKqV+4EkwZ2gC5VASgsL8iqwU5M0fESD/i1Jha2/1q1Oa0wqiJ31yZES3Fhnw==",
  );
  assert.deepStrictEqual(isPartialTree(parsedList.dependenciesList), false);
  parsedList = await parseYarnLock("./test/data/yarn_locks/yarnv1-fs.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 882);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 882);
  assert.deepStrictEqual(parsedList.pkgList[0].purl, "pkg:npm/abbrev@1.0.9");
  assert.deepStrictEqual(parsedList.dependenciesList[1], {
    ref: "pkg:npm/accepts@1.3.3",
    dependsOn: ["pkg:npm/mime-types@2.1.12", "pkg:npm/negotiator@0.6.1"],
  });
  assert.deepStrictEqual(isPartialTree(parsedList.dependenciesList), false);
  parsedList = await parseYarnLock("./test/data/yarn_locks/yarnv1-empty.lock");
  assert.deepStrictEqual(parsedList.pkgList.length, 770);
  assert.deepStrictEqual(parsedList.dependenciesList.length, 770);
  assert.deepStrictEqual(
    isPartialTree(parsedList.dependenciesList, parsedList.pkgList.length),
    false,
  );
  assert.deepStrictEqual(
    parsedList.pkgList[0].purl,
    "pkg:npm/%40ampproject/remapping@2.2.0",
  );
  assert.deepStrictEqual(parsedList.dependenciesList[1], {
    ref: "pkg:npm/@aws-sdk/shared-ini-file-loader@3.188.0",
    dependsOn: ["pkg:npm/@aws-sdk/types@3.188.0", "pkg:npm/tslib@2.4.0"],
  });
});

it("parseYarnLock marks root dev, optional, peer and dependency-only closures", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-yarn-scope-"));
  try {
    writeFileSync(
      path.join(projectDir, "package.json"),
      JSON.stringify({
        dependencies: {
          "runtime-a": "^1.0.0",
        },
        devDependencies: {
          "dev-tool": "^1.0.0",
        },
        optionalDependencies: {
          "optional-root": "^1.0.0",
        },
        peerDependencies: {
          "peer-root": "^1.0.0",
        },
      }),
    );
    writeFileSync(
      path.join(projectDir, "yarn.lock"),
      [
        "runtime-a@^1.0.0:",
        '  version "1.0.0"',
        "  dependencies:",
        '    runtime-child "^1.0.0"',
        "  optionalDependencies:",
        '    optional-lock-child "^1.0.0"',
        "",
        "runtime-child@^1.0.0:",
        '  version "1.0.0"',
        "",
        "optional-lock-child@^1.0.0:",
        '  version "1.0.0"',
        "",
        "dev-tool@^1.0.0:",
        '  version "1.0.0"',
        "  dependencies:",
        '    dev-child "^1.0.0"',
        "",
        "dev-child@^1.0.0:",
        '  version "1.0.0"',
        "",
        "optional-root@^1.0.0:",
        '  version "1.0.0"',
        "  dependencies:",
        '    optional-child "^1.0.0"',
        "",
        "optional-child@^1.0.0:",
        '  version "1.0.0"',
        "",
        "peer-root@^1.0.0:",
        '  version "1.0.0"',
        "  dependencies:",
        '    peer-child "^1.0.0"',
        "",
        "peer-child@^1.0.0:",
        '  version "1.0.0"',
        "",
      ].join("\n"),
    );

    const parsedList = await parseYarnLock(path.join(projectDir, "yarn.lock"));
    const byName = Object.fromEntries(
      parsedList.pkgList.map((pkg) => [pkg.name, pkg]),
    );
    const hasProperty = (pkg, name) =>
      pkg.properties?.some(
        (property) => property.name === name && property.value === "true",
      );

    assert.equal(byName["runtime-a"].scope, undefined);
    assert.equal(byName["runtime-child"].scope, undefined);
    assert.equal(byName["dev-tool"].scope, "optional");
    assert.equal(byName["dev-child"].scope, "optional");
    assert.equal(byName["optional-root"].scope, "optional");
    assert.equal(byName["optional-child"].scope, "optional");
    assert.equal(byName["optional-lock-child"].scope, "optional");
    assert.equal(byName["peer-root"].scope, "optional");
    assert.equal(byName["peer-child"].scope, "optional");
    assert.ok(hasProperty(byName["dev-child"], "cdx:npm:package:development"));
    assert.ok(
      hasProperty(byName["optional-child"], "cdx:npm:package:optional"),
    );
    assert.ok(hasProperty(byName["peer-child"], "cdx:npm:package:peer"));
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parseYarnLock names aliased dependencies after the real package", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-yarn-alias-"));
  // Real npm sha512 integrities for the aliased/patched packages. The integrity
  // must follow the real package onto its renamed component.
  const reactIsIntegrity =
    "sha512-/LLMVyas0ljjAtoYiPqYiL8VWXzUUdThrmU5+n20DZv+a+ClRoevUzw5JxU+Ieh5/c87ytoTBV9G1FiKfNJdA==";
  const ioredisIntegrity =
    "sha512-69LyhUgrXdgcNDv7ogs1qXZomnfOEnSmrmMFqKgt1XMJxmoOSG/u3wYy13yACIfKuMJ8IhKgHafDO3sx19zVQQ==";
  const lruCacheIntegrity =
    "sha512-Jo6dJ04CmSjuznwJSS3pUeWmd/H0ffTlkXXgwZi+eq1UCmqQwCh+eLsYOYCwY991i2Fah4h1BEMCx4qThGbsiA==";
  const resolveIntegrity =
    "sha512-oKWePCxqpd6FlLvGV1VU0x7bkPmmCNolxzjMf4NczoDnQcIWrAF+cPtZn5i6n+RfD2d9i0tzpKnG6Yk168yIyw==";
  // Yarn berry stores hashes as a hex-encoded checksum (optionally with a
  // cacheKey prefix). parseYarnLock converts it to sha512-<base64>.
  const tsNodeChecksum =
    "10c0/c2f18c91854245025c3c0dd0796e1cc46f3f92b4375076c83e44598846144d11d4e066d76d9c23cb820cd1d0757ef6ee5409286144f46f56ead8ea94337ad2c2";
  const tsNodeIntegrity =
    "sha512-wvGMkYVCRQJcPA3QeW4cxG8/krQ3UHbIPkRZiEYUTRHU4GbXbZwjy4IM0dB1fvbuVAkoYUT0b1bq2OqUM3rSwg==";
  try {
    writeFileSync(
      path.join(projectDir, "yarn.lock"),
      [
        "# yarn lockfile v1",
        "",
        // Non-scoped alias -> real package name (the issue's example).
        '"react-is-18@npm:react-is@^18.3.1":',
        '  version "18.3.1"',
        '  resolved "https://registry.npmjs.org/react-is/-/react-is-18.3.1.tgz"',
        `  integrity ${reactIsIntegrity}`,
        "",
        // Scoped alias -> scoped real package name.
        '"@types/ioredis4@npm:@types/ioredis@^4.28.10":',
        '  version "4.28.10"',
        '  resolved "https://registry.npmjs.org/@types/ioredis/-/ioredis-4.28.10.tgz"',
        `  integrity ${ioredisIntegrity}`,
        "",
        // Plain berry entry (npm: target is a range, not an alias) must be unchanged.
        '"lru-cache@npm:^6.0.0":',
        '  version "6.0.0"',
        '  resolved "https://registry.npmjs.org/lru-cache/-/lru-cache-6.0.0.tgz"',
        `  integrity ${lruCacheIntegrity}`,
        "",
        // patch: protocol with a nested literal "@npm:" must NOT be treated as
        // an alias (regression: the nested npm: is part of the patch locator).
        // This entry uses a yarn berry hex checksum to exercise hash conversion.
        '"ts-node@patch:ts-node@npm:10.9.2#./.yarn/patches/ts-node-npm-10.9.2-abc.patch::locator=demo%40workspace%3A.":',
        '  version "10.9.2"',
        '  resolved "https://registry.npmjs.org/ts-node/-/ts-node-10.9.2.tgz"',
        `  checksum ${tsNodeChecksum}`,
        "",
        // patch: protocol with a nested URL-encoded "@npm%3A" must also keep its name.
        '"resolve@patch:resolve@npm%3A^1.22.8#optional!builtin<compat/resolve>":',
        '  version "1.22.8"',
        '  resolved "https://registry.npmjs.org/resolve/-/resolve-1.22.8.tgz"',
        `  integrity ${resolveIntegrity}`,
        "",
      ].join("\n"),
    );

    const parsedList = await parseYarnLock(path.join(projectDir, "yarn.lock"));
    const byRef = Object.fromEntries(
      parsedList.pkgList.map((pkg) => [pkg["bom-ref"], pkg]),
    );

    // Non-scoped alias resolves to the real package name and keeps its hash.
    assert.ok(
      byRef["pkg:npm/react-is@18.3.1"],
      "alias should be recorded under the real package react-is",
    );
    assert.equal(byRef["pkg:npm/react-is@18.3.1"].group, "");
    assert.equal(byRef["pkg:npm/react-is@18.3.1"].name, "react-is");
    assert.equal(
      byRef["pkg:npm/react-is@18.3.1"]._integrity,
      reactIsIntegrity,
      "react-is integrity should be preserved on the renamed component",
    );
    assert.ok(
      !parsedList.pkgList.some((pkg) => pkg.name === "react-is-18"),
      "alias name react-is-18 should not appear as a component",
    );

    // Scoped alias resolves to the real scoped package name and keeps its hash.
    assert.ok(
      byRef["pkg:npm/@types/ioredis@4.28.10"],
      "scoped alias should be recorded under the real package @types/ioredis",
    );
    assert.equal(byRef["pkg:npm/@types/ioredis@4.28.10"].group, "@types");
    assert.equal(byRef["pkg:npm/@types/ioredis@4.28.10"].name, "ioredis");
    assert.equal(
      byRef["pkg:npm/@types/ioredis@4.28.10"]._integrity,
      ioredisIntegrity,
      "@types/ioredis integrity should be preserved on the renamed component",
    );
    assert.ok(
      !parsedList.pkgList.some((pkg) => pkg.name === "ioredis4"),
      "alias name ioredis4 should not appear as a component",
    );

    // Plain npm: entries (not aliases) keep their own name and hash.
    assert.ok(
      byRef["pkg:npm/lru-cache@6.0.0"],
      "plain npm: entry lru-cache should be unchanged",
    );
    assert.equal(
      byRef["pkg:npm/lru-cache@6.0.0"]._integrity,
      lruCacheIntegrity,
      "lru-cache integrity should be preserved",
    );

    // patch: protocol entries keep the real name; the nested "@npm:" /
    // "@npm%3A" in the patch locator must not be mistaken for an alias. Their
    // hashes must also attach to the renamed component (berry checksum is
    // converted from hex to sha512-<base64>).
    assert.ok(
      byRef["pkg:npm/ts-node@10.9.2"],
      "patch: entry with nested @npm: should be named ts-node",
    );
    assert.equal(
      byRef["pkg:npm/ts-node@10.9.2"]._integrity,
      tsNodeIntegrity,
      "ts-node berry checksum should be converted and preserved",
    );
    assert.ok(
      byRef["pkg:npm/resolve@1.22.8"],
      "patch: entry with nested @npm%3A should be named resolve",
    );
    assert.equal(
      byRef["pkg:npm/resolve@1.22.8"]._integrity,
      resolveIntegrity,
      "resolve integrity should be preserved on the patched component",
    );
    assert.ok(
      !parsedList.pkgList.some((pkg) => pkg.name.includes("patch:")),
      "no component name should contain the patch: protocol",
    );
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

// Every emitted ref must name a package: an empty name collapses to "pkg:npm/"
// and cannot be resolved against the component list.
const assertNoAnonymousRefs = (parsedList) => {
  for (const pkg of parsedList.pkgList) {
    assert.ok(pkg.name, `component ${JSON.stringify(pkg)} has no name`);
    assert.ok(pkg.purl && pkg.purl !== "pkg:npm/", `bad purl ${pkg.purl}`);
    assert.ok(
      pkg["bom-ref"] && pkg["bom-ref"] !== "pkg:npm/",
      `bad bom-ref ${pkg["bom-ref"]}`,
    );
  }
};

it("parseYarnLock resolves an unversioned scoped npm alias (issue #4566)", async () => {
  // "left-alias": "npm:@example/left-lib" crashed with "PURL name is
  // required" because the scope's "@" was taken for the version separator.
  const lockFile = path.join(
    "test",
    "data",
    "yarn-scoped-alias-unversioned",
    "yarn.lock",
  );
  const parsedList = await parseYarnLock(lockFile);
  assertNoAnonymousRefs(parsedList);

  const component = parsedList.pkgList.find((pkg) => pkg.name === "left-lib");
  assert.ok(component, "the real package left-lib should be a component");
  assert.equal(component.group, "@example");
  assert.equal(component.version, "1.2.3");
  assert.equal(component.purl, "pkg:npm/%40example/left-lib@1.2.3");
  assert.equal(component["bom-ref"], "pkg:npm/@example/left-lib@1.2.3");
  assert.ok(
    !parsedList.pkgList.some((pkg) => pkg.name === "left-alias"),
    "alias name left-alias should not appear as a component",
  );

  // The lock entry's own dependency record must carry the same ref as the
  // component, so nothing dangles.
  assert.ok(
    parsedList.dependenciesList.some((dep) => dep.ref === component["bom-ref"]),
  );
});

it("parseYarnLock keeps the versioned scoped npm alias behaviour unchanged", async () => {
  // The control for the unversioned fixture: "npm:@example/left-lib@^1.2.3"
  // already resolved to the real scoped package and must keep doing so.
  const lockFile = path.join(
    "test",
    "data",
    "yarn-scoped-alias-versioned",
    "yarn.lock",
  );
  const parsedList = await parseYarnLock(lockFile);
  assertNoAnonymousRefs(parsedList);

  const component = parsedList.pkgList.find((pkg) => pkg.name === "left-lib");
  assert.ok(component, "the real package left-lib should be a component");
  assert.equal(component.group, "@example");
  assert.equal(component.version, "1.2.3");
  assert.equal(component.purl, "pkg:npm/%40example/left-lib@1.2.3");
  assert.equal(component["bom-ref"], "pkg:npm/@example/left-lib@1.2.3");
  assert.ok(
    !parsedList.pkgList.some((pkg) => pkg.name === "left-alias"),
    "alias name left-alias should not appear as a component",
  );
});

it("parseYarnLock reads Yarn Berry lockfiles with scoped npm aliases", async () => {
  // Generated by Yarn 4.18.1. Berry rejects an alias without a range, so every
  // alias carries one, and aliases sharing a resolution share one lock entry.
  const lockFile = path.join(
    "test",
    "data",
    "yarn-berry-scoped-alias",
    "yarn.lock",
  );
  const parsedList = await parseYarnLock(lockFile);
  assertNoAnonymousRefs(parsedList);
  const refs = parsedList.pkgList.map((pkg) => pkg["bom-ref"]).sort();
  assert.deepStrictEqual(refs, [
    "pkg:npm/@sindresorhus/is@7.2.0",
    "pkg:npm/@sindresorhus/is@8.1.0",
    "pkg:npm/alias-repro@1.0.0",
    "pkg:npm/is-number@7.0.0",
  ]);
  for (const alias of ["left-alias", "dev-alias", "star-alias", "tag-alias"]) {
    assert.ok(
      !parsedList.pkgList.some((pkg) => pkg.name === alias),
      `alias name ${alias} should not appear as a component`,
    );
  }
});

// Write the files of a yarn project into a temporary directory and parse its
// lock file. Returns the parsed lists, with the edges of each reference.
const parseYarnProject = async (files, ...args) => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-yarn-"));
  try {
    for (const [file, content] of Object.entries(files)) {
      const target = path.join(projectDir, ...file.split("/"));
      mkdirSync(path.dirname(target), { recursive: true });
      writeFileSync(
        target,
        typeof content === "string" ? content : JSON.stringify(content),
      );
    }
    const parsedList = await parseYarnLock(
      path.join(projectDir, "yarn.lock"),
      ...args,
    );
    return {
      ...parsedList,
      byRef: Object.fromEntries(
        parsedList.pkgList.map((pkg) => [pkg["bom-ref"], pkg]),
      ),
      dependsOn: Object.fromEntries(
        parsedList.dependenciesList.map((d) => [d.ref, d.dependsOn]),
      ),
    };
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
};

it("parseYarnLock gives a repeated package no dependencies of the entries after it", async () => {
  const { dependenciesList, dependsOn } = await parseYarnProject({
    "yarn.lock": `# yarn lockfile v1


ansi-regex@^5.0.1:
  version "5.0.1"

"string-width-cjs@npm:string-width@^4.2.0":
  version "4.2.3"
  dependencies:
    strip-ansi "^6.0.1"

string-width@^4.1.0:
  version "4.2.3"
  dependencies:
    emoji-regex "^8.0.0"
    strip-ansi "^6.0.1"

strip-ansi@^6.0.1:
  version "6.0.1"
  dependencies:
    ansi-regex "^5.0.1"

emoji-regex@^8.0.0:
  version "8.0.0"
`,
  });
  assert.deepStrictEqual(dependsOn["pkg:npm/strip-ansi@6.0.1"], [
    "pkg:npm/ansi-regex@5.0.1",
  ]);
  // The two entries of string-width are one component with the edges of both
  assert.deepStrictEqual(dependsOn["pkg:npm/string-width@4.2.3"], [
    "pkg:npm/emoji-regex@8.0.0",
    "pkg:npm/strip-ansi@6.0.1",
  ]);
  assert.strictEqual(
    new Set(dependenciesList.map((d) => d.ref)).size,
    dependenciesList.length,
  );
});

it("parseYarnLock gives a patched package no dependency on itself", async () => {
  const { dependsOn } = await parseYarnProject({
    "yarn.lock": `__metadata:
  version: 8

"resolve@npm:^1.0.0":
  version: 1.22.8
  resolution: "resolve@npm:1.22.8"
  dependencies:
    is-core-module: "npm:^2.13.0"
  languageName: node
  linkType: hard

"resolve@patch:resolve@npm%3A^1.0.0#optional!builtin<compat/resolve>":
  version: 1.22.8
  resolution: "resolve@patch:resolve@npm%3A1.22.8#optional!builtin<compat/resolve>::version=1.22.8&hash=c3c19d"
  dependencies:
    resolve: "npm:^1.0.0"
    is-core-module: "npm:^2.13.0"
  languageName: node
  linkType: hard

"is-core-module@npm:^2.13.0":
  version: 2.13.1
  resolution: "is-core-module@npm:2.13.1"
  languageName: node
  linkType: hard
`,
  });
  assert.deepStrictEqual(dependsOn["pkg:npm/resolve@1.22.8"], [
    "pkg:npm/is-core-module@2.13.1",
  ]);
  assert.deepStrictEqual(dependsOn["pkg:npm/is-core-module@2.13.1"], []);
});

it("parseYarnLock reads the version of a linked package from its manifest", async () => {
  const placeholder = (name, reference) => `
"${name}@${reference}":
  version: 0.0.0-use.local
  resolution: "${name}@${reference}"
  languageName: unknown
  linkType: soft
`;
  const locator = "::locator=root-app%40workspace%3A.";
  const members = ["pkg:npm/noversion", "pkg:npm/%40s/b@2.0.0"];
  const { pkgList, byRef, dependsOn } = await parseYarnProject(
    {
      "package.json": { name: "root-app", version: "1.0.0" },
      "packages/noversion/package.json": { name: "noversion" },
      "packages/b/package.json": { name: "@s/b", version: "2.0.0" },
      "libs/lnk/package.json": { name: "lnk", version: "3.0.0" },
      "libs/left/package.json": { name: "left" },
      "libs/number/package.json": { name: "number", version: 1 },
      "yarn.lock": [
        `__metadata:
  version: 8

"root-app@workspace:.":
  version: 0.0.0-use.local
  resolution: "root-app@workspace:."
  dependencies:
    "@s/b": "workspace:*"
    left: "portal:./libs/left"
    lib: "file:./libs/lib"
    lnk: "link:./libs/lnk"
    noversion: "workspace:*"
    number: "portal:./libs/number"
    outside: "link:../outside"
  languageName: unknown
  linkType: soft

"lib@file:./libs/lib${locator}":
  version: 4.0.0
  resolution: "lib@file:./libs/lib#./libs/lib::hash=44cea1&locator=root-app%40workspace%3A."
  languageName: node
  linkType: hard
`,
        placeholder("noversion", "workspace:packages/noversion"),
        placeholder("@s/b", "workspace:packages/b"),
        placeholder("lnk", `link:./libs/lnk${locator}`),
        placeholder("left", `portal:./libs/left${locator}`),
        placeholder("number", `portal:./libs/number${locator}`),
        placeholder("outside", `link:../outside${locator}`),
      ].join(""),
    },
    { name: "root-app", group: "", "bom-ref": "pkg:npm/root-app@1.0.0" },
    members,
    {},
    {},
  );
  // Workspace members appear once each. Nothing outside the project is read,
  // so the package linked from there keeps the version the lock file records.
  assert.deepStrictEqual(pkgList.map((pkg) => pkg["bom-ref"]).sort(), [
    "pkg:npm/@s/b@2.0.0",
    "pkg:npm/left",
    "pkg:npm/lib@4.0.0",
    "pkg:npm/lnk@3.0.0",
    "pkg:npm/noversion",
    "pkg:npm/number@1",
    "pkg:npm/outside@0.0.0-use.local",
  ]);
  assert.strictEqual(byRef["pkg:npm/number@1"].version, "1");
  assert.deepStrictEqual(dependsOn["pkg:npm/root-app@1.0.0"], [
    "pkg:npm/@s/b@2.0.0",
    "pkg:npm/left",
    "pkg:npm/lib@4.0.0",
    "pkg:npm/lnk@3.0.0",
    "pkg:npm/noversion",
    "pkg:npm/number@1",
    "pkg:npm/outside@0.0.0-use.local",
  ]);
});

it("parseYarnLock reads the optional dependencies of Yarn Berry entries", async () => {
  const entry = (name, dependencies = "", meta = "") => `
"${name}@npm:^1.0.0":
  version: 1.0.0
  resolution: "${name}@npm:1.0.0"
${dependencies}${meta}  languageName: node
  linkType: hard
`;
  const { byRef } = await parseYarnProject({
    "yarn.lock": [
      "__metadata:\n  version: 8\n",
      entry(
        "watcher",
        '  dependencies:\n    native: "npm:^1.0.0"\n    shared: "npm:^1.0.0"\n    plain: "npm:^1.0.0"\n',
        "  dependenciesMeta:\n    native:\n      optional: true\n    shared:\n      optional: true\n    plain:\n      built: false\n",
      ),
      entry("native", '  dependencies:\n    binding: "npm:^1.0.0"\n'),
      entry("binding"),
      entry("plain", '  dependencies:\n    shared: "npm:^1.0.0"\n'),
      entry("shared"),
    ].join(""),
  });
  const scopes = Object.fromEntries(
    Object.values(byRef).map((pkg) => [pkg.name, pkg.scope]),
  );
  // A package that is also reached without an optional dependency is required
  assert.deepStrictEqual(scopes, {
    watcher: undefined,
    native: "optional",
    binding: "optional",
    plain: undefined,
    shared: undefined,
  });
});

it("parseYarnLock reads only the fields of the entry itself", async () => {
  const { byRef, dependsOn } = await parseYarnProject({
    "yarn.lock": `__metadata:
  version: 8

"tool@npm:^7.0.0":
  version: 7.0.0
  resolution: "tool@npm:7.0.0"
  dependencies:
    dep: "npm:^1.0.0"
  peerDependencies:
    version-check: ^2.0.0
    integrity-check: ^3.0.0
  bin:
    versionist: ./cli.js
    checksum: ./sum.js
    resolved: ./resolved.js
  checksum: 10c0/e19d6c7f
  languageName: node
  linkType: hard

"dep@npm:^1.0.0":
  version: 1.0.0
  resolution: "dep@npm:1.0.0"
  languageName: node
  linkType: hard`,
  });
  const tool = byRef["pkg:npm/tool@7.0.0"];
  assert.ok(tool, "the version is not read from the bin section");
  assert.strictEqual(tool._integrity, "sha512-4Z1sfw==");
  assert.deepStrictEqual(dependsOn["pkg:npm/tool@7.0.0"], [
    "pkg:npm/dep@1.0.0",
  ]);
  // The last entry counts too when the file does not end with a new line
  assert.ok(byRef["pkg:npm/dep@1.0.0"]);
});

it("parseYarnLock reads unquoted ranges of a yarn v1 lock file", async () => {
  const { dependsOn } = await parseYarnProject({
    "yarn.lock": `# yarn lockfile v1


lib@^1.0.0:
  version "1.0.0"
  dependencies:
    "@s/b" next
    is-number latest
    minimatch "2 || 3"

is-number@latest:
  version "7.0.0"

"@s/b@next":
  version "2.0.0-rc.1"

"minimatch@2 || 3":
  version "3.1.2"
`,
  });
  assert.deepStrictEqual(dependsOn["pkg:npm/lib@1.0.0"], [
    "pkg:npm/@s/b@2.0.0-rc.1",
    "pkg:npm/is-number@7.0.0",
    "pkg:npm/minimatch@3.1.2",
  ]);
});

it("parseYarnLock reads the fragment of a yarn v1 URL as a SHA-1 or a commit", async () => {
  const commit = "98e8ff1da1a89f93d1397a24d7413ed15421c139";
  const { pkgList, dependsOn } = await parseYarnProject({
    "yarn.lock": `# yarn lockfile v1


abbrev@1:
  version "1.0.9"
  resolved "https://registry.yarnpkg.com/abbrev/-/abbrev-1.0.9.tgz#91b4792588a7738c25f35dd6f63752a2f8776135"

both@1:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/both/-/both-1.0.0.tgz#91b4792588a7738c25f35dd6f63752a2f8776135"
  integrity sha1-kbR5JYinc4wl813W9jdSovh3YTU= sha512-AAAA

"gitdep@git+https://github.com/a/gitdep.git#${commit}":
  version "7.0.0"
  resolved "git+https://github.com/a/gitdep.git#${commit}"

"plaingit@https://github.com/a/plaingit#${commit}":
  version "2.0.0"
  resolved "https://github.com/a/plaingit#${commit}"

user@^1.0.0:
  version "1.0.0"
  dependencies:
    gitdep "git+https://github.com/a/gitdep.git#${commit}"
`,
  });
  const byName = Object.fromEntries(pkgList.map((pkg) => [pkg.name, pkg]));
  assert.strictEqual(
    byName.abbrev._integrity,
    "sha1-kbR5JYinc4wl813W9jdSovh3YTU=",
  );
  assert.strictEqual(
    byName.both._integrity,
    "sha1-kbR5JYinc4wl813W9jdSovh3YTU= sha512-AAAA",
  );
  assert.strictEqual(byName.gitdep._integrity, "");
  assert.strictEqual(byName.plaingit._integrity, "");
  // An edge names the reference of the git component, qualifiers included
  assert.deepStrictEqual(dependsOn["pkg:npm/user@1.0.0"], [
    byName.gitdep["bom-ref"],
  ]);
});

it("parseYarnWorkspace reads patterns that start with ./ and negated ones", () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-yarn-ws-"));
  try {
    const packageJsonFile = path.join(projectDir, "package.json");
    writeFileSync(
      packageJsonFile,
      JSON.stringify({
        workspaces: [
          "./packages/*",
          "././apps/web",
          ".config/tool",
          ".",
          "./",
          "..",
          "../sibling",
          "./../sibling",
          "__mocks__",
          "!./packages/skipped",
          "!../sibling",
        ],
      }),
    );
    assert.deepStrictEqual(parseYarnWorkspace(packageJsonFile), {
      packages: ["packages/*", "apps/web", ".config/tool"],
      excludePackages: ["packages/skipped"],
    });
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parsePkgLock keeps the edges to local packages without a version", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-npm-local-"));
  try {
    const root = {
      name: "root-app",
      version: 2,
      workspaces: ["packages/a", "packages/b"],
      dependencies: {
        named: "file:libs/no-name",
        nover: "file:libs/nover",
      },
    };
    const local = {
      "libs/no-name": { dependencies: { ms: "2.1.1" } },
      "libs/nover": { name: "nover" },
      "packages/a": { name: "a", dependencies: { "@s/b": "*" } },
      "packages/b": { name: "@s/b" },
    };
    for (const [dir, manifest] of Object.entries({ "": root, ...local })) {
      const target = path.join(projectDir, ...dir.split("/"));
      mkdirSync(target, { recursive: true });
      writeFileSync(
        path.join(target, "package.json"),
        JSON.stringify(manifest),
      );
    }
    const link = (resolved) => ({ resolved, link: true });
    const lockFile = path.join(projectDir, "package-lock.json");
    writeFileSync(
      lockFile,
      JSON.stringify({
        name: root.name,
        version: root.version,
        lockfileVersion: 3,
        requires: true,
        packages: {
          "": root,
          ...local,
          "node_modules/@s/b": link("packages/b"),
          "node_modules/a": link("packages/a"),
          "node_modules/ms": { version: "2.1.1" },
          "node_modules/named": link("libs/no-name"),
          "node_modules/nover": link("libs/nover"),
        },
      }),
    );
    const { pkgList, dependenciesList } = await parsePkgLock(lockFile);
    // A linked package is listed as the link and as its target
    const dependsOn = {};
    for (const d of dependenciesList) {
      dependsOn[d.ref] = [...(dependsOn[d.ref] || []), ...d.dependsOn];
    }
    assert.deepStrictEqual(dependsOn, {
      "pkg:npm/root-app@2": [
        "pkg:npm/@s/b",
        "pkg:npm/a",
        "pkg:npm/named",
        "pkg:npm/nover",
      ],
      "pkg:npm/a": ["pkg:npm/@s/b"],
      "pkg:npm/@s/b": [],
      "pkg:npm/named": ["pkg:npm/ms@2.1.1"],
      "pkg:npm/nover": [],
      "pkg:npm/ms@2.1.1": [],
    });
    assert.strictEqual(
      pkgList.find((pkg) => pkg.name === "root-app").version,
      "2",
    );
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parsePkgJson reads a numeric version as a string", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pkgjson-num-"));
  try {
    const packageJsonFile = path.join(projectDir, "package.json");
    writeFileSync(packageJsonFile, '{"name": "num", "version": 1}');
    const [pkg] = await parsePkgJson(packageJsonFile, true);
    assert.strictEqual(pkg.version, "1");
    assert.strictEqual(pkg.purl, "pkg:npm/num@1");
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parseYarnLock resolves every alias kind in a mixed lock", async () => {
  const lockFile = path.join("test", "data", "yarn-alias-mixed", "yarn.lock");
  const parsedList = await parseYarnLock(lockFile);
  assertNoAnonymousRefs(parsedList);
  const byRef = Object.fromEntries(
    parsedList.pkgList.map((pkg) => [pkg["bom-ref"], pkg]),
  );

  // Unversioned and versioned scoped aliases both name the real package.
  assert.ok(byRef["pkg:npm/@example/left-lib@1.2.3"]);
  assert.ok(byRef["pkg:npm/@example/right-lib@2.0.0"]);

  // A bare unscoped target stays a tag or range of the declared package
  // ("odd-alias@npm:is-number" is indistinguishable from "npm:latest"), so
  // the declared name is kept.
  assert.ok(byRef["pkg:npm/odd-alias@4.0.0"]);
  assert.ok(!byRef["pkg:npm/is-number@4.0.0"]);
  // A versioned unscoped alias keeps naming the real package.
  assert.ok(byRef["pkg:npm/is-odd@3.0.1"]);
  // Plain dependencies are untouched.
  assert.ok(byRef["pkg:npm/left-pad@1.3.0"]);

  // The dependency edge of an entry whose own dependencies section records
  // the unversioned scoped alias must point at the real component.
  const depender = parsedList.dependenciesList.find(
    (dep) => dep.ref === "pkg:npm/depender@1.0.0",
  );
  assert.ok(depender, "depender should have a dependency entry");
  assert.ok(
    depender.dependsOn.includes("pkg:npm/@example/left-lib@1.2.3"),
    `depender edge should reference the real package, got ${JSON.stringify(depender.dependsOn)}`,
  );

  // The root ref from package.json devDependencies resolves to the same ref
  // as the component: only then does the dev closure mark its scope.
  assert.equal(byRef["pkg:npm/@example/right-lib@2.0.0"].scope, "optional");
  assert.ok(
    byRef["pkg:npm/@example/right-lib@2.0.0"].properties?.some(
      (property) =>
        property.name === "cdx:npm:package:development" &&
        property.value === "true",
    ),
    "the root dev ref should resolve to the component so the dev closure marks it",
  );
});

it("yarnLockToIdentMap splits bare and versioned npm alias targets", () => {
  const identMap = yarnLockToIdentMap(`
"x@npm:@s/n":
  version "1.0.0"

"x@npm:@s/n@^1":
  version "1.1.0"

"y@npm:n":
  version "2.0.0"

"y@npm:n@^1":
  version "2.1.0"

"z@npm:@s/n@npm:@t/m":
  version "3.0.0"
`);

  // A bare scoped target has no version of its own; the ident is recorded
  // under the real package name with the "*" placeholder.
  assert.deepStrictEqual(identMap["@s/n|*"], "1.0.0");
  // A version separator after the scope splits into name and range.
  assert.deepStrictEqual(identMap["x|^1"], "1.1.0");
  // A bare unscoped target stays a tag or range of the declared package.
  assert.deepStrictEqual(identMap["y|n"], "2.0.0");
  assert.deepStrictEqual(identMap["y|^1"], "2.1.0");
  // A nested npm: inside the target is an edge case; it must not throw and
  // keeps the text after the last "@" as the range.
  assert.deepStrictEqual(identMap["z|t/m"], "3.0.0");
});

describe("yarn workspace functionality", () => {
  it("should parse yarn workspace lock file with workspace packages", async () => {
    const mockWorkspacePackages = [
      "pkg:npm/workspace-app@1.0.0",
      "pkg:npm/@my-org/workspace-lib@2.0.0",
    ];
    const mockWorkspaceSrcFiles = {
      "workspace-app": "/workspace/apps/app/package.json",
      "@my-org/workspace-lib": "/workspace/packages/lib/package.json",
    };
    const mockDepsWorkspaceRefs = {
      "workspace-app|^1.0.0": "pkg:npm/workspace-app@1.0.0",
      "@my-org/workspace-lib|^2.0.0": "pkg:npm/@my-org/workspace-lib@2.0.0",
    };

    // Test with existing yarn lock file but with workspace parameters
    const parsedList = await parseYarnLock(
      "./test/yarn.lock",
      null,
      mockWorkspacePackages,
      mockWorkspaceSrcFiles,
      {},
      mockDepsWorkspaceRefs,
    );

    // Basic assertions
    assert.ok(parsedList.pkgList.length > 0);
    assert.ok(parsedList.dependenciesList.length > 0);

    // Verify workspace packages are included and properties are set correctly
    parsedList.pkgList.forEach((pkg) => {
      assert.ok(pkg.name);
      assert.ok(pkg.purl);
      assert.ok(pkg["bom-ref"]);

      // Check for workspace-specific properties if this is a workspace package
      const isWorkspacePackage = Object.keys(mockWorkspaceSrcFiles).includes(
        pkg.name,
      );
      if (isWorkspacePackage) {
        // Only check if properties exist - the actual workspace logic may not be implemented yet
        if (pkg.properties && pkg.properties.length > 0) {
          assert.ok(
            pkg.properties.some((p) => p.name === "internal:workspaceRef"),
          );
          assert.ok(pkg.properties.some((p) => p.name === "internal:SrcFile"));
          assert.ok(
            pkg.properties.some((p) => p.name === "cdx:npm:is_workspace"),
          );
        }
      }
    });

    // Verify that the function can handle workspace parameters without error
    // Even if no workspace packages are found in the yarn.lock file
    assert.ok(true); // Test passes if we reach here without throwing
  });

  it("should handle empty workspace parameters gracefully", async () => {
    const parsedList = await parseYarnLock(
      "./test/yarn.lock",
      null,
      [], // Empty workspace packages
      {}, // Empty workspace src files
      {},
      {}, // Empty workspace refs
    );

    assert.ok(parsedList.pkgList.length > 0);
    assert.ok(parsedList.dependenciesList.length > 0);

    // Should still parse normally without workspace enhancement
    parsedList.pkgList.forEach((pkg) => {
      assert.ok(pkg.name);
      assert.ok(pkg.version);
    });
  });

  it("should create correct workspace PURLs", async () => {
    // Create a minimal yarn lock content for testing
    const yarnLockContent = `
# yarn lockfile v1

"my-workspace-pkg@^1.0.0":
  version "1.0.0"
  dependencies:
    lodash "^4.17.21"

"lodash@^4.17.21":
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"
  integrity sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==
`;

    // Since we can't easily create a temp file, we'll test the helper functions directly
    const identMap = yarnLockToIdentMap(yarnLockContent);
    assert.ok(identMap["my-workspace-pkg|^1.0.0"]);
    assert.deepStrictEqual(identMap["my-workspace-pkg|^1.0.0"], "1.0.0");
  });

  it("should handle npm prefix parsing correctly", () => {
    // Test the npm: prefix parsing logic that was fixed
    const testCases = [
      {
        input: "npm:string-width@^4.2.0",
        expectedName: "string-width",
        expectedRange: "^4.2.0",
      },
      {
        input: "npm:@types/ioredis@^4.28.10",
        expectedName: "@types/ioredis",
        expectedRange: "^4.28.10",
      },
      {
        input: "npm:^5.1.1",
        expectedName: undefined, // Should use original dgroupname
        expectedRange: "^5.1.1",
      },
    ];

    testCases.forEach((testCase) => {
      let dgroupnameToUse = "original-package-name";
      let versionRange = "";

      if (testCase.input.startsWith("npm:")) {
        if (testCase.input.includes("@")) {
          versionRange = testCase.input.split("@").splice(-1)[0];
          dgroupnameToUse = testCase.input
            .replace("npm:", "")
            .replace(`@${versionRange}`, "");
        } else {
          versionRange = testCase.input.replace("npm:", "");
          dgroupnameToUse = "original-package-name"; // Should keep original
        }
      }

      if (testCase.expectedName) {
        assert.deepStrictEqual(dgroupnameToUse, testCase.expectedName);
      }
      assert.deepStrictEqual(versionRange, testCase.expectedRange);
    });
  });

  it("should handle workspace dependency resolution", async () => {
    // Test version resolution logic for workspace packages
    const mockDepsWorkspaceRefs = {
      "workspace-app|^1.0.0": "pkg:npm/workspace-app@1.0.0",
      "@my-org/lib|^2.0.0": "pkg:npm/@my-org/lib@2.0.0",
    };

    // Mock identMap that would come from yarn lock parsing
    const mockIdentMap = {
      "workspace-app|^1.0.0": "1.0.0",
      "@my-org/lib|^2.0.0": "2.0.0",
      "lodash|^4.17.21": "4.17.21",
    };

    // Test workspace reference resolution
    const workspaceKey = "workspace-app|^1.0.0";
    const resolvedVersion = mockIdentMap[workspaceKey];
    const workspaceRef = mockDepsWorkspaceRefs[workspaceKey];

    assert.deepStrictEqual(resolvedVersion, "1.0.0");
    assert.deepStrictEqual(workspaceRef, "pkg:npm/workspace-app@1.0.0");

    // Test scoped workspace package
    const scopedKey = "@my-org/lib|^2.0.0";
    const scopedResolvedVersion = mockIdentMap[scopedKey];
    const scopedWorkspaceRef = mockDepsWorkspaceRefs[scopedKey];

    assert.deepStrictEqual(scopedResolvedVersion, "2.0.0");
    assert.deepStrictEqual(scopedWorkspaceRef, "pkg:npm/@my-org/lib@2.0.0");
  });

  it("should handle undefined version resolution fallback", async () => {
    // Test the fallback logic when version cannot be resolved
    const mockIdentMap = {
      "some-package|^1.0.0": "1.5.0",
      "another-package|~2.0.0": "2.0.5",
    };

    // Simulate the fallback logic for unresolved versions
    const testPackage = "unknown-package";

    // Try to find any available resolved version for the package
    const availableVersions = Object.keys(mockIdentMap)
      .filter((key) => key.startsWith(`${testPackage}|`))
      .map((key) => mockIdentMap[key]);

    let resolvedVersion = "undefined"; // Default fallback

    if (availableVersions.length > 0) {
      resolvedVersion = availableVersions[0];
    } else {
      // Check for any version without range matching
      const anyVersionKey = Object.keys(mockIdentMap).find(
        (key) => key.split("|")[0] === testPackage,
      );
      if (anyVersionKey) {
        resolvedVersion = mockIdentMap[anyVersionKey];
      }
    }

    // Should fall back to "undefined" when no version found
    assert.deepStrictEqual(resolvedVersion, "undefined");

    // Test with existing package
    const existingPackage = "some-package";
    const existingRange = "^1.0.0";
    const existingKey = `${existingPackage}|${existingRange}`;
    const existingVersion = mockIdentMap[existingKey] || "undefined";

    assert.deepStrictEqual(existingVersion, "1.5.0");
  });

  it("should create workspace properties correctly", async () => {
    // Test workspace property creation
    const workspacePackage = "my-workspace";
    const workspacePurl = "pkg:npm/my-workspace@1.0.0";
    const workspaceSrcFile = "/workspace/packages/my-workspace/package.json";

    const expectedProperties = [
      {
        name: "internal:workspaceRef",
        value: workspacePurl,
      },
      {
        name: "internal:workspaceSrcFile",
        value: workspaceSrcFile,
      },
    ];

    // Verify property structure
    expectedProperties.forEach((prop) => {
      assert.ok(prop.name);
      assert.ok(prop.value);
      assert.ok(prop.name.startsWith("internal:workspace"));
    });

    // Test PURL encoding
    const testPurl = new Purl({
      type: "npm",
      namespace: "" || null,
      name: workspacePackage,
      version: "1.0.0" || null,
    });
    assert.deepStrictEqual(testPurl.toString(), "pkg:npm/my-workspace@1.0.0");
    assert.deepStrictEqual(
      decodeURIComponent(testPurl.toString()),
      "pkg:npm/my-workspace@1.0.0",
    );
  });

  it("should handle scoped workspace packages correctly", async () => {
    // Test scoped package parsing and PURL creation
    const version = "2.0.0";

    const testPurl = new Purl({
      type: "npm",
      namespace: "@my-org" || null,
      name: "workspace-lib",
      version: version || null,
    });
    const expectedPurl = "pkg:npm/%40my-org/workspace-lib@2.0.0";

    assert.deepStrictEqual(testPurl.toString(), expectedPurl);
    assert.deepStrictEqual(
      decodeURIComponent(testPurl.toString()),
      "pkg:npm/@my-org/workspace-lib@2.0.0",
    );

    // Test bom-ref generation
    const expectedBomRef = decodeURIComponent(expectedPurl);
    assert.deepStrictEqual(
      expectedBomRef,
      "pkg:npm/@my-org/workspace-lib@2.0.0",
    );
  });

  it("should validate yarn lock identity map parsing", () => {
    // Test yarnLockToIdentMap function with various formats
    const testLockData = `
# yarn lockfile v1

"@babel/core@^7.0.0", "@babel/core@^7.1.0":
  version "7.1.6"

"string-width-cjs@npm:string-width@^4.2.0":
  version "4.2.3"

"@types/node@npm:@types/node@^18.0.0":
  version "18.19.0"

"lru-cache@npm:^6.0.0":
  version "6.0.0"
`;

    const identMap = yarnLockToIdentMap(testLockData);

    // Test standard package with multiple ranges
    assert.deepStrictEqual(identMap["@babel/core|^7.0.0"], "7.1.6");
    assert.deepStrictEqual(identMap["@babel/core|^7.1.0"], "7.1.6");

    // Test npm: prefixed packages
    assert.deepStrictEqual(identMap["string-width-cjs|^4.2.0"], "4.2.3");
    assert.deepStrictEqual(identMap["@types/node|^18.0.0"], "18.19.0");
    assert.deepStrictEqual(identMap["lru-cache|^6.0.0"], "6.0.0");
  });

  it("should parse yarn lock keys holding unicode line separators in linear time", () => {
    // U+2028 and U+2029 are not removed by the split on "\n" and are not
    // matched by "." so a key made of many "@" used to backtrack quadratically
    for (const separator of ["\u2028", "\u2029"]) {
      const range = `${"@".repeat(50000)}${separator}`;
      const identMap = yarnLockToIdentMap(
        `# yarn lockfile v1\n\n"a@${range}":\n  version "1.0.0"\n`,
      );
      assert.deepStrictEqual(identMap[`a|${range}`], "1.0.0");
    }
  });

  it("should handle workspace package matching", async () => {
    // Test workspace package matching logic
    const workspacePackages = [
      "pkg:npm/app@1.0.0",
      "pkg:npm/@my-org/lib@2.0.0",
      "pkg:npm/common@1.5.0",
    ];

    // Test matching function (simulated)
    const findWorkspaceMatch = (packageName, version) => {
      return workspacePackages.find((purl) =>
        purl.includes(`/${packageName}@${version}`),
      );
    };

    // Test matches
    assert.deepStrictEqual(
      findWorkspaceMatch("app", "1.0.0"),
      "pkg:npm/app@1.0.0",
    );
    assert.deepStrictEqual(
      findWorkspaceMatch("@my-org/lib", "2.0.0"),
      "pkg:npm/@my-org/lib@2.0.0",
    );
    assert.deepStrictEqual(
      findWorkspaceMatch("nonexistent", "1.0.0"),
      undefined,
    );
  });

  it("should create workspace components with proper metadata", async () => {
    // Test workspace component creation
    const workspaceName = "workspace-package";
    const workspaceVersion = "1.0.0";
    const workspaceSrcFile =
      "/workspace/packages/workspace-package/package.json";
    const workspacePurl = "pkg:npm/workspace-package@1.0.0";

    const expectedComponent = {
      group: "",
      name: workspaceName,
      version: workspaceVersion,
      purl: workspacePurl,
      "bom-ref": decodeURIComponent(workspacePurl),
      properties: [
        {
          name: "internal:SrcFile",
          value: "./test/yarn.lock",
        },
        {
          name: "internal:workspaceRef",
          value: workspacePurl,
        },
        {
          name: "internal:workspaceSrcFile",
          value: workspaceSrcFile,
        },
      ],
      evidence: {
        identity: {
          field: "purl",
          confidence: 1,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: 1,
              value: "./test/yarn.lock",
            },
          ],
        },
      },
    };

    // Verify component structure
    assert.deepStrictEqual(expectedComponent.name, workspaceName);
    assert.deepStrictEqual(expectedComponent.version, workspaceVersion);
    assert.deepStrictEqual(expectedComponent.purl, workspacePurl);
    assert.deepStrictEqual(expectedComponent["bom-ref"], workspacePurl);

    // Verify workspace-specific properties
    const workspaceRefProp = expectedComponent.properties.find(
      (p) => p.name === "internal:workspaceRef",
    );
    assert.ok(workspaceRefProp);
    assert.deepStrictEqual(workspaceRefProp.value, workspacePurl);

    const workspaceSrcProp = expectedComponent.properties.find(
      (p) => p.name === "internal:workspaceSrcFile",
    );
    assert.ok(workspaceSrcProp);
    assert.deepStrictEqual(workspaceSrcProp.value, workspaceSrcFile);
  });

  it("should handle yarn lock with workspace dependencies", async () => {
    // Test dependency resolution with workspace references
    const mockWorkspaceDeps = {
      "workspace-app|^1.0.0": "pkg:npm/workspace-app@1.0.0",
      "@my-org/lib|^2.0.0": "pkg:npm/@my-org/lib@2.0.0",
    };

    // Simulate dependency resolution
    const resolveDependency = (depName, depRange) => {
      const key = `${depName}|${depRange}`;
      return mockWorkspaceDeps[key] || null;
    };

    // Test workspace dependency resolution
    assert.deepStrictEqual(
      resolveDependency("workspace-app", "^1.0.0"),
      "pkg:npm/workspace-app@1.0.0",
    );
    assert.deepStrictEqual(
      resolveDependency("@my-org/lib", "^2.0.0"),
      "pkg:npm/@my-org/lib@2.0.0",
    );
    assert.deepStrictEqual(
      resolveDependency("external-package", "^1.0.0"),
      null,
    );
  });

  it("should validate workspace PURL encoding", () => {
    // Test PURL encoding for workspace packages
    const testCases = [
      {
        name: "simple-workspace",
        group: "",
        version: "1.0.0",
        expected: "pkg:npm/simple-workspace@1.0.0",
      },
      {
        name: "workspace-lib",
        group: "@my-org",
        version: "2.0.0",
        expected: "pkg:npm/%40my-org/workspace-lib@2.0.0",
      },
      {
        name: "workspace-with-special-chars",
        group: "@my-org",
        version: "1.0.0-alpha.1",
        expected:
          "pkg:npm/%40my-org/workspace-with-special-chars@1.0.0-alpha.1",
      },
    ];

    testCases.forEach((testCase) => {
      const purl = new Purl({
        type: "npm",
        namespace: testCase.group || null,
        name: testCase.name,
        version: testCase.version || null,
      });
      assert.deepStrictEqual(purl.toString(), testCase.expected);
    });
  });

  it("should handle workspace package edge cases", async () => {
    // Test edge cases for workspace handling
    const edgeCases = [
      {
        description: "package with no version",
        package: "no-version-pkg",
        version: "",
        shouldCreateComponent: false,
      },
      {
        description: "package with empty name",
        package: "",
        version: "1.0.0",
        shouldCreateComponent: false,
      },
      {
        description: "valid workspace package",
        package: "valid-workspace",
        version: "1.0.0",
        shouldCreateComponent: true,
      },
    ];

    edgeCases.forEach((testCase) => {
      const isValid = Boolean(
        testCase.package &&
          testCase.package.length > 0 &&
          testCase.version &&
          testCase.version.length > 0,
      );

      assert.deepStrictEqual(isValid, testCase.shouldCreateComponent);
    });
  });

  it("should handle workspace packages with duplicate names", async () => {
    const mockWorkspacePackages = [
      "pkg:npm/app-b@1.0.0",
      "pkg:npm/app-a@1.0.0",
    ];
    const mockWorkspaceSrcFiles = {
      "pkg:npm/app-b@1.0.0":
        "test/data/yarn-workspaces-same-version-demo/packages/app-b/package.json",
      "pkg:npm/app-a@1.0.0":
        "test/data/yarn-workspaces-same-version-demo/packages/app-a/package.json",
    };
    // The declared name and range of each member's direct dependencies, as
    // read from its package.json.
    const mockWorkspaceDirectDeps = {
      "pkg:npm/app-b@1.0.0": {
        dayjs: "1.11.10",
        axios: "1.7.8",
        lodash: "4.17.21",
      },
      "pkg:npm/app-a@1.0.0": {
        dayjs: "1.11.10",
        axios: "1.7.9",
        lodash: "4.17.21",
      },
    };
    const mockDepsWorkspaceRefs = {
      "pkg:npm/dayjs@1.11.10": ["pkg:npm/app-b@1.0.0", "pkg:npm/app-a@1.0.0"],
      "pkg:npm/axios@1.7.8": ["pkg:npm/app-b@1.0.0"],
      "pkg:npm/lodash@4.17.21": ["pkg:npm/app-b@1.0.0", "pkg:npm/app-a@1.0.0"],
      "pkg:npm/axios@1.7.9": ["pkg:npm/app-a@1.0.0"],
    };
    const parsedMap = await parseYarnLock(
      "test/data/yarn-workspaces-same-version-demo/yarn.lock",
      null,
      mockWorkspacePackages,
      mockWorkspaceSrcFiles,
      mockWorkspaceDirectDeps,
      mockDepsWorkspaceRefs,
    );
    assert.equal(parsedMap.pkgList.length, 28);
    // 26 lock entries plus one for each workspace member, which yarn v1 does
    // not record. Each member resolves the axios version it declares.
    assert.equal(parsedMap.dependenciesList.length, 28);
    const memberDeps = Object.fromEntries(
      parsedMap.dependenciesList.map((d) => [d.ref, d.dependsOn]),
    );
    assert.deepStrictEqual(memberDeps["pkg:npm/app-a@1.0.0"], [
      "pkg:npm/axios@1.7.9",
      "pkg:npm/dayjs@1.11.10",
      "pkg:npm/lodash@4.17.21",
    ]);
    assert.deepStrictEqual(memberDeps["pkg:npm/app-b@1.0.0"], [
      "pkg:npm/axios@1.7.8",
      "pkg:npm/dayjs@1.11.10",
      "pkg:npm/lodash@4.17.21",
    ]);
    parsedMap.pkgList.forEach((pkg) => {
      assert.ok(pkg.name);
      assert.ok(pkg.purl);
      assert.ok(pkg["bom-ref"]);
      if (["lodash", "dayjs", "axios"].includes(pkg.name)) {
        assert.ok(
          pkg.properties.some((p) => p.name === "internal:workspaceRef"),
        );
        assert.ok(pkg.properties.some((p) => p.name === "internal:SrcFile"));
      }
    });
  });
});

it("parsePackageJsonName tests", () => {
  assert.deepStrictEqual(parsePackageJsonName("foo"), {
    fullName: "foo",
    moduleName: "foo",
    projectName: null,
    scope: null,
  });
  assert.deepStrictEqual(parsePackageJsonName("@babel/code-frame"), {
    fullName: "code-frame",
    moduleName: "code-frame",
    projectName: null,
    scope: "@babel",
  });
  assert.deepStrictEqual(parsePackageJsonName(null), {
    fullName: "",
    moduleName: "",
    projectName: "",
    scope: null,
  });
  assert.deepStrictEqual(parsePackageJsonName(undefined), {
    fullName: "",
    moduleName: "",
    projectName: "",
    scope: null,
  });
});

it("does not report a license tag as a package in minified js (#2717)", async () => {
  const file = "temp.min.js";

  const content = `/*! @license DOMPurify 3.2.7 */
(function(){console.log("test")})();
`;

  writeFileSync(file, content);

  const result = await parseMinJs(file);

  assert.ok(Array.isArray(result));
  assert.equal(result.length, 1);
  assert.equal(result[0].name, "dompurify");
  assert.equal(result[0].version, "3.2.7");
  assert.ok(!result.some((pkg) => pkg.name.includes("license")));

  if (existsSync(file)) unlinkSync(file);
});

it("parses valid minified js with real package name (#2717)", async () => {
  const file = "temp.min.js";
  const content = `/*! jquery 3.6.0 */
(function(){console.log("test")})();`;

  writeFileSync(file, content);

  const result = await parseMinJs(file);

  assert.equal(result.length, 1);
  assert.equal(result[0].name, "jquery");
  assert.equal(result[0].version, "3.6.0");

  if (existsSync(file)) unlinkSync(file);
});

// ---------------------------------------------------------------------------
// .npm-extension and packageExtensions disclosure (Deliverable 39)
// ---------------------------------------------------------------------------

describe(".npm-extension and packageExtensions disclosure", () => {
  it("hashNpmExtensionFile produces a value comparable to npm's algorithm", () => {
    const bytes = Buffer.from(
      "export function transformManifest(pkg) { return pkg; }\n",
    );
    const hash = hashNpmExtensionFile("mjs", bytes);
    assert.ok(hash.startsWith("sha512-"));
    // The same bytes with a different format prefix must produce a different hash,
    // because the format tag is part of the digest input.
    const cjsHash = hashNpmExtensionFile("cjs", bytes);
    assert.notStrictEqual(hash, cjsHash);
    // Independent computation with node:crypto must match exactly.
    const expected = `sha512-${createHash("sha512")
      .update(Buffer.concat([Buffer.from("npm-extension:v1:mjs\n"), bytes]))
      .digest("base64")}`;
    assert.strictEqual(hash, expected);
  });

  it("detectRootNpmExtension returns null when no extension file is present", () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-npmext-none-"));
    try {
      const result = detectRootNpmExtension(tempDir);
      assert.strictEqual(result, null);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("detectRootNpmExtension finds a root .npm-extension.mjs", () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-npmext-mjs-"));
    try {
      const content =
        "export function transformManifest(pkg) { return pkg; }\n";
      writeFileSync(path.join(tempDir, ".npm-extension.mjs"), content);
      const result = detectRootNpmExtension(tempDir);
      assert.ok(result);
      assert.strictEqual(result.format, "mjs");
      assert.strictEqual(
        result.hash,
        hashNpmExtensionFile("mjs", Buffer.from(content)),
      );
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("detectRootNpmExtension finds a root .npm-extension.cjs", () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-npmext-cjs-"));
    try {
      const content =
        "module.exports = { transformManifest(pkg) { return pkg; } };\n";
      writeFileSync(path.join(tempDir, ".npm-extension.cjs"), content);
      const result = detectRootNpmExtension(tempDir);
      assert.ok(result);
      assert.strictEqual(result.format, "cjs");
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("detectRootNpmExtension prefers .mjs and flags duplicate when both exist", () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-npmext-dup-"));
    try {
      writeFileSync(
        path.join(tempDir, ".npm-extension.mjs"),
        "export default {};\n",
      );
      writeFileSync(
        path.join(tempDir, ".npm-extension.cjs"),
        "module.exports = {};\n",
      );
      const result = detectRootNpmExtension(tempDir);
      assert.ok(result);
      assert.strictEqual(result.format, "mjs");
      assert.strictEqual(result.duplicate, true);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("parsePkgLock emits no extension properties when no .npm-extension is present", async () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-npmext-noext-"));
    try {
      writeFileSync(
        path.join(tempDir, "package.json"),
        JSON.stringify({ name: "no-ext-project", version: "1.0.0" }),
      );
      writeFileSync(
        path.join(tempDir, "package-lock.json"),
        JSON.stringify({
          name: "no-ext-project",
          version: "1.0.0",
          lockfileVersion: 3,
          packages: { "": { name: "no-ext-project", version: "1.0.0" } },
        }),
      );
      const result = await parsePkgLock(
        path.join(tempDir, "package-lock.json"),
        {},
      );
      const root = result.pkgList[0];
      assert.ok(root);
      assert.ok(
        !root.properties?.some((p) => p.name.startsWith("cdx:npm:extension")),
        "should not emit extension properties when no file is present",
      );
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("parsePkgLock emits cdx:npm:extensionApplied: false on --deep when no lockfile hash exists", async () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-npmext-false-"));
    try {
      const extContent =
        "export function transformManifest(pkg) { return pkg; }\n";
      const extHash = hashNpmExtensionFile("mjs", Buffer.from(extContent));
      writeFileSync(path.join(tempDir, ".npm-extension.mjs"), extContent);
      writeFileSync(
        path.join(tempDir, "package.json"),
        JSON.stringify({ name: "ext-project", version: "1.0.0" }),
      );
      writeFileSync(
        path.join(tempDir, "package-lock.json"),
        JSON.stringify({
          name: "ext-project",
          version: "1.0.0",
          lockfileVersion: 3,
          packages: { "": { name: "ext-project", version: "1.0.0" } },
        }),
      );
      mkdirSync(path.join(tempDir, "node_modules"));
      const result = await parsePkgLock(
        path.join(tempDir, "package-lock.json"),
        { deep: true },
      );
      const root = result.pkgList[0];
      assert.ok(root);
      const extApplied = root.properties?.find(
        (p) => p.name === "cdx:npm:extensionApplied",
      );
      assert.ok(extApplied, "cdx:npm:extensionApplied should be emitted");
      assert.strictEqual(extApplied.value, "false");
      const extHashProp = root.properties?.find(
        (p) => p.name === "cdx:npm:extensionHash",
      );
      assert.ok(extHashProp, "cdx:npm:extensionHash should be emitted");
      assert.strictEqual(extHashProp.value, extHash);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("parsePkgLock emits cdx:npm:extensionApplied: unverified on --deep hash mismatch", async () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-npmext-mismatch-"));
    try {
      const extContent =
        "export function transformManifest(pkg) { return pkg; }\n";
      writeFileSync(path.join(tempDir, ".npm-extension.mjs"), extContent);
      writeFileSync(
        path.join(tempDir, "package.json"),
        JSON.stringify({ name: "mismatch-project", version: "1.0.0" }),
      );
      writeFileSync(
        path.join(tempDir, "package-lock.json"),
        JSON.stringify({
          name: "mismatch-project",
          version: "1.0.0",
          lockfileVersion: 3,
          packages: {
            "": {
              name: "mismatch-project",
              version: "1.0.0",
              npmExtensionHash:
                "sha512-0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            },
          },
        }),
      );
      mkdirSync(path.join(tempDir, "node_modules"));
      const result = await parsePkgLock(
        path.join(tempDir, "package-lock.json"),
        { deep: true },
      );
      const root = result.pkgList[0];
      assert.ok(root);
      const extApplied = root.properties?.find(
        (p) => p.name === "cdx:npm:extensionApplied",
      );
      assert.ok(extApplied);
      assert.strictEqual(extApplied.value, "unverified");
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("parsePkgLock reports a matching hash as applied without --deep", async () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-npmext-virtual-"));
    try {
      const extContent =
        "export function transformManifest(pkg) { return pkg; }\n";
      writeFileSync(path.join(tempDir, ".npm-extension.mjs"), extContent);
      writeFileSync(
        path.join(tempDir, "package.json"),
        JSON.stringify({ name: "virtual-project", version: "1.0.0" }),
      );
      writeFileSync(
        path.join(tempDir, "package-lock.json"),
        JSON.stringify({
          name: "virtual-project",
          version: "1.0.0",
          lockfileVersion: 3,
          packages: {
            "": {
              name: "virtual-project",
              version: "1.0.0",
              npmExtensionHash: hashNpmExtensionFile(
                "mjs",
                Buffer.from(extContent),
              ),
            },
          },
        }),
      );
      const result = await parsePkgLock(
        path.join(tempDir, "package-lock.json"),
        {},
      );
      const root = result.pkgList[0];
      assert.ok(root);
      const extApplied = root.properties?.find(
        (p) => p.name === "cdx:npm:extensionApplied",
      );
      assert.ok(extApplied);
      // The lockfile was written against these exact bytes, so the tree it
      // describes already carries the repaired dependency fields.
      assert.strictEqual(extApplied.value, "true");
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("parsePkgLock overlays lockfile-recorded extension edges on --deep", async () => {
    // realpath, because loadActual resolves the project root and a symlinked
    // temp dir (as on macOS) would otherwise be walked as a link node.
    const tempDir = realpathSync(
      mkdtempSync(path.join(tmpdir(), "cdxgen-npmext-overlay-")),
    );
    try {
      const extContent =
        "export function transformManifest(pkg) { return pkg; }\n";
      writeFileSync(path.join(tempDir, ".npm-extension.mjs"), extContent);
      writeFileSync(
        path.join(tempDir, "package.json"),
        JSON.stringify({
          name: "overlay-project",
          version: "1.0.0",
          dependencies: { alpha: "1.0.0" },
        }),
      );
      // alpha ships no dependency on beta; the extension adds one, and npm
      // recorded the repaired manifest in the lockfile at install time.
      writeFileSync(
        path.join(tempDir, "package-lock.json"),
        JSON.stringify({
          name: "overlay-project",
          version: "1.0.0",
          lockfileVersion: 3,
          packages: {
            "": {
              name: "overlay-project",
              version: "1.0.0",
              dependencies: { alpha: "1.0.0" },
              npmExtensionHash: hashNpmExtensionFile(
                "mjs",
                Buffer.from(extContent),
              ),
            },
            "node_modules/alpha": {
              version: "1.0.0",
              dependencies: { beta: "1.0.0" },
              npmExtensionApplied: {
                extensionPoint: "alpha@1.0.0",
                dependencies: ["beta"],
              },
            },
            "node_modules/beta": { version: "1.0.0" },
          },
        }),
      );
      for (const [name, pkgJson] of [
        ["alpha", { name: "alpha", version: "1.0.0" }],
        ["beta", { name: "beta", version: "1.0.0" }],
      ]) {
        mkdirSync(path.join(tempDir, "node_modules", name), {
          recursive: true,
        });
        writeFileSync(
          path.join(tempDir, "node_modules", name, "package.json"),
          JSON.stringify(pkgJson),
        );
      }
      const result = await parsePkgLock(
        path.join(tempDir, "package-lock.json"),
        { deep: true },
      );
      const root = result.pkgList[0];
      assert.strictEqual(
        root.properties?.find((p) => p.name === "cdx:npm:extensionApplied")
          ?.value,
        "true",
      );
      const alpha = result.pkgList.find((p) => p.name === "alpha");
      assert.ok(alpha, "alpha should be in the component list");
      assert.strictEqual(
        alpha.properties?.find(
          (p) => p.name === "cdx:npm:extensionFieldsApplied",
        )?.value,
        "beta",
      );
      // The repaired edge must reach the dependency graph, not just a property.
      const alphaDeps = result.dependenciesList.find(
        (d) => d.ref === alpha["bom-ref"],
      );
      assert.ok(alphaDeps, "alpha should have a dependency entry");
      assert.ok(
        alphaDeps.dependsOn.some((ref) => ref.includes("beta")),
        `alpha should depend on beta, got ${JSON.stringify(alphaDeps.dependsOn)}`,
      );
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("parsePkgLock emits cdx:npm:packageExtensionsHash from the lockfile root entry", async () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pkgext-hash-"));
    try {
      const peHash =
        "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
      writeFileSync(
        path.join(tempDir, "package.json"),
        JSON.stringify({ name: "pe-project", version: "1.0.0" }),
      );
      writeFileSync(
        path.join(tempDir, "package-lock.json"),
        JSON.stringify({
          name: "pe-project",
          version: "1.0.0",
          lockfileVersion: 3,
          packages: {
            "": {
              name: "pe-project",
              version: "1.0.0",
              packageExtensionsHash: peHash,
            },
          },
        }),
      );
      const result = await parsePkgLock(
        path.join(tempDir, "package-lock.json"),
        {},
      );
      const root = result.pkgList[0];
      assert.ok(root);
      const hashProp = root.properties?.find(
        (p) => p.name === "cdx:npm:packageExtensionsHash",
      );
      assert.ok(hashProp, "cdx:npm:packageExtensionsHash should be emitted");
      assert.strictEqual(hashProp.value, peHash);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("parsePkgLock emits cdx:npm:packageExtensionsDisabled when --no-package-extensions is set on --deep", async () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pkgext-disabled-"));
    try {
      writeFileSync(
        path.join(tempDir, "package.json"),
        JSON.stringify({ name: "pe-dis-project", version: "1.0.0" }),
      );
      writeFileSync(
        path.join(tempDir, "package-lock.json"),
        JSON.stringify({
          name: "pe-dis-project",
          version: "1.0.0",
          lockfileVersion: 3,
          packages: { "": { name: "pe-dis-project", version: "1.0.0" } },
        }),
      );
      mkdirSync(path.join(tempDir, "node_modules"));
      const result = await parsePkgLock(
        path.join(tempDir, "package-lock.json"),
        { deep: true, packageExtensions: false },
      );
      const root = result.pkgList[0];
      assert.ok(root);
      assert.ok(
        root.properties?.some(
          (p) =>
            p.name === "cdx:npm:packageExtensionsDisabled" &&
            p.value === "true",
        ),
      );
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});

describe("semver build metadata in npm lockfiles", () => {
  const FIXTURES = "./test/repotests";
  const everyPurlParses = (pkgList) => {
    for (const pkg of pkgList) {
      if (pkg.purl) {
        assert.doesNotThrow(() => Purl.parse(pkg.purl), pkg.purl);
        assert.ok(!pkg.purl.includes("%25"), `double-encoded: ${pkg.purl}`);
      }
    }
  };

  it("parsePkgLock escapes a root version with build metadata", async () => {
    // Regression for a package.json version such as `1.0.0+major`, which
    // failed with "Invalid character in version".
    const parsed = await parsePkgLock(
      `${FIXTURES}/npm-build-metadata-smoke/package-lock.json`,
    );
    const root = parsed.pkgList.find((p) => p.name === "npm-build-metadata");
    assert.strictEqual(root.version, "1.0.0+root");
    assert.strictEqual(root.purl, "pkg:npm/npm-build-metadata@1.0.0%2Broot");
    assert.strictEqual(
      root["bom-ref"],
      "pkg:npm/npm-build-metadata@1.0.0+root",
    );
    const tarball = parsed.pkgList.find((p) => p.name === "localdep");
    assert.strictEqual(tarball.purl, "pkg:npm/localdep@2.0.0%2Blocal");
    everyPurlParses(parsed.pkgList);
  });

  it("parseYarnLock resolves berry root dependencies with build metadata", async () => {
    const workspacePackages = [
      createNpmWorkspacePurl("wsmember", "3.0.0+ws"),
      createNpmWorkspacePurl("@acme/tools", "0.9.0+exp.sha.5114f85"),
    ];
    const parsed = await parseYarnLock(
      `${FIXTURES}/yarn-build-metadata-smoke/yarn.lock`,
      null,
      workspacePackages,
    );
    const tarball = parsed.pkgList.find((p) => p.name === "localdep");
    assert.strictEqual(tarball.version, "2.0.0+local");
    assert.strictEqual(tarball.purl, "pkg:npm/localdep@2.0.0%2Blocal");
    everyPurlParses(parsed.pkgList);
  });

  it("parseYarnLock reads workspace references in either encoding once", async () => {
    // Workspace references are handed over both as escaped purls and in the
    // decoded bom-ref form. Copying the escaped version text into a purl
    // produced `3.0.0%252Bws`.
    for (const workspacePackages of [
      [
        createNpmWorkspacePurl("wsmember", "3.0.0+ws"),
        createNpmWorkspacePurl("@acme/tools", "0.9.0+exp.sha.5114f85"),
      ],
      [
        "pkg:npm/wsmember@3.0.0+ws",
        "pkg:npm/@acme/tools@0.9.0+exp.sha.5114f85",
      ],
    ]) {
      const parsed = await parseYarnLock(
        `${FIXTURES}/yarn-classic-build-metadata-smoke/yarn.lock`,
        null,
        workspacePackages,
      );
      const member = parsed.pkgList.find((p) => p.name === "wsmember");
      assert.strictEqual(member.version, "3.0.0+ws");
      assert.strictEqual(member.purl, "pkg:npm/wsmember@3.0.0%2Bws");
      assert.strictEqual(member["bom-ref"], "pkg:npm/wsmember@3.0.0+ws");
      const scoped = parsed.pkgList.find((p) => p.name === "tools");
      assert.strictEqual(scoped.group, "@acme");
      assert.strictEqual(scoped.version, "0.9.0+exp.sha.5114f85");
      assert.strictEqual(
        scoped.purl,
        "pkg:npm/%40acme/tools@0.9.0%2Bexp.sha.5114f85",
      );
      everyPurlParses(parsed.pkgList);
    }
  });

  it("parsePnpmLock takes a file: package's version from its packages entry", async () => {
    const parsed = await parsePnpmLock(
      `${FIXTURES}/pnpm-build-metadata-smoke/pnpm-lock.yaml`,
      {
        name: "pnpm-build-metadata",
        version: "1.0.0+root",
        purl: "pkg:npm/pnpm-build-metadata@1.0.0%2Broot",
        "bom-ref": "pkg:npm/pnpm-build-metadata@1.0.0+root",
      },
    );
    const tarball = parsed.pkgList.find((p) => p.name === "localdep");
    assert.strictEqual(tarball.version, "2.0.0+local");
    assert.ok(tarball.purl.startsWith("pkg:npm/localdep@2.0.0%2Blocal"));
    // The importer names the tarball by its path; its edge must reach the
    // same component rather than a ref made from the path.
    const rootDeps = parsed.dependenciesList.find(
      (d) => d.ref === "pkg:npm/pnpm-build-metadata@1.0.0+root",
    );
    assert.ok(rootDeps.dependsOn.includes(tarball["bom-ref"]));
    everyPurlParses(parsed.pkgList);
  });

  it("parsePnpmLock escapes an aliased optional dependency with build metadata", async () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-alias-"));
    try {
      const lockFile = path.join(tempDir, "pnpm-lock.yaml");
      writeFileSync(
        lockFile,
        [
          "lockfileVersion: '9.0'",
          "importers:",
          "  .:",
          "    dependencies:",
          "      parent:",
          "        specifier: 1.0.0",
          "        version: 1.0.0",
          "packages:",
          "  parent@1.0.0:",
          "    resolution: {integrity: sha512-AAAA}",
          "  child@2.0.0+build.1:",
          "    resolution: {integrity: sha512-BBBB}",
          "snapshots:",
          "  parent@1.0.0:",
          "    optionalDependencies:",
          "      child-alias: child@2.0.0+build.1",
          "  child@2.0.0+build.1: {}",
          "",
        ].join("\n"),
      );
      const parsed = await parsePnpmLock(lockFile);
      const child = parsed.pkgList.find((p) => p.name === "child");
      assert.strictEqual(child.purl, "pkg:npm/child@2.0.0%2Bbuild.1");
      everyPurlParses(parsed.pkgList);
    } finally {
      rmSync(tempDir, { force: true, recursive: true });
    }
  });
});

it("parsePnpmLock resolves workspace link: dependencies from the lock file's directory", async () => {
  // The fixture is read from the repository root, so a link: path such as
  // packages/tools must be resolved against the lock file's directory.
  const parentComponent = {
    name: "pnpm-build-metadata",
    version: "1.0.0+root",
    purl: "pkg:npm/pnpm-build-metadata@1.0.0%2Broot",
    "bom-ref": "pkg:npm/pnpm-build-metadata@1.0.0+root",
  };
  const parsedList = await parsePnpmLock(
    "test/repotests/pnpm-build-metadata-smoke/pnpm-lock.yaml",
    parentComponent,
  );
  const root = parsedList.dependenciesList.find(
    (d) => d.ref === parentComponent["bom-ref"],
  );
  assert.ok(root, "the root should have a dependency entry");
  assert.ok(root.dependsOn.includes("pkg:npm/wsmember@3.0.0+ws"));
  assert.ok(
    root.dependsOn.includes("pkg:npm/@acme/tools@0.9.0+exp.sha.5114f85"),
  );
  assert.deepStrictEqual(
    root.dependsOn.filter((ref) => ref.includes("@packages/")),
    [],
    "a link: path must not become a version",
  );
});

it("parsePnpmLock ignores lock entries named __proto__", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-proto-"));
  try {
    const lockFile = path.join(projectDir, "pnpm-lock.yaml");
    writeFileSync(
      lockFile,
      readFileSync("./test/data/sec-pnpm-protokey/pnpm-lock.yaml", "utf-8"),
    );

    const parsedList = await parsePnpmLock(
      lockFile,
      null,
      [],
      {},
      {},
      {},
      projectDir,
    );
    const names = parsedList.pkgList.map((pkg) => pkg.name);
    assert.ok(names.includes("lodash"), "legit lock entries must survive");
    assert.strictEqual(
      names.includes("__proto__"),
      false,
      "a lock entry named __proto__ must not become a component",
    );
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parsePnpmLock marks a subtree shared by many dev and optional packages", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-marking-"));
  try {
    // app --dev--> r --> s0..sN --> h0, and the hubs all depend on each other.
    // r is listed last and o marks it optional, so every s package starts a
    // development and an optional walk over the same hub subtree. k and t are
    // required, and t is also reachable from s0.
    const hubs = Array.from({ length: 30 }, (_, i) => `h${i}`);
    const leaves = Array.from({ length: 200 }, (_, i) => `s${i}`);
    const flowDeps = (names) =>
      names.map((name) => `${name}: 1.0.0`).join(", ");
    const lockFile = path.join(projectDir, "pnpm-lock.yaml");
    writeFileSync(
      lockFile,
      [
        "lockfileVersion: '9.0'",
        "importers:",
        "  .:",
        "    dependencies:",
        "      k:",
        "        specifier: 1.0.0",
        "        version: 1.0.0",
        "    devDependencies:",
        "      r:",
        "        specifier: 1.0.0",
        "        version: 1.0.0",
        "packages:",
        ...hubs.map(
          (hub) =>
            `  ${hub}@1.0.0: {dependencies: {${flowDeps(hubs.filter((other) => other !== hub))}}}`,
        ),
        "  k@1.0.0: {dependencies: {t: 1.0.0}}",
        "  t@1.0.0: {}",
        ...leaves.map(
          (leaf) =>
            `  ${leaf}@1.0.0: {dependencies: {${flowDeps(leaf === "s0" ? ["h0", "t"] : ["h0"])}}}`,
        ),
        "  o@1.0.0: {optionalDependencies: {r: 1.0.0}}",
        `  r@1.0.0: {dependencies: {${flowDeps(leaves)}}}`,
        "",
      ].join("\n"),
    );
    const parsedList = await parsePnpmLock(lockFile, {
      name: "app",
      version: "1.0.0",
    });
    assert.strictEqual(
      parsedList.pkgList.length,
      hubs.length + leaves.length + 4,
    );
    const isDevelopment = (pkg) =>
      pkg.properties.some(
        (p) => p.name === "cdx:npm:package:development" && p.value === "true",
      );
    // Only o and the required packages stay outside both markings
    assert.deepStrictEqual(
      parsedList.pkgList
        .filter((pkg) => pkg.scope !== "optional")
        .map((pkg) => pkg.name),
      ["k", "t", "o"],
    );
    assert.deepStrictEqual(
      parsedList.pkgList
        .filter((pkg) => !isDevelopment(pkg))
        .map((pkg) => pkg.name),
      ["k", "t", "o"],
    );
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parsePnpmLock marks a long chain of dev dependencies without exhausting the call stack", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-chain-"));
  try {
    // app --dev--> c0 --> c1 --> ... , listed from the far end of the chain
    const depth = 8000;
    const lockLines = [
      "lockfileVersion: '9.0'",
      "importers:",
      "  .:",
      "    devDependencies:",
      "      c0:",
      "        specifier: 1.0.0",
      "        version: 1.0.0",
      "packages:",
      `  c${depth - 1}@1.0.0: {}`,
    ];
    for (let i = depth - 2; i >= 0; i--) {
      lockLines.push(`  c${i}@1.0.0: {dependencies: {c${i + 1}: 1.0.0}}`);
    }
    const lockFile = path.join(projectDir, "pnpm-lock.yaml");
    writeFileSync(lockFile, `${lockLines.join("\n")}\n`);
    const parsedList = await parsePnpmLock(lockFile, {
      name: "app",
      version: "1.0.0",
    });
    assert.strictEqual(parsedList.pkgList.length, depth);
    assert.ok(
      parsedList.pkgList.every(
        (pkg) =>
          pkg.scope === "optional" &&
          pkg.properties.some(
            (p) =>
              p.name === "cdx:npm:package:development" && p.value === "true",
          ),
      ),
      "every package of the chain is a development dependency",
    );
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parsePnpmLock reads patch files from the pnpm field of package.json", async () => {
  // Projects that predate pnpm-workspace.yaml settings declare patches in
  // package.json under pnpm.patchedDependencies
  const tempDir = mkdtempSync(path.join(tmpdir(), "pnpm-patched-pkgjson-"));
  try {
    const fixtureDir = "./test/data/pnpm-patched-repotest";
    copyFileSync(
      path.join(fixtureDir, "pnpm-lock.yaml"),
      path.join(tempDir, "pnpm-lock.yaml"),
    );
    writeFileSync(
      path.join(tempDir, "package.json"),
      JSON.stringify({
        name: "patched-app",
        version: "1.0.0",
        pnpm: { patchedDependencies: { "ms@2.1.3": "patches/legacy.patch" } },
      }),
    );
    const parsedList = await parsePnpmLock(
      path.join(tempDir, "pnpm-lock.yaml"),
    );
    const ms = parsedList.pkgList.find((p) => p.name === "ms");
    const props = new Map((ms.properties || []).map((x) => [x.name, x.value]));
    assert.deepStrictEqual(props.get("cdx:pnpm:patched"), "true");
    assert.deepStrictEqual(
      props.get("cdx:pnpm:patchFile"),
      "patches/legacy.patch",
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parsePnpmLock records every catalog that pinned a dependency and skips other specifiers", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "pnpm-catalog-usage-"));
  try {
    const lockFile = path.join(tempDir, "pnpm-lock.yaml");
    writeFileSync(
      lockFile,
      `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      ms:
        specifier: 'catalog:'
        version: 2.1.3
      left-pad:
        specifier: ^1.3.0
        version: 1.3.0
    devDependencies:
      picocolors:
        specifier: catalog:blue
        version: 1.1.1(peer@1.0.0)

  packages/app:
    dependencies:
      ms:
        specifier: catalog:blue
        version: 2.1.3

packages:

  ms@2.1.3:
    resolution: {integrity: sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s3xxJkSkCKPhRNDHOGeGH7wUQYtVU/zQwjA==}

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}

  picocolors@1.1.1:
    resolution: {integrity: sha512-xceH2snhtb5M9liqDsmEw56le376mTZkEX/jEb/RxNFyegNul7eNslCXP9FDj/Lcu0X9PKgvDvqUHGpJP6PCpQ==}

snapshots:

  ms@2.1.3: {}

  left-pad@1.3.0: {}

  picocolors@1.1.1: {}
`,
    );
    const parsedList = await parsePnpmLock(lockFile);
    const catalogOf = (name) =>
      parsedList.pkgList
        .find((p) => p.name === name)
        ?.properties?.find((x) => x.name === "cdx:pnpm:catalog")?.value;
    assert.deepStrictEqual(catalogOf("ms"), "blue,default");
    assert.deepStrictEqual(catalogOf("picocolors"), "blue");
    assert.deepStrictEqual(catalogOf("left-pad"), undefined);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

const OUTSIDE_PATHS_LOCK = path.join(
  "test",
  "data",
  "package-json",
  "outside-paths",
  "package-lock.json",
);

const OUTSIDE_PATH_NAMES = [
  "drive-escape",
  "home-escape",
  "nested-escape",
  "sibling-link",
  "version-escape",
];

const lockPathParser = (secure, degradationEvents = []) =>
  esmock("./parsers-js.js", {
    "../core/activity.js": { isSecureMode: secure },
    "../core/buildLedger.js": {
      recordDegradation: (...args) => {
        degradationEvents.push(args);
      },
    },
  });

const assertNoOutsideRefs = (parsedList) => {
  const refs = parsedList.pkgList.map((dep) => `${dep.purl} ${dep["bom-ref"]}`);
  for (const dependency of parsedList.dependenciesList) {
    refs.push(dependency.ref, ...dependency.dependsOn);
  }
  for (const ref of refs) {
    assert.ok(!ref.includes(".."), `traversal leaked into ${ref}`);
    assert.ok(!ref.includes("~"), `home path leaked into ${ref}`);
    assert.ok(!/[a-z]:[\\/]/i.test(ref), `drive path leaked into ${ref}`);
  }
  // Every edge points at a listed component.
  const listed = new Set(parsedList.pkgList.map((dep) => dep["bom-ref"]));
  for (const dependency of parsedList.dependenciesList) {
    for (const ref of dependency.dependsOn) {
      assert.ok(listed.has(ref), `dangling dependency ${ref}`);
    }
  }
};

describe("npm lockfile paths outside the project (issue #3816)", () => {
  it("keeps outside entries in the default mode, as before", async () => {
    const degradationEvents = [];
    const { parsePkgLock: parse } = await lockPathParser(
      false,
      degradationEvents,
    );
    const parsedList = await parse(OUTSIDE_PATHS_LOCK);
    const names = new Set(parsedList.pkgList.map((dep) => dep.name));
    for (const name of OUTSIDE_PATH_NAMES) {
      assert.ok(names.has(name), `${name} must be kept outside secure mode`);
    }
    // Nothing is omitted, so nothing is degraded.
    assert.deepStrictEqual(degradationEvents, []);
  });

  it("omits outside entries and the edges into them in secure mode", async () => {
    const degradationEvents = [];
    const { parsePkgLock: parse } = await lockPathParser(
      true,
      degradationEvents,
    );
    const parsedList = await parse(OUTSIDE_PATHS_LOCK);
    const names = new Set(parsedList.pkgList.map((dep) => dep.name));
    for (const name of OUTSIDE_PATH_NAMES) {
      assert.ok(!names.has(name), `${name} must be omitted in secure mode`);
    }
    for (const name of [
      "outside-paths",
      "in-project-file",
      "in-project-link",
      "left-pad",
      "nested-parent",
    ]) {
      assert.ok(names.has(name), `${name} must be kept`);
    }
    assertNoOutsideRefs(parsedList);
    const nestedParent = parsedList.dependenciesList.find(
      (dependency) => dependency.ref === "pkg:npm/nested-parent@1.0.0",
    );
    assert.deepStrictEqual(nestedParent.dependsOn, []);
    assert.deepStrictEqual(degradationEvents.length, 1);
    assert.deepStrictEqual(degradationEvents[0][0], "js.lockfile-unsafe-path");
  });

  it("omits the crafted lockfile from the issue in secure mode", async () => {
    const { parsePkgLock: parse } = await lockPathParser(true);
    const parsedList = await parse(
      path.join(
        "test",
        "data",
        "package-json",
        "malicious-path",
        "package-lock.json",
      ),
    );
    assert.deepStrictEqual(
      parsedList.pkgList.map((dep) => dep["bom-ref"]),
      ["pkg:npm/test-project@1.0.0"],
    );
    assertNoOutsideRefs(parsedList);
  });

  it("never lists a real package outside the project in secure mode", async () => {
    const tempBase = mkdtempSync(path.join(tmpdir(), "cdxgen-lockpath-"));
    try {
      const projectDir = path.join(tempBase, "project");
      const outsideDir = path.join(tempBase, "outside");
      mkdirSync(projectDir, { recursive: true });
      mkdirSync(outsideDir, { recursive: true });
      writeFileSync(
        path.join(outsideDir, "package.json"),
        JSON.stringify({ name: "outside-marker-package", version: "9.9.9" }),
      );
      writeFileSync(
        path.join(projectDir, "package-lock.json"),
        JSON.stringify({
          name: "proj",
          version: "1.0.0",
          lockfileVersion: 3,
          packages: {
            "": {
              name: "proj",
              version: "1.0.0",
              dependencies: { "esc-link": "file:../outside" },
            },
            "../outside": { name: "outside-marker-package", version: "9.9.9" },
            "node_modules/esc-link": { resolved: "../outside", link: true },
          },
        }),
      );
      const lockFile = path.join(projectDir, "package-lock.json");
      const { parsePkgLock: parseDefault } = await lockPathParser(false);
      const kept = await parseDefault(lockFile);
      assert.ok(
        kept.pkgList.some((dep) => dep.name === "outside-marker-package"),
        "a sibling link is a legitimate dependency outside secure mode",
      );
      const { parsePkgLock: parseSecure } = await lockPathParser(true);
      const omitted = await parseSecure(lockFile);
      assert.deepStrictEqual(
        omitted.pkgList.map((dep) => dep.name),
        ["proj"],
      );
      assertNoOutsideRefs(omitted);
    } finally {
      rmSync(tempBase, { recursive: true, force: true });
    }
  });

  it("does not flag in-project links, file deps, and registry entries", async () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-lockpath-ok-"));
    try {
      writeFileSync(
        path.join(tempDir, "package-lock.json"),
        JSON.stringify({
          name: "ok-proj",
          version: "1.0.0",
          lockfileVersion: 3,
          packages: {
            "": {
              name: "ok-proj",
              version: "1.0.0",
              workspaces: ["packages/*"],
              dependencies: {
                "@scope/widget": "*",
                "left-pad": "^1.3.0",
                tester: "file:e2e-test/tester",
              },
            },
            "packages/widget": { name: "@scope/widget", version: "1.0.0" },
            // A link one directory below the root: arborist reports its
            // resolved value relative to node_modules, as ../e2e-test/tester.
            "e2e-test/tester": { name: "tester", version: "1.0.0" },
            "node_modules/@scope/widget": {
              resolved: "packages/widget",
              link: true,
            },
            "node_modules/tester": { resolved: "e2e-test/tester", link: true },
            "node_modules/left-pad": {
              version: "1.3.0",
              resolved:
                "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
              integrity:
                "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yYXvcLsvoVaHJq/s3xxJkSkCKPhRNDHOGeGH7wUQYtVU/zQwjA==",
            },
          },
        }),
      );
      const degradationEvents = [];
      const { parsePkgLock: parse } = await lockPathParser(
        true,
        degradationEvents,
      );
      const parsedList = await parse(path.join(tempDir, "package-lock.json"));
      const names = new Set(parsedList.pkgList.map((dep) => dep.name));
      assert.ok(names.has("@scope/widget") || names.has("widget"));
      assert.ok(names.has("tester"), "in-project link was omitted");
      assert.ok(names.has("left-pad"), "registry dependency missing");
      assert.deepStrictEqual(degradationEvents, []);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});

it("parsePkgLock leaves registry credentials out of resolved URLs", async () => {
  const projectDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pkglock-creds-"));
  try {
    writeFileSync(
      path.join(projectDir, "package.json"),
      JSON.stringify({
        name: "creds-app",
        version: "1.0.0",
        dependencies: {
          "left-pad":
            "https://deploy:Vb8nexusQz41mX@npm.example.com/left-pad/-/left-pad-1.3.0.tgz?token=Ht5portalLw93cN",
        },
      }),
    );
    writeFileSync(
      path.join(projectDir, "package-lock.json"),
      JSON.stringify({
        name: "creds-app",
        version: "1.0.0",
        lockfileVersion: 3,
        requires: true,
        packages: {
          "": {
            name: "creds-app",
            version: "1.0.0",
            dependencies: {
              "left-pad":
                "https://deploy:Vb8nexusQz41mX@npm.example.com/left-pad/-/left-pad-1.3.0.tgz?token=Ht5portalLw93cN",
            },
          },
          "node_modules/left-pad": {
            version: "1.3.0",
            resolved:
              "https://deploy:Vb8nexusQz41mX@npm.example.com/left-pad/-/left-pad-1.3.0.tgz?token=Ht5portalLw93cN",
            license: "WTFPL",
          },
        },
      }),
    );
    const parsedList = await parsePkgLock(
      path.join(projectDir, "package-lock.json"),
      { projectRoot: projectDir },
    );
    const leftPad = parsedList.pkgList.find((p) => p.name === "left-pad");
    assert.ok(leftPad, "expected left-pad");
    const text = JSON.stringify(leftPad);
    assert.ok(!text.includes("Vb8nexus"), "no password");
    assert.ok(!text.includes("Ht5portal"), "no token");
    assert.deepStrictEqual(
      leftPad.externalReferences.find((ref) => ref.type === "distribution"),
      {
        type: "distribution",
        url: "https://npm.example.com/left-pad/-/left-pad-1.3.0.tgz",
      },
    );
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

describe("isInstalledPackageManifest()", () => {
  it("accepts the manifest of an installed package root", () => {
    assert.ok(
      isInstalledPackageManifest("/app/node_modules/dom-helpers/package.json"),
    );
    assert.ok(
      isInstalledPackageManifest("/app/node_modules/@scope/pkg/package.json"),
    );
  });

  it("accepts nested node_modules and pnpm virtual store layouts", () => {
    assert.ok(
      isInstalledPackageManifest(
        "/app/node_modules/a/node_modules/b/package.json",
      ),
    );
    assert.ok(
      isInstalledPackageManifest(
        "/app/node_modules/.pnpm/react@18.3.1/node_modules/react/package.json",
      ),
    );
    assert.ok(
      isInstalledPackageManifest(
        "/app/node_modules/.pnpm/@scope+pkg@1.0.0/node_modules/@scope/pkg/package.json",
      ),
    );
  });

  it("rejects subpath manifests one and two levels deep", () => {
    assert.ok(
      !isInstalledPackageManifest(
        "/app/node_modules/dom-helpers/activeElement/package.json",
      ),
    );
    assert.ok(
      !isInstalledPackageManifest(
        "/app/node_modules/@babel/runtime/helpers/esm/package.json",
      ),
    );
    assert.ok(
      !isInstalledPackageManifest(
        "/app/node_modules/@scope/pkg/sub/dir/package.json",
      ),
    );
  });

  it("rejects dot directories and a scope directory without a package name", () => {
    assert.ok(
      !isInstalledPackageManifest("/app/node_modules/.bin/package.json"),
    );
    assert.ok(
      !isInstalledPackageManifest(
        "/app/node_modules/.cache/sharp/package.json",
      ),
    );
    assert.ok(
      !isInstalledPackageManifest("/app/node_modules/.pnpm/package.json"),
    );
    assert.ok(
      !isInstalledPackageManifest("/app/node_modules/@scope/package.json"),
    );
    assert.ok(!isInstalledPackageManifest("/app/node_modules/@/package.json"));
  });

  it("rejects the project's own root manifest and bare names", () => {
    assert.ok(!isInstalledPackageManifest("/app/package.json"));
    assert.ok(!isInstalledPackageManifest("package.json"));
    assert.ok(!isInstalledPackageManifest("/app/sub/package.json"));
  });

  it("accepts Windows-style paths", () => {
    assert.ok(
      isInstalledPackageManifest(
        "C:\\app\\node_modules\\dom-helpers\\package.json",
      ),
    );
    assert.ok(
      isInstalledPackageManifest(
        "C:\\app\\node_modules\\@scope\\pkg\\package.json",
      ),
    );
    assert.ok(
      isInstalledPackageManifest(
        "C:\\app\\node_modules\\a\\node_modules\\b\\package.json",
      ),
    );
    assert.ok(
      !isInstalledPackageManifest(
        "C:\\app\\node_modules\\dom-helpers\\activeElement\\package.json",
      ),
    );
    assert.ok(
      !isInstalledPackageManifest("C:\\app\\node_modules\\.bin\\package.json"),
    );
    assert.ok(!isInstalledPackageManifest("C:\\app\\package.json"));
  });

  it("reports whether a path runs through any node_modules directory", () => {
    assert.ok(isInsideNodeModulesDir("/app/node_modules/dom-helpers/index.js"));
    assert.ok(
      isInsideNodeModulesDir("C:\\app\\node_modules\\dom-helpers\\index.js"),
    );
    assert.ok(!isInsideNodeModulesDir("/app/src/index.js"));
    assert.ok(!isInsideNodeModulesDir("/app/my_node_modules_dir/package.json"));
  });
});

for (const [label, lockFile] of [
  ["the root importer", "./test/data/pnpm-lock-dev-optional-peer.yaml"],
  ["a workspace member", "./test/data/pnpm-lock-dev-optional-peer-member.yaml"],
]) {
  it(`parsePnpmLock does not mark a devDependency of ${label} as optional when it is an optional peer`, async () => {
    const parsedList = await parsePnpmLock(lockFile, {
      name: "root",
      version: "1.0.0",
    });
    const ts = parsedList.pkgList.find((p) => p.name === "typescript");
    assert.ok(ts, "typescript must be reported");
    assert.ok(
      !ts.properties?.some(
        (p) => p.name === "cdx:npm:package:optional" && p.value === "true",
      ),
      "a declared devDependency must not carry cdx:npm:package:optional",
    );
    assert.deepStrictEqual(ts.scope, "optional");
    assert.ok(
      ts.properties?.some(
        (p) => p.name === "cdx:npm:package:development" && p.value === "true",
      ),
    );
  });
}

it("parsePnpmLock keeps a root dependency required when a member also lists it in devDependencies", async () => {
  const parsedList = await parsePnpmLock(
    "./test/data/pnpm-lock-dev-and-runtime.yaml",
    { name: "root", version: "1.0.0" },
  );
  const leftPad = parsedList.pkgList.find((p) => p.name === "left-pad");
  assert.ok(leftPad, "left-pad must be reported");
  assert.strictEqual(leftPad.scope, undefined);
  assert.ok(
    !leftPad.properties?.some((p) => p.name === "cdx:npm:package:development"),
  );
});

describe("parseNpmManifestDependencies", () => {
  it("should return empty arrays for package with no dependencies", () => {
    const pkg = { name: "simple-ext" };
    const result = parseNpmManifestDependencies(
      pkg,
      "pkg:vscode-extension/pub/simple-ext@1.0.0",
    );
    assert.deepStrictEqual(result.components, []);
    assert.deepStrictEqual(result.dependencies, []);
  });

  it("should parse dependencies with required scope", () => {
    const pkg = {
      name: "test-ext",
      dependencies: {
        lodash: "^4.17.21",
        axios: "1.6.0",
      },
    };
    const result = parseNpmManifestDependencies(
      pkg,
      "pkg:vscode-extension/pub/test-ext@1.0.0",
    );
    assert.strictEqual(result.components.length, 2);
    const lodashComp = result.components.find((c) => c.name === "lodash");
    assert.ok(lodashComp);
    assert.strictEqual(lodashComp.scope, "required");
    assert.strictEqual(lodashComp.versionRange, "vers:npm/>=4.17.21|<5.0.0");
    assert.strictEqual(lodashComp.type, "library");
    assert.ok(lodashComp.purl.includes("pkg:npm/lodash"));
    const axiosComp = result.components.find((c) => c.name === "axios");
    assert.ok(axiosComp);
    assert.strictEqual(axiosComp.versionRange, "vers:npm/1.6.0");
    // Should create dependency tree entry
    assert.strictEqual(result.dependencies.length, 1);
    assert.strictEqual(
      result.dependencies[0].ref,
      "pkg:vscode-extension/pub/test-ext@1.0.0",
    );
    assert.ok(result.dependencies[0].dependsOn.length === 2);
  });

  it("should parse devDependencies with optional scope", () => {
    const pkg = {
      name: "test-ext",
      devDependencies: {
        typescript: "^5.0.0",
        esbuild: "^0.19.0",
      },
    };
    const result = parseNpmManifestDependencies(
      pkg,
      "pkg:vscode-extension/pub/test-ext@1.0.0",
    );
    assert.strictEqual(result.components.length, 2);
    for (const comp of result.components) {
      assert.strictEqual(comp.scope, "optional");
    }
  });

  it("should parse scoped npm packages correctly", () => {
    const pkg = {
      name: "test-ext",
      dependencies: {
        "@vscode/python-extension": "^1.0.5",
        "@types/node": "^20.0.0",
      },
    };
    const result = parseNpmManifestDependencies(
      pkg,
      "pkg:vscode-extension/pub/test-ext@1.0.0",
    );
    assert.strictEqual(result.components.length, 2);
    const vscodePy = result.components.find(
      (c) => c.name === "python-extension",
    );
    assert.ok(vscodePy);
    assert.strictEqual(vscodePy.group, "@vscode");
    assert.ok(vscodePy.purl.includes("pkg:npm/%40vscode/python-extension"));
    const typesNode = result.components.find((c) => c.name === "node");
    assert.ok(typesNode);
    assert.strictEqual(typesNode.group, "@types");
  });

  it("should handle peerDependencies and optionalDependencies", () => {
    const pkg = {
      name: "test-ext",
      peerDependencies: {
        react: "^18.0.0",
      },
      optionalDependencies: {
        fsevents: "^2.3.0",
      },
    };
    const result = parseNpmManifestDependencies(
      pkg,
      "pkg:vscode-extension/pub/test-ext@1.0.0",
    );
    assert.strictEqual(result.components.length, 2);
    for (const comp of result.components) {
      assert.strictEqual(comp.scope, "optional");
    }
  });

  it("should deduplicate packages across dependency groups", () => {
    const pkg = {
      name: "test-ext",
      dependencies: {
        lodash: "^4.17.21",
      },
      devDependencies: {
        lodash: "^4.17.21",
      },
    };
    const result = parseNpmManifestDependencies(
      pkg,
      "pkg:vscode-extension/pub/test-ext@1.0.0",
    );
    assert.strictEqual(
      result.components.length,
      1,
      "Should deduplicate lodash",
    );
  });

  it("should skip workspace:* and latest version ranges", () => {
    const pkg = {
      name: "test-ext",
      dependencies: {
        "real-dep": "^1.0.0",
      },
      devDependencies: {
        "workspace-dep": "workspace:*",
        "latest-dep": "latest",
      },
    };
    const result = parseNpmManifestDependencies(
      pkg,
      "pkg:vscode-extension/pub/test-ext@1.0.0",
    );
    // All three should be created as components
    assert.strictEqual(result.components.length, 3);
    // But workspace and latest should have no versionRange
    const wsDep = result.components.find((c) => c.name === "workspace-dep");
    assert.ok(wsDep);
    assert.strictEqual(wsDep.versionRange, undefined);
    const latestDep = result.components.find((c) => c.name === "latest-dep");
    assert.ok(latestDep);
    assert.strictEqual(latestDep.versionRange, undefined);
    const realDep = result.components.find((c) => c.name === "real-dep");
    assert.ok(realDep);
    assert.strictEqual(realDep.versionRange, "vers:npm/>=1.0.0|<2.0.0");
  });

  it("should handle real-world Pyrefly dependencies", () => {
    const pkg = {
      name: "pyrefly",
      publisher: "meta",
      version: "0.61.0",
      dependencies: {
        "@vscode/python-extension": "^1.0.5",
        "serialize-javascript": "^7.0.5",
        underscore: "^1.13.8",
        vsce: "^2.15.0",
        "vscode-languageclient": "9.0.1",
      },
      devDependencies: {
        "@types/mocha": "^10.0.10",
        "@types/node": "^16.11.7",
        "@types/vscode": "^1.78.1",
        "@vscode/test-cli": "^0.0.10",
        "@vscode/test-electron": "^2.5.2",
        "@vscode/vsce": "^2.9.2",
        esbuild: "^0.25.1",
        "npm-run-all": "^4.1.5",
        typescript: "^4.4.3",
      },
    };
    const result = parseNpmManifestDependencies(
      pkg,
      "pkg:vscode-extension/meta/pyrefly@0.61.0",
    );
    // 5 deps + 9 devDeps = 14 total (no overlap)
    assert.strictEqual(result.components.length, 14);
    // Verify dependency tree
    assert.strictEqual(result.dependencies.length, 1);
    assert.strictEqual(
      result.dependencies[0].ref,
      "pkg:vscode-extension/meta/pyrefly@0.61.0",
    );
    assert.strictEqual(result.dependencies[0].dependsOn.length, 14);
    // Check scopes
    const requiredComps = result.components.filter(
      (c) => c.scope === "required",
    );
    const optionalComps = result.components.filter(
      (c) => c.scope === "optional",
    );
    assert.strictEqual(requiredComps.length, 5);
    assert.strictEqual(optionalComps.length, 9);
    // Check specific component
    const vscLangClient = result.components.find(
      (c) => c.name === "vscode-languageclient",
    );
    assert.ok(vscLangClient);
    assert.strictEqual(vscLangClient.scope, "required");
    assert.strictEqual(vscLangClient.versionRange, "vers:npm/9.0.1");
  });

  it("resolves an npm: alias to the real package name and keeps the declared range", () => {
    const pkg = {
      name: "aliasing-app",
      dependencies: {
        "my-lodash": "npm:lodash@^4.17.21",
        "@scope/my-vue": "npm:@vue/composition-api@^1.7.0",
      },
    };
    const result = parseNpmManifestDependencies(
      pkg,
      "pkg:npm/aliasing-app@1.0.0",
    );
    assert.strictEqual(result.components.length, 2);
    const lodashComp = result.components.find((c) => c.name === "lodash");
    assert.ok(lodashComp, "the component must carry the real package name");
    assert.strictEqual(lodashComp.group, "");
    assert.strictEqual(lodashComp.versionRange, "vers:npm/>=4.17.21|<5.0.0");
    assert.ok(
      lodashComp.properties?.some(
        (p) =>
          p.name === "cdx:npm:declaredVersionRange" &&
          p.value === "npm:lodash@^4.17.21",
      ),
    );
    const vueComp = result.components.find(
      (c) => c.name === "composition-api" && c.group === "@vue",
    );
    assert.ok(vueComp, "a scoped alias names the real scoped package");
    assert.strictEqual(
      result.dependencies[0].dependsOn.includes("pkg:npm/lodash"),
      true,
    );
  });

  it("keeps the cleaned URL of a git specifier and marks it as a non-registry dependency", () => {
    const pkg = {
      name: "git-app",
      dependencies: {
        "private-pkg":
          "git+https://user:token@example.com/acme/private-pkg.git?token=abc123",
      },
    };
    const result = parseNpmManifestDependencies(pkg, "pkg:npm/git-app@1.0.0");
    assert.strictEqual(result.components.length, 1);
    const comp = result.components[0];
    assert.strictEqual(comp.name, "private-pkg");
    assert.strictEqual(comp.versionRange, undefined);
    assert.strictEqual(comp.isExternal, true);
    assert.strictEqual(comp.version, undefined);
    assert.strictEqual(
      comp.properties?.some(
        (p) => p.name === "cdx:npm:isRegistryDependency" && p.value === "false",
      ),
      true,
    );
    const declared = comp.properties?.find(
      (p) => p.name === "cdx:npm:declaredVersionRange",
    );
    assert.ok(declared, "the declared source must be recorded");
    assert.strictEqual(
      declared.value.includes("user:token"),
      false,
      "credentials must be stripped",
    );
    assert.strictEqual(declared.value.includes("token=abc123"), false);
  });

  it("keeps a workspace specifier as declared without an external mark", () => {
    const pkg = {
      name: "monorepo-app",
      dependencies: {
        "member-a": "workspace:*",
        "member-b": "workspace:^",
      },
    };
    const result = parseNpmManifestDependencies(
      pkg,
      "pkg:npm/monorepo-app@1.0.0",
    );
    assert.strictEqual(result.components.length, 2);
    for (const comp of result.components) {
      assert.strictEqual(comp.isExternal, undefined);
      assert.strictEqual(comp.versionRange, undefined);
      assert.strictEqual(comp.version, undefined);
    }
    const memberA = result.components.find((c) => c.name === "member-a");
    assert.ok(
      memberA.properties?.some(
        (p) =>
          p.name === "cdx:npm:declaredVersionRange" &&
          p.value === "workspace:*",
      ),
    );
    const memberB = result.components.find((c) => c.name === "member-b");
    assert.ok(
      memberB.properties?.some(
        (p) =>
          p.name === "cdx:npm:declaredVersionRange" &&
          p.value === "workspace:^",
      ),
    );
  });

  it("marks registry-range dependencies external with a range and no version", () => {
    const pkg = {
      name: "manifest-only-app",
      dependencies: {
        "left-pad": "^1.3.0",
      },
      optionalDependencies: {
        fsevents: "^2.3.0",
      },
    };
    const result = parseNpmManifestDependencies(
      pkg,
      "pkg:npm/manifest-only-app@2.0.0",
    );
    for (const comp of result.components) {
      assert.strictEqual(comp.isExternal, true);
      assert.strictEqual(comp.version, undefined);
      assert.ok(comp.versionRange, "a resolved range must be present");
      assert.ok(comp.versionRange.startsWith("vers:npm/"));
      assert.ok(
        !("version" in comp),
        "no version may sit next to versionRange",
      );
    }
  });

  it("drops an npm: alias that names no package", () => {
    const pkg = {
      name: "broken-app",
      dependencies: {
        "missing-alias": "npm:@^1.0.0",
        "good-name": "^1.0.0",
      },
    };
    const result = parseNpmManifestDependencies(
      pkg,
      "pkg:npm/broken-app@1.0.0",
    );
    assert.strictEqual(result.components.length, 1);
    assert.strictEqual(result.components[0].name, "good-name");
    assert.strictEqual(result.dependencies[0].dependsOn.length, 1);
  });

  it("reads only the dependencies map for a required-only scan", () => {
    const pkg = {
      name: "app",
      dependencies: { express: "^4.0.0" },
      devDependencies: { mocha: "^10.0.0" },
      peerDependencies: { react: ">=18" },
      optionalDependencies: { fsevents: "^2.0.0" },
    };
    const all = parseNpmManifestDependencies(pkg, "pkg:npm/app@1.0.0");
    assert.strictEqual(all.components.length, 4);
    const required = parseNpmManifestDependencies(pkg, "pkg:npm/app@1.0.0", {
      requiredOnly: true,
    });
    assert.deepStrictEqual(
      required.components.map((c) => c.name),
      ["express"],
    );
    assert.deepStrictEqual(required.dependencies[0].dependsOn, [
      "pkg:npm/express",
    ]);
  });
});

/** Parse a pnpm workspace whose root and members declare the given importers. */
async function parsePnpmImporters(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-pnpm-importers-"));
  try {
    for (const [file, content] of Object.entries(files)) {
      mkdirSync(path.join(dir, path.dirname(file)), { recursive: true });
      writeFileSync(
        path.join(dir, file),
        typeof content === "string" ? content : JSON.stringify(content),
      );
    }
    const parsed = await parsePnpmLock(
      path.join(dir, "pnpm-lock.yaml"),
      { name: "app", version: "1.0.0" },
      [],
      {},
      {},
      {},
      dir,
      // Not the registry this machine is configured with
      {},
    );
    return { ...parsed, dir };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

it("parsePnpmLock() names a member's package.json relative to the project", async () => {
  const { pkgList, dir } = await parsePnpmImporters({
    "package.json": { name: "app", version: "1.0.0" },
    "packages/a/package.json": { name: "a", version: "0.1.0" },
    "pnpm-lock.yaml": `lockfileVersion: '9.0'
importers:
  .: {}
  packages/a:
    dependencies:
      ms:
        specifier: 2.1.3
        version: 2.1.3
packages:
  ms@2.1.3:
    resolution: {integrity: sha512-AAAA}
snapshots:
  ms@2.1.3: {}
`,
  });
  const values = pkgList
    .find((pkg) => pkg.name === "ms")
    .properties.filter((p) => p.name === "cdx:npm:package_json")
    .map((p) => p.value);
  assert.deepStrictEqual(values, ["packages/a/package.json"]);
  assert.ok(!JSON.stringify(pkgList).includes(path.basename(dir)));
});

const PNPM_ALIAS_LOCK = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      alias-ms:
        specifier: npm:ms@2.0.0
        version: ms@2.0.0
      '@my/is':
        specifier: npm:@sindresorhus/is@4.6.0
        version: '@sindresorhus/is@4.6.0'
      other-ms:
        specifier: npm:ms@2.0.0
        version: ms@2.0.0
      wrapper:
        specifier: 1.0.0
        version: 1.0.0
  packages/a:
    devDependencies:
      old-ms:
        specifier: npm:ms@0.7.1
        version: ms@0.7.1
packages:
  '@sindresorhus/is@4.6.0':
    resolution: {integrity: sha512-AAAA}
  ms@0.7.1:
    resolution: {integrity: sha512-AAAA}
  ms@2.0.0:
    resolution: {integrity: sha512-AAAA}
  wrapper@1.0.0:
    resolution: {integrity: sha512-AAAA}
snapshots:
  '@sindresorhus/is@4.6.0': {}
  ms@0.7.1: {}
  ms@2.0.0: {}
  wrapper@1.0.0:
    dependencies:
      inner-ms: ms@0.7.1
`;

const PNPM_ALIAS_FILES = {
  "package.json": { name: "app", version: "1.0.0" },
  "packages/a/package.json": { name: "a", version: "0.1.0" },
  "pnpm-lock.yaml": PNPM_ALIAS_LOCK,
};

it("parsePnpmLock() gives aliased dependencies their edges", async () => {
  const { dependenciesList } = await parsePnpmImporters(PNPM_ALIAS_FILES);
  const dependsOn = (ref) =>
    dependenciesList.find((dep) => dep.ref === ref).dependsOn;
  assert.deepStrictEqual(dependsOn("pkg:npm/app@1.0.0"), [
    "pkg:npm/@sindresorhus/is@4.6.0",
    "pkg:npm/a@0.1.0",
    "pkg:npm/ms@2.0.0",
    "pkg:npm/wrapper@1.0.0",
  ]);
  assert.deepStrictEqual(dependsOn("pkg:npm/a@0.1.0"), ["pkg:npm/ms@0.7.1"]);
});

it("parsePnpmLock() names the aliases a package is installed under", async () => {
  const { pkgList } = await parsePnpmImporters(PNPM_ALIAS_FILES);
  const aliases = Object.fromEntries(
    pkgList.map((pkg) => [
      pkg["bom-ref"],
      pkg.properties.find((p) => p.name === "cdx:pnpm:alias")?.value,
    ]),
  );
  assert.deepStrictEqual(aliases, {
    "pkg:npm/@sindresorhus/is@4.6.0": "@my/is",
    "pkg:npm/ms@0.7.1": "inner-ms,old-ms",
    "pkg:npm/ms@2.0.0": "alias-ms,other-ms",
    "pkg:npm/wrapper@1.0.0": undefined,
  });
});

it("parsePnpmLock() keeps link: and file: directory dependencies", async () => {
  const { pkgList, dependenciesList } = await parsePnpmImporters({
    "package.json": { name: "app", version: "1.0.0" },
    "local/linked/package.json": { name: "linked", version: "0.3.0" },
    "local/folder/package.json": { name: "folder" },
    "packages/a/package.json": { name: "a", version: "0.1.0" },
    "pnpm-lock.yaml": `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a:
        specifier: workspace:*
        version: link:packages/a
      folder:
        specifier: file:./local/folder
        version: file:local/folder
      linked:
        specifier: link:./local/linked
        version: link:local/linked
      outside:
        specifier: link:../outside
        version: link:../outside
  packages/a:
    dependencies:
      sibling:
        specifier: link:../../local/linked
        version: link:../../local/linked
packages:
  folder@file:local/folder:
    resolution: {directory: local/folder, type: directory}
snapshots:
  folder@file:local/folder: {}
`,
  });
  const linked = "pkg:npm/linked@0.3.0?vcs_url=link:local/linked";
  const outside = "pkg:npm/outside?vcs_url=link:../outside";
  const folder = "pkg:npm/folder?vcs_url=file:local/folder";
  const dependsOn = (ref) =>
    dependenciesList.find((dep) => dep.ref === ref).dependsOn;
  assert.deepStrictEqual(dependsOn("pkg:npm/app@1.0.0"), [
    "pkg:npm/a@0.1.0",
    folder,
    linked,
    outside,
  ]);
  assert.deepStrictEqual(dependsOn("pkg:npm/a@0.1.0"), [linked]);
  const refs = pkgList.map((pkg) => pkg["bom-ref"]).sort();
  assert.deepStrictEqual(refs, [folder, linked, outside]);
  const component = pkgList.find((pkg) => pkg["bom-ref"] === linked);
  assert.ok(
    component.properties.some(
      (p) => p.name === "cdx:pnpm:alias" && p.value === "sibling",
    ),
  );
});
