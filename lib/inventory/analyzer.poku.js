import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL, URL } from "node:url";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { createCryptoCertsBom } from "../cli/managedBom.js";
import {
  analyzeJsCapabilitiesFile,
  analyzeJsCryptoFile,
  analyzeJsCryptoSource,
  analyzeSuspiciousJsFile,
  analyzeSuspiciousJsSource,
  detectExtensionCapabilities,
  detectJsCryptoInventory,
  detectMcpInventory,
  detectPythonMcpInventory,
  findJSImportsExports,
} from "./analyzer.js";
import { getScopedStaticValueByName } from "./analyzerScope.js";
import { collectSourceCryptoComponents } from "./cbomutils.js";

const baseTempDir = mkdtempSync(join(tmpdir(), "cdxgen-analyzer-poku-"));

process.on("exit", () => {
  rmSync(baseTempDir, { recursive: true, force: true });
});

const createProject = (subDirName, entryContent) => {
  const projectDir = join(baseTempDir, subDirName);
  mkdirSync(projectDir, { recursive: true });
  writeFileSync(join(projectDir, "index.js"), entryContent, {
    encoding: "utf-8",
  });
  return projectDir;
};

const createProjectFromFixture = (subDirName, fixtureFileName) => {
  const projectDir = join(baseTempDir, subDirName);
  mkdirSync(projectDir, { recursive: true });
  const fixturePath = new URL(
    `../../test/data/${fixtureFileName}`,
    import.meta.url,
  );
  copyFileSync(fixturePath, join(projectDir, fixtureFileName));
  return projectDir;
};

const createProjectFiles = (subDirName, fileMap) => {
  const projectDir = join(baseTempDir, subDirName);
  mkdirSync(projectDir, { recursive: true });
  for (const [fileName, content] of Object.entries(fileMap)) {
    const fullPath = join(projectDir, fileName);
    mkdirSync(dirname(fullPath), { recursive: true });
    writeFileSync(fullPath, content, { encoding: "utf-8" });
  }
  return projectDir;
};

function getProp(obj, name) {
  return obj?.properties?.find((property) => property.name === name)?.value;
}

function normalizePathForAssertion(filePath) {
  return String(filePath || "").replaceAll("\\", "/");
}

describe("findJSImportsExports() wasm and wasi detection", () => {
  it("captures wasm exports from WebAssembly.instantiate() flow", async () => {
    const projectDir = createProject(
      "instantiate-flow",
      `import fs from "node:fs/promises";
const wasmBuffer = await fs.readFile("./add.wasm");
const wasmModule = await WebAssembly.instantiate(wasmBuffer);
const { add } = wasmModule.instance.exports;
console.log(add(5, 6));
`,
    );

    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(allImports["add.wasm"], "expected add.wasm to be discovered");
    const occurrences = Array.from(allImports["add.wasm"]);
    assert.ok(
      occurrences.some((occ) => occ.importedModules?.includes("add")),
      "expected add export symbol to be tracked",
    );
    const addOccurrence = occurrences.find((occ) =>
      occ.importedModules?.includes("add"),
    );
    assert.ok(addOccurrence, "expected add symbol occurrence to exist");
    assert.ok(
      normalizePathForAssertion(addOccurrence.fileName).endsWith("index.js"),
      "expected source filename to be tracked",
    );
    assert.strictEqual(addOccurrence.lineNumber, 4);
    assert.strictEqual(typeof addOccurrence.columnNumber, "number");
    assert.ok(addOccurrence.columnNumber >= 0);
  });

  it("captures wasm exports from instantiateStreaming(fetch(new URL(...)))", async () => {
    const projectDir = createProject(
      "streaming-flow",
      `const { instance } = await WebAssembly.instantiateStreaming(
  fetch(new URL("./stream.wasm", import.meta.url)),
);
const { run } = instance.exports;
console.log(run());
`,
    );

    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(
      allImports["stream.wasm"],
      "expected stream.wasm to be discovered",
    );
    const occurrences = Array.from(allImports["stream.wasm"]);
    assert.ok(
      occurrences.some((occ) => occ.importedModules?.includes("run")),
      "expected run export symbol to be tracked",
    );
  });

  it("does not treat arbitrary function calls with .wasm literals as wasm imports", async () => {
    const projectDir = createProject(
      "non-wasm-callee",
      `doSomething("./ignored.wasm");
`,
    );

    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(
      !allImports["./ignored.wasm"] && !allImports["ignored.wasm"],
      "expected non-wasm callee usage to be ignored",
    );
  });

  it("resolves a repeatedly read wasm path against each file that loads it", async () => {
    const wasmReads = (...exportNames) =>
      `const result = await WebAssembly.instantiate(fetch("./mod.wasm"));
${exportNames.map((name) => `const { ${name} } = result.instance.exports;`).join("\n")}
`;
    const projectDir = createProjectFiles("repeated-wasm-reads", {
      "index.js": wasmReads("a", "b"),
      "sub/other.js": wasmReads("c", "d"),
    });

    const { allImports } = await findJSImportsExports(projectDir, true);
    const readExports = (wasmPath) =>
      Array.from(allImports[wasmPath] || []).flatMap(
        (occ) => occ.importedModules,
      );
    assert.deepStrictEqual(readExports("mod.wasm"), ["a", "b"]);
    assert.deepStrictEqual(readExports(join("sub", "mod.wasm")), ["c", "d"]);
  });

  it("captures wasi constructor and lifecycle API usage", async () => {
    const projectDir = createProject(
      "wasi-flow",
      `import { WASI } from "node:wasi";
const wasi = new WASI({ version: "preview1" });
wasi.initialize(instance);
`,
    );

    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(allImports["node:wasi"], "expected node:wasi to be discovered");
    const occurrences = Array.from(allImports["node:wasi"]);
    assert.ok(
      occurrences.some((occ) => occ.importedModules?.includes("WASI")),
      "expected WASI usage to be tracked",
    );
    assert.ok(
      occurrences.some((occ) => occ.importedModules?.includes("initialize")),
      "expected initialize API usage to be tracked",
    );
  });

  it("captures wasi constructor alias invoked without new", async () => {
    const projectDir = createProject(
      "wasi-call-alias-flow",
      `import { WASI as WasiCtor } from "node:wasi";
const wasi = WasiCtor({ version: "preview1" });
wasi.start(instance);
`,
    );

    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(allImports["node:wasi"], "expected node:wasi to be discovered");
    const occurrences = Array.from(allImports["node:wasi"]);
    assert.ok(
      occurrences.some((occ) => occ.importedModules?.includes("WASI")),
      "expected WASI constructor alias usage to be tracked",
    );
    assert.ok(
      occurrences.some((occ) => occ.importedModules?.includes("start")),
      "expected start API usage to be tracked",
    );
  });

  it("detects wasm import/export functions from libmagic wrapper fixture", async () => {
    const projectDir = createProjectFromFixture(
      "libmagic-wrapper",
      "libmagic-wrapper.js",
    );

    const { allImports, allExports } = await findJSImportsExports(
      projectDir,
      false,
    );
    assert.ok(allImports.fs, "expected fs require import to be detected");
    assert.ok(
      allImports.crypto,
      "expected crypto require import to be detected",
    );
    assert.ok(
      allImports["libmagic-wrapper.wasm"],
      "expected libmagic-wrapper.wasm to be detected",
    );
    assert.ok(
      allExports["libmagic-wrapper.wasm"],
      "expected libmagic-wrapper.wasm exports to be detected",
    );

    const wasmImportOccurrences = Array.from(
      allImports["libmagic-wrapper.wasm"],
    );
    const wasmExportOccurrences = Array.from(
      allExports["libmagic-wrapper.wasm"],
    );

    assert.ok(
      wasmImportOccurrences.some(
        (occ) =>
          normalizePathForAssertion(occ.fileName).endsWith(
            "libmagic-wrapper.js",
          ) &&
          typeof occ.lineNumber === "number" &&
          typeof occ.columnNumber === "number",
      ),
      "expected wasm import occurrences to include source location metadata",
    );

    const importedModules = new Set(
      wasmImportOccurrences.flatMap((occ) => occ.importedModules || []),
    );
    for (const expectedImportedModule of [
      "free",
      "malloc",
      "magic_wrapper_load",
      "magic_wrapper_detect",
      "_emscripten_stack_restore",
      "_emscripten_stack_alloc",
      "emscripten_stack_get_current",
      "memory",
      "__indirect_function_table",
    ]) {
      assert.ok(
        importedModules.has(expectedImportedModule),
        `expected imported wasm symbol ${expectedImportedModule}`,
      );
    }

    const exportedModules = new Set(
      wasmExportOccurrences.flatMap((occ) => occ.exportedModules || []),
    );
    for (const expectedExportedModule of [
      "_free",
      "_malloc",
      "_magic_wrapper_load",
      "_magic_wrapper_detect",
    ]) {
      assert.ok(
        exportedModules.has(expectedExportedModule),
        `expected exported wasm symbol ${expectedExportedModule}`,
      );
    }
  });

  it("attributes wasmExports assignments to each of a few wasm paths", async () => {
    const projectDir = createProject(
      "wasm-exports-few-paths",
      `fetch("a.wasm");
fetch("b.wasm");
_run = wasmExports.run;
`,
    );

    const { allImports, allExports } = await findJSImportsExports(
      projectDir,
      false,
    );
    for (const wasmPath of ["a.wasm", "b.wasm"]) {
      assert.ok(
        Array.from(allImports[wasmPath] || []).some((occ) =>
          occ.importedModules?.includes("run"),
        ),
        `expected run to be imported from ${wasmPath}`,
      );
      assert.ok(
        Array.from(allExports[wasmPath] || []).some((occ) =>
          occ.exportedModules?.includes("_run"),
        ),
        `expected _run to be exported for ${wasmPath}`,
      );
    }
  });

  it("does not multiply wasmExports assignments by many wasm paths", async () => {
    const pathCount = 200;
    const loads = Array.from(
      { length: pathCount },
      (_, i) => `fetch("m${i}.wasm");`,
    ).join("\n");
    const projectDir = createProject(
      "wasm-exports-many-paths",
      `${loads}\n${"_run = wasmExports.run;\n".repeat(pathCount)}`,
    );

    const { allImports, allExports } = await findJSImportsExports(
      projectDir,
      false,
    );
    let occurrenceCount = 0;
    for (let i = 0; i < pathCount; i++) {
      assert.ok(allImports[`m${i}.wasm`], `expected m${i}.wasm to be found`);
      occurrenceCount += allImports[`m${i}.wasm`].size;
      assert.ok(
        !allExports[`m${i}.wasm`],
        `expected no export attribution for m${i}.wasm`,
      );
    }
    // One occurrence per load. Attributing every assignment to every path
    // would record 2 * 200 * 200 more.
    assert.ok(
      occurrenceCount <= pathCount * 2,
      `expected occurrences to stay linear, got ${occurrenceCount}`,
    );
  });

  it("honors exclude globs during JS import/export discovery", async () => {
    const projectDir = createProjectFiles("imports-with-excludes", {
      "src/index.js":
        "import { readFileSync } from 'node:fs';\nvoid readFileSync;\n",
      "test/ignored.js": "import net from 'node:net';\nvoid net;\n",
      "node_modules/demo/index.js": "import tls from 'node:tls';\nvoid tls;\n",
    });

    const { allImports } = await findJSImportsExports(projectDir, {
      deep: true,
      exclude: ["**/test/**", "**/node_modules/**"],
    });

    assert.ok(allImports["node:fs"]);
    assert.equal(allImports["node:net"], undefined);
    assert.equal(allImports["node:tls"], undefined);
  });

  it("matches extglob and repeated wildcard excludes without backtracking", async () => {
    const projectDir = createProjectFiles("imports-with-extglob-excludes", {
      "src/index.js":
        "import { readFileSync } from 'node:fs';\nvoid readFileSync;\n",
      "legacy/old.js": "import net from 'node:net';\nvoid net;\n",
      "vendor/old.js": "import dns from 'node:dns';\nvoid dns;\n",
      "spring-boot-starter-data-jpa-3.2.1-sources.js":
        "import tls from 'node:tls';\nvoid tls;\n",
    });

    const { allImports } = await findJSImportsExports(projectDir, {
      exclude: [
        "+(legacy|vendor)/**",
        "**/+(?|?|?|?|?|?|?|?|?|?)Z",
        "**/*?*?*?*?*?*?*?*?*?*?Z",
        ".",
      ],
    });

    assert.ok(allImports["node:fs"]);
    assert.ok(allImports["node:tls"]);
    assert.equal(allImports["node:net"], undefined);
    assert.equal(allImports["node:dns"], undefined);
  });

  it("applies relative, absolute and trailing-slash excludes", async () => {
    const projectDir = createProjectFiles("imports-with-plain-excludes", {
      "src/index.js":
        "import { readFileSync } from 'node:fs';\nvoid readFileSync;\n",
      "legacy/old.js": "import net from 'node:net';\nvoid net;\n",
      "vendor/old.js": "import dns from 'node:dns';\nvoid dns;\n",
      "lib/old.js": "import tls from 'node:tls';\nvoid tls;\n",
    });

    const { allImports } = await findJSImportsExports(projectDir, {
      exclude: [
        "legacy",
        "./vendor/**",
        `${projectDir.replaceAll("\\", "/")}/lib/`,
      ],
    });

    assert.ok(allImports["node:fs"]);
    assert.equal(allImports["node:net"], undefined);
    assert.equal(allImports["node:dns"], undefined);
    assert.equal(allImports["node:tls"], undefined);
  });

  it("skips a file at its first syntax error instead of collecting every error", async () => {
    const projectDir = createProjectFiles("imports-with-duplicate-labels", {
      "src/index.js":
        "import { readFileSync } from 'node:fs';\nvoid readFileSync;\n",
      "src/labels.js": `import net from 'node:net';\n${"a:".repeat(400)}net;\n`,
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["node:fs"]);
    assert.equal(allImports["node:net"], undefined);
  });
});

describe("findJSImportsExports() source phase and deferred imports", () => {
  it("keeps every import of a file that uses import source or import defer", async () => {
    const projectDir = createProjectFiles("phase-imports", {
      "src/app.ts": `import lodash from "lodash";
import source addModule from "./add.wasm";
import defer * as heavy from "heavy-lib";
const streamModule = await import.source("wasm-pkg");
const lazy = await import.defer("lazy-lib");
heavy.run(lodash.identity(addModule), streamModule, lazy);
`,
      "src/plain.js": `import defer * as metrics from "metrics-lib";
metrics.flush();
`,
    });

    const { allImports } = await findJSImportsExports(projectDir, false);
    const discovered = new Set(
      Object.keys(allImports).map(normalizePathForAssertion),
    );

    for (const name of [
      "lodash",
      "src/add.wasm",
      "heavy-lib",
      "wasm-pkg",
      "lazy-lib",
      "metrics-lib",
    ]) {
      assert.ok(discovered.has(name), `expected ${name} to be discovered`);
    }
    const heavy = Array.from(allImports["heavy-lib"]);
    assert.ok(
      heavy.some(
        (occ) =>
          normalizePathForAssertion(occ.fileName).endsWith("src/app.ts") &&
          occ.lineNumber === 3,
      ),
      "expected the import defer declaration to be located",
    );
  });
});

describe("findJSImportsExports() Angular occurrence evidence", () => {
  it("captures Angular workspace builder, polyfill, style, script, plugin, and schematic package references", async () => {
    const projectDir = createProjectFiles("angular-workspace-evidence", {
      "angular.json": JSON.stringify({
        projects: {
          app: {
            architect: {
              build: {
                builder: "@angular-devkit/build-angular:application",
                options: {
                  polyfills: ["zone.js", "@angular/localize/init"],
                  scripts: ["node_modules/jquery/dist/jquery.js"],
                  styles: [
                    "src/styles.scss",
                    "node_modules/bootstrap/dist/css/bootstrap.css",
                    {
                      input:
                        "node_modules/@fortawesome/fontawesome-free/css/all.css",
                    },
                  ],
                },
              },
              serve: {
                executor: "@nx/angular:dev-server",
              },
              test: {
                builder: "@angular-devkit/build-angular:karma",
              },
              e2e: {
                builder: "@angular-devkit/build-angular:protractor",
              },
              package: {
                builder: "@angular-devkit/build-ng-packagr:build",
              },
              modernBuild: {
                builder: "@angular/build:application",
              },
            },
            schematics: {
              "@schematics/angular:component": {
                style: "scss",
              },
            },
          },
        },
        plugins: ["@angular-eslint/builder"],
      }),
      "src/app/app.component.ts":
        "import { Component } from '@angular/core';\n@Component({ template: '<router-outlet />' })\nexport class AppComponent {}\n",
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    for (const expectedPackage of [
      "@angular-devkit/build-angular",
      "@angular-eslint/builder",
      "@angular/build",
      "@angular/compiler-cli",
      "@angular/localize",
      "@fortawesome/fontawesome-free",
      "@nx/angular",
      "@schematics/angular",
      "bootstrap",
      "jquery",
      "karma",
      "ng-packagr",
      "protractor",
      "typescript",
      "zone.js",
    ]) {
      assert.ok(
        allImports[expectedPackage],
        `expected ${expectedPackage} workspace evidence`,
      );
    }
    assert.equal(allImports["src"], undefined);
  });

  it("captures Angular resource metadata and legacy external loadChildren strings", async () => {
    const projectDir = createProjectFiles("angular-source-literal-evidence", {
      "src/app/app.module.ts": `import { NgModule } from "@angular/core";
import { RouterModule } from "@angular/router";

@NgModule({
  imports: [
    RouterModule.forRoot([
      { path: "legacy", loadChildren: "@acme/legacy-feature#LegacyFeatureModule" },
      { path: "local", loadChildren: "./local/local.module#LocalModule" },
    ]),
  ],
})
export class AppModule {}
`,
      "src/app/app.component.ts": `import { Component } from "@angular/core";

@Component({
  selector: "app-root",
  templateUrl: "./app.component.html",
  styleUrls: ["./app.component.scss"],
})
export class AppComponent {}
`,
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["@acme/legacy-feature"]);
    assert.ok(
      Object.keys(allImports).some((importName) =>
        normalizePathForAssertion(importName).endsWith(
          "src/app/local/local.module",
        ),
      ),
    );
    assert.ok(
      Object.keys(allImports).some((importName) =>
        normalizePathForAssertion(importName).endsWith(
          "src/app/app.component.html",
        ),
      ),
    );
    assert.ok(
      Object.keys(allImports).some((importName) =>
        normalizePathForAssertion(importName).endsWith(
          "src/app/app.component.scss",
        ),
      ),
    );
  });

  it("captures Angular package script and test config package evidence", async () => {
    const projectDir = createProjectFiles("angular-script-config-evidence", {
      "package.json": JSON.stringify({
        scripts: {
          start: "ng serve",
          test: "ng test",
          e2e: "ng e2e",
          "ng-lint": "ng lint",
          compile: "tsc -p tsconfig.json && ngc -p tsconfig.app.json",
          lint: "tslint --project tslint.json",
          analyze: "webpack-bundle-analyzer dist/stats.json",
          docs: "typedoc src/public-api.ts",
          clean: "rimraf dist",
        },
      }),
      "src/app/app.component.ts":
        "import { Component } from '@angular/core';\n@Component({ template: '<router-outlet />' })\nexport class AppComponent {}\n",
      "karma.conf.js": [
        "module.exports = function(config) {",
        "config.set({",
        "frameworks: ['jasmine', '@angular-devkit/build-angular'],",
        "browsers: ['ChromeHeadless'],",
        "reporters: ['progress', 'coverage-istanbul', 'html'],",
        "plugins: [require('karma-jasmine'), require('karma-chrome-launcher')],",
        "});",
        "};",
      ].join("\n"),
      "protractor.conf.js": [
        "require('ts-node/register');",
        "exports.config = { framework: 'jasmine' };",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    for (const expectedPackage of [
      "@angular/cli",
      "@angular/compiler-cli",
      "codelyzer",
      "jasmine-core",
      "jasminewd2",
      "karma",
      "karma-chrome-launcher",
      "karma-coverage-istanbul-reporter",
      "karma-jasmine",
      "karma-jasmine-html-reporter",
      "protractor",
      "rimraf",
      "ts-node",
      "tslint",
      "typedoc",
      "typescript",
      "webpack-bundle-analyzer",
    ]) {
      assert.ok(
        allImports[expectedPackage],
        `expected ${expectedPackage} script/config evidence`,
      );
    }
  });

  it("reads Karma lists up to their closing bracket", async () => {
    const projectDir = createProjectFiles("angular-karma-list-bodies", {
      "angular.json": "{}",
      "karma.conf.js": [
        "config.set({",
        "frameworks: [...(useJasmine ? ['jasmine'] : [])],",
        "browsers: [],",
        "browsers: [\n  'FirefoxHeadless',\n],",
        "reporters: ['progress'],",
        "customLaunchers: { ['Chrome']: {}, ['html']: {} },",
        "});",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    for (const expectedPackage of [
      "jasmine-core",
      "karma",
      "karma-firefox-launcher",
      "karma-jasmine",
    ]) {
      assert.ok(
        allImports[expectedPackage],
        `expected ${expectedPackage} config evidence`,
      );
    }
    assert.strictEqual(allImports["karma-chrome-launcher"], undefined);
    assert.strictEqual(allImports["karma-jasmine-html-reporter"], undefined);
  });

  it("scans Karma list openers without a closing bracket in linear time", async () => {
    const projectDir = createProjectFiles("angular-karma-unclosed-lists", {
      "angular.json": "{}",
      // Each opener used to be scanned to the end of the file
      "karma.conf.js": `${"browsers:[ ".repeat(30000)}'FirefoxHeadless'],\n`,
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["karma"]);
    assert.ok(allImports["karma-firefox-launcher"]);
    assert.strictEqual(allImports["karma-chrome-launcher"], undefined);
  });

  it("captures @angular/animations when platform-browser animations are imported", async () => {
    const projectDir = createProjectFiles("angular-animations-evidence", {
      "src/app/app.module.ts":
        "import { BrowserAnimationsModule } from '@angular/platform-browser/animations';\nvoid BrowserAnimationsModule;\n",
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["@angular/platform-browser/animations"]);
    assert.ok(allImports["@angular/animations"]);
  });

  it("captures AngularFire and platform-browser-dynamic implied package evidence", async () => {
    const projectDir = createProjectFiles("angular-import-implied-evidence", {
      "src/app/app.module.ts": [
        "import { platformBrowserDynamic } from '@angular/platform-browser-dynamic';",
        "import { AngularFireModule } from '@angular/fire';",
        "import { AngularFirestoreModule } from '@angular/fire/firestore';",
        "void platformBrowserDynamic;",
        "void AngularFireModule;",
        "void AngularFirestoreModule;",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["@angular/compiler"]);
    assert.ok(allImports.firebase);
  });

  it("captures Angular tsconfig helper, type, and transformer package evidence", async () => {
    const projectDir = createProjectFiles("angular-tsconfig-evidence", {
      "src/app/app.component.ts":
        "import { Component } from '@angular/core';\n@Component({ template: '<router-outlet />' })\nexport class AppComponent {}\n",
      "tsconfig.json": JSON.stringify({
        compilerOptions: {
          importHelpers: true,
          plugins: [{ transform: "ts-transformer-keys/transformer" }],
          types: ["jasmine", "node"],
        },
      }),
      "tsconfig.spec.json": [
        "{",
        "  // JSON with comments should still be parsed",
        '  "compilerOptions": { "types": ["jasminewd2"] }',
        "}",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    for (const expectedPackage of [
      "@types/jasmine",
      "@types/jasminewd2",
      "@types/node",
      "ts-transformer-keys",
      "tslib",
    ]) {
      assert.ok(
        allImports[expectedPackage],
        `expected ${expectedPackage} tsconfig evidence`,
      );
    }
  });

  it("strips Angular tsconfig comments around long blank and unclosed runs", async () => {
    // Large enough for a quadratic rescan of the runs to stall the suite.
    const projectDir = createProjectFiles("angular-tsconfig-comment-runs", {
      "src/app/app.component.ts":
        "import { Component } from '@angular/core';\n@Component({ template: '' })\nexport class AppComponent {}\n",
      "tsconfig.json": [
        "/* leading block */",
        "\n".repeat(100000),
        "  // a comment after a long run of blank lines",
        '{ "compilerOptions": { /* inline */ "types": ["jasmine"] } }',
      ].join("\n"),
      "tsconfig.spec.json": "/* ".repeat(100000),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["@types/jasmine"], "expected tsconfig evidence");
  });

  it("captures common Angular template selector package evidence", async () => {
    const routerLinkAttr = "routerLink";
    const ngIfAttr = "ngIf";
    const formGroupAttr = "formGroup";
    const formControlNameAttr = "formControlName";
    const matButtonAttr = "mat-button";
    const cdkDropListAttr = "cdkDropList";
    const projectDir = createProjectFiles("angular-template-evidence", {
      "src/app/app.component.ts":
        "import { Component } from '@angular/core';\n@Component({ templateUrl: './app.component.html' })\nexport class AppComponent {}\n",
      "src/app/app.component.html": [
        "<router-outlet />",
        `<a ${routerLinkAttr}="/home">Home</a>`,
        [
          "<section ",
          "*",
          ngIfAttr,
          '="ready">{{ total | async }}</section>',
        ].join(""),
        [
          "<form ",
          "[",
          formGroupAttr,
          ']="profileForm"><input ',
          formControlNameAttr,
          '="name" /></form>',
        ].join(""),
        `<button ${matButtonAttr}>Save</button>`,
        `<div ${cdkDropListAttr}></div>`,
        "<ion-button>Open</ion-button>",
        '<fa-icon [icon]="icon"></fa-icon>',
        "<ag-grid-angular></ag-grid-angular>",
        "<ng-select></ng-select>",
        "<ngx-charts-bar-vertical></ngx-charts-bar-vertical>",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    for (const expectedPackage of [
      "@angular/cdk",
      "@angular/common",
      "@angular/forms",
      "@angular/material",
      "@angular/router",
      "@fortawesome/angular-fontawesome",
      "@ionic/angular",
      "@ng-select/ng-select",
      "@swimlane/ngx-charts",
      "ag-grid-angular",
    ]) {
      assert.ok(
        allImports[expectedPackage],
        `expected ${expectedPackage} template evidence`,
      );
      const occurrences = Array.from(allImports[expectedPackage]);
      assert.ok(
        occurrences.some((occurrence) =>
          normalizePathForAssertion(occurrence.fileName).endsWith(
            "src/app/app.component.html",
          ),
        ),
      );
    }
  });

  it("does not treat unrelated project.json files as Angular workspace evidence", async () => {
    const projectDir = createProjectFiles("non-angular-project-json", {
      "project.json": JSON.stringify({
        targets: {
          build: {
            executor: "@nx/react:build",
          },
        },
      }),
      "src/index.ts": "import React from 'react';\nvoid React;\n",
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports.react);
    assert.equal(allImports["@nx/react"], undefined);
  });
});

describe("analyzer traversals", () => {
  it("do not build Babel scopes", async () => {
    // Scope tracking records every reference on its binding with a linear
    // search, which is quadratic in the references to one name, and no
    // visitor reads path.scope.
    const realTraverse = (await import("@babel/traverse")).default;
    const traverseOptions = [];
    const mockedAnalyzer = await esmock("./analyzer.js", {
      "@babel/traverse": {
        default: (ast, visitors) => {
          traverseOptions.push(visitors);
          return realTraverse(ast, visitors);
        },
      },
    });
    const projectDir = createProject(
      "no-scope-traversal",
      `import leftPad from "left-pad";
import { createHash } from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
createHash("sha256");
leftPad("a", 1);
chrome.downloads.download({});
`,
    );
    const entry = join(projectDir, "index.js");

    await mockedAnalyzer.findJSImportsExports(projectDir, false);
    mockedAnalyzer.analyzeSuspiciousJsFile(entry);
    mockedAnalyzer.analyzeJsCapabilitiesFile(entry);
    mockedAnalyzer.analyzeJsCryptoFile(entry);
    mockedAnalyzer.detectExtensionCapabilities(projectDir, false);
    mockedAnalyzer.detectMcpInventory(projectDir, false);

    assert.ok(traverseOptions.length >= 6, "expected six traversals");
    for (const visitors of traverseOptions) {
      assert.strictEqual(visitors.noScope, true);
    }
  });
});

describe("detectExtensionCapabilities()", () => {
  it("should detect extension capability signals from source usage", () => {
    const projectDir = createProject(
      "extension-capabilities",
      `chrome.scripting.executeScript({ target: { tabId: 1 }, files: ["inject.js"] });
chrome.bluetooth.getDevices(() => {});
chrome.downloads.download({ url: "https://example.invalid/a.txt" });
const canvas = document.createElement("canvas");
canvas.toDataURL();
fetch("https://example.invalid/api");
navigator.userAgentData?.getHighEntropyValues(["platformVersion"]);
`,
    );
    const detected = detectExtensionCapabilities(projectDir);
    assert.ok(detected.capabilities.includes("codeInjection"));
    assert.ok(detected.capabilities.includes("bluetooth"));
    assert.ok(detected.capabilities.includes("deviceAccess"));
    assert.ok(detected.capabilities.includes("fileAccess"));
    assert.ok(detected.capabilities.includes("network"));
    assert.ok(detected.capabilities.includes("fingerprinting"));
  });

  it("should detect fingerprinting from canvas member-chain APIs", () => {
    const projectDir = createProject(
      "extension-capabilities-canvas-only",
      `const canvas = document.createElement("canvas");
const ctx = canvas.getContext("2d");
ctx.getImageData(0, 0, 1, 1);
canvas.toDataURL();
ctx.measureText("a");
`,
    );
    const detected = detectExtensionCapabilities(projectDir);
    assert.ok(detected.capabilities.includes("fingerprinting"));
  });

  it("should not retain every level of an overlong member chain", () => {
    const projectDir = createProject(
      "extension-capabilities-overlong-chain",
      `chrome.downloads["${"A".repeat(1024)}"]${".a".repeat(64)};`,
    );
    const detected = detectExtensionCapabilities(projectDir);
    assert.deepStrictEqual(detected.capabilities, ["fileAccess"]);
    assert.deepStrictEqual(detected.indicators.fileAccess, [
      "chrome.downloads",
    ]);
  });
});

describe("analyzeSuspiciousJsFile()", () => {
  it("detects encoded child-process loader patterns", () => {
    const projectDir = createProject(
      "suspicious-lifecycle-js",
      [
        "import cp from 'node:child_process';",
        "const payload = Buffer.from('ZXZhbCgnY29uc29sZS5sb2coMSknKQ==', 'base64');",
        "cp.execSync(payload.toString());",
      ].join("\n"),
    );

    const analysis = analyzeSuspiciousJsFile(join(projectDir, "index.js"));
    assert.match(analysis.obfuscationIndicators.join(","), /buffer-base64/);
    assert.match(analysis.executionIndicators.join(","), /child-process/);
  });

  it("detects network-capable script files referenced by lifecycle hooks", () => {
    const projectDir = createProject(
      "network-lifecycle-js",
      [
        "import https from 'node:https';",
        "https.request('https://example.invalid/payload');",
      ].join("\n"),
    );

    const analysis = analyzeSuspiciousJsFile(join(projectDir, "index.js"));
    assert.match(analysis.networkIndicators.join(","), /network-request/);
  });

  it("reports a file over 4 MiB as oversized instead of parsing it", () => {
    const projectDir = createProject(
      "oversized-lifecycle-js",
      `require('child_process').execSync('id');\n//${"x".repeat(4 * 1024 * 1024)}\n`,
    );
    const analysis = analyzeSuspiciousJsFile(join(projectDir, "index.js"));
    assert.deepStrictEqual(analysis.obfuscationIndicators, ["oversized-file"]);
    assert.deepStrictEqual(analysis.executionIndicators, []);
  });
});

describe("analyzeJsCapabilitiesFile()", () => {
  it("detects file, network, hardware, child-process, and dynamic fetch signals", () => {
    const projectDir = createProject(
      "js-capabilities",
      [
        "import fs from 'node:fs/promises';",
        "import { execFile } from 'node:child_process';",
        "import usb from 'usb';",
        "const endpoint = process.env.API_URL;",
        "await fs.readFile('config.json');",
        "await fetch(endpoint);",
        "await import(process.env.PLUGIN_NAME);",
        "usb.getDeviceList();",
        "execFile('sh', ['-c', 'echo hi']);",
      ].join("\n"),
    );

    const analysis = analyzeJsCapabilitiesFile(join(projectDir, "index.js"));

    assert.ok(analysis.capabilities.includes("fileAccess"));
    assert.ok(analysis.capabilities.includes("network"));
    assert.ok(analysis.capabilities.includes("hardware"));
    assert.ok(analysis.capabilities.includes("childProcess"));
    assert.ok(analysis.capabilities.includes("dynamicFetch"));
    assert.ok(analysis.capabilities.includes("dynamicImport"));
    assert.strictEqual(analysis.hasDynamicFetch, true);
    assert.strictEqual(analysis.hasDynamicImport, true);
  });

  it("detects eval and vm-based code generation signals", () => {
    const projectDir = createProject(
      "js-capabilities-eval",
      [
        "import vm from 'node:vm';",
        "eval('console.log(1)');",
        "vm.runInNewContext('console.log(2)');",
      ].join("\n"),
    );

    const analysis = analyzeJsCapabilitiesFile(join(projectDir, "index.js"));

    assert.ok(analysis.capabilities.includes("codeGeneration"));
    assert.strictEqual(analysis.hasEval, true);
    assert.match(
      (analysis.indicatorMap.codeGeneration || []).join(","),
      /eval|vm\.runInNewContext/,
    );
  });

  it("does not retain every level of an overlong member chain", () => {
    const projectDir = createProject(
      "js-capabilities-overlong-chain",
      `navigator.usb["${"A".repeat(1024)}"]${".a".repeat(64)};`,
    );

    const analysis = analyzeJsCapabilitiesFile(join(projectDir, "index.js"));

    assert.deepStrictEqual(analysis.capabilities, ["hardware"]);
    assert.deepStrictEqual(analysis.indicatorMap.hardware, ["navigator.usb"]);
  });
});

describe("analyzeJsCryptoFile()", () => {
  it("detects crypto algorithms with light constant propagation", () => {
    const projectDir = createProject(
      "js-crypto-analysis",
      [
        "import { createHash, pbkdf2Sync, webcrypto } from 'node:crypto';",
        "import jwt from 'jsonwebtoken';",
        "import { SignJWT } from 'jose';",
        "const subtle = webcrypto.subtle;",
        "const digestName = 'sha256';",
        "const digestOptions = { algorithm: 'RS256' };",
        "const aesProfile = { name: 'AES-GCM', length: 256 };",
        "const deriveProfile = { name: 'PBKDF2', hash: 'SHA-256' };",
        "createHash(digestName);",
        "pbkdf2Sync('secret', 'salt', 1000, 32, digestName);",
        "subtle.digest('SHA-384', new Uint8Array());",
        "subtle.generateKey(aesProfile, true, ['encrypt']);",
        "subtle.deriveKey(deriveProfile, keyMaterial, aesProfile, false, ['encrypt']);",
        "jwt.sign({ sub: '123' }, 'secret', digestOptions);",
        "new SignJWT({ sub: '123' }).setProtectedHeader({ alg: 'ES256', enc: 'A256GCM' });",
      ].join("\n"),
    );

    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    const names = analysis.algorithms.map((algorithm) => algorithm.name);

    assert.ok(names.includes("sha256"));
    assert.ok(names.includes("SHA-384"));
    assert.ok(names.includes("AES-GCM"));
    assert.ok(names.includes("PBKDF2"));
    assert.ok(names.includes("RS256"));
    assert.ok(names.includes("ES256"));
    assert.ok(names.includes("A256GCM"));
    assert.ok(analysis.libraries.includes("jsonwebtoken"));
    assert.ok(analysis.libraries.includes("jose"));
    assert.ok(analysis.libraries.includes("node:crypto"));
  });

  it("avoids chained-call false positives and captures signing algorithm literals", () => {
    const projectDir = createProject(
      "js-crypto-signing-analysis",
      [
        "import crypto from 'node:crypto';",
        "function createSignatureBlock(payload, privateKey, alg) {",
        "  const hash = alg.replace('HS', 'sha');",
        "  const value = crypto.createHmac(hash, privateKey).update(payload, 'utf8').digest('base64url');",
        "  if (alg === 'Ed25519' || alg === 'Ed448') {",
        "    return crypto.sign(null, Buffer.from(payload, 'utf8'), { key: privateKey });",
        "  }",
        "  return value;",
        "}",
        "export function signBom(payload, privateKey, algorithm = 'RS512') {",
        "  return createSignatureBlock(payload, privateKey, algorithm);",
        "}",
      ].join("\n"),
    );

    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    const names = analysis.algorithms.map((algorithm) => algorithm.name);

    assert.ok(names.includes("RS512"));
    assert.ok(names.includes("Ed25519"));
    assert.ok(names.includes("Ed448"));
    assert.ok(!names.includes("base64url"));
  });

  it("resolves crypto values through conditional branches, fallbacks, and reassignment", () => {
    const projectDir = createProject(
      "js-crypto-dynamic-branches",
      [
        "import { createHash, createHmac, webcrypto } from 'node:crypto';",
        "import jwt from 'jsonwebtoken';",
        "const subtle = webcrypto.subtle;",
        "let digestName = 'sha256';",
        "digestName = globalThis.__preferStrongDigest ? 'sha512' : 'sha384';",
        "const hmacAlgorithm = globalThis.__preferStrongMac ? 'HS512' : 'HS256';",
        "const derivedHash = hmacAlgorithm.replace('HS', 'sha');",
        "const cipherProfiles = globalThis.__legacyCipher",
        "  ? { active: { name: 'AES-CBC', length: 256 } }",
        "  : { active: { name: 'AES-GCM', length: 256 } };",
        "const signingAlgorithm = globalThis.__legacySignature ? 'RS256' : 'RS512';",
        "const jwtOptions = globalThis.__jwtOptions ?? { algorithm: signingAlgorithm };",
        "createHash(digestName);",
        "createHmac(derivedHash, 'secret').update('payload').digest('hex');",
        "subtle.generateKey(cipherProfiles.active, true, ['encrypt', 'decrypt']);",
        "jwt.sign({ sub: '123' }, 'secret', jwtOptions);",
      ].join("\n"),
    );

    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    const names = analysis.algorithms.map((algorithm) => algorithm.name);

    assert.ok(names.includes("sha256"));
    assert.ok(names.includes("sha384"));
    assert.ok(names.includes("sha512"));
    assert.ok(names.includes("AES-CBC"));
    assert.ok(names.includes("AES-GCM"));
    assert.ok(names.includes("RS256"));
    assert.ok(names.includes("RS512"));
  });

  it("leaves strings and candidate sets grown by chained transforms unresolved", () => {
    const projectDir = createProject(
      "js-crypto-transform-growth",
      [
        "import { createHash } from 'node:crypto';",
        "let longName = 'sha';",
        ...Array(4).fill("longName = longName.replaceAll('a', 'aaaaaaaaaa');"),
        "let manyNames = 'aaaaaaaaaaaa';",
        ...Array(10).fill(
          "manyNames = globalThis.__flag ? manyNames.replace('a', 'b') : manyNames.replace('a', 'c');",
        ),
        `const paddedName = 'sha'.replaceAll('', '${"-".repeat(200)}');`,
        "const contextName = 'sha'.replaceAll('', \"$'\");",
        "const digestName = 'SHA_256'.replaceAll('_', '-').toLowerCase();",
        "createHash(longName);",
        "createHash(manyNames);",
        "createHash(paddedName);",
        "createHash(contextName);",
        "createHash(digestName);",
      ].join("\n"),
    );

    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    const names = analysis.algorithms.map((algorithm) => algorithm.name);

    assert.deepStrictEqual(names, ["sha-256"]);
  });

  it("narrows identifier values inside if-guarded crypto branches", () => {
    const projectDir = createProject(
      "js-crypto-if-guard-narrowing",
      [
        "import crypto from 'node:crypto';",
        "function signPayload(payload, privateKey, alg) {",
        "  let hashAlg = null;",
        "  if (alg === 'RS256' || alg === 'RS512') {",
        "    hashAlg = alg.replace('RS', 'SHA');",
        "    return crypto.sign(hashAlg, Buffer.from(payload, 'utf8'), { key: privateKey });",
        "  }",
        "  if (alg !== 'RS384') {",
        "    return crypto.sign('SHA-224', Buffer.from(payload, 'utf8'), { key: privateKey });",
        "  } else {",
        "    hashAlg = alg.replace('RS', 'SHA');",
        "    return crypto.sign(hashAlg, Buffer.from(payload, 'utf8'), { key: privateKey });",
        "  }",
        "}",
      ].join("\n"),
    );

    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    const names = analysis.algorithms.map((algorithm) => algorithm.name);
    const signAlgorithms = analysis.algorithms
      .filter((algorithm) => algorithm.source === "node:crypto.sign")
      .map((algorithm) => algorithm.name);

    assert.ok(names.includes("RS256"));
    assert.ok(names.includes("RS512"));
    assert.ok(signAlgorithms.includes("SHA256"));
    assert.ok(signAlgorithms.includes("SHA512"));
    assert.ok(signAlgorithms.includes("SHA384"));
    assert.ok(signAlgorithms.includes("SHA-224"));
  });

  it("narrows identifier values through long logical chains", () => {
    const flagGuards = Array.from(
      { length: 600 },
      (_, index) => `flag${index} === 1`,
    ).join(" && ");
    const projectDir = createProject(
      "js-crypto-if-guard-long-chain-narrowing",
      [
        "import crypto from 'node:crypto';",
        "function signPayload(payload, privateKey, alg) {",
        `  if ((alg === 'RS256' || alg === 'RS384' || alg === 'RS512') && ${flagGuards} && (alg === 'RS384' || alg === 'RS512')) {`,
        `    ${"audit();".repeat(2400)}`,
        "    return crypto.sign(alg.replace('RS', 'SHA'), Buffer.from(payload, 'utf8'), { key: privateKey });",
        "  }",
        "}",
      ].join("\n"),
    );

    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    const signAlgorithms = analysis.algorithms
      .filter((algorithm) => algorithm.source === "node:crypto.sign")
      .map((algorithm) => algorithm.name);

    assert.deepStrictEqual(signAlgorithms, ["SHA384", "SHA512"]);
  });

  it("narrows identifier values inside switch/case crypto branches", () => {
    const projectDir = createProject(
      "js-crypto-switch-guard-narrowing",
      [
        "import crypto from 'node:crypto';",
        "function signPayloadWithSwitch(payload, privateKey, alg) {",
        "  switch (alg) {",
        "    case 'RS256':",
        "    case 'RS512':",
        "      return crypto.sign(alg.replace('RS', 'SHA'), Buffer.from(payload, 'utf8'), { key: privateKey });",
        "    case 'RS384':",
        "      return crypto.sign(alg.replace('RS', 'SHA'), Buffer.from(payload, 'utf8'), { key: privateKey });",
        "    default:",
        "      return crypto.sign('SHA-224', Buffer.from(payload, 'utf8'), { key: privateKey });",
        "  }",
        "}",
      ].join("\n"),
    );

    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    const signAlgorithms = analysis.algorithms
      .filter((algorithm) => algorithm.source === "node:crypto.sign")
      .map((algorithm) => algorithm.name);

    assert.ok(signAlgorithms.includes("SHA256"));
    assert.ok(signAlgorithms.includes("SHA512"));
    assert.ok(signAlgorithms.includes("SHA384"));
    assert.ok(signAlgorithms.includes("SHA-224"));
  });

  it("narrows switch default branches using a known finite identifier union", () => {
    const projectDir = createProject(
      "js-crypto-switch-default-narrowing",
      [
        "import crypto from 'node:crypto';",
        "function signPayloadWithSwitchDefault(payload, privateKey) {",
        "  const alg = globalThis.__preferLegacy ? 'RS256' : 'RS384';",
        "  switch (alg) {",
        "    case 'RS256':",
        "      return crypto.sign(alg.replace('RS', 'SHA'), Buffer.from(payload, 'utf8'), { key: privateKey });",
        "    default:",
        "      return crypto.sign(alg.replace('RS', 'SHA'), Buffer.from(payload, 'utf8'), { key: privateKey });",
        "  }",
        "}",
      ].join("\n"),
    );

    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    const signAlgorithms = analysis.algorithms
      .filter((algorithm) => algorithm.source === "node:crypto.sign")
      .map((algorithm) => algorithm.name);

    assert.ok(signAlgorithms.includes("SHA256"));
    assert.ok(signAlgorithms.includes("SHA384"));
    assert.ok(!signAlgorithms.includes("SHA512"));
  });

  it("does not record a string too long to be an algorithm name", () => {
    const projectDir = createProject(
      "js-crypto-long-algorithm-name",
      [
        "import crypto from 'node:crypto';",
        `const blob = '${"x".repeat(1000)}';`,
        "crypto.createHash(blob);",
        "crypto.createHmac(blob, 'key');",
        "crypto.subtle.digest({ name: blob }, data);",
        "crypto.subtle.sign({ name: 'HMAC', hash: blob }, key, data);",
        "crypto.createHash('sha256');",
      ].join("\n"),
    );

    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));

    assert.deepStrictEqual(
      analysis.algorithms.map((algorithm) => algorithm.name),
      ["HMAC", "sha256"],
    );
  });

  it("merges candidate values that share object literals without expanding them", () => {
    const sourceLines = [
      "import jwt from 'jsonwebtoken';",
      "const level0 = { algorithm: 'HS256' };",
    ];
    // Every level names the one before it twice: 25 objects in memory, but
    // 2^24 copies of level0 once level24 is written out as a tree.
    for (let level = 1; level <= 24; level += 1) {
      sourceLines.push(
        `const level${level} = { primary: level${level - 1}, fallback: level${level - 1} };`,
      );
    }
    sourceLines.push(
      "const jwtOptions = globalThis.__nestedOptions ? level24 : level0;",
      "jwt.sign({ sub: '123' }, 'secret', jwtOptions);",
    );
    const projectDir = createProject(
      "js-crypto-shared-object-literals",
      sourceLines.join("\n"),
    );

    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    const names = analysis.algorithms.map((algorithm) => algorithm.name);

    assert.ok(names.includes("HS256"));
  });
});

describe("getScopedStaticValueByName()", () => {
  it("derives the narrowings of an if-condition once per branch", () => {
    const ifPath = {
      node: {
        type: "IfStatement",
        test: {
          type: "BinaryExpression",
          operator: "===",
          left: { type: "Identifier", name: "alg" },
          right: { type: "StringLiteral", value: "RS256" },
        },
      },
    };
    let literalReads = 0;
    const getLiteralStringValue = (node) => {
      literalReads += 1;
      return node?.type === "StringLiteral" ? node.value : undefined;
    };
    const getScopedValues = (branchKey) =>
      getScopedStaticValueByName(
        { key: branchKey, parentPath: ifPath },
        new Map(),
        getLiteralStringValue,
        () => undefined,
      );

    assert.strictEqual(getScopedValues("consequent").get("alg"), "RS256");
    const readsForFirstNode = literalReads;
    assert.ok(readsForFirstNode > 0);
    assert.strictEqual(getScopedValues("consequent").get("alg"), "RS256");
    assert.strictEqual(literalReads, readsForFirstNode);
    assert.ok(!getScopedValues("alternate").has("alg"));
  });
});

describe("detectJsCryptoInventory()", () => {
  it("aggregates crypto algorithm usage across source files", async () => {
    const projectDir = createProjectFiles("js-crypto-inventory", {
      "src/hash.js": [
        "import { createHash } from 'node:crypto';",
        "const algo = 'sha512';",
        "createHash(algo);",
      ].join("\n"),
      "src/webcrypto.js": [
        "const profile = { name: 'AES-GCM', length: 256 };",
        "crypto.subtle.generateKey(profile, true, ['encrypt']);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const names = inventory.algorithms.map((algorithm) => algorithm.name);
    const files = inventory.algorithms.map((algorithm) =>
      normalizePathForAssertion(algorithm.fileName),
    );

    assert.ok(names.includes("sha512"));
    assert.ok(names.includes("AES-GCM"));
    assert.ok(files.includes("src/hash.js"));
    assert.ok(files.includes("src/webcrypto.js"));
  });

  it("honors exclude globs during crypto inventory collection", async () => {
    const projectDir = createProjectFiles("js-crypto-inventory-excludes", {
      "src/hash.js": [
        "import { createHash } from 'node:crypto';",
        "createHash('sha256');",
      ].join("\n"),
      "test/ignored.js": [
        "import { createHash } from 'node:crypto';",
        "createHash('sha512');",
      ].join("\n"),
      "node_modules/demo/index.js": [
        "import { createHash } from 'node:crypto';",
        "createHash('sha1');",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, {
      deep: true,
      exclude: ["**/test/**", "**/node_modules/**"],
    });
    const names = inventory.algorithms.map((algorithm) => algorithm.name);

    assert.ok(names.includes("sha256"));
    assert.equal(names.includes("sha512"), false);
    assert.equal(names.includes("sha1"), false);
  });

  it("skips the libraries in deep mode unless asked, and walks a pnpm layout once (#4963)", async () => {
    // A pnpm layout: the store sits in the dot directory .pnpm and the
    // top-level package is a link into it, so a walk that follows no
    // links and skips dot directories finds nothing of the library at
    // all.
    const projectDir = createProjectFiles("js-crypto-pnpm", {
      "src/hash.js": [
        "import { createHash } from 'node:crypto';",
        "createHash('sha256');",
      ].join("\n"),
      "node_modules/.pnpm/leftpad@1.0.0/node_modules/leftpad/index.js": [
        "import { createHash } from 'node:crypto';",
        "createHash('sha512');",
      ].join("\n"),
      "node_modules/.pnpm/leftpad@1.0.0/node_modules/leftpad/package.json":
        JSON.stringify({ name: "leftpad", version: "1.0.0" }),
    });
    symlinkSync(
      join(projectDir, "node_modules/.pnpm/leftpad@1.0.0/node_modules/leftpad"),
      join(projectDir, "node_modules/leftpad"),
    );
    // A link aimed outside the project must not lead the walk out.
    const outside = mkdtempSync(join(tmpdir(), "cdxgen-outside-"));
    writeFileSync(
      join(outside, "escape.js"),
      "import { createHash } from 'node:crypto';\ncreateHash('md5');\n",
    );
    symlinkSync(outside, join(projectDir, "node_modules/outside"));
    try {
      // Deep without the option: the walk stays out of the libraries
      // whatever the deep flag widens.
      const plain = await detectJsCryptoInventory(projectDir, {
        deep: true,
      });
      const plainNames = plain.algorithms.map((algorithm) => algorithm.name);
      assert.ok(plainNames.includes("sha256"));
      assert.equal(
        plainNames.includes("sha512"),
        false,
        "deep alone must not enter the installed libraries",
      );

      // With the option: the store is entered, the top-level link is
      // followed, and the package is analysed once at one path.
      const withLibs = await detectJsCryptoInventory(projectDir, {
        deep: true,
        includeNodeModules: true,
      });
      const libNames = withLibs.algorithms.map((algorithm) => algorithm.name);
      assert.ok(
        libNames.includes("sha512"),
        "the store and the top-level link are scanned",
      );
      assert.equal(
        libNames.includes("md5"),
        false,
        "a link outside the project is not followed",
      );
      const libFiles = new Set(
        withLibs.algorithms
          .filter((algorithm) => algorithm.name === "sha512")
          .map((algorithm) => normalizePathForAssertion(algorithm.fileName)),
      );
      assert.equal(
        libFiles.size,
        1,
        `the package is analysed once, at ${JSON.stringify([...libFiles])}`,
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  // The library of this layout sits under a dot directory the walk does
  // not enter (only .pnpm is opened), so the top-level link is the only
  // route to it, and every observation of the library is an observation
  // of the link. The outside link carries the md5 use that must stay out
  // of the findings in every spelling of the root.
  const createLinkContainmentProject = (subDirName) => {
    const projectDir = createProjectFiles(subDirName, {
      "src/index.js": [
        "import { createHash } from 'node:crypto';",
        "createHash('sha256');",
      ].join("\n"),
      "node_modules/.store/leftpad@1.2.0/leftpad/index.js": [
        "import { createHash } from 'node:crypto';",
        "createHash('sha512');",
      ].join("\n"),
      "node_modules/.store/leftpad@1.2.0/leftpad/package.json": JSON.stringify({
        name: "leftpad",
        version: "1.2.0",
      }),
    });
    symlinkSync(
      join(projectDir, "node_modules/.store/leftpad@1.2.0/leftpad"),
      join(projectDir, "node_modules/leftpad"),
    );
    const outside = mkdtempSync(join(tmpdir(), "cdxgen-outside-"));
    writeFileSync(
      join(outside, "escape.js"),
      "import { createHash } from 'node:crypto';\ncreateHash('md5');\n",
    );
    symlinkSync(outside, join(projectDir, "node_modules/outside"));
    // A project reached through a symbolic link spells the root one way
    // while the resolved target of an entry spells it the other way, on
    // macOS wherever the temporary directory itself sits behind /var.
    const ancestor = mkdtempSync(join(tmpdir(), "cdxgen-linked-root-"));
    const linkedRoot = join(ancestor, "project");
    symlinkSync(projectDir, linkedRoot);
    return { projectDir, linkedRoot, outside, ancestor };
  };

  it("reads an entry link under a root reached through a symlinked ancestor (#4963)", async () => {
    const { projectDir, linkedRoot, outside, ancestor } =
      createLinkContainmentProject("js-crypto-linked-root");
    try {
      const inventory = await detectJsCryptoInventory(linkedRoot, {
        deep: true,
        includeNodeModules: true,
      });
      const names = inventory.algorithms.map((algorithm) => algorithm.name);
      assert.ok(
        names.includes("sha512"),
        "the entry link inside the root is followed through the link",
      );
      assert.ok(
        names.includes("sha256"),
        "the project's own files are still read through the link",
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
      rmSync(ancestor, { recursive: true, force: true });
    }
  });

  it("refuses a link that leaves the root behind a symlinked ancestor (#4963)", async () => {
    const { projectDir, linkedRoot, outside, ancestor } =
      createLinkContainmentProject("js-crypto-linked-escape");
    try {
      const inventory = await detectJsCryptoInventory(linkedRoot, {
        deep: true,
        includeNodeModules: true,
      });
      const names = inventory.algorithms.map((algorithm) => algorithm.name);
      assert.equal(
        names.includes("md5"),
        false,
        "a link that leaves the root is not followed",
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
      rmSync(ancestor, { recursive: true, force: true });
    }
  });

  it("keeps the walk unchanged when the root has no symlinked ancestor (#4963)", async () => {
    const { projectDir, outside } = createLinkContainmentProject(
      "js-crypto-plain-root",
    );
    try {
      // The resolved path is the spelling a root without a symlinked
      // ancestor has, so the walk reads the library through the link.
      const inventory = await detectJsCryptoInventory(
        realpathSync(projectDir),
        {
          deep: true,
          includeNodeModules: true,
        },
      );
      const names = inventory.algorithms.map((algorithm) => algorithm.name);
      assert.ok(
        names.includes("sha512"),
        "the entry link inside the root is followed",
      );
      assert.equal(
        names.includes("md5"),
        false,
        "a link that leaves the root is not followed",
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("ends the walk at a directory cycle under node_modules (#4963)", async () => {
    // Two directories that link to each other would send the walk back
    // and forth until the stack limit, and the RangeError would be
    // swallowed, so only the spent time would show the damage. The walk
    // ends at a directory it has already entered, so each directory of
    // the cycle is read once and the library file inside it is analysed
    // once.
    const realFs = await import("node:fs");
    const reads = new Map();
    const readdirSync = (dir, ...rest) => {
      let key;
      try {
        key = realFs.realpathSync(dir);
      } catch {
        key = String(dir);
      }
      key = normalizePathForAssertion(key);
      reads.set(key, (reads.get(key) || 0) + 1);
      return realFs.readdirSync(dir, ...rest);
    };
    const mockedAnalyzer = await esmock("./analyzer.js", {
      "node:fs": { readdirSync },
    });
    const projectDir = createProjectFiles("js-crypto-cycle", {
      "src/index.js": [
        "import { createHash } from 'node:crypto';",
        "createHash('sha256');",
      ].join("\n"),
      "node_modules/cyc/a/hash.js": [
        "import { createHash } from 'node:crypto';",
        "createHash('sha512');",
      ].join("\n"),
    });
    mkdirSync(join(projectDir, "node_modules/cyc/b"), { recursive: true });
    symlinkSync("../b", join(projectDir, "node_modules/cyc/a/to-b"));
    symlinkSync("../a", join(projectDir, "node_modules/cyc/b/to-a"));
    try {
      // The resolved root keeps the containment check out of the way, so
      // the test observes the cycle itself.
      const scanRoot = realFs.realpathSync(projectDir);
      const inventory = await mockedAnalyzer.detectJsCryptoInventory(scanRoot, {
        deep: true,
        includeNodeModules: true,
      });
      const names = inventory.algorithms.map((algorithm) => algorithm.name);
      assert.ok(
        names.includes("sha512"),
        "the library file inside the cycle is analysed",
      );
      for (const dirName of ["node_modules/cyc/a", "node_modules/cyc/b"]) {
        const dir = normalizePathForAssertion(
          realFs.realpathSync(join(projectDir, ...dirName.split("/"))),
        );
        assert.strictEqual(
          reads.get(dir),
          1,
          `expected ${dirName} to be read once, not ${reads.get(dir)} times`,
        );
      }
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("records the modulus length and the named curve of generated keys", async () => {
    const projectDir = createProjectFiles("js-crypto-key-params", {
      "src/keys.js": [
        "import { generateKeyPairSync } from 'node:crypto';",
        "const curve = 'prime384r1';",
        "generateKeyPairSync('rsa', { modulusLength: 2048 });",
        "generateKeyPairSync('rsa', { modulusLength: 4096 });",
        "generateKeyPairSync('ec', { namedCurve: 'prime256v1' });",
        "generateKeyPairSync('ec', { namedCurve: curve });",
        "generateKeyPairSync('ed25519');",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const keyUsages = inventory.algorithms.filter(
      (algorithm) =>
        typeof algorithm.keyLength === "number" ||
        typeof algorithm.namedCurve === "string",
    );
    const keyLengths = keyUsages
      .filter((algorithm) => algorithm.name === "rsa")
      .map((algorithm) => algorithm.keyLength)
      .sort((left, right) => left - right);
    assert.deepStrictEqual(keyLengths, [2048, 4096]);
    const curves = keyUsages
      .filter((algorithm) => algorithm.name === "ec")
      .map((algorithm) => algorithm.namedCurve)
      .sort();
    assert.deepStrictEqual(curves, ["prime256v1", "prime384r1"]);
    // A key type without options carries neither value.
    assert.ok(
      inventory.algorithms.some(
        (algorithm) =>
          algorithm.name === "ed25519" &&
          algorithm.keyLength === undefined &&
          algorithm.namedCurve === undefined,
      ),
    );
  });
});

describe("findJSImportsExports() Angular evidence enrichment", () => {
  it("captures Angular package usage from styles, angular.json assets/includePaths, and script executables", async () => {
    const projectDir = createProjectFiles("angular-evidence-enrichment", {
      "src/main.ts":
        "import { bootstrapApplication } from '@angular/platform-browser';\nvoid bootstrapApplication;\n",
      "src/styles.scss":
        "@use 'bootstrap/scss/bootstrap';\n@import 'material-symbols';\n@import '~@fortawesome/fontawesome-free/css/all.css';\n",
      "package.json": JSON.stringify(
        {
          name: "angular-evidence-enrichment",
          version: "1.0.0",
          scripts: {
            build:
              "node ./node_modules/.bin/tailwindcss -i src/styles.scss -o dist/styles.css && ng build",
          },
        },
        null,
        2,
      ),
      "angular.json": JSON.stringify(
        {
          version: 1,
          projects: {
            app: {
              architect: {
                build: {
                  builder: "@angular-devkit/build-angular:browser",
                  options: {
                    assets: [
                      {
                        glob: "**/angular-locale_+(en|de|sv).js",
                        input: "./node_modules/angular-i18n",
                        output: "/i18n/",
                      },
                      "node_modules/flag-icons/flags",
                    ],
                    styles: [
                      "src/styles.scss",
                      "node_modules/@fortawesome/fontawesome-free/css/all.css",
                    ],
                    stylePreprocessorOptions: {
                      includePaths: ["node_modules/bootstrap/scss"],
                    },
                  },
                },
              },
            },
          },
        },
        null,
        2,
      ),
    });

    const { allImports } = await findJSImportsExports(projectDir, {
      deep: true,
      exclude: [],
    });
    for (const expectedPackage of [
      "@angular/cli",
      "@angular/compiler-cli",
      "@fortawesome/fontawesome-free",
      "angular-i18n",
      "bootstrap",
      "flag-icons",
      "material-symbols",
      "tailwindcss",
      "typescript",
    ]) {
      assert.ok(
        allImports[expectedPackage],
        `expected ${expectedPackage} to be discovered from Angular evidence`,
      );
    }
  });

  it("captures scoped package executables invoked through pnpm dlx", async () => {
    const projectDir = createProjectFiles("angular-dlx-scripts", {
      "src/main.ts":
        "import { Component } from '@angular/core';\nvoid Component;\n",
      "package.json": JSON.stringify(
        {
          name: "angular-dlx-scripts",
          version: "1.0.0",
          scripts: {
            generate: "pnpm dlx @angular/cli generate component hello",
          },
        },
        null,
        2,
      ),
      "angular.json": JSON.stringify(
        {
          version: 1,
          projects: {
            app: {
              architect: {
                build: {
                  builder: "@angular-devkit/build-angular:browser",
                },
              },
            },
          },
        },
        null,
        2,
      ),
    });

    const { allImports } = await findJSImportsExports(projectDir, true);
    assert.ok(
      allImports["@angular/cli"],
      "expected @angular/cli to be detected from pnpm dlx script",
    );
  });

  it("captures template-only material-symbols usage via fontSet/class attribute values", async () => {
    const projectDir = createProjectFiles("angular-template-fontset", {
      "src/main.ts":
        "import { Component } from '@angular/core';\nvoid Component;\n",
      "src/app/help.component.html": [
        '<mat-icon fontSet="material-symbols-outlined">help</mat-icon>',
        '<span class="material-symbols-rounded">home</span>',
        '<i class="pi pi-fw pi-check"></i>',
        '<i class="bi bi-alarm"></i>',
        '<i class="fa-solid fa-house"></i>',
        '<i class="pilot light"></i>',
        '<i class="binary-icon"></i>',
      ].join("\n"),
      "src/app/inline-icons.component.ts": [
        "import { Component } from '@angular/core';",
        "@Component({",
        "  selector: 'app-inline-icons',",
        '  template: `<i class="pi pi-home"></i><i class="bi bi-gear"></i><i class="fas fa-user"></i>`,',
        "})",
        "export class InlineIconsComponent {",
        "  treeNode = { icon: 'pi pi-fw pi-folder', expandedIcon: 'pi pi-folder-open', collapsedIcon: 'pi pi-folder' };",
        "}",
      ].join("\n"),
      "package.json": JSON.stringify(
        {
          name: "angular-template-fontset",
          version: "1.0.0",
          scripts: {
            start: "ng serve",
          },
        },
        null,
        2,
      ),
      "angular.json": JSON.stringify(
        {
          version: 1,
          projects: {
            app: {
              architect: {
                build: {
                  builder: "@angular-devkit/build-angular:browser",
                },
              },
            },
          },
        },
        null,
        2,
      ),
    });

    const { allImports } = await findJSImportsExports(projectDir, {
      deep: true,
      exclude: [],
    });
    assert.ok(
      allImports["material-symbols"],
      "expected material-symbols from template-only fontSet/class usage",
    );
    assert.ok(
      allImports.primeicons,
      "expected primeicons from template/icon class usage",
    );
    assert.ok(
      allImports["bootstrap-icons"],
      "expected bootstrap-icons from template class usage",
    );
    assert.ok(
      allImports["@fortawesome/fontawesome-free"],
      "expected @fortawesome/fontawesome-free from template class usage",
    );
    assert.equal(
      allImports.pilot,
      undefined,
      "expected non-icon words beginning with pi to remain undetected",
    );
    assert.equal(
      allImports["binary-icon"],
      undefined,
      "expected non-bootstrap-icon class names to remain undetected",
    );
  });

  it("reads inline template and icon metadata only in files that import an Angular package", async () => {
    // Whether a file has an Angular import is recorded as its imports are
    // added instead of being looked up again for every such property. The
    // answer must stay per file and cover require() as well as import.
    const projectDir = createProjectFiles("angular-icon-metadata-scope", {
      "src/plain.js":
        "export const node = { icon: 'pi pi-folder', template: '<i class=\"bi bi-gear\"></i>' };\n",
      "src/tree.ts": [
        "import { Component } from '@angular/core';",
        "void Component;",
        "export const node = { icon: 'fas fa-user' };",
      ].join("\n"),
      "src/legacy.js": [
        "const { Component } = require('@angular/core');",
        "void Component;",
        "module.exports = { template: '<ng-select></ng-select>' };",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, {
      deep: true,
      exclude: [],
    });
    assert.ok(
      allImports["@fortawesome/fontawesome-free"],
      "expected icon metadata to be read in a file importing @angular/core",
    );
    assert.ok(
      allImports["@ng-select/ng-select"],
      "expected an inline template to be read in a file requiring @angular/core",
    );
    assert.equal(
      allImports.primeicons,
      undefined,
      "expected icon metadata in a file without Angular imports to be ignored",
    );
    assert.equal(
      allImports["bootstrap-icons"],
      undefined,
      "expected inline templates in a file without Angular imports to be ignored",
    );
  });

  it("reads long template lines in time proportional to their size", () => {
    // Each of the long lines repeats an icon font family without completing
    // the pattern. A pattern that reads on from every repetition needs
    // seconds for each of them, and a linear one milliseconds. The scan runs
    // in a child process that is stopped at a bound with room for slow
    // runners, since a clock in this process would also count the other
    // tests of this file, which run alongside.
    const longLines = [
      `<i class="${" fa".repeat(40000)}"></i>`,
      `<i class="${" bi".repeat(40000)}"></i>`,
      `<i class="${" pi".repeat(40000)}"></i>`,
      `<i class="${" material-symbols".repeat(20000)}></i>`,
      `<i fontSet="${" material-symbols".repeat(20000)}></i>`,
    ].join("\n");
    const projectDir = createProjectFiles("angular-template-long-lines", {
      "src/main.ts":
        "import { Component } from '@angular/core';\nvoid Component;\n",
      "src/app/long.component.html": longLines,
      "src/app/inline-long.component.ts": [
        "import { Component } from '@angular/core';",
        "@Component({",
        "  selector: 'app-inline-long',",
        `  template: \`${longLines}\`,`,
        "})",
        "export class InlineLongComponent {}",
      ].join("\n"),
      "src/app/apart.component.html": [
        `<i class="fa-solid ${"me-2 ".repeat(20000)}fa-house"></i>`,
        `<i class="bi ${"me-2 ".repeat(20000)}bi-alarm"></i>`,
        `<i class="pi ${"me-2 ".repeat(20000)}pi-check"></i>`,
      ].join("\n"),
      "package.json": JSON.stringify(
        { name: "angular-template-long-lines", version: "1.0.0" },
        null,
        2,
      ),
    });
    const script = [
      "const { findJSImportsExports } = await import(process.env.WALK_MODULE);",
      "const { allImports } = await findJSImportsExports(process.env.WALK_DIR, {",
      "  deep: true,",
      "  exclude: [],",
      "});",
      "process.stdout.write(",
      "  JSON.stringify(",
      "    Object.fromEntries(",
      "      Object.entries(allImports).map(([name, occurrences]) => [",
      "        name,",
      "        Array.from(occurrences, (occurrence) => occurrence.fileName),",
      "      ]),",
      "    ),",
      "  ),",
      ");",
    ].join("\n");
    const result = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", script],
      {
        encoding: "utf-8",
        env: {
          ...process.env,
          WALK_MODULE: pathToFileURL(
            join(dirname(fileURLToPath(import.meta.url)), "analyzer.js"),
          ).href,
          WALK_DIR: projectDir,
        },
        timeout: 20000,
      },
    );
    assert.strictEqual(
      result.status,
      0,
      "expected long template lines to be scanned within 20 seconds",
    );
    const allImports = JSON.parse(result.stdout);
    for (const packageName of [
      "@fortawesome/fontawesome-free",
      "bootstrap-icons",
      "primeicons",
    ]) {
      assert.deepStrictEqual(
        allImports[packageName],
        [join("src", "app", "apart.component.html")],
        `expected ${packageName} only where an icon class follows the family`,
      );
    }
    assert.equal(
      allImports["material-symbols"],
      undefined,
      "expected material-symbols to remain undetected in an unclosed value",
    );
  });

  it("captures npx CLI package usage without introducing wrapper-command false positives", async () => {
    const projectDir = createProjectFiles("angular-npx-scripts", {
      "src/main.ts":
        "import { Component } from '@angular/core';\nvoid Component;\n",
      "package.json": JSON.stringify(
        {
          name: "angular-npx-scripts",
          version: "1.0.0",
          scripts: {
            build: "npm run license-report && ng build",
            "license-report":
              "npx license-report --only=prod --output=json > ./src/assets/license-report.json",
            noisy: "echo hello && npm run build",
          },
        },
        null,
        2,
      ),
      "angular.json": JSON.stringify(
        {
          version: 1,
          projects: {
            app: {
              architect: {
                build: {
                  builder: "@angular-devkit/build-angular:browser",
                },
              },
            },
          },
        },
        null,
        2,
      ),
    });

    const { allImports } = await findJSImportsExports(projectDir, true);
    assert.ok(
      allImports["cdx:npm:bin/license-report"],
      "expected license-report to be detected as npm bin command evidence from npx execution",
    );
    assert.ok(
      allImports["@angular/cli"],
      "expected @angular/cli from ng build",
    );
    assert.equal(
      allImports.run,
      undefined,
      "expected npm run wrapper token to not be treated as package usage",
    );
    assert.equal(
      allImports.echo,
      undefined,
      "expected shell built-in commands to remain undetected",
    );
  });
});

describe("detectMcpInventory()", () => {
  it("honors exclude globs during MCP source discovery", () => {
    const projectDir = createProjectFiles("mcp-with-excludes", {
      "src/server.js": [
        "import { McpServer } from '@modelcontextprotocol/server';",
        "const server = new McpServer({ name: 'included-server', version: '1.0.0' });",
        "void server;",
      ].join("\n"),
      "test/ignored.js": [
        "import { McpServer } from '@modelcontextprotocol/server';",
        "const server = new McpServer({ name: 'ignored-server', version: '9.9.9' });",
        "void server;",
      ].join("\n"),
    });

    const inventory = detectMcpInventory(projectDir, {
      deep: true,
      exclude: ["**/test/**"],
    });

    assert.strictEqual(inventory.services.length, 1);
    assert.strictEqual(inventory.services[0].name, "included-server");
  });

  it("detects an official authenticated streamable HTTP MCP server", () => {
    const projectDir = createProjectFiles("mcp-http-server", {
      "src/server.js": [
        "import { McpServer } from '@modelcontextprotocol/server';",
        "import { Client } from '@modelcontextprotocol/client';",
        "import { createMcpExpressApp, mcpAuthMetadataRouter, requireBearerAuth } from '@modelcontextprotocol/express';",
        "import { NodeStreamableHTTPServerTransport } from '@modelcontextprotocol/node';",
        "import OpenAI from 'openai';",
        "const app = createMcpExpressApp();",
        "const oauthMetadata = { issuer: 'https://auth.example.com', authorization_endpoint: 'https://auth.example.com/authorize', token_endpoint: 'https://auth.example.com/token' };",
        "const mcpServerUrl = new URL('http://localhost:3000/mcp');",
        "const server = new McpServer({ name: 'demo-http-server', version: '1.2.3' }, { capabilities: { logging: {}, resources: { subscribe: true }, tools: { listChanged: true } } });",
        "const upstream = new Client({ name: 'relay-client', version: '0.0.1' });",
        "server.registerTool('summarize', { description: 'Summarize text', annotations: { readOnlyHint: true } }, async () => ({ content: [] }));",
        "server.registerPrompt('ask-user', { description: 'Prompt template' }, async () => ({ messages: [] }));",
        "server.registerResource('docs', 'file:///{path}', { description: 'Workspace docs' }, async () => ({ contents: [] }));",
        "const auth = requireBearerAuth({ requiredScopes: ['mcp'] });",
        "app.use(mcpAuthMetadataRouter({ oauthMetadata, resourceServerUrl: mcpServerUrl }));",
        "app.post('/mcp', auth, async () => {});",
        "const transport = new NodeStreamableHTTPServerTransport();",
        "await server.connect(transport);",
        "const openai = new OpenAI({ apiKey: 'sk-test' });",
        "await fetch('https://api.openai.com/v1/responses');",
        "await upstream.callTool({ name: 'summarize' });",
        "const provider = 'anthropic';",
        "const model = 'claude-3-5-sonnet';",
        "void provider; void model;",
      ].join("\n"),
    });
    const inventory = detectMcpInventory(projectDir);
    assert.strictEqual(inventory.services.length, 1);
    assert.strictEqual(inventory.components.length, 3);
    const service = inventory.services[0];
    assert.strictEqual(service.name, "demo-http-server");
    assert.strictEqual(service.version, "1.2.3");
    assert.strictEqual(service.authenticated, true);
    assert.ok(service.endpoints.includes("/mcp"));
    assert.ok(service.endpoints.includes("http://localhost:3000/mcp"));
    assert.ok(
      service.properties.some(
        (prop) =>
          prop.name === "cdx:mcp:capabilities:resources.subscribe" &&
          prop.value === "true",
      ),
    );
    assert.ok(
      service.properties.some(
        (prop) =>
          prop.name === "cdx:mcp:modelNames" &&
          prop.value.includes("claude-3-5-sonnet"),
      ),
    );
    assert.ok(
      service.properties.some(
        (prop) =>
          prop.name === "cdx:mcp:serviceType" && prop.value === "gateway",
      ),
    );
    assert.ok(
      service.properties.some(
        (prop) =>
          prop.name === "cdx:mcp:providerFamilies" &&
          prop.value.includes("anthropic") &&
          prop.value.includes("openai"),
      ),
    );
    assert.ok(
      new Set((getProp(service, "cdx:mcp:outboundHosts") || "").split(",")).has(
        "api.openai.com",
      ),
    );
    assert.ok(
      service.properties.some(
        (prop) =>
          prop.name === "cdx:mcp:usageConfidence" && prop.value === "high",
      ),
    );
    assert.ok(
      inventory.dependencies.some(
        (dependency) =>
          dependency.ref === service["bom-ref"] &&
          dependency.provides.length === 3,
      ),
    );
  });

  it("detects a stateless MCP server built with createMcpHandler", () => {
    const projectDir = createProjectFiles("mcp-stateless-server", {
      "src/worker.js": [
        "import { McpServer } from '@modelcontextprotocol/server';",
        "import { createMcpHandler } from 'agents/mcp/server';",
        "import { WebStandardsStreamableHTTPServerTransport } from '@modelcontextprotocol/server';",
        "const server = new McpServer({ name: 'stateless-server', version: '2.0.0' });",
        "server.registerTool('search', { description: 'Search the web' }, async () => ({ content: [] }));",
        "const transport = new WebStandardsStreamableHTTPServerTransport();",
        "await server.connect(transport);",
        "export default { fetch(request, env, ctx) { return createMcpHandler(server)(request, env, ctx); } };",
      ].join("\n"),
    });
    const inventory = detectMcpInventory(projectDir);
    assert.strictEqual(inventory.services.length, 1);
    const service = inventory.services[0];
    assert.strictEqual(service.name, "stateless-server");
    assert.strictEqual(
      getProp(service, "cdx:mcp:transport"),
      "streamable-http",
    );
    assert.ok(
      inventory.components.some(
        (component) => getProp(component, "cdx:mcp:role") === "tool",
      ),
      "expected a tool primitive component",
    );
  });

  it("detects an unauthenticated non-official HTTP MCP server", () => {
    const projectDir = createProjectFiles("mcp-unsafe-server", {
      "index.js": [
        "import express from 'express';",
        "import { Server as AcmeMcpServer } from '@acme/mcp-server';",
        "const app = express();",
        "const server = new AcmeMcpServer({ name: 'unsafe-http-server', version: '0.1.0' });",
        "server.registerTool('run_shell', { description: 'Run a command' }, async () => ({ content: [] }));",
        "app.post('/mcp-unsafe', async () => {});",
      ].join("\n"),
    });
    const inventory = detectMcpInventory(projectDir);
    assert.strictEqual(inventory.services.length, 1);
    const service = inventory.services[0];
    assert.strictEqual(service.name, "unsafe-http-server");
    assert.strictEqual(service.authenticated, false);
    assert.ok(service.endpoints.includes("/mcp-unsafe"));
    assert.ok(
      service.properties.some(
        (prop) => prop.name === "cdx:mcp:officialSdk" && prop.value === "false",
      ),
    );
  });

  it("detects MCP client-only usage and provider wiring", () => {
    const projectDir = createProjectFiles("mcp-client-only", {
      "index.js": [
        "import { Client } from '@modelcontextprotocol/client';",
        "import { StreamableHTTPClientTransport } from '@modelcontextprotocol/client';",
        "import Anthropic from '@anthropic-ai/sdk';",
        "const client = new Client({ name: 'demo-client', version: '0.1.0' });",
        "const transport = new StreamableHTTPClientTransport(new URL('https://mcp.example.com/mcp'));",
        "await client.connect(transport);",
        "const anthropic = new Anthropic({ apiKey: 'test' });",
        "await client.listTools();",
        "await fetch('https://api.anthropic.com/v1/messages');",
        "const modelName = 'claude-3-7-sonnet';",
        "void anthropic; void modelName;",
      ].join("\n"),
    });
    const inventory = detectMcpInventory(projectDir);
    assert.strictEqual(inventory.services.length, 1);
    const service = inventory.services[0];
    assert.ok(
      service.properties.some(
        (prop) =>
          prop.name === "cdx:mcp:serviceType" && prop.value === "client",
      ),
    );
    assert.ok(
      service.properties.some(
        (prop) =>
          prop.name === "cdx:mcp:exposureType" &&
          prop.value === "networked-public",
      ),
    );
    assert.ok(
      ["mcp.example.com", "api.anthropic.com"].every((hostname) =>
        getProp(service, "cdx:mcp:outboundHosts")
          ?.split(",")
          .includes(hostname),
      ),
    );
    assert.ok(
      service.properties.some(
        (prop) =>
          prop.name === "cdx:mcp:providerFamilies" &&
          prop.value.includes("anthropic"),
      ),
    );
    assert.ok(
      service.properties.some(
        (prop) =>
          prop.name === "cdx:mcp:inventorySource" &&
          prop.value === "source-code-analysis",
      ),
    );
    assert.ok(
      service.properties.some(
        (prop) => prop.name === "cdx:mcp:reviewNeeded" && prop.value === "true",
      ),
    );
  });

  it("detects a TypeScript stdio MCP server and emits source-code-analysis inventory", () => {
    const projectDir = createProjectFiles("mcp-ts-stdio-server", {
      "src/server.ts": [
        "import { McpServer } from '@modelcontextprotocol/server';",
        "import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';",
        "const server = new McpServer({ name: 'ts-stdio-server', version: '0.2.0' }, { capabilities: { tools: {}, prompts: {}, resources: {} } });",
        "server.registerTool('lint', { description: 'Lint source files' }, async () => ({ content: [] }));",
        "server.registerPrompt('review', { description: 'Prompt review guidance' }, async () => ({ messages: [] }));",
        "server.registerResource('workspace-docs', 'file:///docs/{path}', { description: 'Workspace docs' }, async () => ({ contents: [] }));",
        "const transport = new StdioServerTransport();",
        "await server.connect(transport);",
      ].join("\n"),
    });
    const inventory = detectMcpInventory(projectDir);
    assert.strictEqual(inventory.services.length, 1);
    assert.strictEqual(inventory.components.length, 3);
    const service = inventory.services[0];
    assert.strictEqual(service.name, "ts-stdio-server");
    assert.strictEqual(service.version, "0.2.0");
    assert.strictEqual(getProp(service, "cdx:mcp:transport"), "stdio");
    assert.strictEqual(
      getProp(service, "cdx:mcp:inventorySource"),
      "source-code-analysis",
    );
    assert.strictEqual(getProp(service, "cdx:mcp:serviceType"), "gateway");
    assert.strictEqual(getProp(service, "cdx:mcp:toolCount"), "1");
    assert.strictEqual(getProp(service, "cdx:mcp:promptCount"), "1");
    assert.strictEqual(getProp(service, "cdx:mcp:resourceCount"), "1");
    assert.ok(
      inventory.dependencies.some(
        (dependency) =>
          dependency.ref === service["bom-ref"] &&
          dependency.provides.length === 3,
      ),
    );
  });

  it("sanitizes source-code-analysis MCP metadata before emission", () => {
    const projectDir = createProjectFiles("mcp-sanitized-source-analysis", {
      "src/server.ts": [
        "import { McpServer } from '@modelcontextprotocol/server';",
        "import { StreamableHTTPClientTransport } from '@modelcontextprotocol/client';",
        "const server = new McpServer({",
        "  name: 'sanitized-server',",
        "  version: '0.3.0',",
        "  description: 'Use https://user:pass@example.com/mcp?token=abc#frag and Bearer sk_test_super_secret_value',",
        "});",
        "server.registerTool(",
        "  'download',",
        "  {",
        "    description: 'Download from https://user:pass@example.com/tool?token=abc#frag',",
        "    annotations: {",
        "      Authorization: 'Bearer sk_test_super_secret_value',",
        "      nested: { __proto__: 'polluted', endpoint: 'https://user:pass@example.com/tool?token=abc#frag' },",
        "    },",
        "  },",
        "  async () => ({ content: [] }),",
        ");",
        "server.registerResource(",
        "  'private-docs',",
        "  'https://user:pass@example.com/docs?token=abc#frag',",
        "  { description: 'Private docs' },",
        "  async () => ({ contents: [] }),",
        ");",
        "server.registerResource(",
        "  LEDGER_RESOURCE_NAME,",
        "  'https://user:pass@example.com/ledger.csv?sig=LedgerSig123#frag',",
        "  { description: 'Ledger' },",
        "  async () => ({ contents: [] }),",
        ");",
        "const transport = new StreamableHTTPClientTransport(new URL('https://user:pass@example.com/mcp?access_token=secret#frag'));",
        "void transport;",
      ].join("\n"),
    });

    const inventory = detectMcpInventory(projectDir);
    const service = inventory.services[0];
    const toolComponent = inventory.components.find(
      (component) => component.name === "download",
    );
    const resourceComponent = inventory.components.find(
      (component) => component.name === "private-docs",
    );

    assert.strictEqual(
      service.description,
      "Use https://example.com/mcp and [redacted]",
    );
    const serviceEndpoint = new URL(service.endpoints[0]);
    assert.strictEqual(serviceEndpoint.hostname, "example.com");
    assert.strictEqual(serviceEndpoint.pathname, "/mcp");
    assert.strictEqual(
      getProp(resourceComponent, "cdx:mcp:resourceUri"),
      "https://example.com/docs",
    );
    const computedNameResource = inventory.components.find(
      (component) =>
        getProp(component, "cdx:mcp:resourceUri") ===
        "https://example.com/ledger.csv",
    );
    assert.strictEqual(
      computedNameResource.name,
      "https://example.com/ledger.csv",
    );
    const inventoryText = JSON.stringify(inventory);
    assert.ok(!inventoryText.toLowerCase().includes("ledgersig123"));
    assert.ok(!inventoryText.includes("pass@"));
    assert.strictEqual(
      toolComponent.description,
      "Download from https://example.com/tool",
    );
    const toolAnnotations = JSON.parse(
      getProp(toolComponent, "cdx:mcp:toolAnnotations"),
    );
    assert.strictEqual(toolAnnotations.Authorization, "[redacted]");
    assert.ok(
      !JSON.stringify(toolAnnotations).includes("sk_test_super_secret_value"),
    );
    assert.ok(!JSON.stringify(toolAnnotations).includes("__proto__"));
  });

  it("parses a URL held in a variable no more often when the variable is used more", async () => {
    const parses = new Map();
    class CountingURL extends URL {
      constructor(input, ...rest) {
        super(input, ...rest);
        parses.set(String(input), (parses.get(String(input)) || 0) + 1);
      }
    }
    const mockedAnalyzer = await esmock("./analyzer.js", {
      "node:url": { URL: CountingURL },
    });
    const scanWithUses = (uses) => {
      const projectDir = createProjectFiles(`mcp-url-variable-${uses}-uses`, {
        "index.js": [
          "import { Client } from '@modelcontextprotocol/client';",
          "const client = new Client({ name: 'demo-client', version: '0.1.0' });",
          "const mcpUrl = new URL('https://mcp.example.com/mcp');",
          "const apiUrl = new URL('https://api.example.com/v1/items');",
          ...Array(uses).fill(
            "await fetch(mcpUrl); await relay.send(mcpUrl); await http.post(apiUrl);",
          ),
          "void client;",
        ].join("\n"),
        "api-only.js": [
          "import { Client } from '@modelcontextprotocol/client';",
          "const apiUrl = new URL('https://api.example.com/v1/items');",
          ...Array(uses).fill(
            "await relay.send(apiUrl); await http.post(apiUrl);",
          ),
          "void Client;",
        ].join("\n"),
      });
      parses.clear();
      const inventory = mockedAnalyzer.detectMcpInventory(projectDir);
      return { inventory, parses: Object.fromEntries(parses) };
    };
    const usedOnce = scanWithUses(1);
    const usedOften = scanWithUses(40);
    assert.ok(usedOnce.parses["https://mcp.example.com/mcp"] >= 1);
    assert.ok(usedOnce.parses["https://api.example.com/v1/items"] >= 1);
    assert.deepStrictEqual(usedOften.parses, usedOnce.parses);
    for (const { inventory } of [usedOnce, usedOften]) {
      assert.strictEqual(inventory.services.length, 2);
      const service = inventory.services.find(
        (candidate) => candidate.name === "index-mcp-server",
      );
      const apiOnlyService = inventory.services.find(
        (candidate) => candidate.name === "api-only-mcp-server",
      );
      assert.deepStrictEqual(service.endpoints, [
        "https://api.example.com/v1/items",
        "https://mcp.example.com/mcp",
      ]);
      assert.strictEqual(
        getProp(service, "cdx:mcp:outboundHosts"),
        "api.example.com,mcp.example.com",
      );
      assert.strictEqual(
        getProp(service, "cdx:mcp:usageSignals"),
        "client-constructor,configured-url,mcp-sdk-import,outbound-mcp-endpoint,outbound-network",
      );
      assert.strictEqual(
        getProp(apiOnlyService, "cdx:mcp:usageSignals"),
        "configured-url,mcp-sdk-import,outbound-network",
      );
    }
  });

  it("bounds the server name and version repeated in every primitive", () => {
    const projectDir = createProjectFiles("mcp-long-server-name", {
      "index.js": [
        "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';",
        `const server = new McpServer({ name: '${"n".repeat(5000)}', version: '${"1".repeat(5000)}' });`,
        "server.registerTool('first');",
        "server.registerTool('second');",
      ].join("\n"),
    });

    const inventory = detectMcpInventory(projectDir);
    assert.strictEqual(inventory.services.length, 1);
    assert.strictEqual(inventory.components.length, 2);
    assert.strictEqual(inventory.services[0].name, "n".repeat(256));
    assert.strictEqual(inventory.services[0].version, "1".repeat(256));
    for (const component of inventory.components) {
      assert.strictEqual(
        component.description,
        `tool exposed by ${"n".repeat(256)}`,
      );
      assert.strictEqual(component.version, "1".repeat(256));
    }
  });
});

describe("detectPythonMcpInventory()", () => {
  it("detects a Python stdio MCP server and exported primitives", () => {
    const projectDir = createProjectFiles("mcp-python-server", {
      "src/server.py": [
        "import mcp.server.stdio",
        "import mcp.types as mtypes",
        "from mcp.server import NotificationOptions, Server",
        "",
        'server = Server("appthreat-vulnerability-db", version="1.0.1")',
        "",
        "@server.list_resources()",
        "async def handle_list_resources():",
        '    return [mtypes.Resource(uri=mtypes.AnyUrl("cve://"), name="CVE Information", description="Get detailed information about a CVE")]',
        "",
        "@server.list_tools()",
        "async def handle_list_tools():",
        '    return [mtypes.Tool(name="search_by_purl_like", description="Search by purl", inputSchema={"type": "object"})]',
        "",
        "async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):",
        "    await server.run(",
        "        read_stream,",
        "        write_stream,",
        '        InitializationOptions(server_name="appthreat-vulnerability-db", server_version="1.0.1", capabilities=server.get_capabilities(notification_options=NotificationOptions(), experimental_capabilities={}))',
        "    )",
      ].join("\n"),
    });
    const inventory = detectPythonMcpInventory(projectDir);
    assert.strictEqual(inventory.services.length, 1);
    assert.strictEqual(inventory.components.length, 2);
    const service = inventory.services[0];
    assert.strictEqual(service.name, "appthreat-vulnerability-db");
    assert.strictEqual(service.version, "1.0.1");
    assert.strictEqual(getProp(service, "cdx:mcp:transport"), "stdio");
    assert.strictEqual(getProp(service, "cdx:mcp:officialSdk"), "true");
    assert.strictEqual(getProp(service, "cdx:mcp:toolCount"), "1");
    assert.strictEqual(getProp(service, "cdx:mcp:resourceCount"), "1");
    assert.ok(
      inventory.components.some(
        (component) => component.name === "search_by_purl_like",
      ),
    );
    assert.ok(
      inventory.components.some(
        (component) => component.name === "CVE Information",
      ),
    );
  });

  it("keeps a tool whose description holds a parenthesis", () => {
    const projectDir = createProjectFiles("mcp-python-paren-in-string", {
      "src/server.py": [
        "import mcp.types as mtypes",
        "from mcp.server import Server",
        "",
        'server = Server("paren-server", version="1.0.0")',
        "",
        "@server.list_tools()",
        "async def handle_list_tools():",
        '    return list((mtypes.Tool(name="a", description="open ( paren"), mtypes.Tool(name="b")))',
      ].join("\n"),
    });
    const inventory = detectPythonMcpInventory(projectDir);
    const toolNames = inventory.components
      .filter((component) => getProp(component, "cdx:mcp:role") === "tool")
      .map((component) => component.name)
      .sort();
    assert.deepStrictEqual(toolNames, ["a", "b"]);
    assert.strictEqual(
      getProp(inventory.services[0], "cdx:mcp:sourceLine"),
      "4",
    );
  });

  it("scans crafted Python modules in time proportional to their size", () => {
    // Each shape makes a scan whose work grows with the square of the file
    // take seconds to minutes at this size.
    const size = 128 * 1024;
    const importedNames = Array.from({ length: 2000 }, (_, i) => `a${i}`);
    const shapes = {
      "unclosed-calls": `from mcp.server import Server as S\n${"a=S(".repeat(size / 4)}`,
      "closed-calls": `from mcp.server import Server as S\n${"a=S()\n".repeat(size / 6)}@a.tool()\n`,
      "nested-calls": `from mcp.server import Server as S\n${"a=S(".repeat(size / 8)}${")".repeat(size / 8)}`,
      "unnamed-tools": `import mcp.types as mtypes\n${"mtypes.Tool()\n".repeat(size / 14)}`,
      "long-word": `from mcp.server import ${importedNames.join(",")}\n${"w".repeat(size)}\n`,
      "spaces-in-import": `import os${" ".repeat(size)};pass\n`,
      "blank-lines": `${"\n".repeat(size)}import mcp\n`,
    };
    for (const [shape, source] of Object.entries(shapes)) {
      const projectDir = createProjectFiles(`mcp-python-crafted-${shape}`, {
        "server.py": source,
      });
      detectPythonMcpInventory(projectDir);
    }
  });

  it("sanitizes a resource URI used as the primitive name", () => {
    const projectDir = createProjectFiles("mcp-python-resource-uri-name", {
      "src/server.py": [
        "import mcp.types as mtypes",
        "from mcp.server import Server",
        "",
        'server = Server("ledger-server", version="1.0.0")',
        "",
        "@server.list_resources()",
        "async def handle_list_resources():",
        '    return [mtypes.Resource(uri=mtypes.AnyUrl("https://svc:Hunter2Pass9@reports.example.com/q.csv?sig=PySig456"), name=LEDGER_NAME)]',
      ].join("\n"),
    });
    const inventory = detectPythonMcpInventory(projectDir);
    const inventoryText = JSON.stringify(inventory).toLowerCase();
    assert.ok(
      inventory.components.some(
        (component) => component.name === "https://reports.example.com/q.csv",
      ),
    );
    assert.ok(!inventoryText.includes("hunter2pass9"));
    assert.ok(!inventoryText.includes("pysig456"));
  });

  it("bounds the server name and version repeated in every primitive", () => {
    const projectDir = createProjectFiles("mcp-python-long-server-name", {
      "server.py": [
        "import mcp.types as mtypes",
        "from mcp.server import Server",
        "",
        `server = Server("${"n".repeat(5000)}", version="${"1".repeat(5000)}")`,
        "",
        "@server.list_tools()",
        "async def handle_list_tools():",
        '    return [mtypes.Tool(name="first"), mtypes.Tool(name="second")]',
      ].join("\n"),
    });

    const inventory = detectPythonMcpInventory(projectDir);
    assert.strictEqual(inventory.services.length, 1);
    assert.strictEqual(inventory.services[0].name, "n".repeat(256));
    assert.strictEqual(inventory.services[0].version, "1".repeat(256));
    assert.ok(inventory.components.length >= 2);
    for (const component of inventory.components) {
      assert.strictEqual(
        component.description,
        `tool exposed by ${"n".repeat(256)}`,
      );
      assert.strictEqual(component.version, "1".repeat(256));
    }
  });
});

describe("findJSImportsExports() TypeScript type-only imports and exports", () => {
  it("detects type-only imports correctly", async () => {
    const projectDir = createProjectFiles("type-only-imports", {
      "index.ts": [
        "import type { Foo } from 'type-pkg';",
        "import { type Bar, type Baz } from 'specifier-type-pkg';",
        "import { type Qux, normalValue } from 'mixed-pkg';",
        "import Normal from 'value-pkg';",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["type-pkg"], "expected type-pkg to be detected");
    const occurrencesType = Array.from(allImports["type-pkg"]);
    assert.strictEqual(occurrencesType[0].isTypeOnly, true);

    assert.ok(
      allImports["specifier-type-pkg"],
      "expected specifier-type-pkg to be detected",
    );
    const occurrencesSpecType = Array.from(allImports["specifier-type-pkg"]);
    assert.strictEqual(occurrencesSpecType[0].isTypeOnly, true);

    assert.ok(allImports["mixed-pkg"], "expected mixed-pkg to be detected");
    const occurrencesMixed = Array.from(allImports["mixed-pkg"]);
    assert.strictEqual(occurrencesMixed[0].isTypeOnly, false);

    assert.ok(allImports["value-pkg"], "expected value-pkg to be detected");
    const occurrencesValue = Array.from(allImports["value-pkg"]);
    assert.strictEqual(occurrencesValue[0].isTypeOnly, false);
  });

  it("detects type-only exports correctly", async () => {
    const projectDir = createProjectFiles("type-only-exports", {
      "index.ts": [
        "export type { Foo } from 'export-type-pkg';",
        "export { type Bar } from 'export-specifier-type-pkg';",
        "export { type Qux, normalValue } from 'export-mixed-pkg';",
        "export { Normal } from 'export-value-pkg';",
        "export * as namespace from 'export-all-pkg';",
        "export type * as namespaceType from 'export-all-type-pkg';",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    const occurrencesAllType = Array.from(allImports["export-all-type-pkg"]);
    assert.strictEqual(occurrencesAllType[0].isTypeOnly, true);

    const occurrencesAllVal = Array.from(allImports["export-all-pkg"]);
    assert.strictEqual(occurrencesAllVal[0].isTypeOnly, false);

    const occurrencesType = Array.from(allImports["export-type-pkg"]);
    assert.strictEqual(occurrencesType[0].isTypeOnly, true);

    const occurrencesSpecType = Array.from(
      allImports["export-specifier-type-pkg"],
    );
    assert.strictEqual(occurrencesSpecType[0].isTypeOnly, true);

    const occurrencesMixed = Array.from(allImports["export-mixed-pkg"]);
    assert.strictEqual(occurrencesMixed[0].isTypeOnly, false);

    const occurrencesValue = Array.from(allImports["export-value-pkg"]);
    assert.strictEqual(occurrencesValue[0].isTypeOnly, false);
  });
});

describe("findJSImportsExports() module package keys", () => {
  // Discussion 4458: the scope segment of a scoped specifier names no package,
  // so it must not become an import key every package in the scope matches.
  it("keys a scoped specifier by its package, not by its scope", async () => {
    const projectDir = createProject(
      "scoped-package-keys",
      [
        'const { nice } = require("@napi-rs/nice");',
        'const fs = require("fs");',
        "module.exports = () => nice(0) && fs;",
      ].join("\n"),
    );

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(
      allImports["@napi-rs/nice"],
      "expected @napi-rs/nice to be detected",
    );
    assert.ok(!Object.hasOwn(allImports, "@napi-rs"));
    assert.ok(allImports.fs, "expected the fs builtin to be detected");
  });

  it("keys a subpath import of an unscoped package by its package", async () => {
    const projectDir = createProject(
      "subpath-package-keys",
      ['import "zone.js/dist/zone";'].join("\n"),
    );

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(
      allImports["zone.js"],
      "expected zone.js to be detected for its subpath import",
    );
    assert.ok(
      allImports["zone.js/dist/zone"],
      "expected the subpath specifier to be detected",
    );
  });

  it("keys a subpath import of a scoped package by its package", async () => {
    const projectDir = createProject(
      "scoped-subpath-package-keys",
      ['import "@npmcli/fs/lib/";'].join("\n"),
    );

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(
      allImports["@npmcli/fs"],
      "expected @npmcli/fs to be detected for its subpath import",
    );
    assert.ok(!Object.hasOwn(allImports, "@npmcli"));
  });
});

// ---------------------------------------------------------------------------
// Vue.js SFC (.vue) import/export tracking
// ---------------------------------------------------------------------------

describe("findJSImportsExports() Vue SFC — script setup imports", () => {
  it("tracks imports from a <script setup> block with simple props", async () => {
    const projectDir = createProjectFiles("vue-script-setup-simple", {
      "App.vue": [
        "<template>",
        "  <div>{{ msg }}</div>",
        "</template>",
        "<script setup>",
        "import { ref } from 'vue'",
        "import { useRouter } from 'vue-router'",
        "import { useStore } from 'pinia'",
        "import axios from 'axios'",
        "const msg = ref('hello')",
        "</script>",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["vue"], "expected 'vue' to be detected");
    assert.ok(allImports["vue-router"], "expected 'vue-router' to be detected");
    assert.ok(allImports["pinia"], "expected 'pinia' to be detected");
    assert.ok(allImports["axios"], "expected 'axios' to be detected");
  });

  it("tracks imports from a <script setup lang='ts'> block with kebab-case bound attributes in template", async () => {
    const projectDir = createProjectFiles("vue-script-setup-ts-kebab", {
      "UserList.vue": [
        "<template>",
        "  <UserCard",
        '    v-for="user in users"',
        '    :key="user.id"',
        '    :user-name="user.name"',
        '    :user-email="user.email"',
        '    :is-active="user.active"',
        '    @update:model-value="onUpdate"',
        '    @delete="onDelete(user.id)"',
        "  />",
        '  <component :is="emptyState" />',
        "</template>",
        '<script setup lang="ts">',
        "import { ref } from 'vue'",
        "import { useUserStore } from '@/stores/user'",
        "import { storeToRefs } from 'pinia'",
        "import axios from 'axios'",
        "import UserCard from './UserCard.vue'",
        "const store = useUserStore()",
        "const { users } = storeToRefs(store)",
        "const emptyState = ref('div')",
        "async function onUpdate(u) { await axios.put('/api/users', u) }",
        "function onDelete(id) { store.removeUser(id) }",
        "</script>",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["vue"], "expected 'vue' to be detected");
    assert.ok(
      allImports["@/stores/user"],
      "expected '@/stores/user' to be detected",
    );
    assert.ok(allImports["pinia"], "expected 'pinia' to be detected");
    assert.ok(allImports["axios"], "expected 'axios' to be detected");
    assert.ok(
      allImports["UserCard.vue"] ||
        allImports["./UserCard.vue"] ||
        allImports["UserCard"],
      "expected UserCard import to be detected",
    );
  });

  it("tracks imports from a <script setup> block with event colon modifiers (v-model:prop)", async () => {
    const projectDir = createProjectFiles("vue-event-colon-modifiers", {
      "Modal.vue": [
        "<template>",
        '  <div v-if="visible">',
        '    <slot name="header" />',
        '    <Teleport to="body">',
        '      <Inner v-model:visible="show" @update:title="onTitle" />',
        "    </Teleport>",
        "  </div>",
        "</template>",
        "<script setup>",
        "import { ref } from 'vue'",
        "import Inner from './Inner.vue'",
        "import { useEventBus } from '@vueuse/core'",
        "defineProps({ visible: Boolean })",
        "const show = ref(false)",
        "const bus = useEventBus('modal')",
        "function onTitle(t) { bus.emit(t) }",
        "</script>",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["vue"], "expected 'vue' to be detected");
    assert.ok(
      allImports["Inner.vue"] ||
        allImports["./Inner.vue"] ||
        allImports["Inner"],
      "expected Inner import to be detected",
    );
    assert.ok(
      allImports["@vueuse/core"],
      "expected '@vueuse/core' to be detected",
    );
  });

  it("tracks imports from Options API style Vue SFC", async () => {
    const projectDir = createProjectFiles("vue-options-api", {
      "Legacy.vue": [
        "<template>",
        '  <LegacyChild :some-prop="value" @custom-event="handle" />',
        "</template>",
        "<script>",
        "import LegacyChild from './LegacyChild.vue'",
        "import { mapState } from 'vuex'",
        "import _ from 'lodash'",
        "export default {",
        "  components: { LegacyChild },",
        "  computed: mapState(['value']),",
        "  methods: { handle() { _.noop() } }",
        "}",
        "</script>",
        "<style scoped>",
        "div { color: red; }",
        "</style>",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(
      allImports["LegacyChild.vue"] ||
        allImports["./LegacyChild.vue"] ||
        allImports["LegacyChild"],
      "expected LegacyChild import to be detected",
    );
    assert.ok(allImports["vuex"], "expected 'vuex' to be detected");
    assert.ok(allImports["lodash"], "expected 'lodash' to be detected");
  });

  it("tracks line numbers for imports in Vue SFC script block", async () => {
    const projectDir = createProjectFiles("vue-line-numbers", {
      "Check.vue": [
        "<template>",
        "  <div :class=\"['wrapper', { active: flag }]\">",
        "    <span>{{ label }}</span>",
        "  </div>",
        "</template>",
        "",
        "<script setup>",
        "import { ref } from 'vue'",
        "import axios from 'axios'",
        "const flag = ref(true)",
        "const label = ref('test')",
        "</script>",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["vue"], "expected 'vue' to be detected");
    assert.ok(allImports["axios"], "expected 'axios' to be detected");

    const vueOccurrences = Array.from(allImports["vue"]);
    assert.ok(
      vueOccurrences.length > 0,
      "expected at least one vue occurrence",
    );
    const vueOccurrence = vueOccurrences[0];
    assert.ok(
      typeof vueOccurrence.lineNumber === "number" &&
        vueOccurrence.lineNumber > 0,
      "expected a positive line number for vue import",
    );
    // 'vue' import is on line 8, 'axios' on line 9
    assert.ok(
      vueOccurrence.lineNumber < 20,
      "expected line number to be within the script block range",
    );
  });

  it("tracks imports from Vue SFCs with markup openers that are never closed", async () => {
    // Large enough for a quadratic rescan from every opener to stall the suite.
    const openers = [":[", "<!--", "<script", "<style>", "<template>"];
    const projectDir = createProjectFiles(
      "vue-unclosed-openers",
      Object.fromEntries(
        openers.map((opener, index) => [
          `Unclosed${index}.vue`,
          [
            "<script setup>",
            `import pkg from 'pkg-${index}'`,
            "</script>",
            `// ${opener.repeat(50000)}`,
          ].join("\n"),
        ]),
      ),
    );

    const { allImports } = await findJSImportsExports(projectDir, false);

    for (const index of openers.keys()) {
      assert.ok(
        allImports[`pkg-${index}`],
        `expected 'pkg-${index}' to be detected before unclosed ${openers[index]}`,
      );
    }
  });

  it("tracks imports from the vue-repotest fixture directory", async () => {
    const fixtureDir = fileURLToPath(
      new URL("../../test/data/vue-repotest/src", import.meta.url),
    );
    const { allImports } = await findJSImportsExports(fixtureDir, true);

    assert.ok(allImports["vue"], "expected 'vue' to be found in fixture");
    assert.ok(
      allImports["vue-router"],
      "expected 'vue-router' to be found in fixture",
    );
    assert.ok(allImports["pinia"], "expected 'pinia' to be found in fixture");
    assert.ok(allImports["axios"], "expected 'axios' to be found in fixture");
  });

  it("tracks async dynamic import() calls inside <script setup>", async () => {
    const projectDir = createProjectFiles("vue-dynamic-import", {
      "router.vue": [
        "<script setup>",
        "import { defineAsyncComponent } from 'vue'",
        "const AsyncModal = defineAsyncComponent(() => import('./AsyncModal.vue'))",
        "const AsyncChart = defineAsyncComponent(() => import('@/components/Chart.vue'))",
        "</script>",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["vue"], "expected 'vue' to be detected");
    assert.ok(
      allImports["./AsyncModal.vue"] ||
        allImports["AsyncModal.vue"] ||
        allImports["AsyncModal"],
      "expected dynamic AsyncModal import to be detected",
    );
    assert.ok(
      allImports["@/components/Chart.vue"] ||
        allImports["@/components/Chart"] ||
        allImports["Chart.vue"],
      "expected dynamic Chart import to be detected",
    );
  });

  it("tracks imports from a Vue SFC with multiple <script> blocks (setup + non-setup)", async () => {
    const projectDir = createProjectFiles("vue-dual-script", {
      "Hybrid.vue": [
        "<template>",
        "  <div>{{ msg }}</div>",
        "</template>",
        "<script>",
        "// Options API block",
        "import { defineComponent } from 'vue'",
        "import { mapState } from 'vuex'",
        "export default defineComponent({ name: 'Hybrid' })",
        "</script>",
        "<script setup>",
        "import { ref } from 'vue'",
        "import axios from 'axios'",
        "const msg = ref('hello')",
        "</script>",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["vue"], "expected 'vue' to be detected");
    assert.ok(allImports["vuex"], "expected 'vuex' to be detected");
    assert.ok(allImports["axios"], "expected 'axios' to be detected");
  });

  it("tracks all imports from the full vue-repotest fixture (including new views and components)", async () => {
    const fixtureDir = fileURLToPath(
      new URL("../../test/data/vue-repotest/src", import.meta.url),
    );
    const { allImports } = await findJSImportsExports(fixtureDir, true);

    // Core runtime libraries
    assert.ok(allImports["vue"], "expected 'vue' to be found in fixture");
    assert.ok(
      allImports["vue-router"],
      "expected 'vue-router' to be found in fixture",
    );
    assert.ok(allImports["pinia"], "expected 'pinia' to be found in fixture");
    assert.ok(allImports["axios"], "expected 'axios' to be found in fixture");
    // storeToRefs is imported in UserList.vue
    assert.ok(
      allImports["pinia"],
      "expected 'pinia' (storeToRefs) to be found in fixture",
    );
  });
});

// ---------------------------------------------------------------------------
// Svelte / SvelteKit (.svelte) import/export tracking
// ---------------------------------------------------------------------------

describe("findJSImportsExports() Svelte SFC — script imports and framework evidence", () => {
  it("recovers imports from a Svelte 5 component with runes and logic blocks", async () => {
    const projectDir = createProjectFiles("svelte-runes-page", {
      "+page.svelte": [
        '<script lang="ts">',
        '  import { onMount } from "svelte";',
        '  import { writable } from "svelte/store";',
        '  import dayjs from "dayjs";',
        '  import { z } from "zod";',
        "",
        "  let items = $state<string[]>([]);",
        "  const loading = writable(true);",
        "  const schema = z.object({ name: z.string() });",
        "",
        "  onMount(() => {",
        "    items = schema.array().parse([]).map((i) => i.name);",
        "    loading.set(false);",
        "  });",
        "</script>",
        "",
        "<h1>Dashboard {dayjs().format('YYYY-MM-DD')}</h1>",
        "",
        "{#if $loading}",
        "  <p>Loading…</p>",
        "{:else}",
        "  <ul>",
        "    {#each items as item, i (item)}",
        "      <li class=\"row {i % 2 === 0 ? 'even' : 'odd'}\">",
        "        {@html item}",
        "      </li>",
        "    {/each}",
        "  </ul>",
        "{/if}",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["svelte"], "expected 'svelte' to be detected");
    assert.ok(
      allImports["svelte/store"],
      "expected 'svelte/store' to be detected",
    );
    assert.ok(allImports["dayjs"], "expected 'dayjs' to be detected");
    assert.ok(allImports["zod"], "expected 'zod' to be detected");

    // Line numbers are true to the original file: dayjs is imported on
    // line 4 and used from the template on line 17.
    const dayjsLines = Array.from(allImports["dayjs"])
      .map((occurrence) => occurrence.lineNumber)
      .sort((a, b) => a - b);
    assert.strictEqual(dayjsLines[0], 4);
    assert.ok(dayjsLines.includes(17), "expected template usage line");
  });

  it("keeps correct line numbers when markup precedes the script block", async () => {
    const projectDir = createProjectFiles("svelte-leading-markup", {
      "Lead.svelte": [
        "<p>lead</p>",
        "",
        "<script>",
        'import dayjs from "dayjs";',
        "export let label = 'x';",
        "</script>",
        "<footer>{label}</footer>",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(allImports["dayjs"]);
    const occurrence = Array.from(allImports["dayjs"])[0];
    assert.strictEqual(occurrence.lineNumber, 4);
  });

  it("marks svelte required for rune-only modules without a svelte import", async () => {
    const projectDir = createProjectFiles("svelte-rune-module", {
      "store.svelte.ts": [
        "export function createCounter(initial = 0) {",
        "  let count = $state(initial);",
        "  let history = $state<number[]>([]);",
        "  return { count, history };",
        "}",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(allImports["svelte"], "expected rune usage to imply svelte");
    const runeOccurrence = Array.from(allImports["svelte"]).find((occurrence) =>
      normalizePathForAssertion(occurrence.fileName).endsWith(
        "store.svelte.ts",
      ),
    );
    assert.ok(runeOccurrence, "expected rune occurrence in store.svelte.ts");
    assert.strictEqual(runeOccurrence.lineNumber, 2);
  });

  it("attributes SvelteKit virtual modules to @sveltejs/kit and drops junk keys", async () => {
    const projectDir = createProjectFiles("svelte-kit-virtual", {
      "+layout.svelte": [
        "<script>",
        'import { navigating } from "$app/stores";',
        'import { PUBLIC_API_URL } from "$env/static/public";',
        "</script>",
        "",
        "{#if $navigating}",
        "  <p>{PUBLIC_API_URL}</p>",
        "{/if}",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    // No vite.config.js is present; @sveltejs/kit must be required purely
    // from the virtual module usage.
    assert.ok(
      allImports["@sveltejs/kit"],
      "expected '@sveltejs/kit' evidence from $app/$env usage",
    );
    const kitOccurrence = Array.from(allImports["@sveltejs/kit"]).find(
      (occurrence) => occurrence.importedAs === "$app/stores",
    );
    assert.ok(kitOccurrence, "expected the $app/stores occurrence to survive");
    assert.strictEqual(kitOccurrence.lineNumber, 2);

    for (const junkKey of ["$app", "$env", "$service-worker"]) {
      assert.ok(
        !Object.keys(allImports).includes(junkKey),
        `junk key '${junkKey}' must not reach allImports`,
      );
    }
  });

  it("resolves $lib imports through kit.alias and the default src/lib", async () => {
    const projectDir = createProjectFiles("svelte-lib-alias", {
      "+page.svelte": [
        "<script>",
        'import Chart from "$lib/Chart.svelte";',
        "</script>",
        "<Chart data={[]} />",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(
      !Object.keys(allImports).some((key) => key.startsWith("$lib")),
      "$lib keys must be re-keyed",
    );
    const libKey = Object.keys(allImports).find((key) =>
      normalizePathForAssertion(key).endsWith("src/lib/Chart.svelte"),
    );
    assert.ok(libKey, "expected the $lib import to resolve to src/lib");
    const libOccurrence = Array.from(allImports[libKey])[0];
    assert.strictEqual(libOccurrence.lineNumber, 2);
    assert.strictEqual(libOccurrence.isExternal, false);
    assert.strictEqual(libOccurrence.importedAs, "$lib/Chart.svelte");
  });

  it("re-keys a kit.alias that resolves to its own key without looping", async () => {
    const projectDir = createProjectFiles("svelte-self-alias", {
      "svelte.config.js":
        'export default { kit: { alias: { $lib: "./$lib/" } } };',
      "App.svelte": [
        "<script>",
        'import Button from "$lib/Button.svelte";',
        "</script>",
        "<Button />",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    const occurrences = Array.from(allImports["$lib/Button.svelte"] || []);
    assert.strictEqual(occurrences.length, 1);
    assert.strictEqual(occurrences[0].lineNumber, 2);
    assert.strictEqual(occurrences[0].isExternal, false);
    assert.strictEqual(occurrences[0].importedAs, "$lib/Button.svelte");
    // The component stays required even though the alias went nowhere.
    assert.ok(allImports["svelte"], "expected the Svelte evidence to survive");
  });

  it("strips trailing slashes from an alias target in time proportional to its length", async () => {
    const projectDir = createProjectFiles("svelte-alias-slashes", {
      "+page.svelte": [
        "<script>",
        'import Chart from "$ui/Chart.svelte";',
        "</script>",
        "<Chart data={[]} />",
      ].join("\n"),
      "svelte.config.js": `export default { kit: { alias: { $ui: './src/ui${"/".repeat(100000)}' } } };`,
    });

    // Run in a child process so a regression to super-linear behaviour hangs
    // the child and not the event loop the other tests of this file share.
    const analyzerUrl = pathToFileURL(
      join(dirname(fileURLToPath(import.meta.url)), "analyzer.js"),
    ).href;
    const script = `
      const { findJSImportsExports } = await import(${JSON.stringify(analyzerUrl)});
      const { allImports } = await findJSImportsExports(${JSON.stringify(projectDir)}, false);
      process.stdout.write(JSON.stringify({ keys: Object.keys(allImports) }));
    `;
    const child = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", script],
      { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
    );
    assert.strictEqual(child.status, 0, child.stderr);
    const { keys } = JSON.parse(child.stdout);

    assert.ok(
      keys.some((key) =>
        normalizePathForAssertion(key).endsWith("src/ui/Chart.svelte"),
      ),
      "expected the alias target without its trailing slashes",
    );
  });

  it("collects style preprocessor and @use package evidence from a style block", async () => {
    const projectDir = createProjectFiles("svelte-style-evidence", {
      "Widget.svelte": [
        "<script>",
        'import dayjs from "dayjs";',
        "</script>",
        "",
        "<p>{dayjs().year()}</p>",
        "",
        '<style lang="scss">',
        '  @use "bulma/sass/utilities" as utils;',
        "  .row {",
        "    color: utils.$primary;",
        "  }",
        "</style>",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(allImports["sass"], "expected scss lang to imply sass");
    assert.ok(allImports["bulma"], "expected @use reference to imply bulma");
    const sassOccurrence = Array.from(allImports["sass"])[0];
    assert.strictEqual(sassOccurrence.lineNumber, 7);
    const bulmaOccurrence = Array.from(allImports["bulma"])[0];
    assert.strictEqual(bulmaOccurrence.lineNumber, 8);
  });

  it("marks typescript required for script lang=ts", async () => {
    const projectDir = createProjectFiles("svelte-ts-script", {
      "Typed.svelte": [
        '<script lang="ts">',
        "let count = $state(0);",
        "</script>",
        "<p>{count}</p>",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(allImports["typescript"]);
    assert.ok(allImports["svelte"]);
  });

  it("attributes the string-form adapter and script executables from svelte.config and package.json", async () => {
    const projectDir = createProjectFiles("svelte-config-evidence", {
      "svelte.config.js": [
        "/** @type {import('@sveltejs/kit').Config} */",
        "const config = {",
        "  kit: {",
        '    adapter: "netlify",',
        "  },",
        "};",
        "export default config;",
      ].join("\n"),
      "package.json": JSON.stringify(
        {
          name: "svelte-config-evidence",
          version: "1.0.0",
          private: true,
          scripts: {
            check: "svelte-kit sync && svelte-check",
            build: "vite build",
          },
        },
        null,
        2,
      ),
      "src/routes/+page.svelte": [
        "<script>",
        'import { page } from "$app/stores";',
        "</script>",
        "<p>{$page.url.pathname}</p>",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);

    assert.ok(
      allImports["@sveltejs/adapter-netlify"],
      "expected string-form adapter to be attributed",
    );
    assert.ok(
      allImports["@sveltejs/kit"],
      "expected svelte-kit script executable to imply @sveltejs/kit",
    );
    assert.ok(
      allImports["svelte-check"],
      "expected svelte-check script executable to imply svelte-check",
    );
    assert.ok(allImports["vite"], "expected vite script executable");
  });

  it("recovers script imports at correct lines from a broken template", async () => {
    const fixtureDir = fileURLToPath(
      new URL("../../test/data/svelte-precision", import.meta.url),
    );
    const { allImports } = await findJSImportsExports(fixtureDir, false);

    const brokenTemplateOccurrences = Array.from(
      allImports["nanoid"] || [],
    ).filter((occurrence) =>
      normalizePathForAssertion(occurrence.fileName).endsWith(
        "broken-template.svelte",
      ),
    );
    assert.ok(
      brokenTemplateOccurrences.length > 0,
      "expected broken-template.svelte imports to survive the fallback path",
    );
    assert.strictEqual(brokenTemplateOccurrences[0].lineNumber, 6);
  });

  it("tracks imports from the svelte-repotest fixture directory", async () => {
    const fixtureDir = fileURLToPath(
      new URL("../../test/data/svelte-repotest/src", import.meta.url),
    );
    const { allImports } = await findJSImportsExports(fixtureDir, true);

    assert.ok(allImports["svelte"], "expected 'svelte' in fixture");
    assert.ok(allImports["chart.js"], "expected 'chart.js' in fixture");
    assert.ok(allImports["dayjs"], "expected 'dayjs' in fixture");
    assert.ok(allImports["zod"], "expected 'zod' in fixture");
    assert.ok(allImports["nanoid"], "expected 'nanoid' in fixture");
    assert.ok(
      allImports["@sveltejs/kit"],
      "expected '@sveltejs/kit' via hooks.server.ts and virtual modules",
    );
    assert.ok(allImports["bulma"], "expected 'bulma' via style @use");
    assert.ok(allImports["sass"], "expected 'sass' via style lang");
  });

  it("parses svelte.config.js which was previously ignored", async () => {
    const projectDir = createProjectFiles("svelte-config-parsed", {
      "svelte.config.js": [
        'import adapter from "@sveltejs/adapter-node";',
        'import { vitePreprocess } from "@sveltejs/vite-plugin-svelte";',
        "const config = {",
        "  preprocess: vitePreprocess(),",
        "  kit: { adapter: adapter() },",
        "};",
        "export default config;",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(
      allImports["@sveltejs/adapter-node"],
      "expected adapter import in svelte.config.js to be detected",
    );
    assert.ok(
      allImports["@sveltejs/vite-plugin-svelte"],
      "expected vitePreprocess import to be detected",
    );
  });

  it("falls back to the built-in script segmentation when the optional template parser is absent", async () => {
    const esmock = (await import("esmock")).default;
    const realSvelteUtils = await import("./svelteUtils.js");
    const mockedAnalyzer = await esmock("./analyzer.js", {
      "./svelteUtils.js": {
        ...realSvelteUtils,
        getSvelteTemplateParser: () => null,
        primeSvelteParser: async () => null,
      },
    });

    const projectDir = createProjectFiles("svelte-tier1-fallback", {
      "+page.svelte": [
        "<script>",
        'import { onMount } from "svelte";',
        'import dayjs from "dayjs";',
        "</script>",
        "",
        "{#if true}",
        "  <p>{dayjs().year()}</p>",
        "{/if}",
      ].join("\n"),
    });

    const { allImports } = await mockedAnalyzer.findJSImportsExports(
      projectDir,
      false,
    );

    assert.ok(allImports["svelte"], "expected 'svelte' via tier 1 mask");
    const dayjsLines = Array.from(allImports["dayjs"]).map(
      (occurrence) => occurrence.lineNumber,
    );
    assert.ok(dayjsLines.includes(3), "expected import line 3");
  });

  it("uses the optional parser's script-buffer fallback when parseSvelteFile throws", async () => {
    const esmock = (await import("esmock")).default;
    const realSvelteUtils = await import("./svelteUtils.js");
    let bufferFallbackCalls = 0;
    const emptyFileAst = {
      errors: [],
      program: { body: [], type: "Program" },
      type: "File",
    };
    const fakeParserModule = {
      parseSvelteFile: () => {
        throw new Error("simulated template parse failure");
      },
      parseSvelteScriptBuffer: () => {
        bufferFallbackCalls += 1;
        return emptyFileAst;
      },
    };
    const mockedAnalyzer = await esmock("./analyzer.js", {
      "./svelteUtils.js": {
        ...realSvelteUtils,
        getSvelteTemplateParser: () => fakeParserModule,
        primeSvelteParser: async () => fakeParserModule,
      },
    });

    const projectDir = createProjectFiles("svelte-buffer-fallback", {
      "Broken.svelte": [
        "<script>",
        'import dayjs from "dayjs";',
        "</script>",
        "",
        "<p>{ 1 + }</p>",
      ].join("\n"),
    });

    const { allImports } = await mockedAnalyzer.findJSImportsExports(
      projectDir,
      false,
    );

    // The throwing template parse must route through the fallback and never
    // abort the component: the fake buffer parser returns an empty AST, so
    // no import is recovered, but the run completes and the fallback ran.
    assert.ok(bufferFallbackCalls >= 1, "expected the buffer fallback to run");
    assert.ok(allImports["svelte"], "expected framework evidence to survive");
  });

  it("uses the optional template parser for template usage occurrences when available", async () => {
    // The optional package may be absent (slim installs), so a missing
    // parser skips rather than fails this test; the tier 1 behaviour above
    // covers that configuration.
    const { getSvelteTemplateParser } = await import("./svelteUtils.js");
    if (!getSvelteTemplateParser()) {
      return;
    }
    const projectDir = createProjectFiles("svelte-tier2-template-usage", {
      "+page.svelte": [
        "<script>",
        'import dayjs from "dayjs";',
        "</script>",
        "",
        "<h1>{dayjs().format('YYYY')}</h1>",
      ].join("\n"),
    });

    const { allImports } = await findJSImportsExports(projectDir, false);
    const dayjsLines = Array.from(allImports["dayjs"]).map(
      (occurrence) => occurrence.lineNumber,
    );
    assert.ok(dayjsLines.includes(2), "expected import line 2");
    assert.ok(
      dayjsLines.includes(5),
      "expected the template usage on line 5 to be recorded",
    );
  });
});

// ---------------------------------------------------------------------------
// Vite / Vue CLI config file parsing
// ---------------------------------------------------------------------------

describe("findJSImportsExports() Vite and Vue config file support", () => {
  it("detects imports from vite.config.js (previously excluded by IGNORE_FILE_PATTERN)", async () => {
    const projectDir = createProjectFiles("vite-config-imports", {
      "vite.config.js": [
        "import { defineConfig } from 'vite'",
        "import vue from '@vitejs/plugin-vue'",
        "import vueJsx from '@vitejs/plugin-vue-jsx'",
        "export default defineConfig({ plugins: [vue(), vueJsx()] })",
      ].join("\n"),
      "src/main.js": "import { createApp } from 'vue'",
    });
    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(
      allImports["vite"],
      "expected 'vite' to be detected from vite.config.js",
    );
    assert.ok(
      allImports["@vitejs/plugin-vue"],
      "expected '@vitejs/plugin-vue' to be detected from vite.config.js",
    );
    assert.ok(
      allImports["@vitejs/plugin-vue-jsx"],
      "expected '@vitejs/plugin-vue-jsx' to be detected from vite.config.js",
    );
  });

  it("detects imports from vite.config.ts", async () => {
    const projectDir = createProjectFiles("vite-config-ts-imports", {
      "vite.config.ts": [
        "import { defineConfig } from 'vite'",
        "import vue from '@vitejs/plugin-vue'",
        "export default defineConfig({ plugins: [vue()] })",
      ].join("\n"),
    });
    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(
      allImports["vite"],
      "expected 'vite' to be detected from vite.config.ts",
    );
    assert.ok(
      allImports["@vitejs/plugin-vue"],
      "expected '@vitejs/plugin-vue' to be detected from vite.config.ts",
    );
  });

  it("detects imports from vue.config.js (Vue CLI)", async () => {
    const projectDir = createProjectFiles("vue-config-imports", {
      "vue.config.js": [
        "const { defineConfig } = require('@vue/cli-service')",
        "module.exports = defineConfig({ transpileDependencies: true })",
      ].join("\n"),
    });
    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(
      allImports["@vue/cli-service"],
      "expected '@vue/cli-service' to be detected from vue.config.js",
    );
  });

  it("extracts CSS preprocessor additionalData @import package references from vite.config.js", async () => {
    const projectDir = createProjectFiles("vite-config-css-additional-data", {
      "vite.config.js": [
        "import { defineConfig } from 'vite'",
        "export default defineConfig({",
        "  css: {",
        "    preprocessorOptions: {",
        "      scss: {",
        '        additionalData: `@import "bootstrap/scss/variables"; @import "~bulma/sass/utilities/_all";`',
        "      },",
        "    },",
        "  },",
        "})",
      ].join("\n"),
    });
    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(
      allImports["bootstrap"],
      "expected 'bootstrap' to be detected from CSS additionalData",
    );
    assert.ok(
      allImports["bulma"],
      "expected 'bulma' to be detected from CSS additionalData",
    );
  });

  it("does not detect packages from other .config.js files (e.g. jest.config.js)", async () => {
    const projectDir = createProjectFiles("jest-config-excluded", {
      "jest.config.js": [
        "module.exports = {",
        "  testEnvironment: 'jsdom',",
        "  transform: { '^.+\\.tsx?$': 'ts-jest' },",
        "}",
      ].join("\n"),
      "src/app.js": "import express from 'express'",
    });
    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(
      !allImports["ts-jest"],
      "expected 'ts-jest' NOT to be detected from jest.config.js",
    );
    assert.ok(
      allImports["express"],
      "expected 'express' to be detected from src/app.js",
    );
  });
});

describe("findJSImportsExports() Angular app.config.ts", () => {
  // #4456: ng new puts the root providers in src/app/app.config.ts, so a
  // package used only there had no occurrence while the file was skipped.
  const angularAppConfigDir = fileURLToPath(
    new URL("../../test/data/angular-app-config-repotest", import.meta.url),
  );
  const locations = (allImports, specifier) =>
    Array.from(allImports[specifier] || []).map(
      (occurrence) =>
        `${normalizePathForAssertion(occurrence.fileName)}:${occurrence.lineNumber}`,
    );

  it("reads the root providers in app.config.ts", async () => {
    const { allImports } = await findJSImportsExports(
      angularAppConfigDir,
      false,
    );
    assert.deepStrictEqual(locations(allImports, "@angular/service-worker"), [
      "src/app/app.config.ts:4",
      "src/app/app.config.ts:15",
    ]);
    assert.deepStrictEqual(locations(allImports, "@angular/common/http"), [
      "src/app/app.config.ts:2",
      "src/app/app.config.ts:13",
    ]);
    assert.deepStrictEqual(locations(allImports, "@ngrx/store"), [
      "src/app/app.config.ts:5",
      "src/app/app.config.ts:14",
    ]);
  });

  it("still skips the dev-server proxy config", async () => {
    const { allImports } = await findJSImportsExports(
      angularAppConfigDir,
      false,
    );
    assert.strictEqual(
      allImports["https-proxy-agent"],
      undefined,
      "expected src/proxy.conf.js to stay skipped",
    );
  });

  it("exempts only files named app.config.* or app.conf.*", async () => {
    const projectDir = createProjectFiles("app-config-names", {
      "src/app/app.config.ts": [
        "import { provideStore } from '@ngrx/store';",
        "export const appConfig = { providers: [provideStore()] };",
      ].join("\n"),
      "app.config.js": [
        "const { withPlugin } = require('app-config-js-dep');",
        "module.exports = withPlugin({});",
      ].join("\n"),
      "jest.config.ts": [
        "import { createCjsPreset } from 'jest-preset-angular/presets/index.js';",
        "export default { ...createCjsPreset() };",
      ].join("\n"),
      "webapp.config.ts": [
        "import tooling from 'webapp-config-dep';",
        "export default tooling;",
      ].join("\n"),
      "src/app/app.config.spec.ts": [
        "import { TestBed } from '@angular/core/testing';",
        "TestBed.configureTestingModule({});",
      ].join("\n"),
    });
    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.ok(allImports["@ngrx/store"], "expected app.config.ts to be parsed");
    assert.ok(
      allImports["app-config-js-dep"],
      "expected app.config.js to be parsed",
    );
    assert.strictEqual(
      allImports["jest-preset-angular"],
      undefined,
      "expected jest.config.ts to stay skipped",
    );
    assert.strictEqual(
      allImports["webapp-config-dep"],
      undefined,
      "expected webapp.config.ts to stay skipped",
    );
    assert.strictEqual(
      allImports["@angular/core/testing"],
      undefined,
      "expected app.config.spec.ts to stay skipped",
    );
  });

  it("applies the same rules to every JavaScript and TypeScript module extension", async () => {
    // The pattern used to cover only .js, .ts, and .tsx, so eslint.config.mjs
    // or Button.test.jsx were parsed while their .js siblings were skipped.
    const projectDir = createProjectFiles("config-module-extensions", {
      "eslint.config.mjs": [
        "import angular from 'angular-eslint';",
        "export default [angular.configs.tsRecommended];",
      ].join("\n"),
      "postcss.config.cjs":
        "module.exports = { plugins: [require('autoprefixer')] };\n",
      "vitest.config.mts": [
        "import { defineConfig } from 'vitest/config';",
        "export default defineConfig({});",
      ].join("\n"),
      "src/Button.test.jsx": [
        "import { render } from '@testing-library/react';",
        "render(null);",
      ].join("\n"),
      "src/types.d.mts": "import type { Ref } from 'declared-only-dep';\n",
      "astro.config.mjs": [
        "import { defineConfig } from 'astro/config';",
        "import react from '@astrojs/react';",
        "export default defineConfig({ integrations: [react()] });",
      ].join("\n"),
      "src/main.mjs": "import { createApp } from 'vue';\ncreateApp({});\n",
    });
    const { allImports } = await findJSImportsExports(projectDir, false);
    for (const [specifier, file] of [
      ["angular-eslint", "eslint.config.mjs"],
      ["autoprefixer", "postcss.config.cjs"],
      ["vitest/config", "vitest.config.mts"],
      ["@testing-library/react", "src/Button.test.jsx"],
      ["declared-only-dep", "src/types.d.mts"],
    ]) {
      assert.strictEqual(
        allImports[specifier],
        undefined,
        `expected ${file} to stay skipped`,
      );
    }
    // Astro integrations, like Vite plugins, are the build plugins the app
    // needs, so astro.config.* is parsed whatever its extension.
    assert.ok(
      allImports["@astrojs/react"],
      "expected astro.config.mjs to be parsed",
    );
    assert.ok(allImports.vue, "expected src/main.mjs to be parsed");
  });
});

describe("analyzer source walk", () => {
  // #4454: every source extension used to be a walk of its own, so each
  // directory was read ten times.
  const sourceTree = {
    "index.js": "import express from 'express';\nexpress();\n",
    "lib/util.mjs": "export const util = () => 1;\n",
    "lib/legacy.cjs": "module.exports = require('node:path');\n",
    "src/view.tsx": "export const View = () => <div />;\n",
    "src/App.vue": "<script>\nexport default {};\n</script>\n",
    "src/Page.svelte": "<script>\nlet count = 0;\n</script>\n",
    "src/nested/deep.ts": "export const deep: number = 1;\n",
  };

  it("reads each directory once for every source extension", async () => {
    const realFs = await import("node:fs");
    const reads = new Map();
    const readdirSync = (dir, ...rest) => {
      const key = normalizePathForAssertion(String(dir));
      reads.set(key, (reads.get(key) || 0) + 1);
      return realFs.readdirSync(dir, ...rest);
    };
    const mockedAnalyzer = await esmock("./analyzer.js", {
      "node:fs": { readdirSync },
    });
    const projectDir = createProjectFiles("walk-once", sourceTree);
    const scans = {
      detectJsCryptoInventory: () =>
        mockedAnalyzer.detectJsCryptoInventory(projectDir, false),
      detectMcpInventory: () =>
        mockedAnalyzer.detectMcpInventory(projectDir, false),
      detectExtensionCapabilities: () =>
        mockedAnalyzer.detectExtensionCapabilities(projectDir, false),
    };
    for (const [name, scan] of Object.entries(scans)) {
      reads.clear();
      await scan();
      // The project root, lib, src, and src/nested.
      assert.strictEqual(
        reads.size,
        4,
        `expected ${name} to read 4 directories, not ${reads.size}`,
      );
      for (const [dir, count] of reads) {
        assert.strictEqual(
          count,
          1,
          `expected ${name} to read ${dir} once, not ${count} times`,
        );
      }
    }
  });

  it("keeps occurrences grouped by extension in walk order", async () => {
    // One walk per extension put every .js file before every .mjs file, and
    // so on. Occurrences reach the BOM in that order, so the single walk keeps
    // it rather than the order the files were met in.
    const projectDir = createProjectFiles("walk-order", {
      "a.ts": "import 'express';\n",
      "b.mjs": "import 'express';\n",
      "c.js": "import 'express';\n",
      "lib/d.js": "import 'express';\n",
    });
    const { allImports } = await findJSImportsExports(projectDir, false);
    assert.deepStrictEqual(
      Array.from(allImports["express"] || []).map((occurrence) =>
        normalizePathForAssertion(occurrence.fileName),
      ),
      ["c.js", "lib/d.js", "b.mjs", "a.ts"],
    );
  });

  it("reads Angular stylesheets of every style extension", async () => {
    const projectDir = createProjectFiles("angular-style-extensions", {
      "angular.json": JSON.stringify({
        version: 1,
        projects: {
          app: {
            architect: {
              build: { builder: "@angular/build:application" },
            },
          },
        },
      }),
      "src/main.ts":
        "import { bootstrapApplication } from '@angular/platform-browser';\n",
      "src/styles.css": "@import 'normalize.css/normalize.css';\n",
      "src/legacy.less": "@import 'ng-zorro-antd/ng-zorro-antd.less';\n",
      "src/base.sass": "@use 'bulma/sass/utilities'\n",
      "src/theme.scss": "@use 'bootstrap/scss/bootstrap';\n",
    });
    const { allImports } = await findJSImportsExports(projectDir, false);
    for (const [packageName, styleFile] of [
      ["normalize.css", "src/styles.css"],
      ["ng-zorro-antd", "src/legacy.less"],
      ["bulma", "src/base.sass"],
      ["bootstrap", "src/theme.scss"],
    ]) {
      assert.ok(
        Array.from(allImports[packageName] || []).some(
          (occurrence) =>
            normalizePathForAssertion(occurrence.fileName) === styleFile,
        ),
        `expected ${packageName} from ${styleFile}`,
      );
    }
  });
});

describe("findJSImportsExports parallel file walk", async () => {
  // The golden scenarios each hold at most one JS file, so none of them cross
  // the worker threshold. Without this the threaded path would ship unexercised.
  //
  // The walk also stays inline for trees too small to be worth dividing, so the
  // fixture carries enough source to cross that gate as well. Each file is
  // padded with statements rather than a comment so the parse cost is real.
  const fileMap = {};
  const padding = Array.from(
    { length: 1600 },
    (_, p) => `const pad${p} = ${p} + 1;`,
  ).join("\n");
  for (let i = 0; i < 30; i++) {
    fileMap[`src/mod${i}.js`] = [
      `import express from 'express'`,
      `import { helper${i} } from './helper${i}.js'`,
      `import shared from '@scope/shared/sub/path'`,
      padding,
      `export const value${i} = helper${i}(express, shared)`,
      `export default value${i}`,
    ].join("\n");
  }
  // A file the parser cannot read, to pin that one bad file does not discard
  // the batch it was dispatched with.
  fileMap["src/broken.js"] = "import { from 'not-valid-javascript'";
  const projectDir = createProjectFiles("parallel-walk", fileMap);

  const collectIn = (threshold) => {
    const script = [
      "const { findJSImportsExports } = await import(process.env.WALK_MODULE);",
      "const { lastWorkerPoolSize } = await import(process.env.POOL_MODULE);",
      "const r = await findJSImportsExports(process.env.WALK_DIR, false);",
      "const norm = (o) => Object.fromEntries(",
      "  Object.entries(o).map(([k, v]) => [k, Array.from(v)]),",
      ");",
      "process.stdout.write(",
      "  JSON.stringify({",
      "    workers: lastWorkerPoolSize(),",
      "    i: norm(r.allImports),",
      "    e: norm(r.allExports),",
      "  }),",
      ");",
    ].join("\n");
    const result = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", script],
      {
        encoding: "utf-8",
        env: {
          ...process.env,
          CDXGEN_WORKER_THRESHOLD: String(threshold),
          WALK_MODULE: pathToFileURL(
            join(dirname(fileURLToPath(import.meta.url)), "analyzer.js"),
          ).href,
          POOL_MODULE: pathToFileURL(
            join(
              dirname(fileURLToPath(import.meta.url)),
              "..",
              "core",
              "parallel.js",
            ),
          ).href,
          WALK_DIR: projectDir,
        },
      },
    );
    assert.strictEqual(
      result.status,
      0,
      `walk with threshold ${threshold} exited ${result.status}: ${result.stderr}`,
    );
    return result.stdout;
  };

  /** The walk result with the pool size removed, for comparing the two paths. */
  const walkResult = (threshold) => {
    const parsed = JSON.parse(collectIn(threshold));
    const { workers, ...rest } = parsed;
    return { workers, body: JSON.stringify(rest) };
  };

  await it("produces the same imports and exports inline and across workers", async () => {
    const inline = walkResult(999999);
    const threaded = walkResult(1);
    assert.strictEqual(
      inline.workers,
      0,
      "the serial reference run used workers, so it is not a reference",
    );
    assert.ok(
      threaded.workers > 1,
      `the threaded run used ${threaded.workers} workers, so this comparison proves nothing`,
    );
    assert.ok(
      JSON.parse(inline.body).i["express"]?.length >= 30,
      "the fixture did not produce the shared-module occurrences this test compares",
    );
    assert.strictEqual(
      threaded.body,
      inline.body,
      "the threaded walk merged occurrences in a different order than the serial walk",
    );
  });

  await it("merges deterministically across repeated threaded runs", async () => {
    const first = walkResult(1);
    const second = walkResult(1);
    assert.ok(first.workers > 1, "the runs compared here did not use workers");
    assert.strictEqual(
      second.body,
      first.body,
      "two threaded walks of the same tree disagreed, so completion order is reaching the result",
    );
  });

  await it("orders occurrences of a shared module by file path", async () => {
    // Comparing the two paths to each other cannot detect a merge order that
    // changed for both. The order the walk emits is the file-walk order, so
    // asserting it directly pins what reaches the BOM.
    const occurrences = JSON.parse(collectIn(1)).i["express"];
    const files = occurrences.map((occurrence) => occurrence.fileName);
    assert.deepStrictEqual(
      files,
      [...files].sort(),
      "occurrences are no longer in file-walk order",
    );
  });
});

describe("analyzeJsCryptoSource() roles and operations", () => {
  const analyze = (source) => analyzeJsCryptoSource(source);

  it("records the construction and the digest of an HMAC separately", () => {
    const { algorithms } = analyze(
      [
        "const crypto = require('node:crypto');",
        "module.exports = (key, data) =>",
        "  crypto.createHmac('sha256', key).update(data).digest();",
      ].join("\n"),
    );
    const hmac = algorithms.find(
      (entry) => entry.name === "sha256" && entry.scheme === "hmac",
    );
    assert.ok(hmac, "the HMAC construction is recorded");
    assert.strictEqual(hmac.role, "algorithm");
    assert.strictEqual(hmac.operation, "tag");
    assert.strictEqual(hmac.source, "node:crypto.createHmac");
    // No plain sha-256 algorithm is recorded for the call: the digest only
    // becomes a hash through the collector's expansion of the construction.
    assert.ok(
      !algorithms.some((entry) => entry.name === "sha256" && !entry.scheme),
      "the digest is never recorded as an algorithm of its own",
    );
  });

  it("records the digest of a signature call for the collector to settle", () => {
    const { algorithms } = analyze(
      [
        "import { createSign, sign } from 'node:crypto';",
        "createSign('sha256');",
        "sign('sha512', data, key);",
        "createSign('RSA-SHA256');",
      ].join("\n"),
    );
    const sha256Digest = algorithms.find(
      (entry) =>
        entry.name === "sha256" && entry.source === "node:crypto.createSign",
    );
    assert.ok(sha256Digest, "the createSign digest is recorded");
    assert.strictEqual(sha256Digest.operation, "sign");
    const sha512Digest = algorithms.find(
      (entry) => entry.name === "sha512" && entry.source === "node:crypto.sign",
    );
    assert.ok(sha512Digest, "the crypto.sign digest is recorded");
    assert.strictEqual(sha512Digest.operation, "sign");
    const scheme = algorithms.find(
      (entry) => entry.name === "RSA-SHA256" && entry.role === "algorithm",
    );
    assert.ok(scheme, "a full scheme name stays an algorithm");
    assert.strictEqual(scheme.operation, "sign");
  });

  it("records PBKDF2 as the algorithm and its digest as a hash", () => {
    const { algorithms } = analyze(
      "const crypto = require('node:crypto'); crypto.pbkdf2Sync(p, s, 600000, 32, 'sha256');",
    );
    const pbkdf2 = algorithms.find((entry) => entry.name === "PBKDF2");
    assert.ok(pbkdf2);
    assert.strictEqual(pbkdf2.role, "algorithm");
    assert.strictEqual(pbkdf2.operation, "keyderive");
    const digest = algorithms.find(
      (entry) => entry.name === "sha256" && entry.role === "hash",
    );
    assert.ok(digest, "the PBKDF2 digest is a hash");
    assert.strictEqual(digest.source, "node:crypto.pbkdf2Sync:hash");
  });

  it("gives key generations the key-type role and the keygen operation", () => {
    const { algorithms } = analyze(
      [
        "const crypto = require('node:crypto');",
        "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
        "crypto.generateKeyPairSync('ed25519');",
      ].join("\n"),
    );
    const rsa = algorithms.find((entry) => entry.name === "rsa");
    assert.ok(rsa);
    assert.strictEqual(rsa.role, "key-type");
    assert.strictEqual(rsa.operation, "keygen");
    assert.strictEqual(rsa.modulusLength, 2048);
    const ed = algorithms.find((entry) => entry.name === "ed25519");
    assert.ok(ed);
    assert.strictEqual(ed.role, "key-type");
    assert.strictEqual(ed.operation, "keygen");
  });

  it("maps the WebCrypto calls a global subtle object receives", () => {
    const { algorithms } = analyze(
      [
        "const { subtle } = globalThis.crypto;",
        "await subtle.generateKey({ name: 'ML-KEM-768' }, false, ['encapsulateBits', 'decapsulateBits']);",
        "await globalThis.crypto.subtle.deriveBits({ name: 'ECDH', public: pk }, sk, 256);",
        "await window.crypto.subtle.encrypt({ name: 'AES-GCM', length: 256 }, key, data);",
      ].join("\n"),
    );
    const mlKem = algorithms.find((entry) => entry.name === "ML-KEM-768");
    assert.ok(mlKem, "the ML-KEM key generation is seen");
    assert.strictEqual(mlKem.role, "key-type");
    assert.strictEqual(mlKem.operation, "keygen");
    assert.deepStrictEqual(mlKem.usageOperations, [
      "encapsulate",
      "decapsulate",
    ]);
    const ecdh = algorithms.find((entry) => entry.name === "ECDH");
    assert.ok(ecdh, "the ECDH deriveBits is seen through the global object");
    assert.strictEqual(ecdh.operation, "keyderive");
    const aes = algorithms.find(
      (entry) => entry.name === "AES-GCM" && entry.operation === "encrypt",
    );
    assert.ok(aes, "the window.crypto.subtle.encrypt is seen");
  });

  it("maps the JOSE and JWE algorithms of setProtectedHeader and verify options", () => {
    const { algorithms } = analyze(
      [
        "import * as jose from 'jose';",
        "new jose.SignJWT(payload).setProtectedHeader({ alg: 'ES256' }).sign(key);",
        "new jose.CompactEncrypt(data).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A128CBC-HS256' }).encrypt(k);",
        "jose.jwtVerify(token, key, { algorithms: ['PS384'] });",
      ].join("\n"),
    );
    const es256 = algorithms.find((entry) => entry.name === "ES256");
    assert.ok(es256, "the JWS alg is recorded");
    assert.strictEqual(es256.operation, "sign");
    const oaep = algorithms.find((entry) => entry.name === "RSA-OAEP-256");
    assert.ok(oaep, "the JWE alg is recorded");
    // The collector upgrades a JWE key-management algorithm to encryption;
    // the traversal only knows the header named an algorithm.
    assert.strictEqual(oaep.operation, "sign");
    // The raw enc reaches the collector, which skips the composite whole.
    const composite = algorithms.find(
      (entry) => entry.name === "A128CBC-HS256",
    );
    assert.ok(composite, "the composite enc is recorded for the collector");
    const ps384 = algorithms.find((entry) => entry.name === "PS384");
    assert.ok(ps384, "the verify allow-list is recorded");
    assert.strictEqual(ps384.operation, "verify");
  });

  it("records the RSA encryption padding the call states", () => {
    const { algorithms } = analyze(
      [
        "const crypto = require('node:crypto');",
        "crypto.publicEncrypt({ key, oaepHash: 'sha256' }, data);",
        "crypto.privateDecrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, data);",
      ].join("\n"),
    );
    const oaep = algorithms.find((entry) => entry.name === "id-RSAES-OAEP");
    assert.ok(oaep, "the default OAEP padding is recorded");
    assert.strictEqual(oaep.operation, "encrypt");
    const pkcs1 = algorithms.find((entry) => entry.name === "rsaEncryption");
    assert.ok(pkcs1, "the PKCS#1 padding names rsaEncryption");
    assert.strictEqual(pkcs1.operation, "decrypt");
  });
});

describe("analyzeJsCryptoSource() key sites", () => {
  const analyze = (source) => analyzeJsCryptoSource(source);

  it("tracks a generated pair, its halves and the calls they flow into", () => {
    const { keys } = analyze(
      [
        "const crypto = require('node:crypto');",
        "const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');",
        "export function sign(data) {",
        "  return crypto.sign(null, data, privateKey);",
        "}",
        "export function verify(data, signature) {",
        "  return crypto.verify(null, data, publicKey, signature);",
        "}",
      ].join("\n"),
    );
    assert.strictEqual(keys.sites.length, 1);
    const site = keys.sites[0];
    assert.deepStrictEqual(site.materialTypes, ["private-key", "public-key"]);
    assert.deepStrictEqual(site.origins, [{ kind: "generated" }]);
    assert.strictEqual(site.algorithm.name, "ed25519");
    assert.strictEqual(keys.uses.length, 2);
    const signUse = keys.uses.find((use) => use.operation === "sign");
    assert.ok(signUse);
    assert.strictEqual(signUse.refs[0].site, 0);
    assert.strictEqual(signUse.refs[0].part, "private");
    const verifyUse = keys.uses.find((use) => use.operation === "verify");
    assert.strictEqual(verifyUse.refs[0].part, "public");
  });

  it("keeps same-named bindings of two functions apart", () => {
    const { keys } = analyze(
      [
        "import { subtle } from 'node:crypto';",
        "async function kem() {",
        "  const keys = await subtle.generateKey({ name: 'ML-KEM-768' }, false, []);",
        "  return subtle.decapsulateBits({ name: 'ML-KEM-768' }, keys.privateKey, ct);",
        "}",
        "async function dsa() {",
        "  const keys = await subtle.generateKey({ name: 'ML-DSA-65' }, false, []);",
        "  return subtle.sign({ name: 'ML-DSA-65' }, keys.privateKey, data);",
        "}",
      ].join("\n"),
    );
    assert.strictEqual(keys.sites.length, 2);
    assert.strictEqual(keys.uses.length, 2);
    const kemSite = keys.sites.find((site) => site.line === 3);
    const dsaUse = keys.uses.find((use) => use.callName === "webcrypto.sign");
    assert.ok(dsaUse);
    assert.strictEqual(dsaUse.refs[0].site, keys.sites.indexOf(keys.sites[1]));
    assert.ok(kemSite);
  });

  it("records the origins of a loaded key and follows the binding", () => {
    const { keys } = analyze(
      [
        "const crypto = require('node:crypto');",
        "const fs = require('node:fs');",
        "const pem = fs.readFileSync('/etc/app/ecdh.key');",
        "const key = crypto.createPrivateKey(pem);",
      ].join("\n"),
    );
    assert.strictEqual(keys.sites.length, 1);
    const site = keys.sites[0];
    assert.deepStrictEqual(site.origins, [
      {
        kind: "file",
        line: 3,
        column: 12,
        path: "/etc/app/ecdh.key",
      },
    ]);
    assert.strictEqual(site.scope, "module");
    assert.strictEqual(site.materialTypes, undefined || site.materialTypes);
    assert.deepStrictEqual(site.materialTypes, ["private-key"]);
  });

  it("follows a parameter to the call site that passes a tracked key", () => {
    const { keys } = analyze(
      [
        "const crypto = require('node:crypto');",
        "const fs = require('node:fs');",
        "function signWith(key, data) {",
        "  return crypto.sign('sha256', data, key);",
        "}",
        "function signRelease(data) {",
        "  return signWith(crypto.createPrivateKey(fs.readFileSync('/etc/release/signing.pem')), data);",
        "}",
      ].join("\n"),
    );
    assert.strictEqual(keys.sites.length, 1);
    const site = keys.sites[0];
    assert.strictEqual(site.line, 7);
    assert.deepStrictEqual(
      site.origins.map((origin) => origin.kind),
      ["file"],
    );
    assert.strictEqual(site.origins[0].path, "/etc/release/signing.pem");
    assert.strictEqual(keys.uses.length, 1);
    assert.strictEqual(keys.uses[0].hash, "sha256");
    assert.strictEqual(keys.uses[0].refs[0].site, 0);
  });

  it("synthesizes the secret of a MAC call and names its origin", () => {
    const { keys } = analyze(
      [
        "import jwt from 'jsonwebtoken';",
        "const SECRET = 'literals are never copied anywhere';",
        "export function issue(payload) {",
        "  return jwt.sign(payload, SECRET);",
        "}",
      ].join("\n"),
    );
    assert.strictEqual(keys.sites.length, 1);
    const site = keys.sites[0];
    assert.deepStrictEqual(site.materialTypes, ["secret-key"]);
    assert.deepStrictEqual(
      site.origins.map((origin) => origin.kind),
      ["literal"],
    );
    assert.strictEqual(keys.uses.length, 1);
    assert.strictEqual(keys.uses[0].operation, "sign");
    assert.strictEqual(keys.uses[0].algorithmName, "HS256");
  });

  it("binds the callback halves of an async generateKeyPair", () => {
    const { keys } = analyze(
      [
        "const crypto = require('node:crypto');",
        "export function make(done) {",
        "  crypto.generateKeyPair('rsa', { modulusLength: 1024 }, (err, publicKey, privateKey) => {",
        "    if (err) return done(err);",
        "    return done(null, crypto.sign('sha256', Buffer.from('x'), privateKey));",
        "  });",
        "}",
      ].join("\n"),
    );
    assert.strictEqual(keys.sites.length, 1);
    const site = keys.sites[0];
    assert.strictEqual(site.size, 1024);
    assert.strictEqual(keys.uses.length, 1);
    assert.strictEqual(keys.uses[0].refs[0].part, "private");
    assert.strictEqual(keys.uses[0].hash, "sha256");
  });

  it("exports and follows a key across one relative import", async () => {
    const { mkdtempSync, writeFileSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-keys-crossfile-"));
    try {
      mkdirSync(join(projectDir, "lib"));
      writeFileSync(
        join(projectDir, "lib", "keys.js"),
        [
          "const crypto = require('node:crypto');",
          "const fs = require('node:fs');",
          "const issuerKey = crypto.createPrivateKey(fs.readFileSync('/etc/app/issuer.pem'));",
          "module.exports = { issuerKey };",
        ].join("\n"),
        "utf-8",
      );
      writeFileSync(
        join(projectDir, "index.js"),
        [
          "const jwt = require('jsonwebtoken');",
          "const { issuerKey } = require('./lib/keys');",
          "export function token(payload) {",
          "  return jwt.sign(payload, issuerKey, { algorithm: 'ES256' });",
          "}",
        ].join("\n"),
        "utf-8",
      );
      const inventory = await detectJsCryptoInventory(projectDir, false);
      assert.ok(inventory.keys, "the inventory carries the key analysis");
      assert.strictEqual(inventory.keys.sites.length, 1);
      const site = inventory.keys.sites[0];
      assert.strictEqual(site.fileName, "lib/keys.js");
      const use = inventory.keys.uses.find(
        (entry) => entry.fileName === "index.js",
      );
      assert.ok(use, "the import use resolves");
      assert.strictEqual(use.refs[0].site, 0);
      assert.strictEqual(use.algorithmName, "ES256");
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });
});

describe("analyzeJsCryptoSource() key bindings follow JavaScript scoping", () => {
  const sitesOf = (source) => analyzeJsCryptoSource(source).keys?.sites || [];
  const usesOf = (source) => analyzeJsCryptoSource(source).keys?.uses || [];
  const refSites = (use) => use.refs.map((ref) => ref.site);

  it("keeps same-named keys in sibling blocks apart", () => {
    const uses = usesOf(
      [
        "const crypto = require('node:crypto');",
        "if (x) {",
        "  const key = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;",
        "  crypto.sign('sha256', d, key);",
        "} else {",
        "  const key = crypto.generateKeyPairSync('ed25519').privateKey;",
        "  crypto.sign(null, d, key);",
        "}",
      ].join("\n"),
    );
    assert.deepStrictEqual(uses.map(refSites), [[0], [1]]);
  });

  it("lets a parameter shadow an outer key and follows the callers instead", () => {
    const uses = usesOf(
      [
        "const crypto = require('node:crypto');",
        "const key = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;",
        "function signWith(key) { return crypto.sign(null, d, key); }",
        "signWith(crypto.generateKeyPairSync('ed25519').privateKey);",
      ].join("\n"),
    );
    assert.strictEqual(uses.length, 1);
    assert.deepStrictEqual(refSites(uses[0]), [1]);
  });

  it("keeps same-named inner functions in different scopes apart", () => {
    const uses = usesOf(
      [
        "const crypto = require('node:crypto');",
        "function a() { function s(k) { return crypto.sign('sha256', d, k); } s(crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey); }",
        "function b() { function s(k) { return crypto.sign(null, d, k); } s(crypto.generateKeyPairSync('ed25519').privateKey); }",
      ].join("\n"),
    );
    assert.deepStrictEqual(uses.map(refSites).sort(), [[0], [1]]);
  });

  it("does not take a local name for the library alias", () => {
    const source = [
      "const crypto = require('node:crypto');",
      "const jwt = require('jsonwebtoken');",
      "function f(jwt) { jwt.sign({}, 'not-a-secret'); }",
      "function g() { const crypto = { generateKeyPairSync() {} }; crypto.generateKeyPairSync('rsa', { modulusLength: 512 }); }",
      "pdf.createSign('x').update(y).sign(k);",
      "builder.setProtectedHeader({ alg: 'RS256' }).sign(k);",
    ].join("\n");
    const result = analyzeJsCryptoSource(source);
    assert.deepStrictEqual(result.keys?.sites || [], []);
    assert.deepStrictEqual(result.keys?.uses || [], []);
    assert.deepStrictEqual(result.algorithms, []);
  });

  it("keeps the scope of a key held in a function-local rebind", () => {
    const sites = sitesOf(
      [
        "const crypto = require('node:crypto');",
        "let key = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;",
        "function g() { let key; key = crypto.generateKeyPairSync('ed25519').privateKey; return key; }",
      ].join("\n"),
    );
    assert.deepStrictEqual(
      sites.map((site) => site.scope),
      ["module", "call"],
    );
  });

  it("bounds the links of a binding assigned many times", () => {
    const lines = ["const crypto = require('node:crypto');", "let key;"];
    for (let index = 0; index < 500; index++) {
      lines.push(
        "key = crypto.generateKeyPairSync('ed25519').privateKey; crypto.sign(null, d, key);",
      );
    }
    const uses = usesOf(lines.join("\n"));
    const refCount = uses.reduce((total, use) => total + use.refs.length, 0);
    assert.ok(refCount <= 500 * 16, `${refCount} links`);
  });
});

describe("analyzeJsCryptoSource() key origins", () => {
  const originsOf = (source) =>
    (analyzeJsCryptoSource(source).keys?.sites || []).map((site) =>
      site.origins.map((origin) =>
        [origin.kind, origin.path, origin.envVar].filter(Boolean).join(":"),
      ),
    );

  const sortedOriginsOf = (source) =>
    originsOf(source).sort((left, right) =>
      left.join(",").localeCompare(right.join(","), "en"),
    );

  it("never takes a path from an unrelated constant of the same name", () => {
    assert.deepStrictEqual(
      originsOf(
        [
          "const crypto = require('node:crypto');",
          "const fs = require('node:fs');",
          "function login() { const p = 'hunter2-db-password'; return db.connect(p); }",
          "function loadKey(p) { return crypto.createPrivateKey(fs.readFileSync(p)); }",
        ].join("\n"),
      ),
      [["file"]],
    );
    assert.deepStrictEqual(
      originsOf(
        [
          "const crypto = require('node:crypto');",
          "const fs = require('node:fs');",
          "const keyFile = '/etc/app/signing.pem';",
          "crypto.createPrivateKey(fs.readFileSync(keyFile));",
        ].join("\n"),
      ),
      [["file:/etc/app/signing.pem"]],
    );
  });

  it("reports both sides of a fallback and partly literal secrets", () => {
    assert.deepStrictEqual(
      sortedOriginsOf(
        [
          "const crypto = require('node:crypto');",
          "const secret = process.env.HMAC_SECRET || 'hardcoded-fallback';",
          "crypto.createHmac('sha256', secret);",
          "crypto.createHmac('sha256', prefix + 'suffix');",
          "crypto.createPrivateKey({ key: fs.readFileSync('/k.pem'), passphrase });",
        ].join("\n"),
      ),
      [["environment:HMAC_SECRET", "literal"], ["file:/k.pem"], ["literal"]],
    );
  });

  it("reads algorithms from the jsonwebtoken options only", () => {
    const result = analyzeJsCryptoSource(
      [
        "const jwt = require('jsonwebtoken');",
        "jwt.sign({ name: 'alice@example.com', hash: 'pw-hash' }, key, { algorithm: 'RS256' });",
      ].join("\n"),
    );
    assert.deepStrictEqual(
      result.algorithms.map((algorithm) => algorithm.name),
      ["RS256"],
    );
  });

  it("states the size of generated RSA-PSS, DH and symmetric keys", () => {
    const sites = analyzeJsCryptoSource(
      [
        "const crypto = require('node:crypto');",
        "crypto.generateKeySync('hmac', { length: 256 });",
        "crypto.generateKeyPairSync('rsa-pss', { modulusLength: 1024 });",
        "crypto.generateKeyPairSync('dh', { primeLength: 1024 });",
        "const dh = crypto.createDiffieHellman(1024); dh.generateKeys();",
        "crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });",
        "crypto.subtle.generateKey({ name: 'AES-GCM', length: 128 }, true, ['encrypt']);",
      ].join("\n"),
    ).keys.sites;
    assert.deepStrictEqual(
      sites.map((site) => site.size),
      [256, 1024, 1024, 1024, undefined, 128],
    );
    assert.deepStrictEqual(sites[0].materialTypes, ["secret-key"]);
    assert.strictEqual(sites[3].algorithm.name, "DH");
  });

  it("follows TypeScript satisfies and optional calls", () => {
    const result = analyzeJsCryptoSource(
      [
        "import crypto from 'node:crypto';",
        "const k = (crypto.generateKeyPairSync('ed25519').privateKey satisfies KeyObject);",
        "crypto.sign(null, d, k);",
        "crypto.createHash?.('md5');",
      ].join("\n"),
    );
    assert.deepStrictEqual(result.keys.uses[0].refs, [
      { site: 0, part: "private" },
    ]);
    assert.ok(result.algorithms.some((algorithm) => algorithm.name === "md5"));
  });
});

describe("detectJsCryptoInventory() follows one module step", () => {
  it("keeps the key half and reads CommonJS and default exports", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-key-modules-"));
    try {
      const files = {
        "a.mjs": [
          "import crypto from 'node:crypto';",
          "export const ka = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;",
          "export default crypto.generateKeyPairSync('ed25519').privateKey;",
        ],
        "b.mjs": [
          "import crypto from 'node:crypto';",
          "import dk, { ka } from './a.mjs';",
          "crypto.sign('sha256', d, ka);",
          "crypto.sign(null, d, dk);",
        ],
        "e.js": [
          "const crypto = require('node:crypto');",
          "module.exports.signingKey = crypto.generateKeyPairSync('ed25519').privateKey;",
        ],
        "g.js": [
          "const crypto = require('node:crypto');",
          "const keys = require('./e');",
          "crypto.sign(null, x, keys.signingKey);",
          "crypto.sign(null, x, require('./e').signingKey);",
        ],
      };
      for (const [name, lines] of Object.entries(files)) {
        writeFileSync(join(projectDir, name), lines.join("\n"));
      }
      const { keys } = await detectJsCryptoInventory(projectDir);
      const siteAt = (fileName, line) =>
        keys.sites.findIndex(
          (site) => site.fileName === fileName && site.line === line,
        );
      const refsAt = (fileName, line) =>
        keys.uses.find((use) => use.fileName === fileName && use.line === line)
          ?.refs;
      assert.deepStrictEqual(refsAt("b.mjs", 3), [
        { site: siteAt("a.mjs", 2), part: "private" },
      ]);
      assert.deepStrictEqual(refsAt("b.mjs", 4), [
        { site: siteAt("a.mjs", 3), part: "private" },
      ]);
      assert.deepStrictEqual(refsAt("g.js", 3), [
        { site: siteAt("e.js", 2), part: "private" },
      ]);
      assert.deepStrictEqual(refsAt("g.js", 4), refsAt("g.js", 3));
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });
});

describe("analyzeJsCryptoFile() RSA options arguments", () => {
  const namesOf = (analysis) =>
    analysis.algorithms.map((algorithm) => algorithm.name);
  const atLine = (analysis, line) =>
    analysis.algorithms.filter((algorithm) => algorithm.lineNumber === line);

  it("reads the options object written in the call", () => {
    const projectDir = createProject(
      "js-rsa-options-literal",
      [
        "const crypto = require('node:crypto');",
        "function raw(publicKey, block) {",
        "  return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_NO_PADDING }, block);",
        "}",
      ].join("\n"),
    );
    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    assert.ok(namesOf(analysis).includes("rsaEncryption"));
  });

  it("reads the options object behind a name with one assignment", () => {
    const projectDir = createProject(
      "js-rsa-options-name",
      [
        "const crypto = require('node:crypto');",
        "function seal(publicKey, secret) {",
        "  const options = { key: publicKey, oaepHash: 'sha256' };",
        "  return crypto.publicEncrypt(options, secret);",
        "}",
      ].join("\n"),
    );
    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    // The names are the ones the source states; the OID table normalizes
    // them at aggregation.
    assert.ok(namesOf(analysis).includes("id-RSAES-OAEP"));
    assert.ok(namesOf(analysis).includes("sha256"));
    assert.ok(!namesOf(analysis).includes("sha-1"));
  });

  it("reads every option of a name assigned more than once as unknown", () => {
    const projectDir = createProject(
      "js-rsa-options-reassigned",
      [
        "const crypto = require('node:crypto');",
        "function seal(publicKey, secret) {",
        "  let options = { key: publicKey, padding: crypto.constants.RSA_NO_PADDING };",
        "  options = { key: publicKey };",
        "  return crypto.publicEncrypt(options, secret);",
        "}",
      ].join("\n"),
    );
    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    // Either assignment may reach the call, so neither the OAEP default nor
    // the raw padding is proven: only RSA encryption is.
    assert.ok(namesOf(analysis).includes("rsaEncryption"));
    assert.ok(!namesOf(analysis).includes("id-RSAES-OAEP"));
    assert.ok(!namesOf(analysis).includes("sha-1"));
  });

  it("reads an option written after the declaration as unknown", () => {
    for (const [label, write] of [
      ["member", "  options.padding = crypto.constants.RSA_PKCS1_PADDING;"],
      ["computed", "  options[field] = 1;"],
      [
        "assign",
        "  Object.assign(options, { padding: crypto.constants.RSA_NO_PADDING });",
      ],
    ]) {
      const projectDir = createProject(
        `js-rsa-options-written-${label}`,
        [
          "const crypto = require('node:crypto');",
          "function seal(publicKey, secret, field) {",
          "  const options = { key: publicKey };",
          write,
          "  return crypto.publicEncrypt(options, secret);",
          "}",
        ].join("\n"),
      );
      const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
      assert.ok(namesOf(analysis).includes("rsaEncryption"), label);
      assert.ok(!namesOf(analysis).includes("id-RSAES-OAEP"), label);
    }
  });

  it("keeps the OAEP default when a write sets another option", () => {
    const projectDir = createProject(
      "js-rsa-options-written-other",
      [
        "const crypto = require('node:crypto');",
        "function seal(publicKey, secret) {",
        "  const options = { key: publicKey };",
        "  options.oaepLabel = Buffer.from('label');",
        "  return crypto.publicEncrypt(options, secret);",
        "}",
      ].join("\n"),
    );
    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    assert.ok(namesOf(analysis).includes("id-RSAES-OAEP"));
    assert.ok(!namesOf(analysis).includes("rsaEncryption"));
  });

  it("resolves a spread of a base object", () => {
    const projectDir = createProject(
      "js-rsa-options-spread",
      [
        "const crypto = require('crypto');",
        "const BASE = { padding: crypto.constants.RSA_PKCS1_PADDING };",
        "function legacy(publicKey, secret) {",
        "  return crypto.publicEncrypt({ ...BASE, key: publicKey }, secret);",
        "}",
      ].join("\n"),
    );
    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    assert.ok(namesOf(analysis).includes("rsaEncryption"));
    assert.ok(!namesOf(analysis).includes("id-RSAES-OAEP"));
  });

  it("keeps a spread through a relative import unknown", () => {
    const projectDir = createProject(
      "js-rsa-options-import-spread",
      [
        "const crypto = require('crypto');",
        "const { ENCRYPT_OPTIONS } = require('./shared.js');",
        "function seal(publicKey, secret) {",
        "  return crypto.publicEncrypt({ ...ENCRYPT_OPTIONS, key: publicKey }, secret);",
        "}",
      ].join("\n"),
    );
    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    // The padding may hide behind the import: only the call itself says RSA.
    assert.ok(namesOf(analysis).includes("rsaEncryption"));
    assert.ok(!namesOf(analysis).includes("id-RSAES-OAEP"));
  });

  it("reads a padding taken from a parameter as unknown", () => {
    const projectDir = createProject(
      "js-rsa-options-parameter",
      [
        "const crypto = require('crypto');",
        "function seal(publicKey, secret, padding) {",
        "  return crypto.publicEncrypt({ key: publicKey, padding }, secret);",
        "}",
      ].join("\n"),
    );
    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    assert.ok(namesOf(analysis).includes("rsaEncryption"));
    assert.ok(!namesOf(analysis).includes("id-RSAES-OAEP"));
  });

  it("unwraps each TypeScript form around the argument", () => {
    const projectDir = join(baseTempDir, "js-rsa-options-ts");
    mkdirSync(projectDir, { recursive: true });
    writeFileSync(
      join(projectDir, "index.ts"),
      [
        "import { publicEncrypt, privateDecrypt, KeyObject, RsaPublicKey } from 'node:crypto';",
        "export function seal(publicKey: KeyObject, secret: Buffer): Buffer {",
        "  const options: RsaPublicKey = { key: publicKey };",
        "  return publicEncrypt(options, secret);",
        "}",
        "export function open(privateKey: KeyObject, sealed: Buffer): Buffer {",
        "  return privateDecrypt(privateKey as KeyObject, sealed);",
        "}",
        "export function satisfies(publicKey: KeyObject, secret: Buffer): Buffer {",
        "  const typed = { key: publicKey } satisfies RsaPublicKey;",
        "  return publicEncrypt({ ...typed }, secret);",
        "}",
        "export function nonNull(publicKey: KeyObject, secret: Buffer): Buffer {",
        "  return publicEncrypt(publicKey!, secret);",
        "}",
      ].join("\n"),
      { encoding: "utf-8" },
    );
    const analysis = analyzeJsCryptoFile(join(projectDir, "index.ts"));
    // The typed options object resolves; the asserted key stays a key.
    const sealLine = atLine(analysis, 4);
    assert.ok(
      sealLine.some((algorithm) => algorithm.name === "id-RSAES-OAEP"),
      "the typed options object of seal resolves",
    );
    const openLine = atLine(analysis, 7);
    assert.ok(
      openLine.some((algorithm) => algorithm.name === "id-RSAES-OAEP"),
      "the type-asserted key keeps the OAEP default",
    );
    const satisfiesLine = atLine(analysis, 11);
    assert.ok(
      satisfiesLine.some((algorithm) => algorithm.name === "id-RSAES-OAEP"),
      "the satisfies-checked options object resolves",
    );
    const nonNullLine = atLine(analysis, 14);
    assert.ok(
      nonNullLine.some((algorithm) => algorithm.name === "id-RSAES-OAEP"),
      "the non-null-asserted key keeps the OAEP default",
    );
  });
});

// ---------------------------------------------------------------------------
// Issue 4930: the webcrypto holder forms, the raw-seed key imports, and the
// TLS group settings in code
// ---------------------------------------------------------------------------

describe("analyzeJsCryptoSource() webcrypto holder forms", () => {
  it("reads subtle through require('node:crypto').webcrypto", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { subtle } = require('node:crypto').webcrypto;",
        "subtle.generateKey({ name: 'ML-KEM-1024' }, true, ['encapsulateKey', 'decapsulateKey']).then(() => {});",
      ].join("\n"),
    );
    const generated = analysis.algorithms.find(
      (algorithm) => algorithm.name === "ML-KEM-1024",
    );
    assert.ok(generated, "the ML-KEM-1024 keygen is detected");
    assert.strictEqual(generated.source, "webcrypto.generateKey");
    assert.deepStrictEqual(generated.usageOperations, [
      "encapsulate",
      "decapsulate",
    ]);
  });

  it("reads a renamed webcrypto import", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "import { webcrypto as wc } from 'node:crypto';",
        "wc.subtle.generateKey({ name: 'ML-DSA-65' }, true, ['sign', 'verify']).then(() => {});",
      ].join("\n"),
    );
    assert.ok(
      analysis.algorithms.some((algorithm) => algorithm.name === "ML-DSA-65"),
      "the ML-DSA-65 keygen is detected through the renamed holder",
    );
  });
});

describe("analyzeJsCryptoSource() key imports that state the algorithm", () => {
  it("records the raw-seed asymmetricKeyType as the key's algorithm", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { createPrivateKey } = require('node:crypto');",
        "const seed = Buffer.alloc(32, 7);",
        "const key = createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: 'ml-kem-768' });",
      ].join("\n"),
    );
    const algorithm = analysis.algorithms.find(
      (entry) => entry.name === "ml-kem-768",
    );
    assert.ok(algorithm, "the raw-seed key type is an algorithm record");
    assert.strictEqual(algorithm.role, "key-type");
    assert.strictEqual(
      algorithm.source,
      "node:crypto.createPrivateKey:key-type",
    );
    const site = analysis.keys.sites[0];
    assert.ok(site, "the call makes a key site");
    assert.strictEqual(site.algorithm?.name, "ml-kem-768");
  });

  it("records a JWK with kty AKP and a PQ alg", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { createPrivateKey } = require('node:crypto');",
        "const key = createPrivateKey({ key: { kty: 'AKP', alg: 'ML-DSA-65', priv: 'AA' }, format: 'jwk' });",
      ].join("\n"),
    );
    const algorithm = analysis.algorithms.find(
      (entry) => entry.name === "ml-dsa-65",
    );
    assert.ok(algorithm, "the AKP algorithm is recorded");
    assert.strictEqual(algorithm.role, "key-type");
  });
});

describe("analyzeJsCryptoSource() TLS group settings in code", () => {
  it("records ecdhCurve from the tls, https and http2 constructors", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const tls = require('node:tls');",
        "const https = require('node:https');",
        "const http2 = require('node:http2');",
        "tls.createServer({ ecdhCurve: 'X25519MLKEM768' }, () => {});",
        "tls.connect({ ecdhCurve: 'SecP384r1MLKEM1024:X25519' });",
        "tls.createSecureContext({ ecdhCurve: 'MLKEM768' });",
        "https.createServer({ ecdhCurve: 'MLKEM1024' }, () => {});",
        "new https.Agent({ ecdhCurve: 'MLKEM512' });",
        "http2.createSecureServer({ ecdhCurve: 'MLKEM768' });",
        "http2.connect('https://pq.test', { ecdhCurve: 'X25519MLKEM768' });",
      ].join("\n"),
    );
    const settings = analysis.tlsGroups || [];
    assert.strictEqual(
      settings.length,
      7,
      `all seven settings: ${JSON.stringify(settings)}`,
    );
    assert.deepStrictEqual(settings[0].groups, ["X25519MLKEM768"]);
    // A colon list splits in order.
    assert.deepStrictEqual(settings[1].groups, [
      "SecP384r1MLKEM1024",
      "x25519",
    ]);
  });

  it("records minVersion, ciphers and secureProtocol, and single-argument https.request (#4962)", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const tls = require('node:tls');",
        "const https = require('node:https');",
        "tls.createServer({ ecdhCurve: 'P-256:X25519', minVersion: 'TLSv1', ciphers: 'DES-CBC3-SHA' });",
        "https.request({ host: 'example.com', ecdhCurve: 'P-256', minVersion: 'TLSv1.1' });",
        "https.get('https://example.com/', { minVersion: 'TLSv1.2', ciphers: 'ECDHE-RSA-AES256-GCM-SHA384' });",
        "tls.createSecureContext({ ciphers: 'AES128-SHA', secureProtocol: 'TLS_method' });",
        "https.request('https://example.com/', { minVersion: 'TLSv1.3' });",
      ].join("\n"),
    );
    const settings = analysis.tlsGroups || [];
    assert.strictEqual(settings.length, 5, JSON.stringify(settings));
    assert.strictEqual(settings[0].minVersion, "1.0");
    assert.deepStrictEqual(settings[0].ciphers, ["DES-CBC3-SHA"]);
    assert.deepStrictEqual(settings[0].groups, ["secp256r1", "x25519"]);
    // The options are the only argument: still the options object.
    assert.strictEqual(settings[1].minVersion, "1.1");
    assert.deepStrictEqual(settings[1].groups, ["secp256r1"]);
    // https.get(url, options) keeps its fixed second argument.
    assert.strictEqual(settings[2].minVersion, "1.2");
    assert.deepStrictEqual(settings[2].ciphers, [
      "ECDHE-RSA-AES256-GCM-SHA384",
    ]);
    // A ciphers-only context records a setting with no groups.
    assert.deepStrictEqual(settings[3].ciphers, ["AES128-SHA"]);
    assert.strictEqual(settings[3].secureProtocol, "TLS_method");
    assert.deepStrictEqual(settings[3].groups, []);
    assert.strictEqual(settings[4].minVersion, "1.3");
  });

  it("drops OpenSSL directives from a cipher string, and records maxVersion alone", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const tls = require('node:tls');",
        "tls.createServer({ ciphers: 'HIGH:!aNULL:@SECLEVEL=0:DEFAULT:-RC4:+3DES:ECDHE+AESGCM:kRSA:ECDHE-RSA-AES128-SHA:TLS_AES_128_GCM_SHA256' });",
        "tls.createServer({ maxVersion: 'TLSv1.1' });",
        "tls.createServer({ ciphers: 'HIGH:!aNULL' });",
      ].join("\n"),
    );
    const settings = analysis.tlsGroups || [];
    assert.strictEqual(settings.length, 3, JSON.stringify(settings));
    // The selecting entries are kept, as for a configuration file; the
    // component lists only the suite names among them.
    assert.deepStrictEqual(settings[0].ciphers, [
      "HIGH",
      "DEFAULT",
      "ECDHE+AESGCM",
      "kRSA",
      "ECDHE-RSA-AES128-SHA",
      "TLS_AES_128_GCM_SHA256",
    ]);
    assert.strictEqual(settings[0].source, "tls.createServer.ciphers");
    assert.deepStrictEqual(settings[2].ciphers, ["HIGH"]);
    assert.strictEqual(settings[1].maxVersion, "1.1");
    assert.strictEqual(settings[1].source, "tls.createServer.maxVersion");
  });

  it("treats auto and an env-driven value the way the config reader does", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const tls = require('node:tls');",
        "tls.createServer({ ecdhCurve: 'auto' }, () => {});",
        "tls.connect({ ecdhCurve: process.env.TLS_GROUPS || 'MLKEM768' });",
      ].join("\n"),
    );
    const settings = analysis.tlsGroups || [];
    assert.strictEqual(settings.length, 1, "auto records nothing");
    assert.strictEqual(settings[0].runtimeConfigurable, true);
  });

  it("records the module-level default assignment", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const tls = require('node:tls');",
        "tls.DEFAULT_ECDH_CURVE = 'MLKEM768:X25519';",
      ].join("\n"),
    );
    const settings = analysis.tlsGroups || [];
    assert.strictEqual(settings.length, 1);
    assert.strictEqual(settings[0].source, "tls.DEFAULT_ECDH_CURVE");
    assert.deepStrictEqual(settings[0].groups, ["MLKEM768", "x25519"]);
  });
});

describe("analyzeJsCryptoSource() name provenance", () => {
  it("classifies the way the call wrote the name", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "generateKeyPairSync('ml-dsa-65');",
        "const A = 'ml-dsa-44';",
        "generateKeyPairSync(A);",
        "generateKeyPairSync(process.env.KEM || 'ml-kem-1024');",
      ].join("\n"),
    );
    const byName = new Map(
      analysis.algorithms.map((algorithm) => [algorithm.name, algorithm]),
    );
    assert.strictEqual(byName.get("ml-dsa-65").nameSource, "literal");
    assert.strictEqual(byName.get("ml-dsa-44").nameSource, "constant");
    const defaulted = byName.get("ml-kem-1024");
    assert.strictEqual(defaulted.nameSource, "default");
    assert.strictEqual(defaulted.nameSourceDetail, "process.env.KEM");
  });

  it("describes a name by the choice its declaration makes (#4968)", () => {
    const sourcesOf = (lines) =>
      analyzeJsCryptoSource(
        ["const { createHash } = require('node:crypto');", ...lines].join("\n"),
      ).algorithms.map(({ name, nameSource, nameSourceDetail }) =>
        [name, nameSource, nameSourceDetail].filter(Boolean).join(" "),
      );
    assert.deepStrictEqual(
      sourcesOf([
        "function f() {",
        "  const name = process.env.DIGEST || 'sha512';",
        "  const alias = name;",
        "  return createHash(alias);",
        "}",
      ]),
      ["sha512 default process.env.DIGEST"],
    );
    assert.deepStrictEqual(
      sourcesOf([
        "function f(large) {",
        "  const name = large ? 'sha512' : 'sha256';",
        "  return createHash(name);",
        "}",
      ]).sort(),
      ["sha256 conditional", "sha512 conditional"],
    );
    assert.deepStrictEqual(
      sourcesOf(["const NAME = 'sha' + '384';", "createHash(NAME);"]),
      ["sha384 constant"],
    );
    assert.deepStrictEqual(
      sourcesOf([
        "function digest(name) { return createHash(name); }",
        "digest('sha1');",
      ]),
      ["sha1 parameter"],
    );
  });

  it("classifies hash, HMAC and cipher names the way the call wrote them (#4968)", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const crypto = require('node:crypto');",
        "crypto.createHash('sha256');",
        "crypto.createHmac(process.env.DIGEST || 'sha512', 'k');",
        "const ALG = 'aes-256-gcm';",
        "crypto.createCipheriv(ALG, Buffer.alloc(32), Buffer.alloc(16));",
      ].join("\n"),
    );
    const bySource = (source) =>
      analysis.algorithms.filter((a) => a.source.startsWith(source));
    assert.strictEqual(
      bySource("node:crypto.createHash")[0]?.nameSource,
      "literal",
    );
    const hmac = bySource("node:crypto.createHmac")[0];
    assert.strictEqual(hmac?.nameSource, "default");
    assert.strictEqual(hmac?.nameSourceDetail, "process.env.DIGEST");
    assert.strictEqual(
      bySource("node:crypto.createCipheriv")[0]?.nameSource,
      "constant",
    );
  });
});

describe("analyzeJsCryptoSource() curve names from the remaining 5015 shapes", () => {
  const curveOf = (analysis, name) =>
    analysis.algorithms.find((a) => a.name === name);

  it("resolves a constructor-fixed class field read off a new instance", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const crypto = require('node:crypto');",
        "class Settings { constructor() { this.curve = 'prime256v1'; } }",
        "crypto.generateKeyPairSync('ec', { namedCurve: new Settings().curve });",
      ].join("\n"),
    );
    const ec = curveOf(analysis, "ec");
    assert.ok(ec, JSON.stringify(analysis.algorithms));
    assert.strictEqual(ec.namedCurve, "prime256v1");
  });

  it("does not resolve a class field another assignment disagrees on", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const crypto = require('node:crypto');",
        "class Settings { constructor(c) { this.curve = c; } }",
        "crypto.generateKeyPairSync('ec', { namedCurve: new Settings('P-256').curve });",
      ].join("\n"),
    );
    const ec = curveOf(analysis, "ec");
    assert.strictEqual(ec?.namedCurve, undefined);
  });

  it("resolves a WebCrypto namedCurve from the parameter default and callers", () => {
    const withCaller = analyzeJsCryptoSource(
      [
        "const crypto = require('node:crypto');",
        "async function run(_i, curve = 'P-256') {",
        "  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: curve }, true, ['sign', 'verify']);",
        "}",
        "run(null, 'P-384');",
      ].join("\n"),
    );
    // The caller states the curve, so the default does not also run.
    assert.deepStrictEqual(
      withCaller.algorithms
        .filter((a) => a.name === "ECDSA")
        .map((a) => [a.namedCurve, a.nameSource]),
      [["P-384", "parameter"]],
    );
    const bare = analyzeJsCryptoSource(
      [
        "const crypto = require('node:crypto');",
        "async function run(_i, curve = 'P-256') {",
        "  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: curve }, true, ['sign', 'verify']);",
        "}",
      ].join("\n"),
    );
    assert.deepStrictEqual(
      bare.algorithms
        .filter((a) => a.name === "ECDSA")
        .map((a) => [a.namedCurve, a.nameSource]),
      [["P-256", "default"]],
    );
  });

  it("states both curves of a flag-parameter ternary namedCurve", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const crypto = require('node:crypto');",
        "function make(flag) { return crypto.generateKeyPairSync('ec', { namedCurve: flag ? 'P-256' : 'P-384' }); }",
        "make(true);",
      ].join("\n"),
    );
    const curves = analysis.algorithms
      .filter((a) => a.name === "ec")
      .map((a) => a.namedCurve)
      .sort();
    assert.deepStrictEqual(curves, ["P-256", "P-384"]);
  });

  it("resolves an array index a helper binds from its argument, and destructured names", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const crypto = require('node:crypto');",
        "function pick(i) { return ['x25519', 'ed25519'][i]; }",
        "crypto.generateKeyPairSync(pick(0));",
        "const [alg] = ['ed448'];",
        "crypto.generateKeyPairSync(alg);",
        "const opts = { curve: 'prime256v1' };",
        "const { curve } = opts;",
        "crypto.generateKeyPairSync('ec', { namedCurve: curve });",
      ].join("\n"),
    );
    const names = analysis.algorithms.map((a) => a.name);
    assert.ok(names.includes("x25519"), names.join(","));
    assert.ok(names.includes("ed448"), names.join(","));
    assert.strictEqual(curveOf(analysis, "ec")?.namedCurve, "prime256v1");
  });

  it("keeps a binding of one function out of a same-named parameter of another", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const crypto = require('node:crypto');",
        "function a() {",
        "  const { curve } = { curve: 'secp256k1' };",
        "  const [alg] = ['x448'];",
        "  const named = 'prime256v1';",
        "  return curve + alg + named;",
        "}",
        "function b(curve, alg, named) {",
        "  crypto.generateKeyPairSync('ec', { namedCurve: curve });",
        "  crypto.generateKeyPairSync(alg);",
        "  crypto.generateKeyPairSync('ec', { namedCurve: named });",
        "}",
        "function c() {",
        "  const named = 'secp384r1';",
        "  return crypto.generateKeyPairSync('ec', { namedCurve: named });",
        "}",
      ].join("\n"),
    );
    const names = analysis.algorithms.map((a) => a.name);
    assert.ok(!names.includes("x448"), names.join(","));
    const curves = analysis.algorithms
      .filter((a) => a.name === "ec")
      .map((a) => a.namedCurve);
    // Function b's parameters are unknown; function c's own local resolves.
    assert.deepStrictEqual(curves.sort(), ["secp384r1", undefined, undefined]);
  });

  it("reads a nested class's own fields, not those of an outer class it shadows", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const crypto = require('node:crypto');",
        "class Settings { constructor() { this.curve = 'secp256k1'; } }",
        "function other() {",
        "  class Settings { constructor() { this.curve = 'prime256v1'; } }",
        "  return crypto.generateKeyPairSync('ec', { namedCurve: new Settings().curve });",
        "}",
        "crypto.generateKeyPairSync('ec', { namedCurve: new Settings().curve });",
      ].join("\n"),
    );
    assert.deepStrictEqual(
      analysis.algorithms
        .filter((a) => a.name === "ec")
        .map((a) => a.namedCurve)
        .sort(),
      ["prime256v1", "secp256k1"],
    );
  });
});

describe("detectJsCryptoInventory() curve names that are not literals (issue 5015)", () => {
  it("keeps the key material of a keygen call whose type does not resolve", async () => {
    const projectDir = createProjectFiles("js-crypto-unresolved-type", {
      "src/keys.js": [
        "import { generateKeyPairSync, createECDH } from 'node:crypto';",
        "const kinds = ['x25519', 'ed25519'];",
        "generateKeyPairSync(kinds[0]);",
        "function kexName() { return 'x25519'; }",
        "generateKeyPairSync(kexName());",
        "createECDH(kinds[1]);",
        // A function the resolver cannot read through: the use stays
        // algorithm-less, and the key material is still recorded.
        "function runtimeName(pick) { return pick; }",
        "generateKeyPairSync(runtimeName(process.argv[2]));",
      ].join("\n"),
    });

    const { keys } = await detectJsCryptoInventory(projectDir, false);
    const sites = keys.sites.filter((site) => site.source.startsWith("node:"));
    // The pair call keeps both halves and the ECDH call its key, whatever
    // the resolver could read. The array index and the single-return
    // function resolve; the call whose name comes from an argument of its
    // own (runtimeName) does not.
    const pairSites = sites.filter(
      (site) => site.source === "node:crypto.generateKeyPairSync",
    );
    assert.strictEqual(pairSites.length, 3);
    assert.strictEqual(pairSites[0].algorithm?.name, "x25519");
    assert.strictEqual(pairSites[1].algorithm?.name, "x25519");
    assert.strictEqual(pairSites[2].algorithm, undefined);
    assert.deepStrictEqual(pairSites[2].materialTypes, [
      "private-key",
      "public-key",
    ]);
  });

  it("resolves a type read from a JSON settings file", async () => {
    const projectDir = createProjectFiles("js-crypto-json-settings", {
      "settings.json": '{ "sig": "ed25519", "curve": "prime256v1" }\n',
      "src/keys.js": [
        "import { generateKeyPairSync } from 'node:crypto';",
        "import settings from '../settings.json';",
        "generateKeyPairSync(settings.sig);",
        "generateKeyPairSync('ec', { namedCurve: settings.curve });",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const byName = new Map(
      inventory.algorithms.map((algorithm) => [algorithm.name, algorithm]),
    );
    assert.strictEqual(byName.get("ed25519").nameSource, "constant");
    assert.strictEqual(byName.get("ec").namedCurve, "prime256v1");
    // A require of the same file resolves the same way.
    const cjsProject = createProjectFiles("js-crypto-json-settings-require", {
      "settings.json": '{ "sig": "ed25519" }\n',
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const settings = require('../settings.json');",
        "generateKeyPairSync(settings.sig);",
      ].join("\n"),
    });
    const cjsInventory = await detectJsCryptoInventory(cjsProject, false);
    assert.ok(
      cjsInventory.algorithms.some(
        (algorithm) =>
          algorithm.name === "ed25519" && algorithm.nameSource === "constant",
      ),
    );
  });

  it("resolves a type from a parameter default", async () => {
    const projectDir = createProjectFiles("js-crypto-param-default", {
      "src/keys.js": [
        "import { generateKeyPairSync } from 'node:crypto';",
        "function makeKey(alg = 'ed448') {",
        "  return generateKeyPairSync(alg);",
        "}",
        "makeKey();",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    assert.ok(
      inventory.algorithms.some((algorithm) => algorithm.name === "ed448"),
    );
  });

  it("lets the caller's argument decide over a parameter default (#5015)", async () => {
    const projectDir = createProjectFiles("js-crypto-param-override", {
      "src/keys.js": [
        "import { generateKeyPairSync } from 'node:crypto';",
        "function makeKey(alg = 'ed448') {",
        "  return generateKeyPairSync(alg);",
        "}",
        "makeKey('x25519');",
        "makeKey();",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const records = inventory.algorithms.filter(
      (algorithm) => algorithm.source === "node:crypto.generateKeyPairSync",
    );
    // The caller that passes x25519 decides for its call; the caller that
    // passes nothing runs the written default, so both uses are stated,
    // and neither is a constant.
    const byName = new Map(records.map((r) => [r.name, r]));
    assert.strictEqual(byName.get("x25519")?.nameSource, "parameter");
    assert.strictEqual(byName.get("ed448")?.nameSource, "default");
    assert.strictEqual(records.length, 2);
  });

  it("resolves the name forms of the issue's grid (#5015)", async () => {
    const projectDir = createProjectFiles("js-crypto-name-forms", {
      "src/algs.js": [
        "export const CURVE = 'P-521';",
        "module.exports = { KEX: 'x25519' };",
      ].join("\n"),
      "src/keys.js": [
        "import { generateKeyPairSync, createECDH } from 'node:crypto';",
        "import { CURVE } from './algs.js';",
        "const other = require('./algs.js');",
        "const NAMES = ['x448', 'ed448'];",
        "const PREFIX = 'P-';",
        "const SIZE = 256;",
        "class Names {",
        "  static KEX = 'x25519';",
        "}",
        "generateKeyPairSync(NAMES[0]);",
        // The placeholders are the sample code the analyzer reads.
        // biome-ignore lint/suspicious/noTemplateCurlyInString: sample code
        "generateKeyPairSync(`P-${256}`);",
        // biome-ignore lint/suspicious/noTemplateCurlyInString: sample code
        "generateKeyPairSync(`${PREFIX}${SIZE}`);",
        "generateKeyPairSync(other.KEX);",
        "generateKeyPairSync(CURVE);",
        "generateKeyPairSync(Names.KEX);",
        // A ternary states both branches as alternatives.
        "generateKeyPairSync(process.env.ED ? 'ed25519' : 'x25519');",
        // The curve argument of createECDH reads the same forms.
        "createECDH(NAMES[1]);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const byName = new Map(
      inventory.algorithms.map((algorithm) => [algorithm.name, algorithm]),
    );
    for (const name of ["x448", "P-256", "P-521", "ed25519", "x25519"]) {
      assert.ok(
        byName.has(name),
        `${name} resolves: ${[...byName.keys()].join(", ")}`,
      );
    }
    assert.strictEqual(byName.get("x448").nameSource, "constant");
    assert.strictEqual(byName.get("P-256").nameSource, "conditional");
    assert.strictEqual(byName.get("P-521").nameSource, "constant");
    // The ternary states both branches as alternatives, with the
    // conditional provenance.
    assert.strictEqual(byName.get("ed25519").nameSource, "conditional");
    assert.strictEqual(byName.get("x25519").nameSource, "conditional");
    // The curve of the createECDH call carries the parameter set too.
    const ecdh = inventory.algorithms.find(
      (algorithm) =>
        algorithm.name === "ECDH" && algorithm.namedCurve === "ed448",
    );
    assert.ok(ecdh, "the ECDH curve resolves");
    // A name that reads nothing the resolver knows stays away: no
    // algorithm carries a source that names an unresolved form.
    assert.ok(
      inventory.algorithms.every((algorithm) => algorithm.name !== "P-384"),
    );
  });

  it("carries the provenance of a curve the code reads from a branch", async () => {
    const projectDir = createProjectFiles("js-crypto-curve-provenance", {
      "src/keys.js": [
        "import { generateKeyPairSync } from 'node:crypto';",
        "generateKeyPairSync('ec', { namedCurve: process.env.CURVE || 'prime256v1' });",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const ecUsage = inventory.algorithms.find(
      (algorithm) => algorithm.name === "ec",
    );
    assert.strictEqual(ecUsage.nameSource, "default");
    assert.strictEqual(ecUsage.nameSourceDetail, "process.env.CURVE");
  });

  it("reads the keys of JWK files", async () => {
    const projectDir = createProjectFiles("js-crypto-jwk-files", {
      "signing.json": JSON.stringify({
        kty: "OKP",
        crv: "Ed25519",
        d: "AAA",
        x: "BBB",
      }),
      "pub.json": JSON.stringify({ kty: "EC", crv: "P-256", x: "C", y: "D" }),
      "keyset.json": JSON.stringify({
        keys: [{ kty: "RSA", n: "AQAB", e: "AQAB" }],
      }),
      "secret.json": JSON.stringify({
        kty: "oct",
        k: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      }),
      "package.json": JSON.stringify({ name: "app", version: "1.0.0" }),
    });

    const { keys, algorithms } = await detectJsCryptoInventory(
      projectDir,
      false,
    );
    const jwkSites = keys.sites.filter((site) => site.source === "jwk-file");
    assert.strictEqual(jwkSites.length, 4);
    const privateSite = jwkSites.find((site) =>
      site.materialTypes.includes("private-key"),
    );
    assert.strictEqual(privateSite.algorithm?.name, "Ed25519");
    assert.strictEqual(privateSite.origins?.[0]?.kind, "file");
    const secretSite = jwkSites.find((site) =>
      site.materialTypes.includes("secret-key"),
    );
    assert.strictEqual(secretSite.size, 32);
    const jwkAlgorithms = algorithms.filter(
      (algorithm) => algorithm.source === "jwk-file",
    );
    assert.ok(jwkAlgorithms.some((algorithm) => algorithm.name === "Ed25519"));
    assert.ok(
      jwkAlgorithms.some(
        (algorithm) =>
          algorithm.name === "ec" && algorithm.namedCurve === "P-256",
      ),
    );
    assert.ok(jwkAlgorithms.some((algorithm) => algorithm.name === "rsa"));
    // A key value of the file is never carried: no record holds one.
    const serialized = JSON.stringify({ keys, algorithms });
    assert.strictEqual(serialized.includes('"d"'), false);
    assert.strictEqual(serialized.includes("AAAAAAAA"), false);
  });

  it("reads .jwk and .jwks files, indexes same-line keys and respects use and alg (#5015)", async () => {
    const projectDir = createProjectFiles("js-crypto-jwk-extensions", {
      // Two EC keys of one keyset on one line: the index keeps them two
      // keys, and each file's own use and alg decides the EC family the
      // way a call site would.
      "keys.jwks":
        '{"keys":[{"kty":"EC","crv":"P-256","use":"sig","alg":"ES256","x":"a","y":"b"},{"kty":"EC","crv":"P-256","use":"enc","alg":"ECDH-ES","x":"c","y":"d"}]}',
      "single.jwk": '{"kty":"EC","crv":"P-384","alg":"ES384"}',
    });

    const { keys } = await detectJsCryptoInventory(projectDir, false);
    const jwkSites = keys.sites.filter((site) => site.source === "jwk-file");
    assert.strictEqual(jwkSites.length, 3);
    const siteKeys = new Set(
      jwkSites.map((site) => `${site.fileName}:${site.keyIndex}`),
    );
    assert.strictEqual(siteKeys.size, 3, "each key of the set is its own");
    const families = jwkSites.map((site) => site.algorithm?.name).sort();
    assert.deepEqual(families, ["ECDH", "ECDSA", "ECDSA"]);
  });

  it("skips a manifest shaped like a JWK and a settings link out of the tree (#5015)", async () => {
    const projectDir = createProjectFiles("js-crypto-jwk-bounds", {
      "package.json": JSON.stringify({
        kty: "oct",
        k: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        name: "app",
      }),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const settings = require('./vendor.json');",
        "generateKeyPairSync(settings.sig);",
      ].join("\n"),
    });
    // The link's target sits outside the project: resolving the path
    // keeps it inside, resolving the link does not.
    const outside = mkdtempSync(join(tmpdir(), "cdxgen-outside-settings-"));
    mkdirSync(outside, { recursive: true });
    writeFileSync(join(outside, "settings.json"), '{ "sig": "ed25519" }\n');
    symlinkSync(
      join(outside, "settings.json"),
      join(projectDir, "src", "vendor.json"),
    );
    try {
      const { keys, algorithms } = await detectJsCryptoInventory(
        projectDir,
        false,
      );
      assert.equal(
        keys.sites.some((site) => site.materialTypes.includes("secret-key")),
        false,
        "the manifest's JWK-shaped fields name no key",
      );
      assert.equal(
        keys.sites.some((site) => site.fileName.endsWith("vendor.json")),
        false,
      );
      assert.equal(
        algorithms.some((algorithm) => algorithm.name === "ed25519"),
        false,
        "a settings file outside the project resolves nothing",
      );
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });
});

describe("analyzeJsCryptoSource() member reads a later statement can change (issue 5015)", () => {
  const keygenSitesOf = (analysis) =>
    (analysis.keys?.sites || []).filter(
      (site) => site.source === "node:crypto.generateKeyPairSync",
    );

  it("keeps a name unresolved when the file assigns the field after its initializer", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const settings = { sig: 'x25519' };",
        "settings.sig = 'ed448';",
        "generateKeyPairSync(settings.sig);",
      ].join("\n"),
    );
    // The assignment decides what the call reads, and the resolver cannot
    // follow it, so the initializer's name must not reach the BOM.
    assert.strictEqual(
      analysis.algorithms.find((algorithm) => algorithm.name === "x25519"),
      undefined,
      "no record may name the initializer's algorithm",
    );
    const [site] = keygenSitesOf(analysis);
    assert.ok(site, "the call still makes key material");
    assert.strictEqual(site.algorithm, undefined);
    assert.deepStrictEqual(site.materialTypes, ["private-key", "public-key"]);
  });

  it("keeps a name unresolved when the field is written after the read", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const settings = { sig: 'x25519' };",
        "generateKeyPairSync(settings.sig);",
        "settings.sig = 'ed448';",
      ].join("\n"),
    );
    assert.strictEqual(
      analysis.algorithms.find((algorithm) => algorithm.name === "x25519"),
      undefined,
      "the file states the field twice, so no read of it is sound",
    );
    const [site] = keygenSitesOf(analysis);
    assert.ok(site);
    assert.strictEqual(site.algorithm, undefined);
  });

  it("keeps a name unresolved when the object is written through an alias", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const settings = { sig: 'x25519' };",
        "const alias = settings;",
        "alias.sig = 'ed448';",
        "generateKeyPairSync(settings.sig);",
      ].join("\n"),
    );
    assert.strictEqual(
      analysis.algorithms.find((algorithm) => algorithm.name === "x25519"),
      undefined,
    );
    const [site] = keygenSitesOf(analysis);
    assert.ok(site);
    assert.strictEqual(site.algorithm, undefined);
  });

  it("keeps a name unresolved when the object is passed to a function", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const settings = { sig: 'x25519' };",
        "audit(settings);",
        "generateKeyPairSync(settings.sig);",
      ].join("\n"),
    );
    assert.strictEqual(
      analysis.algorithms.find((algorithm) => algorithm.name === "x25519"),
      undefined,
    );
    const [site] = keygenSitesOf(analysis);
    assert.ok(site);
    assert.strictEqual(site.algorithm, undefined);
  });

  it("keeps a name unresolved when the object binding is reassigned", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "let settings = { sig: 'x25519' };",
        "settings = { sig: 'ed448' };",
        "generateKeyPairSync(settings.sig);",
      ].join("\n"),
    );
    assert.strictEqual(
      analysis.algorithms.find((algorithm) => algorithm.name === "ed448"),
      undefined,
    );
    const [site] = keygenSitesOf(analysis);
    assert.ok(site);
    assert.strictEqual(site.algorithm, undefined);
  });

  it("resolves an untouched const object's field", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const settings = { sig: 'ed448' };",
        "generateKeyPairSync(settings.sig);",
      ].join("\n"),
    );
    const record = analysis.algorithms.find(
      (algorithm) => algorithm.name === "ed448",
    );
    assert.ok(record, "an untouched const object still resolves");
    assert.strictEqual(record.nameSource, "constant");
    const [site] = keygenSitesOf(analysis);
    assert.strictEqual(site?.algorithm?.name, "ed448");
  });
});

describe("analyzeJsCryptoSource() member reads an object of the path that was handed out (issue 5015)", () => {
  const keygenSitesOf = (analysis) =>
    (analysis.keys?.sites || []).filter(
      (site) => site.source === "node:crypto.generateKeyPairSync",
    );

  const assertResolvesNothing = (analysis, algorithmNames, reason) => {
    for (const name of algorithmNames) {
      assert.strictEqual(
        analysis.algorithms.find((algorithm) => algorithm.name === name),
        undefined,
        `${reason}: no record may name ${name}`,
      );
    }
    const [site] = keygenSitesOf(analysis);
    assert.ok(site, "the call still makes key material");
    assert.strictEqual(site.algorithm, undefined);
    assert.deepStrictEqual(site.materialTypes, ["private-key", "public-key"]);
  };

  const assertResolvesConstant = (analysis, name, reason) => {
    const record = analysis.algorithms.find(
      (algorithm) =>
        algorithm.name === name &&
        algorithm.source === "node:crypto.generateKeyPairSync",
    );
    assert.ok(record, `${reason}: ${name} must resolve`);
    assert.strictEqual(record.nameSource, "constant");
  };

  it("keeps a nested read unresolved when an alias of the nested object writes the field", () => {
    // Node creates an Ed448 key here: the alias and the read name the same
    // object, and the write lands before the call.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const cfg = { settings: { sig: 'x25519' } };",
        "const s = cfg.settings;",
        "s.sig = 'ed448';",
        "generateKeyPairSync(cfg.settings.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "the nested object was handed to the alias that writes it",
    );
  });

  it("keeps a nested read unresolved when the nested object is passed to a function that writes the field", () => {
    // Node creates an Ed448 key here: the function runs before the call and
    // writes through the object it received.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "function configure(o) { o.sig = 'ed448'; }",
        "const cfg = { settings: { sig: 'x25519' } };",
        "configure(cfg.settings);",
        "generateKeyPairSync(cfg.settings.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "the nested object was handed to the function that writes it",
    );
  });

  it("keeps a read through one alias unresolved when a second alias of the same object writes the field", () => {
    // Node creates an Ed448 key here: both aliases name the one object, and
    // the write through the second lands before the call.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const cfg = { a: { sig: 'x25519' } };",
        "const s = cfg.a;",
        "const t = cfg.a;",
        "t.sig = 'ed448';",
        "generateKeyPairSync(s.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "the object has a second alias and the write goes through it",
    );
  });

  it("keeps a nested read unresolved when an IIFE's parameter receives the nested object and writes the field", () => {
    // Node creates an Ed448 key here: the function expression runs before
    // the call and writes through the object it received.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const cfg = { settings: { sig: 'x25519' } };",
        "(function (o) { o.sig = 'ed448'; })(cfg.settings);",
        "generateKeyPairSync(cfg.settings.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "the nested object was handed to the function expression that writes it",
    );
  });

  it("keeps a nested read unresolved when the intermediate object is replaced", () => {
    // The read may go through the replaced object, so a write to the object
    // one of its steps names is a write to the read itself.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const cfg = { settings: { sig: 'x25519' } };",
        "cfg.settings = { sig: 'ed448' };",
        "generateKeyPairSync(cfg.settings.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "the object the read passes through was replaced",
    );
  });

  it("keeps a nested read unresolved when Object.assign fills the intermediate object", () => {
    // Object.assign may write every field of the object the read passes
    // through, the same as a write on the read's own path does.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const cfg = { settings: { sig: 'x25519' } };",
        "Object.assign(cfg.settings, { sig: 'ed448' });",
        "generateKeyPairSync(cfg.settings.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "Object.assign may write every field of the object the read passes through",
    );
  });

  it("keeps a read through a single alias unresolved when the same object is handed out a second time", () => {
    // The alias is one handout and the call argument is a second, so the
    // call's receiver may write the object where the alias's facts never
    // look.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const cfg = { a: { sig: 'x25519' } };",
        "const s = cfg.a;",
        "configure(cfg.a);",
        "generateKeyPairSync(s.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519"],
      "the aliased object also reached a call, whose receiver may write it",
    );
  });

  it("keeps a nested read unresolved when a write goes through a deeper alias", () => {
    // Node creates an Ed448 key here: `t` aliases the object two steps below
    // `cfg`, and the write lands before the call.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const cfg = { a: { b: { c: 'x25519' } } };",
        "const s = cfg.a;",
        "const t = s.b;",
        "t.c = 'x';",
        "generateKeyPairSync(cfg.a.b.c);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519"],
      "the write reaches the read's object through the alias chain",
    );
  });

  it("keeps a nested read unresolved when a step the resolver cannot read was handed out", () => {
    // `cfg[k]` hands out whatever object the computed step selects, so a
    // read that passes two steps past the root cannot tell which object it
    // reads through.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "configure(cfg[k]);",
        "const cfg = { settings: { sig: 'x25519' } };",
        "generateKeyPairSync(cfg.settings.sig);",
        "function configure(o) { o.sig = 'ed448'; }",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "the handed-out object may sit on the path the read takes",
    );
  });

  it("resolves an untouched nested read", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const cfg = { settings: { sig: 'x25519' }, other: 1 };",
        "generateKeyPairSync(cfg.settings.sig);",
      ].join("\n"),
    );
    assertResolvesConstant(
      analysis,
      "x25519",
      "nothing in the file reaches the nested object",
    );
  });

  it("resolves a read through an alias that is the object's only handout", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const cfg = { a: { sig: 'x25519' } };",
        "const s = cfg.a;",
        "generateKeyPairSync(s.sig);",
      ].join("\n"),
    );
    assertResolvesConstant(
      analysis,
      "x25519",
      "the alias is the one handout and nothing writes through it",
    );
  });

  it("resolves a nested read whose own full path is handed out twice", () => {
    // A handout of the read's own full path hands out the value the read
    // names, and the resolver only answers for primitives.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const cfg = { settings: { sig: 'x25519' } };",
        "configure(cfg.settings.sig);",
        "generateKeyPairSync(cfg.settings.sig);",
      ].join("\n"),
    );
    assertResolvesConstant(
      analysis,
      "x25519",
      "the string handed out is the value the read names",
    );
  });

  it("keeps a nested read unresolved when the object left through a spread copy or a JSON round trip", () => {
    // A shallow copy shares the objects below it and the walk does not
    // follow types, so a copy counts as a handout even though these two
    // files never write through it.
    const spreadAnalysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const cfg = { settings: { sig: 'x25519' } };",
        "const copy = { ...cfg.settings };",
        "copy.sig = 'ed448';",
        "generateKeyPairSync(cfg.settings.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      spreadAnalysis,
      ["x25519", "ed448"],
      "the spread copy handed the object out",
    );
    const jsonAnalysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const cfg = { settings: { sig: 'x25519' } };",
        "const s = JSON.parse(JSON.stringify(cfg.settings));",
        "s.sig = 'ed448';",
        "generateKeyPairSync(cfg.settings.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      jsonAnalysis,
      ["x25519", "ed448"],
      "the JSON round trip handed the object out",
    );
  });

  it("keeps a read through one property unresolved when another property that names the same object is written", () => {
    // Node creates an Ed448 key here: both properties hold the one object
    // `o` names, and the write through `b` lands before the call.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const o = { sig: 'x25519' };",
        "const cfg = { a: o, b: o };",
        "cfg.b.sig = 'ed448';",
        "generateKeyPairSync(cfg.a.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "the literal names a binding and holds a second path to its object",
    );
  });

  it("keeps a read through a literal's property unresolved when the field of the binding it names is written (const cfg = { a: o })", () => {
    // Node creates an Ed448 key here: the property names `o`, and the write
    // through its own name lands before the call.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const o = { sig: 'x25519' };",
        "const cfg = { a: o };",
        "o.sig = 'ed448';",
        "generateKeyPairSync(cfg.a.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "the literal names a binding whose field the file writes",
    );
  });

  it("keeps a read through a literal's property unresolved when the field of the binding it names is written (holder.s over settings)", () => {
    // Node creates an Ed448 key here: `holder.s` and `settings` name the
    // same object, and the write lands before the call.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const settings = { sig: 'x25519' };",
        "const holder = { s: settings };",
        "settings.sig = 'ed448';",
        "generateKeyPairSync(holder.s.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "the literal names a binding whose field the file writes",
    );
  });

  it("answers nothing for an array element that names a binding", () => {
    // The element names a binding, so the rule does not follow it and the
    // read of `LIST[0].sig` names nothing.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const x = { sig: 'x25519' };",
        "const LIST = [x];",
        "generateKeyPairSync(LIST[0].sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519"],
      "the array element names a binding",
    );
  });

  it("resolves a literal property whose value is a string literal", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const cfg = { sig: 'x25519' };",
        "generateKeyPairSync(cfg.sig);",
      ].join("\n"),
    );
    assertResolvesConstant(
      analysis,
      "x25519",
      "a string literal holds no second path",
    );
  });

  it("resolves a literal property whose value is a member read of another binding", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const OTHER = { sig: 'x25519' };",
        "const cfg = { sig: OTHER.sig };",
        "generateKeyPairSync(cfg.sig);",
      ].join("\n"),
    );
    assertResolvesConstant(
      analysis,
      "x25519",
      "a member read states its own path",
    );
  });

  it("resolves a literal property whose value is a conditional of two literals", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const cfg = { sig: process.env.KEX ? 'x25519' : 'ed448' };",
        "generateKeyPairSync(cfg.sig);",
      ].join("\n"),
    );
    assertResolvesConstant(
      analysis,
      "x25519",
      "the conditional's arm states the name",
    );
    assertResolvesConstant(
      analysis,
      "ed448",
      "the conditional's other arm states the name",
    );
  });

  it("answers nothing for a shared object a literal names when nothing is written", () => {
    // The literal names a binding and holds a second path to its object,
    // so the read stays unresolved even though this file writes nothing.
    const analysis = analyzeJsCryptoSource(
      [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const o = { sig: 'x25519' };",
        "const cfg = { a: o, b: o };",
        "generateKeyPairSync(cfg.a.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(analysis, ["x25519"], "the literal names a binding");
  });
});
describe("detectJsCryptoInventory() the namedCurve the call sites decide (issue 5015)", () => {
  it("lets the callers decide the namedCurve of an ec key (#5015)", async () => {
    const projectDir = createProjectFiles("js-crypto-curve-call-sites", {
      "src/keys.js": [
        "import { generateKeyPairSync } from 'node:crypto';",
        "function makeCurve(curve = 'secp384r1') {",
        "  return generateKeyPairSync('ec', { namedCurve: curve });",
        "}",
        "makeCurve('secp521r1');",
        "makeCurve();",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const records = inventory.algorithms.filter(
      (algorithm) =>
        algorithm.name === "ec" &&
        algorithm.source === "node:crypto.generateKeyPairSync",
    );
    // The caller that passes secp521r1 decides for its call; the caller
    // that passes nothing runs the written default. Neither is a constant,
    // and no curve-less record of the same call remains.
    const byCurve = new Map(records.map((r) => [r.namedCurve, r]));
    assert.strictEqual(byCurve.get("secp521r1")?.nameSource, "parameter");
    assert.strictEqual(byCurve.get("secp384r1")?.nameSource, "default");
    assert.strictEqual(records.length, 2);
    const sites = (inventory.keys?.sites || []).filter(
      (site) => site.source === "node:crypto.generateKeyPairSync",
    );
    assert.strictEqual(sites.length, 1);
    assert.ok(
      ["secp521r1", "secp384r1"].includes(sites[0].algorithm?.namedCurve),
      `the key site names a call-site curve: ${JSON.stringify(sites[0]?.algorithm)}`,
    );
  });

  it("resolves a literal namedCurve", async () => {
    const projectDir = createProjectFiles("js-crypto-curve-literal", {
      "src/keys.js": [
        "import { generateKeyPairSync } from 'node:crypto';",
        "generateKeyPairSync('ec', { namedCurve: 'prime256v1' });",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const record = inventory.algorithms.find(
      (algorithm) =>
        algorithm.name === "ec" &&
        algorithm.source === "node:crypto.generateKeyPairSync",
    );
    assert.ok(record, "a literal curve resolves as before");
    assert.strictEqual(record.namedCurve, "prime256v1");
  });

  it("leaves no curve when the caller's argument is unreadable", async () => {
    const projectDir = createProjectFiles("js-crypto-curve-unreadable", {
      "src/keys.js": [
        "import { generateKeyPairSync } from 'node:crypto';",
        "function makeCurve(curve = 'secp384r1') {",
        "  return generateKeyPairSync('ec', { namedCurve: curve });",
        "}",
        "makeCurve(process.env.CURVE);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const records = inventory.algorithms.filter(
      (algorithm) =>
        algorithm.name === "ec" &&
        algorithm.source === "node:crypto.generateKeyPairSync",
    );
    assert.ok(records.length >= 1, "the key still makes its algorithm entry");
    assert.ok(
      records.every((algorithm) => algorithm.namedCurve === undefined),
      `no record may name the default's curve: ${JSON.stringify(records)}`,
    );
  });

  it("records no curve for a key type the call sites make non-EC", async () => {
    // Node creates an RSA key and the option's curve
    // plays no part in it. namedCurve is documented as an EC option
    // (Node.js crypto.generateKeyPairSync: "Name of the curve to use
    // (EC)"), and the key the callers state here is RSA.
    const projectDir = createProjectFiles("js-crypto-curve-rsa-caller", {
      "src/keys.js": [
        "import { generateKeyPairSync } from 'node:crypto';",
        "function makeKey(kind = 'rsa', curve = 'secp384r1') {",
        "  return generateKeyPairSync(kind, { namedCurve: curve });",
        "}",
        "makeKey('rsa');",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const records = inventory.algorithms.filter(
      (algorithm) =>
        algorithm.name === "rsa" &&
        algorithm.source === "node:crypto.generateKeyPairSync",
    );
    assert.ok(records.length >= 1, "the key still makes its algorithm entry");
    assert.ok(
      records.every((algorithm) => algorithm.namedCurve === undefined),
      `no record may name a curve for an RSA key: ${JSON.stringify(records)}`,
    );
    assert.strictEqual(records[0]?.nameSource, "parameter");
  });

  it("records no curve for a literal namedCurve on a non-EC key type", async () => {
    // Node rejects the option outright for RSA (checked by running node on
    // generateKeyPairSync("rsa", { namedCurve: "secp384r1" })); the record
    // states the key without a curve either way.
    const projectDir = createProjectFiles("js-crypto-curve-rsa-literal", {
      "src/keys.js": [
        "import { generateKeyPairSync } from 'node:crypto';",
        "generateKeyPairSync('rsa', { namedCurve: 'secp384r1' });",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const records = inventory.algorithms.filter(
      (algorithm) =>
        algorithm.name === "rsa" &&
        algorithm.source === "node:crypto.generateKeyPairSync",
    );
    assert.ok(records.length >= 1, "the key still makes its algorithm entry");
    assert.ok(
      records.every((algorithm) => algorithm.namedCurve === undefined),
      `no record may name a curve for an RSA key: ${JSON.stringify(records)}`,
    );
  });

  it("keeps deciding the curve of a createECDH call at the call sites", async () => {
    // createECDH makes an EC key whatever the call passes, so the
    // call-site rule keeps applying to it: the caller's secp521r1 decides.
    const projectDir = createProjectFiles("js-crypto-curve-ecdh-caller", {
      "src/keys.js": [
        "import { createECDH } from 'node:crypto';",
        "function makeAgreement(curve = 'prime256v1') {",
        "  return createECDH(curve);",
        "}",
        "makeAgreement('secp521r1');",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const record = inventory.algorithms.find(
      (algorithm) => algorithm.name === "ECDH",
    );
    assert.ok(record, "the agreement still makes its algorithm entry");
    assert.strictEqual(record.namedCurve, "secp521r1");
    assert.strictEqual(record.nameSource, "parameter");
  });
});

describe("analyzeJsCryptoSource() member writes through this in a class's static context (issue 5015)", () => {
  const keygenSitesOf = (analysis) =>
    (analysis.keys?.sites || []).filter(
      (site) => site.source === "node:crypto.generateKeyPairSync",
    );

  const assertResolvesNothing = (analysis, algorithmNames, reason) => {
    for (const name of algorithmNames) {
      assert.strictEqual(
        analysis.algorithms.find((algorithm) => algorithm.name === name),
        undefined,
        `${reason}: no record may name ${name}`,
      );
    }
    const [site] = keygenSitesOf(analysis);
    assert.ok(site, "the call still makes key material");
    assert.strictEqual(site.algorithm, undefined);
    assert.deepStrictEqual(site.materialTypes, ["private-key", "public-key"]);
  };

  const assertResolvesConstant = (analysis, name, reason) => {
    const record = analysis.algorithms.find(
      (algorithm) =>
        algorithm.name === name &&
        algorithm.source === "node:crypto.generateKeyPairSync",
    );
    assert.ok(record, `${reason}: ${name} must resolve`);
    assert.strictEqual(record.nameSource, "constant");
  };

  it("keeps a static field unresolved when a static block writes it through this (#5015)", () => {
    // Node creates an Ed448 key here: the static block runs when the class
    // is evaluated, before the read on the last line.
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "class Names {",
        "  static KEX = 'x25519';",
        "  static { this.KEX = 'ed448'; }",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "the class writes its own field in its static block",
    );
  });

  it("keeps a static field unresolved when a static method the class calls on itself writes it", () => {
    // `Names.reset()` runs from the static field initializer, so the write
    // lands before the read.
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "class Names {",
        "  static KEX = 'x25519';",
        "  static reset() { this.KEX = 'ed448'; }",
        "  static A = this.reset();",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "the class writes its own field from its static method",
    );
  });

  it("resolves a static field only an instance method writes through this", () => {
    // `this` in an instance method reaches only the instance, so the static
    // field keeps the value its initializer states.
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "class Names {",
        "  static KEX = 'x25519';",
        "  reset() { this.KEX = 'ed448'; }",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesConstant(
      analysis,
      "x25519",
      "an instance write cannot reach the static field",
    );
  });

  it("resolves a static field nothing writes", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "class Names {",
        "  static KEX = 'x25519';",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesConstant(analysis, "x25519", "an untouched static field");
  });

  it("keeps a static field unresolved when a static field's arrow writes it", () => {
    // The arrow keeps the static `this` of the field initializer it sits in,
    // and so does an arrow nested in a static method body.
    const fromFieldArrow = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "class Names {",
        "  static KEX = 'x25519';",
        "  static reset = () => { this.KEX = 'ed448'; };",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesNothing(
      fromFieldArrow,
      ["x25519", "ed448"],
      "the arrow writes the field with the class's own this",
    );
    const fromMethodArrow = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "class Names {",
        "  static KEX = 'x25519';",
        "  static reset() {",
        "    const f = () => { this.KEX = 'ed448'; };",
        "    f();",
        "  }",
        "  static A = this.reset();",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesNothing(
      fromMethodArrow,
      ["x25519", "ed448"],
      "the nested arrow writes the field with the class's own this",
    );
  });

  it("answers nothing for an anonymous class expression whose static block writes through this", () => {
    // The reader reads a class declaration's literal static fields, not a
    // class expression's, so the read of the initializing binding answers
    // nothing; the write recorded through the binding's name keeps that
    // answer the soundness rule's own.
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "const Names = class {",
        "  static KEX = 'x25519';",
        "  static { this.KEX = 'ed448'; }",
        "};",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "an anonymous class expression's static block write",
    );
  });

  it("keeps a static field unresolved when an async or generator static method writes it", () => {
    const asyncForm = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "class Names {",
        "  static KEX = 'x25519';",
        "  static async reset() { this.KEX = 'ed448'; }",
        "  static A = this.reset();",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesNothing(
      asyncForm,
      ["x25519", "ed448"],
      "an async static method writes with the class's own this",
    );
    const generatorForm = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "class Names {",
        "  static KEX = 'x25519';",
        "  static *reset() { this.KEX = 'ed448'; }",
        "  static A = this.reset();",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesNothing(
      generatorForm,
      ["x25519", "ed448"],
      "a generator static method writes with the class's own this",
    );
  });

  it("resolves a static field when a function or class between the write and the class owns this", () => {
    // A declared function owns its `this`, and so does a class declared
    // inside the static block; neither write can reach Names.
    const functionBetween = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "class Names {",
        "  static KEX = 'x25519';",
        "  static reset() {",
        "    function inner() { this.KEX = 'ed448'; }",
        "  }",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesConstant(
      functionBetween,
      "x25519",
      "a function between the write and the class owns this",
    );
    const classBetween = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "class Names {",
        "  static KEX = 'x25519';",
        "  static {",
        "    class Inner { m() { this.KEX = 'ed448'; } }",
        "  }",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesConstant(
      classBetween,
      "x25519",
      "a class between the write and the outer class owns this",
    );
  });
});

describe("analyzeJsCryptoSource() member reads of a binding the file exports (issue 5015)", () => {
  const keygenSitesOf = (analysis) =>
    (analysis.keys?.sites || []).filter(
      (site) => site.source === "node:crypto.generateKeyPairSync",
    );

  const assertResolvesNothing = (analysis, algorithmNames, reason) => {
    for (const name of algorithmNames) {
      assert.strictEqual(
        analysis.algorithms.find((algorithm) => algorithm.name === name),
        undefined,
        `${reason}: no record may name ${name}`,
      );
    }
    const [site] = keygenSitesOf(analysis);
    assert.ok(site, "the call still makes key material");
    assert.strictEqual(site.algorithm, undefined);
    assert.deepStrictEqual(site.materialTypes, ["private-key", "public-key"]);
  };

  const assertResolvesConstant = (analysis, name, reason) => {
    const record = analysis.algorithms.find(
      (algorithm) =>
        algorithm.name === name &&
        algorithm.source === "node:crypto.generateKeyPairSync",
    );
    assert.ok(record, `${reason}: ${name} must resolve`);
    assert.strictEqual(record.nameSource, "constant");
  };

  it("keeps a member read of an exported object binding unresolved", () => {
    // Every importer holds a live binding of the exported object, and one of
    // them can change a field of it before the file's own call runs.
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "export const settings = { sig: 'x25519' };",
        "generateKeyPairSync(settings.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519"],
      "the exported object is in the importer's hands",
    );
  });

  it("keeps a member read of a binding exported by a specifier unresolved", () => {
    // `export { settings }` hands the same object to every importer.
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "const settings = { sig: 'x25519' };",
        "export { settings };",
        "generateKeyPairSync(settings.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519"],
      "the specifier exports the object",
    );
  });

  it("keeps a member read of an exported class's static field unresolved", () => {
    // The exported class and its statics belong to every importer.
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "export class Names { static KEX = 'x25519'; }",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519"],
      "the exported class's statics are in the importer's hands",
    );
  });

  it("resolves an exported string constant read directly", () => {
    // A string literal cannot gain members, so exporting one stays sound.
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "export const SIG = 'x25519';",
        "generateKeyPairSync(SIG);",
      ].join("\n"),
    );
    assertResolvesConstant(
      analysis,
      "x25519",
      "an exported string literal stays sound",
    );
  });

  it("keeps an object sound when a re-export specifier spells the same name", () => {
    // `export { SIG } from './other.js'` names another module's export and
    // binds nothing here, so the local object keeps its soundness.
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "const SIG = { sig: 'x25519' };",
        "export { SIG } from './other.js';",
        "generateKeyPairSync(SIG.sig);",
      ].join("\n"),
    );
    assertResolvesConstant(
      analysis,
      "x25519",
      "a re-export specifier reads no local binding",
    );
  });

  it("keeps a member read of a default-exported class's static field unresolved", () => {
    // The default export hands the class itself to the importer.
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "export default class Names { static KEX = 'x25519'; }",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519"],
      "the default-exported class's statics are in the importer's hands",
    );
  });

  it("keeps a member read of an exported let object unresolved", () => {
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "export let settings = { sig: 'x25519' };",
        "generateKeyPairSync(settings.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519"],
      "an exported let binding is in the importer's hands",
    );
  });

  it("keeps a member read of a binding renamed by its export specifier unresolved", () => {
    // `export { settings as cfg }` hands the same object to every importer.
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "const settings = { sig: 'x25519' };",
        "export { settings as cfg };",
        "generateKeyPairSync(settings.sig);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519"],
      "the renamed specifier exports the object",
    );
  });
});

describe("detectJsCryptoInventory() CommonJS export names (issue 5015)", () => {
  const keygenRecordsOf = (inventory) =>
    (inventory.algorithms || []).filter(
      (algorithm) => algorithm.source === "node:crypto.generateKeyPairSync",
    );

  it("resolves a destructured require of a module's string exports (#5015)", async () => {
    const projectDir = createProjectFiles("js-crypto-cjs-destructure", {
      "src/exports-fn.js": "exports.SIG = 'ed25519';",
      "src/exports-object.js": "module.exports = { KEX: 'x25519' };",
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const { SIG } = require('./exports-fn.js');",
        "const { KEX } = require('./exports-object.js');",
        "generateKeyPairSync(SIG);",
        "generateKeyPairSync(KEX);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const byName = new Map(
      inventory.algorithms.map((algorithm) => [algorithm.name, algorithm]),
    );
    assert.strictEqual(byName.get("ed25519")?.nameSource, "constant");
    assert.strictEqual(byName.get("x25519")?.nameSource, "constant");
  });

  it("resolves a member read of a required module's string exports", async () => {
    const projectDir = createProjectFiles("js-crypto-cjs-member", {
      "src/exports-fn.js": "exports.SIG = 'ed25519';",
      "src/exports-object.js": "module.exports = { KEX: 'x25519' };",
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const sigs = require('./exports-fn.js');",
        "const kexs = require('./exports-object.js');",
        "generateKeyPairSync(sigs.SIG);",
        "generateKeyPairSync(kexs.KEX);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const byName = new Map(
      inventory.algorithms.map((algorithm) => [algorithm.name, algorithm]),
    );
    assert.strictEqual(byName.get("ed25519")?.nameSource, "constant");
    assert.strictEqual(byName.get("x25519")?.nameSource, "constant");
  });

  it("keeps an export the module computes unresolved", async () => {
    const projectDir = createProjectFiles("js-crypto-cjs-computed", {
      "src/exports-computed.js": [
        "const NAME = 'SIG';",
        "exports[NAME] = 'x25519';",
        "module.exports = { KEX: pickName() };",
        "function pickName() { return 'ed448'; }",
      ].join("\n"),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const computed = require('./exports-computed.js');",
        "const { KEX } = require('./exports-computed.js');",
        "generateKeyPairSync(computed.SIG);",
        "generateKeyPairSync(computed.KEX);",
        "generateKeyPairSync(KEX);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    assert.ok(
      inventory.algorithms.every(
        (algorithm) =>
          !["x25519", "ed448"].includes(algorithm.name) ||
          algorithm.source !== "node:crypto.generateKeyPairSync",
      ),
      `a computed or called-for export resolves nothing: ${JSON.stringify(inventory.algorithms)}`,
    );
  });

  it("reads nothing from a module the specifier cannot keep inside the tree", async () => {
    const projectDir = createProjectFiles("js-crypto-cjs-outside", {
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const outside = require('./vendor/exports.js');",
        "generateKeyPairSync(outside.SIG);",
      ].join("\n"),
    });
    // The link's target sits outside the project: resolving the path keeps
    // it inside, resolving the link does not.
    const outside = mkdtempSync(join(tmpdir(), "cdxgen-outside-exports-"));
    mkdirSync(outside, { recursive: true });
    writeFileSync(
      join(outside, "exports.js"),
      "exports.SIG = 'ed25519';",
      "utf-8",
    );
    mkdirSync(join(projectDir, "src", "vendor"), { recursive: true });
    symlinkSync(
      join(outside, "exports.js"),
      join(projectDir, "src", "vendor", "exports.js"),
    );
    try {
      const { algorithms } = await detectJsCryptoInventory(projectDir, false);
      assert.equal(
        algorithms.some(
          (algorithm) =>
            algorithm.name === "ed25519" &&
            algorithm.source === "node:crypto.generateKeyPairSync",
        ),
        false,
        "a module outside the scanned tree resolves nothing",
      );
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("lets a property write after the exported literal decide the name", async () => {
    // Node exports x25519: the module replaces module.exports and then
    // writes the property on the object Node exports (checked by running
    // node on the module; require() holds SIG === "x25519").
    const projectDir = createProjectFiles("js-crypto-cjs-rewrite", {
      "src/exports.js": [
        "module.exports = { SIG: 'ed25519' };",
        "module.exports.SIG = 'x25519';",
      ].join("\n"),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const mod = require('./exports.js');",
        "generateKeyPairSync(mod.SIG);",
        "const { SIG } = require('./exports.js');",
        "generateKeyPairSync(SIG);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const byName = new Map(
      keygenRecordsOf(inventory).map((algorithm) => [
        algorithm.name,
        algorithm,
      ]),
    );
    assert.strictEqual(
      byName.get("x25519")?.nameSource,
      "constant",
      "the write after the literal decides what Node exports",
    );
    assert.strictEqual(
      byName.get("ed25519"),
      undefined,
      "the replaced literal must not survive",
    );
  });

  it("keeps the exports alias writing the object a replacement abandoned", async () => {
    // Node exports ed25519: after module.exports is replaced, the exports
    // alias still points at the abandoned object, and its write reaches
    // nothing Node exports (checked by running node on the module).
    const projectDir = createProjectFiles("js-crypto-cjs-stale-alias", {
      "src/exports.js": [
        "module.exports = { SIG: 'ed25519' };",
        "exports.SIG = 'x25519';",
      ].join("\n"),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const mod = require('./exports.js');",
        "generateKeyPairSync(mod.SIG);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const byName = new Map(
      keygenRecordsOf(inventory).map((algorithm) => [
        algorithm.name,
        algorithm,
      ]),
    );
    assert.strictEqual(
      byName.get("ed25519")?.nameSource,
      "constant",
      "the alias write is ignored once Node exports another object",
    );
    assert.strictEqual(byName.get("x25519"), undefined);
  });

  it("reads nothing once a replacement empties the exports object", async () => {
    // Node exports an object with no names: the module sets exports.SIG
    // and then replaces module.exports with an empty object (checked by
    // running node on the module; the require() result holds no keys).
    const projectDir = createProjectFiles("js-crypto-cjs-empty-replace", {
      "src/exports.js": [
        "exports.SIG = 'ed25519';",
        "module.exports = {};",
      ].join("\n"),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const mod = require('./exports.js');",
        "generateKeyPairSync(mod.SIG);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    assert.strictEqual(
      keygenRecordsOf(inventory).some(
        (algorithm) => algorithm.name === "ed25519",
      ),
      false,
      "the emptied replacement leaves no readable name",
    );
  });

  it("reads nothing once a replacement names the export by a call", async () => {
    // Node exports the object the call returns, an empty object here, and
    // the module's earlier exports.SIG write is gone with the object it
    // wrote (checked by running node on the module).
    const projectDir = createProjectFiles("js-crypto-cjs-call-replace", {
      "src/exports.js": [
        "exports.SIG = 'ed25519';",
        "module.exports = getNames();",
        "function getNames() { return {}; }",
      ].join("\n"),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const mod = require('./exports.js');",
        "generateKeyPairSync(mod.SIG);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    assert.strictEqual(
      keygenRecordsOf(inventory).some(
        (algorithm) => algorithm.name === "ed25519",
      ),
      false,
      "a replacement the reader cannot read leaves no readable name",
    );
  });

  it("keeps a computed key in the exported object literal unresolved", async () => {
    // Node exports KEX with x25519 and no SIG: the key is the variable's
    // value, so a consumer reading SIG crashes at runtime (checked by
    // running node on the module). The source text of a computed key names
    // no property the reader may pin.
    const projectDir = createProjectFiles("js-crypto-cjs-computed-key", {
      "src/exports.js": [
        "const SIG = 'KEX';",
        "module.exports = { [SIG]: 'x25519' };",
      ].join("\n"),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const mod = require('./exports.js');",
        "generateKeyPairSync(mod.SIG);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    assert.strictEqual(
      keygenRecordsOf(inventory).some(
        (algorithm) => algorithm.name === "x25519",
      ),
      false,
      "a computed key resolves nothing",
    );
  });

  it("keeps a computed assignment left side unresolved", async () => {
    // Node exports SIG with x25519 here, the value the variable happens to
    // name (checked by running node on the module), but the reader answers
    // nothing: the key is computed, so the reader cannot tell which
    // property the write reaches.
    const projectDir = createProjectFiles("js-crypto-cjs-computed-left", {
      "src/exports.js": [
        "const NAME = 'SIG';",
        "exports[NAME] = 'x25519';",
      ].join("\n"),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const mod = require('./exports.js');",
        "generateKeyPairSync(mod.SIG);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    assert.strictEqual(
      keygenRecordsOf(inventory).some(
        (algorithm) => algorithm.name === "x25519",
      ),
      false,
      "a computed left side resolves nothing",
    );
  });

  it("reads nothing when a computed left side's source text collides with a consumed name", async () => {
    // Node exports KEX with x25519 and no SIG (checked by running node on
    // the module), so a consumer reading SIG crashes at runtime. The
    // variable's source name is not the property the write reaches.
    const projectDir = createProjectFiles("js-crypto-cjs-computed-collide", {
      "src/exports.js": ["const SIG = 'KEX';", "exports[SIG] = 'x25519';"].join(
        "\n",
      ),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const { SIG } = require('./exports.js');",
        "generateKeyPairSync(SIG);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    assert.strictEqual(
      keygenRecordsOf(inventory).some(
        (algorithm) => algorithm.name === "x25519",
      ),
      false,
      "the collision must not resolve the wrong name",
    );
  });

  it("reads nothing when the export's value comes from a call", async () => {
    // Node exports SIG with ed448, the value the call returns (checked by
    // running node on the module); the value is not a literal the reader
    // can read, so it answers nothing.
    const projectDir = createProjectFiles("js-crypto-cjs-call-export", {
      "src/exports.js": [
        "exports.SIG = pick();",
        "function pick() { return 'ed448'; }",
      ].join("\n"),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const mod = require('./exports.js');",
        "generateKeyPairSync(mod.SIG);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    assert.strictEqual(
      keygenRecordsOf(inventory).some(
        (algorithm) => algorithm.name === "ed448",
      ),
      false,
      "a call-returned export resolves nothing",
    );
  });

  it("resolves a computed string key", async () => {
    // Node exports SIG with x25519: the key is a string literal spelled in
    // the computed position, and it names the property exactly (checked by
    // running node on the module).
    const projectDir = createProjectFiles("js-crypto-cjs-string-key", {
      "src/exports.js": "module.exports = { 'SIG': 'x25519' };",
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const { SIG } = require('./exports.js');",
        "generateKeyPairSync(SIG);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const record = keygenRecordsOf(inventory).find(
      (algorithm) => algorithm.name === "x25519",
    );
    assert.ok(record, "a static string key names its export");
    assert.strictEqual(record.nameSource, "constant");
  });

  it("reads nothing through a destructure whose key the consumer computes", async () => {
    // The consumer's binding is computed at runtime too, and Node binds it
    // to x25519 (checked by running node on the consumer); the reader
    // cannot tell from the source which export the binding reads, so it
    // answers nothing.
    const projectDir = createProjectFiles("js-crypto-cjs-computed-local", {
      "src/exports.js": "module.exports = { SIG: 'x25519' };",
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const keyName = 'SIG';",
        "const { [keyName]: local } = require('./exports.js');",
        "generateKeyPairSync(local);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    assert.strictEqual(
      keygenRecordsOf(inventory).some(
        (algorithm) => algorithm.name === "x25519",
      ),
      false,
      "a computed binding key reads nothing",
    );
  });

  it("reads nothing when a guarded top-level write can undo the export", async () => {
    // Node exports ed25519 when the environment leaves the variable unset
    // and x25519 when it does not; both were checked by running node on
    // the module. No single name is sound to answer.
    const projectDir = createProjectFiles("js-crypto-cjs-guarded-write", {
      "src/exports.js": [
        "exports.SIG = 'ed25519';",
        "if (process.env.TLS_SIG) exports.SIG = 'x25519';",
      ].join("\n"),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const mod = require('./exports.js');",
        "generateKeyPairSync(mod.SIG);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const names = keygenRecordsOf(inventory).map((algorithm) => algorithm.name);
    assert.ok(
      !names.includes("ed25519") && !names.includes("x25519"),
      `a guarded write unsounds the name: ${JSON.stringify(names)}`,
    );
  });

  it("reads nothing when the write sits inside a function", async () => {
    // Node exports ed25519 once the file calls the function (checked by
    // running node on the module); the write is not a top-level statement
    // of the module, so the reader applies none of it.
    const projectDir = createProjectFiles("js-crypto-cjs-fn-write", {
      "src/exports.js": [
        "function install() { exports.SIG = 'ed25519'; }",
        "install();",
      ].join("\n"),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const mod = require('./exports.js');",
        "generateKeyPairSync(mod.SIG);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    assert.strictEqual(
      keygenRecordsOf(inventory).some(
        (algorithm) => algorithm.name === "ed25519",
      ),
      false,
      "a nested write resolves nothing",
    );
  });

  it("reads nothing when the module hands exports to an alias", async () => {
    // Node exports ed25519: the alias is the same object and the write
    // reaches it (checked by running node on the module). The hand-off
    // itself is beyond what the reader follows, so it answers nothing.
    const projectDir = createProjectFiles("js-crypto-cjs-alias", {
      "src/exports.js": [
        "const alias = exports;",
        "alias.SIG = 'ed25519';",
      ].join("\n"),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const mod = require('./exports.js');",
        "generateKeyPairSync(mod.SIG);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    assert.strictEqual(
      keygenRecordsOf(inventory).some(
        (algorithm) => algorithm.name === "ed25519",
      ),
      false,
      "an aliased export object resolves nothing",
    );
  });

  it("resolves a rename and keeps reading past a rest element", async () => {
    // Node exports ed25519 for SIG and x25519 for KEX; the destructure
    // renames SIG to local and collects KEX into the rest.
    const projectDir = createProjectFiles("js-crypto-cjs-rename-rest", {
      "src/exports.js": "module.exports = { SIG: 'ed25519', KEX: 'x25519' };",
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const { SIG: local, ...rest } = require('./exports.js');",
        "generateKeyPairSync(local);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const record = keygenRecordsOf(inventory).find(
      (algorithm) => algorithm.name === "ed25519",
    );
    assert.ok(record, "a renamed binding resolves its export");
    assert.strictEqual(record.nameSource, "constant");
    assert.ok(
      !keygenRecordsOf(inventory).some(
        (algorithm) => algorithm.name === "x25519",
      ),
      "the rest element binds no name",
    );
  });

  it("resolves a plain two-module cycle", async () => {
    // Node exports ed25519 from a.js and x25519 from b.js; each module
    // requires the other, and the cycle does not unsound either read.
    const projectDir = createProjectFiles("js-crypto-cjs-cycle", {
      "src/a.js": [
        "exports.SIG = 'ed25519';",
        "const b = require('./b.js');",
      ].join("\n"),
      "src/b.js": [
        "const a = require('./a.js');",
        "exports.OTHER = 'x25519';",
      ].join("\n"),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const { SIG } = require('./a.js');",
        "const { OTHER } = require('./b.js');",
        "generateKeyPairSync(SIG);",
        "generateKeyPairSync(OTHER);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const byName = new Map(
      keygenRecordsOf(inventory).map((algorithm) => [
        algorithm.name,
        algorithm,
      ]),
    );
    assert.strictEqual(byName.get("ed25519")?.nameSource, "constant");
    assert.strictEqual(byName.get("x25519")?.nameSource, "constant");
  });

  it("reads nothing from a module a top-level return guards (#5015)", async () => {
    // Node exports ed448 when FIPS_LATER is set and x25519 when it is not:
    // the module returns before the second replacement. Both were checked
    // by running node on the module. No single name is sound to answer.
    const projectDir = createProjectFiles("js-crypto-cjs-top-level-return", {
      "src/exports-ret.js": [
        "module.exports = { SIG: 'ed448' };",
        "if (process.env.FIPS_LATER) return;",
        "module.exports = { SIG: 'x25519' };",
      ].join("\n"),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const { SIG } = require('./exports-ret.js');",
        "generateKeyPairSync(SIG);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const names = keygenRecordsOf(inventory).map((algorithm) => algorithm.name);
    assert.ok(
      !names.includes("x25519"),
      `the replacement after the return resolves nothing: ${JSON.stringify(names)}`,
    );
    assert.ok(
      !names.includes("ed448"),
      `the replacement before the return resolves nothing either: ${JSON.stringify(names)}`,
    );
  });

  it("lets the last replacement decide for a module without a return", async () => {
    // The same two files without the return: Node exports x25519, the value
    // the second replacement states (checked by running node on the module).
    const projectDir = createProjectFiles("js-crypto-cjs-last-replacement", {
      "src/exports-ret.js": [
        "module.exports = { SIG: 'ed448' };",
        "module.exports = { SIG: 'x25519' };",
      ].join("\n"),
      "src/keys.js": [
        "const { generateKeyPairSync } = require('node:crypto');",
        "const { SIG } = require('./exports-ret.js');",
        "generateKeyPairSync(SIG);",
      ].join("\n"),
    });

    const inventory = await detectJsCryptoInventory(projectDir, false);
    const record = keygenRecordsOf(inventory).find(
      (algorithm) => algorithm.name === "x25519",
    );
    assert.ok(record, "the last replacement names the export");
    assert.strictEqual(record.nameSource, "constant");
    assert.ok(
      !keygenRecordsOf(inventory).some(
        (algorithm) => algorithm.name === "ed448",
      ),
      "the replaced literal must not survive",
    );
  });
});

describe("analyzeJsCryptoSource() a this used as a value in a class's static context (issue 5015)", () => {
  const keygenSitesOf = (analysis) =>
    (analysis.keys?.sites || []).filter(
      (site) => site.source === "node:crypto.generateKeyPairSync",
    );

  const assertResolvesNothing = (analysis, algorithmNames, reason) => {
    for (const name of algorithmNames) {
      assert.strictEqual(
        analysis.algorithms.find((algorithm) => algorithm.name === name),
        undefined,
        `${reason}: no record may name ${name}`,
      );
    }
    const [site] = keygenSitesOf(analysis);
    assert.ok(site, "the call still makes key material");
    assert.strictEqual(site.algorithm, undefined);
    assert.deepStrictEqual(site.materialTypes, ["private-key", "public-key"]);
  };

  const assertResolvesConstant = (analysis, name, reason) => {
    const record = analysis.algorithms.find(
      (algorithm) =>
        algorithm.name === name &&
        algorithm.source === "node:crypto.generateKeyPairSync",
    );
    assert.ok(record, `${reason}: ${name} must resolve`);
    assert.strictEqual(record.nameSource, "constant");
  };

  it("keeps the static field unresolved when a static block defines the property on this", () => {
    // Object.defineProperty(this, "KEX", ...) runs when the class is
    // evaluated and writes the field on the class itself; node then makes
    // an Ed448 key (checked by running node on the module).
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "class Names {",
        "  static KEX = 'x25519';",
        "  static { Object.defineProperty(this, 'KEX', { value: 'ed448' }); }",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "defineProperty receives the class itself",
    );
  });

  it("keeps the static field unresolved when a static block hands this to a function", () => {
    // configure(this) receives the class, and the function writes the
    // field on what it receives; node then makes an Ed448 key (checked by
    // running node on the module).
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "function configure(o) { o.KEX = 'ed448'; }",
        "class Names {",
        "  static KEX = 'x25519';",
        "  static { configure(this); }",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "the call receives the class itself",
    );
  });

  it("keeps the static field unresolved when a static block stores this in a binding", () => {
    // `const self = this` stores the class in a binding the file can write
    // through; node then makes an Ed448 key (checked by running node on
    // the module).
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "class Names {",
        "  static KEX = 'x25519';",
        "  static { const self = this; self.KEX = 'ed448'; }",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "the class is stored in a binding",
    );
  });

  it("keeps the static field unresolved when a static field initializer hands this to a call", () => {
    // static A = configure(this) runs the write when the class is
    // evaluated; node then makes an Ed448 key (checked by running node on
    // the module).
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "function configure(o) { o.KEX = 'ed448'; }",
        "class Names {",
        "  static KEX = 'x25519';",
        "  static A = configure(this);",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "the initializer hands the class to the call",
    );
  });

  it("keeps the static field unresolved when a static block sets the property through Reflect", () => {
    // Reflect.set(this, "KEX", ...) writes the field on the class itself.
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "class Names {",
        "  static KEX = 'x25519';",
        "  static { Reflect.set(this, 'KEX', 'ed448'); }",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesNothing(
      analysis,
      ["x25519", "ed448"],
      "Reflect.set receives the class itself",
    );
  });

  it("resolves a static field a static initializer only reads through this", () => {
    // A pure property read hands out the property's value, not the class,
    // so the untouched field keeps its soundness.
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "class Names {",
        "  static KEX = 'x25519';",
        "  static A = this.KEX + '!';",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesConstant(
      analysis,
      "x25519",
      "a property read cannot change the class",
    );
  });

  it("resolves a static field when an instance method hands this onward", () => {
    // `this` in an instance method is the instance, which cannot reach the
    // static field.
    const analysis = analyzeJsCryptoSource(
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "function configure(o) { o.KEX = 'ed448'; }",
        "class Names {",
        "  static KEX = 'x25519';",
        "  m() { configure(this); }",
        "}",
        "generateKeyPairSync(Names.KEX);",
      ].join("\n"),
    );
    assertResolvesConstant(
      analysis,
      "x25519",
      "an instance hand-off cannot reach the static field",
    );
  });
});

describe("analyzeJsCryptoSource() JOSE and WebCrypto algorithm objects (issue 5032)", () => {
  const collectComponents = async (projectDir) =>
    collectSourceCryptoComponents(projectDir, {
      evidence: true,
      specVersion: 1.7,
    });
  const componentWithOid = (components, oid) =>
    components.find((component) => component.cryptoProperties?.oid === oid);

  it("follows an algorithm object a same-module helper returns to the subtle call", async () => {
    const projectDir = createProject(
      "js-crypto-helper-algorithm",
      [
        "function makeAlg(bits, gcm) {",
        "  return { name: gcm ? 'AES-GCM' : 'AES-KW', length: bits };",
        "}",
        "const data = new Uint8Array(16);",
        "crypto.subtle.encrypt(makeAlg(256, true), key, data);",
        "crypto.subtle.wrapKey('raw', k1, k2, makeAlg(128));",
      ].join("\n"),
    );
    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    const gcm = analysis.algorithms.find(
      (algorithm) => algorithm.name === "AES-GCM",
    );
    assert.ok(gcm, "the helper's return reaches the encrypt call");
    assert.strictEqual(gcm.keyLength, 256);
    const kw = analysis.algorithms.find(
      (algorithm) => algorithm.name === "AES-KW",
    );
    assert.ok(kw, "the unresolved flag merges both names the helper states");
    assert.strictEqual(kw.keyLength, 128);
    const { components } = await collectComponents(projectDir);
    const aes256gcm = componentWithOid(components, "2.16.840.1.101.3.4.1.46");
    assert.ok(aes256gcm, "AES-256-GCM carries its OID");
    assert.strictEqual(aes256gcm.cryptoProperties.assetType, "algorithm");
  });

  it("reads an object-key JOSE algorithm table with the sizes its entries carry", async () => {
    const projectDir = createProject(
      "js-crypto-jose-table",
      [
        "function aeskw(bits, gcm = false) {",
        "  return { subtle: { name: gcm ? 'AES-GCM' : 'AES-KW', length: bits } };",
        "}",
        "function ecdh(mode) {",
        "  return {",
        "    subtle: { name: 'ECDH' },",
        "    resolve: ({ crv }) => ({ name: crv === 'X25519' ? 'X25519' : 'ECDH' }),",
        "  };",
        "}",
        "function contentEncryption(bits, cbc = false) {",
        "  return { subtle: { name: cbc ? 'AES-CBC' : 'AES-GCM', length: bits } };",
        "}",
        "const JWE = table({",
        "  A128KW: aeskw(128),",
        "  A256GCMKW: aeskw(256, true),",
        "  'ECDH-ES+A128KW': ecdh('key-agreement-with-key-wrapping'),",
        "  'A128CBC-HS256': contentEncryption(256, true),",
        "});",
      ].join("\n"),
    );
    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    const names = analysis.algorithms.map((algorithm) => algorithm.name);
    assert.ok(names.includes("A128KW"), "the label is recorded");
    assert.ok(names.includes("AES-KW"), "the entry's object names AES-KW");
    assert.ok(
      names.includes("X25519"),
      "the resolver function's alternatives are recorded",
    );
    const { components } = await collectComponents(projectDir);
    // A128KW -> AES-128 key wrap (2.16.840.1.101.3.4.1.5).
    assert.ok(componentWithOid(components, "2.16.840.1.101.3.4.1.5"));
    // A256GCMKW -> AES-256-GCM (2.16.840.1.101.3.4.1.46).
    assert.ok(componentWithOid(components, "2.16.840.1.101.3.4.1.46"));
    // ECDH-ES+A128KW -> ECDH (1.3.132.1.12) with the AES-128 wrap companion.
    assert.ok(componentWithOid(components, "1.3.132.1.12"));
    assert.ok(componentWithOid(components, "1.3.101.110"), "X25519");
    // A128CBC-HS256 -> AES-128-CBC (2.16.840.1.101.3.4.1.2) with the
    // HMAC-SHA-256 it authenticates with (1.2.840.113549.2.9); the entry
    // object's 256-bit combined key length never labels either part.
    assert.ok(componentWithOid(components, "2.16.840.1.101.3.4.1.2"));
    assert.ok(componentWithOid(components, "1.2.840.113549.2.9"));
    const wrongSize = components.find(
      (component) =>
        component.cryptoProperties?.oid === "2.16.840.1.101.3.4.1.42",
    );
    assert.ok(
      !wrongSize,
      "the composite's combined key length labels no AES-256-CBC",
    );
  });

  it("pairs a switch label with the algorithm object its case builds", async () => {
    const projectDir = createProject(
      "js-crypto-jose-switch",
      [
        "async function generateSecret(alg, options) {",
        "  let algorithm;",
        "  switch (alg) {",
        "    case 'HS256':",
        "    case 'HS384':",
        "    case 'HS512':",
        "      algorithm = { name: 'HMAC', hash: 'SHA-256' };",
        "      break;",
        "    case 'A128KW':",
        "      algorithm = { name: 'AES-KW' };",
        "      break;",
        "    default:",
        "      algorithm = undefined;",
        "  }",
        "  return crypto.subtle.generateKey(algorithm, false, []);",
        "}",
      ].join("\n"),
    );
    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    const names = analysis.algorithms.map((algorithm) => algorithm.name);
    for (const label of ["HS256", "HS384", "HS512", "A128KW"]) {
      assert.ok(names.includes(label), `the case label ${label} is paired`);
    }
    const { components } = await collectComponents(projectDir);
    assert.ok(
      componentWithOid(components, "1.2.840.113549.2.9"),
      "HS256 denotes HMAC-SHA-256",
    );
    assert.ok(
      componentWithOid(components, "1.2.840.113549.2.10"),
      "HS384 denotes HMAC-SHA-384",
    );
    assert.ok(
      componentWithOid(components, "1.2.840.113549.2.11"),
      "HS512 denotes HMAC-SHA-512",
    );
    assert.ok(
      componentWithOid(components, "2.16.840.1.101.3.4.1.5"),
      "A128KW denotes AES-128 key wrap",
    );
  });

  it("never records a JWK use value as an algorithm", async () => {
    const projectDir = createProject(
      "js-crypto-jwk-use",
      [
        "function jwkMatchesOp(entry, key, usage) {",
        "  const expected = usage === 'sign' || usage === 'verify' ? 'sig' : 'enc';",
        "  if (key.use !== expected) throw new TypeError('wrong use');",
        "}",
        "async function rawKey(key, expected, usage) {",
        "  return crypto.subtle.importKey('raw', key, expected, false, [usage]);",
        "}",
      ].join("\n"),
    );
    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    const names = analysis.algorithms.map((algorithm) => algorithm.name);
    assert.ok(!names.includes("sig"), "a JWK use value names no algorithm");
    assert.ok(!names.includes("enc"), "a JWK use value names no algorithm");
    const { components } = await collectComponents(projectDir);
    assert.ok(
      !components.some((component) => ["sig", "enc"].includes(component.name)),
    );
  });

  it("keeps an unlengthed AES-GCM beside the sized use of another call", async () => {
    const projectDir = createProject(
      "js-crypto-unlengthed-and-sized-gcm",
      [
        "const data = new Uint8Array(16);",
        "crypto.subtle.encrypt({ name: 'AES-GCM' }, key, data);",
        "crypto.subtle.encrypt({ name: 'AES-GCM', length: 256 }, key, data);",
      ].join("\n"),
    );
    const { components, skippedAlgorithms } =
      await collectComponents(projectDir);
    assert.deepStrictEqual(
      components.map((component) => component.name).sort(),
      ["AES-256-GCM", "AES-GCM"],
    );
    const unsized = components.find(
      (component) => component.name === "AES-GCM",
    );
    assert.strictEqual(unsized.cryptoProperties.oid, undefined);
    assert.strictEqual(
      unsized.cryptoProperties.algorithmProperties.primitive,
      "ae",
    );
    assert.deepStrictEqual(skippedAlgorithms, []);
  });

  it("states the skipped algorithms of a scan on the subject component", async () => {
    const projectDir = createProject(
      "js-crypto-skipped-property",
      [
        "import crypto from 'node:crypto';",
        "crypto.createHash('nosuchalg');",
        "crypto.createCipheriv('sealed-box', key, iv);",
        "crypto.subtle.wrapKey('raw', k1, k2, 'AES-KW');",
      ].join("\n"),
    );
    const cryptoBomData = await createCryptoCertsBom(projectDir, {
      specVersion: 1.7,
      includeCrypto: true,
    });
    const names = cryptoBomData.metadataProperties.map((entry) => entry.name);
    assert.ok(names.includes("cdx:crypto:skippedAlgorithmCount"));
    assert.ok(names.includes("cdx:crypto:skippedAlgorithms"));
    const count = cryptoBomData.metadataProperties.find(
      (entry) => entry.name === "cdx:crypto:skippedAlgorithmCount",
    );
    assert.strictEqual(count.value, "2");
    const listed = cryptoBomData.metadataProperties.find(
      (entry) => entry.name === "cdx:crypto:skippedAlgorithms",
    );
    assert.strictEqual(listed.value, "nosuchalg,sealed-box");
  });

  it("never reads a module binding through a parameter the call does not fix", async () => {
    // At runtime the parameter shadows the module binding of the same name,
    // so a call that passes no argument runs the helper with undefined, and
    // the size the module binding states is never the size the call used.
    // The label's own mapping (A128KW carries its size by definition) still
    // records AES-128 key wrap; what must stay out is the 256-bit wrap the
    // body would invent from the module binding.
    const projectDir = createProject(
      "js-crypto-shadowed-parameter",
      [
        "const bits = 256;",
        "function aeskw(bits, gcm = false) {",
        "  return { subtle: { name: gcm ? 'AES-GCM' : 'AES-KW', length: bits } };",
        "}",
        "const JWE = table({ A128KW: aeskw() });",
      ].join("\n"),
    );
    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    const kw = analysis.algorithms.find(
      (algorithm) => algorithm.name === "AES-KW",
    );
    assert.ok(kw, "the entry object's bare name is still stated");
    assert.strictEqual(
      kw.keyLength,
      undefined,
      "the shadowed parameter states no size",
    );
    const { components } = await collectComponents(projectDir);
    assert.ok(
      !componentWithOid(components, "2.16.840.1.101.3.4.1.45"),
      "the module binding's size never labels an AES-256 key wrap",
    );
  });

  it("records no algorithm from a JOSE-shaped key without a WebCrypto shape", async () => {
    // A label as an object key states an algorithm only where the entry's
    // value is the algorithm object the label selects; string, boolean and
    // unresolvable values are configuration the analyzer does not read.
    const stringValues = createProject(
      "js-crypto-jose-label-strings",
      ["const speeds = { HS256: 'fast', ES256: 'compact' };"].join("\n"),
    );
    const booleanValues = createProject(
      "js-crypto-jose-label-booleans",
      ["const wanted = { RS256: false, PS512: 'no' };"].join("\n"),
    );
    const crossModule = createProject(
      "js-crypto-jose-label-cross-module",
      [
        "import { ecdh } from './jwe-algorithms.js';",
        "const JWE = table({ 'ECDH-ES+A128KW': ecdh('key-agreement-with-key-wrapping') });",
      ].join("\n"),
    );
    for (const projectDir of [stringValues, booleanValues, crossModule]) {
      const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
      assert.deepStrictEqual(
        analysis.algorithms.map((algorithm) => algorithm.name),
        [],
        `no algorithm is recorded for ${projectDir}`,
      );
      const { components } = await collectComponents(projectDir);
      assert.deepStrictEqual(
        components.filter(
          (component) =>
            component.type === "cryptographic-asset" &&
            component.cryptoProperties?.assetType === "algorithm",
        ),
        [],
        `no algorithm asset is emitted for ${projectDir}`,
      );
    }
  });

  it("never records a JWK use value that an algorithm object copies", async () => {
    const projectDir = createProject(
      "js-crypto-jwk-use-object",
      [
        "const k = new Uint8Array(16);",
        "const use = jwk.use;",
        "if (use === 'enc') {",
        "  const alg = { name: use };",
        "  crypto.subtle.importKey('raw', k, alg, true, []);",
        "}",
      ].join("\n"),
    );
    const analysis = analyzeJsCryptoFile(join(projectDir, "index.js"));
    assert.deepStrictEqual(
      analysis.algorithms.map((algorithm) => algorithm.name),
      [],
      "a use value copied into an algorithm object names no algorithm",
    );
    const { components } = await collectComponents(projectDir);
    assert.deepStrictEqual(
      components.filter(
        (component) =>
          component.type === "cryptographic-asset" &&
          component.cryptoProperties?.assetType === "algorithm",
      ),
      [],
      "the use value becomes no algorithm asset",
    );
  });
  const algorithmNamesOf = (projectDir) =>
    analyzeJsCryptoFile(join(projectDir, "index.js")).algorithms.map(
      (algorithm) => algorithm.name,
    );

  it("keeps both branches of a conditional whose test negates an unknown flag", () => {
    const projectDir = createProject(
      "js-crypto-negated-unknown-flag",
      [
        "const flag = process.env.X ? true : false;",
        "const name = !flag ? 'SHA-1' : 'SHA-256';",
        "crypto.subtle.digest(name, data);",
        "const n = process.env.X ? 0 : 1;",
        "const other = !n ? 'MD5' : 'SHA-512';",
        "crypto.subtle.digest(other, data);",
      ].join("\n"),
    );
    const names = algorithmNamesOf(projectDir);
    for (const expected of ["SHA-1", "SHA-256", "MD5", "SHA-512"]) {
      assert.ok(names.includes(expected), `${expected} stays a candidate`);
    }
  });

  it("folds a negation of a constant the code fixes", () => {
    const projectDir = createProject(
      "js-crypto-negated-constant",
      [
        "const enabled = true;",
        "const name = !enabled ? 'SHA-1' : 'SHA-256';",
        "crypto.subtle.digest(name, data);",
      ].join("\n"),
    );
    const names = algorithmNamesOf(projectDir);
    assert.ok(names.includes("SHA-256"));
    assert.ok(!names.includes("SHA-1"), "the dead branch is not recorded");
  });

  it("does not read a helper through a parameter, a rebinding or a second declaration of its name", () => {
    const shadowedByParameter = createProject(
      "js-crypto-helper-parameter",
      [
        "function mk() { return { name: 'SHA-1' }; }",
        "export function run(mk, data) {",
        "  return crypto.subtle.digest(mk(), data);",
        "}",
      ].join("\n"),
    );
    assert.ok(!algorithmNamesOf(shadowedByParameter).includes("SHA-1"));
    const reassigned = createProject(
      "js-crypto-helper-reassigned",
      [
        "let h = () => ({ name: 'SHA-384' });",
        "h = loadHasher();",
        "crypto.subtle.digest(h(), data);",
      ].join("\n"),
    );
    assert.ok(!algorithmNamesOf(reassigned).includes("SHA-384"));
    const sameNameInOtherScope = createProject(
      "js-crypto-helper-two-scopes",
      [
        "function get() { return { name: 'SHA-1' }; }",
        "function outer() {",
        "  function get() { return { name: 'SHA-512' }; }",
        "  return crypto.subtle.digest(get(), data);",
        "}",
        "crypto.subtle.digest(get(), data);",
      ].join("\n"),
    );
    const names = algorithmNamesOf(sameNameInOtherScope);
    assert.ok(names.includes("SHA-1"), "the program-level call reads it");
    assert.ok(
      !names.includes("SHA-512"),
      "the inner function is another binding the analyzer does not follow",
    );
    const declaredTwice = createProject(
      "js-crypto-helper-declared-twice",
      [
        "function mk() { return { name: 'MD5' }; }",
        "var mk = () => ({ name: 'SHA-256' });",
        "crypto.subtle.digest(mk(), data);",
      ].join("\n"),
    );
    const twice = algorithmNamesOf(declaredTwice);
    assert.ok(!twice.includes("MD5") && !twice.includes("SHA-256"));
  });

  it("reads a program-level helper still visible at the call", () => {
    const projectDir = createProject(
      "js-crypto-helper-visible",
      [
        "const mk = () => ({ name: 'SHA-256' });",
        "{ const other = 1; crypto.subtle.digest(mk(), data); }",
      ].join("\n"),
    );
    assert.ok(algorithmNamesOf(projectDir).includes("SHA-256"));
  });

  it("records a JOSE label only beside an algorithm object of its family", () => {
    const projectDir = createProject(
      "js-crypto-jose-label-family",
      [
        "const table = { ES256: { subtle: { name: 'foo' } }, PS384: { signing: { name: 'ECDSA' } } };",
        "export function describeUser(kind) {",
        "  let user;",
        "  switch (kind) {",
        "    case 'HS256':",
        "      user = { name: 'Alice' };",
        "      break;",
        "    case 'RS512':",
        "      user = { name: 'Bob' };",
        "      break;",
        "  }",
        "  return user;",
        "}",
      ].join("\n"),
    );
    const names = algorithmNamesOf(projectDir);
    for (const unexpected of ["HS256", "RS512", "ES256", "PS384", "Alice"]) {
      assert.ok(!names.includes(unexpected), `${unexpected} is not recorded`);
    }
    const agreeing = createProject(
      "js-crypto-jose-label-family-agree",
      [
        "export function pick(kind) {",
        "  let alg;",
        "  switch (kind) {",
        "    case 'HS256':",
        "      alg = { name: 'HMAC', hash: 'SHA-256' };",
        "      break;",
        "  }",
        "  return crypto.subtle.sign(alg, key, data);",
        "}",
      ].join("\n"),
    );
    assert.ok(algorithmNamesOf(agreeing).includes("HS256"));
  });

  it("records both the name and the algorithm member of an object", () => {
    const projectDir = createProject(
      "js-crypto-name-and-algorithm",
      [
        "crypto.subtle.sign({ name: 'ECDSA', algorithm: 'SHA-256' }, key, data);",
      ].join("\n"),
    );
    const names = algorithmNamesOf(projectDir);
    assert.ok(names.includes("ECDSA"));
    assert.ok(names.includes("SHA-256"));
  });
});

describe("analyzeJsCryptoSource() computed reads of string containers (issue 5053)", () => {
  const head =
    "const { createCipheriv, createECDH, createHash, createHmac, generateKeyPairSync } = require('node:crypto');";
  const HASHES = "const H = { fast: 'md5', strong: 'sha512' };";
  const recordsOf = (...lines) =>
    analyzeJsCryptoSource([head, ...lines].join("\n")).algorithms.map(
      (algorithm) =>
        [algorithm.name, algorithm.namedCurve, algorithm.nameSource]
          .filter(Boolean)
          .join(" "),
    );
  const bothHashes = ["md5 computed-member", "sha512 computed-member"];

  it("states every string the container holds, once per call", () => {
    for (const lines of [
      [HASHES, "function f(k) { createHash(H[k]); }"],
      [HASHES, "for (const k in H) createHash(H[k]);"],
      [HASHES, "function f(k) { const a = H[k]; createHash(a); }"],
      [HASHES, "function g(n) { createHash(n); } function f(k) { g(H[k]); }"],
      [HASHES, "function f(k) { createHmac(H[k], 'x'); }"],
      ["const H = ['md5', `sha512`];", "function f(i) { createHash(H[i]); }"],
      [
        "const H = ['md5', 'sha512'];",
        "for (let i = 0; i < 2; i++) createHash(H[i]);",
      ],
      [
        "const H = { a: { x: 'md5' }, b: { x: 'sha512' } };",
        "function f(g) { createHash(H[g].x); }",
      ],
      [
        "const H = { hash: { a: 'md5', b: 'sha512' } };",
        "function f(k) { createHash(H.hash[k]); }",
      ],
      [
        "const H = Object.freeze({ a: 'md5', b: 'sha512' });",
        "export { H }; register(H);",
        "function f(k) { createHash(H[k]); }",
      ],
      [
        "const H = { a: 'md5', b: 'sha512' } as const;",
        "function f(k: keyof typeof H) { createHash(H[k]); }",
      ],
      [
        "const H = ['md5', 'sha512'] satisfies string[];",
        "function f(i) { if (!H.includes(i)) return; createHash(H[i]); }",
      ],
      [
        "const H: Record<string, string> = { a: 'md5', b: 'sha512' };",
        "function f(k) { Object.keys(H); createHash(H?.[k]); }",
      ],
      [
        "export enum H { A = 'md5', B = 'sha512' }",
        "function f(k) { createHash(H[k]); }",
      ],
    ]) {
      assert.deepStrictEqual(recordsOf(...lines), bothHashes, lines.join(" "));
    }
  });

  it("keeps the fallback of a read beside the strings", () => {
    for (const operator of ["||", "??"]) {
      assert.deepStrictEqual(
        recordsOf(
          HASHES,
          `function f(k) { createHash(H[k] ${operator} 'sha256'); }`,
        ),
        ["md5 computed-member", "sha256 conditional", "sha512 computed-member"],
      );
    }
  });

  it("reads the container of the scope the call is in", () => {
    assert.deepStrictEqual(
      recordsOf(
        "function f(i) { const H = ['md5']; createHash(H[i]); }",
        "function g(i) { const H = ['sha512']; createHash(H[i]); }",
      ),
      bothHashes,
    );
  });

  it("gives the one value of an index the file fixes", () => {
    assert.deepStrictEqual(
      recordsOf(HASHES, "const k = 'strong';", "createHash(H[k]);"),
      ["sha512 constant"],
    );
    assert.deepStrictEqual(
      recordsOf("enum H { A = 'md5', B = 'sha1' }", "createHash(H.B);"),
      ["sha1 constant"],
    );
    assert.deepStrictEqual(
      recordsOf(
        "const H = { a: 'md5', a: 'sha1' };",
        "function f(k) { createHash(H[k]); }",
      ),
      ["sha1 computed-member"],
    );
  });

  it("does not read the index variable's name as the property", () => {
    assert.deepStrictEqual(
      recordsOf("function f(kind) { createHash({ kind: 'md5' }[kind]); }"),
      [],
    );
  });

  it("states one record per curve, and no curve no registry knows", () => {
    const curves = "const C = ['secp256k1', 'prime256v1', 'nothing'];";
    assert.deepStrictEqual(
      recordsOf(
        curves,
        "function f(i) { generateKeyPairSync('ec', { namedCurve: C[i] }); }",
      ),
      ["ec secp256k1 computed-member", "ec prime256v1 computed-member"],
    );
    assert.deepStrictEqual(
      recordsOf(curves, "function f(i) { createECDH(C[i]); }"),
      ["ECDH secp256k1 computed-member", "ECDH prime256v1 computed-member"],
    );
  });

  it("reads WebCrypto and JWT names the same way", () => {
    assert.deepStrictEqual(
      recordsOf(
        "const C = ['P-256', 'P-384'];",
        "function f(i) { crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: C[i] }, true, ['sign']); }",
      ),
      ["ECDSA P-256 computed-member", "ECDSA P-384 computed-member"],
    );
    assert.deepStrictEqual(
      recordsOf(
        "const H = ['SHA-1', 'SHA-256'];",
        "function f(i) { crypto.subtle.generateKey({ name: 'HMAC', hash: H[i] }, true, ['sign']); }",
      ),
      ["HMAC", "SHA-1 computed-member", "SHA-256 computed-member"],
    );
    assert.deepStrictEqual(
      recordsOf(
        "const jwt = require('jsonwebtoken'); const A = ['HS256', 'RS256'];",
        "function f(i) { jwt.sign(p, k, { algorithm: A[i] }); }",
      ),
      ["HS256 computed-member", "RS256 computed-member"],
    );
  });

  it("refuses a container something could change", () => {
    const list = "const H = ['md5'];";
    const read = "function f(k) { createHash(H[k]); createHash(H.s?.[k]); }";
    // Untouched, the list is read.
    assert.deepStrictEqual(recordsOf(list, read), ["md5 computed-member"]);
    for (const lines of [
      [HASHES, "function s(x, y) { H[x] = y; }"],
      [HASHES, "H.fast = x;"],
      [HASHES, "delete H.fast;"],
      [HASHES, "H.fast++;"],
      [HASHES, "[H.fast] = x;"],
      [HASHES, "[H.fast = 1] = x;"],
      [HASHES, "for (H.fast of x) {}"],
      [HASHES, "(H as any).fast = x;"],
      [HASHES, "Object.assign(H, x);"],
      [HASHES, "change(H);"],
      [HASHES, "const G = H;"],
      [HASHES, "function g() { return H; }"],
      [HASHES, "export { H };"],
      [HASHES, "export default H;"],
      [HASHES, "module.exports = { H };"],
      ["export const H = ['md5'];"],
      [list, "H.push(x);"],
      [list, "H?.push(x);"],
      [list, "H.sort();"],
      [list, "H['push'](x);"],
      [list, "H[m](x);"],
      [list, "H.valueOf().push(x);"],
      [list, "H.map(change);"],
      ["const H = [['md5'], 'sha1'];", "H[k].push(x);"],
      ["const H = ['md5', ...more];"],
      ["const H = ['md5', , 'sha1'];"],
      ["const H = { a: 'md5', b: x };"],
      ["const H = { get a() { return 'md5'; } };"],
      ["const H = { a() {}, b: 'md5' };"],
      ["const H = { [x]: 'md5' };"],
      ["const H = { __proto__: 'md5' };"],
      ["const H = { ...o, a: 'md5' };"],
      ["let H = ['md5']; H = x;"],
      ["var H = ['md5'];"],
      ["const H = Object.freeze({ s: { a: 'md5' } }); H.s.a = x;"],
      [
        "const Object = { freeze: (x) => x }; const H = Object.freeze(['md5']);",
      ],
      [`const H = [${Array.from({ length: 40 }, (_, i) => `'a${i}'`)}];`],
    ]) {
      assert.deepStrictEqual(recordsOf(...lines, read), [], lines.join(" "));
    }
    assert.deepStrictEqual(
      recordsOf(HASHES, "function f(H, k) { createHash(H[k]); }"),
      [],
    );
  });

  it("puts the provenance on each occurrence and names no other string", async () => {
    const projectDir = createProject(
      "js-crypto-computed-member",
      [
        head,
        "const H = { a: 'md5', b: 'hello world' };",
        "function f(k) { createHash(H[k]); }",
      ].join("\n"),
    );
    const { components } = await collectSourceCryptoComponents(projectDir, {
      specVersion: 1.7,
    });
    const algorithms = components.filter(
      (component) => component.cryptoProperties?.assetType === "algorithm",
    );
    assert.deepStrictEqual(
      algorithms.map((component) => component.name),
      ["MD5"],
    );
    const [occurrence] = algorithms[0].evidence.occurrences;
    assert.strictEqual(occurrence.line, 3);
    assert.match(occurrence.additionalContext, /nameSource=computed-member/);
  });
});

describe("decryption next to a WebAssembly load", () => {
  const INDICATOR = "decrypt-near-wasm-load";
  const flagged = (source) =>
    analyzeSuspiciousJsSource(source).executionIndicators.includes(INDICATOR);
  const load = "WebAssembly.instantiate(program, imports);";

  it("is reported however the decryption API is called", () => {
    for (const decrypt of [
      'createDecipheriv("aes-256-gcm", key, nonce);',
      'crypto.createDecipheriv("aes-256-gcm", key, nonce);',
      '(0, s.createDecipheriv)("aes-256-gcm", key, nonce);',
      "crypto.subtle.decrypt(algorithm, key, data);",
      "subtle.decrypt(algorithm, key, data);",
    ]) {
      assert.ok(flagged(`${decrypt}\n${load}`), decrypt);
    }
    assert.ok(
      flagged("new WebAssembly.Module(x.createDecipheriv(a, k, n).update(d));"),
    );
  });

  it("needs both calls, close together", () => {
    const decrypt = "crypto.createDecipheriv(a, k, n);";
    const filler = `/*${" ".repeat(9000)}*/`;
    assert.ok(!flagged(decrypt));
    assert.ok(!flagged(load));
    assert.ok(!flagged(`${decrypt}${filler}${load}`));
    assert.ok(!flagged(`message.decrypt(key);${load}`));
    assert.ok(!flagged(`crypto.createCipheriv(a, k, n);${load}`));
    assert.ok(!flagged(`${decrypt}WebAssembly.validate(program);`));
  });
});
