import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { strict as assert, describe, test } from "poku";

import { findJSImportsExports } from "../inventory/analyzer.js";
import {
  findDenoJson,
  parseDenoJsonFile,
  parseDenoLock,
  stripJsonc,
} from "./denoutils.js";
import { addEvidenceForImports } from "./utils.js";

const V5_FIXTURE = "./test/data/deno-project/deno.lock";
const V5_PROJECT = "./test/data/deno-project";
const V2_FIXTURE = "./test/data/deno-test.lock.json";

// Collect the unique occurrence locations recorded on a component.
const occurrenceLocations = (pkg) => [
  ...new Set((pkg?.evidence?.occurrences || []).map((o) => o.location)),
];

// Collect the occurrence "location#line" markers recorded on a component.
const occurrenceLines = (pkg) =>
  (pkg?.evidence?.occurrences || []).map(
    (o) => `${o.location}${o.line ? `#${o.line}` : ""}`,
  );

describe("stripJsonc", () => {
  test("strips line and block comments plus trailing commas", () => {
    const src = `{
  // a line comment
  "a": 1, /* a block comment */
  "b": "https://deno.land/x", // url with slashes inside a string
  "c": 2,
}`;
    const parsed = JSON.parse(stripJsonc(src));
    assert.deepStrictEqual(parsed, {
      a: 1,
      b: "https://deno.land/x",
      c: 2,
    });
  });

  test("handles escaped quotes inside strings", () => {
    const src = '{"msg": "say \\"hi\\" // not a comment"}';
    const parsed = JSON.parse(stripJsonc(src));
    assert.strictEqual(parsed.msg, 'say "hi" // not a comment');
  });

  test("passes through empty/blank input", () => {
    assert.strictEqual(stripJsonc(""), "");
  });

  test("keeps the text between comments without a heap object per character", () => {
    // Measured in a fresh process, so that memory other tests freed cannot
    // hide the growth.
    const script = `
      const { stripJsonc } = await import(
        ${JSON.stringify(new URL("./denoutils.js", import.meta.url).href)}
      );
      const text = '{"name": "x", /* note */' + " ".repeat(16 * 1024 * 1024) + "}";
      const before = process.memoryUsage().rss;
      const stripped = stripJsonc(text);
      const grown = process.memoryUsage().rss - before;
      console.log(JSON.stringify({ grown, name: JSON.parse(stripped).name }));
    `;
    const result = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", script],
      { encoding: "utf-8" },
    );
    assert.strictEqual(result.status, 0, result.stderr);
    const { grown, name } = JSON.parse(result.stdout.trim().split("\n").pop());
    assert.strictEqual(name, "x");
    assert.ok(
      grown < 256 * 1024 * 1024,
      `16 MB of text grew the process by ${Math.round(grown / 1048576)} MB`,
    );
  });
});

describe("parseDenoJsonFile / findDenoJson", () => {
  test("parses the fixture deno.json", () => {
    const config = parseDenoJsonFile(join(V5_PROJECT, "deno.json"));
    assert.strictEqual(config.name, "@demo/deno-app");
    assert.strictEqual(config.version, "1.0.0");
    assert.strictEqual(config.exports, "./main.ts");
  });

  test("parses a deno.jsonc (jsonc-tolerant)", () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-deno-jsonc-"));
    try {
      const jsoncPath = join(dir, "deno.jsonc");
      writeFileSync(
        jsoncPath,
        `{
  // manifest
  "name": "@demo/jsonc-app",
  "version": "2.5.0",
}`,
      );
      const config = parseDenoJsonFile(jsoncPath);
      assert.strictEqual(config.name, "@demo/jsonc-app");
      assert.strictEqual(config.version, "2.5.0");
    } finally {
      rmSync(dir, { force: true, recursive: true });
    }
  });

  test("returns undefined for a missing file", () => {
    assert.strictEqual(
      parseDenoJsonFile(join(V5_PROJECT, "missing.json")),
      undefined,
    );
  });

  test("findDenoJson prefers deno.json and falls back to deno.jsonc", () => {
    assert.strictEqual(findDenoJson(V5_PROJECT), join(V5_PROJECT, "deno.json"));

    const dir = mkdtempSync(join(tmpdir(), "cdxgen-deno-find-"));
    try {
      const jsoncPath = join(dir, "deno.jsonc");
      writeFileSync(jsoncPath, "{}");
      assert.strictEqual(findDenoJson(dir), jsoncPath);
      assert.strictEqual(findDenoJson(tmpdir()), undefined);
    } finally {
      rmSync(dir, { force: true, recursive: true });
    }
  });
});

describe("parseDenoLock", async () => {
  await test("returns empty lists for a missing file", async () => {
    const { pkgList, dependenciesList } = await parseDenoLock(
      "./test/data/deno-project/does-not-exist.lock",
    );
    assert.strictEqual(pkgList.length, 0);
    assert.strictEqual(dependenciesList.length, 0);
  });

  await test("parses the v5 fixture into jsr + npm components", async () => {
    const parentComponent = { "bom-ref": "pkg:npm/@demo/deno-app@1.0.0" };
    const { pkgList, dependenciesList } = await parseDenoLock(V5_FIXTURE, {
      parentComponent,
    });
    // 12 jsr packages + 2 npm packages.
    assert.strictEqual(pkgList.length, 14);
    const byPurl = Object.fromEntries(pkgList.map((p) => [p.purl, p]));

    // jsr package -> pkg:npm/@jsr/<owner>__<name> (dep-scan-friendly). The
    // `@jsr` scope is the purl group/namespace and `<owner>__<name>` is the
    // npm-compat package name, so the purl is a valid two-segment npm purl.
    // The purl keeps the group's `@` URL-encoded (%40jsr); the bom-ref is the
    // decoded form (mirrors how bun/npm packages are keyed).
    const assertPurl = "pkg:npm/%40jsr/std__assert@1.0.19";
    const assertBomRef = "pkg:npm/@jsr/std__assert@1.0.19";
    const assertPkg = pkgList.find(
      (p) => p.group === "@jsr" && p.name === "std__assert",
    );
    assert.ok(assertPkg, "expected an @std/assert component");
    assert.strictEqual(assertPkg.purl, assertPurl);
    assert.strictEqual(assertPkg["bom-ref"], assertBomRef);
    // jsr integrity is raw sha256 hex; normalised to a sha256- prefixed value
    // while the hex payload is preserved verbatim (not base64-re-encoded).
    assert.strictEqual(
      assertPkg._integrity,
      "sha256-eaada96ee120cb980bc47e040f82814d786fe8162ecc53c91d8df60b8755991e",
    );
    // jsr components carry a deterministic canonical jsr.io website reference
    // (the npm-mirror tarball is only known after a registry lookup).
    assert.ok(
      assertPkg.externalReferences.some(
        (ref) =>
          ref.type === "website" &&
          ref.url === "https://jsr.io/@std/assert@1.0.19",
      ),
      "expected a jsr.io website external reference",
    );
    // Original jsr identity is preserved for traceability.
    const jsrKeyProp = assertPkg.properties.find(
      (p) => p.name === "cdx:deno:jsrKey",
    );
    assert.ok(jsrKeyProp, "expected a cdx:deno:jsrKey property");
    assert.strictEqual(jsrKeyProp.value, "@std/assert@1.0.19");

    // npm package -> pkg:npm/<name> with sha512 integrity + distribution ref.
    const chalkPurl = "pkg:npm/chalk@5.6.2";
    const chalkPkg = byPurl[chalkPurl];
    assert.ok(chalkPkg, "expected a chalk component");
    assert.ok(chalkPkg._integrity.startsWith("sha512-"));
    assert.ok(
      chalkPkg.externalReferences.some(
        (ref) =>
          ref.type === "distribution" &&
          ref.url === "https://registry.npmjs.org/chalk/-/chalk-5.6.2.tgz",
      ),
      "chalk should carry a registry tarball distribution reference",
    );

    // Dependency graph: @std/http depends on the other @std packages, and
    // @std/assert depends on @std/internal. The parent is wired to its direct
    // workspace dependencies.
    const httpEntry = dependenciesList.find(
      (d) => d.ref === "pkg:npm/@jsr/std__http@1.1.2",
    );
    assert.ok(httpEntry, "expected an @std/http dependency entry");
    assert.ok(
      httpEntry.dependsOn.length >= 9,
      `expected @std/http to depend on >=9 packages, got ${httpEntry.dependsOn.length}`,
    );
    const assertEntry = dependenciesList.find(
      (d) => d.ref === "pkg:npm/@jsr/std__assert@1.0.19",
    );
    assert.ok(assertEntry, "expected an @std/assert dependency entry");
    assert.ok(
      assertEntry.dependsOn.includes("pkg:npm/@jsr/std__internal@1.0.14"),
      "expected @std/assert -> @std/internal edge",
    );
    // Every component must appear in the dependency graph, including leaf jsr
    // packages that have no dependencies of their own (regression guard).
    const cliEntry = dependenciesList.find(
      (d) => d.ref === "pkg:npm/@jsr/std__cli@1.0.32",
    );
    assert.ok(cliEntry, "expected leaf @std/cli to appear in the graph");
    assert.strictEqual(cliEntry.dependsOn.length, 0);
    for (const p of pkgList) {
      assert.ok(
        dependenciesList.some((d) => d.ref === p["bom-ref"]),
        `component ${p["bom-ref"]} missing from the dependency graph`,
      );
    }
    const parentEntry = dependenciesList.find(
      (d) => d.ref === "pkg:npm/@demo/deno-app@1.0.0",
    );
    assert.ok(parentEntry, "expected a parent dependency entry");
    // assert, http, chalk, lodash are the 4 direct workspace deps.
    assert.strictEqual(parentEntry.dependsOn.length, 4);
  });

  await test("parses the v2 fixture (nested npm.packages) with integrity and edges", async () => {
    const parentComponent = { "bom-ref": "pkg:npm/demo@1.0.0" };
    const { pkgList, dependenciesList } = await parseDenoLock(V2_FIXTURE, {
      parentComponent,
    });
    // The stale fixture is a real cdxgen 9.x install with >100 packages.
    assert.ok(
      pkgList.length > 100,
      `expected many v2 packages, got ${pkgList.length}`,
    );
    const atomPkg = pkgList.find(
      (p) => p.group === "@appthreat" && p.name === "atom",
    );
    assert.ok(atomPkg, "expected @appthreat/atom in the v2 fixture");
    assert.strictEqual(atomPkg.version, "0.10.1");
    assert.ok(
      atomPkg._integrity.startsWith("sha512-"),
      "v2 npm integrity should be sha512- SRI",
    );
    // v2 nested packages carry explicit dependency maps -> many edges.
    const edgesWithDeps = dependenciesList.filter((d) => d.dependsOn.length);
    assert.ok(
      edgesWithDeps.length > 10,
      `expected many v2 edges with deps, got ${edgesWithDeps.length}`,
    );
    // Parent wired to the top-level specifier (@cyclonedx/cdxgen@9.0.1).
    const parentEntry = dependenciesList.find(
      (d) => d.ref === "pkg:npm/demo@1.0.0",
    );
    assert.ok(parentEntry, "expected a parent dependency entry for v2");
    assert.ok(
      parentEntry.dependsOn.includes("pkg:npm/@cyclonedx/cdxgen@9.0.1"),
      "expected parent -> @cyclonedx/cdxgen edge",
    );
  });

  await test("resolves jsr requirements missing from specifiers by name", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "cdxgen-deno-unpinned-"));
    try {
      const lockFile = join(tmp, "deno.lock");
      // Enough packages and unresolvable requirements that a walk over every
      // key per requirement would not finish in a reasonable time.
      const jsr = {
        "@demo/app@1.0.0": {
          dependencies: [
            "jsr:@demo/lib",
            "jsr:@demo/li",
            ...Array(50000).fill("jsr:@demo/missing"),
          ],
        },
        "@demo/lib@1.0.0": {},
        "@demo/lib@2.0.0": {},
      };
      for (let i = 0; i < 20000; i++) {
        jsr[`@demo/filler@${i}`] = {};
      }
      writeFileSync(
        lockFile,
        JSON.stringify({ version: "5", specifiers: {}, jsr }),
      );
      const { dependenciesList } = await parseDenoLock(lockFile);
      const appEntry = dependenciesList.find(
        (d) => d.ref === "pkg:npm/@jsr/demo__app@1.0.0",
      );
      assert.ok(appEntry, "expected an @demo/app dependency entry");
      // The first known version of the exact name, and nothing else.
      assert.deepStrictEqual(appEntry.dependsOn, [
        "pkg:npm/@jsr/demo__lib@1.0.0",
      ]);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("parseDenoLock peer-suffixed npm ids", async () => {
  const PARENT = "pkg:generic/demo@1.0.0";
  const parse = async (lockFile) => {
    const { pkgList, dependenciesList } = await parseDenoLock(lockFile, {
      parentComponent: { "bom-ref": PARENT },
    });
    const refs = new Set(pkgList.map((p) => p["bom-ref"]));
    const dependsOn = (ref) =>
      dependenciesList.find((d) => d.ref === ref)?.dependsOn;
    for (const dependency of dependenciesList) {
      for (const target of dependency.dependsOn) {
        assert.ok(refs.has(target), `dangling dependency ${target}`);
      }
    }
    assert.strictEqual(refs.size, pkgList.length, "duplicate components");
    return { pkgList, refs, dependsOn };
  };
  const parseLock = async (lock) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-deno-peers-"));
    try {
      writeFileSync(join(dir, "deno.lock"), JSON.stringify(lock));
      return await parse(join(dir, "deno.lock"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  await test("drops the peers from the version, purl, bom-ref and tarball URL", async () => {
    const lock = {
      version: "5",
      specifiers: {
        "npm:@testing-library/react@^14.2.1": "14.2.1_react@18.2.0",
        "npm:react@^18.2.0": "18.2.0",
      },
      npm: {
        "@testing-library/react@14.2.1_react@18.2.0": {
          integrity: "sha512-rtl",
          dependencies: ["react"],
        },
        "react@18.2.0": { integrity: "sha512-react" },
      },
      workspace: {
        dependencies: [
          "npm:@testing-library/react@^14.2.1",
          "npm:react@^18.2.0",
        ],
      },
    };
    const { pkgList, dependsOn } = await parseLock(lock);
    const rtl = pkgList.find((p) => p.name === "react" && p.group);
    assert.strictEqual(rtl.version, "14.2.1");
    assert.strictEqual(rtl.purl, "pkg:npm/%40testing-library/react@14.2.1");
    assert.strictEqual(rtl["bom-ref"], "pkg:npm/@testing-library/react@14.2.1");
    assert.strictEqual(rtl._integrity, "sha512-rtl");
    assert.strictEqual(
      rtl.externalReferences[0].url,
      "https://registry.npmjs.org/@testing-library/react/-/react-14.2.1.tgz",
    );
    assert.deepStrictEqual(dependsOn(rtl["bom-ref"]), ["pkg:npm/react@18.2.0"]);
    assert.deepStrictEqual(dependsOn(PARENT), [
      "pkg:npm/@testing-library/react@14.2.1",
      "pkg:npm/react@18.2.0",
    ]);
  });

  // Written by `deno install` 2.9.9 for ajv 8.6.0, ajv-formats, chokidar,
  // schema-utils and @isaacs/cliui.
  await test("merges peer variants and resolves aliases and optional dependencies", async () => {
    const { pkgList, dependsOn } = await parse(
      "./test/data/deno-peers/variants.deno.lock",
    );
    assert.deepStrictEqual(
      pkgList.filter((p) => p.version.includes("_")),
      [],
    );
    // 45 npm keys, two of which are variants of ajv-formats 2.1.1
    assert.strictEqual(pkgList.length, 44);
    assert.deepStrictEqual(dependsOn("pkg:npm/ajv-formats@2.1.1"), [
      "pkg:npm/ajv@8.20.0",
      "pkg:npm/ajv@8.6.0",
    ]);
    assert.ok(
      dependsOn("pkg:npm/schema-utils@4.2.0").includes(
        "pkg:npm/ajv-formats@2.1.1",
      ),
    );
    // "string-width-cjs@npm:string-width@4.2.3" is string-width 4.2.3
    const cliui = dependsOn("pkg:npm/@isaacs/cliui@8.0.2");
    assert.ok(cliui.includes("pkg:npm/string-width@4.2.3"));
    assert.ok(cliui.includes("pkg:npm/string-width@5.1.2"));
    assert.ok(
      dependsOn("pkg:npm/chokidar@3.6.0").includes("pkg:npm/fsevents@2.3.3"),
    );
    assert.deepStrictEqual(dependsOn(PARENT), [
      "pkg:npm/@isaacs/cliui@8.0.2",
      "pkg:npm/ajv-formats@2.1.1",
      "pkg:npm/ajv@8.6.0",
      "pkg:npm/chokidar@3.6.0",
      "pkg:npm/schema-utils@4.2.0",
    ]);
  });

  await test("reads scoped and nested peers", async () => {
    const { refs, dependsOn } = await parse(
      "./test/data/deno-peers/nested.deno.lock",
    );
    assert.ok(refs.has("pkg:npm/@emotion/styled@11.11.0"));
    assert.ok(refs.has("pkg:npm/lodash._reinterpolate@3.0.0"));
    assert.ok([...refs].every((ref) => ref.lastIndexOf("@") > 0));
    assert.deepStrictEqual(
      [...refs].filter((ref) => ref.slice(ref.lastIndexOf("@")).includes("_")),
      [],
    );
    assert.ok(
      dependsOn("pkg:npm/@emotion/styled@11.11.0").includes(
        "pkg:npm/@emotion/react@11.11.4",
      ),
    );
    assert.ok(
      dependsOn("pkg:npm/@testing-library/react@14.2.1").includes(
        "pkg:npm/react-dom@18.2.0",
      ),
    );
  });

  await test("keeps underscores in names, and prerelease and build versions", async () => {
    const { pkgList, dependsOn } = await parseLock({
      version: "5",
      specifiers: {
        "npm:@scope/a_b@1": "1.0.0-rc.1+build.5_lodash_x@2.0.0-beta.1",
        "npm:lodash_x@2.0.0-beta.1": "2.0.0-beta.1",
      },
      npm: {
        "@scope/a_b@1.0.0-rc.1+build.5_lodash_x@2.0.0-beta.1": {
          dependencies: ["lodash_x", "@scope/c_d"],
        },
        "lodash_x@2.0.0-beta.1": {},
        "@scope/c_d@3.0.0_@scope+a_b@1.0.0-rc.1+build.5__lodash_x@2.0.0-beta.1":
          { dependencies: ["@scope/a_b"] },
      },
    });
    assert.deepStrictEqual(
      pkgList.map((p) => [p.group, p.name, p.version]),
      [
        ["@scope", "a_b", "1.0.0-rc.1+build.5"],
        ["", "lodash_x", "2.0.0-beta.1"],
        ["@scope", "c_d", "3.0.0"],
      ],
    );
    assert.deepStrictEqual(dependsOn("pkg:npm/@scope/a_b@1.0.0-rc.1+build.5"), [
      "pkg:npm/@scope/c_d@3.0.0",
      "pkg:npm/lodash_x@2.0.0-beta.1",
    ]);
  });

  await test("reads the dependency maps of versions 2, 3 and 4", async () => {
    const id = "14.2.1_react@18.2.0";
    const npm = {
      [`@testing-library/react@${id}`]: {
        integrity: "sha512-rtl",
        dependencies: { react: "react@18.2.0" },
      },
      "react@18.2.0": { integrity: "sha512-react", dependencies: {} },
    };
    const locks = [
      {
        version: "2",
        npm: {
          specifiers: {
            "@testing-library/react@^14": `@testing-library/react@${id}`,
          },
          packages: npm,
        },
      },
      {
        version: "3",
        packages: {
          specifiers: {
            "npm:@testing-library/react@^14": `npm:@testing-library/react@${id}`,
          },
          npm,
        },
      },
      {
        version: "4",
        specifiers: { "npm:@testing-library/react@^14": id },
        npm: {
          [`@testing-library/react@${id}`]: {
            integrity: "sha512-rtl",
            dependencies: ["react"],
          },
          "react@18.2.0": { integrity: "sha512-react" },
        },
      },
    ];
    for (const lock of locks) {
      const { pkgList, dependsOn } = await parseLock(lock);
      const ref = "pkg:npm/@testing-library/react@14.2.1";
      assert.deepStrictEqual(
        pkgList.map((p) => p._integrity),
        ["sha512-rtl", "sha512-react"],
        lock.version,
      );
      assert.deepStrictEqual(dependsOn(ref), ["pkg:npm/react@18.2.0"]);
      assert.deepStrictEqual(dependsOn(PARENT), [ref], lock.version);
    }
  });

  await test("roots the workspace members and the npm dependencies of jsr packages", async () => {
    const { dependsOn } = await parseLock({
      version: "5",
      specifiers: {
        "jsr:@demo/lib@1": "1.0.0",
        "npm:left-pad@1": "1.3.0",
        "npm:react-dom@18": "18.2.0_react@18.2.0",
        "npm:zod@3": "3.23.0",
      },
      jsr: { "@demo/lib@1.0.0": { dependencies: ["npm:zod"] } },
      npm: {
        "left-pad@1.3.0": {},
        "react-dom@18.2.0_react@18.2.0": { dependencies: ["react"] },
        "react@18.2.0": {},
        "zod@3.23.0": {},
      },
      workspace: {
        dependencies: ["jsr:@demo/lib@1"],
        members: {
          web: { packageJson: { dependencies: ["npm:react-dom@18"] } },
        },
      },
    });
    assert.deepStrictEqual(dependsOn("pkg:npm/@jsr/demo__lib@1.0.0"), [
      "pkg:npm/zod@3.23.0",
    ]);
    // left-pad is named by no workspace entry and no package, so the project
    // imports it directly.
    assert.deepStrictEqual(dependsOn(PARENT), [
      "pkg:npm/@jsr/demo__lib@1.0.0",
      "pkg:npm/left-pad@1.3.0",
      "pkg:npm/react-dom@18.2.0",
    ]);
  });

  await test("finds a scoped package in node_modules/.deno", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-deno-store-"));
    try {
      writeFileSync(
        join(dir, "deno.lock"),
        JSON.stringify({
          version: "5",
          npm: { "@demo/lib@1.0.0_react@18.2.0": {} },
        }),
      );
      const installed = join(
        dir,
        "node_modules/.deno/@demo+lib@1.0.0/node_modules/@demo/lib",
      );
      mkdirSync(installed, { recursive: true });
      writeFileSync(
        join(installed, "package.json"),
        JSON.stringify({ version: "1.0.0", license: "MIT" }),
      );
      const { pkgList } = await parseDenoLock(join(dir, "deno.lock"), {
        projectRoot: dir,
      });
      assert.strictEqual(pkgList[0].license, "MIT");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("occurrence evidence for deno and jsr imports", async () => {
  await test("attaches occurrences to jsr and npm components from source imports", async () => {
    // The fixture's main.ts imports @std/assert, @std/http/file-server (jsr)
    // and chalk, lodash (npm).
    const { pkgList } = await parseDenoLock(V5_FIXTURE, {
      parentComponent: { "bom-ref": "pkg:npm/@demo/deno-app@1.0.0" },
    });
    const { allImports, allExports } = await findJSImportsExports(
      V5_PROJECT,
      false,
    );
    await addEvidenceForImports(pkgList, allImports, allExports, false);

    const byName = Object.fromEntries(pkgList.map((p) => [p.name, p]));

    // jsr imports: the source uses the original `@std/...` specifier even
    // though the component is published under the `@jsr` npm-compat scope.
    assert.deepStrictEqual(occurrenceLocations(byName["std__assert"]), [
      "main.ts",
    ]);
    assert.strictEqual(byName["std__assert"].scope, "required");
    // A jsr subpath import (@std/http/file-server) must still resolve to the
    // owning @std/http component.
    assert.deepStrictEqual(occurrenceLocations(byName["std__http"]), [
      "main.ts",
    ]);

    // npm imports continue to resolve as before.
    assert.deepStrictEqual(occurrenceLocations(byName["chalk"]), ["main.ts"]);
    assert.deepStrictEqual(occurrenceLocations(byName["lodash"]), ["main.ts"]);

    // Transitive-only jsr packages that are never imported in source get no
    // occurrence evidence.
    assert.strictEqual(occurrenceLocations(byName["std__internal"]).length, 0);
  });

  await test("records use sites of imported bindings, not just import lines", async () => {
    const { pkgList } = await parseDenoLock(V5_FIXTURE, {
      parentComponent: { "bom-ref": "pkg:npm/@demo/deno-app@1.0.0" },
    });
    const { allImports, allExports } = await findJSImportsExports(
      V5_PROJECT,
      false,
    );
    await addEvidenceForImports(pkgList, allImports, allExports, false);
    const byName = Object.fromEntries(pkgList.map((p) => [p.name, p]));

    // chalk is imported on line 3 and its `green` method is called on line 6:
    // both the import site and the call site are recorded as occurrences.
    assert.deepStrictEqual(occurrenceLines(byName["chalk"]).sort(), [
      "main.ts#3",
      "main.ts#6",
    ]);

    // The jsr `assert` binding is invoked directly (assert(true)) on line 9,
    // which is tracked as an additional use site alongside the import.
    assert.deepStrictEqual(occurrenceLines(byName["std__assert"]).sort(), [
      "main.ts#1",
      "main.ts#9",
    ]);

    // fileServer is only referenced (typeof), never called, so only the import
    // site is recorded.
    assert.deepStrictEqual(occurrenceLines(byName["std__http"]), ["main.ts#2"]);
  });
});

describe("offline metadata mining from node_modules", async () => {
  // Build a throwaway project with a v5 deno.lock and a node_modules tree
  // containing minimal package.json manifests for an npm and a jsr package.
  const setupProject = () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-deno-nm-"));
    writeFileSync(
      join(dir, "deno.lock"),
      JSON.stringify({
        version: "5",
        specifiers: {
          "jsr:@std/assert@1": "1.0.19",
          "npm:chalk@^5": "5.6.2",
          "npm:fuzzy@0.1.3": "0.1.3",
        },
        jsr: { "@std/assert@1.0.19": { integrity: "abcd" } },
        npm: {
          "chalk@5.6.2": { integrity: "sha512-deadbeef" },
          "fuzzy@0.1.3": { integrity: "sha512-feedface" },
        },
        workspace: {
          dependencies: [
            "jsr:@std/assert@1",
            "npm:chalk@^5",
            "npm:fuzzy@0.1.3",
          ],
        },
      }),
    );
    const writeManifest = (relDir, manifest) => {
      const pkgDir = join(dir, "node_modules", relDir);
      mkdirSync(pkgDir, { recursive: true });
      writeFileSync(join(pkgDir, "package.json"), JSON.stringify(manifest));
    };
    writeManifest("chalk", {
      name: "chalk",
      version: "5.6.2",
      license: "MIT",
      description: "Terminal string styling done right",
      repository: { url: "git+https://github.com/chalk/chalk.git" },
    });
    // Issue 4466: a manifest that still declares the legacy licenses array.
    writeManifest("fuzzy", {
      name: "fuzzy",
      version: "0.1.3",
      license: "",
      licenses: [{ type: "MIT" }, { type: "Apache-2.0" }],
    });
    // jsr packages materialise under their @jsr npm-compat name.
    writeManifest(join("@jsr", "std__assert"), {
      name: "@jsr/std__assert",
      version: "1.0.19",
      license: "MIT",
      description: "Common assertion functions",
    });
    return dir;
  };

  await test("enriches npm and jsr components from node_modules without network", async () => {
    const dir = setupProject();
    try {
      const { pkgList } = await parseDenoLock(join(dir, "deno.lock"), {
        projectRoot: dir,
      });
      const chalk = pkgList.find((p) => p.name === "chalk");
      // license/description are mined offline (raw string; normalised later in
      // the pipeline) and the repository becomes a vcs external reference.
      assert.strictEqual(chalk.license, "MIT");
      assert.strictEqual(
        chalk.description,
        "Terminal string styling done right",
      );
      assert.ok(
        chalk.externalReferences.some(
          (ref) =>
            ref.type === "vcs" &&
            ref.url === "git+https://github.com/chalk/chalk.git",
        ),
        "expected a vcs external reference mined from package.json",
      );

      // jsr packages resolve under their @jsr npm-compat directory.
      const stdAssert = pkgList.find((p) => p.name === "std__assert");
      assert.strictEqual(stdAssert.license, "MIT");
      assert.strictEqual(stdAssert.description, "Common assertion functions");

      // An empty modern field defers to the legacy array, whose two entries
      // npm documents as a choice between them.
      const fuzzy = pkgList.find((p) => p.name === "fuzzy");
      assert.strictEqual(fuzzy.license, "MIT OR Apache-2.0");
    } finally {
      rmSync(dir, { force: true, recursive: true });
    }
  });
});

describe("offline metadata mining for many locked versions", async () => {
  await test("uses an installed manifest only for the version it declares", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-deno-nm-"));
    try {
      const npm = {};
      for (let i = 0; i < 2000; i++) {
        npm[`a@1.0.${i}`] = { integrity: "sha512-deadbeef" };
      }
      writeFileSync(
        join(dir, "deno.lock"),
        JSON.stringify({ version: "5", specifiers: {}, npm }),
      );
      const pkgDir = join(dir, "node_modules", "a");
      mkdirSync(pkgDir, { recursive: true });
      writeFileSync(
        join(pkgDir, "package.json"),
        JSON.stringify({
          name: "a",
          version: "1.0.0",
          description: "installed copy",
          license: "MIT",
          dependencies: Object.fromEntries(
            Array.from({ length: 5000 }, (_, i) => [`dep${i}`, "^1.0.0"]),
          ),
        }),
      );
      const { pkgList } = await parseDenoLock(join(dir, "deno.lock"), {
        projectRoot: dir,
      });
      const described = pkgList.filter((p) => p.description);
      assert.deepStrictEqual(
        described.map((p) => p.version),
        ["1.0.0"],
      );
      assert.strictEqual(described[0].license, "MIT");
    } finally {
      rmSync(dir, { force: true, recursive: true });
    }
  });
});

describe("offline metadata mining stays inside node_modules", async () => {
  await test("ignores lock keys whose name leads out of the project", async () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-deno-nm-"));
    try {
      const dir = join(root, "project");
      mkdirSync(join(dir, "node_modules"), { recursive: true });
      mkdirSync(join(root, "outside"));
      writeFileSync(
        join(root, "outside", "package.json"),
        JSON.stringify({
          name: "outside",
          version: "1.0.0",
          description: "not part of the scanned tree",
          license: "Proprietary",
        }),
      );
      writeFileSync(
        join(dir, "deno.lock"),
        JSON.stringify({
          version: "5",
          specifiers: {},
          npm: { "../../outside@1.0.0": { integrity: "sha512-deadbeef" } },
        }),
      );
      const { pkgList } = await parseDenoLock(join(dir, "deno.lock"), {
        projectRoot: dir,
      });
      assert.strictEqual(pkgList.length, 1);
      assert.strictEqual(pkgList[0].description, undefined);
      assert.strictEqual(pkgList[0].license, undefined);
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });
});

describe("jsr metadata API", async () => {
  await test("fetches license, description and repository from api.jsr.io", async () => {
    // Mock the shared HTTP client so the test is hermetic (no network).
    const requestedUrls = [];
    const fakeAgent = {
      get: async (url) => {
        requestedUrls.push(url);
        if (url.endsWith("/versions/1.0.19")) {
          return { body: { license: "MIT" } };
        }
        return {
          body: {
            description: "Common assertion functions",
            githubRepository: { owner: "denoland", name: "std" },
          },
        };
      },
    };
    // The agent mock is in-process, so it cannot observe requests made by the
    // cdxrs subprocess. Disable the prefetch to keep this test on the JS loop;
    // the jsr prefetch path is covered by contrib/fetch-parity-test.js. The
    // loop's own requests go through the gated fallback, which is pointed at
    // the fake agent.
    const { getJsrMetadata } = await esmock("./denoutils.js", {
      "../core/activity.js": { cdxgenAgent: fakeAgent },
      "../inventory/fetchBatch.js": {
        prefetchEnabled: () => false,
        gatedGet: (url, options) => fakeAgent.get(url, options),
      },
    });
    const component = {
      name: "std__assert",
      group: "@jsr",
      version: "1.0.19",
      properties: [{ name: "cdx:deno:jsrKey", value: "@std/assert@1.0.19" }],
    };
    await getJsrMetadata([component]);

    assert.strictEqual(component.license, "MIT");
    assert.strictEqual(component.description, "Common assertion functions");
    assert.ok(
      component.externalReferences.some(
        (ref) =>
          ref.type === "vcs" && ref.url === "https://github.com/denoland/std",
      ),
      "expected a github vcs external reference from the jsr API",
    );
    // The original jsr scope/name/version drive the api.jsr.io paths.
    assert.ok(
      requestedUrls.includes(
        "https://api.jsr.io/scopes/std/packages/assert/versions/1.0.19",
      ),
    );
    assert.ok(
      requestedUrls.includes("https://api.jsr.io/scopes/std/packages/assert"),
    );

    // The key is lockfile text. One whose scope, name or version is not a
    // single path segment would address another path of the API host, so no
    // document is requested for it.
    requestedUrls.length = 0;
    const notJsrKeys = [
      "@a/../../../../secret/doc@1.0.0",
      "@std/assert@1.0.0/../../../../../secret",
      "@std/..@1.0.0",
      "@../assert@1.0.0",
      "@std/assert?x=1@1.0.0",
      "@std/assert%2F..@1.0.0",
      "@std/assert@1.0.0#frag",
    ].map((value) => ({
      name: "x",
      group: "@jsr",
      version: "1.0.0",
      properties: [{ name: "cdx:deno:jsrKey", value }],
    }));
    await getJsrMetadata(notJsrKeys);
    assert.deepStrictEqual(requestedUrls, []);
    assert.ok(notJsrKeys.every((c) => !c.license && !c.description));
    // A semver build suffix is still one segment.
    await getJsrMetadata([
      {
        name: "std__path",
        group: "@jsr",
        version: "1.0.0-rc.1+build.5",
        properties: [
          { name: "cdx:deno:jsrKey", value: "@std/path@1.0.0-rc.1+build.5" },
        ],
      },
    ]);
    assert.deepStrictEqual(requestedUrls.sort(), [
      "https://api.jsr.io/scopes/std/packages/path",
      "https://api.jsr.io/scopes/std/packages/path/versions/1.0.0-rc.1+build.5",
    ]);
  });
});

describe("offline metadata mining bounds the copied manifest values", async () => {
  await test("cuts the description and skips oversized licence and repository values", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-deno-nm-bounds-"));
    try {
      writeFileSync(
        join(dir, "deno.lock"),
        JSON.stringify({
          version: "5",
          specifiers: {},
          npm: {
            "a@1.0.0": { integrity: "sha512-deadbeef" },
            "b@1.0.0": { integrity: "sha512-deadbeef" },
          },
        }),
      );
      const write = (name, manifest) => {
        const pkgDir = join(dir, "node_modules", name);
        mkdirSync(pkgDir, { recursive: true });
        writeFileSync(
          join(pkgDir, "package.json"),
          JSON.stringify({ name, version: "1.0.0", ...manifest }),
        );
      };
      write("a", {
        description: "d".repeat(10000),
        license: "L".repeat(10000),
        repository: { url: `https://example.com/${"r".repeat(10000)}` },
      });
      write("b", {
        licenses: Array.from({ length: 20 }, (_, i) => ({
          type: `Custom-${i}`,
          url: "https://example.com/license",
        })),
        repository: "https://example.com/b.git",
      });
      const { pkgList } = await parseDenoLock(join(dir, "deno.lock"), {
        projectRoot: dir,
      });
      const a = pkgList.find((p) => p.name === "a");
      const b = pkgList.find((p) => p.name === "b");
      assert.strictEqual(a.description.length, 4096);
      assert.strictEqual(a.license, undefined);
      assert.ok(!(a.externalReferences || []).some((r) => r.type === "vcs"));
      assert.strictEqual(b.license.length, 8);
      assert.deepStrictEqual(
        b.externalReferences.filter((r) => r.type === "vcs"),
        [{ type: "vcs", url: "https://example.com/b.git" }],
      );
    } finally {
      rmSync(dir, { force: true, recursive: true });
    }
  });
});

test("a remote module keeps the sha256 that deno.lock states for its URL", async () => {
  const project = mkdtempSync(join(tmpdir(), "cdxgen-deno-remote-"));
  try {
    const lockFile = join(project, "deno.lock");
    const digest =
      "569744855bc8445f3a56087fd2aed56bdad39da971a8d92b138c9913aecc5fa2";
    writeFileSync(
      lockFile,
      JSON.stringify({
        version: "5",
        remote: { "https://deno.land/std@0.224.0/path/basename.ts": digest },
      }),
    );
    const { pkgList } = await parseDenoLock(lockFile);
    assert.strictEqual(pkgList[0]._integrity, `sha256-${digest}`);
  } finally {
    rmSync(project, { recursive: true, force: true });
  }
});
