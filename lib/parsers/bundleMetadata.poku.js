import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, assert, beforeEach, describe, it } from "poku";

import { bundleText, readBundleMetadata } from "./bundleMetadata.js";

const FIXTURES = "test/fixtures/bundler";
let dir;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "cdxgen-bundle-metadata-"));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function read(content) {
  const file = join(dir, "metadata.json");
  writeFileSync(
    file,
    typeof content === "string" ? content : JSON.stringify(content),
  );
  return readBundleMetadata(file);
}

const shipped = (model) =>
  [...model.modules.values()]
    .filter((module) => module.ships && module.path)
    .map((module) => module.path);
const externals = (model) =>
  [...model.externals.values()]
    .filter((external) => external.ships)
    .map((external) => external.request ?? null);
const gapCounts = (model) =>
  Object.fromEntries([...model.gaps].map(([kind, gap]) => [kind, gap.count]));
const statsModule = (name, more = {}) => ({
  type: "module",
  moduleType: "javascript/auto",
  identifier: `/b/${name}`,
  name: `./${name}`,
  nameForCondition: `/b/${name}`,
  chunks: [0],
  reasons: [],
  ...more,
});

describe("Webpack and Rspack stats", () => {
  for (const [file, bundler] of [
    ["npm/webpack-production.json", "webpack"],
    ["npm/webpack-development.json", "webpack"],
    ["npm/rspack-production.json", "rspack"],
  ]) {
    it(`reads ${file}`, () => {
      const [model, ...others] = readBundleMetadata(join(FIXTURES, file));
      assert.strictEqual(others.length, 0);
      assert.strictEqual(model.bundler, bundler);
      assert.ok(model.version);
      const paths = shipped(model);
      // merged into p-limit, so its own entry has no chunk
      assert.ok(paths.some((path) => path.includes("/yocto-queue/")));
      // imported and never used
      assert.ok(!paths.some((path) => path.includes("/date-fns/")));
      assert.deepStrictEqual(gapCounts(model), {});
      const fsevents = [...model.externals.values()].find(
        (external) => external.request === "fsevents",
      );
      assert.strictEqual(fsevents.optional, true);
    });
  }

  it("counts the modules that the stats hide", () => {
    const [model] = readBundleMetadata(
      join(FIXTURES, "npm/webpack-hidden-modules.json"),
    );
    assert.deepStrictEqual(gapCounts(model), { "hidden-modules": 28 });
  });

  it("reads what each type of external loads", () => {
    const external = (identifier, more) => ({
      type: "module",
      moduleType: "javascript/dynamic",
      identifier,
      name: identifier,
      chunks: [0],
      reasons: [],
      ...more,
    });
    const [model] = read({
      errorsCount: 0,
      modules: [
        statsModule("a.js"),
        external('external commonjs "other-name"'),
        external('external commonjs ["array","sub"]'),
        external('external umd {"root":"R","commonjs":"in-umd","amd":"x"}'),
        external('external module "data"|{"type":"json"}'),
        external('external commonjs "__proto__"'),
        external('external var "jQuery"'),
        external('external "Global"'),
        external('external commonjs "unused"', { chunks: [] }),
      ],
    });
    assert.deepStrictEqual(externals(model), [
      "other-name",
      "array",
      "in-umd",
      "data",
      "__proto__",
      null,
      null,
    ]);
  });

  it("does not follow imports that tree shaking removed", () => {
    const [model] = read({
      errorsCount: 0,
      modules: [
        statsModule("a.js"),
        statsModule("b.js", {
          reasons: [{ active: false, moduleIdentifier: "/b/a.js" }],
        }),
        statsModule("c.js", {
          reasons: [{ active: true, moduleIdentifier: "/b/a.js" }],
        }),
      ],
    });
    assert.deepStrictEqual([...model.imports.get("/b/a.js")], ["/b/c.js"]);
  });

  it("reads each configuration, but no helper compiler", () => {
    const build = (name, more = {}) => ({
      errorsCount: 0,
      modules: [statsModule(name)],
      ...more,
    });
    const configurations = read({ children: [build("a.js"), build("b.js")] });
    assert.deepStrictEqual(configurations.map(shipped), [
      ["/b/a.js"],
      ["/b/b.js"],
    ]);
    const single = read(build("a.js", { children: [build("template.js")] }));
    assert.deepStrictEqual(single.map(shipped), [["/b/a.js"]]);
  });

  it("reports builds that failed or list no modules", () => {
    assert.deepStrictEqual(
      gapCounts(read({ errorsCount: 2, modules: [statsModule("a.js")] })[0]),
      { "failed-build": 2 },
    );
    // the default of Rspack, and the minimal stats of Webpack
    assert.deepStrictEqual(gapCounts(read({ rspackVersion: "2.3.7" })[0]), {
      "no-modules": 1,
    });
    assert.deepStrictEqual(gapCounts(read({ filteredModules: 14 })[0]), {
      "no-modules": 1,
    });
  });

  it("reports Module Federation and missing reasons", () => {
    const [model] = read({
      errorsCount: 0,
      modules: [
        statsModule("a.js", { reasons: undefined }),
        statsModule("remote", {
          moduleType: "remote-module",
          reasons: undefined,
        }),
      ],
    });
    assert.deepStrictEqual(gapCounts(model), {
      "unsupported-module": 1,
      "no-imports": 1,
    });
  });

  it("refuses modules nested too deeply", () => {
    let module = statsModule("deep.js");
    for (let i = 0; i < 20; i++) {
      module = statsModule(`${i}.js`, { modules: [module] });
    }
    assert.throws(
      () => read({ errorsCount: 0, modules: [module] }),
      RangeError,
    );
  });
});

describe("esbuild metafiles", () => {
  it("reads esbuild.json", () => {
    const [model] = readBundleMetadata(join(FIXTURES, "npm/esbuild.json"));
    assert.strictEqual(model.bundler, "esbuild");
    const paths = shipped(model);
    assert.ok(paths.includes("node_modules/yocto-queue/index.js"));
    assert.ok(!paths.some((path) => path.includes("date-fns")));
    assert.ok(externals(model).includes("semver/functions/valid.js"));
    assert.deepStrictEqual(gapCounts(model), {});
  });

  it("leaves out what ships no bytes, removed externals and stylesheets", () => {
    const [model] = read({
      inputs: {
        "a.js": {
          imports: [
            { path: "empty.js" },
            { path: "kept", external: true, kind: "require-call" },
            { path: "types-only", external: true, kind: "import-statement" },
            { path: "font", external: true, kind: "url-token" },
            { path: "(disabled):node_modules/x/index.js" },
            { path: "<runtime>" },
          ],
        },
        "empty.js": { imports: [] },
        ["__proto__"]: { imports: [] },
      },
      outputs: {
        "out.js": {
          imports: [
            { path: "kept", external: true },
            { path: "font", external: true },
          ],
          inputs: {
            "a.js": { bytesInOutput: 10 },
            "empty.js": { bytesInOutput: 0 },
            "(disabled):node_modules/x/index.js": { bytesInOutput: 5 },
            "<runtime>": { bytesInOutput: 5 },
          },
        },
      },
    });
    assert.deepStrictEqual(shipped(model), ["a.js"]);
    assert.deepStrictEqual(externals(model), ["kept"]);
    assert.strictEqual({}.imports, undefined);
  });

  it("reports the metafile of Bun, whose outputs name no externals", () => {
    const [model] = read({
      inputs: { "a.js": { imports: [{ path: "is-number", external: true }] } },
      outputs: {
        "out.js": { imports: [], inputs: { "a.js": { bytesInOutput: 1 } } },
      },
    });
    assert.deepStrictEqual(externals(model), ["is-number"]);
    assert.deepStrictEqual(gapCounts(model), { "externals-unconfirmed": 1 });
  });
});

describe("other files", () => {
  it("are not bundler metadata", () => {
    for (const content of [
      "not json",
      [],
      {},
      { modules: ["a"] },
      { modules: [{ name: "terraform" }], version: 4 },
      { inputs: ["x"], outputs: ["y"] },
      { inputs: {}, outputs: { url: { value: "terraform output" } } },
      { errorsCount: 1 },
    ]) {
      assert.strictEqual(read(content), undefined, JSON.stringify(content));
    }
  });

  it("cannot put control characters in a message", () => {
    assert.strictEqual(bundleText("a\u001b[31mb\nc"), "a [31mb c");
    assert.strictEqual(bundleText("x".repeat(500)).length, 200);
  });
});
