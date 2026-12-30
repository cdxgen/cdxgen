import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, assert, beforeEach, describe, it } from "poku";

import {
  chooseSourceLock,
  findModuleOwner,
  loadBundleLockfile,
  resolveBundle,
} from "./bundlePackages.js";

// npm and pnpm pass their registry on to the scripts they run, and it would
// end up in the purl of the git and file: packages below
for (const name of Object.keys(process.env)) {
  if (/^npm_config_(@.+:)?registry$/i.test(name)) {
    delete process.env[name];
  }
}

const FIXTURES = "test/fixtures/bundler";
const load = (name) =>
  loadBundleLockfile(join(FIXTURES, name), join(FIXTURES, name, ".."));
const ownerOf = (path, lock) => {
  const owner = findModuleOwner(path, lock);
  return owner.pkg?.["bom-ref"] ?? owner.gap ?? "project";
};

/** A model that ships the given modules and loads the given externals. */
function bundle(paths, { externals = {}, bundler = "webpack" } = {}) {
  const files = () => new Set(["out.js"]);
  return {
    bundler,
    modules: new Map(
      paths.map((path) => [path, { path, ships: true, files: files() }]),
    ),
    externals: new Map(
      Object.entries(externals).map(([request, optional]) => [
        `external ${request}`,
        { request, label: request, optional, ships: true, files: files() },
      ]),
    ),
    imports: new Map(),
    gaps: new Map(),
  };
}

await describe("findModuleOwner", async () => {
  await it("maps folders of an npm lockfile", async () => {
    const lock = await load("npm/source/package-lock.json");
    for (const [path, expected] of [
      ["node_modules/is-odd/index.js", "pkg:npm/is-odd@3.0.1"],
      [
        "node_modules/is-even/node_modules/is-odd/index.js",
        "pkg:npm/is-odd@0.1.2",
      ],
      ["node_modules/odd-alias/index.js", "pkg:npm/is-odd@2.0.0"],
      [
        "node_modules/@sindresorhus/is/distribution/index.js",
        "pkg:npm/@sindresorhus/is@7.0.1",
      ],
      ["packages/lib/src/index.js", "pkg:npm/@rich/lib@1.0.0"],
      ["src/a.js", "project"],
      ["node_modules/not-locked/index.js", "unmapped"],
      ["node_modules/ms/node_modules/is-odd/index.js", "unmapped"],
      ["../elsewhere/index.js", "outside-root"],
      ["/app/src/index.js", "outside-root"],
      ["C:/app/src/index.js", "outside-root"],
      ["node_modules/__proto__/index.js", "unmapped"],
    ]) {
      assert.strictEqual(ownerOf(path, lock), expected, path);
    }
  });

  await it("maps the virtual store of a pnpm lockfile", async () => {
    const lock = await load("pnpm/source/pnpm-lock.yaml");
    const store = "node_modules/.pnpm";
    for (const [path, expected] of [
      [
        `${store}/is-odd@0.1.2/node_modules/is-odd/index.js`,
        "pkg:npm/is-odd@0.1.2",
      ],
      [
        `${store}/@sindresorhus+is@7.0.1/node_modules/@sindresorhus/is/index.js`,
        "pkg:npm/@sindresorhus/is@7.0.1",
      ],
      ["packages/lib/src/index.js", "pkg:npm/@rich/lib@1.0.0"],
      ["src/a.js", "project"],
      // the hoisted linker writes no version, and only one is locked
      ["node_modules/ms/index.js", "pkg:npm/ms@2.1.3"],
      ["node_modules/is-odd/index.js", "unmapped"],
      [`${store}/is-odd@9.9.9/node_modules/is-odd/index.js`, "unmapped"],
      [`${store}/is-odd@0.1.2/node_modules/ms/index.js`, "unmapped"],
    ]) {
      assert.strictEqual(ownerOf(path, lock), expected, path);
    }
  });
});

await describe("pnpm lockfiles", async () => {
  let dir;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "cdxgen-bundle-packages-"));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });
  const loadText = async (text) => {
    writeFileSync(join(dir, "pnpm-lock.yaml"), text);
    return await loadBundleLockfile(join(dir, "pnpm-lock.yaml"), dir);
  };

  await it("maps peers, shortened folder names and direct dependencies", async () => {
    const long = `@scope/${"long-name-".repeat(12)}x`;
    const lock = await loadText(`lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      use-store:
        specifier: 1.4.0
        version: 1.4.0(react@18.3.1)
      odd:
        specifier: npm:is-odd@2.0.0
        version: is-odd@2.0.0
packages:
  'use-store@1.4.0':
    resolution: {integrity: sha512-aaaa}
  'react@18.3.1':
    resolution: {integrity: sha512-bbbb}
  'is-odd@2.0.0':
    resolution: {integrity: sha512-cccc}
  '${long}@1.0.0':
    resolution: {integrity: sha512-dddd}
snapshots:
  'use-store@1.4.0(react@18.3.1)':
    dependencies:
      react: 18.3.1
  'react@18.3.1': {}
  'is-odd@2.0.0': {}
  '${long}@1.0.0': {}
`);
    const hashed = [...lock.byStoreDir].find(
      ([folder, pkg]) =>
        pkg["bom-ref"].includes("long-name") && folder.length === 120,
    );
    for (const [path, expected] of [
      [
        "node_modules/.pnpm/use-store@1.4.0_react@18.3.1/node_modules/use-store/i.js",
        "pkg:npm/use-store@1.4.0",
      ],
      [
        `node_modules/.pnpm/${hashed[0]}/node_modules/${long}/i.js`,
        `pkg:npm/${long}@1.0.0`,
      ],
    ]) {
      assert.strictEqual(ownerOf(path, lock), expected, path);
    }
    assert.deepStrictEqual(
      [...lock.direct].map(([name, pkg]) => [name, pkg["bom-ref"]]).sort(),
      [
        ["odd", "pkg:npm/is-odd@2.0.0"],
        ["use-store", "pkg:npm/use-store@1.4.0"],
      ],
    );
  });

  await it("reads the older formats", async () => {
    for (const text of [
      `lockfileVersion: 5.4
specifiers: {is-odd: 3.0.1}
dependencies: {is-odd: 3.0.1_x@1.0.0}
packages:
  /is-odd/3.0.1_x@1.0.0:
    resolution: {integrity: sha512-aaaa}
  /x/1.0.0:
    resolution: {integrity: sha512-bbbb}
`,
      `lockfileVersion: '6.0'
dependencies:
  is-odd:
    specifier: 3.0.1
    version: 3.0.1(x@1.0.0)
packages:
  /is-odd@3.0.1(x@1.0.0):
    resolution: {integrity: sha512-aaaa}
  /x@1.0.0:
    resolution: {integrity: sha512-bbbb}
`,
    ]) {
      const lock = await loadText(text);
      assert.strictEqual(
        ownerOf(
          "node_modules/.pnpm/is-odd@3.0.1_x@1.0.0/node_modules/is-odd/i.js",
          lock,
        ),
        "pkg:npm/is-odd@3.0.1",
      );
      assert.strictEqual(
        lock.direct.get("is-odd")?.["bom-ref"],
        "pkg:npm/is-odd@3.0.1",
      );
    }
  });

  await it("reads format 13 as it reads format 9", async () => {
    const packages = [
      "node_modules/.pnpm/use-sync-external-store@1.2.2_react@18.3.1/node_modules/use-sync-external-store/i.js",
      "node_modules/.pnpm/is-odd@3.0.1_patch_hash=x/node_modules/is-odd/i.js",
      "packages/member/index.js",
    ];
    const [v9, v13] = await Promise.all(
      ["v9", "v13"].map(async (format) => {
        const root = join("test", "data", "pnpm-lock-v13", format);
        const lock = await loadBundleLockfile(
          join(root, "pnpm-lock.yaml"),
          root,
        );
        return {
          direct: Object.fromEntries(
            [...lock.direct].map(([name, pkg]) => [name, pkg["bom-ref"]]),
          ),
          owners: packages.map((path) => ownerOf(path, lock)),
        };
      }),
    );
    assert.strictEqual(v9.owners[0], "pkg:npm/use-sync-external-store@1.2.2");
    assert.strictEqual(v9.direct.a, "pkg:npm/a?vcs_url=file:deps/a");
    assert.strictEqual(v9.direct.dom, "pkg:npm/@types/react-dom@18.3.5");
    assert.strictEqual(v9.direct.ms, "pkg:npm/ms@2.1.3");
    assert.deepStrictEqual(v13, v9);
  });

  await it("finds a file: package that is installed under another name", async () => {
    const lock = await loadText(`lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      other:
        specifier: npm:b@file:deps/b
        version: b@file:deps/b
packages:
  b@file:deps/b:
    resolution: {directory: deps/b, type: directory}
snapshots:
  b@file:deps/b: {}
`);
    assert.strictEqual(
      lock.direct.get("other")?.["bom-ref"],
      "pkg:npm/b?vcs_url=file:deps/b",
    );
  });
});

await describe("chooseSourceLock", async () => {
  const choose = (model, locks) =>
    chooseSourceLock(model, locks, `${FIXTURES}/npm`, FIXTURES);

  await it("finds the lockfile and root of a build made elsewhere", async () => {
    const locks = [
      await load("npm/deploy/package-lock.json"),
      await load("npm/source/package-lock.json"),
      await load("pnpm/source/pnpm-lock.yaml"),
    ];
    for (const root of ["/app/web", "C:\\build\\app"]) {
      const separator = root.startsWith("/") ? "/" : "\\";
      const model = bundle(
        [
          "node_modules/is-odd/index.js",
          "node_modules/is-even/node_modules/is-odd/index.js",
          "src/a.js",
        ].map((path) => `${root}/${path}`.replaceAll("/", separator)),
      );
      const source = choose(model, locks);
      assert.strictEqual(source.lock, locks[1]);
      assert.strictEqual(source.matched, 2);
      const used = new Map();
      resolveBundle(model, source, undefined, used);
      assert.deepStrictEqual([...used.keys()].sort(), [
        "pkg:npm/is-odd@0.1.2",
        "pkg:npm/is-odd@3.0.1",
      ]);
      assert.strictEqual(model.gaps.size, 0);
    }
  });

  await it("finds the workspace folder that relative paths start from", async () => {
    const locks = [await load("npm/source/package-lock.json")];
    const model = bundle(
      ["src/index.js", "../../node_modules/kind-of/index.js"],
      { bundler: "esbuild" },
    );
    const source = choose(model, locks);
    const used = new Map();
    resolveBundle(model, source, undefined, used);
    assert.strictEqual(source.ambiguous, false);
    assert.deepStrictEqual([...used.keys()].sort(), [
      "pkg:npm/@rich/lib@1.0.0",
      "pkg:npm/kind-of@3.2.2",
    ]);
  });

  await it("says when two folders fit and give other versions", async () => {
    const locks = [await load("npm/source/package-lock.json")];
    assert.ok(locks[0].byLocation.has("packages/lib/node_modules/kind-of"));
    const model = bundle(["src/index.js", "node_modules/kind-of/index.js"], {
      bundler: "esbuild",
    });
    assert.strictEqual(choose(model, locks).ambiguous, true);
  });
});

await describe("resolveBundle", async () => {
  await it("resolves externals from the top of the deployment lockfile", async () => {
    const lock = await load("npm/source/package-lock.json");
    const deploy = await load("npm/deploy/package-lock.json");
    const model = bundle(["src/a.js"], {
      externals: {
        "semver/functions/valid.js": false,
        fsevents: true,
        "node:fs": false,
        "fs/promises": false,
        "./local.js": false,
        "https://cdn.example/x.js": false,
        missing: false,
        "maybe-missing": true,
      },
    });
    const used = new Map();
    const { unresolved } = resolveBundle(
      model,
      { lock, map: (path) => path },
      deploy,
      used,
    );
    assert.deepStrictEqual(
      [...used].map(([ref, entry]) => [ref, entry.required]).sort(),
      [
        ["pkg:npm/fsevents@2.3.3", false],
        ["pkg:npm/semver@7.6.3", true],
      ],
    );
    assert.deepStrictEqual([...unresolved], ["missing"]);
    assert.deepStrictEqual([...model.gaps.keys()], ["unresolved-external"]);
  });

  await it("does not take a copy nested below another package", async () => {
    const lock = await load("npm/source/package-lock.json");
    assert.ok(lock.byLocation.has("node_modules/is-even/node_modules/is-odd"));
    assert.strictEqual(
      lock.direct.get("is-odd")["bom-ref"],
      "pkg:npm/is-odd@3.0.1",
    );
    assert.ok(
      ![...lock.direct.keys()].some((name) => name.includes("node_modules")),
    );
  });

  await it("passes imports through modules that do not ship", async () => {
    const lock = await load("npm/source/package-lock.json");
    const model = bundle([
      "src/a.js",
      "node_modules/is-odd/index.js",
      "node_modules/ms/index.js",
    ]);
    model.modules.set("barrel", {
      path: "node_modules/debug/i.js",
      ships: false,
      files: new Set(),
    });
    model.imports.set("src/a.js", new Set(["barrel", "src/a.js"]));
    model.imports.set(
      "barrel",
      new Set(["node_modules/ms/index.js", "barrel"]),
    );
    const used = new Map();
    const { rootDependsOn } = resolveBundle(
      model,
      { lock, map: (path) => path },
      undefined,
      used,
    );
    assert.deepStrictEqual([...rootDependsOn], ["pkg:npm/ms@2.1.3"]);
    assert.ok(!used.has("pkg:npm/debug@4.3.7"));
  });
});
