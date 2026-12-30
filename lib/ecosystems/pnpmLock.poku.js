import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";

import { afterEach, assert, beforeEach, describe, it } from "poku";
import sinon from "sinon";

import { getNotes } from "../core/notes.js";
import { resetRunState } from "../core/runState.js";
import { parseAllDocuments } from "../core/yaml.js";
import { parsePkgJson, parsePnpmLock } from "./parsers-js.js";
import {
  indexPnpmPatches,
  isKnownPnpmLockVersion,
  normalizePnpmLock,
  splitPnpmName,
  stripPnpmPeerGroups,
  toPnpmLockV9,
} from "./pnpmLock.js";

// One project, whose lockfile pnpm 12 wrote in both formats
const FIXTURE = resolve("test", "data", "pnpm-lock-v13");
const ROOT = { name: "root", version: "1.0.0", purl: "pkg:npm/root@1.0.0" };

/** Parse a lockfile without the npm configuration of this machine. */
const parseLock = (file, parent = ROOT, workspacePackages = []) =>
  parsePnpmLock(
    file,
    parent,
    workspacePackages,
    {},
    {},
    {},
    resolve(file, ".."),
    {},
  );

const edgesOf = (parsed, ref) =>
  parsed.dependenciesList.find((entry) => entry.ref === ref)?.dependsOn;

const propertiesOf = (parsed, ref) =>
  Object.fromEntries(
    (
      parsed.pkgList.find((pkg) => pkg["bom-ref"] === ref)?.properties || []
    ).map(({ name, value }) => [name, value]),
  );

/** Refs in the dependency list that no component has. */
function danglingRefs(parsed, rootRef = "pkg:npm/root@1.0.0") {
  const refs = new Set([
    rootRef,
    ...parsed.pkgList.map((pkg) => pkg["bom-ref"]),
    ...parsed.parentSubComponents.map((member) => member["bom-ref"]),
  ]);
  return parsed.dependenciesList
    .flatMap(({ ref, dependsOn }) => [ref, ...dependsOn])
    .filter((ref) => !refs.has(ref));
}

await describe("the shapes of a pnpm lockfile", async () => {
  const read = (format) =>
    parseAllDocuments(
      readFileSync(join(FIXTURE, format, "pnpm-lock.yaml"), "utf8"),
    )
      .at(-1)
      .toJS();

  await it("gives a v13 lockfile the importers and packages of v9", () => {
    const v9 = normalizePnpmLock(read("v9"));
    const v13 = normalizePnpmLock(read("v13"));
    // v13 names the peers on the package and not on each use of it
    const withoutPeers = (importers) =>
      Object.entries(importers).map(([path, importer]) => [
        path,
        ["dependencies", "devDependencies", "optionalDependencies"].map(
          (field) =>
            Object.entries(importer[field] || {}).map(
              ([name, { specifier, version }]) => [
                name,
                specifier,
                stripPnpmPeerGroups(version),
              ],
            ),
        ),
      ]);
    assert.deepStrictEqual(
      withoutPeers(v13.importers),
      withoutPeers(v9.importers),
    );
    assert.deepStrictEqual(
      Object.keys(v13.packages).sort(),
      Object.keys(v9.packages).sort(),
    );
    for (const [key, entry] of Object.entries(v9.packages)) {
      assert.strictEqual(
        v13.packages[key].resolution?.integrity,
        entry.resolution?.integrity,
        key,
      );
    }
    assert.deepStrictEqual(v13.patchedDependencies, v9.patchedDependencies);
    assert.strictEqual(
      Object.keys(v13.snapshots).length,
      Object.keys(v9.snapshots).length,
    );
  });

  await it("keeps a document that has the v9 shape under version 13", () => {
    // pnpm writes node_modules/.pnpm/lock.yaml so
    const lock = { lockfileVersion: "13.0", importers: { ".": {} } };
    assert.strictEqual(toPnpmLockV9(lock), lock);
    const v9 = read("v9");
    assert.strictEqual(toPnpmLockV9(v9), v9);
  });

  await it("tells which peers of a v13 package are its own", () => {
    const { snapshots } = toPnpmLockV9({
      lockfileVersion: "13.0",
      packages: {
        "a@1.0.0": {
          peerDependencies: {
            own: { specifier: "*", version: "1.0.0" },
            maybe: { specifier: "*", optional: true, version: "x@2.0.0" },
            absent: { specifier: "*", optional: true },
            plain: "*",
          },
          dependencies: { b: { specifier: "file:../b", version: "file:b" } },
          snapshots: [
            { peerDependencies: { deep: { version: "3.0.0", below: true } } },
            { optional: true, dependencies: { c: "4.0.0" } },
          ],
        },
      },
    });
    assert.deepStrictEqual(snapshots, {
      "a@1.0.0(deep@3.0.0)(x@2.0.0)(own@1.0.0)": {
        dependencies: { b: "file:b", own: "1.0.0" },
        optionalDependencies: { maybe: "x@2.0.0" },
      },
      "a@1.0.0(x@2.0.0)(own@1.0.0)": {
        dependencies: { b: "file:b", c: "4.0.0", own: "1.0.0" },
        optionalDependencies: { maybe: "x@2.0.0" },
        optional: true,
      },
    });
  });

  await it("derives the version a v13 specifier stands for", () => {
    const { importers } = toPnpmLockV9({
      lockfileVersion: "13.0",
      settings: {
        catalogs: {
          default: {
            exact: "1.0.0",
            range: { specifier: "^2.0.0", version: "2.3.4" },
            renamed: { specifier: "npm:@s/real@^3.0.0", version: "3.4.5" },
          },
        },
      },
      projects: {
        "apps/app": {
          dependencies: {
            exact: "catalog:",
            range: "catalog:default",
            renamed: "catalog:",
            gone: "catalog:other",
            alias: "npm:@s/real@3.4.5",
            lib: "workspace:*",
            other: "workspace:lib@^1.0.0",
            copy: "workspace:*",
            "copy-alias": "workspace:copy@*",
            twice: "workspace:*",
            node: { specifier: "tool:^24.0.0", version: "tool:24.0.0" },
          },
        },
        "libs/lib": { name: "lib" },
        "libs/copy": { name: "copy" },
        "libs/one": { name: "twice" },
        "libs/two": { name: "twice" },
      },
      packages: { "copy@file:libs/copy": {}, "node@tool:24.0.0": {} },
    });
    const versions = Object.fromEntries(
      Object.entries(importers["apps/app"].dependencies).map(
        ([name, { version }]) => [name, version],
      ),
    );
    assert.deepStrictEqual(versions, {
      exact: "1.0.0",
      range: "2.3.4",
      renamed: "@s/real@3.4.5",
      alias: "@s/real@3.4.5",
      lib: "link:../../libs/lib",
      other: "link:../../libs/lib",
      copy: "file:libs/copy",
      "copy-alias": "copy@file:libs/copy",
      node: "runtime:24.0.0",
    });
  });

  await it("cuts peers and splits names in keys that hold paths", () => {
    for (const [key, expected] of [
      ["a@1.0.0", "a@1.0.0"],
      ["a@1.0.0(b@2.0.0(c@3.0.0))(patch_hash=ab)", "a@1.0.0"],
      ["a@file:my(app)/", "a@file:my(app)/"],
      ["a@file:my(app)/(b@1.0.0)", "a@file:my(app)/"],
      ["a@file:x(1)y", "a@file:x(1)y"],
      ["unbalanced)", "unbalanced)"],
      ["(a)", "(a)"],
      ["", ""],
    ]) {
      assert.strictEqual(stripPnpmPeerGroups(key), expected);
    }
    assert.deepStrictEqual(splitPnpmName("@s/a@file:d/@t/b@1"), [
      "@s/a",
      "file:d/@t/b@1",
    ]);
    assert.deepStrictEqual(splitPnpmName("@s/a"), ["@s/a"]);
  });

  await it("knows the lockfile versions up to 9 and version 13", () => {
    for (const version of [5.1, 6, 9, 13, 13.1, Number.NaN]) {
      assert.ok(isKnownPnpmLockVersion(version), String(version));
    }
    for (const version of [10, 12, 14]) {
      assert.ok(!isKnownPnpmLockVersion(version), String(version));
    }
  });

  await it("finds a patch by version, by range and by name alone", () => {
    const findPatch = indexPnpmPatches({
      "a@1.0.0": "exact",
      "a@^1.0.0": "range",
      a: { hash: "any", path: "patches/a.patch" },
      broken: null,
    });
    assert.strictEqual(findPatch("a", "1.0.0").hash, "exact");
    assert.strictEqual(findPatch("a", "1.2.0").hash, "range");
    assert.deepStrictEqual(findPatch("a", "2.0.0"), {
      key: "a",
      hash: "any",
      path: "patches/a.patch",
    });
    assert.strictEqual(findPatch("broken", "1.0.0"), undefined);
    assert.strictEqual(indexPnpmPatches(undefined)("a", "1.0.0"), undefined);
  });
});

await describe("parsePnpmLock() with a workspace of every kind of dependency", async () => {
  const parseFixture = async (format, cwd = undefined) => {
    const dir = join(FIXTURE, format);
    const [root] = await parsePkgJson(join(dir, "package.json"), true, true);
    const before = process.cwd();
    try {
      process.chdir(cwd ? resolve(cwd) : before);
      return await parseLock(join(dir, "pnpm-lock.yaml"), root);
    } finally {
      process.chdir(before);
    }
  };

  for (const format of ["v9", "v13"]) {
    const parsed = await parseFixture(format);
    const root = "pkg:npm/v13-root@1.0.0";

    await it(`${format}: every edge leads to a component`, () => {
      assert.deepStrictEqual(danglingRefs(parsed, root), []);
      assert.strictEqual(parsed.pkgList.length, 27);
    });

    await it(`${format}: a file: dependency may have no version`, () => {
      assert.deepStrictEqual(edgesOf(parsed, "pkg:npm/a?vcs_url=file:deps/a"), [
        "pkg:npm/@org/noversion",
        "pkg:npm/@scope/c?vcs_url=file:deps/@scope/c(1)/",
        "pkg:npm/@scope/linked@9.0.0?vcs_url=link:deps/linked",
        "pkg:npm/b?vcs_url=file:deps/b",
        "pkg:npm/member@2.0.0",
      ]);
    });

    await it(`${format}: the root depends on what its aliases stand for`, () => {
      assert.deepStrictEqual(edgesOf(parsed, root), [
        "pkg:npm/@org/noversion",
        "pkg:npm/@types/react-dom@18.3.5",
        "pkg:npm/@types/react@18.3.12",
        "pkg:npm/a?vcs_url=file:deps/a",
        "pkg:npm/injected@1.2.3",
        "pkg:npm/is-number@6.0.0",
        "pkg:npm/is-number@7.0.0?vcs_url=https://codeload.github.com/jonschlinkert/is-number/tar.gz/98e8ff1da1a89f93d1397a24d7413ed15421c139",
        "pkg:npm/is-odd@3.0.1",
        "pkg:npm/kind-of@6.0.3",
        "pkg:npm/member@2.0.0",
        "pkg:npm/ms@2.1.3",
        "pkg:npm/opt?vcs_url=file:deps/opt",
        "pkg:npm/react@18.3.1",
        "pkg:npm/use-sync-external-store@1.2.2",
      ]);
      assert.strictEqual(
        propertiesOf(parsed, "pkg:npm/@types/react-dom@18.3.5")[
          "cdx:pnpm:alias"
        ],
        "dom",
      );
      assert.strictEqual(
        propertiesOf(parsed, "pkg:npm/@scope/c?vcs_url=file:deps/@scope/c(1)/")[
          "cdx:pnpm:alias"
        ],
        "renamed",
      );
    });

    await it(`${format}: both sets of peers give edges`, () => {
      assert.deepStrictEqual(
        edgesOf(parsed, "pkg:npm/use-sync-external-store@1.2.2"),
        ["pkg:npm/react@17.0.2", "pkg:npm/react@18.3.1"],
      );
      assert.deepStrictEqual(
        edgesOf(parsed, "pkg:npm/@types/react-dom@18.3.5"),
        ["pkg:npm/@types/react@18.3.12"],
      );
    });

    await it(`${format}: a member is one component, injected, aliased or without a version`, () => {
      assert.deepStrictEqual(
        parsed.parentSubComponents.map((member) => member["bom-ref"]),
        [
          "pkg:npm/injected@1.2.3",
          "pkg:npm/member@2.0.0",
          "pkg:npm/@org/noversion",
        ],
      );
      assert.ok(!parsed.pkgList.some((pkg) => pkg.name === "injected"));
      assert.deepStrictEqual(edgesOf(parsed, "pkg:npm/injected@1.2.3"), [
        "pkg:npm/is-odd@0.1.2",
        "pkg:npm/react@18.3.1",
      ]);
      assert.deepStrictEqual(edgesOf(parsed, "pkg:npm/@org/noversion"), [
        "pkg:npm/member@2.0.0",
        "pkg:npm/ms@2.1.3",
      ]);
    });

    await it(`${format}: catalogs, patches and optional marks reach the component`, () => {
      assert.strictEqual(
        propertiesOf(parsed, "pkg:npm/is-number@6.0.0")["cdx:pnpm:catalog"],
        "default",
      );
      assert.strictEqual(
        propertiesOf(parsed, "pkg:npm/is-odd@0.1.2")["cdx:pnpm:catalog"],
        "old",
      );
      const ms = propertiesOf(parsed, "pkg:npm/ms@2.1.3");
      assert.strictEqual(ms["cdx:pnpm:patched"], "true");
      assert.strictEqual(ms["cdx:pnpm:patchFile"], "patches/ms.patch");
      assert.match(ms["cdx:pnpm:patchHash"], /^a284b7c7/);
      for (const ref of [
        "pkg:npm/opt?vcs_url=file:deps/opt",
        "pkg:npm/fsevents@2.3.3",
        "pkg:npm/kind-of@6.0.3",
      ]) {
        assert.strictEqual(
          propertiesOf(parsed, ref)["cdx:npm:package:optional"],
          "true",
          ref,
        );
      }
      assert.strictEqual(
        propertiesOf(parsed, "pkg:npm/is-positive@3.1.0")[
          "cdx:pnpm:configDependency"
        ],
        "true",
      );
    });

    await it(`${format}: hashes are kept`, () => {
      assert.deepStrictEqual(
        parsed.pkgList
          .filter((pkg) => !pkg._integrity)
          .map((pkg) => pkg.name)
          .sort(),
        ["a", "b", "c", "linked", "opt"],
      );
    });

    await it(`${format}: the working directory changes nothing`, async () => {
      for (const cwd of [join(FIXTURE, format), tmpdir()]) {
        assert.deepStrictEqual(await parseFixture(format, cwd), parsed, cwd);
      }
    });
  }

  await it("reads the same from both formats", async () => {
    assert.deepStrictEqual(await parseFixture("v13"), await parseFixture("v9"));
  });
});

await describe("parsePnpmLock() with lockfiles pnpm would not write", async () => {
  let dir;
  let logStub;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "cdxgen-pnpm-lock-"));
    logStub = sinon.stub(console, "log");
    resetRunState();
  });
  afterEach(() => {
    logStub.restore();
    rmSync(dir, { recursive: true, force: true });
  });
  const parseText = (text, ...rest) => {
    writeFileSync(join(dir, "pnpm-lock.yaml"), text);
    return parseLock(join(dir, "pnpm-lock.yaml"), ...rest);
  };
  const codes = () =>
    getNotes()
      .filter((note) => note.subject === join(dir, "pnpm-lock.yaml"))
      .map((note) => note.code);

  await it("leaves out what is damaged and keeps the rest", async () => {
    const parsed = await parseText(`lockfileVersion: '9.0'
catalogs: 7
patchedDependencies: [a]
importers:
  .:
    dependencies:
      good: {specifier: ^1.0.0, version: 1.0.0}
      numeric: {specifier: '1.0', version: 1.5}
      'null': null
      noversion: {specifier: 1.0.0}
      list: [1]
      constructor: {specifier: 1.0.0, version: 1.0.0}
      __proto__: {specifier: 1.0.0, version: 1.0.0}
      absent: {specifier: 1.0.0, version: 1.0.0}
    devDependencies: broken
  broken: null
packages:
  good@1.0.0: {resolution: {integrity: [1]}, deprecated: 5, cpu: 3}
  numeric@1.5: {resolution: null}
  constructor@1.0.0: null
  list: {}
  '@': {}
  '': {}
snapshots:
  good@1.0.0:
    dependencies: {numeric: 1.5, constructor: 1.0.0, toString: 1.0.0, x: null, y: {}}
    optionalDependencies: [numeric]
`);
    assert.deepStrictEqual(
      parsed.pkgList.map((pkg) => pkg["bom-ref"]),
      [
        "pkg:npm/good@1.0.0",
        "pkg:npm/numeric@1.5",
        "pkg:npm/constructor@1.0.0",
      ],
    );
    assert.deepStrictEqual(edgesOf(parsed, "pkg:npm/good@1.0.0"), [
      "pkg:npm/constructor@1.0.0",
      "pkg:npm/numeric@1.5",
    ]);
    assert.deepStrictEqual(danglingRefs(parsed), []);
  });

  await it("gives an empty lockfile no packages", async () => {
    for (const text of ["", "null\n", "7\n", "---\n---\n"]) {
      assert.deepStrictEqual(await parseText(text), {}, JSON.stringify(text));
    }
    for (const section of ["importers", "packages", "projects"]) {
      for (const version of ["6.0", "9.0", "13.0"]) {
        const parsed = await parseText(
          `lockfileVersion: '${version}'\n${section}: null\n`,
        );
        assert.deepStrictEqual(parsed.pkgList, []);
      }
    }
  });

  await it("warns about a format that is newer than those it knows", async () => {
    await parseText("lockfileVersion: '13.0'\nprojects: {}\n");
    assert.deepStrictEqual(codes(), []);
    await parseText("lockfileVersion: '14.0'\nprojects: {}\n");
    assert.deepStrictEqual(codes(), ["CDX1307"]);
  });

  await it("needs no parent component", async () => {
    // A Rush repository is read so, with projects outside the lockfile's own
    // directory
    const parsed = await parseText(
      `lockfileVersion: '9.0'
importers:
  ../../app:
    dependencies:
      a: {specifier: 1.0.0, version: 1.0.0}
packages:
  a@1.0.0: {resolution: {integrity: sha512-AA==}}
snapshots:
  a@1.0.0:
    dependencies: {app: link:../../app}
`,
      null,
    );
    assert.deepStrictEqual(danglingRefs(parsed), []);
    assert.deepStrictEqual(
      parsed.pkgList.map((pkg) => pkg.name),
      ["a"],
    );
  });

  await it("reads a boot document in the v13 shape", async () => {
    const parsed = await parseText(`{
\t"lockfileVersion": "13.0",
\t"projects": {
\t\t".": {
\t\t\t"configDependencies": {"@s/hook": "1.2.3"},
\t\t\t"packageManagerDependencies": {"pnpm": "14.0.0"},
\t\t},
\t},
\t"packages": {"@s/hook@1.2.3": {"integrity": "sha512-AA=="}},
}
---
{"lockfileVersion": "13.0", "projects": {".": {}}}
`);
    assert.deepStrictEqual(
      parsed.pkgList.map((pkg) => [pkg["bom-ref"], pkg._integrity]),
      [["pkg:npm/@s/hook@1.2.3", "sha512-AA=="]],
    );
    assert.strictEqual(parsed.formulationList[0].version, "14.0.0");
  });
});

await describe("parsePnpmLock() resolves an edge by the key of the locked package", async () => {
  let dir;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "cdxgen-pnpm-edges-"));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });
  const parseText = (text, ...rest) => {
    writeFileSync(join(dir, "pnpm-lock.yaml"), text);
    return parseLock(join(dir, "pnpm-lock.yaml"), ...rest);
  };

  await it("follows v5 aliases, peers and file: packages, and the root's own lists", async () => {
    const parsed = await parseText(`lockfileVersion: 5.4
specifiers: {a: 1.0.0, local: 'file:libs/local'}
dependencies:
  a: 1.0.0_@s+peer@2.0.0
  local: file:libs/local
devDependencies:
  dev: 1.0.0
packages:
  /a/1.0.0_@s+peer@2.0.0:
    resolution: {integrity: sha512-AA==}
    dependencies:
      '@s/peer': 2.0.0
      renamed: /@s/peer/2.0.0
    optionalDependencies:
      other: /@s/peer/3.0.0
  /@s/peer/2.0.0:
    resolution: {integrity: sha512-AA==}
  /@s/peer/3.0.0:
    resolution: {integrity: sha512-AA==}
    optional: true
  /dev/1.0.0:
    resolution: {integrity: sha512-AA==}
    dev: true
  file:libs/local:
    resolution: {directory: libs/local, type: directory}
    name: '@s/local'
    version: 4.0.0
    dependencies:
      dev: 1.0.0
`);
    assert.deepStrictEqual(danglingRefs(parsed), []);
    assert.deepStrictEqual(edgesOf(parsed, "pkg:npm/root@1.0.0"), [
      "pkg:npm/@s/local@4.0.0?vcs_url=file:libs/local",
      "pkg:npm/a@1.0.0",
      "pkg:npm/dev@1.0.0",
    ]);
    assert.deepStrictEqual(edgesOf(parsed, "pkg:npm/a@1.0.0"), [
      "pkg:npm/@s/peer@2.0.0",
      "pkg:npm/@s/peer@3.0.0",
    ]);
    assert.strictEqual(
      propertiesOf(parsed, "pkg:npm/@s/peer@3.0.0")["cdx:pnpm:alias"],
      "other",
    );
  });

  await it("tells a git package from the registry package of the same name", async () => {
    const parsed = await parseText(`lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a: {specifier: 1.0.0, version: 1.0.0}
      n: {specifier: 'github:o/n', version: 'https://codeload.github.com/o/n/tar.gz/abc'}
packages:
  a@1.0.0: {resolution: {integrity: sha512-AA==}}
  b@1.0.0: {resolution: {integrity: sha512-AA==}}
  n@2.0.0: {resolution: {integrity: sha512-AA==}}
  n@https://codeload.github.com/o/n/tar.gz/abc:
    resolution: {tarball: 'https://codeload.github.com/o/n/tar.gz/abc'}
    version: 3.0.0
snapshots:
  a@1.0.0:
    dependencies: {n: 2.0.0}
  b@1.0.0:
    dependencies: {n: 'https://codeload.github.com/o/n/tar.gz/abc'}
  n@2.0.0: {}
  n@https://codeload.github.com/o/n/tar.gz/abc: {}
`);
    const gitRef =
      "pkg:npm/n@3.0.0?vcs_url=https://codeload.github.com/o/n/tar.gz/abc";
    assert.deepStrictEqual(edgesOf(parsed, "pkg:npm/a@1.0.0"), [
      "pkg:npm/n@2.0.0",
    ]);
    assert.deepStrictEqual(edgesOf(parsed, "pkg:npm/b@1.0.0"), [gitRef]);
    assert.deepStrictEqual(edgesOf(parsed, "pkg:npm/root@1.0.0"), [
      "pkg:npm/a@1.0.0",
      gitRef,
    ]);
  });

  await it("keeps the registry package that shares its name with a member", async () => {
    mkdirSync(join(dir, "packages", "lib"), { recursive: true });
    writeFileSync(
      join(dir, "packages", "lib", "package.json"),
      JSON.stringify({ name: "lib", version: "2.0.0" }),
    );
    const parsed = await parseText(
      `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lib: {specifier: 1.0.0, version: 1.0.0}
  packages/lib:
    dependencies:
      lib: {specifier: 1.0.0, version: 1.0.0}
packages:
  lib@1.0.0: {resolution: {integrity: sha512-AA==}}
snapshots:
  lib@1.0.0: {}
`,
      ROOT,
      ["pkg:npm/lib", "pkg:npm/lib@2.0.0"],
    );
    assert.deepStrictEqual(
      parsed.pkgList.map((pkg) => pkg["bom-ref"]),
      ["pkg:npm/lib@1.0.0"],
    );
    assert.deepStrictEqual(danglingRefs(parsed), []);
  });

  await it("reads the properties of a package that has peers", async () => {
    const parsed = await parseText(`lockfileVersion: '9.0'
packages:
  a@1.0.0: {resolution: {integrity: sha512-AA==}, hasBin: true, deprecated: use b}
snapshots:
  a@1.0.0(b@1.0.0): {}
`);
    const properties = propertiesOf(parsed, "pkg:npm/a@1.0.0");
    assert.strictEqual(properties["cdx:npm:has_binary"], "true");
    assert.strictEqual(properties["cdx:npm:deprecation_notice"], "use b");
  });

  await it("marks a package optional when every installed copy is", async () => {
    const parsed = await parseText(`lockfileVersion: '9.0'
packages:
  a@1.0.0: {resolution: {integrity: sha512-AA==}}
  b@1.0.0: {resolution: {integrity: sha512-BB==}}
snapshots:
  a@1.0.0(x@1.0.0): {optional: true}
  a@1.0.0(x@2.0.0): {optional: true}
  b@1.0.0(x@1.0.0): {}
  b@1.0.0(x@2.0.0): {optional: true}
`);
    const optional = (ref) =>
      propertiesOf(parsed, ref)["cdx:npm:package:optional"];
    assert.strictEqual(optional("pkg:npm/a@1.0.0"), "true");
    assert.strictEqual(optional("pkg:npm/b@1.0.0"), undefined);
  });

  await it("lists the members whose manifest is missing", async () => {
    cpSync(join(FIXTURE, "v13", "pnpm-lock.yaml"), join(dir, "pnpm-lock.yaml"));
    const parsed = await parseLock(join(dir, "pnpm-lock.yaml"));
    assert.deepStrictEqual(danglingRefs(parsed), []);
    assert.deepStrictEqual(
      parsed.parentSubComponents.map((member) => member.name),
      ["root/injected", "root/member", "root/noversion"],
    );
  });
});
