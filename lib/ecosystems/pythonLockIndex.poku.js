import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { PythonLockIndex } from "./pythonLockIndex.js";
import { parsePyLockData } from "./utils.js";

const FIXTURES = join("test", "data", "python-lock-versions");

/**
 * Parse one of the lock files of the fixture directory.
 *
 * @param {string} tool Name of the directory and of the lock file
 * @returns {Promise<Object>} Result of parsePyLockData with lookup helpers
 */
async function parseFixture(tool) {
  const lockFile = join(FIXTURES, tool, `${tool}.lock`);
  const result = await parsePyLockData(
    readFileSync(lockFile, { encoding: "utf-8" }),
    lockFile,
    join(FIXTURES, tool, "pyproject.toml"),
  );
  const find = (ref) => result.pkgList.find((pkg) => pkg["bom-ref"] === ref);
  return {
    ...result,
    find,
    dependsOn: (ref) =>
      result.dependenciesList.find((entry) => entry.ref === ref)?.dependsOn,
    property: (ref, name) =>
      find(ref)
        .properties.filter((property) => property.name === name)
        .map((property) => property.value),
  };
}

describe("lock files that hold several versions of a package", () => {
  it("links each uv.lock package to the version its dependency states", async () => {
    const lock = await parseFixture("uv");
    for (const [contourpy, numpy] of [
      ["1.3.0", "2.0.2"],
      ["1.3.2", "2.2.6"],
      ["1.4.0", "2.6.0"],
    ]) {
      assert.deepStrictEqual(
        lock.dependsOn(`pkg:pypi/contourpy@${contourpy}`),
        [`pkg:pypi/numpy@${numpy}`],
      );
    }
  });

  it("links the project to the versions its own uv.lock entry states", async () => {
    const lock = await parseFixture("uv");
    assert.deepStrictEqual(lock.dependsOn("pkg:pypi/forkapp@0.1.0"), [
      "pkg:pypi/contourpy@1.3.0",
      "pkg:pypi/contourpy@1.4.0",
      "pkg:pypi/idna@3.6",
      "pkg:pypi/sniffio@1.3.1",
    ]);
    assert.deepStrictEqual(
      lock.rootList.map((pkg) => pkg["bom-ref"]),
      [
        "pkg:pypi/contourpy@1.3.0",
        "pkg:pypi/contourpy@1.4.0",
        "pkg:pypi/sniffio@1.3.1",
      ],
    );
  });

  it("marks a package that only an extra of the project needs", async () => {
    const lock = await parseFixture("uv");
    assert.strictEqual(lock.find("pkg:pypi/idna@3.6").scope, "optional");
    assert.deepStrictEqual(
      lock.property("pkg:pypi/idna@3.6", "cdx:pyproject:extra"),
      ["extra"],
    );
    assert.notStrictEqual(
      lock.find("pkg:pypi/sniffio@1.3.1").scope,
      "optional",
    );
  });

  it("links a poetry.lock package to every alternative its constraints allow", async () => {
    const lock = await parseFixture("poetry");
    assert.deepStrictEqual(lock.dependsOn("pkg:pypi/contourpy@1.3.3"), [
      "pkg:pypi/numpy@2.2.6",
      "pkg:pypi/numpy@2.4.6",
    ]);
  });
});

describe("groups and files of a package in poetry.lock and pdm.lock", () => {
  for (const [tool, runtime, development] of [
    ["poetry", "pkg:pypi/contourpy@1.3.3", "pkg:pypi/iniconfig@2.0.0"],
    ["pdm", "pkg:pypi/filelock@3.16.1", "pkg:pypi/iniconfig@2.0.0"],
  ]) {
    it(`marks a transitive development dependency of ${tool}.lock`, async () => {
      const lock = await parseFixture(tool);
      assert.strictEqual(lock.find(development).scope, "optional");
      assert.deepStrictEqual(
        lock.property(development, "cdx:pyproject:group"),
        ["dev"],
      );
      assert.notStrictEqual(lock.find(runtime).scope, "optional");
      assert.deepStrictEqual(lock.property(runtime, "cdx:pyproject:group"), []);
    });

    it(`keeps the file hashes of ${tool}.lock`, async () => {
      const lock = await parseFixture(tool);
      const [file, ...others] = lock.find(development).components;
      assert.strictEqual(others.length, 0);
      assert.strictEqual(file.type, "file");
      assert.strictEqual(file.name, "iniconfig-2.0.0.tar.gz");
      assert.strictEqual(file.hashes[0].alg, "SHA-256");
      assert.match(file.hashes[0].content, /^[0-9a-f]{64}$/);
    });
  }

  it("does not make a runtime package optional because a group needs it too", async () => {
    const lock = await parseFixture("poetry");
    assert.notStrictEqual(lock.find("pkg:pypi/six@1.16.0").scope, "optional");
    assert.deepStrictEqual(
      lock.property("pkg:pypi/six@1.16.0", "cdx:pyproject:group"),
      ["dev"],
    );
  });

  it("reads pdm.lock requirements that start with < or name extras", async () => {
    const lock = await parseFixture("pdm");
    assert.deepStrictEqual(lock.dependsOn("pkg:pypi/cachecontrol@0.14.2"), [
      "pkg:pypi/filelock@3.16.1",
      "pkg:pypi/msgpack@1.1.0",
    ]);
  });
});

it("reads the direct dependencies a manifest declares as dynamic from uv.lock", async () => {
  const lockFile = join(FIXTURES, "uv", "uv.lock");
  const project = mkdtempSync(join(tmpdir(), "cdxgen-python-lock-"));
  try {
    const manifest = join(project, "pyproject.toml");
    writeFileSync(
      manifest,
      '[project]\nname = "forkapp"\nversion = "0.1.0"\ndynamic = ["dependencies"]\n',
    );
    const { dependenciesList } = await parsePyLockData(
      readFileSync(lockFile, { encoding: "utf-8" }),
      lockFile,
      manifest,
    );
    assert.deepStrictEqual(
      dependenciesList.find((entry) => entry.ref === "pkg:pypi/forkapp@0.1.0")
        .dependsOn,
      [
        "pkg:pypi/contourpy@1.3.0",
        "pkg:pypi/contourpy@1.4.0",
        "pkg:pypi/idna@3.6",
        "pkg:pypi/sniffio@1.3.1",
      ],
    );
  } finally {
    rmSync(project, { recursive: true, force: true });
  }
});

describe("PythonLockIndex", () => {
  const index = new PythonLockIndex((name) => name.toLowerCase());
  index.add({ name: "a", version: "1.0" }, "a1");
  index.add(
    { name: "a", version: "2.0", markers: 'python_version >= "3.11"' },
    "a2",
  );
  index.add({ name: "b", version: "1.0" }, "b1");
  index.add({ name: "constructor", version: "1.0" }, "c1");

  it("tells the names with several versions apart", () => {
    assert.strictEqual(index.hasSeveralVersions("a"), true);
    assert.strictEqual(index.hasSeveralVersions("b"), false);
    assert.strictEqual(index.hasSeveralVersions("toString"), false);
  });

  it("follows a stated version, a constraint and a marker", () => {
    assert.deepStrictEqual(index.resolve({ name: "a", version: "1.0" }), [
      "a1",
    ]);
    assert.deepStrictEqual(index.resolve({ name: "a", version: "3.0" }), []);
    assert.deepStrictEqual(index.resolve({ name: "a", constraint: "<2" }), [
      "a1",
    ]);
    assert.deepStrictEqual(
      index.resolve({ name: "a", marker: 'python_version < "3.10"' }),
      ["a1"],
    );
  });

  it("keeps every version when nothing says which one is meant", () => {
    assert.deepStrictEqual(index.resolve({ name: "A" }), ["a1", "a2"]);
    assert.deepStrictEqual(index.resolve({ name: "a", constraint: "?" }), [
      "a1",
      "a2",
    ]);
    assert.deepStrictEqual(index.resolve({ name: "absent" }), []);
    assert.deepStrictEqual(index.resolve({ name: "constructor" }), ["c1"]);
  });
});
