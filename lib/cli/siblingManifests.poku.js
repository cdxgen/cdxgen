import { spawnSync } from "node:child_process";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { createBom } from "./index.js";

// Builders open some files by a fixed name next to a discovered manifest.
// Each fixture holds a project and the sibling file, which carries a canary
// value and is linked into the project from outside or from inside it.

const fixtures = fileURLToPath(
  new URL("../../test/data/sibling-manifests/", import.meta.url),
);
const CANARY = "cdxgencanary";

// `link` is the name in the project that becomes the symbolic link. The
// sibling file sits at the same relative name below `sibling/`, except where
// `source` says otherwise.
const CASES = [
  { name: "cpp-cmake", type: "c", link: "CMakeLists.txt" },
  { name: "cpp-xmake", type: "c", link: "xmake-requires.lock" },
  { name: "meson", type: "c", link: "subprojects" },
  { name: "crystal", type: "crystal", link: "shard.lock" },
  { name: "gleam", type: "gleam", link: "manifest.toml" },
  { name: "julia", type: "julia", link: "Manifest.toml" },
  { name: "cocoa", type: "cocoa", link: "Podfile.lock" },
  {
    name: "cocoa-package-json",
    type: "cocoa",
    link: "node_modules/foo/package.json",
    source: "package.json",
  },
  { name: "dotnet", type: "dotnet", link: "Directory.Packages.props" },
  { name: "php", type: "php", link: "composer.json" },
  { name: "python-poetry", type: "python", link: "pyproject.toml" },
  { name: "python-setup-cfg", type: "python", link: "setup.cfg" },
  { name: "python-pixi", type: "python", link: "pixi.lock" },
  { name: "python-mojo", type: "python", link: "mojoproject.toml" },
  { name: "elm", type: "elm", link: "elm-stuff/exact-dependencies.json" },
  { name: "nim", type: "nim", link: "nimble.lock" },
  { name: "lua", type: "lua", link: "luarocks.lock" },
  { name: "stack", type: "haskell", link: "stack.yaml" },
  // A cpanfile that requires another module makes the locked one transitive
  { name: "perl", type: "perl", link: "cpanfile", canary: "transitive" },
];

/**
 * Copy a fixture to a temporary directory and link the sibling file into the
 * project.
 *
 * @param {string} tempDir directory to set the project up in
 * @param {Object} testCase entry of CASES
 * @param {"inside"|"outside"|string} where where the link leads, or an
 *   absolute link target
 * @returns {string} project directory
 */
function setUp(tempDir, testCase, where) {
  const project = join(tempDir, "project");
  cpSync(join(fixtures, testCase.name, "project"), project, {
    recursive: true,
  });
  const link = join(project, testCase.link);
  let target = where;
  if (where === "inside" || where === "outside") {
    const holder = join(where === "inside" ? project : tempDir, ".shared");
    target = join(holder, testCase.source || testCase.link);
    mkdirSync(dirname(target), { recursive: true });
    cpSync(
      join(
        fixtures,
        testCase.name,
        "sibling",
        testCase.source || testCase.link,
      ),
      target,
      { recursive: true },
    );
  }
  mkdirSync(dirname(link), { recursive: true });
  symlinkSync(target, link);
  return project;
}

async function scan(testCase, where) {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-sibling-"));
  try {
    const project = setUp(tempDir, testCase, where);
    const bomNSData = await createBom(project, {
      installDeps: false,
      multiProject: false,
      projectType: [testCase.type],
      specVersion: 1.6,
    });
    return JSON.stringify(bomNSData?.bomJson || {});
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

const isChild = process.argv.includes("--dev-zero-child");

if (isChild) {
  // Scans every fixture with its sibling linked to /dev/zero
  for (const testCase of CASES.filter((c) => c.link !== "subprojects")) {
    await scan(testCase, "/dev/zero");
    console.log(`scanned ${testCase.name}`);
  }
} else if (process.platform !== "win32") {
  describe("files opened by name next to a manifest", async () => {
    await it("have a fixture for every case", () => {
      assert.deepStrictEqual(
        readdirSync(fixtures).sort(),
        CASES.map((c) => c.name).sort(),
      );
    });

    for (const testCase of CASES) {
      await it(`${testCase.name}: does not read ${testCase.link} linked out of the scan`, async () => {
        assert.ok(
          !(await scan(testCase, "outside")).includes(
            testCase.canary || CANARY,
          ),
        );
      });

      await it(`${testCase.name}: reads ${testCase.link} linked inside the scan`, async () => {
        assert.ok(
          (await scan(testCase, "inside")).includes(testCase.canary || CANARY),
        );
      });
    }

    await it("do not hang on a link to /dev/zero", () => {
      const result = spawnSync(
        process.execPath,
        [fileURLToPath(import.meta.url), "--dev-zero-child"],
        {
          encoding: "utf-8",
          env: { ...process.env, CDXGEN_NO_CACHE: "true" },
          timeout: 120000,
        },
      );
      assert.strictEqual(result.signal, null, result.stderr);
      assert.strictEqual(result.status, 0, result.stderr);
    });
  });
}
