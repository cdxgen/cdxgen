import { join } from "node:path";

import { assert, describe, it } from "poku";

import { selectGoModFiles } from "./goModules.js";

const scanDir = join("/", "home", "ci", "build", "vendor", "app");
const goMod = (...dirs) => join(scanDir, ...dirs, "go.mod");

describe("selectGoModFiles()", () => {
  it("orders by depth and then by path, whatever order the files arrive in", () => {
    const expected = [goMod(), goMod("a"), goMod("b"), goMod("a", "c")];
    assert.deepStrictEqual(
      selectGoModFiles(scanDir, [...expected].reverse()),
      expected,
    );
  });

  it("leaves out fixture, vendored and build directories below the scan", () => {
    assert.deepStrictEqual(
      selectGoModFiles(scanDir, [
        goMod(),
        goMod("vendor", "x"),
        goMod("pkg", "testdata", "x"),
        goMod("test-fixtures", "x"),
        goMod("build"),
        goMod("_examples"),
        goMod("builder"),
      ]),
      [goMod(), goMod("builder")],
    );
  });

  it("keeps every file when all of them sit in such directories", () => {
    const files = [goMod("build", "a"), goMod("testdata", "b")];
    assert.deepStrictEqual(selectGoModFiles(scanDir, files), files);
  });

  it("only orders the files with keepAll", () => {
    assert.deepStrictEqual(
      selectGoModFiles(scanDir, [goMod("build", "x"), goMod()], {
        keepAll: true,
      }),
      [goMod(), goMod("build", "x")],
    );
  });
});
