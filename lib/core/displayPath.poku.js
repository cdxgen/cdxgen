import { join, resolve } from "node:path";

import { assert, describe, it } from "poku";

import { displayPath, displayPathsIn } from "./displayPath.js";

const cwd = resolve("work");

await describe("displayPath()", async () => {
  await it("shortens a path below the current directory only", () => {
    assert.strictEqual(
      displayPath(join(cwd, "out", "bom.json"), cwd),
      join("out", "bom.json"),
    );
    const outside = resolve("elsewhere", "bom.json");
    assert.strictEqual(displayPath(outside, cwd), outside);
    assert.strictEqual(displayPath("bom.json", cwd), "bom.json");
    assert.strictEqual(displayPath(cwd, cwd), cwd);
  });
});

await describe("displayPathsIn()", async () => {
  await it("shortens every path below the current directory", () => {
    const file = join(cwd, "a", "go.mod");
    assert.strictEqual(
      displayPathsIn(`${file} failed ('${file}').`, cwd),
      `${join("a", "go.mod")} failed ('${join("a", "go.mod")}').`,
    );
  });

  await it("leaves other paths and text alone", () => {
    // The current directory only looks like the start of this path.
    const longer = `/mnt${join(cwd, "a")}`;
    for (const text of [
      `See ${longer}`,
      `See ${cwd}`,
      `See ${resolve("elsewhere", "a")}`,
      "Nothing here",
    ]) {
      assert.strictEqual(displayPathsIn(text, cwd), text);
    }
    assert.strictEqual(displayPathsIn("See /etc/hosts", "/"), "See /etc/hosts");
    assert.strictEqual(displayPathsIn("See /etc/hosts"), "See /etc/hosts");
  });
});
