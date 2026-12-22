// The order a directory is read in differs between runtimes, and it reaches the
// BOM. The analyzer has to answer the same whatever that order is.

import * as fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";

await describe("findJSImportsExports() file order", async () => {
  await it("does not follow the order of the directory listing", async () => {
    const dir = fs.mkdtempSync(path.join(tmpdir(), "cdxgen-import-order-"));
    try {
      for (const [file, name] of [
        ["b.js", "beta"],
        ["a.js", "alpha"],
        ["c.js", "gamma"],
      ]) {
        fs.writeFileSync(
          path.join(dir, file),
          `import { ${name} } from "some-package";\n`,
        );
      }
      const { findJSImportsExports } = await esmock("./analyzer.js", {
        "node:fs": {
          ...fs,
          readdirSync: (...args) => fs.readdirSync(...args).reverse(),
        },
      });
      const { allImports } = await findJSImportsExports(dir, false);
      assert.deepStrictEqual(
        Array.from(allImports["some-package"], (usage) => usage.fileName),
        ["a.js", "b.js", "c.js"],
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
