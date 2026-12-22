// Bun lists npm packages among its builtin modules. An application that uses
// one of them still depends on the package.

import * as nodeModule from "node:module";

import esmock from "esmock";
import { assert, describe, it } from "poku";

await describe("jsPackageOfModule()", async () => {
  await it("names a package that the runtime lists as builtin", async () => {
    const { jsPackageOfModule } = await esmock("./evinser.js", {
      "node:module": {
        ...nodeModule,
        builtinModules: ["fs", "bun", "bun:ffi", "undici", "ws"],
      },
    });
    assert.strictEqual(jsPackageOfModule("undici"), "undici");
    assert.strictEqual(jsPackageOfModule("ws"), "ws");
    assert.strictEqual(jsPackageOfModule("fs"), undefined);
  });
});
