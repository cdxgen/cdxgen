// Bun lists a directory in the order the file system keeps it. The matches of a
// walk, and with them the root component of a BOM, must not follow that order.

import * as fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";

await describe("getAllFiles() order under Bun", async () => {
  await it("does not follow the order of the directory listing", async () => {
    const dir = fs.mkdtempSync(path.join(tmpdir(), "cdxgen-walk-order-"));
    const hadBun = Object.hasOwn(globalThis, "Bun");
    const savedBun = globalThis.Bun;
    try {
      for (const name of ["beta", "alpha", "gamma"]) {
        fs.mkdirSync(path.join(dir, name));
        fs.writeFileSync(path.join(dir, name, "package.json"), "{}");
      }
      const listing = async (reverse) => {
        const { getAllFiles } = await esmock("./fs.js", {
          "node:fs": {
            ...fs,
            readdirSync: (...args) => {
              const entries = fs.readdirSync(...args);
              return reverse ? entries.reverse() : entries;
            },
          },
        });
        return getAllFiles(dir, "**/package.json").map((file) =>
          path.relative(dir, file),
        );
      };
      if (!hadBun) {
        globalThis.Bun = {};
      }
      assert.deepStrictEqual(await listing(false), await listing(true));
    } finally {
      if (hadBun) {
        globalThis.Bun = savedBun;
      } else {
        delete globalThis.Bun;
      }
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
