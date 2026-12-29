import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { countCalls, increases } from "../../contrib/check-console-calls.mjs";

await describe("the console call and escape code ratchet", async () => {
  await it("counts per file and refuses only an increase", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-ratchet-"));
    try {
      mkdirSync(join(root, "lib", "core"), { recursive: true });
      const write = (name, text) =>
        writeFileSync(join(root, "lib", "core", name), text);
      write("a.js", 'console.log("x");\nconsole.warn ("y");\n');
      write("a.poku.js", 'console.log("tests are not counted");\n');
      write("b.js", 'const red = "\\x1b[31m\\u001b[0m\\033";\n');
      write("theme.js", 'const red = "\\x1b[31m";\n');
      assert.deepStrictEqual(countCalls(root, "console"), {
        "lib/core/a.js": 2,
      });
      assert.deepStrictEqual(countCalls(root, "escapes"), {
        "lib/core/b.js": 3,
      });
      const counts = countCalls(root, "console");
      assert.deepStrictEqual(increases(counts, { "lib/core/a.js": 2 }), []);
      assert.deepStrictEqual(increases(counts, { "lib/core/a.js": 3 }), []);
      assert.deepStrictEqual(increases(counts, { "lib/core/a.js": 1 }), [
        { file: "lib/core/a.js", count: 2, allowed: 1 },
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  await it("holds for this tree", () => {
    const root = fileURLToPath(new URL("../..", import.meta.url));
    const baseline = JSON.parse(
      readFileSync(join(root, "contrib", "console-calls-baseline.json")),
    );
    for (const check of ["console", "escapes"]) {
      assert.deepStrictEqual(
        increases(countCalls(root, check), baseline[check]),
        [],
      );
    }
  });
});
