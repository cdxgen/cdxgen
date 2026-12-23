import { Buffer } from "node:buffer";
import fs, { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

import { assert, describe, it } from "poku";

import { sortDirectoryEntries, sortReaddirResults } from "./directoryOrder.js";

const sorted = ["_x", "b10", "b2", "ens1", "eth0", "zeta", "é"];
const shuffled = ["zeta", "eth0", "é", "b2", "_x", "ens1", "b10"];

describe("sortDirectoryEntries()", () => {
  it("sorts names, buffers and directory entries by their bytes", () => {
    assert.deepStrictEqual(sortDirectoryEntries([...shuffled]), sorted);
    assert.deepStrictEqual(
      sortDirectoryEntries(shuffled.map((name) => ({ name }))).map(
        (entry) => entry.name,
      ),
      sorted,
    );
    assert.deepStrictEqual(
      sortDirectoryEntries(shuffled.map((name) => Buffer.from(name))).map(
        String,
      ),
      sorted,
    );
  });

  it("sorts the entries of a recursive listing by their directory first", () => {
    const entry = (parentPath, name) => ({ parentPath, name });
    assert.deepStrictEqual(
      sortDirectoryEntries([
        entry("/r/b", "a"),
        entry("/r/a", "z"),
        entry("/r/b", Buffer.from("A")),
        entry("/r/a", "c"),
      ]).map(({ parentPath, name }) => `${parentPath}/${name}`),
      ["/r/a/c", "/r/a/z", "/r/b/A", "/r/b/a"],
    );
  });

  it("returns anything else as it is", () => {
    assert.strictEqual(sortDirectoryEntries(undefined), undefined);
    assert.deepStrictEqual(sortDirectoryEntries([]), []);
  });
});

describe("sortReaddirResults()", () => {
  it("sorts the sync, callback and promise results", async () => {
    const fake = {
      readdirSync: () => [...shuffled],
      readdir: (_dir, _options, callback) => callback(null, [...shuffled]),
      promises: { readdir: async () => [...shuffled] },
    };
    sortReaddirResults(fake);
    assert.deepStrictEqual(fake.readdirSync("."), sorted);
    assert.deepStrictEqual(await fake.promises.readdir("."), sorted);
    const viaCallback = await new Promise((resolve, reject) => {
      fake.readdir(".", {}, (err, entries) =>
        err ? reject(err) : resolve(entries),
      );
    });
    assert.deepStrictEqual(viaCallback, sorted);
  });

  it("passes a callback error on", () => {
    const failure = new Error("no such directory");
    const fake = {
      readdir: (_dir, callback) => callback(failure),
      promises: {},
    };
    sortReaddirResults(fake);
    let seen;
    fake.readdir(".", (err) => {
      seen = err;
    });
    assert.strictEqual(seen, failure);
  });
});

describe("a directory listing", () => {
  it("is sorted in this runtime, whoever reads it", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "directory-order-"));
    try {
      // Names that Windows sorts the same way.
      const plain = (name) => /^[a-z]/.test(name);
      const names = shuffled.filter(plain);
      for (const name of names) {
        writeFileSync(path.join(dir, name), "");
      }
      const expected = sorted.filter(plain);
      assert.deepStrictEqual(readdirSync(dir), expected);
      assert.deepStrictEqual(fs.readdirSync(dir), expected);
      assert.deepStrictEqual(await readdir(dir), expected);
      assert.deepStrictEqual(
        readdirSync(dir, { withFileTypes: true }).map((e) => e.name),
        expected,
      );
      // glob takes its references when it is loaded, so it is loaded here,
      // after directoryOrder.js.
      const { glob, globSync } = await import("glob");
      assert.deepStrictEqual(globSync("*", { cwd: dir }), expected);
      assert.deepStrictEqual(await glob("*", { cwd: dir }), expected);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("is made sorted by every module that lists directories, before its other imports", () => {
    const lib = path.join(import.meta.dirname, "..");
    const own = path.join(lib, "core", "directoryOrder.js");
    const thirdParty = path.join(lib, "third-party");
    let checked = 0;
    for (const entry of readdirSync(lib, {
      recursive: true,
      withFileTypes: true,
    })) {
      const file = path.join(entry.parentPath, entry.name);
      if (
        !entry.isFile() ||
        !file.endsWith(".js") ||
        file.endsWith(".poku.js") ||
        file === own ||
        file.startsWith(thirdParty)
      ) {
        continue;
      }
      const source = fs.readFileSync(file, "utf8");
      const lists =
        /^(?:import|\}) .*from "glob";/m.test(source) ||
        (/\breaddir(?:Sync)?\s*\(/.test(source) &&
          /from "(?:node:)?fs(?:\/promises)?";/.test(source));
      if (!lists) {
        continue;
      }
      checked++;
      const first = source
        .split(/\r?\n/)
        .find((line) => line.startsWith("import "));
      const target = path
        .relative(path.dirname(file), own)
        .replaceAll("\\", "/");
      assert.strictEqual(
        first,
        `import "${target.startsWith(".") ? target : `./${target}`}";`,
        path.relative(lib, file),
      );
    }
    assert.ok(checked > 50, `${checked} modules checked`);
  });

  it("is made sorted by every command before its other imports", () => {
    const bin = path.join(import.meta.dirname, "..", "..", "bin");
    for (const name of readdirSync(bin)) {
      if (!name.endsWith(".js") || name.endsWith(".poku.js")) {
        continue;
      }
      const first = fs
        .readFileSync(path.join(bin, name), "utf8")
        .split(/\r?\n/)
        .find((line) => line.startsWith("import "));
      assert.strictEqual(
        first,
        'import "../lib/core/directoryOrder.js";',
        name,
      );
    }
  });
});
