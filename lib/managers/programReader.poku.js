import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

// A stand-in for blint. The text of the program it is given tells it what to
// do.
const root = mkdtempSync(join(tmpdir(), "cdxgen-programs-"));
process.on("exit", () => rmSync(root, { recursive: true, force: true }));
const log = join(root, "runs.jsonl");
const standIn = join(root, "blint-stand-in");
writeFileSync(
  standIn,
  `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
const source = args[args.indexOf("-i") + 1];
const target = args[args.indexOf("-o") + 1];
const { BLINTDB_HOME, BLINTDB_REFRESH, USE_BLINTDB } = process.env;
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({
  args, source, target, cwd: process.cwd(),
  database: [BLINTDB_HOME, BLINTDB_REFRESH, USE_BLINTDB],
}) + "\\n");
const isDirectory = fs.statSync(source).isDirectory();
const text = fs.readFileSync(isDirectory ? source + "/p0" : source, "utf8");
if (isDirectory) {
  const names = fs.readdirSync(source).sort();
  fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({ names }) + "\\n");
}
if (text === "fail") process.exit(3);
if (text === "hang") setTimeout(() => {}, 20000);
else if (text !== "nothing") fs.writeFileSync(target, text);
`,
);
chmodSync(standIn, 0o755);
const runs = () =>
  existsSync(log)
    ? readFileSync(log, "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line))
    : [];
const program = (name, text) => {
  const file = join(root, name);
  writeFileSync(file, text);
  return file;
};

process.env.BLINTDB_REFRESH = "true";
process.env.USE_BLINTDB = "true";
process.env.BLINT_CMD = standIn;
const { createProgramReader, readProgramsTogether } = await import(
  "./binary.js"
);

await describe("readProgramsTogether()", async () => {
  if (process.platform === "win32") {
    await it("says that blint could not be started", () => {
      assert.deepStrictEqual(
        readProgramsTogether([{ file: program("a", "{}") }]),
        { failure: "blint could not be started" },
      );
    });
    return;
  }
  const readFirst = (text, limits) =>
    readProgramsTogether([{ file: program("first", text) }], limits);

  await it("gives all programs to one run, by number", () => {
    const before = runs().length;
    const { bom, failure } = readProgramsTogether([
      { file: program("-o", '{"components":[]}') },
      { file: program("tool", "x") },
    ]);
    assert.deepStrictEqual(bom, { components: [] });
    assert.strictEqual(failure, undefined);
    const [run, listing, ...others] = runs().slice(before);
    assert.strictEqual(others.length, 0);
    assert.deepStrictEqual(listing.names, ["p0", "p1"]);
    assert.ok(run.database[0].endsWith("no-database"));
    assert.ok(!existsSync(run.cwd));
    // The programs were linked, and only the links are gone.
    assert.ok(existsSync(join(root, "tool")));
  });

  await it("says why there is no list", () => {
    assert.deepStrictEqual(readFirst("fail"), { failure: "blint failed" });
    assert.deepStrictEqual(readFirst("nothing"), { failure: "blint failed" });
    assert.deepStrictEqual(readFirst("{"), { failure: "blint failed" });
    assert.deepStrictEqual(readFirst('{"a":"long"}', { bomBytes: 5 }), {
      failure: "blint failed",
    });
    const startedAt = performance.now();
    assert.deepStrictEqual(readFirst("hang", { timeoutMs: 1000 }), {
      failure: "blint took too long",
    });
    assert.ok(performance.now() - startedAt < 15000);
  });
});

await describe("createProgramReader()", async () => {
  // Windows starts no script by its first line.
  if (process.platform === "win32") {
    await it("says that blint could not be started", () => {
      const { read, unread } = createProgramReader();
      assert.strictEqual(read(program("a", "{}")), undefined);
      assert.deepStrictEqual([...unread], [["blint could not be started", 1]]);
    });
    return;
  }

  await it("has blint describe one program, without its database", () => {
    const before = runs().length;
    const { read, unread } = createProgramReader();
    const file = program("good", '{"components":[]}');
    assert.deepStrictEqual(read(file), { components: [] });
    assert.strictEqual(unread.size, 0);
    const [run] = runs().slice(before);
    assert.strictEqual(run.source, file);
    assert.ok(!run.args.includes("--deep"));
    assert.ok(run.database[0].endsWith("no-database"));
    assert.deepStrictEqual(run.database.slice(1), ["", ""]);
    // Neither the scanned directory nor what is in it is where blint runs.
    assert.ok(!run.cwd.includes("cdxgen-programs-"));
    assert.ok(!existsSync(run.target));
  });

  await it("goes on after a program it cannot read", () => {
    const { read, unread } = createProgramReader({
      bytes: 100,
      bomBytes: 50,
      programMs: 1000,
    });
    for (const [name, text] of [
      ["failing", "fail"],
      ["silent", "nothing"],
      ["damaged", "{"],
      ["wordy", JSON.stringify("x".repeat(60))],
      ["large", "x".repeat(101)],
      ["endless", "hang"],
    ]) {
      const startedAt = performance.now();
      assert.strictEqual(read(program(name, text)), undefined, name);
      assert.ok(performance.now() - startedAt < 15000, name);
    }
    assert.deepStrictEqual(read(program("last", "{}")), {});
    assert.deepStrictEqual(Object.fromEntries(unread), {
      "blint failed": 4,
      "larger than 100 bytes": 1,
      "blint took too long": 1,
    });
  });

  await it("starts nothing more when the time is used up or blint is gone", () => {
    const before = runs().length;
    const late = createProgramReader({ totalMs: 0 });
    assert.strictEqual(late.read(program("a", "{}")), undefined);
    assert.deepStrictEqual(
      [...late.unread],
      [["the time for all programs was used up", 1]],
    );
    assert.strictEqual(runs().length, before);
    rmSync(standIn);
    const { read, unread } = createProgramReader();
    read(program("a", "{}"));
    read(program("b", "{}"));
    assert.deepStrictEqual([...unread], [["blint could not be started", 2]]);
  });
});
