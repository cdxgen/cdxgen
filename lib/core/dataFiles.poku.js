import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { gzipSync } from "node:zlib";

import { assert, describe, it } from "poku";

import { DataFileError, readDataJson } from "./dataFiles.js";

const rootDir = mkdtempSync(path.join(tmpdir(), "cdxgen-data-"));
mkdirSync(path.join(rootDir, "data"));
const write = (name, content) =>
  writeFileSync(path.join(rootDir, "data", name), content);

const failure = (name, tables) => {
  try {
    readDataJson(name, tables, rootDir);
  } catch (err) {
    assert.ok(err instanceof DataFileError);
    assert.strictEqual(err.filePath, path.join(rootDir, "data", name));
    assert.ok(err.message.includes(err.filePath));
    return err.message;
  }
  return "no error";
};

describe("readDataJson()", () => {
  it("returns the parsed table", () => {
    write("good.json", '{"entries":{"a":1}}');
    assert.deepStrictEqual(readDataJson("good.json", ["entries"], rootDir), {
      entries: { a: 1 },
    });
  });

  it("reads a gzip-compressed table", () => {
    write("good.json.gz", gzipSync('{"entries":{"a":1}}'));
    assert.deepStrictEqual(readDataJson("good.json.gz", ["entries"], rootDir), {
      entries: { a: 1 },
    });
    write("bad.json.gz", "not gzip");
    assert.ok(failure("bad.json.gz").includes("could not be read"));
  });

  it("names a file it cannot read", () => {
    assert.ok(failure("absent.json").includes("could not be read"));
  });

  it("names a file that is not JSON", () => {
    write("cut.json", '{"entries":{');
    assert.ok(failure("cut.json").includes("is not valid JSON"));
  });

  it("names a file without the expected content", () => {
    for (const content of ["{}", "[1]", "null", '{"entries":[]}']) {
      write("shape.json", content);
      assert.ok(
        failure("shape.json", ["entries"]).includes("expected content"),
        content,
      );
    }
    rmSync(rootDir, { recursive: true, force: true });
  });
});
