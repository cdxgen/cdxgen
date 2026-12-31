import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";

import Ajv2020 from "ajv/dist/2020.js";
import { assert, describe, it } from "poku";

import { CORPUS_DIR, loadCases } from "./cases.js";

const REPO_DIR = resolve(CORPUS_DIR, "..", "..");
const cases = loadCases();

const readJson = (name) =>
  JSON.parse(readFileSync(join(CORPUS_DIR, name), "utf-8"));

await describe("the cases", () => {
  it("name files that are scanned and labels that exist", () => {
    const problems = [];
    for (const testCase of cases) {
      const root = testCase.fixture
        ? resolve(testCase.dir, testCase.fixture.path)
        : join(testCase.dir, "files");
      const ids = new Set();
      for (const label of testCase.labels) {
        const where = `${testCase.id}: ${label.id}`;
        if (ids.has(label.id)) {
          problems.push(`${where} is used twice`);
        }
        ids.add(label.id);
        const lines = readFileSync(join(root, label.file))
          .toString("latin1")
          .split("\n").length;
        if (label.line > lines) {
          problems.push(`${where} is past the end of its file`);
        }
        if (testCase.fixture?.include.includes(label.file) === false) {
          problems.push(`${where} names a file the case does not copy`);
        }
      }
      if (
        testCase.semanticsSlice &&
        !existsSync(join(testCase.dir, testCase.semanticsSlice))
      ) {
        problems.push(`${testCase.id}: the semantics slice is missing`);
      }
      for (const rule of testCase.rules ?? []) {
        for (const id of rule.labels.filter((entry) => !ids.has(entry))) {
          problems.push(`${testCase.id}: a rule names no label ${id}`);
        }
        if (
          rule.rule.startsWith("CBS-") &&
          !testCase.securityRules?.includes(rule.rule)
        ) {
          problems.push(`${testCase.id}: ${rule.rule} is not in securityRules`);
        }
      }
    }
    assert.deepStrictEqual(problems, []);
  });
});

await describe("the manifest of third-party data", () => {
  const manifest = readJson("corpus-manifest.json");

  it("follows the corpus manifest schema", () => {
    const validate = new Ajv2020({ strict: false }).compile(
      readJson("corpus-manifest.schema.json"),
    );
    assert.ok(validate(manifest), JSON.stringify(validate.errors));
  });

  it("states the digest and size of every file it holds", () => {
    const wrong = manifest.items.filter((item) => {
      const file = join(REPO_DIR, item.storage.location);
      const digest = createHash("sha256")
        .update(readFileSync(file))
        .digest("hex");
      return digest !== item.sha256 || statSync(file).size !== item.sizeBytes;
    });
    assert.deepStrictEqual(wrong, []);
  });

  it("lists every file of the third-party cases", () => {
    const listed = new Set(manifest.items.map((item) => item.storage.location));
    const unlisted = cases
      .filter((testCase) => /^(planted|qkd)-/u.test(testCase.id))
      .flatMap((testCase) =>
        readdirSync(join(testCase.dir, "files"), {
          recursive: true,
          withFileTypes: true,
        })
          .filter((entry) => entry.isFile())
          .map((entry) =>
            relative(REPO_DIR, join(entry.parentPath, entry.name)).replaceAll(
              "\\",
              "/",
            ),
          ),
      )
      .filter((path) => !listed.has(path));
    assert.deepStrictEqual(unlisted, []);
  });
});

await describe("the committed baseline", () => {
  const baseline = readJson("baseline.json");

  it("gives a reason for every entry", () => {
    assert.deepStrictEqual(
      baseline.entries.filter(
        (entry) => !entry.reason || entry.reason === "TODO",
      ),
      [],
    );
  });
});
