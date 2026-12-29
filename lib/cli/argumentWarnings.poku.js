import { readFileSync } from "node:fs";
import path from "node:path";

import { assert, describe, it } from "poku";

import {
  isKnownProjectType,
  knownProjectTypeNames,
} from "../core/projectConfig.js";
import {
  describeArgumentProblems,
  findUnknownOptions,
  suggestName,
} from "./argumentWarnings.js";

const OPTIONS = new Set([
  "output",
  "o",
  "type",
  "t",
  "install-deps",
  "installDeps",
  "server-url",
  "help",
]);

function problems(argv, args = {}) {
  return describeArgumentProblems({
    argv,
    args: { _: [], ...args },
    optionNames: OPTIONS,
    projectTypeNames: knownProjectTypeNames(),
  });
}

describe("findUnknownOptions()", () => {
  it("accepts every spelling of a declared option", () => {
    assert.deepStrictEqual(
      findUnknownOptions(
        [
          "--output=x",
          "-o",
          "x",
          "-ox.json",
          "--installDeps",
          "--no-install-deps",
          "--no-installDeps",
          "--serverUrl",
          "-",
          "-1",
          "--",
          "--anything",
        ],
        OPTIONS,
      ),
      [],
    );
  });

  it("accepts options that a helper reads", () => {
    assert.deepStrictEqual(
      findUnknownOptions(
        [
          "--golem-tests",
          "--rusiDeps",
          "--trace-cmd",
          "--privileged",
          "--no-command-enrichment",
        ],
        OPTIONS,
      ),
      [],
    );
  });

  it("never returns the value of an unknown option", () => {
    assert.deepStrictEqual(
      findUnknownOptions(["--api-kye=secret", "-zsecret"], OPTIONS),
      ["--api-kye", "-z"],
    );
  });
});

describe("suggestName()", () => {
  it("finds a close name and leaves a distant one alone", () => {
    assert.strictEqual(suggestName("ouput", OPTIONS), "output");
    assert.strictEqual(suggestName("otuput", OPTIONS), "output");
    assert.strictEqual(suggestName("jva", ["js", "java"]), "java");
    assert.strictEqual(suggestName("bogus-flag", OPTIONS), undefined);
    assert.strictEqual(suggestName("x".repeat(5000), OPTIONS), undefined);
  });
});

describe("describeArgumentProblems()", () => {
  it("says nothing about a correct command line", () => {
    assert.deepStrictEqual(
      problems(["-t", "java,js", "-o", "x", "."], {
        type: ["java,js", "ruby3.4.1", "gradle8.14"],
        excludeType: ["python"],
        _: ["."],
      }),
      [],
    );
  });

  it("suggests an option and keeps its negation", () => {
    const [first, second] = problems(["--ouput", "x", "--no-instal-deps"]);
    assert.match(first, /Unknown option --ouput\..*Did you mean --output\?/);
    assert.match(second, /Did you mean --no-install-deps\?/);
  });

  it("reports an unknown project type once", () => {
    const messages = problems([], { type: ["jva,js"], excludeType: ["jva"] });
    assert.strictEqual(messages.length, 1);
    assert.match(messages[0], /'jva' in --type\. Did you mean 'java'\?/);
    assert.match(
      problems([], { excludeType: "Python" })[0],
      /'Python' in --exclude-type\. Did you mean 'python'\?/,
    );
  });

  it("names the paths that are not scanned", () => {
    assert.match(
      problems([], { _: ["a", "b", "c"] })[0],
      /^Only 'a' is scanned\..*these arguments are not used: 'b', 'c'\.$/,
    );
  });
});

it("knows every project type the documentation lists", () => {
  const table = readFileSync(
    path.resolve(import.meta.dirname, "..", "..", "docs", "PROJECT_TYPES.md"),
    "utf8",
  );
  const listed = table
    .split("\n")
    .filter((line) => line.startsWith("| "))
    .flatMap((line) => line.split("|")[2]?.match(/`[^`]+`/g) || [])
    .map((name) => name.slice(1, -1))
    // A pattern such as ruby* stands for the versioned names.
    .filter((name) => !name.endsWith("*"));
  assert.ok(listed.length > 100);
  assert.deepStrictEqual(
    listed.filter((name) => !isKnownProjectType(name)),
    [],
  );
});
