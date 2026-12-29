import { readFileSync } from "node:fs";
import path from "node:path";

import { assert, describe, it } from "poku";

import { isKnownProjectType } from "../core/projectConfig.js";
import {
  describeArgumentProblems,
  findUnknownOptions,
  suggestName,
} from "./argumentChecks.js";

const OPTIONS = new Set([
  "output",
  "o",
  "type",
  "t",
  "install-deps",
  "installDeps",
  "server-url",
  "exclude-type",
  "excludeType",
  "help",
]);

function problems(argv, args = {}, positionals = { max: 1 }) {
  return describeArgumentProblems({
    command: "cdxgen",
    argv,
    args: { _: [], ...args },
    optionNames: OPTIONS,
    positionals,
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

  it("never returns the value of an unknown option", () => {
    assert.deepStrictEqual(
      findUnknownOptions(["--api-kye=secret", "-zsecret"], OPTIONS),
      [{ option: "--api-kye" }, { option: "-zsecret" }],
    );
  });

  it("asks for a space when a value is written against a short option", () => {
    assert.deepStrictEqual(findUnknownOptions(["-tjava"], OPTIONS), [
      { option: "-t", glued: true },
    ]);
    assert.match(problems(["-tjava"])[0], /space between -t and its value/);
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

  it("says that cbom is a command and not a project type", () => {
    const [message] = problems([], { type: ["cbom"] });
    assert.match(message, /run cbom, or add --include-crypto/);
    assert.doesNotMatch(message, /hbom/);
  });

  it("names the paths that cannot be used", () => {
    assert.strictEqual(
      problems([], { _: ["a", "b", "c"] })[0],
      "cdxgen takes one path. Not used: 'b', 'c'.",
    );
    assert.strictEqual(
      problems([], { _: ["a"] }, { max: 0 })[0],
      "cdxgen takes no path. Not used: 'a'.",
    );
    assert.match(
      problems(
        [],
        { _: ["diagnostic"] },
        { max: 1, commands: ["diagnostics"] },
      )[0],
      /Unknown cdxgen command 'diagnostic'\. Did you mean 'diagnostics'\?/,
    );
  });

  it("escapes control characters in what it quotes", () => {
    const [message] = problems([], { _: ["a", "b\u001b[31m"] });
    assert.ok(!message.includes("\u001b"));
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
