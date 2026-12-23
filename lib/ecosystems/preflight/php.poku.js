import process from "node:process";

import { assert, describe, it } from "poku";

import { preflight } from "./nativeTestKit.poku.js";
import "./php.js";

const update = ["update", "--no-install", "--ignore-platform-reqs"];
const CORP = { type: "composer", url: "https://registry.corp.invalid" };
const PUB = { type: "composer", url: "https://packages.example" };
const OFF = { "packagist.org": false };

const CASES = [
  ["packagist alone", [], "unsafe"],
  ["packagist turned off", [CORP, OFF], "safe"],
  [
    "packagist turned off in the object form",
    { "packagist.org": false, corp: CORP },
    "safe",
  ],
  // Composer goes on to packagist when the canonical repository lacks the
  // package.
  ["canonical with only", [{ ...CORP, only: ["cdxcanary/*"] }], "unsafe"],
  [
    "packagist.org redefined to exclude the internal names",
    {
      corp: CORP,
      "packagist.org": {
        type: "composer",
        url: "https://repo.packagist.org",
        exclude: ["cdxcanary/*"],
      },
    },
    "made-safe",
  ],
  ["a trusted repository beside packagist", [CORP], "unsafe"],
  [
    "a public repository that excludes them",
    [{ ...PUB, exclude: ["cdxcanary/*"] }, OFF],
    "made-safe",
  ],
  [
    "a public repository limited to others",
    [{ ...PUB, only: ["acme/*"] }, OFF],
    "made-safe",
  ],
  [
    "a second public repository",
    [{ ...CORP, only: ["acme/*"] }, PUB, OFF],
    "unsafe",
  ],
  [
    "a repository written without a scheme is a host",
    [{ type: "composer", url: "packages.example/x" }, OFF],
    "unsafe",
  ],
  [
    "a version control repository is its own address",
    [{ type: "vcs", url: "https://github.com/a/b" }, OFF],
    "safe",
  ],
];

describe("composer pre-flight", () => {
  for (const [label, repositories, expected] of CASES) {
    it(label, () => {
      const { verdict, env, args } = preflight("composer", update, {
        patterns: "cdxcanary/",
        project: { "composer.json": { repositories } },
      });
      // A run that is not refused is one with plugins and scripts off.
      assert.strictEqual(
        verdict,
        expected === "unsafe" ? "unsafe" : "made-safe",
      );
      // The audit sends every name to each repository that offers one.
      assert.strictEqual(
        env?.COMPOSER_POLICY,
        expected === "made-safe" ? "0" : undefined,
      );
      assert.deepStrictEqual(
        args,
        expected === "unsafe"
          ? undefined
          : [...update, "--no-plugins", "--no-scripts"],
      );
    });
  }

  it("merges the repositories of COMPOSER_HOME", () => {
    const file =
      process.platform === "win32"
        ? "Composer/config.json"
        : ".composer/config.json";
    const home = {
      [file]: {
        repositories: { "packagist.org": PUB, x: PUB },
      },
    };
    const project = { "composer.json": { repositories: [CORP, OFF] } };
    assert.strictEqual(
      preflight("composer", update, { home, project }).verdict,
      "unsafe",
    );
    const replaced = {
      [file]: { repositories: { "packagist.org": PUB } },
    };
    assert.strictEqual(
      preflight("composer", update, { home: replaced, project }).verdict,
      "made-safe",
    );
  });

  it("reads the XDG directory before ~/.composer, as composer does", () => {
    if (process.platform === "win32") {
      return;
    }
    const home = {
      ".composer/config.json": { repositories: [OFF] },
      ".config/composer/config.json": { repositories: [PUB] },
    };
    const project = { "composer.json": { repositories: [CORP, OFF] } };
    assert.strictEqual(
      preflight("composer", update, { home, project }).verdict,
      "unsafe",
    );
  });

  it("is not safe for a shell line, whose plugins it cannot turn off", () => {
    assert.strictEqual(
      preflight("sh", ["-c", "composer update"], {
        project: { "composer.json": { repositories: [CORP, OFF] } },
      }).verdict,
      "unsafe",
    );
  });

  it("is safe without a network and unsafe for what it cannot check", () => {
    assert.strictEqual(
      preflight("composer", update, { env: { COMPOSER_DISABLE_NETWORK: "1" } })
        .verdict,
      "safe",
    );
    assert.strictEqual(
      preflight("composer", update, {
        env: { COMPOSER_DISABLE_NETWORK: "0" },
        project: { "composer.json": {} },
      }).verdict,
      "unsafe",
    );
    for (const project of [{}, { "composer.json": "{" }]) {
      assert.strictEqual(
        preflight("composer", update, { project }).verdict,
        "unsafe",
      );
    }
    assert.strictEqual(
      preflight("composer", ["create-project", "a/b"]).verdict,
      "unsafe",
    );
  });
});
