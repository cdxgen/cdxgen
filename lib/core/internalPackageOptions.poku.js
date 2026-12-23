import { readFileSync } from "node:fs";

import { assert, describe, it } from "poku";

import {
  INTERNAL_PACKAGE_OPTIONS,
  internalPackageOptions,
} from "./internalPackageOptions.js";
import {
  createPackagePolicy,
  INTERNAL_PACKAGE_ERROR_CODE,
  INTERNAL_PATTERN_ERROR_CODE,
} from "./packagePolicy.js";

describe("internalPackageOptions()", () => {
  it("keeps every operator value apart from the project's", () => {
    const options = internalPackageOptions({
      argv: [
        "--internal-package-prefix",
        "one-",
        "--internalPackagePrefix=two-",
        "--internal-registry",
        "npm.corp.invalid",
        "--internal-package-policy",
        "strict",
        "--no-internal-package-detect",
        ".",
        "--",
        "--internal-package-prefix",
        "ignored-",
      ],
      projectConfig: {
        internalPackagePrefix: ["project-"],
        "internal-package-policy": "metadata-only",
      },
    });
    assert.deepStrictEqual(options.internalPackagePrefix, ["one-", "two-"]);
    assert.strictEqual(options.internalPackageDetect, false);
    const policy = createPackagePolicy({ options, env: {} });
    assert.strictEqual(policy.level, "strict");
    for (const name of ["one-x", "two-x", "project-x"]) {
      assert.ok(policy.isInternal(name), name);
    }
    assert.ok(!policy.isInternal("ignored-x"));
    assert.ok(policy.isTrustedHost("npm.corp.invalid"));
  });

  it("refuses a flag without a value", () => {
    assert.throws(
      () =>
        createPackagePolicy({
          options: internalPackageOptions({
            argv: ["--internal-package-prefix"],
          }),
          env: {},
        }),
      /E_PATTERN_EMPTY/,
    );
  });
});

describe("documentation", () => {
  const read = (path) =>
    readFileSync(new URL(`../../${path}`, import.meta.url), "utf-8");

  it("lists every CDXGEN_INTERNAL_* variable in docs/ENV.md", () => {
    const documented = read("docs/ENV.md");
    const variables = new Set(
      [
        ...read("lib/core/packagePolicy.js").matchAll(
          /CDXGEN_INTERNAL_[A-Z_]+[A-Z]/g,
        ),
      ].map((match) => match[0]),
    );
    variables.delete(INTERNAL_PACKAGE_ERROR_CODE);
    variables.delete(INTERNAL_PATTERN_ERROR_CODE);
    for (const option of Object.keys(INTERNAL_PACKAGE_OPTIONS)) {
      if (option.startsWith("internal-")) {
        variables.add(`CDXGEN_${option.toUpperCase().replaceAll("-", "_")}`);
      }
    }
    assert.ok(variables.size >= 5);
    for (const variable of variables) {
      assert.ok(documented.includes(variable), variable);
    }
  });

  it("lists every option in docs/CLI.md", () => {
    const documented = read("docs/CLI.md");
    for (const option of Object.keys(INTERNAL_PACKAGE_OPTIONS)) {
      assert.ok(documented.includes(option), option);
    }
  });
});
