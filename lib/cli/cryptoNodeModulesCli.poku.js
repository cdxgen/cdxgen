// End-to-end check, through bin/cdxgen.js, that the crypto-specific
// library-internals option never changes the plain SBOM (issue 4963). The
// first version of that option reused the generic includeNodeModulesDir
// option with a yargs default of false, which switched off node_modules
// discovery for npm without a lockfile, for PHP and for Ruby and emptied
// the SBOM of such projects. The option now has its crypto-specific name
// and no default, so a project that only wants a BOM keeps finding its
// packages.

import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

const BIN = resolve("bin", "cdxgen.js");

// A project with no lockfile: the npm scan has to walk node_modules to find
// leftpad, the PHP scan reads the composer.lock parked inside it, and the
// Ruby scan picks up the gemspec next to it. Every one of those walks skips
// node_modules when the old default of false leaks into the generic option.
function buildProject() {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-crypto-nm-"));
  const projectDir = join(dir, "project");
  const libDir = join(projectDir, "node_modules", "leftpad");
  mkdirSync(libDir, { recursive: true });
  writeFileSync(
    join(projectDir, "package.json"),
    `${JSON.stringify({ name: "a1-fixture", version: "1.0.0" }, null, 2)}\n`,
  );
  writeFileSync(
    join(libDir, "package.json"),
    `${JSON.stringify({ name: "leftpad", version: "1.0.0", main: "index.js" }, null, 2)}\n`,
  );
  writeFileSync(join(libDir, "index.js"), "module.exports = (s) => s;\n");
  writeFileSync(
    join(libDir, "composer.lock"),
    JSON.stringify({
      _readme: ["This file locks the dependencies"],
      packages: [{ name: "symfony/polyfill-mbstring", version: "1.31.0" }],
      "packages-dev": [],
    }),
  );
  writeFileSync(
    join(libDir, "leftpad.gemspec"),
    [
      "Gem::Specification.new do |s|",
      '  s.name = "leftpad-gem"',
      '  s.version = "0.2.0"',
      '  s.summary = "test fixture gem"',
      "end",
      "",
    ].join("\n"),
  );
  return { dir, projectDir };
}

const purls = (bomFile) =>
  JSON.parse(readFileSync(bomFile, "utf-8")).components?.map(
    (component) => component.purl,
  ) ?? [];

describe("the crypto node_modules option leaves the plain SBOM alone", () => {
  it("finds the npm, PHP and Ruby packages of a lockfile-less project", () => {
    const { dir, projectDir } = buildProject();
    const bomFile = join(dir, "bom.json");
    try {
      const result = spawnSync(
        process.execPath,
        [BIN, "--no-install-deps", "-o", bomFile, "."],
        {
          cwd: projectDir,
          encoding: "utf-8",
          env: {
            ...process.env,
            CDXGEN_NO_CACHE: "true",
            CDXGEN_LOG_LEVEL: "silent",
            CDXGEN_FETCH_PKG_METADATA: "false",
          },
          timeout: 120000,
        },
      );
      assert.equal(
        result.status,
        0,
        `cdxgen exited ${result.status}: ${result.stderr}`,
      );
      const found = purls(bomFile);
      assert.ok(
        found.includes("pkg:npm/leftpad@1.0.0"),
        `npm package missing: ${JSON.stringify(found)}`,
      );
      assert.ok(
        found.includes("pkg:composer/symfony/polyfill-mbstring@1.31.0"),
        `composer package missing: ${JSON.stringify(found)}`,
      );
      assert.ok(
        found.includes("pkg:gem/leftpad-gem@0.2.0"),
        `gem missing: ${JSON.stringify(found)}`,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps library internals out of the crypto scan unless the option asks for them", () => {
    const { dir, projectDir } = buildProject();
    const bomFile = join(dir, "bom-cbom.json");
    try {
      const result = spawnSync(
        process.execPath,
        [BIN, "cbom", "--no-install-deps", "-o", bomFile, "."],
        {
          cwd: projectDir,
          encoding: "utf-8",
          env: {
            ...process.env,
            CDXGEN_NO_CACHE: "true",
            CDXGEN_LOG_LEVEL: "silent",
            CDXGEN_FETCH_PKG_METADATA: "false",
          },
          timeout: 120000,
        },
      );
      assert.equal(
        result.status,
        0,
        `cbom exited ${result.status}: ${result.stderr}`,
      );
      const cryptoAssets = JSON.parse(readFileSync(bomFile, "utf-8"))
        .components?.filter(
          (component) => component.type === "cryptographic-asset",
        )
        .map((component) => component["bom-ref"]);
      assert.ok(
        !cryptoAssets.some((ref) => ref.includes("leftpad")),
        `the library's crypto use leaked to the application: ${JSON.stringify(cryptoAssets)}`,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
