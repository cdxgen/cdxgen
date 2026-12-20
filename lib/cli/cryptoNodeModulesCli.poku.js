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
        [BIN, "--include-crypto", "--no-install-deps", "-o", bomFile, "."],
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

// A project with one crypto use of its own and one inside an installed
// package: with CDXGEN_INCLUDE_CRYPTO_NODE_MODULES=true the source crypto
// scan attributes the library use to the package that owns the file, as a
// provides row per package purl, and the BOM has to carry that row whatever
// decided the project type (issue 4963). The lockfile has lockfileVersion
// 3, the shape npm writes; without one the npm scan builds no dependency
// rows, so there would be no row to carry the attribution.
function buildCryptoProject() {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-crypto-attr-"));
  const projectDir = join(dir, "project");
  const libDir = join(projectDir, "node_modules", "tinyhash");
  mkdirSync(libDir, { recursive: true });
  writeFileSync(
    join(projectDir, "package.json"),
    `${JSON.stringify(
      {
        name: "attr-fixture",
        version: "1.0.0",
        dependencies: { tinyhash: "^1.0.0" },
      },
      null,
      2,
    )}\n`,
  );
  writeFileSync(
    join(projectDir, "package-lock.json"),
    `${JSON.stringify(
      {
        name: "attr-fixture",
        version: "1.0.0",
        lockfileVersion: 3,
        requires: true,
        packages: {
          "": {
            name: "attr-fixture",
            version: "1.0.0",
            dependencies: { tinyhash: "^1.0.0" },
          },
          "node_modules/tinyhash": { version: "1.0.0", license: "MIT" },
        },
      },
      null,
      2,
    )}\n`,
  );
  writeFileSync(
    join(projectDir, "index.js"),
    "const crypto = require('node:crypto');\nmodule.exports = () => crypto.createHash('sha256').update('x').digest('hex');\n",
  );
  writeFileSync(
    join(libDir, "package.json"),
    `${JSON.stringify({ name: "tinyhash", version: "1.0.0", main: "index.js" }, null, 2)}\n`,
  );
  writeFileSync(
    join(libDir, "index.js"),
    "const crypto = require('node:crypto');\nmodule.exports = () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n",
  );
  return { dir, projectDir };
}

const cryptoAttributionRows = (bomFile) => {
  const bom = JSON.parse(readFileSync(bomFile, "utf-8"));
  return {
    bomRefs: new Set((bom.components ?? []).map((c) => c["bom-ref"])),
    ownSha256: (bom.components ?? []).some(
      (c) =>
        c.type === "cryptographic-asset" &&
        typeof c["bom-ref"] === "string" &&
        c["bom-ref"].startsWith("crypto/algorithm/SHA-256"),
    ),
    packageRow: (bom.dependencies ?? []).find(
      (d) => d.ref === "pkg:npm/tinyhash@1.0.0",
    ),
  };
};

describe("the library attribution row survives the project type decision", () => {
  it("gives the package row its provides entries with -t js and with the type auto-detected", () => {
    const { dir, projectDir } = buildCryptoProject();
    try {
      for (const typeArgs of [["-t", "js"], []]) {
        const label = typeArgs.join(" ") || "auto-detected";
        const bomFile = join(dir, `bom-${typeArgs.join("-") || "auto"}.json`);
        const result = spawnSync(
          process.execPath,
          [
            BIN,
            ...typeArgs,
            "--include-crypto",
            "--no-install-deps",
            "-o",
            bomFile,
            ".",
          ],
          {
            cwd: projectDir,
            encoding: "utf-8",
            env: {
              ...process.env,
              CDXGEN_INCLUDE_CRYPTO_NODE_MODULES: "true",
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
          `cdxgen (${label}) exited ${result.status}: ${result.stderr}`,
        );
        const { bomRefs, ownSha256, packageRow } =
          cryptoAttributionRows(bomFile);
        assert.ok(
          ownSha256,
          `the application's own SHA-256 use is missing (${label})`,
        );
        assert.ok(packageRow, `the tinyhash row is missing (${label})`);
        assert.ok(
          Array.isArray(packageRow.provides) && packageRow.provides.length,
          `the tinyhash row carries no provides (${label}): ${JSON.stringify(packageRow)}`,
        );
        for (const ref of packageRow.provides) {
          assert.ok(
            bomRefs.has(ref),
            `the provides ref ${ref} names no component of the BOM (${label})`,
          );
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
