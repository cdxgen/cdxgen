#!/usr/bin/env node
// Prepares a staging directory for an ahead-of-time Bun build, in which no
// package may be left external: a single external package, or
// --aot-allow-code-from-disk, lets every import of the executable load code
// from the directory it runs in.
//
// An optional package that the profile leaves out is replaced by a stub that
// throws what a missing package throws, so cdxgen reports it as not installed.
// The script then resolves the entry point and fails on any import that Bun
// would not compile in, which catches a new optional package without a stub.
//
// Usage: node bun-standalone-stubs.mjs <staging dir> <entry point> <bun>

import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { isBuiltin } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

// Packages that Bun supplies itself, so that an import of them reads nothing
// from disk although the metafile reports it as external.
const BUN_BUILTIN_PACKAGES = new Set(["undici"]);

// Imported by name when present, but only development dependencies of cdxgen.
const DEVELOPMENT_PACKAGES = ["ajv", "ajv-formats"];

/**
 * Write a stub for every optional package that is not installed.
 *
 * @param {string} stagingDir Staging directory with node_modules
 * @param {Object} packageJson cdxgen's package.json
 * @returns {string[]} Names of the stubbed packages
 */
export function writeStubs(stagingDir, packageJson) {
  const names = [
    ...Object.keys(packageJson.optionalDependencies || {}),
    ...DEVELOPMENT_PACKAGES,
  ].filter((name) => !name.startsWith("@cdxgen/cdxgen-plugins-bin"));
  const stubbed = [];
  for (const name of names) {
    const directory = path.join(stagingDir, "node_modules", ...name.split("/"));
    if (existsSync(path.join(directory, "package.json"))) {
      continue;
    }
    mkdirSync(directory, { recursive: true });
    // No version, so that the stub is not recorded in the SBOM of the binary.
    writeFileSync(
      path.join(directory, "package.json"),
      `${JSON.stringify({ name, exports: { ".": "./index.cjs", "./*": "./index.cjs" } })}\n`,
    );
    writeFileSync(
      path.join(directory, "index.cjs"),
      `const error = new Error(${JSON.stringify(`Cannot find package '${name}'`)});\nerror.code = "ERR_MODULE_NOT_FOUND";\nthrow error;\n`,
    );
    stubbed.push(name);
  }
  return stubbed;
}

/**
 * The imports of a Bun metafile that would not be compiled in. A relative
 * specifier is skipped: Bun reports one as external when it drops an unused
 * re-export, and from a module of the executable it can only name a path
 * inside the executable.
 *
 * @param {Object} metafile Parsed metafile
 * @returns {string[]} "importer -> specifier" lines
 */
export function unresolvedImports(metafile) {
  const found = [];
  for (const [file, { imports = [] }] of Object.entries(metafile.inputs)) {
    for (const { path: specifier, external } of imports) {
      if (
        external &&
        !specifier.startsWith(".") &&
        !isBuiltin(specifier) &&
        specifier !== "bun" &&
        !specifier.startsWith("bun:") &&
        !BUN_BUILTIN_PACKAGES.has(specifier)
      ) {
        found.push(`${file} -> ${specifier}`);
      }
    }
  }
  return found;
}

function main([stagingDir, entryPoint, bun]) {
  const packageJson = JSON.parse(
    readFileSync(path.join(stagingDir, "package.json"), "utf8"),
  );
  // The staging package.json no longer lists what the profile leaves out.
  const repository = JSON.parse(
    readFileSync(new URL("../../package.json", import.meta.url), "utf8"),
  );
  const stubbed = writeStubs(stagingDir, {
    ...packageJson,
    optionalDependencies: repository.optionalDependencies,
  });
  console.log(`Stubbed for Bun: ${stubbed.join(", ") || "nothing"}.`);

  const scratch = mkdtempSync(path.join(tmpdir(), "cdxgen-bun-resolve-"));
  try {
    const config = path.join(scratch, "bunfig.toml");
    const metafile = path.join(scratch, "metafile.json");
    writeFileSync(config, "");
    const result = spawnSync(
      path.resolve(bun),
      [
        `--config=${config}`,
        "--no-env-file",
        "build",
        "--target=bun",
        `--metafile=${metafile}`,
        `--outfile=${path.join(scratch, "out.js")}`,
        entryPoint,
      ],
      { cwd: stagingDir, encoding: "utf8" },
    );
    if (result.status !== 0) {
      console.error(result.stderr || result.error?.message);
      process.exitCode = 1;
      return;
    }
    const missing = unresolvedImports(
      JSON.parse(readFileSync(metafile, "utf8")),
    );
    if (missing.length) {
      console.error(
        `These imports would not be compiled into ${entryPoint}:\n  ${missing.join("\n  ")}`,
      );
      process.exitCode = 1;
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2));
}
