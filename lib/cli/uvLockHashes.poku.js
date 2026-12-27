import { spawnSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { parseToml } from "../core/toml.js";
import { validateBom } from "../validator/bomValidator.js";

const repoRoot = join(import.meta.dirname, "..", "..");

// Every registry file of the lock file, as its url and CycloneDX hash
const lockedFiles = (lockFile) =>
  parseToml(readFileSync(lockFile, "utf-8"))
    .package.flatMap((pkg) => [pkg.sdist, ...(pkg.wheels || [])])
    .filter((file) => file?.url)
    .map((file) => `${file.url} SHA-256 ${file.hash.split(":")[1]}`)
    .sort();

describe("uv.lock hashes in the generated BOM", () => {
  for (const specVersion of ["1.6", "1.7", "2.0"]) {
    it(`match the lock file at spec version ${specVersion}`, async () => {
      const dir = mkdtempSync(join(tmpdir(), "cdxgen-uv-hashes-"));
      try {
        for (const file of ["uv.lock", "pyproject.toml"]) {
          copyFileSync(
            join(repoRoot, "test", "data", "uv-root-repro", file),
            join(dir, file),
          );
        }
        const output = join(dir, "bom.json");
        const result = spawnSync(
          process.execPath,
          [
            join(repoRoot, "bin", "cdxgen.js"),
            "-t",
            "python",
            "--no-install-deps",
            "--spec-version",
            specVersion,
            "-o",
            output,
            dir,
          ],
          { encoding: "utf-8", timeout: 120000 },
        );
        assert.strictEqual(result.status, 0, result.stderr);
        const bomJson = JSON.parse(readFileSync(output, "utf-8"));
        // CycloneDX 2.0 lists components under inventories
        const components =
          bomJson.components ||
          bomJson.inventories.flatMap(
            (inventory) => inventory.components || [],
          );
        const emitted = components
          .flatMap((component) => component.externalReferences || [])
          .filter((reference) => reference.type === "distribution")
          .flatMap((reference) =>
            (reference.hashes || []).map(
              (hash) => `${reference.url} ${hash.alg} ${hash.content}`,
            ),
          )
          .sort();
        const expected = lockedFiles(join(dir, "uv.lock"));
        assert.ok(expected.length);
        assert.deepStrictEqual(emitted, expected);
        assert.ok(await validateBom(bomJson));
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  }
});
