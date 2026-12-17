/**
 * Guards the amount of work the TypeScript checker does for lib/cli/index.js.
 *
 * createMultiXBom used to run one block per ecosystem, each reassigning an
 * untyped `let components = []` with concat. TypeScript's control-flow
 * analysis of that shape doubles with every block, so checking the file took
 * minutes and gigabytes in TypeScript 6 and 7, for editors, for `tsc
 * --checkJs` and for tools such as atom's astgen that type cdxgen's own
 * source (issue #4705). The test runs `tsc --checkJs --extendedDiagnostics`
 * and reads the counts of types and type instantiations from its report.
 * Those counts do not depend on the speed of the machine, and they grow
 * explosively when the pattern returns. The bounds are about three times the
 * counts of the fixed code. The spawn timeout only stops a checker that hangs.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { assert, describe, it, log } from "poku";

const indexFile = join(dirname(fileURLToPath(import.meta.url)), "index.js");
// Hang guard for the spawned checker; the test does not assert on elapsed time.
const HANG_GUARD_MS = 180000;
// The fixed code reports about 184000 types and 179000 instantiations.
const MAX_TYPES = 550000;
const MAX_INSTANTIATIONS = 540000;

const countOf = (output, label) => {
  const match = new RegExp(`^${label}:\\s+(\\d+)`, "m").exec(output);
  return match ? Number(match[1]) : undefined;
};

// TypeScript 7 ships tsc as a native binary behind a node launcher. Running
// the binary itself means the hang guard stops the checker on every platform;
// on Windows the launcher runs it as a child that a timeout would leave behind.
const findTsc = async () => {
  let packageDir;
  try {
    const require = createRequire(import.meta.url);
    packageDir = dirname(require.resolve("typescript/package.json"));
  } catch {
    return undefined;
  }
  try {
    const { default: getExePath } = await import(
      pathToFileURL(join(packageDir, "lib", "getExePath.js")).href
    );
    return { command: getExePath(), args: [] };
  } catch {
    // older layouts: fall back to the package's tsc launcher
  }
  try {
    const { bin } = JSON.parse(
      readFileSync(join(packageDir, "package.json"), "utf-8"),
    );
    const tscBin = typeof bin === "string" ? bin : bin?.tsc;
    return tscBin
      ? { command: process.execPath, args: [join(packageDir, tscBin)] }
      : undefined;
  } catch {
    return undefined;
  }
};

describe("type checking lib/cli/index.js", () => {
  it("stays within the type and instantiation bounds with checkJs", async () => {
    const tsc = await findTsc();
    if (!tsc) {
      log("typescript is not installed; skipping the type check test");
      return;
    }
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-typecheck-"));
    try {
      const tsconfigFile = join(tmpDir, "tsconfig.json");
      writeFileSync(
        tsconfigFile,
        JSON.stringify({
          files: [indexFile],
          compilerOptions: {
            allowJs: true,
            checkJs: true,
            noEmit: true,
            skipLibCheck: true,
            target: "es2024",
            module: "nodenext",
            types: [],
          },
        }),
      );
      const result = spawnSync(
        tsc.command,
        [...tsc.args, "-p", tsconfigFile, "--extendedDiagnostics"],
        {
          encoding: "utf-8",
          maxBuffer: 64 * 1024 * 1024,
          timeout: HANG_GUARD_MS,
          // tsc does not stop on SIGTERM while it is checking
          killSignal: "SIGKILL",
        },
      );
      const output = `${result.stdout}`;
      // The source is not written for strict checkJs, so tsc reports errors
      // and exits non-zero. What is asserted is that it finished and reached
      // the check, not that the file is free of errors.
      const finished =
        result.signal === null &&
        result.status !== null &&
        result.error?.code !== "ETIMEDOUT";
      // --extendedDiagnostics reports the time spent checking, and an option
      // or missing-file error (TS5xxx, TS6053) means the file was not checked
      const checkedIndex =
        /^Check time:/m.test(output) && !/error TS(5\d{3}|6053):/.test(output);
      const types = countOf(output, "Types");
      const instantiations = countOf(output, "Instantiations");
      if (!finished || !checkedIndex) {
        log(
          `tsc status ${result.status}, signal ${result.signal}, error ${result.error?.message || "none"}`,
        );
        log(`${result.stderr || result.stdout}`.slice(0, 2000));
      }
      assert.ok(finished, "tsc finishes");
      assert.ok(checkedIndex, "tsc reports on lib/cli/index.js");
      log(`tsc created ${types} types and ${instantiations} instantiations`);
      assert.ok(
        types !== undefined && types < MAX_TYPES,
        `tsc created ${types} types, expected fewer than ${MAX_TYPES}`,
      );
      assert.ok(
        instantiations !== undefined && instantiations < MAX_INSTANTIATIONS,
        `tsc made ${instantiations} instantiations, expected fewer than ${MAX_INSTANTIATIONS}`,
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
