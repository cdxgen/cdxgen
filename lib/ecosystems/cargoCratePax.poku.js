import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";

import { assert, it } from "poku";

import { rawArchive, rawEntry, rawPax } from "../../test/helpers/rawTar.js";
import { readCrateArchiveValues } from "./cargoCache.js";

// The archive is written by hand, because the entries state a size that is
// smaller than their content, which the tar package does not write.

const manifest = '[package]\nname = "n"\nversion = "1.0.0"\n';

// A PAX header of the entry states its size, and a global one may state a size
// for every entry that follows.
const crate = (root, name, content, { global = false, size } = {}) => {
  const data = Buffer.from(content);
  const crateFile = join(root, `${name}-1.0.0.crate`);
  writeFileSync(
    crateFile,
    gzipSync(
      rawArchive([
        ...(global ? [rawPax({ size: 1 }, true)] : []),
        rawPax({ size: size ?? data.length }),
        rawEntry({ path: `${name}-1.0.0/Cargo.toml` }, data),
      ]),
    ),
  );
  return crateFile;
};

it("a crate whose PAX headers misstate the size of the manifest is read within the bound", async () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-crate-pax-"));
  try {
    const small = await readCrateArchiveValues(
      crate(root, "small", `${manifest}description = "d"\n`),
      "small",
      "1.0.0",
    );
    assert.strictEqual(small.values.description, "d");
    const large = await readCrateArchiveValues(
      crate(
        root,
        "large",
        `${manifest}description = "${"d".repeat(2 * 1024 * 1024)}"\n`,
      ),
      "large",
      "1.0.0",
    );
    assert.strictEqual(large, undefined, "an entry past the bound is not read");
    // The tar package refuses an archive with a size in a global PAX header,
    // and an entry that states less than it holds delivers what it states.
    for (const [name, options] of [
      ["global", { global: true }],
      ["understated", { size: 1 }],
    ]) {
      assert.strictEqual(
        await readCrateArchiveValues(
          crate(root, name, `${manifest}description = "d"\n`, options),
          name,
          "1.0.0",
        ),
        undefined,
        name,
      );
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
