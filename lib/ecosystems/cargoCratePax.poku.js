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

// A global PAX header states a size of one byte for every entry that follows,
// and a PAX header of the entry then states its real size.
const understatedCrate = (root, name, content) => {
  const data = Buffer.from(content);
  const crateFile = join(root, `${name}-1.0.0.crate`);
  writeFileSync(
    crateFile,
    gzipSync(
      rawArchive([
        rawPax({ size: 1 }, true),
        rawPax({ size: data.length }),
        rawEntry({ path: `${name}-1.0.0/Cargo.toml` }, data),
      ]),
    ),
  );
  return crateFile;
};

it("a crate whose PAX headers understate the size of the manifest is read within the bound", async () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-crate-pax-"));
  try {
    const small = await readCrateArchiveValues(
      understatedCrate(root, "small", `${manifest}description = "d"\n`),
      "small",
      "1.0.0",
    );
    assert.strictEqual(small.values.description, "d");
    const large = await readCrateArchiveValues(
      understatedCrate(
        root,
        "large",
        `${manifest}description = "${"d".repeat(2 * 1024 * 1024)}"\n`,
      ),
      "large",
      "1.0.0",
    );
    assert.strictEqual(large, undefined, "an entry past the bound is not read");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
