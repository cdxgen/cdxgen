// A scan given a relative directory keeps internal:SrcFile paths that are
// already relative to that directory (issue 4964).

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { applyMetadata } from "./postgen.js";

describe("source file paths of a relative scan (issue 4964)", () => {
  const srcFileAfter = (value, scanned) =>
    applyMetadata(
      {
        components: [
          {
            name: "k",
            type: "cryptographic-asset",
            properties: [{ name: "internal:SrcFile", value }],
          },
        ],
        metadata: { properties: [] },
      },
      {},
      scanned,
    ).components[0].properties[0].value;

  it("keeps a path that is already relative to the scanned directory", () => {
    const parent = mkdtempSync(join(tmpdir(), "cdxgen-srcfile-"));
    const tree = join(parent, "r");
    mkdirSync(join(tree, "keystores"), { recursive: true });
    writeFileSync(join(tree, "keystores", "noextension"), "");
    const previous = process.cwd();
    process.chdir(parent);
    try {
      for (const scanned of ["r", tree]) {
        assert.equal(
          srcFileAfter("keystores/noextension", scanned),
          "keystores/noextension",
        );
      }
      // A path relative to the working directory is still made relative to
      // the scanned directory.
      assert.equal(
        srcFileAfter("r/keystores/noextension", "r"),
        join("keystores", "noextension"),
      );
    } finally {
      process.chdir(previous);
      rmSync(parent, { recursive: true, force: true });
    }
  });
});
