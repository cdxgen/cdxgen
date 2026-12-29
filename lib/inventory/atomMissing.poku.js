// A scan that needs atom and cannot start it has to say so: it used to finish
// with no components and no message.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { getNotes } from "../core/notes.js";
import { resetRunState } from "../core/runState.js";

const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-atom-missing-"));
process.on("exit", () => rmSync(workDir, { recursive: true, force: true }));

const runWithoutAtom = async (mocks, atomCmd) => {
  const { executeAtomDetailed } = await esmock("./atomUtils.js", mocks);
  resetRunState();
  const originalWarn = console.warn;
  const originalAtomCmd = process.env.ATOM_CMD;
  console.warn = () => undefined;
  process.env.ATOM_CMD = atomCmd;
  try {
    const outcomes = [1, 2].map(() =>
      executeAtomDetailed(workDir, ["usages", "-l", "js", workDir]),
    );
    const warnings = getNotes().map((note) => note.subject || "");
    return { outcomes, warnings };
  } finally {
    console.warn = originalWarn;
    if (originalAtomCmd === undefined) {
      delete process.env.ATOM_CMD;
    } else {
      process.env.ATOM_CMD = originalAtomCmd;
    }
  }
};

const assertMissing = ({ outcomes, warnings }, text) => {
  assert.deepStrictEqual(outcomes[0], { ran: false, ok: false });
  const missing = warnings.filter((warning) => warning.includes(text));
  assert.strictEqual(missing.length, 1, warnings.join("\n"));
};

await describe("a missing atom", async () => {
  await it("is reported once when it cannot be spawned", async () => {
    assertMissing(
      await runWithoutAtom({}, "cdxgen-no-such-atom"),
      "atom was not found",
    );
  });

  await it("is not looked for outside PATH by an executable", async () => {
    const mocks = {
      "../core/packagesRoot.js": {
        isStandaloneExecutable: true,
        packagesRoot: workDir,
      },
    };
    assertMissing(
      await runWithoutAtom(mocks, "cdxgen-no-such-atom"),
      "atom was not found",
    );
    assertMissing(
      await runWithoutAtom(mocks, "cdxgen-no-such-node atom.js"),
      "atom was not found",
    );
  });
});
