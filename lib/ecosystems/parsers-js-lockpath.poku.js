import { createRequire } from "node:module";
import path from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { getNotes } from "../core/notes.js";
import { resetRunState } from "../core/runState.js";

// This file runs in its own poku process on purpose: it captures
// console.warn globally to assert the one-warning-per-lockfile reporting of
// lockfile paths outside the project (issue #3816), which cannot be done
// safely in a file whose other tests run interleaved.

const require = createRequire(import.meta.url);

const MALICIOUS_LOCK = path.join(
  "test",
  "data",
  "package-json",
  "malicious-path",
  "package-lock.json",
);

const captureOutsidePathNotes = async (secure) => {
  resetRunState();
  const { parsePkgLock } = await esmock("./parsers-js.js", {
    "../core/activity.js": { isSecureMode: secure },
    "../core/buildLedger.js": { recordDegradation: () => undefined },
  });
  await parsePkgLock(MALICIOUS_LOCK);
  return getNotes().filter((note) =>
    ["CDX1316", "CDX1317"].includes(note.code),
  );
};

describe("npm lockfile outside-path reporting", () => {
  // One test on purpose: both modes reset the notes, so they must not
  // run interleaved.
  it("warns once per lockfile, keeping entries by default and omitting them in secure mode", async () => {
    const kept = await captureOutsidePathNotes(false);
    assert.deepStrictEqual(kept.length, 1);
    assert.strictEqual(kept[0].code, "CDX1317");
    assert.strictEqual(kept[0].severity, "security");
    assert.ok(kept[0].subject.includes("evil-pkg"), kept[0].subject);

    const omitted = await captureOutsidePathNotes(true);
    assert.deepStrictEqual(omitted.length, 1);
    assert.strictEqual(omitted[0].code, "CDX1316");
    assert.ok(omitted[0].subject.includes("evil-pkg"), omitted[0].subject);
  });

  it("records the js.lockfile-unsafe-path remediation in the catalog", () => {
    const remediations = require("../../data/remediations.json");
    const entry = remediations["js.lockfile-unsafe-path"];
    assert.ok(entry, "catalog entry missing");
    assert.strictEqual(entry.ecosystem, "npm");
  });
});
