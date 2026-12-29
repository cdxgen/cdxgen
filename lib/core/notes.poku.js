import { assert, describe, it } from "poku";

import { getNoteGroups, getNotes, recordNote } from "./notes.js";
import { resetRunState } from "./runState.js";
import { ui } from "./ui.js";

function capture(options, fn) {
  const chunks = [];
  ui.configure({
    stream: { write: (chunk) => chunks.push(chunk) },
    interactive: false,
    color: false,
    level: 1,
    format: "text",
    ...options,
  });
  resetRunState();
  fn();
  return chunks.join("").split("\n").filter(Boolean);
}

const goFailed = (subject) => ({
  kind: "go.mod-graph",
  ecosystem: "go",
  subject,
  message: "go mod graph command has failed",
});

await describe("recordNote()", async () => {
  await it("prints the first of a kind and counts the rest", () => {
    const lines = capture({}, () => {
      recordNote(goFailed("/a"));
      recordNote(goFailed("/b"));
      recordNote(goFailed("/b"));
    });
    assert.deepStrictEqual(lines, ["go mod graph command has failed (/a)"]);
    assert.strictEqual(getNotes().length, 3);
    assert.deepStrictEqual(getNoteGroups(), [
      {
        kind: "go.mod-graph",
        severity: "warning",
        ecosystem: "go",
        message: "go mod graph command has failed",
        action: undefined,
        count: 3,
        subjects: ["/a", "/b"],
      },
    ]);
  });

  await it("prints each one when verbose", () => {
    const lines = capture({ level: 2 }, () => {
      recordNote(goFailed("/a"));
      recordNote(goFailed("/b"));
    });
    assert.strictEqual(lines.length, 2);
  });

  await it("never folds security notes or decisions", () => {
    const lines = capture({}, () => {
      for (const subject of ["a", "b"]) {
        recordNote({
          kind: "s",
          severity: "security",
          subject,
          message: "Unsafe",
        });
        recordNote({
          kind: "d",
          severity: "error",
          subject,
          message: "Choose",
          action: "pass --x",
          decision: true,
        });
      }
    });
    assert.strictEqual(lines.length, 4);
    assert.strictEqual(lines[1], "Choose (a); pass --x");
    assert.strictEqual(getNoteGroups().length, 4);
  });

  await it("keys on kind, ecosystem and severity", () => {
    capture({}, () => {
      recordNote(goFailed("/a"));
      recordNote({ ...goFailed("/a"), ecosystem: "java" });
      recordNote({ ...goFailed("/a"), severity: "error" });
    });
    assert.strictEqual(getNoteGroups().length, 3);
  });

  await it("keeps the catalogue code in the note and its group", () => {
    resetRunState();
    recordNote({
      kind: "CDX1203",
      code: "CDX1203",
      severity: "error",
      ecosystem: "gradle",
      message: "Gradle could not start",
    });
    assert.strictEqual(getNotes()[0].code, "CDX1203");
    assert.strictEqual(getNoteGroups()[0].code, "CDX1203");
  });
  await it("sorts by importance and then count", () => {
    capture({}, () => {
      const add = (kind, severity, times) => {
        for (let i = 0; i < times; i += 1) {
          recordNote({ kind, severity, message: kind });
        }
      };
      add("info", "info", 9);
      add("warn-few", "warning", 1);
      add("warn-many", "warning", 3);
      add("sec", "security", 1);
      add("err", "error", 1);
    });
    assert.deepStrictEqual(
      getNoteGroups().map((group) => group.kind),
      ["err", "sec", "warn-many", "warn-few", "info"],
    );
  });

  await it("writes one record per note and no text in JSON output", () => {
    const lines = capture({ format: "json" }, () => {
      recordNote(goFailed("/a"));
      recordNote(goFailed("/b"));
    });
    assert.strictEqual(lines.length, 2);
    const record = JSON.parse(lines[1]);
    assert.strictEqual(record.event, "note");
    assert.strictEqual(record.msg, "go mod graph command has failed");
    assert.strictEqual(record.subject, "/b");
  });

  await it("ignores a note without a message and is emptied by a reset", () => {
    capture({}, () => {
      recordNote({ kind: "x" });
      recordNote();
    });
    assert.deepStrictEqual(getNotes(), []);
    capture({}, () => recordNote(goFailed("/a")));
    resetRunState();
    assert.deepStrictEqual(getNoteGroups(), []);
  });
});
