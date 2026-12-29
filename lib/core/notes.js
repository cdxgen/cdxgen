/**
 * Notes recorded during a run.
 *
 * A note has a kind and a subject instead of being a finished sentence, so the
 * first of a kind is shown when it happens and the rest are counted. Security
 * notes and notes that need a decision are always shown and never folded
 * together.
 *
 * Layer 0: imports nothing outside `lib/core`.
 */

import process from "node:process";

import { displayPathsIn } from "./displayPath.js";
import { emitProgress } from "./progress.js";
import { registerRunReset } from "./runState.js";
import { wrapLineByWords } from "./text.js";
import { ui } from "./ui.js";

const MAX_NOTES = 10000;
const SEVERITY_ORDER = ["error", "security", "warning", "info"];
const VERBOSE_LEVEL = 2;

const notes = [];
const groups = new Map();

function print(note) {
  const line = [
    note.code,
    // The action follows as its own sentence.
    note.action ? note.message.replace(/[.\s]+$/, "") : note.message,
    note.subject && !note.message.includes(note.subject)
      ? `(${note.subject})`
      : "",
  ]
    .filter(Boolean)
    .join(" ");
  const sentence = note.action ? `${line}. ${note.action}` : line;
  const text = ui.interactive
    ? wrapLineByWords(
        displayPathsIn(sentence, process.cwd()),
        ui.columns(),
      ).join("\n")
    : sentence;
  if (note.severity === "error") {
    ui.log.error(text);
  } else if (note.severity === "info") {
    ui.log.info(text);
  } else {
    ui.log.warn(text);
  }
}

/**
 * Record a note.
 *
 * The note is published as a `note` event. In text output the first note of a
 * kind, ecosystem and severity is printed; later ones are only counted unless
 * the output is verbose. In JSON output the event record is the only line.
 *
 * @param {Object} note Note
 * @param {string} note.kind Stable identifier of what happened, such as `go.mod-graph-failed`
 * @param {string} [note.code] Code of the message in the catalogue, such as `CDX1203`
 * @param {"info"|"warning"|"error"|"security"} [note.severity="warning"] Severity
 * @param {string} [note.ecosystem] Ecosystem id it belongs to
 * @param {string} [note.subject] Path or package it is about
 * @param {string} note.message What happened, without the subject
 * @param {string} [note.action] What the reader can do about it
 * @param {boolean} [note.decision] True when the reader has to decide something
 * @returns {void}
 */
export function recordNote({
  kind,
  code,
  severity = "warning",
  ecosystem,
  subject,
  message,
  action,
  decision,
} = {}) {
  const event = emitProgress({
    type: "note",
    kind,
    code,
    severity,
    ecosystem,
    subject,
    message,
    action,
  });
  if (!event) {
    return;
  }
  const { type: _type, ts: _ts, ...note } = event;
  if (decision) {
    note.decision = true;
  }
  if (notes.length < MAX_NOTES) {
    notes.push(note);
  }
  const unfolded = note.severity === "security" || note.decision === true;
  const key = JSON.stringify([
    note.kind,
    note.ecosystem ?? "",
    note.severity,
    unfolded ? [note.message, note.subject ?? ""] : null,
  ]);
  let group = groups.get(key);
  const first = !group;
  if (first) {
    group = {
      kind: note.kind,
      ...(note.code ? { code: note.code } : {}),
      severity: note.severity,
      ecosystem: note.ecosystem,
      message: note.message,
      action: note.action,
      count: 0,
      subjects: new Set(),
    };
    groups.set(key, group);
  }
  group.count += 1;
  if (note.subject && group.subjects.size < MAX_NOTES) {
    group.subjects.add(note.subject);
  }
  if (
    ui.format !== "json" &&
    (first || unfolded || ui.level >= VERBOSE_LEVEL)
  ) {
    print(note);
  }
}

/**
 * Every note of this run in the order recorded.
 *
 * @returns {Object[]} Notes
 */
export function getNotes() {
  return notes.map((note) => ({ ...note }));
}

/**
 * The notes of this run folded by kind, ecosystem and severity: errors first,
 * then security notes, warnings and information, the most frequent first.
 *
 * @returns {{kind: string, code: (string|undefined), severity: string, ecosystem: (string|undefined), message: string, action: (string|undefined), count: number, subjects: string[]}[]} Groups
 */
export function getNoteGroups() {
  return [...groups.values()]
    .map((group) => ({ ...group, subjects: [...group.subjects] }))
    .sort(
      (a, b) =>
        SEVERITY_ORDER.indexOf(a.severity) -
          SEVERITY_ORDER.indexOf(b.severity) || b.count - a.count,
    );
}

registerRunReset("core:notes", () => {
  notes.length = 0;
  groups.clear();
});
