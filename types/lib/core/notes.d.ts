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
export declare function recordNote({ kind, code, severity, ecosystem, subject, message, action, decision, }?: {
    kind: string;
    code?: string;
    severity?: "info" | "warning" | "error" | "security";
    ecosystem?: string;
    subject?: string;
    message: string;
    action?: string;
    decision?: boolean;
}): void;
/**
 * Every note of this run in the order recorded.
 *
 * @returns {Object[]} Notes
 */
export declare function getNotes(): Object[];
/**
 * The notes of this run folded by kind, ecosystem and severity: errors first,
 * then security notes, warnings and information, the most frequent first.
 *
 * @returns {{kind: string, code: (string|undefined), severity: string, ecosystem: (string|undefined), message: string, action: (string|undefined), count: number, subjects: string[]}[]} Groups
 */
export declare function getNoteGroups(): {
    kind: string;
    code: (string | undefined);
    severity: string;
    ecosystem: (string | undefined);
    message: string;
    action: (string | undefined);
    count: number;
    subjects: string[];
}[];
//# sourceMappingURL=notes.d.ts.map