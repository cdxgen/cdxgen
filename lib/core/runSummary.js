/**
 * The closing summary of a run, as terminal lines, as plain lines and as a
 * record for the JSON log.
 *
 * Layer 0 and pure: the facts and the theme are arguments.
 */

import { isAbsolute, relative } from "node:path";
import { pathToFileURL } from "node:url";

import { cleanText } from "./board.js";
import {
  redactCommandCredentials,
  sanitizeBomText,
} from "./propertySanitizer.js";
import { link } from "./terminalFeatures.js";
import { stringWidth, wrapLineByWords } from "./text.js";
import {
  fitText,
  formatCount,
  formatDuration,
  renderShareBar,
} from "./theme.js";

const MAX_FIGURES = 5;
const MAX_NOTE_GROUPS = 3;
const MAX_BAR_WIDTH = 59;

function unitFor(facts, total) {
  const unit = cleanText(facts.unit) || "components";
  return total === 1 && unit.endsWith("s") ? unit.slice(0, -1) : unit;
}

function outcomeOf(facts) {
  if (facts.outcome === "ok" && facts.total === 0) {
    return "empty";
  }
  return facts.outcome || "ok";
}

/**
 * A path as the reader would type it: relative to the current directory when
 * the file is below it, and as given otherwise.
 *
 * @param {string} path Path
 * @param {string} [cwd] Current directory
 * @returns {string} Path to show
 */
export function displayPath(path, cwd) {
  if (!cwd || !isAbsolute(path)) {
    return path;
  }
  const below = relative(cwd, path);
  return below && !below.startsWith("..") && !isAbsolute(below) ? below : path;
}

function headlineText(facts) {
  if (facts.headline) {
    return cleanText(facts.headline);
  }
  const total = facts.total || 0;
  const outcome = outcomeOf(facts);
  const time = formatDuration(facts.elapsedMs || 0);
  const found = `${formatCount(total)} ${unitFor(facts, total)}`;
  const from =
    facts.ecosystems > 0
      ? ` from ${formatCount(facts.ecosystems)} ${facts.ecosystems === 1 ? "ecosystem" : "ecosystems"}`
      : "";
  if (outcome === "failed") {
    return `Scan failed after ${time} with ${found}`;
  }
  if (outcome === "empty") {
    return `No ${unitFor(facts, 0)} found in ${time}`;
  }
  const sentence = `${found}${from} in ${time}`;
  return outcome === "partial" ? `Partial result: ${sentence}` : sentence;
}

function searchedText(facts) {
  return facts.searched ? `Searched: ${cleanText(facts.searched)}` : "";
}

// The five largest figures and one for all the others.
function shares(facts) {
  const figures = (facts.figures || [])
    .filter((figure) => figure.value > 0)
    .map((figure) => ({
      label: cleanText(figure.label),
      value: figure.value,
    }))
    .sort((a, b) => b.value - a.value);
  if (figures.length <= MAX_FIGURES + 1) {
    return figures;
  }
  const rest = figures.slice(MAX_FIGURES);
  return [
    ...figures.slice(0, MAX_FIGURES),
    {
      label: `${rest.length} more`,
      value: rest.reduce((sum, figure) => sum + figure.value, 0),
      others: true,
    },
  ];
}

function figureText(figure) {
  return `${figure.label} ${formatCount(figure.value)}`;
}

function totalNotes(groups) {
  return groups.reduce((sum, group) => sum + group.count, 0);
}

function noteMessage(group) {
  const message = cleanText(group.message);
  const ecosystem = cleanText(group.ecosystemName || group.ecosystem);
  return ecosystem ? `${ecosystem}: ${message}` : message;
}

// Security notes are always listed. Other groups share the remaining places in
// the order given, which is by importance.
function shownGroups(groups, verbose) {
  if (verbose) {
    return groups;
  }
  let places = MAX_NOTE_GROUPS;
  return groups.filter((group) => {
    if (group.severity === "security") {
      places -= 1;
      return true;
    }
    if (places > 0) {
      places -= 1;
      return true;
    }
    return false;
  });
}

function noteSymbol(severity, theme) {
  if (severity === "error") {
    return theme.failure(theme.symbols.failure);
  }
  if (severity === "info") {
    return theme.muted(theme.symbols.note);
  }
  return theme.warning(theme.symbols.warning);
}

function wrapped(text, indent, columns) {
  return wrapLineByWords(text, Math.max(10, columns - indent)).map(
    (line) => `${" ".repeat(indent)}${line}`,
  );
}

function headlineLines(facts, theme, columns) {
  const outcome = outcomeOf(facts);
  const styles = {
    ok: [theme.success, theme.symbols.success],
    partial: [theme.warning, theme.symbols.warning],
    failed: [theme.failure, theme.symbols.failure],
    empty: [theme.warning, theme.symbols.warning],
  };
  const [style, symbol] = styles[outcome] || styles.partial;
  const indent = stringWidth(symbol) + 1;
  const lines = wrapLineByWords(headlineText(facts), columns - indent).map(
    (line, index) =>
      index === 0
        ? `${style(symbol)} ${theme.strong(line)}`
        : `${" ".repeat(indent)}${theme.strong(line)}`,
  );
  if (outcome === "empty" && facts.searched) {
    lines.push(...wrapped(searchedText(facts), indent, columns));
  }
  return lines;
}

function shareLines(facts, theme, columns) {
  const figures = shares(facts);
  if (figures.length === 0) {
    return [];
  }
  const lines = [];
  if (figures.length > 1) {
    const width = Math.max(10, Math.min(MAX_BAR_WIDTH, columns - 2));
    lines.push(`  ${renderShareBar(theme, figures, width)}`);
  }
  let row = "";
  for (const [index, figure] of figures.entries()) {
    const mark = theme.barStyle(index, theme.barParts[index % 6]);
    const text = fitText(figureText(figure), columns - 4, theme);
    const item = `${mark} ${text}`;
    if (row && stringWidth(`${row}   ${item}`) > columns - 2) {
      lines.push(`  ${row}`);
      row = item;
    } else {
      row = row ? `${row}   ${item}` : item;
    }
  }
  lines.push(`  ${row}`);
  return lines;
}

function noteLines(facts, theme, columns, verbose) {
  const groups = facts.notes || [];
  if (groups.length === 0) {
    return [];
  }
  const shown = shownGroups(groups, verbose);
  const lines = [];
  for (const group of shown) {
    const times =
      group.count > 1
        ? `  ${theme.symbols.times}${formatCount(group.count)}`
        : "";
    const width = columns - 4 - stringWidth(times);
    // An error says what is missing from the result, so it is never cut.
    const [message, ...more] =
      group.severity === "error"
        ? wrapLineByWords(noteMessage(group), Math.max(10, width))
        : [fitText(noteMessage(group), width, theme)];
    lines.push(`  ${noteSymbol(group.severity, theme)} ${message}${times}`);
    lines.push(...more.map((line) => `    ${line}`));
    if (verbose) {
      for (const subject of group.subjects || []) {
        lines.push(`      ${fitText(cleanText(subject), columns - 6, theme)}`);
      }
    }
  }
  const total = totalNotes(groups);
  if (!verbose && total > shown.length) {
    const hint = `${formatCount(total)} notes in all, --verbose shows each`;
    lines.push(...wrapped(hint, 4, columns).map((line) => theme.muted(line)));
  }
  return lines;
}

function gapLines(facts, theme, columns) {
  const lines = [];
  for (const gap of facts.gaps || []) {
    const [first, ...rest] = wrapLineByWords(cleanText(gap), columns - 4);
    lines.push(`  ${theme.muted(theme.symbols.bullet)} ${first}`);
    lines.push(...rest.map((line) => `    ${line}`));
  }
  return lines;
}

// A path or a command is never cut, because the reader needs all of it. The
// detail moves to its own line when the row would be too wide.
function outputLines(facts, theme, columns, features, cwd) {
  const entries = (facts.outputs || []).map((output) => ({
    label: cleanText(output.label),
    path: output.path,
    value: output.path
      ? displayPath(cleanText(output.path), cwd)
      : "standard output",
    linkable: Boolean(output.path) && cleanText(output.path) === output.path,
    detail: cleanText(output.detail),
  }));
  if (facts.next) {
    entries.push({ label: "Next", value: cleanText(facts.next), detail: "" });
  }
  const labelWidth =
    entries.reduce(
      (width, entry) => Math.max(width, stringWidth(entry.label)),
      4,
    ) + 2;
  const lines = [];
  for (const entry of entries) {
    const label = `${entry.label}${" ".repeat(labelWidth - stringWidth(entry.label))}`;
    const value = entry.linkable
      ? link(features, pathToFileURL(entry.path).href, entry.value)
      : entry.value;
    let line = `  ${theme.strong(label)}${value}`;
    const plainWidth = 2 + labelWidth + stringWidth(entry.value);
    if (entry.detail) {
      if (plainWidth + 2 + stringWidth(entry.detail) <= columns) {
        line = `${line}  ${theme.muted(entry.detail)}`;
      } else {
        lines.push(line);
        line = `  ${" ".repeat(labelWidth)}${theme.muted(entry.detail)}`;
      }
    }
    lines.push(line);
  }
  return lines;
}

/**
 * Render the closing summary for a terminal.
 *
 * @param {Object} facts What happened in the run
 * @param {string} [facts.command] Command name
 * @param {"ok"|"partial"|"failed"|"empty"} facts.outcome Result of the run
 * @param {string} [facts.headline] First line, replacing the default sentence
 * @param {{label: string, value: number}[]} [facts.figures] Shares for the bar and legend
 * @param {number} facts.total Number of things found
 * @param {string} [facts.unit="components"] Plural name of those things
 * @param {number} [facts.ecosystems] Number of ecosystems with results
 * @param {number} facts.elapsedMs Time taken
 * @param {Object[]} [facts.notes] Note groups from `getNoteGroups`
 * @param {{label: string, path: string, detail: string}[]} [facts.outputs] Files written
 * @param {string} [facts.next] One suggested command
 * @param {string[]} [facts.gaps] What could not be found out
 * @param {string} [facts.searched] What was searched, shown when nothing was found
 * @param {Object} view Drawing context
 * @param {Object} view.theme Theme from `resolveTheme`
 * @param {number} [view.columns=80] Terminal width
 * @param {Object} [view.features] Features from `detectTerminalFeatures`
 * @param {string} [view.cwd] Current directory, which paths below it are shown relative to
 * @param {boolean} [view.verbose] List every note and subject
 * @returns {string[]} Lines
 */
export function renderRunSummary(
  facts,
  { theme, columns = 80, features, verbose = false, cwd },
) {
  const width = Math.max(20, columns);
  const sections = [
    headlineLines(facts, theme, width),
    shareLines(facts, theme, width),
    noteLines(facts, theme, width, verbose),
    gapLines(facts, theme, width),
    outputLines(facts, theme, width, features, cwd),
  ].filter((section) => section.length > 0);
  return sections.flatMap((section, index) =>
    index === 0 ? section : ["", ...section],
  );
}

/**
 * Render the same facts as plain lines for a run without a terminal. The lines
 * hold no escape sequences and no drawing characters of their own.
 *
 * @param {Object} facts See {@link renderRunSummary}
 * @returns {string[]} Lines
 */
export function renderPlainSummary(facts) {
  const lines = [headlineText(facts)];
  if (outcomeOf(facts) === "empty" && facts.searched) {
    lines.push(searchedText(facts));
  }
  const figures = shares(facts);
  if (figures.length > 0) {
    lines.push(`Found: ${figures.map(figureText).join(", ")}`);
  }
  for (const group of facts.notes || []) {
    const times = group.count > 1 ? `, ${formatCount(group.count)} times` : "";
    lines.push(`Note (${group.severity}${times}): ${noteMessage(group)}`);
  }
  for (const gap of facts.gaps || []) {
    lines.push(`Not found out: ${cleanText(gap)}`);
  }
  for (const output of facts.outputs || []) {
    const detail = output.detail ? ` (${cleanText(output.detail)})` : "";
    const target = output.path ? cleanText(output.path) : "standard output";
    lines.push(`${cleanText(output.label)}: ${target}${detail}`);
  }
  if (facts.next) {
    lines.push(`Next: ${cleanText(facts.next)}`);
  }
  return lines;
}

function redacted(value) {
  return value
    ? cleanText(redactCommandCredentials(sanitizeBomText(value)))
    : undefined;
}

/**
 * The facts of a run as one object for the JSON log. Every figure and note
 * group is included, and every string is sanitised.
 *
 * @param {Object} facts See {@link renderRunSummary}
 * @returns {Object} Record with only JSON values
 */
export function summaryRecord(facts) {
  return {
    command: facts.command,
    outcome: outcomeOf(facts),
    headline: redacted(headlineText(facts)),
    total: facts.total || 0,
    unit: cleanText(facts.unit) || "components",
    ecosystems: facts.ecosystems,
    elapsedMs: facts.elapsedMs,
    figures: (facts.figures || []).map((figure) => ({
      label: redacted(figure.label),
      value: figure.value,
    })),
    notes: (facts.notes || []).map((group) => ({
      kind: group.kind,
      code: group.code,
      severity: group.severity,
      ecosystem: group.ecosystem,
      message: redacted(group.message),
      action: redacted(group.action),
      count: group.count,
      subjects: (group.subjects || []).map((subject) =>
        cleanText(sanitizeBomText(subject)),
      ),
    })),
    outputs: (facts.outputs || []).map((output) => ({
      label: redacted(output.label),
      path: output.path ? cleanText(sanitizeBomText(output.path)) : undefined,
      detail: redacted(output.detail),
    })),
    next: redacted(facts.next),
    gaps: (facts.gaps || []).map(redacted),
    searched: redacted(facts.searched),
  };
}
