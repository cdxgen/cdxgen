/**
 * The verdict of a command that judges a BOM, as terminal lines: whether it
 * passed, why not, and the findings grouped by rule.
 *
 * Names and messages may come from the BOM, so every control character in
 * them is written as an escape.
 */

import { describeEvent, onProgress } from "../../core/progress.js";
import { escapeControlCharacters } from "../../core/text.js";
import { fitText, formatCount } from "../../core/theme.js";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const NAMES_SHOWN = 3;
// Rows kept for the closing summary and the messages around the report.
const RESERVED_ROWS = 14;
const MIN_GROUPS = 3;

/**
 * Text from a BOM, safe to draw on one line.
 *
 * @param {*} value Any value
 * @returns {string} One line with control characters escaped
 */
function safe(value) {
  return escapeControlCharacters(String(value ?? "").replace(/\s+/g, " "));
}

function rank(severity) {
  const at = SEVERITIES.indexOf(severity);
  return at < 0 ? SEVERITIES.length : at;
}

/**
 * Count items by severity, in the order of importance.
 *
 * @param {{severity?: string}[]} items Findings or results
 * @returns {{label: string, value: number}[]} Figures for the severity bar
 */
export function severityFigures(items) {
  const counts = new Map();
  for (const item of items) {
    const severity = SEVERITIES.includes(item?.severity)
      ? item.severity
      : "info";
    counts.set(severity, (counts.get(severity) || 0) + 1);
  }
  return SEVERITIES.filter((severity) => counts.has(severity)).map(
    (severity) => ({ label: severity, value: counts.get(severity) }),
  );
}

/**
 * Fold findings by rule: the highest severity, how many components are
 * concerned and their first names. The most severe and then the largest group
 * comes first.
 *
 * @param {{rule: string, severity?: string, message?: string, names?: string[], count?: number}[]} items
 *   Findings. `count` states the number of components when only some are named.
 * @returns {{rule: string, severity: string, message: string, count: number, names: string[]}[]} Groups
 */
export function groupFindings(items) {
  const groups = new Map();
  for (const item of items) {
    const rule = item.rule || "finding";
    let group = groups.get(rule);
    if (!group) {
      group = {
        rule,
        severity: item.severity || "info",
        message: item.message || "",
        stated: 0,
        names: new Set(),
      };
      groups.set(rule, group);
    }
    if (rank(item.severity) < rank(group.severity)) {
      group.severity = item.severity;
      group.message = item.message || group.message;
    }
    group.stated += item.count || 0;
    for (const name of item.names || []) {
      if (name) {
        group.names.add(name);
      }
    }
  }
  return [...groups.values()]
    .map(({ stated, names, ...group }) => ({
      ...group,
      count: Math.max(stated, names.size),
      names: [...names].slice(0, NAMES_SHOWN),
    }))
    .sort(
      (a, b) =>
        rank(a.severity) - rank(b.severity) ||
        b.count - a.count ||
        (a.rule < b.rule ? -1 : 1),
    );
}

/**
 * The verdict in words, with the reason next to it.
 *
 * @param {Object} theme Theme from `resolveTheme`
 * @param {{ok: boolean, text: string, reason?: string}} verdict Verdict
 * @returns {string} One line, never cut
 */
export function verdictLine(theme, { ok, text, reason }) {
  const style = ok ? theme.success : theme.failure;
  const symbol = ok ? theme.symbols.success : theme.symbols.failure;
  const why = reason ? `: ${safe(reason).replace(/\.$/, "")}` : "";
  return `${style(symbol)} ${theme.strong(`${text}${why}`)}`;
}

function severityStyle(theme, severity) {
  if (severity === "critical" || severity === "high") {
    return theme.failure;
  }
  return severity === "medium" ? theme.warning : theme.muted;
}

function groupLines(group, theme, columns, unit) {
  const tag = severityStyle(theme, group.severity)(group.severity.padEnd(8));
  const head = `${safe(group.rule)}  ${safe(group.message)}`;
  const lines = [`  ${tag} ${fitText(head, columns - 11, theme)}`];
  if (group.count > 0) {
    const more = group.count - group.names.length;
    const names = group.names.map(safe).join(", ");
    const rest = more > 0 && names ? `, and ${formatCount(more)} more` : "";
    const label = `${formatCount(group.count)} ${group.count === 1 ? unit.replace(/s$/, "") : unit}`;
    const text = names ? `${label}: ${names}${rest}` : label;
    lines.push(`           ${fitText(text, columns - 11, theme)}`);
  }
  return lines;
}

/**
 * The report of a judged BOM that fits on one screen: the verdict, a few lines
 * of facts, the most severe groups of findings, and what is left out.
 *
 * @param {Object} judgement What was judged
 * @param {{ok: boolean, text: string, reason?: string}} judgement.verdict Verdict
 * @param {string[]} [judgement.facts] Lines below the verdict, printed whole
 * @param {Object[]} [judgement.groups] Groups from {@link groupFindings}
 * @param {string} [judgement.unit="components"] What the groups count
 * @param {string[]} [judgement.trailer] Lines after the groups, printed whole
 * @param {string} [judgement.hint] How to see everything
 * @param {Object} view Drawing context
 * @param {Object} view.theme Theme from `resolveTheme`
 * @param {number} [view.columns=80] Terminal width
 * @param {number} [view.rows=30] Terminal height
 * @returns {string} Report text without a final newline
 */
export function renderJudgement(
  { verdict, facts = [], groups = [], unit = "components", trailer = [], hint },
  { theme, columns = 80, rows = 30 },
) {
  const lines = [verdictLine(theme, verdict), ...facts.map(safe)];
  if (groups.length) {
    lines.push("");
    let budget = rows - RESERVED_ROWS - facts.length - trailer.length;
    let shown = 0;
    for (const group of groups) {
      const block = groupLines(group, theme, columns, unit);
      if (shown >= MIN_GROUPS && block.length > budget) {
        break;
      }
      budget -= block.length;
      lines.push(...block);
      shown += 1;
    }
    if (shown < groups.length) {
      lines.push(
        theme.muted(`  ${formatCount(groups.length - shown)} more rules`),
      );
    }
  }
  if (trailer.length) {
    lines.push("", ...trailer.map(safe));
  }
  if (hint) {
    lines.push(theme.muted(hint));
  }
  return lines.join("\n");
}

/**
 * Write every progress event as a record of the JSON log. In the text format
 * nothing is written, and the lines made for a reader are all there is.
 *
 * @param {Object} controller UI controller
 * @returns {void}
 */
export function logProgressRecords(controller) {
  if (controller.format !== "json") {
    return;
  }
  onProgress((event) => {
    const { type, ...fields } = event;
    controller.writeRecord(
      type === "note" && event.severity === "error" ? "error" : "info",
      describeEvent(event),
      { event: type, ...fields },
    );
  });
}
