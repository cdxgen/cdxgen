/**
 * The scan board: a plain data model built from progress events, and the
 * function that turns it into the rows drawn on a terminal.
 *
 * Layer 0 and pure. The model holds only structured-cloneable values, so it can
 * be handed to a worker thread.
 */

import { stringWidth, stripAnsi } from "./text.js";
import { fitText, formatCount, formatDuration, renderBar } from "./theme.js";

const MAX_ROWS = 8;
const MAX_BAR_WIDTH = 24;
const FRAME_MS = 80;

// Control characters, line and paragraph separators, zero-width characters and
// bidirectional controls, none of which belong in a single terminal row.
const UNSAFE_CHARACTERS =
  /[\p{Cc}\u2028\u2029\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/gu;

/**
 * Make untrusted text safe to place inside one terminal row: escape sequences
 * are removed and control characters become spaces.
 *
 * @param {unknown} value Text from a scanned project or another outside source
 * @returns {string} Text on one line without control characters
 */
export function cleanText(value) {
  return stripAnsi(`${value ?? ""}`).replace(UNSAFE_CHARACTERS, " ");
}

/**
 * Create the empty board model.
 *
 * @returns {Object} A plain, structured-cloneable board model
 */
export function createBoardModel() {
  return {
    title: "",
    total: 0,
    startedAt: null,
    pathsDone: 0,
    pathsTotal: 0,
    notes: 0,
    steps: [],
  };
}

function newStep(id, name) {
  return {
    id,
    name: name || id,
    active: 0,
    outcome: null,
    components: 0,
    elapsedMs: 0,
    startedAt: null,
    tool: null,
    detail: null,
    done: null,
    total: null,
    unit: null,
  };
}

// A failure in any path keeps the step failed; otherwise a path with results
// outweighs an empty one, and an empty one outweighs a skipped one.
const OUTCOME_RANK = { failed: 3, ok: 2, empty: 1, skipped: 0 };

function mergeOutcome(previous, next) {
  if (previous === null) {
    return next;
  }
  return OUTCOME_RANK[next] > OUTCOME_RANK[previous] ? next : previous;
}

function withStepRow(model, id, name, update) {
  const index = model.steps.findIndex((step) => step.id === id);
  const current = index < 0 ? newStep(id, name) : model.steps[index];
  const next = { ...current, name: name || current.name, ...update(current) };
  const steps = model.steps.slice();
  if (index < 0) {
    steps.push(next);
  } else {
    steps[index] = next;
  }
  return { ...model, steps };
}

/**
 * Apply one progress event to a board model. The model passed in is not
 * changed. Events of other types leave the model as it is.
 *
 * A step id that appears again, as it does for every path of a container scan,
 * adds its components and time to the same row.
 *
 * @param {Object} model Board model from {@link createBoardModel}
 * @param {Object} event Progress event, with its `type` and `ts`
 * @returns {Object} The updated model
 */
export function reduceBoard(model, event) {
  const at = Date.parse(event?.ts);
  const time = Number.isFinite(at) ? at : null;
  const base =
    model.startedAt === null && time !== null
      ? { ...model, startedAt: time }
      : model;
  switch (event?.type) {
    case "scan.planned": {
      const steps = base.steps.slice();
      const known = new Set(steps.map((step) => step.id));
      const planned = new Set(known);
      for (const step of event.steps || []) {
        planned.add(step.id);
      }
      return {
        ...base,
        title: base.title || event.title || "",
        total: Math.max(base.total, event.total || 0, planned.size),
        steps,
      };
    }
    case "step.started":
      return withStepRow(base, event.id, event.name, (step) => ({
        active: step.active + 1,
        startedAt: step.active > 0 ? step.startedAt : time,
        tool: event.tool ?? null,
        detail: event.subject ?? null,
        done: null,
        total: null,
        unit: null,
      }));
    case "step.updated":
      // Waits such as an image pull have an id of their own and no row.
      if (!base.steps.some((step) => step.id === event.id)) {
        return base;
      }
      return withStepRow(base, event.id, undefined, (step) => ({
        tool: event.tool ?? step.tool,
        detail: event.detail ?? step.detail,
        done: event.done ?? step.done,
        total: event.total ?? step.total,
        unit: event.unit ?? step.unit,
      }));
    case "step.finished":
      return withStepRow(base, event.id, event.name, (step) => ({
        active: Math.max(0, step.active - 1),
        outcome: mergeOutcome(step.outcome, event.outcome),
        components: step.components + (event.components || 0),
        elapsedMs: step.elapsedMs + (event.elapsedMs || 0),
      }));
    case "scan.updated":
      return { ...base, pathsDone: event.done, pathsTotal: event.total };
    case "note":
      // This kind only tells the step that it failed; its message has a note
      // of its own.
      return event.kind === "extractor.failed"
        ? base
        : { ...base, notes: base.notes + 1 };
    default:
      return base;
  }
}

function isFinished(step) {
  return step.active === 0 && step.outcome !== null;
}

// Failed steps are kept first, then the largest. The rows that are kept are
// shown largest first.
function selectRows(finished, slots) {
  const bySize = (a, b) => b.components - a.components;
  if (finished.length <= slots) {
    return { shown: finished.slice().sort(bySize), hidden: [] };
  }
  const ranked = finished
    .slice()
    .sort(
      (a, b) =>
        Number(b.outcome === "failed") - Number(a.outcome === "failed") ||
        bySize(a, b),
    );
  const onlyFailureFits =
    slots === 1 &&
    ranked[0]?.outcome === "failed" &&
    ranked[1]?.outcome !== "failed";
  const count = onlyFailureFits ? 1 : Math.max(0, slots - 1);
  return {
    shown: ranked.slice(0, count).sort(bySize),
    hidden: onlyFailureFits ? [] : ranked.slice(count),
  };
}

function stepSymbol(step, theme) {
  switch (step.outcome) {
    case "failed":
      return theme.failure(theme.symbols.failure);
    case "skipped":
      return theme.muted(theme.symbols.skipped);
    case "empty":
      return theme.muted(theme.symbols.bullet);
    default:
      return theme.success(theme.symbols.success);
  }
}

function pad(text, width) {
  return `${text}${" ".repeat(Math.max(0, width - stringWidth(text)))}`;
}

function padLeft(text, width) {
  return `${" ".repeat(Math.max(0, width - stringWidth(text)))}${text}`;
}

function finishedRows(rows, layout, theme, max) {
  const { nameWidth, countWidth, timeWidth, barWidth } = layout;
  return rows.map((step) => {
    const name = pad(
      fitText(cleanText(step.name), nameWidth, theme),
      nameWidth,
    );
    let middle = "";
    if (barWidth > 0) {
      let word = "";
      if (step.components === 0 && step.outcome !== "ok") {
        word = step.outcome === "empty" ? "" : step.outcome;
      }
      if (word) {
        const text = pad(fitText(word, barWidth, theme), barWidth);
        middle =
          step.outcome === "failed" ? theme.failure(text) : theme.muted(text);
      } else {
        middle = theme.accent(renderBar(theme, step.components, max, barWidth));
      }
    }
    const count = padLeft(formatCount(step.components), countWidth);
    const time = padLeft(formatDuration(step.elapsedMs), timeWidth);
    return `  ${stepSymbol(step, theme)} ${name}${middle}${count}  ${theme.muted(time)}`;
  });
}

function measure(finished, running, columns) {
  const widest = (values) =>
    values.reduce((width, value) => Math.max(width, stringWidth(value)), 0);
  const names = [...finished, ...running].map((step) => cleanText(step.name));
  const countText = widest(
    finished.map((step) => formatCount(step.components)),
  );
  const timeWidth = Math.max(
    4,
    widest(finished.map((step) => formatDuration(step.elapsedMs))),
  );
  const nameWidth = Math.min(
    Math.max(8, widest(names)) + 2,
    columns >= 60 ? 16 : 11,
  );
  const countWidth = columns >= 60 ? Math.max(9, countText + 2) : countText + 2;
  // "  x " before the name and two spaces before the time.
  const fixed = 4 + nameWidth + countWidth + 2 + timeWidth;
  let barWidth = Math.min(MAX_BAR_WIDTH, columns - fixed);
  if (barWidth < 4) {
    barWidth = 0;
  }
  return { nameWidth, countWidth, timeWidth, barWidth };
}

function runningRow(step, hidden, layout, theme, columns, now) {
  const { frames } = theme.symbols;
  const elapsed = Math.max(0, now - (step.startedAt ?? now));
  const frame = frames[Math.floor(elapsed / FRAME_MS) % frames.length];
  const name = pad(
    fitText(cleanText(step.name), layout.nameWidth, theme),
    layout.nameWidth,
  );
  let doing = cleanText(step.tool || step.detail);
  if (step.total > 0) {
    const progress = `${formatCount(step.done || 0)} of ${formatCount(step.total)}`;
    const counted = step.unit
      ? `${progress} ${cleanText(step.unit)}`
      : progress;
    doing = doing ? `${doing}, ${counted}` : counted;
  }
  const time = `for ${formatDuration(elapsed)}`;
  const others = hidden > 0 ? `, ${hidden} more running` : "";
  const room = Math.max(
    1,
    columns -
      4 -
      layout.nameWidth -
      stringWidth(time) -
      stringWidth(others) -
      1,
  );
  const activity = fitText(doing || "working", room, theme);
  return `  ${theme.accent(frame)} ${name}${theme.muted(`${activity} ${time}${others}`)}`;
}

function footerRow(model, finished, theme, columns) {
  const checked = finished.length;
  const total = Math.max(model.total, model.steps.length);
  const components = model.steps.reduce(
    (sum, step) => sum + step.components,
    0,
  );
  const separator = ` ${theme.symbols.separator} `;
  const tail = [
    `${formatCount(components)} ${components === 1 ? "component" : "components"}`,
  ];
  if (model.pathsTotal > 1) {
    tail.push(
      `${formatCount(model.pathsDone || 0)} of ${formatCount(model.pathsTotal)} paths`,
    );
  }
  if (model.notes > 0) {
    tail.push(
      `${formatCount(model.notes)} ${model.notes === 1 ? "note" : "notes"}`,
    );
  }
  const long = total
    ? `${checked} of ${total} ecosystems checked`
    : `${checked} ecosystems checked`;
  const short = total ? `${checked}/${total} checked` : `${checked} checked`;
  let text = [long, ...tail].join(separator);
  if (stringWidth(text) + 2 > columns) {
    text = [short, ...tail].join(separator);
  }
  return `  ${theme.muted(fitText(text, columns - 2, theme))}`;
}

/**
 * Turn a board model into terminal rows: a header, the finished steps largest
 * first, the running step and a line of totals. There are at most eight rows,
 * fewer on a small terminal, and failed steps are the last to be left out.
 *
 * @param {Object} model Board model
 * @param {Object} view Drawing context
 * @param {Object} view.theme Theme from `resolveTheme`
 * @param {number} view.columns Terminal width
 * @param {number} view.rows Terminal height
 * @param {number} view.now Current time in milliseconds
 * @returns {string[]} Rows, none wider than the terminal
 */
export function renderBoard(model, { theme, columns, rows, now }) {
  if (!model || (!model.title && model.steps.length === 0)) {
    return [];
  }
  const width = Math.max(20, columns || 80);
  const maxRows = Math.max(1, Math.min(MAX_ROWS, (rows || 25) - 1));
  const finished = model.steps.filter(isFinished);
  const running = model.steps.filter((step) => step.active > 0);
  const current = running.at(-1);
  const layout = measure(finished, running, width);

  const elapsed = formatDuration(Math.max(0, now - (model.startedAt ?? now)));
  const frames = theme.symbols.frames;
  const spin =
    frames[
      Math.floor(Math.max(0, now - (model.startedAt ?? now)) / FRAME_MS) %
        frames.length
    ];
  const titleRoom = Math.max(1, width - stringWidth(spin) - elapsed.length - 3);
  const title = fitText(cleanText(model.title) || "Scanning", titleRoom, theme);
  const header = `${theme.accent(spin)} ${theme.strong(title)}  ${theme.muted(elapsed)}`;
  const footer = footerRow(model, finished, theme, width);
  if (maxRows < 3) {
    return [header, footer].slice(0, maxRows);
  }

  const available = maxRows - 2;
  let showRunning = current !== undefined;
  const hasFailure = finished.some((step) => step.outcome === "failed");
  if (showRunning && hasFailure && available < 2) {
    showRunning = false;
  }
  const slots = available - (showRunning ? 1 : 0);
  const { shown, hidden } = selectRows(finished, slots);
  const max = finished.reduce((top, step) => Math.max(top, step.components), 0);
  const lines = [header, ...finishedRows(shown, layout, theme, max)];
  if (hidden.length > 0 && slots > 0) {
    const failed = hidden.filter((step) => step.outcome === "failed").length;
    const suffix = failed > 0 ? ` (${failed} failed)` : "";
    lines.push(
      `    ${theme.muted(fitText(`and ${hidden.length} more${suffix}`, width - 4, theme))}`,
    );
  }
  if (showRunning) {
    lines.push(
      runningRow(current, running.length - 1, layout, theme, width, now),
    );
  }
  lines.push(footer);
  return lines.map((line) =>
    stringWidth(line) > width ? fitText(stripAnsi(line), width, theme) : line,
  );
}
