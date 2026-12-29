/**
 * Scan progress events.
 *
 * One small set of events describes a run: what was planned, which step is
 * running, what each step found, the notes recorded on the way and the BOM that
 * was written. The terminal, `--log-format json` and library callers all read
 * these events. They are documented in docs/PROGRESS_EVENTS.md.
 *
 * Every field is allow-listed, sanitised and bounded before a listener sees it.
 *
 * Layer 0: imports nothing outside `lib/core`.
 */

import path from "node:path";

import { cleanText } from "./board.js";
import {
  redactCommandCredentials,
  sanitizeBomText,
} from "./propertySanitizer.js";
import { registerRunReset } from "./runState.js";
import { ui } from "./ui.js";

const MAX_LIST = 200;

const OUTCOMES = new Set(["ok", "empty", "failed", "skipped"]);
const RUN_OUTCOMES = new Set(["ok", "partial", "failed", "empty"]);
const SEVERITIES = new Set(["info", "warning", "error", "security"]);

function text(limit) {
  return (value) => {
    if (typeof value !== "string" && typeof value !== "number") {
      return undefined;
    }
    // The bound is applied before sanitising as well, so that a huge value
    // costs no more than a short one.
    const bounded = `${value}`.slice(0, limit * 4);
    const clean = cleanText(
      redactCommandCredentials(sanitizeBomText(bounded)),
    ).trim();
    return clean ? clean.slice(0, limit) : undefined;
  };
}

// A path is not a command line, so it only loses URL credentials and token
// shapes.
function filePath(value) {
  if (typeof value !== "string" || !value) {
    return undefined;
  }
  return cleanText(sanitizeBomText(value.slice(0, 4096))).slice(0, 1024);
}

function count(value) {
  return Number.isFinite(value) && value >= 0 ? Math.round(value) : undefined;
}

function oneOf(allowed) {
  return (value) => (allowed.has(value) ? value : undefined);
}

const name = text(120);

function plannedSteps(value) {
  if (!Array.isArray(value)) {
    return undefined;
  }
  return value
    .slice(0, MAX_LIST)
    .map((step) => ({ id: name(step?.id), name: name(step?.name) }))
    .filter((step) => step.id)
    .map((step) => ({ id: step.id, name: step.name || step.id }));
}

// Per type: the allowed fields, each with its cleaner, and the fields without
// which an event says nothing.
const EVENT_TYPES = {
  "scan.planned": {
    fields: { title: text(200), total: count, steps: plannedSteps },
    required: ["steps"],
  },
  "step.started": {
    fields: { id: name, name, subject: filePath, tool: name },
    required: ["id"],
  },
  "step.updated": {
    fields: {
      id: name,
      detail: text(200),
      tool: name,
      done: count,
      total: count,
      unit: text(32),
    },
    required: ["id"],
  },
  "step.finished": {
    fields: {
      id: name,
      name,
      outcome: oneOf(OUTCOMES),
      components: count,
      elapsedMs: count,
      reason: text(500),
    },
    required: ["id", "outcome"],
  },
  "scan.updated": {
    fields: { done: count, total: count },
    required: ["done", "total"],
  },
  note: {
    fields: {
      kind: name,
      code: name,
      severity: oneOf(SEVERITIES),
      ecosystem: name,
      subject: filePath,
      message: text(500),
      action: text(500),
    },
    required: ["kind", "severity", "message"],
  },
  "bom.written": {
    fields: {
      path: filePath,
      format: name,
      specVersion: text(32),
      components: count,
      outcome: oneOf(RUN_OUTCOMES),
      elapsedMs: count,
    },
    required: ["outcome"],
  },
};

// Progress is a report about the scan, so a listener's failure is not the
// scan's failure.
function ignore() {
  // Nothing to do.
}

const listeners = new Set();
const stepTotals = new Map();

/**
 * Receive every event of this process from now on.
 *
 * A listener that throws, or returns a rejected promise, never fails a scan.
 *
 * @param {(event: Object) => void} listener Called synchronously with each event
 * @returns {() => void} Removes the listener
 */
export function onProgress(listener) {
  if (typeof listener !== "function") {
    return ignore;
  }
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function buildEvent(event) {
  const type = event?.type;
  if (typeof type !== "string" || !Object.hasOwn(EVENT_TYPES, type)) {
    return null;
  }
  const { fields, required } = EVENT_TYPES[type];
  const built = { type, ts: new Date().toISOString() };
  for (const [field, clean] of Object.entries(fields)) {
    const value = clean(event[field]);
    if (value !== undefined) {
      built[field] = value;
    }
  }
  return required.every((field) => built[field] !== undefined) ? built : null;
}

function addStepTotals(event) {
  const total = stepTotals.get(event.id) || {
    id: event.id,
    name: event.name || event.id,
    components: 0,
    elapsedMs: 0,
    failed: false,
  };
  total.components += event.components || 0;
  total.elapsedMs += event.elapsedMs || 0;
  total.failed ||= event.outcome === "failed";
  stepTotals.set(event.id, total);
}

/**
 * Publish one event. Unknown types, and events without their required fields,
 * are dropped.
 *
 * @param {Object} event Event with a `type` and the fields of that type
 * @returns {Object|null} The event the listeners received, or null when dropped
 */
export function emitProgress(event) {
  const built = buildEvent(event);
  if (!built) {
    return null;
  }
  if (built.type === "step.finished") {
    addStepTotals(built);
  }
  Object.freeze(built);
  for (const listener of [...listeners]) {
    try {
      const result = listener(built);
      if (typeof result?.then === "function") {
        result.then(undefined, ignore);
      }
    } catch {
      // Progress is a report about the scan and cannot be allowed to end it.
    }
  }
  return built;
}

/**
 * The finished steps of this run, with the components and time of every path
 * added up under one step id.
 *
 * @returns {{id: string, name: string, components: number, elapsedMs: number, failed: boolean}[]} One entry per step id, in the order first finished
 */
export function getStepTotals() {
  return [...stepTotals.values()].map((total) => ({ ...total }));
}

/**
 * Forget the steps of the previous run. Listeners stay subscribed.
 *
 * @returns {void}
 */
export function resetProgress() {
  stepTotals.clear();
}

registerRunReset("core:progress", resetProgress);

function resultCount(result, counter) {
  try {
    if (counter) {
      return count(counter(result));
    }
  } catch {
    return undefined;
  }
  if (Array.isArray(result)) {
    return result.length;
  }
  return (result?.bomJson?.components || result?.components)?.length;
}

/**
 * Run one step of a scan and report its start and its end. The step is failed
 * when `fn` throws, or when an error note for this ecosystem was recorded while
 * it ran. It is empty when it counted no components.
 *
 * @param {Object} step Step description
 * @param {string} step.id Stable identifier, such as `js`
 * @param {string} [step.name] Display name
 * @param {string} [step.subject] Path being scanned
 * @param {(result: any) => number} [step.count] Number of components in the result of `fn`
 * @param {() => any} fn The work of the step
 * @returns {Promise<any>} The result of `fn`
 */
export async function withStep({ id, name, subject, count: counter }, fn) {
  const label = name || id;
  const names = new Set(
    [id, label].map((value) => `${value ?? ""}`.toLowerCase()),
  );
  let failure;
  const off = onProgress((event) => {
    if (
      event.type === "note" &&
      event.severity === "error" &&
      names.has(`${event.ecosystem ?? ""}`.toLowerCase())
    ) {
      failure ??= event.message;
    }
  });
  const startedAt = Date.now();
  const finished = (outcome, components, reason) =>
    emitProgress({
      type: "step.finished",
      id,
      name: label,
      outcome,
      components,
      elapsedMs: Date.now() - startedAt,
      reason,
    });
  emitProgress({ type: "step.started", id, name: label, subject });
  try {
    const result = await fn();
    const components = resultCount(result, counter);
    let outcome = components === 0 ? "empty" : "ok";
    if (failure !== undefined) {
      outcome = "failed";
    }
    finished(outcome, components ?? 0, failure);
    return result;
  } catch (err) {
    finished("failed", 0, err?.message ?? `${err}`);
    throw err;
  } finally {
    off();
  }
}

// Subcommands that are safe to show. Only a word from this list is ever added
// to a tool name, so an option value, a path or a secret never is.
const SUBCOMMANDS = new Set([
  "add",
  "analyze",
  "build",
  "ci",
  "compile",
  "config",
  "cyclonedx",
  "deps",
  "dependencies",
  "dependencyInsight",
  "dependencyTree",
  "dependency:tree",
  "describe",
  "download",
  "env",
  "export",
  "fetch",
  "freeze",
  "generate",
  "graph",
  "info",
  "inspect",
  "install",
  "list",
  "lock",
  "ls",
  "metadata",
  "mod",
  "package",
  "pip",
  "projects",
  "properties",
  "query",
  "resolve",
  "restore",
  "run",
  "show",
  "sync",
  "test",
  "tree",
  "update",
  "version",
  "why",
]);

/**
 * The name of a running build tool, for example "gradle dependencies": the
 * executable and the first argument that is a known subcommand.
 *
 * @param {string} command Executable name or path
 * @param {string[]} [args] Arguments
 * @returns {string} Display name, empty when there is no command
 */
export function toolDisplayName(command, args = []) {
  const base = cleanText(
    path.win32
      .basename(`${command ?? ""}`)
      .replace(/\.(?:exe|cmd|bat|sh|ps1)$/i, ""),
  ).slice(0, 40);
  if (!base) {
    return "";
  }
  for (const arg of Array.isArray(args) ? args : []) {
    // Gradle accepts `:project:task`, of which the task is the subcommand.
    const word =
      typeof arg === "string" && arg.startsWith(":")
        ? arg.slice(arg.lastIndexOf(":") + 1)
        : arg;
    if (SUBCOMMANDS.has(word)) {
      return `${base} ${word}`;
    }
  }
  return base;
}

function duration(ms) {
  return `${((ms || 0) / 1000).toFixed(1)}s`;
}

/**
 * A short readable sentence for an event, used as the `msg` of its log record.
 *
 * @param {Object} event Event from {@link emitProgress}
 * @returns {string} Sentence
 */
export function describeEvent(event) {
  switch (event.type) {
    case "scan.planned":
      return `Scan planned with ${event.total ?? event.steps.length} steps`;
    case "step.started":
      return `Started ${event.name || event.id}`;
    case "step.updated":
      return `Working on ${event.id}`;
    case "step.finished":
      return `Finished ${event.name || event.id}: ${event.outcome}, ${event.components ?? 0} components in ${duration(event.elapsedMs)}`;
    case "scan.updated":
      return `Scanned ${event.done} of ${event.total} paths`;
    case "note":
      return event.message;
    case "bom.written":
      return `Wrote ${event.format || "the"} BOM with ${event.components ?? 0} components to ${event.path || "standard output"}`;
    default:
      return event.type;
  }
}

function levelName(event) {
  if (event.type === "note") {
    if (event.severity === "error") {
      return "error";
    }
    return event.severity === "info" ? "info" : "warn";
  }
  return event.outcome === "failed" ? "warn" : "info";
}

/**
 * Write an event as one NDJSON record when the log format is JSON. Under
 * `--quiet` only error notes are written.
 *
 * @param {Object} event Event from {@link emitProgress}
 * @param {Object} [controller] UI controller, the process default when omitted
 * @returns {void}
 */
export function writeEventRecord(event, controller = ui) {
  if (controller.format !== "json") {
    return;
  }
  const level = levelName(event);
  if (controller.level < 1 && level !== "error") {
    return;
  }
  const { type, ts, ...rest } = event;
  const message = describeEvent(event);
  const fields = { event: type, ...rest };
  if (typeof controller.writeRecord === "function") {
    controller.writeRecord(level, message, fields);
    return;
  }
  controller.stream?.write?.(
    `${JSON.stringify({ ts, level, msg: message, ...fields })}\n`,
  );
}

onProgress((event) => writeEventRecord(event));
