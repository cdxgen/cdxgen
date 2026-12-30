/**
 * Live-region CLI UI controller.
 *
 * Layer 0: imports nothing outside `lib/core`. The mechanism is a single live
 * region: a block of lines rewritten in place by rewinding only by the previous
 * frame's height. The block never ends with a newline until `stop()`, so every
 * update is a single `write` and a crashed process can never leave a torn frame
 * on screen.
 *
 * While the region is on, a worker thread animates it, so that it keeps moving
 * while a synchronous child process blocks this thread. `uiWorker.js` builds
 * the frames for both threads and describes which of them may write when.
 *
 * The UX layer on top is the phase model: `ui.phase(label)` returns a handle
 * whose `detail`/`progress`/`succeed`/`fail`/`skip` calls drive the region. In
 * non-interactive mode the same calls emit at most one plain line per state
 * transition, so callers never branch on `ui.interactive`.
 */

import process from "node:process";
import { formatWithOptions, inspect } from "node:util";
import { isMainThread, Worker } from "node:worker_threads";

import { readEnvironmentVariable } from "./activity.js";
import { diagnosticStream, TRACE_MODE, traceLog } from "./logger.js";
import {
  detectTerminalFeatures,
  onChildProcess,
  sanitizeKeepingLinks,
  TERMINAL_FEATURE_VARIABLES,
  tabProgress,
} from "./terminalFeatures.js";
import {
  INTERRUPT_SIGNALS,
  PROMPT_SIGNALS,
  passOnSignal,
  SUSPEND_SIGNAL,
  wasInterrupted,
} from "./terminalSignals.js";
import { sanitizeTerminalText, stripAnsi } from "./text.js";
import { formatDuration, resolveTheme } from "./theme.js";
import {
  acquireMain,
  awaitAck,
  buildFrame,
  CONTROL,
  composeWrite,
  REFRESH_MS,
  reclaim,
  releaseMain,
} from "./uiWorker.js";

const HIDE_CURSOR = "\x1b[?25l";
const SHOW_CURSOR = "\x1b[?25h";

// What a write returns once the terminal window or connection is gone.
const TERMINAL_GONE = new Set(["EIO", "ENXIO", "EPIPE"]);

// Marks the signal listeners of every controller, also in a second copy of this
// module, to tell them from those of a program that embeds cdxgen.
const OWN_LISTENER = Symbol.for("cdxgen.ui.signalListener");

// What each controller does once a suspended process is continued.
const suspended = [];

/**
 * Stop this process as Ctrl-Z does without a listener. The call that raises the
 * signal returns when the shell continues the process.
 */
function stopProcess() {
  const listeners = process.listeners(SUSPEND_SIGNAL);
  for (const listener of listeners) {
    process.off(SUSPEND_SIGNAL, listener);
  }
  try {
    passOnSignal(SUSPEND_SIGNAL);
  } finally {
    for (const listener of listeners) {
      process.on(SUSPEND_SIGNAL, listener);
    }
    for (const resume of suspended.splice(0)) {
      resume();
    }
  }
}

const LEVEL_SILENT = 0;
const LEVEL_NORMAL = 1;
const LEVEL_VERBOSE = 2;
const LEVEL_DEBUG = 3;

const LEVEL_NAMES = new Map([
  ["silent", LEVEL_SILENT],
  ["quiet", LEVEL_SILENT],
  ["error", LEVEL_SILENT],
  ["normal", LEVEL_NORMAL],
  ["info", LEVEL_NORMAL],
  ["warn", LEVEL_NORMAL],
  ["verbose", LEVEL_VERBOSE],
  ["debug", LEVEL_DEBUG],
]);

// Phase status to the theme style, symbol and log level of its committed line.
const PHASE_OUTCOMES = {
  succeeded: { meaning: "success", level: "info" },
  failed: { meaning: "failure", level: "error" },
  skipped: { meaning: "skipped", level: "warn" },
};

/**
 * Resolve a capability snapshot for the live region. Re-runs cleanly when given
 * `overrides` (used by tests with a fake stream and a captive env object).
 *
 * `FORCE_COLOR` non-empty wins over `isatty()`; `TERM` in {dumb, unknown}
 * forces non-interactive; `NO_COLOR` non-empty disables color but not the live
 * region; `CDXGEN_NO_PROGRESS` and `CI=true` disable the live region. Plain mode
 * (`CDXGEN_PLAIN` or the `plain` override) disables it too, leaving colour as it
 * would be. A worker thread needs no special case: its stdio is a pipe, so
 * `isTTY` is undefined.
 *
 * @param {object} [overrides] Overrides for stream, env, and resolved flags
 * @returns {{stream: object, interactive: boolean, plain: boolean, color: boolean, depth: 16|256, unicode: boolean, features: {tabProgress: boolean, links: boolean, syncOutput: boolean}, glyphs: object, columns: () => number, rows: () => number}} Capability snapshot
 */
export function detectCapabilities(overrides = {}) {
  // `CDXGEN_LOG_STREAM=stdout` is the documented escape hatch for callers that
  // scraped v12's stdout. Resolving the destination here rather than pinning
  // stderr is what makes it apply to the region, the banners and the tables
  // instead of only to the thought and trace logs.
  const stream = overrides.stream || diagnosticStream;
  const env = overrides.env;
  const read = (name) => (env ? env[name] : readEnvironmentVariable(name));
  const isSet = (name) => {
    const value = read(name);
    return value !== undefined && value !== null && value !== "";
  };
  const term = `${read("TERM") || ""}`.toLowerCase();
  const isDumbTerm = term === "dumb" || term === "unknown";
  const ci = `${read("CI") || ""}`.toLowerCase() === "true";
  const noProgressEnv = `${read("CDXGEN_NO_PROGRESS") || ""}`.toLowerCase();
  const noProgress =
    overrides.noProgress === true ||
    noProgressEnv === "true" ||
    noProgressEnv === "1";
  const plainEnv = `${read("CDXGEN_PLAIN") || ""}`.toLowerCase();
  const plain =
    overrides.plain !== undefined
      ? !!overrides.plain
      : plainEnv === "true" || plainEnv === "1";
  const animated =
    overrides.interactive !== undefined
      ? !!overrides.interactive
      : stream?.isTTY === true && !isDumbTerm && !ci && !noProgress;
  const color =
    overrides.color !== undefined
      ? !!overrides.color
      : isSet("FORCE_COLOR") || (animated && !isSet("NO_COLOR"));
  const interactive = animated && !plain;
  const depth = isSet("COLORTERM") || term.includes("256color") ? 256 : 16;
  const features = detectTerminalFeatures({
    env: Object.fromEntries(
      TERMINAL_FEATURE_VARIABLES.map((name) => [name, read(name)]),
    ),
    stream: plain ? undefined : stream,
  });
  // Legacy Windows consoles draw braille and box-drawing glyphs as boxes.
  // Windows Terminal and VS Code advertise themselves, and every other platform
  // is assumed UTF-8 capable. CDXGEN_UNICODE overrides the guess either way.
  const unicodeEnv = `${read("CDXGEN_UNICODE") || ""}`.toLowerCase();
  let unicode;
  if (overrides.unicode !== undefined) {
    unicode = !!overrides.unicode;
  } else if (unicodeEnv === "true" || unicodeEnv === "1") {
    unicode = true;
  } else if (unicodeEnv === "false" || unicodeEnv === "0") {
    unicode = false;
  } else {
    unicode =
      process.platform !== "win32" ||
      isSet("WT_SESSION") ||
      read("TERM_PROGRAM") === "vscode";
  }
  const { symbols } = resolveTheme({ unicode });
  return {
    stream,
    interactive,
    plain,
    color,
    depth,
    unicode,
    features,
    glyphs: {
      frames: symbols.frames,
      ellipsis: symbols.ellipsis,
      succeeded: symbols.success,
      failed: symbols.failure,
      skipped: symbols.skipped,
    },
    // Read per frame so a terminal resize self-corrects on the next tick.
    columns: () => (Number(stream?.columns) > 0 ? Number(stream.columns) : 80),
    rows: () => (Number(stream?.rows) > 0 ? Number(stream.rows) : 25),
  };
}

/**
 * Resolve the verbosity level. Existing debug env vars win over the flag so no
 * user's CI breaks.
 *
 * @param {number|string} [explicit] Flag-derived level
 * @returns {number} Level in 0..3
 */
function resolveLevel(explicit) {
  const named = LEVEL_NAMES.get(
    `${readEnvironmentVariable("CDXGEN_LOG_LEVEL") || ""}`.toLowerCase(),
  );
  if (named !== undefined) {
    return named;
  }
  if (
    readEnvironmentVariable("CDXGEN_DEBUG_MODE") === "debug" ||
    readEnvironmentVariable("SCAN_DEBUG_MODE") === "debug"
  ) {
    return LEVEL_DEBUG;
  }
  if (explicit === undefined || explicit === null) {
    return LEVEL_NORMAL;
  }
  const numeric = Number(explicit);
  if (!Number.isFinite(numeric)) {
    return LEVEL_NAMES.get(`${explicit}`.toLowerCase()) ?? LEVEL_NORMAL;
  }
  return Math.max(LEVEL_SILENT, Math.min(LEVEL_DEBUG, Math.round(numeric)));
}

/**
 * Resolve the log serialization format. The env var wins over the flag.
 *
 * @param {string} [explicit] Flag-derived format
 * @returns {("text"|"json")} Resolved format
 */
function resolveFormat(explicit) {
  const fromEnv =
    `${readEnvironmentVariable("CDXGEN_LOG_FORMAT") || ""}`.toLowerCase();
  if (fromEnv === "json" || fromEnv === "text") {
    return fromEnv;
  }
  return `${explicit || ""}`.toLowerCase() === "json" ? "json" : "text";
}

/**
 * Format console-style arguments into a single line.
 *
 * @param {unknown[]} args Arguments
 * @returns {string} Formatted line
 */
function formatArgs(args) {
  if (args.length === 0) {
    return "";
  }
  return args
    .map((arg) =>
      typeof arg === "string"
        ? arg
        : inspect(arg, {
            colors: false,
            breakLength: Number.POSITIVE_INFINITY,
          }),
    )
    .join(" ");
}

/**
 * Create a live-region controller.
 *
 * @param {object} [options] Controller options
 * @param {object} [options.stream] Writable stream (default: the diagnostic stream, stderr unless `CDXGEN_LOG_STREAM=stdout`)
 * @param {number|string} [options.level] Verbosity ladder 0..3
 * @param {("text"|"json")} [options.format] Log serialization format
 * @param {boolean} [options.noProgress] Force-disable the live region
 * @param {boolean} [options.color] Force color on or off
 * @param {boolean} [options.interactive] Force the live region on or off
 * @param {boolean} [options.plain] One line per event and no redrawing
 * @param {boolean} [options.worker] Set to false to draw on this thread only
 * @param {() => number} [options.now] Clock, injectable for tests; it keeps the drawing on this thread
 * @returns {object} Controller
 */
export function createUi(options = {}) {
  let plain = options.plain;
  let caps = detectCapabilities(options);
  let level = resolveLevel(options.level);
  let format = resolveFormat(options.format);
  const now = typeof options.now === "function" ? options.now : Date.now;

  const resolvedFormat = (next) =>
    next.format !== undefined ? resolveFormat(next.format) : format;

  // JSON log format disables the live region entirely: NDJSON to stderr only.
  const isLive = () => caps.interactive && format !== "json";

  /** @type {object[]} Phases currently running, in start order. */
  const running = [];
  let board = null;
  let holds = 0;
  let lastRenderAt = 0;
  let dirty = false;
  let stopped = false;
  let interval = null;
  let cursorHidden = false;
  let signalsInstalled = false;
  let promptSignalsOn = false;
  let promptSignalsTimer = null;
  let watchedStream = null;
  let unwatchChildren = null;
  // Shared with the worker; see uiWorker.js for who may write when.
  const control = new Int32Array(new SharedArrayBuffer(CONTROL.size * 4));
  // undefined before the first use, null when there is none to be had.
  let worker;
  let lineSeq = 0;

  const height = () => Atomics.load(control, CONTROL.height);
  const regionActive = () => running.length > 0 || board !== null;

  function write(chunk) {
    const stream = caps.stream;
    if (!chunk || typeof stream?.write !== "function") {
      return;
    }
    try {
      stream.write(chunk);
    } catch (err) {
      // A consumer that closed the pipe (`| head`) must not produce a stack.
      if (err?.code !== "EPIPE") {
        throw err;
      }
    }
  }

  function terminateWorker() {
    const current = worker;
    worker = undefined;
    if (current) {
      reclaim(control);
      current.terminate()?.catch?.(() => {
        // A worker that is already gone needs no stopping.
      });
    }
  }

  // The worker is not tried again once it has failed.
  function dropWorker(failed) {
    if (failed === worker) {
      terminateWorker();
      worker = null;
    }
  }

  function startWorker() {
    const stream = caps.stream;
    if (
      worker !== undefined ||
      options.worker === false ||
      typeof options.now === "function" ||
      !isMainThread ||
      stream?.isTTY !== true ||
      !Number.isInteger(stream.fd)
    ) {
      return;
    }
    Atomics.store(control, CONTROL.broken, 0);
    try {
      const started = new Worker(new URL("./uiWorker.js", import.meta.url), {
        workerData: { cdxgenUiRegion: { fd: stream.fd, control } },
        stdout: true,
        stderr: true,
      });
      // Without a listener, a worker that cannot load would end the process.
      started.on("error", () => dropWorker(started));
      started.on("exit", () => dropWorker(started));
      started.unref();
      worker = started;
    } catch {
      // Node.js refuses workers under --permission, and a compiled single-file
      // program may not carry the worker file. This thread keeps drawing.
      worker = null;
    }
  }

  function snapshot() {
    const held = holds > 0 || !isLive();
    return {
      phases: held
        ? []
        : running
            .filter((phase) => !(board && phase.hidden))
            .map((phase) => ({
              label: phase.label,
              detail: phase.detailText,
              done: phase.done,
              total: phase.total,
              countText: phase.countText,
              elapsed: phase.elapsed,
              hint: phase.hint,
              startedAt: phase.startedAt,
            })),
      board: held ? null : board,
      columns: caps.columns(),
      rows: caps.rows(),
      theme: { color: caps.color, unicode: caps.unicode, depth: caps.depth },
      features: {
        tabProgress: caps.features.tabProgress,
        syncOutput: caps.features.syncOutput,
      },
    };
  }

  function post(message) {
    try {
      worker?.postMessage(message);
      return !!worker;
    } catch {
      dropWorker(worker);
      return false;
    }
  }

  /**
   * Replace the region on screen, printing a permanent line above it if given.
   * This thread writes unless the worker owns the terminal, in which case the
   * worker gets the new state, and a line is waited for.
   *
   * @param {string} [line] Sanitized line
   */
  function draw(line) {
    const state = snapshot();
    const epoch = Atomics.load(control, CONTROL.epoch);
    if (!acquireMain(control)) {
      if (line === undefined) {
        post({ state, epoch });
        return;
      }
      lineSeq += 1;
      if (post({ state, epoch, line, seq: lineSeq })) {
        if (awaitAck(control, lineSeq)) {
          return;
        }
      }
      dropWorker(worker);
      // The worker may have written it while the terminal was taken back.
      if (Atomics.load(control, CONTROL.ack) === lineSeq) {
        line = undefined;
      }
      if (!acquireMain(control)) {
        reclaim(control);
        acquireMain(control);
      }
    }
    try {
      const frame = composeWrite(state, { height: height(), line, now: now() });
      write(frame.text);
      Atomics.store(control, CONTROL.height, frame.height);
      if (frame.tab) {
        Atomics.store(control, CONTROL.tab, 1);
      }
    } finally {
      releaseMain(control);
    }
    // The worker takes over from this state once it runs.
    post({ state, epoch });
  }

  function render() {
    if (!isLive()) {
      return;
    }
    draw();
    lastRenderAt = now();
    dirty = false;
  }

  /**
   * Request a redraw. State transitions render at once; detail and progress
   * updates are coalesced to one frame per REFRESH_MS, so a caller reporting
   * per-file progress in a tight loop costs one write per frame, not per file.
   *
   * @param {boolean} [force] Render immediately regardless of the throttle
   */
  function requestRender(force = false) {
    if (!isLive()) {
      return;
    }
    dirty = true;
    if (force || now() - lastRenderAt >= REFRESH_MS) {
      render();
    }
  }

  function tick() {
    if (Atomics.load(control, CONTROL.broken)) {
      dropWorker(worker);
    }
    if (dirty || regionActive()) {
      render();
    }
  }

  // Take the region off the screen, from whichever thread drew it.
  function clearRegion() {
    reclaim(control);
    const rows = height();
    if (rows > 0) {
      write(`\r\x1b[2K${"\x1b[1A\x1b[2K".repeat(rows - 1)}`);
      Atomics.store(control, CONTROL.height, 0);
    }
  }

  function clearTabProgress() {
    if (Atomics.exchange(control, CONTROL.tab, 0)) {
      write(tabProgress(caps.features, "none"));
    }
  }

  function hideCursor() {
    if (!cursorHidden) {
      write(HIDE_CURSOR);
      cursorHidden = true;
    }
  }

  function showCursor() {
    if (cursorHidden) {
      write(SHOW_CURSOR);
      cursorHidden = false;
    }
  }

  function startTimer() {
    if (stopped || !isLive()) {
      return;
    }
    if (holds === 0) {
      hideCursor();
    }
    startWorker();
    unwatchChildren ??= onChildProcess(beforeChild);
    if (!interval) {
      // unref() so a forgotten stop() can never hold the process open.
      interval = setInterval(tick, REFRESH_MS);
      interval.unref?.();
    }
    installSignalHandlers();
    watchStream(caps.stream);
  }

  function stopTimer() {
    if (interval) {
      clearInterval(interval);
      interval = null;
    }
  }

  // The region has nothing left to show.
  function goIdle() {
    if (isLive()) {
      clearRegion();
      clearTabProgress();
    }
    stopTimer();
  }

  function beforeChild(sharesTerminal) {
    if (!isLive()) {
      return;
    }
    if (sharesTerminal) {
      hold();
    } else if (dirty) {
      // This thread is about to block, so the worker needs the latest state now.
      render();
    }
    // The first process of a container never gets a signal that it does not
    // listen for, so there a late signal is better than a lost one.
    if (process.pid !== 1) {
      ignorePromptSignals();
    }
    return (result) => {
      if (signalsInstalled && wasInterrupted(result)) {
        onSignal("SIGINT");
      }
      if (sharesTerminal) {
        release();
      }
      // The code after the child may start another one before the event loop
      // runs again, so the listeners wait until it does.
      if (signalsInstalled && !promptSignalsTimer) {
        promptSignalsTimer = setImmediate(listenForPromptSignals);
        promptSignalsTimer.unref?.();
      }
    };
  }

  // Clear the region and restore the terminal on the way out. It works whether
  // or not the worker is alive.
  function restoreTerminal() {
    stopTimer();
    clearRegion();
    clearTabProgress();
    showCursor();
  }

  /**
   * Restore the terminal and then let the signal do what it would have done.
   *
   * @param {NodeJS.Signals} signal The received signal
   */
  function onSignal(signal) {
    // A program that embeds cdxgen and listens too decides what happens next.
    if (process.listeners(signal).some((it) => !it[OWN_LISTENER])) {
      restoreTerminal();
      return;
    }
    if (signal === SUSPEND_SIGNAL) {
      suspend();
      return;
    }
    removeSignalHandlers();
    try {
      restoreTerminal();
    } finally {
      passOnSignal(signal);
    }
  }

  // Leave the terminal to the shell on Ctrl-Z. The process stops after every
  // controller has done so.
  function suspend() {
    hold();
    clearTabProgress();
    if (suspended.push(release) === 1) {
      setImmediate(stopProcess);
    }
  }

  // A scan that outlives its terminal, such as a disowned job, goes on. Any
  // other error ends the process unless someone else handles it.
  function onStreamError(error) {
    if (!TERMINAL_GONE.has(error?.code) && this.listenerCount("error") === 1) {
      throw error;
    }
  }

  function watchStream(stream) {
    if (watchedStream === stream) {
      return;
    }
    const previous = watchedStream;
    watchedStream = stream;
    if (previous) {
      // A stream reports a failed write only after the write has returned.
      setImmediate(() => {
        if (watchedStream !== previous) {
          previous.off?.("error", onStreamError);
        }
      });
    }
    if (!stream?.listeners?.("error").includes(onStreamError)) {
      stream?.on?.("error", onStreamError);
    }
  }

  function listenForPromptSignals() {
    promptSignalsTimer = null;
    if (!promptSignalsOn) {
      promptSignalsOn = true;
      for (const signal of PROMPT_SIGNALS) {
        process.prependListener(signal, onSignal);
      }
    }
  }

  function ignorePromptSignals() {
    clearImmediate(promptSignalsTimer);
    promptSignalsTimer = null;
    if (promptSignalsOn) {
      promptSignalsOn = false;
      for (const signal of PROMPT_SIGNALS) {
        process.off(signal, onSignal);
      }
    }
  }

  onSignal[OWN_LISTENER] = true;

  function installSignalHandlers() {
    if (signalsInstalled) {
      return;
    }
    signalsInstalled = true;
    // First in line, so that a listener added with once() is still there when
    // onSignal looks for others.
    for (const signal of INTERRUPT_SIGNALS) {
      process.prependListener(signal, onSignal);
    }
    listenForPromptSignals();
    process.on("exit", restoreTerminal);
    // Runs before the error is printed, which would otherwise land in the
    // region. It does not change what happens to the error.
    process.on("uncaughtExceptionMonitor", restoreTerminal);
  }

  function removeSignalHandlers() {
    if (!signalsInstalled) {
      return;
    }
    signalsInstalled = false;
    for (const signal of INTERRUPT_SIGNALS) {
      process.off(signal, onSignal);
    }
    ignorePromptSignals();
    process.off("exit", restoreTerminal);
    process.off("uncaughtExceptionMonitor", restoreTerminal);
  }

  /**
   * Clear the region and draw nothing until the matching {@link release},
   * because something else writes to the terminal. Calls nest.
   */
  function hold() {
    holds += 1;
    if (holds === 1 && isLive()) {
      clearRegion();
      showCursor();
    }
  }

  /** End one {@link hold}. */
  function release() {
    if (holds === 0) {
      return;
    }
    holds -= 1;
    if (holds === 0 && regionActive() && isLive() && !stopped) {
      hideCursor();
      render();
    }
  }

  /**
   * Show a board above the running phases, or remove it with null. The model is
   * plain data that can be copied to the worker; `renderBoard` draws it.
   * Phases with `hidden` set are not drawn while there is a board.
   *
   * @param {object|null} model Board model
   */
  function setBoard(model) {
    const next = model ?? null;
    const appeared = board === null && next !== null;
    board = next;
    if (regionActive()) {
      startTimer();
      requestRender(appeared);
    } else {
      goIdle();
    }
  }

  /**
   * Print a line above the live region. The line becomes permanent scrollback
   * and the region is redrawn below it, in exactly one `write` so a frame is
   * never left torn.
   *
   * @param {string} text Line to print, without a trailing newline
   */
  function print(text) {
    const line = sanitizeKeepingLinks(text, sanitizeTerminalText);
    if (!isLive()) {
      write(`${line}\n`);
      return;
    }
    draw(line);
    lastRenderAt = now();
    dirty = false;
  }

  /**
   * Write one NDJSON record with fields of its own. Nothing is written in the
   * text format, whose readers get a line made for them instead.
   *
   * @param {string} levelName Record level
   * @param {string} message Message text
   * @param {Object} [fields] Further fields; `ts` replaces the time of writing
   */
  function writeRecord(levelName, message, fields = {}) {
    if (format !== "json") {
      return;
    }
    const { ts, ...rest } = fields;
    write(
      `${JSON.stringify({
        ts: ts || new Date().toISOString(),
        level: levelName,
        msg: message,
        ...rest,
      })}\n`,
    );
  }

  /**
   * Emit one leveled record: NDJSON when the json format is selected, otherwise
   * a line through the live-region-aware print path.
   *
   * @param {string} levelName Record level
   * @param {string} message Message text
   */
  function writeLine(levelName, message) {
    if (format === "json") {
      writeRecord(levelName, message);
      return;
    }
    print(message);
  }

  /**
   * Run `fn` with the region held, then redraw. Used when something else must
   * own the terminal.
   *
   * @param {() => any} fn Work to run with the region cleared
   * @returns {any} Result of `fn`
   */
  function pause(fn) {
    hold();
    try {
      return fn();
    } finally {
      release();
    }
  }

  /**
   * Mirror a phase transition onto the trace stream.
   *
   * The live region is a terminal affordance, so a piped consumer such as the
   * cdxui terminal UI would otherwise have to scrape formatted lines to learn
   * what cdxgen is doing. Emitting the phase model structurally lets it render
   * its own progress. `progress` transitions are throttled to the frame
   * interval so a per-file loop costs one event per frame, not one per file.
   *
   * @param {object} handle Phase handle
   * @param {string} state One of started, progress, succeeded, failed, skipped
   */
  function tracePhase(handle, state) {
    if (!TRACE_MODE) {
      return;
    }
    const at = now();
    if (state === "progress") {
      if (at - (handle.tracedAt || 0) < REFRESH_MS) {
        return;
      }
      handle.tracedAt = at;
    }
    traceLog("phase", {
      phase: handle.label,
      state,
      detail: handle.detailText ?? undefined,
      note: handle.note ?? undefined,
      done: handle.total > 0 ? handle.done : undefined,
      total: handle.total > 0 ? handle.total : undefined,
      elapsedMs: at - handle.startedAt,
    });
  }

  function commitPhase(phase) {
    const outcome = PHASE_OUTCOMES[phase.status] || PHASE_OUTCOMES.succeeded;
    const theme = currentTheme();
    const glyph = theme.symbols[outcome.meaning];
    const style =
      outcome.meaning === "skipped" ? theme.warning : theme[outcome.meaning];
    const elapsed = theme.muted(formatDuration(now() - phase.startedAt));
    const parts = [phase.label, phase.note, elapsed];
    const message = `${style(glyph)} ${parts.filter(Boolean).join("  ")}`;
    writeLine(outcome.level, caps.color ? message : stripAnsi(message));
  }

  function currentTheme() {
    return resolveTheme({
      color: caps.color,
      unicode: caps.unicode,
      depth: caps.depth,
    });
  }

  /**
   * Begin a named phase.
   *
   * @param {string} label Phase label
   * @param {object} [details] Phase details
   * @param {boolean} [details.hidden] Leave the phase out of the region while there is a board
   * @param {boolean} [details.elapsed] Show how long the phase has run
   * @param {{afterMs: number, text: string}} [details.hint] Line shown under the row once the phase has run that long
   * @returns {object} Phase handle
   */
  function phase(label, { hidden = false, elapsed = false, hint } = {}) {
    const handle = {
      label: label || "working",
      hidden,
      elapsed,
      hint: hint?.text ? { afterMs: hint.afterMs, text: `${hint.text}` } : null,
      detailText: null,
      countText: null,
      done: 0,
      total: 0,
      status: "running",
      startedAt: now(),
      note: null,
      committed: false,
      tracedAt: 0,

      /**
       * Replace the trailing detail text on this phase's row.
       *
       * @param {string} text Detail text
       * @returns {object} This handle
       */
      detail(text) {
        if (!this.committed) {
          this.detailText = text ? `${text}` : null;
          tracePhase(this, "progress");
          requestRender();
        }
        return this;
      },

      /**
       * Switch this phase's row to a progress bar.
       *
       * @param {number} done Completed units
       * @param {number} total Total units
       * @param {string} [countText] Text shown instead of "done/total", such as sizes
       * @returns {object} This handle
       */
      progress(done, total, countText) {
        if (!this.committed) {
          this.done = Number(done) || 0;
          this.total = Number(total) || 0;
          this.countText = countText ? `${countText}` : null;
          tracePhase(this, "progress");
          requestRender();
        }
        return this;
      },

      /**
       * Remove this phase without printing a line for it.
       */
      dismiss() {
        if (!this.committed) {
          this.committed = true;
          remove(this);
          if (regionActive()) {
            requestRender(true);
          }
        }
      },

      /**
       * Commit this phase as succeeded.
       *
       * @param {string} [summary] One-line outcome summary
       */
      succeed(summary) {
        finish(this, "succeeded", summary);
      },

      /**
       * Commit this phase as failed.
       *
       * @param {Error|string} [err] Failure cause
       */
      fail(err) {
        finish(
          this,
          "failed",
          err instanceof Error ? err.message : `${err ?? "failed"}`,
        );
      },

      /**
       * Commit this phase as skipped.
       *
       * @param {string} [reason] Why the phase was skipped
       */
      skip(reason) {
        finish(this, "skipped", reason || "skipped");
      },
    };
    running.push(handle);
    tracePhase(handle, "started");
    if (caps.plain && level >= LEVEL_NORMAL) {
      writeLine("info", `${handle.label}${currentTheme().symbols.ellipsis}`);
    }
    startTimer();
    requestRender(true);
    return handle;
  }

  function remove(handle) {
    const index = running.indexOf(handle);
    if (index >= 0) {
      running.splice(index, 1);
    }
    if (!regionActive()) {
      // Clear the region so a committed line is not drawn over a stale frame.
      goIdle();
    }
  }

  function finish(handle, status, note) {
    if (handle.committed) {
      return;
    }
    handle.committed = true;
    handle.status = status;
    handle.note = note ? `${note}` : null;
    tracePhase(handle, status);
    remove(handle);
    if (level >= LEVEL_NORMAL || status === "failed") {
      commitPhase(handle);
    }
    if (regionActive()) {
      requestRender(true);
    }
  }

  /**
   * Stop the controller: halt the timer, commit the final frame, restore the
   * cursor, and detach signal handlers. Safe to call more than once.
   */
  function stop() {
    if (stopped) {
      return;
    }
    stopped = true;
    stopTimer();
    if (isLive()) {
      // The final frame is committed with the one newline the region owes.
      const lines = buildFrame(snapshot(), now());
      clearRegion();
      clearTabProgress();
      write(lines.length > 0 ? `${lines.join("\n")}\n` : "");
    }
    showCursor();
    removeSignalHandlers();
    watchStream(null);
    unwatchChildren?.();
    unwatchChildren = null;
    terminateWorker();
  }

  /**
   * Re-resolve capabilities, level, and format. Used by the CLI once flags are
   * parsed, and by the server to force non-interactive NDJSON.
   *
   * @param {object} [next] Same shape as the constructor options
   */
  function configure(next = {}) {
    // The worker is bound to the old stream and settings; it restarts on use.
    terminateWorker();
    if (next.plain !== undefined) {
      plain = !!next.plain;
    }
    const wasLive = isLive();
    const stream = next.stream || caps.stream;
    const updated = detectCapabilities({ ...next, plain, stream });
    if (wasLive && !(updated.interactive && resolvedFormat(next) !== "json")) {
      clearRegion();
      clearTabProgress();
    }
    caps = updated;
    if (next.level !== undefined) {
      level = resolveLevel(next.level);
    }
    if (next.format !== undefined) {
      format = resolveFormat(next.format);
    }
    if (!isLive()) {
      stopTimer();
      showCursor();
      removeSignalHandlers();
      watchStream(null);
    } else if (regionActive()) {
      startTimer();
    }
  }

  const logApi = {
    /**
     * Log an error. Always emitted, at every level.
     *
     * @param {...unknown} args Message parts
     */
    error(...args) {
      writeLine("error", formatArgs(args));
    },
    /**
     * Log a warning.
     *
     * @param {...unknown} args Message parts
     */
    warn(...args) {
      if (level >= LEVEL_NORMAL) {
        writeLine("warn", formatArgs(args));
      }
    },
    /**
     * Log an informational message.
     *
     * @param {...unknown} args Message parts
     */
    info(...args) {
      if (level >= LEVEL_NORMAL) {
        writeLine("info", formatArgs(args));
      }
    },
    /**
     * Log a debug message. Shown from verbosity level 2.
     *
     * @param {...unknown} args Message parts
     */
    debug(...args) {
      if (level >= LEVEL_VERBOSE) {
        writeLine("debug", formatArgs(args));
      }
    },
  };

  /**
   * Print an informational line above the live region. It is left out in quiet
   * mode, and is a record like any other when the json format is selected.
   *
   * @param {string} text Line to print, without a trailing newline
   */
  function printInfo(text) {
    if (level >= LEVEL_NORMAL) {
      writeLine("info", format === "json" ? `${text}`.trim() : text);
    }
  }

  /**
   * Draw the region now, for a caller about to block this thread with work the
   * controller cannot see.
   */
  function flush() {
    if (regionActive()) {
      render();
    }
  }

  return {
    print: printInfo,
    writeLine,
    writeRecord,
    phase,
    flush,
    pause,
    hold,
    release,
    setBoard,
    stop,
    configure,
    log: logApi,
    get interactive() {
      return isLive();
    },
    get color() {
      return caps.color;
    },
    get level() {
      return level;
    },
    get format() {
      return format;
    },
    get stream() {
      return caps.stream;
    },
    get theme() {
      return currentTheme();
    },
    get plain() {
      return caps.plain;
    },
    get features() {
      return format === "json"
        ? { tabProgress: false, links: false, syncOutput: false }
        : { ...caps.features };
    },
    columns: () => caps.columns(),
    rows: () => caps.rows(),
  };
}

/**
 * Process-wide default live-region UI controller instance. Library code imports
 * this directly; the CLI reconfigures it once flags are parsed.
 *
 * @type {Object}
 */
export const ui = createUi({});

/**
 * Convenience facade exposing leveled log methods (`error`, `warn`, `info`,
 * `debug`) that delegate to the default controller instance.
 *
 * @type {Object}
 */
export const log = {
  /**
   * Log an error through the default controller.
   *
   * @param {...unknown} args Message parts
   */
  error: (...args) => ui.log.error(...args),
  /**
   * Log a warning through the default controller.
   *
   * @param {...unknown} args Message parts
   */
  warn: (...args) => ui.log.warn(...args),
  /**
   * Log an informational message through the default controller.
   *
   * @param {...unknown} args Message parts
   */
  info: (...args) => ui.log.info(...args),
  /**
   * Log a debug message through the default controller.
   *
   * @param {...unknown} args Message parts
   */
  debug: (...args) => ui.log.debug(...args),
};

// Minimum verbosity level for each shimmed console method.
const CONSOLE_ROUTES = {
  log: { level: LEVEL_NORMAL, name: "info" },
  info: { level: LEVEL_NORMAL, name: "info" },
  warn: { level: LEVEL_NORMAL, name: "warn" },
  error: { level: LEVEL_SILENT, name: "error" },
  debug: { level: LEVEL_VERBOSE, name: "debug" },
  trace: { level: LEVEL_DEBUG, name: "trace" },
};

let originalConsole = null;

/**
 * Install a global `console` shim routing `log`/`info`/`warn`/`error`/`debug`/
 * `trace` through the controller. This converts every existing `console.*` call
 * site to land on the diagnostic stream above the live region without editing
 * any of them. Unknown members delegate to the real console.
 *
 * @param {object} [uiInstance] Controller to route through
 * @returns {() => void} Function that restores the original console
 */
export function installConsoleShim(uiInstance = ui) {
  if (originalConsole !== null) {
    return restoreConsole;
  }
  originalConsole = globalThis.console;
  const overrides = {};
  for (const [method, route] of Object.entries(CONSOLE_ROUTES)) {
    overrides[method] = (...args) => {
      if (uiInstance.level < route.level) {
        return;
      }
      const formatted = formatWithOptions(
        { colors: uiInstance.color },
        ...args,
      );
      // Streams without color (pipes, CI, NO_COLOR) stay free of escape bytes
      // so the diagnostic stream is grep-safe.
      uiInstance.writeLine(
        route.name,
        uiInstance.color ? formatted : stripAnsi(formatted),
      );
    };
  }
  globalThis.console = new Proxy(originalConsole, {
    get(target, prop, receiver) {
      return Object.hasOwn(overrides, prop)
        ? overrides[prop]
        : Reflect.get(target, prop, receiver);
    },
  });
  return restoreConsole;
}

/**
 * Restore the console captured by {@link installConsoleShim}. Safe to call when
 * no shim is installed.
 */
export function restoreConsole() {
  if (originalConsole !== null) {
    globalThis.console = originalConsole;
    originalConsole = null;
  }
}
