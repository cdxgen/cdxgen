/**
 * Optional terminal escape sequences (tab progress, hyperlinks, synchronized
 * output) and the point at which a child process takes over the terminal.
 *
 * A sequence is sent only to a terminal whose own documentation says it
 * understands it; an unknown terminal receives none. The table in
 * docs/ADVANCED.md cites those documents.
 *
 * Layer 0 leaf: imports nothing, so that the drawing worker and the process
 * spawning code can both load it.
 */

/** Environment variables {@link detectTerminalFeatures} looks at. */
export const TERMINAL_FEATURE_VARIABLES = Object.freeze([
  "CDXGEN_TERMINAL_FEATURES",
  "STY",
  "TERM",
  "TERM_FEATURES",
  "TERM_PROGRAM",
  "TERM_PROGRAM_VERSION",
  "TMUX",
  "VTE_VERSION",
  "WT_SESSION",
]);

const OFF = Object.freeze({
  tabProgress: false,
  links: false,
  syncOutput: false,
});

/**
 * Compare a dotted version with a minimum. An absent or unreadable version is
 * older than any minimum.
 *
 * @param {string} version Version such as "1.108.1"
 * @param {number[]} minimum Minimum as numbers
 * @returns {boolean} True when the version is at least the minimum
 */
function atLeast(version, minimum) {
  const parts = `${version || ""}`
    .split(".")
    .map((part) => Number.parseInt(part, 10));
  if (!Number.isInteger(parts[0])) {
    return false;
  }
  for (let i = 0; i < minimum.length; i += 1) {
    const part = parts[i] || 0;
    if (part !== minimum[i]) {
      return part > minimum[i];
    }
  }
  return true;
}

/**
 * Feature codes of the iTerm2 `TERM_FEATURES` variable, without their numbers.
 *
 * @param {string} value Variable value, such as "T3CwLrSc7UuSyH"
 * @returns {Set<string>} Codes
 */
function featureCodes(value) {
  return new Set(`${value || ""}`.match(/[A-Z][a-z]*/g) || []);
}

/**
 * Decide which sequences the terminal behind a stream understands.
 *
 * Everything is off without a terminal, inside tmux or screen (they do not pass
 * these sequences through by default), and when CDXGEN_TERMINAL_FEATURES is
 * `false` or `0`.
 *
 * @param {object} [options] Inputs
 * @param {Record<string, string|undefined>} [options.env] The variables listed in {@link TERMINAL_FEATURE_VARIABLES}
 * @param {{isTTY?: boolean}} [options.stream] Stream that would receive the sequences
 * @returns {{tabProgress: boolean, links: boolean, syncOutput: boolean}} Features
 */
export function detectTerminalFeatures({ env = {}, stream } = {}) {
  const off = `${env.CDXGEN_TERMINAL_FEATURES ?? ""}`.toLowerCase();
  const term = `${env.TERM || ""}`.toLowerCase();
  if (
    stream?.isTTY !== true ||
    off === "false" ||
    off === "0" ||
    env.TMUX ||
    env.STY ||
    term === "dumb" ||
    term.startsWith("screen") ||
    term.startsWith("tmux")
  ) {
    return { ...OFF };
  }
  const program = env.TERM_PROGRAM;
  const version = env.TERM_PROGRAM_VERSION;
  if (program === "iTerm.app") {
    return {
      tabProgress: atLeast(version, [3, 6, 6]),
      links: atLeast(version, [3, 1]),
      syncOutput: featureCodes(env.TERM_FEATURES).has("Sy"),
    };
  }
  if (program === "ghostty") {
    return {
      tabProgress: atLeast(version, [1, 2]),
      links: true,
      syncOutput: true,
    };
  }
  if (program === "vscode") {
    return {
      tabProgress: atLeast(version, [1, 97]),
      links: atLeast(version, [1, 89]),
      syncOutput: atLeast(version, [1, 108]),
    };
  }
  // A terminal that names itself and is not listed gets nothing, even when it
  // inherited the variables below from the terminal that started it.
  if (program) {
    return { ...OFF };
  }
  if (env.WT_SESSION) {
    return { tabProgress: true, links: true, syncOutput: true };
  }
  if (Number(env.VTE_VERSION) >= 5000) {
    return { tabProgress: false, links: true, syncOutput: false };
  }
  return { ...OFF };
}

const LINK_CLOSE = "\x1b]8;;\x1b\\";
const issuedLinks = new Set();

/**
 * Turn text into a hyperlink. Only call this with addresses cdxgen made itself
 * (a file it wrote, a documentation page), never with text from a scanned
 * project. Addresses other than `file:`, `http:` and `https:`, or with
 * credentials, are not linked.
 *
 * @param {{links: boolean}} features Terminal features
 * @param {string} url Absolute URL
 * @param {string} text Text to show
 * @returns {string} The linked text, or the text alone
 */
export function link(features, url, text) {
  if (!features?.links) {
    return text;
  }
  let target;
  try {
    target = new URL(url);
  } catch {
    return text;
  }
  if (
    !["file:", "http:", "https:"].includes(target.protocol) ||
    target.username ||
    target.password
  ) {
    return text;
  }
  // Ghostty refuses a file link without a host name. URL parsing drops
  // "localhost", so it is written back.
  const href =
    target.protocol === "file:" && !target.host
      ? target.href.replace("file://", "file://localhost")
      : target.href;
  const open = `\x1b]8;;${href}\x1b\\`;
  issuedLinks.add(open);
  return `${open}${text}${LINK_CLOSE}`;
}

/**
 * Sanitize a line while keeping the hyperlinks made by {@link link} in this
 * process. Any other OSC sequence is left to the sanitizer.
 *
 * @param {string} text Line, possibly holding links
 * @param {(value: string) => string} sanitize Sanitizer for the rest
 * @returns {string} Sanitized line
 */
export function sanitizeKeepingLinks(text, sanitize) {
  const input = `${text ?? ""}`;
  if (issuedLinks.size === 0 || !input.includes("\x1b]8;;")) {
    return sanitize(input);
  }
  const kept = [];
  // Private use characters stand in for the links while the rest is cleaned.
  const marked = input
    .replace(/[\uE000\uE001]/g, "")
    // biome-ignore lint/suspicious/noControlCharactersInRegex: matches OSC 8
    .split(/(\x1b\]8;;[^\x1b\x07]*\x1b\\)/)
    .map((piece) => {
      if (piece !== LINK_CLOSE && !issuedLinks.has(piece)) {
        return piece;
      }
      kept.push(piece);
      return `\uE000${kept.length - 1}\uE001`;
    })
    .join("");
  return sanitize(marked).replace(
    /\uE000(\d+)\uE001/g,
    (_match, index) => kept[Number(index)],
  );
}

const PROGRESS_STATES = { none: 0, normal: 1, error: 2, indeterminate: 3 };

/**
 * The OSC 9;4 sequence that shows progress on the tab or taskbar.
 *
 * @param {{tabProgress: boolean}} features Terminal features
 * @param {"none"|"normal"|"error"|"indeterminate"} state State; "none" clears
 * @param {number} [percent] Percentage for "normal" and "error"
 * @returns {string} Sequence, or "" when off
 */
export function tabProgress(features, state, percent) {
  const code = PROGRESS_STATES[state];
  if (!features?.tabProgress || code === undefined) {
    return "";
  }
  const value = Math.round(Math.max(0, Math.min(100, Number(percent) || 0)));
  return `\x1b]9;4;${code};${value}\x07`;
}

/**
 * Start of a synchronized update (DEC private mode 2026).
 *
 * @param {{syncOutput: boolean}} features Terminal features
 * @returns {string} Sequence, or "" when off
 */
export function beginSync(features) {
  return features?.syncOutput ? "\x1b[?2026h" : "";
}

/**
 * End of a synchronized update.
 *
 * @param {{syncOutput: boolean}} features Terminal features
 * @returns {string} Sequence, or "" when off
 */
export function endSync(features) {
  return features?.syncOutput ? "\x1b[?2026l" : "";
}

const childListeners = new Set();

/**
 * Be told about each synchronous child process before it starts.
 *
 * @param {(sharesTerminal: boolean, child?: {command: string, args?: string[]}) => (void|((result?: {status?: number|null, signal?: string|null}) => void))} listener Receives true when the child writes to the terminal itself, and what is started; a returned function runs after the child and receives the result of spawnSync, or undefined when that threw
 * @param {Object} [placement] Where the listener goes
 * @param {boolean} [placement.first] Tell this listener before those already there, so that what it reports is known to them
 * @returns {() => void} Removes the listener
 */
export function onChildProcess(listener, { first = false } = {}) {
  if (first) {
    const others = [...childListeners];
    childListeners.clear();
    childListeners.add(listener);
    for (const other of others) {
      childListeners.add(other);
    }
  } else {
    childListeners.add(listener);
  }
  return () => childListeners.delete(listener);
}

/**
 * Whether spawn options hand the child cdxgen's stdout or stderr.
 *
 * @param {{stdio?: unknown}} [options] spawnSync options
 * @returns {boolean} True when the child writes to the terminal itself
 */
export function sharesTerminal(options) {
  const stdio = options?.stdio;
  if (typeof stdio === "string") {
    return stdio === "inherit";
  }
  return (
    Array.isArray(stdio) &&
    [stdio[1], stdio[2]].some(
      (entry) =>
        entry === "inherit" ||
        entry === 1 ||
        entry === 2 ||
        entry?.fd === 1 ||
        entry?.fd === 2,
    )
  );
}

/**
 * Run a blocking child process, telling the listeners before and after.
 *
 * @template T
 * @param {{stdio?: unknown}} options spawnSync options
 * @param {() => T} run Starts the child and returns when it has ended
 * @param {{command: string, args?: string[]}} [child] What is started
 * @returns {T} Result of `run`
 */
export function runChildProcess(options, run, child) {
  if (childListeners.size === 0) {
    return run();
  }
  const shares = sharesTerminal(options);
  const after = [...childListeners].map((listener) => listener(shares, child));
  let result;
  try {
    result = run();
    return result;
  } finally {
    for (const done of after) {
      done?.(result);
    }
  }
}
