/**
 * Records a command in a pseudo-terminal, using record.py beside this file.
 */
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const RECORDER = fileURLToPath(new URL("./record.py", import.meta.url));

/**
 * Default limit after which a recorded command counts as hung. It only ends a
 * command that never returns, so it is far above what a busy machine needs.
 */
export const HANG_LIMIT_MS = 300_000;

/** What appears on the terminal when a command with job control is suspended. */
export const STOPPED = "[stopped]";

let pythonUsable;

/**
 * Whether this host can record: python3 with pseudo-terminal support.
 *
 * @returns {boolean} False on Windows and where python3 is missing
 */
export function recorderAvailable() {
  if (pythonUsable === undefined) {
    pythonUsable =
      process.platform !== "win32" &&
      spawnSync("python3", ["-I", "-c", "import pty, termios, fcntl"], {
        stdio: "ignore",
        timeout: HANG_LIMIT_MS,
      }).status === 0;
    // The runners of GitHub have python3. Without this the tests could stop
    // recording there and still pass.
    if (
      !pythonUsable &&
      process.platform !== "win32" &&
      process.env.GITHUB_ACTIONS
    ) {
      throw new Error("python3 with pty support is missing on this runner");
    }
  }
  return pythonUsable;
}

/**
 * Build an environment for a recorded command that does not inherit the
 * settings of the machine running the tests, such as CI or NO_COLOR.
 *
 * @param {string} home Directory to use as HOME
 * @param {Record<string, string>} [extra] Variables to add or replace
 * @returns {Record<string, string>} Environment for the command
 */
export function terminalEnv(home, extra = {}) {
  const env = {
    PATH: process.env.PATH,
    // Deno keeps its module cache under the real home directory.
    HOME: globalThis.Deno ? homedir() : home,
    TERM: "xterm-256color",
    LANG: "en_US.UTF-8",
    TMPDIR: tmpdir(),
    CDXGEN_NO_CACHE: "true",
  };
  for (const name of ["DENO_DIR", "BUN_INSTALL", "JAVA_HOME"]) {
    if (process.env[name]) {
      env[name] = process.env[name];
    }
  }
  return { ...env, ...extra };
}

/**
 * Arguments that make the runtime of the tests run a script.
 *
 * @param {string} script Path of the script
 * @param {string[]} [args] Arguments of the script
 * @returns {string[]} Arguments for process.execPath
 */
export function runtimeArgs(script, args = []) {
  return globalThis.Deno ? ["run", "-A", script, ...args] : [script, ...args];
}

/**
 * Run a command in a pseudo-terminal and record what it writes and when.
 *
 * Each input step is `{ waitFor?, delayMs?, send?, signal?, hangup? }`. Steps run in
 * order: a step waits for its text to appear in output written after the text
 * of the previous step, then for its delay, and then sends the bytes or the
 * signal. SIGINT, SIGQUIT and SIGTSTP are typed as control characters. A step
 * with `hangup` closes the terminal without a signal to the command, and has to
 * be the last one.
 *
 * @param {string} command Program to run
 * @param {string[]} [args] Its arguments
 * @param {object} [options] Recording options
 * @param {number} [options.columns] Terminal width
 * @param {number} [options.rows] Terminal height
 * @param {Record<string, string>} [options.env] Whole environment of the command
 * @param {string} [options.cwd] Working directory
 * @param {object[]} [options.input] Scripted input
 * @param {string} [options.stdoutFile] File that receives standard output, so that only the diagnostic stream reaches the terminal
 * @param {boolean} [options.stdoutClosed] Make standard output a pipe that nothing reads
 * @param {boolean} [options.jobControl] Give the command a process group of its own, as a shell does, so that SIGTSTP can stop it. The session leader then writes {@link STOPPED} to the terminal, and SIGCONT continues the command
 * @param {number} [options.timeoutMs] Hang limit, after which the session is killed
 * @returns {Promise<{available: boolean, chunks: {at: number, data: Buffer}[], status: number|null, signal: string|null, termiosChanged: boolean|null, timedOut: boolean, unsentInput: number}>} The recording
 */
export async function record(command, args = [], options = {}) {
  const empty = {
    available: false,
    chunks: [],
    status: null,
    signal: null,
    termiosChanged: null,
    timedOut: false,
    unsentInput: 0,
  };
  if (!recorderAvailable()) {
    return empty;
  }
  const workDir = mkdtempSync(join(tmpdir(), "cdxgen-record-"));
  try {
    const spec = join(workDir, "spec.json");
    const timeoutMs = options.timeoutMs ?? HANG_LIMIT_MS;
    writeFileSync(
      spec,
      JSON.stringify({
        command,
        args,
        columns: options.columns ?? 80,
        rows: options.rows ?? 24,
        env: options.env ?? terminalEnv(workDir),
        cwd: options.cwd,
        input: options.input,
        stdoutFile: options.stdoutFile,
        stdoutClosed: options.stdoutClosed,
        jobControl: options.jobControl,
        timeoutMs,
      }),
    );
    const output = await runRecorder(spec, timeoutMs + 30_000);
    const result = { ...empty, available: true };
    for (const line of output.split("\n")) {
      if (!line) {
        continue;
      }
      const entry = JSON.parse(line);
      if (entry.end) {
        Object.assign(result, entry.end);
      } else {
        result.chunks.push({
          at: entry.at,
          data: Buffer.from(entry.data, "base64"),
        });
      }
    }
    return result;
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

/**
 * Run record.py and collect its output.
 *
 * @param {string} spec Path of the specification file
 * @param {number} limitMs Limit after which the recorder itself is stopped
 * @returns {Promise<string>} JSON lines
 */
function runRecorder(spec, limitMs) {
  return new Promise((resolve, reject) => {
    // SIGTERM lets the recorder kill the recorded session before it exits.
    const child = spawn("python3", ["-I", RECORDER, spec], {
      stdio: ["ignore", "pipe", "pipe"],
      timeout: limitMs,
      killSignal: "SIGTERM",
    });
    const out = [];
    const err = [];
    child.stdout.on("data", (data) => out.push(data));
    child.stderr.on("data", (data) => err.push(data));
    child.on("error", reject);
    child.on("close", (code) => {
      if (code === 0) {
        resolve(Buffer.concat(out).toString("utf8"));
        return;
      }
      reject(
        new Error(
          `record.py ended with ${code}: ${Buffer.concat(err).toString("utf8")}`,
        ),
      );
    });
  });
}
