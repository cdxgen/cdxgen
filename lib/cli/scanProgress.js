/**
 * The steps of a scan: their names, how a builder is run as one, and how the
 * build tool it starts is reported.
 */

import { AsyncLocalStorage } from "node:async_hooks";

import { PROJECT_TYPE_ALIASES } from "../core/env.js";
import {
  emitProgress,
  onProgress,
  toolDisplayName,
  withStep,
} from "../core/progress.js";
import { onChildProcess } from "../core/terminalFeatures.js";

/** Display names of the steps, by step id. */
export const STEP_NAMES = Object.freeze({
  "ai-provenance": "AI provenance",
  "ai-skill": "AI skills",
  "cargo-cache": "Cargo cache",
  "chrome-extension": "Chrome ext.",
  "gradle-index": "Gradle cache",
  "helm-index": "Helm repos",
  "maven-index": "Maven cache",
  "sbt-index": "sbt cache",
  "vscode-extension": "VS Code ext.",
  agentic: "AI tools",
  ai: "AI inventory",
  android: "Android",
  asar: "Electron",
  firmware: "Firmware",
  binary: "Binaries",
  blood: "Blood",
  c: "C/C++",
  caxa: "Caxa",
  cbom: "Cryptography",
  cloudbuild: "Cloud Build",
  clojure: "Clojure",
  cocoa: "CocoaPods",
  crystal: "Crystal",
  csharp: ".NET",
  dart: "Dart",
  dynamic: "Traced libs",
  elixir: "Elixir",
  elm: "Elm",
  erlang: "Erlang",
  github: "GitHub",
  gleam: "Gleam",
  go: "Go",
  haskell: "Haskell",
  hbom: "Hardware",
  helm: "Helm",
  jar: "JAR files",
  java: "Java",
  jenkins: "Jenkins",
  js: "JavaScript",
  julia: "Julia",
  lua: "Lua",
  mcp: "MCP",
  nim: "Nim",
  nix: "Nix",
  ocaml: "OCaml",
  os: "OS packages",
  perl: "Perl",
  php: "PHP",
  py: "Python",
  r: "R",
  ruby: "Ruby",
  rust: "Rust",
  spack: "Spack",
  swift: "Swift",
  terraform: "Terraform",
  zig: "Zig",
});

// Where two groups of aliases hold a project type, the builder that the
// dispatch picks for it decides.
const DISPATCH_ORDER = [
  "java",
  "android",
  "js",
  "mcp",
  "ai-skill",
  "ai",
  "py",
  "go",
  "rust",
  "cargo-cache",
  "php",
  "ruby",
  "csharp",
  "dart",
  "haskell",
  "elixir",
  "c",
  "clojure",
  "github",
  "os",
  "jenkins",
  "helm",
  "helm-index",
  "cloudbuild",
  "swift",
  "binary",
  "cocoa",
  "nix",
  "zig",
  "blood",
  "gleam",
  "julia",
  "erlang",
  "ocaml",
  "elm",
  "crystal",
  "nim",
  "lua",
  "spack",
  "r",
  "perl",
  "terraform",
  "caxa",
  "asar",
  "firmware",
  "vscode-extension",
  "agentic",
  "chrome-extension",
  "dynamic",
  "ai-provenance",
  "jar",
  "gradle-index",
  "sbt-index",
  "maven-index",
  "hbom",
];

const stepScope = new AsyncLocalStorage();

// An error recorded while a step runs fails that step, whichever ecosystem id
// the note carries.
onProgress((event) => {
  const step = stepScope.getStore();
  if (step && event.type === "note" && event.severity === "error") {
    step.failure ??= event.message;
  }
});

/**
 * The step of one explicit project type.
 *
 * @param {string} projectType Project type as given, such as `python`
 * @returns {{id: string, name: string}|null} The step, or null for a type that
 *   runs several builders
 */
export function stepForType(projectType) {
  if (`${projectType}`.startsWith("node")) {
    return { id: "js", name: STEP_NAMES.js };
  }
  const id = DISPATCH_ORDER.find(
    (group) =>
      PROJECT_TYPE_ALIASES[group]?.includes(projectType) ||
      group === projectType,
  );
  if (id) {
    return { id, name: STEP_NAMES[id] || id };
  }
  for (const group of ["py", "ruby"]) {
    if (`${projectType}`.startsWith(group === "py" ? "python" : group)) {
      return { id: group, name: STEP_NAMES[group] };
    }
  }
  return null;
}

/**
 * Whether the caller already runs as part of a step, so that its own work is
 * counted there.
 *
 * @returns {boolean} True inside {@link runStep}
 */
export function inScanStep() {
  return stepScope.getStore() !== undefined;
}

/**
 * Run a builder as one step of the scan. Inside another step the builder is
 * only run.
 *
 * @param {{id: string, name?: string}} step Step to run
 * @param {string} subject Path being scanned
 * @param {() => any} build The work of the step
 * @param {(result: any) => number} [count] Number of components in the result,
 *   by default those of its BOM
 * @returns {Promise<any>} The result of `build`
 */
export async function runStep(
  { id, name },
  subject,
  build,
  count = (result) => result?.bomJson?.components?.length || 0,
) {
  if (inScanStep()) {
    return await build();
  }
  const store = { id, failure: undefined };
  return await stepScope.run(store, () =>
    withStep(
      {
        id,
        name: name || STEP_NAMES[id],
        subject,
        count,
        failure: () => store.failure,
      },
      build,
    ),
  );
}

/**
 * Publish the steps a scan is going to run.
 *
 * @param {string} title What is being scanned
 * @param {{id: string, name: string}[]} steps Steps in the order they run
 * @returns {void}
 */
export function planScan(title, steps) {
  if (!inScanStep() && steps.length) {
    emitProgress({
      type: "scan.planned",
      title,
      total: steps.length,
      steps,
    });
  }
}

/**
 * The title of a scan, as the caller asked or from the paths.
 *
 * @param {Object} options CLI options
 * @param {string|string[]} path Scanned path or paths
 * @returns {string} Title
 */
export function scanTitle(options, path) {
  if (options.scanTitle) {
    return options.scanTitle;
  }
  const paths = [path].flat();
  const first = options.path || paths[0];
  return paths.length > 1 && !options.path
    ? `Scanning ${first} and ${paths.length - 1} more`
    : `Scanning ${first}`;
}

/**
 * Name the build tool a step is waiting for.
 *
 * @returns {() => void} Stops the reports
 */
export function reportRunningTools() {
  return onChildProcess(
    (_shares, child) => {
      const step = stepScope.getStore();
      const tool = step && toolDisplayName(child?.command, child?.args);
      if (tool) {
        emitProgress({ type: "step.updated", id: step.id, tool });
      }
    },
    { first: true },
  );
}
