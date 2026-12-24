/**
 * The pre-flight of package tools: before cdxgen runs a program that can
 * resolve or download packages, a check for that tool shows that internal
 * names cannot reach an untrusted registry, makes it so for that run, or has
 * it skipped.
 *
 * `fs.js` calls this module on every spawn, so it imports neither `fs.js` nor
 * the build ledger. The ledger hands in its recorder with
 * `setToolSkipRecorder`. The checks themselves live in
 * `lib/ecosystems/preflight/` and register here.
 */

import process from "node:process";

import { DEBUG_MODE } from "./activity.js";
import { currentPackagePolicy } from "./packagePolicy.js";

/** Error code of the result of a tool that was not run. */
export const TOOL_SKIPPED_ERROR_CODE = "CDXGEN_TOOL_SKIPPED";

/**
 * The package tools of each family, by the name a pre-flight registers for.
 * Helpers that run a package manager belong to its family.
 */
export const PACKAGE_TOOL_FAMILIES = Object.freeze(
  Object.fromEntries(
    Object.entries({
      js: ["npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx", "deno", "rush"],
      python: [
        "pip",
        "pip-compile",
        "pipx",
        "uv",
        "uvx",
        "poetry",
        "pdm",
        "pipenv",
        "pixi",
        "conda",
        "mamba",
        "rye",
        "hatch",
      ],
      maven: ["mvn"],
      gradle: ["gradle"],
      "jvm-other": [
        "sbt",
        "mill",
        "lein",
        "clj",
        "clojure",
        "bazel",
        "scala-cli",
      ],
      go: ["go", "golem"],
      cargo: ["cargo", "rusi"],
      dotnet: ["dotnet", "nuget", "msbuild"],
      ruby: ["bundle", "gem"],
      php: ["composer"],
      swift: ["swift", "sourcekitten"],
      cocoapods: ["pod"],
      containers: [
        "docker",
        "podman",
        "nerdctl",
        "buildah",
        "skopeo",
        "crane",
        "oras",
      ],
      other: [
        "conan",
        "mix",
        "rebar3",
        "cabal",
        "stack",
        "dart",
        "flutter",
        "elm",
        "helm",
        "terraform",
        "tofu",
      ],
    }).map(([family, tools]) => [family, Object.freeze(tools)]),
  ),
);

// One id per line, where the check of the remediation catalog finds them.
const FAMILY_REMEDIATIONS = {
  js: {
    remediationId: "internal.js.configure-route",
  },
  python: {
    remediationId: "internal.python.configure-route",
  },
  maven: {
    remediationId: "internal.maven.configure-route",
  },
  gradle: {
    remediationId: "internal.gradle.configure-route",
  },
  "jvm-other": {
    remediationId: "internal.jvm-other.configure-route",
  },
  go: {
    remediationId: "internal.go.configure-route",
  },
  cargo: {
    remediationId: "internal.cargo.configure-route",
  },
  dotnet: {
    remediationId: "internal.dotnet.configure-route",
  },
  ruby: {
    remediationId: "internal.ruby.configure-route",
  },
  php: {
    remediationId: "internal.php.configure-route",
  },
  swift: {
    remediationId: "internal.swift.configure-route",
  },
  cocoapods: {
    remediationId: "internal.cocoapods.configure-route",
  },
  containers: {
    remediationId: "internal.containers.configure-route",
  },
  other: {
    remediationId: "internal.other.configure-route",
  },
};

/** The remediation of a skipped tool, by family. */
export const TOOL_REMEDIATION_IDS = Object.freeze(
  Object.fromEntries(
    Object.entries(FAMILY_REMEDIATIONS).map(([family, entry]) => [
      family,
      entry.remediationId,
    ]),
  ),
);

/**
 * The purl types whose names each family can send to a registry. A tool is
 * only checked when some pattern could name a package of one of them.
 */
const FAMILY_TYPES = {
  js: ["npm", "jsr", "github", "generic"],
  python: ["pypi", "conda", "github", "generic"],
  maven: ["maven"],
  gradle: ["maven", "github", "generic"],
  "jvm-other": ["maven", "github", "generic"],
  go: ["golang"],
  cargo: ["cargo", "github", "generic"],
  dotnet: ["nuget"],
  ruby: ["gem", "github", "generic"],
  php: ["composer", "github", "generic"],
  swift: ["swift", "github", "generic"],
  cocoapods: ["cocoapods", "github", "generic"],
  containers: ["docker", "oci"],
  other: [
    "conan",
    "hex",
    "hackage",
    "pub",
    "elm",
    "helm",
    "terraform",
    "docker",
    "oci",
    "github",
    "generic",
  ],
};

/** The ledger's ecosystem name of each family, as in the remediation catalog. */
const FAMILY_ECOSYSTEMS = {
  js: "npm",
  python: "python",
  maven: "java",
  gradle: "java",
  "jvm-other": "java",
  go: "go",
  cargo: "rust",
  dotnet: "csharp",
  ruby: "ruby",
  php: "php",
  swift: "swift",
  cocoapods: "cocoa",
  containers: "generic",
  other: "generic",
};

const TOOL_FAMILY = new Map(
  Object.entries(PACKAGE_TOOL_FAMILIES).flatMap(([family, tools]) =>
    tools.map((tool) => [tool, family]),
  ),
);

const TOOL_ALIASES = new Map([
  ["mvnw", "mvn"],
  ["mvnd", "mvn"],
  ["gradlew", "gradle"],
  ["bazelisk", "bazel"],
  ["bundler", "bundle"],
  ["millw", "mill"],
  ["scala", "scala-cli"],
  ["micromamba", "mamba"],
]);

/** Variables that name the executable to use in place of a tool. */
const COMMAND_VARIABLES = {
  NPM_CMD: "npm",
  YARN_CMD: "yarn",
  PNPM_CMD: "pnpm",
  MVN_CMD: "mvn",
  GRADLE_CMD: "gradle",
  SBT_CMD: "sbt",
  MILL_CMD: "mill",
  LEIN_CMD: "lein",
  CLJ_CMD: "clj",
  BAZEL_CMD: "bazel",
  GO_CMD: "go",
  CARGO_CMD: "cargo",
  DOTNET_CMD: "dotnet",
  CDXGEN_GEM_CMD: "gem",
  SWIFT_CMD: "swift",
  DOCKER_CMD: "docker",
  PYTHON_CMD: "python",
  POD_CMD: "pod",
  MAVEN_CMD: "mvn",
  BUNDLE_CMD: "bundle",
  CDXGEN_BUNDLE_CMD: "bundle",
  COMPOSER_CMD: "composer",
  GOLEM_CMD: "golem",
  RUSI_CMD: "rusi",
  SOURCEKITTEN_CMD: "sourcekitten",
};

/** Modules that `python -m` runs as a package tool. */
const PYTHON_MODULES = new Map([
  ["pip", "pip"],
  ["pip_audit", "pip"],
  ["piptools", "pip-compile"],
  ["pipx", "pipx"],
  ["uv", "uv"],
  ["poetry", "poetry"],
  ["pdm", "pdm"],
  ["pipenv", "pipenv"],
]);

const SHELLS = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ash",
  "fish",
  "ksh",
  "mksh",
  "tcsh",
  "csh",
  "cmd",
  "powershell",
  "pwsh",
]);

/** The jar cdxgen starts with `java -jar` where sbt's own script cannot be. */
export const SBT_LAUNCHER = /(^|[\\/])sbt-launch[^\\/]*\.jar$/i;

/** Programs that run the command named in their arguments. */
const WRAPPERS = new Set([
  "env",
  "sudo",
  "nice",
  "nohup",
  "time",
  "timeout",
  "arch",
  "xcrun",
  "rbenv",
  "asdf",
  "mise",
]);

const SHELL_PREFIXES = new Set([
  "{",
  "!",
  "if",
  "elif",
  "while",
  "until",
  "env",
  "exec",
  "nohup",
  "time",
  "command",
  "call",
  "sudo",
  "then",
  "do",
  "else",
]);

const PROBE_ARGS = new Set([
  "--version",
  "-version",
  "-v",
  "-V",
  "--help",
  "-h",
  "--info",
  "--list-sdks",
  "--list-runtimes",
  "--list",
]);

/** Subcommands of each tool that read only what is already on the machine. */
const LOCAL_SUBCOMMANDS = {
  npm: ["config", "ls", "list", "root", "prefix", "explain", "query", "bin"],
  pnpm: ["config", "ls", "list", "root", "bin", "why"],
  yarn: ["config", "bin"],
  bun: ["config"],
  pip: ["config", "list", "freeze", "show", "inspect", "check", "debug"],
  uv: ["config", "version"],
  poetry: ["config", "env", "check", "show"],
  pdm: ["config", "list", "info"],
  pipenv: ["graph", "--venv", "--where", "--py"],
  conda: ["config", "list", "info"],
  cargo: ["config", "locate-project", "read-manifest", "pkgid"],
  go: ["env", "version", "help", "fmt"],
  bundle: ["config", "env", "show", "list", "info", "platform"],
  gem: ["env", "environment", "which", "contents", "specification", "list"],
  composer: ["config", "show", "licenses"],
  docker: [
    "info",
    "config",
    "context",
    "images",
    "inspect",
    "save",
    "export",
    "load",
    "ps",
    "rm",
    "rmi",
    "tag",
    "history",
    "stop",
  ],
};
LOCAL_SUBCOMMANDS.podman = LOCAL_SUBCOMMANDS.docker;
LOCAL_SUBCOMMANDS.nerdctl = LOCAL_SUBCOMMANDS.docker;

/** Flags that make a listing subcommand ask a registry after all. */
const ONLINE_FLAGS = {
  pip: ["--outdated", "-o", "--uptodate", "-u"],
  poetry: ["--outdated", "-o", "--latest", "-l"],
  composer: [
    "--all",
    "--available",
    "-a",
    "--outdated",
    "-o",
    "--latest",
    "-l",
  ],
  gem: ["--remote", "-r", "--both", "-b"],
};

/** Flags without a value that may come before a subcommand. */
const BARE_FLAGS = new Set([
  "--disable-pip-version-check",
  "--no-ansi",
  "--no-color",
  "--no-interaction",
  "--quiet",
  "--silent",
  "-n",
  "-q",
]);

const OFFLINE_FLAGS = {
  npm: ["--offline"],
  pnpm: ["--offline"],
  yarn: ["--offline"],
  uv: ["--offline"],
  mvn: ["--offline", "-o"],
  gradle: ["--offline"],
  cargo: ["--offline", "--frozen"],
  bundle: ["--local"],
  gem: ["--local"],
  deno: ["--cached-only"],
};

const OFF_VALUES = new Set(["false", "0", "no", "off", "null"]);

/** Whether an offline flag of the tool is given and nothing takes it back. */
function isOffline(tool, args) {
  const flags = OFFLINE_FLAGS[tool] || [];
  return (
    args.some(
      (arg, at) =>
        flags.includes(arg) &&
        !OFF_VALUES.has(String(args[at + 1]).toLowerCase()),
    ) &&
    !args.some(
      (arg) => /^--no-/.test(arg) && flags.includes(`--${arg.slice(5)}`),
    ) &&
    !args.some((arg) => flags.some((flag) => arg.startsWith(`${flag}=`)))
  );
}

const registry = new Map();

let toolSkipRecorder;

let inPreflight = false;

const warned = new Set();

/**
 * Register the pre-flight of one or more tools.
 *
 * `fn({ command, args, options, cwd, policy, tool, toolArgs })` is synchronous
 * and returns `{ verdict: "safe"|"made-safe"|"unsafe", env?, args?, cleanup?,
 * reason?, remediationId? }`. `env` is merged over the child's environment,
 * where `undefined` removes a variable. `args` replaces the `args` the check was
 * given. `cleanup` runs after the command ends. `reason` is printed, so it
 * must not name a pattern, a host or a package.
 *
 * @param {string|string[]} toolNames Names from `PACKAGE_TOOL_FAMILIES`
 * @param {Function} fn The check
 * @returns {void}
 */
export function registerPreflight(toolNames, fn) {
  for (const name of [toolNames].flat()) {
    registry.set(name, fn);
  }
}

/**
 * Forget every registered check. Tests only.
 *
 * @returns {void}
 */
export function resetPreflights() {
  registry.clear();
  warned.clear();
}

/**
 * Have skipped tools recorded as degradations.
 *
 * @param {(remediationId: string, fields: Object) => void} recorder
 * @returns {void}
 */
export function setToolSkipRecorder(recorder) {
  toolSkipRecorder = recorder;
}

/** The tool a single word names, from a path such as `C:\x\mvnw.cmd`. */
function toolName(word) {
  const text = String(word ?? "").trim();
  for (const [variable, tool] of Object.entries(COMMAND_VARIABLES)) {
    if (text && process.env[variable] === text) {
      return tool;
    }
  }
  let name = text.slice(
    Math.max(text.lastIndexOf("/"), text.lastIndexOf("\\")) + 1,
  );
  name = name.toLowerCase().replace(/\.(exe|cmd|bat|ps1|sh)$/, "");
  // Plugin binaries carry their platform, such as golem-linux-amd64.
  name = name.replace(/^(golem|rusi|sourcekitten)-.*$/, "$1");
  if (
    /^python[\d.]*w?$/.test(name) ||
    name === "py" ||
    /^pypy[\d.]*$/.test(name)
  ) {
    return "python";
  }
  const unversioned = name.replace(/^(pip|bundle|bundler|gem)-?[\d.]+$/, "$1");
  return TOOL_ALIASES.get(unversioned) || unversioned;
}

/** Split a shell line into the words of each command in it. */
function shellSegments(line) {
  const segments = [];
  let words = [];
  let word = "";
  let quote = "";
  const endWord = () => {
    if (word) {
      words.push(word);
      word = "";
    }
  };
  const endSegment = () => {
    endWord();
    if (words.length) {
      segments.push(words);
      words = [];
    }
  };
  for (const character of line) {
    if (quote) {
      if (character === quote) {
        quote = "";
      } else {
        word += character;
      }
    } else if (character === '"' || character === "'") {
      quote = character;
    } else if (";&|\n()`".includes(character)) {
      endSegment();
    } else if (character === " " || character === "\t") {
      endWord();
    } else {
      word += character;
    }
  }
  endSegment();
  return segments;
}

const ASSIGNMENT = /^\w+=/;

/**
 * The package tools one command and its arguments run. `assigned` says that the
 * command line sets variables for the tool, which its check does not see.
 */
function invocationsOf(words, depth = 0) {
  if (!words.length || depth > 3) {
    return [];
  }
  const [command, ...args] = words;
  const name = toolName(command);
  if (name === "python") {
    const at = args.findIndex((arg) => /^-[A-Za-ln-z]*m/.test(arg));
    if (at >= 0) {
      const joined = args[at].slice(args[at].indexOf("m") + 1);
      const tool = PYTHON_MODULES.get(joined || args[at + 1]);
      return tool ? [{ tool, args: args.slice(at + (joined ? 1 : 2)) }] : [];
    }
    return String(args[0]).endsWith("composer.phar")
      ? [{ tool: "composer", args: args.slice(1) }]
      : [];
  }
  if (name === "corepack") {
    return invocationsOf(args, depth + 1);
  }
  if (name === "java") {
    const at = args.findIndex((arg) => SBT_LAUNCHER.test(arg));
    if (at > 0 && args[at - 1] === "-jar") {
      // The JVM options before the jar configure sbt too.
      return [
        {
          tool: "sbt",
          args: [...args.slice(0, at - 1), ...args.slice(at + 1)],
        },
      ];
    }
  }
  if (name === "php" || name === "node" || name === "java") {
    const at = args.findIndex((arg) =>
      /(composer\.phar|npm-cli\.js|yarn\.js|pnpm\.c?js)$/.test(arg),
    );
    if (at < 0) {
      return [];
    }
    const script = toolName(args[at]);
    const tool = script.startsWith("composer")
      ? "composer"
      : script.startsWith("npm")
        ? "npm"
        : script.split(".")[0];
    return [{ tool, args: args.slice(at + 1) }];
  }
  if (SHELLS.has(name)) {
    const at = args.findIndex((arg) =>
      /^(-[a-z]*c|\/c|\/k|-command)$/i.test(arg),
    );
    if (at >= 0) {
      return shellLineInvocations(args.slice(at + 1).join(" "), depth + 1);
    }
    return invocationsOf(args, depth + 1);
  }
  if (WRAPPERS.has(name)) {
    // The flags before the command may take values, so it is looked for.
    for (let i = 0; i < args.length; i++) {
      const found = invocationsOf(args.slice(i), depth + 1);
      if (found.length) {
        return args.slice(0, i).some((arg) => ASSIGNMENT.test(arg))
          ? found.map((invocation) => ({ ...invocation, assigned: true }))
          : found;
      }
    }
    return [];
  }
  return TOOL_FAMILY.has(name) ? [{ tool: name, args }] : [];
}

function shellLineInvocations(line, depth = 0) {
  return shellSegments(line).flatMap((words) => {
    let start = 0;
    while (
      start < words.length &&
      (SHELL_PREFIXES.has(words[start]) || ASSIGNMENT.test(words[start]))
    ) {
      start++;
    }
    const assigned = words
      .slice(0, start)
      .some((word) => ASSIGNMENT.test(word));
    return invocationsOf(words.slice(start), depth).map((invocation) =>
      assigned ? { ...invocation, assigned } : invocation,
    );
  });
}

/**
 * The package tools a spawn runs, through wrappers and shell strings.
 *
 * @param {string} command The executable or shell line
 * @param {string[]} [args] Its arguments
 * @param {Object} [options] Spawn options; `shell` is read
 * @returns {{tool: string, args: string[], assigned?: boolean}[]}
 */
export function findInvocations(command, args, options) {
  const argList = (Array.isArray(args) ? args : []).map(String);
  const line = String(command ?? "").trim();
  // With a shell, a command may be a whole line. It may also be one path with
  // spaces in it, which the line reading does not find.
  if (options?.shell && /[\s;&|]/.test(line)) {
    const found = shellLineInvocations([line, ...argList].join(" "));
    if (found.length) {
      return found;
    }
  }
  return invocationsOf([line, ...argList]);
}

/**
 * Whether one tool invocation could ask a registry about a package.
 *
 * @param {string} tool Name from `PACKAGE_TOOL_FAMILIES`
 * @param {string[]} args Arguments of the tool
 * @param {Object} [env] Environment of the child
 * @returns {boolean}
 */
export function isNetworkCapable(tool, args, env) {
  const end = args.indexOf("--");
  const own = end < 0 ? args : args.slice(0, end);
  const first = own[0];
  if (tool === "go" && env?.GOPROXY === "off") {
    return false;
  }
  if (tool === "cargo" && env?.CARGO_NET_OFFLINE === "true") {
    return false;
  }
  const positional = own.filter((arg) => !arg.startsWith("-"));
  // `-v` and `--info` also mean "say more", so a flag is a probe only when
  // there is nothing to do.
  if (
    own.includes("--help") ||
    (!positional.length && own.some((arg) => PROBE_ARGS.has(arg)))
  ) {
    return false;
  }
  // For Gradle and Maven, `help` is a task that configures the build.
  if (
    (first === "version" || first === "help") &&
    tool !== "gradle" &&
    tool !== "mvn"
  ) {
    return false;
  }
  if (isOffline(tool, own)) {
    return false;
  }
  const subcommand = positional[0] ?? first;
  if (tool === "dotnet" && subcommand === "nuget") {
    return !["list", "locals", "config"].includes(positional[1]);
  }
  if (tool === "nuget" && ["sources", "locals", "config"].includes(first)) {
    return false;
  }
  if (tool === "swift" && first === "package") {
    return !["dump-package", "describe"].includes(positional[1]);
  }
  if (tool === "go" && first === "mod" && positional[1] === "edit") {
    return false;
  }
  if (["docker", "podman", "nerdctl"].includes(tool) && first === "image") {
    return !["ls", "list", "inspect", "save", "history", "rm", "tag"].includes(
      own[1],
    );
  }
  if (tool === "conda" && first === "env") {
    return !["list", "export", "config"].includes(positional[1]);
  }
  if (tool === "bun" && first === "pm") {
    return !["ls", "bin", "hash", "hash-string", "cache"].includes(
      positional[1],
    );
  }
  // After a flag that may take a value, the next word is not surely the
  // subcommand: `docker --context images pull` is a pull.
  const leading = own.find((arg) => !BARE_FLAGS.has(arg));
  if (leading && LOCAL_SUBCOMMANDS[tool]?.includes(leading)) {
    return own.some((arg) => ONLINE_FLAGS[tool]?.includes(arg));
  }
  return true;
}

/**
 * Whether a command could ask a registry about a package. Version probes,
 * configuration reads, offline runs and other local uses are not.
 *
 * @param {string} command The executable or shell line
 * @param {string[]} [args] Its arguments
 * @param {Object} [options] Spawn options; `shell` and `env` are read
 * @returns {boolean}
 */
export function isNetworkCapableInvocation(command, args, options) {
  return findInvocations(command, args, options).some(({ tool, args }) =>
    isNetworkCapable(tool, args, options?.env),
  );
}

/**
 * Whether a command must not run with the network open, for a runner that does
 * not pass on the settings a pre-flight reads or returns. An answer other than
 * undefined is recorded in the policy.
 *
 * @param {string} command The executable
 * @param {string[]} [args] Its arguments
 * @returns {string|undefined} The package tool that is in the way
 */
export function refuseUncheckedTool(command, args) {
  const policy = currentPackagePolicy();
  if (!policy.active && !policy.registryOnly) {
    return undefined;
  }
  const found = findInvocations(command, args).find(
    ({ tool, args: toolArgs }) =>
      isNetworkCapable(tool, toolArgs) &&
      (policy.registryOnly || concernsPolicy(tool, toolArgs, policy)),
  );
  if (!found) {
    return undefined;
  }
  policy.recordTool(
    found.tool,
    "unsafe",
    TOOL_REMEDIATION_IDS[TOOL_FAMILY.get(found.tool)],
  );
  if (policy.level === "metadata-only" && !policy.registryOnly) {
    warnOnce(
      `Running ${found.tool}, although internal package names could reach an untrusted registry.`,
    );
    return undefined;
  }
  return found.tool;
}

/** Package installers that are themselves installed by name. */
const NAMED_INSTALLS = new Set([
  "npm",
  "pnpm",
  "yarn",
  "poetry",
  "pdm",
  "pipenv",
  "uv",
]);

/** An install of a named public tool, which sends none of a project's names. */
function installsNamedTool({ tool, args }) {
  if (!["npm", "pnpm", "pip"].includes(tool) || args[0] !== "install") {
    return false;
  }
  const rest = args.slice(1).filter((arg) => !["-g", "--global"].includes(arg));
  return (
    (tool === "pip" || args.some((arg) => ["-g", "--global"].includes(arg))) &&
    rest.length === 1 &&
    NAMED_INSTALLS.has(rest[0].replace(/@latest$/, ""))
  );
}

/**
 * Whether a command that cdxgen suggests could send an internal name to a
 * public registry when the user runs it: it resolves packages of a type that
 * some pattern or mark could name, with the user's own configuration and
 * without the checks and settings cdxgen applies to its own runs.
 *
 * @param {string} line Shell line, or prose that quotes one command
 * @param {Set<string>} [markedTypes] Purl types of components marked internal
 * @returns {boolean}
 */
export function suggestsUncheckedResolve(line, markedTypes = new Set()) {
  const policy = currentPackagePolicy();
  if (!policy.active && !markedTypes.size) {
    return false;
  }
  return findInvocations(line, [], { shell: true }).some(
    (invocation) =>
      isNetworkCapable(invocation.tool, invocation.args) &&
      !installsNamedTool(invocation) &&
      (concernsPolicy(invocation.tool, invocation.args, policy) ||
        (FAMILY_TYPES[TOOL_FAMILY.get(invocation.tool)] || []).some((type) =>
          markedTypes.has(type),
        )),
  );
}

/** Whether some pattern could name a package that the tool may ask about. */
function concernsPolicy(tool, args, policy) {
  const family = TOOL_FAMILY.get(tool);
  // What runs in a container can be a tool of any family.
  if (
    family === "containers" &&
    args.some((arg) => ["run", "create", "exec", "build"].includes(arg))
  ) {
    return true;
  }
  return FAMILY_TYPES[family].some(
    (type) => policy.internalPatternsFor(type).length,
  );
}

/** Run one tool's check; anything but a clear answer is `unsafe`. */
function checkTool(invocation, context) {
  if (invocation.assigned) {
    return { verdict: "unsafe", reason: "its command line sets variables" };
  }
  const check = registry.get(invocation.tool);
  if (!check) {
    return { verdict: "unsafe", reason: "it has no pre-flight check" };
  }
  inPreflight = true;
  try {
    const result = check({
      ...context,
      tool: invocation.tool,
      toolArgs: invocation.args,
    });
    if (["safe", "made-safe", "unsafe"].includes(result?.verdict)) {
      return result;
    }
    return { verdict: "unsafe", reason: "its pre-flight gave no verdict" };
  } catch (err) {
    if (DEBUG_MODE) {
      console.log("The pre-flight failed.", invocation.tool, err?.code);
    }
    return { verdict: "unsafe", reason: "its pre-flight failed" };
  } finally {
    inPreflight = false;
  }
}

function skippedResult(
  tool,
  why = "internal package names could reach an untrusted registry",
) {
  const error = new Error(`${tool} was not run, because ${why}.`);
  error.code = TOOL_SKIPPED_ERROR_CODE;
  return { status: 1, stdout: undefined, stderr: undefined, error };
}

function warnOnce(message) {
  if (!warned.has(message)) {
    warned.add(message);
    console.warn(message);
  }
}

/**
 * Skip a tool that `--internal-registry-only` cannot confine, and record why.
 *
 * @param {string} tool Tool name
 * @param {string} remediationId Entry of the remediation catalog
 * @param {string} reason A fixed text that names no host or package
 * @returns {Object} The result to give in place of the spawn
 */
export function skipTool(tool, remediationId, reason) {
  currentPackagePolicy().recordTool(
    tool,
    "unconfinable",
    remediationId,
    reason,
  );
  warnOnce(
    `Skipping ${tool}, because it cannot be confined to the internal registries: ${reason}.`,
  );
  toolSkipRecorder?.(remediationId, {
    ecosystem: FAMILY_ECOSYSTEMS[TOOL_FAMILY.get(tool)] || "generic",
    tool,
    impact: "transitive-deps",
    detail: `${tool} was not run, because it cannot be confined to the internal registries: ${reason}.`,
  });
  return skippedResult(
    tool,
    "it cannot be confined to the internal registries",
  );
}

function cleanupAll(cleanups) {
  for (const cleanup of cleanups) {
    try {
      cleanup();
    } catch {
      warnOnce("Unable to remove the files of a package tool pre-flight.");
    }
  }
}

/**
 * An environment read as the child reads it. Windows ignores the case of
 * variable names, which `process.env` does too, but a copy of it does not.
 *
 * @param {Object|undefined} env Environment of the child
 * @returns {Object|undefined}
 */
function asChildReads(env) {
  if (!env || env === process.env || process.platform !== "win32") {
    return env;
  }
  const names = new Map();
  // Node passes on the first of the sorted names that differ only in case.
  for (const name of Object.keys(env).sort()) {
    const upper = name.toUpperCase();
    if (!names.has(upper)) {
      names.set(upper, name);
    }
  }
  const actual = (name) =>
    (typeof name === "string" && names.get(name.toUpperCase())) || name;
  return new Proxy(env, {
    get: (target, name) => target[actual(name)],
    has: (target, name) => actual(name) in target,
  });
}

/**
 * Drop the names that Windows takes for the same variable as a set one, which
 * could otherwise win over it.
 */
function dropOtherSpellings(env, names) {
  if (process.platform !== "win32") {
    return;
  }
  const set = new Set(names);
  const upper = new Set([...set].map((name) => name.toUpperCase()));
  for (const name of Object.keys(env)) {
    if (!set.has(name) && upper.has(name.toUpperCase())) {
      delete env[name];
    }
  }
}

/**
 * Check a spawn under the run's package policy.
 *
 * @param {string} command The executable or shell line
 * @param {string[]|undefined} args Its arguments
 * @param {Object|undefined} options Spawn options
 * @returns {{result: Object}|{args?: string[], env?: Object, cleanup?: Function}|undefined}
 *   Undefined to spawn as asked, `result` to return in place of spawning, or
 *   what to change about the spawn
 */
export function preflightCommand(command, args, options) {
  const invocations = findInvocations(command, args, options);
  if (!invocations.length) {
    return undefined;
  }
  const policy = currentPackagePolicy();
  if (!policy.active) {
    return undefined;
  }
  const childReads = asChildReads(options?.env);
  const relevant = invocations.filter(
    ({ tool, args: toolArgs }) =>
      isNetworkCapable(tool, toolArgs, childReads) &&
      concernsPolicy(tool, toolArgs, policy),
  );
  if (!relevant.length) {
    return undefined;
  }
  // A check that runs a package tool would otherwise check itself for ever.
  if (inPreflight) {
    return { result: skippedResult(relevant[0].tool) };
  }
  const context = {
    command,
    args,
    options: childReads ? { ...options, env: childReads } : options,
    cwd: options?.cwd || process.cwd(),
    policy,
  };
  const baseEnv = options?.env || process.env;
  let env;
  let newArgs;
  const cleanups = [];
  let skipped;
  for (const invocation of relevant) {
    const { tool } = invocation;
    const family = TOOL_FAMILY.get(tool);
    const result = checkTool(invocation, context);
    const remediationId = result.remediationId || TOOL_REMEDIATION_IDS[family];
    if (typeof result.cleanup === "function") {
      cleanups.push(result.cleanup);
    }
    policy.recordTool(tool, result.verdict, remediationId);
    if (result.verdict === "unsafe") {
      const reason =
        result.reason || "its configuration could not be shown safe";
      if (policy.level === "metadata-only") {
        warnOnce(
          `Running ${tool}, although internal package names could reach an untrusted registry: ${reason}.`,
        );
      } else {
        warnOnce(
          `Skipping ${tool}, because internal package names could reach an untrusted registry: ${reason}.`,
        );
        toolSkipRecorder?.(remediationId, {
          ecosystem: FAMILY_ECOSYSTEMS[family],
          tool,
          impact: "transitive-deps",
          detail: `${tool} was not run to keep internal package names in: ${reason}.`,
        });
        skipped ??= tool;
        continue;
      }
    }
    // Go has its own settings for this, which every run of it gets.
    if (family === "go") {
      const given = env || baseEnv;
      env = policy.childEnv(asChildReads(given), "go");
      dropOtherSpellings(
        env,
        Object.keys(env).filter((name) => env[name] !== given[name]),
      );
    }
    if (result.env) {
      env = { ...(env || baseEnv), ...result.env };
      dropOtherSpellings(env, Object.keys(result.env));
      for (const [name, value] of Object.entries(result.env)) {
        if (value === undefined) {
          delete env[name];
        }
      }
    }
    if (result.args) {
      newArgs = result.args;
    }
  }
  if (skipped) {
    cleanupAll(cleanups);
    return { result: skippedResult(skipped) };
  }
  return {
    args: newArgs,
    env,
    cleanup: cleanups.length ? () => cleanupAll(cleanups) : undefined,
  };
}
