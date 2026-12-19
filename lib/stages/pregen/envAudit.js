import process from "node:process";

import { recordEnvironmentRead } from "../../core/activity.js";

const PERMISSION_FLAGS = [
  "--permission",
  "--allow-fs-read",
  "--allow-fs-write",
  "--allow-child-process",
  "--allow-addons",
  "--allow-worker",
  "--allow-net",
  "--allow-env",
  "--allow-wasi",
];

// Node.js options that load or run code, read environment files, load OpenSSL
// engines (`--openssl-config`), write TLS session secrets to a file
// (`--tls-keylog`) or attach a debugger when they are set in NODE_OPTIONS. Node.js reads an option from the
// name before an equals sign, accepts `-r` for `--require`, and treats an
// underscore in a name as a dash, so the names are compared after that
// normalisation. The value is the label shown in the finding.
const CODE_EXECUTION_OPTIONS = new Map([
  ["--require", "--require"],
  ["-r", "--require"],
  ["--eval", "--eval"],
  ["--print", "--print"],
  ["--import", "--import"],
  ["--loader", "--loader"],
  ["--experimental-loader", "--experimental-loader"],
  ["--experimental-config-file", "--experimental-config-file"],
  ["--experimental-default-config-file", "--experimental-default-config-file"],
  ["--env-file", "--env-file"],
  ["--env-file-if-exists", "--env-file-if-exists"],
  ["--openssl-config", "--openssl-config"],
  ["--tls-keylog", "--tls-keylog"],
]);

// JVM flags that allow class/agent injection.
const JVM_CODE_EXECUTION_PATTERNS = [
  /-javaagent\b/i,
  /-agentlib\b/i,
  /-agentpath\b/i,
  /-Djdk\.module\.illegalAccess/i,
  /--add-opens\b/i,
  /-XX:OnError=/i,
  /-XX:OnOutOfMemoryError=/i,
  /-Xbootclasspath\/[ap]:/i,
];

// Environment variables whose mere presence (with any non-empty value) signals a risk.
const RISKY_PRESENCE_VARS = [
  "NODE_PATH",
  "NODE_NO_WARNINGS",
  "NODE_PENDING_DEPRECATION",
  "UV_THREADPOOL_SIZE",
];

// Pattern to detect environment variables that likely contain credentials.
// Uses an end-of-string anchor ($) so that common system variables like
// SSH_AUTH_SOCK (ends with _SOCK) and __CF_USER_TEXT_ENCODING (ends with _ENCODING)
// are NOT flagged as false positives.
// `cred` is kept alongside `credential(?:s)?` to also catch short-form names like MY_CRED.
// `session` must be followed by an id qualifier (SESSION_ID, SESSIONID, SESSION-ID):
// a bare _SESSION suffix names a session/desktop type (DESKTOP_SESSION, GDM_SESSION),
// not a secret-bearing session identifier.
// `pat`, `psw`, `pwd` and `pw` are the short forms credentials commonly get:
// GIT_PAT, and the _USR/_PSW pair the Jenkins `credentials()` helper defines.
const CREDENTIAL_VAR_PATTERN =
  /_(?:token|key|secret|pass(?:word)?|credential(?:s)?|cred|user|usr|email|auth|session[_-]?id|pat|psw|pwd|pw)$/i;

// OS/desktop-layer variables whose names match CREDENTIAL_VAR_PATTERN but whose
// values are public session or identity identifiers, never secrets. Each entry
// is set automatically by the operating system or desktop environment, so
// flagging it would warn on nearly every desktop/developer machine:
// - GNOME_DESKTOP_SESSION_ID: deprecated gnome-session marker, always the
//   literal string "this-is-deprecated" (kept by GNOME ≤ 3.28 and RHEL 8).
// - KDE_SESSION_ID: numeric KDE session identifier (legacy ksmserver-era KDE).
// - SHELL_SESSION_ID: UUID assigned to each Konsole (KDE terminal) tab/session.
// - TERM_SESSION_ID: window/tab/process indices plus a UUID, set by Apple
//   Terminal (documented in /etc/zshrc_Apple_Terminal) and iTerm2.
// - ITERM_SESSION_ID: iTerm2 per-pane identifier in the same format.
// - XDG_SESSION_ID: numeric logind audit-session id set by pam_systemd on
//   every systemd login.
// - SUDO_USER / DOAS_USER: login name of the invoking user, set by sudo/doas.
// - XDG_ACTIVATION_TOKEN: single-use Wayland xdg-activation focus token set
//   by GNOME/GLib and KDE launchers; only grants a newly launched app the
//   right to focus its own window.
// Native Windows variables (USERNAME, SESSIONNAME, USERDOMAIN, …) use
// non-underscored names and cannot match the pattern, so none appear here.
// SSH_USER_AUTH is deliberately NOT exempted: sshd only sets it with the
// non-default `ExposeAuthInfo yes` and it points at key-fingerprint data.
const CREDENTIAL_VAR_EXCEPTIONS = new Set([
  "GNOME_DESKTOP_SESSION_ID",
  "KDE_SESSION_ID",
  "SHELL_SESSION_ID",
  "TERM_SESSION_ID",
  "ITERM_SESSION_ID",
  "XDG_SESSION_ID",
  "SUDO_USER",
  "DOAS_USER",
  "XDG_ACTIVATION_TOKEN",
]);

// Proxy variables — NO_PROXY is a bypass-list and should not trigger a finding on its own.
const PROXY_VARS = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"];

const JVM_PROJECT_TYPES = new Set([
  "android",
  "bazel",
  "clj",
  "clojure",
  "edn",
  "gradle",
  "gradle-cache",
  "gradle-index",
  "groovy",
  "jar",
  "java",
  "java8",
  "java11",
  "java17",
  "java21",
  "java22",
  "java23",
  "java24",
  "java25",
  "java26",
  "java27",
  "jvm",
  "kt",
  "kotlin",
  "leiningen",
  "maven",
  "maven-cache",
  "maven-core",
  "maven-index",
  "mill",
  "mvn",
  "quarkus",
  "sbt",
  "sbt-cache",
  "sbt-index",
  "scala",
]);

const PERMISSION_FLAG_PATTERNS = PERMISSION_FLAGS.map(
  (f) => new RegExp(`${f.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i"),
);

/**
 * Split an options string into words the way Node.js reads NODE_OPTIONS:
 * white space separates words, and double quotes group, with a backslash
 * escaping the next character inside them.
 *
 * @param {string} text Value of NODE_OPTIONS
 * @returns {string[]} Words
 */
function tokenizeNodeOptions(text) {
  const words = [];
  let current = "";
  let inQuote = false;
  let started = false;
  for (let index = 0; index < text.length; index++) {
    const ch = text[index];
    if (inQuote) {
      if (ch === "\\" && index + 1 < text.length) {
        current += text[++index];
      } else if (ch === '"') {
        inQuote = false;
      } else {
        current += ch;
      }
    } else if (ch === '"') {
      inQuote = true;
      started = true;
    } else if (/\s/.test(ch)) {
      if (started) {
        words.push(current);
        current = "";
        started = false;
      }
    } else {
      current += ch;
      started = true;
    }
  }
  if (started) {
    words.push(current);
  }
  return words;
}

/**
 * List the code-execution options in a NODE_OPTIONS value, each once.
 *
 * @param {string} text Value of NODE_OPTIONS
 * @returns {string[]} Labels of the options found
 */
function findCodeExecutionOptions(text) {
  const found = new Set();
  for (const word of tokenizeNodeOptions(text)) {
    const equals = word.indexOf("=");
    const rawName = equals < 0 ? word : word.slice(0, equals);
    const name = rawName.toLowerCase().replaceAll("_", "-");
    if (CODE_EXECUTION_OPTIONS.has(name)) {
      found.add(CODE_EXECUTION_OPTIONS.get(name));
    } else if (name.startsWith("--inspect")) {
      found.add("--inspect");
    }
  }
  return [...found];
}

function normalizeProjectTypes(options = {}) {
  const projectType = options.projectType || options.type;
  if (!projectType) {
    return [];
  }
  const projectTypes = Array.isArray(projectType) ? projectType : [projectType];
  return projectTypes.flatMap((type) =>
    String(type)
      .split(",")
      .map((value) => value.trim().toLowerCase())
      .filter(Boolean),
  );
}

function shouldAuditJvmEnvironment(options = {}) {
  const projectTypes = normalizeProjectTypes(options);
  if (!projectTypes.length) {
    return true;
  }
  return projectTypes.some((type) => JVM_PROJECT_TYPES.has(type));
}

/**
 * Inspect the environment for security risks and return a list of findings.
 *
 * Checks include Node.js `NODE_OPTIONS`/`CDXGEN_NODE_OPTIONS` code-execution
 * and permission flags, TLS bypass indicators, proxy interception, suspicious
 * credential-naming variables, JVM agent injection (for JVM project types),
 * root/Deno permission elevation, and debug exposure.
 *
 * @param {Object} [env=process.env] The environment record to audit.
 * @param {Object} [options={}] CLI options used to scope JVM checks.
 * @returns {Object[]} Security findings describing detected risks.
 */
export function auditEnvironment(env = process.env, options = {}) {
  const findings = [];
  const envSource = env === process.env ? "process.env" : "env";
  const auditJvmEnvironment = shouldAuditJvmEnvironment(options);
  const readEnv = (varName) => {
    recordEnvironmentRead(varName, { source: envSource });
    return env[varName];
  };
  const nodeOptions = readEnv("NODE_OPTIONS") || "";
  const cdxgenNodeOptions = readEnv("CDXGEN_NODE_OPTIONS") || "";
  const hasPermission = PERMISSION_FLAG_PATTERNS.some((re) =>
    re.test(nodeOptions),
  );
  const cdxgenHasPermission = PERMISSION_FLAG_PATTERNS.some((re) =>
    re.test(cdxgenNodeOptions),
  );
  const cdxgenHasCodeExecutionRisk =
    findCodeExecutionOptions(cdxgenNodeOptions).length > 0;

  if (cdxgenHasPermission) {
    findings.push({
      type: "environment-variable",
      variable: "CDXGEN_NODE_OPTIONS",
      severity: "high",
      message:
        "CDXGEN_NODE_OPTIONS enables Node.js permission flags. These flags can alter filesystem, network, environment, worker, or child-process access during cdxgen execution.",
      mitigation:
        "Remove permission-related flags from CDXGEN_NODE_OPTIONS unless they are explicitly required and reviewed for safety.",
    });
  }

  if (cdxgenHasCodeExecutionRisk) {
    findings.push({
      type: "environment-variable",
      variable: "CDXGEN_NODE_OPTIONS",
      severity: "high",
      message:
        "CDXGEN_NODE_OPTIONS contains Node.js flags that can inject code, load arbitrary modules, read env files, or enable debugger attachment.",
      mitigation:
        "Unset CDXGEN_NODE_OPTIONS or remove flags such as --require (-r), --import, --loader, --experimental-loader, --eval, --print, --inspect, --env-file, --openssl-config, --tls-keylog, or --experimental-config-file.",
    });
  }
  // NODE_TLS_REJECT_UNAUTHORIZED=0 disables TLS verification; any other value is benign.
  if (readEnv("NODE_TLS_REJECT_UNAUTHORIZED") === "0") {
    findings.push({
      type: "environment-variable",
      variable: "NODE_TLS_REJECT_UNAUTHORIZED",
      severity: "high",
      message:
        "TLS certificate verification is disabled globally (NODE_TLS_REJECT_UNAUTHORIZED=0). All HTTPS connections, including SBOM uploads, are vulnerable to interception.",
      mitigation:
        "Unset NODE_TLS_REJECT_UNAUTHORIZED or set it to '1'. Use a trusted CA bundle instead of bypassing verification.",
    });
  }

  for (const varName of RISKY_PRESENCE_VARS) {
    if (env[varName] != null && env[varName] !== "") {
      recordEnvironmentRead(varName, { source: envSource });
      const messages = {
        NODE_PATH:
          "NODE_PATH is set and may cause unexpected modules to be loaded, enabling module-resolution poisoning.",
        NODE_NO_WARNINGS:
          "NODE_NO_WARNINGS suppresses Node.js deprecation and security warnings, which may hide exploitable conditions.",
        NODE_PENDING_DEPRECATION:
          "NODE_PENDING_DEPRECATION may alter runtime behavior in ways that affect cdxgen's dependency resolution.",
        UV_THREADPOOL_SIZE:
          "UV_THREADPOOL_SIZE alters the libuv thread pool and may affect performance or mask resource-exhaustion attacks.",
      };
      findings.push({
        type: "environment-variable",
        variable: varName,
        severity: varName === "NODE_PATH" ? "high" : "medium",
        message:
          messages[varName] ||
          `${varName} is set and may affect module resolution or runtime behavior.`,
        mitigation: `Unset ${varName} before processing untrusted repositories.`,
      });
    }
  }

  // NODE_OPTIONS / CDXGEN_NODE_OPTIONS code-execution flags
  if (nodeOptions) {
    for (const label of findCodeExecutionOptions(nodeOptions)) {
      findings.push({
        type: "code-execution",
        variable: "NODE_OPTIONS",
        severity: "high",
        message: `NODE_OPTIONS contains a code-execution flag matching '${label}'. Malicious code in the scanned repository may exploit this to run arbitrary commands.`,
        mitigation: hasPermission
          ? "Remove the flag or tighten --allow-* scopes; code-execution flags can bypass permission-model boundaries."
          : "Remove the flag before scanning untrusted repositories, or add --permission to enable the Node.js permission model.",
      });
    }
    if (hasPermission && !env.CDXGEN_SECURE_MODE && !process.permission) {
      findings.push({
        type: "permission-misuse",
        variable: "NODE_OPTIONS",
        severity: "medium",
        message:
          "Permission flags are present in NODE_OPTIONS but the Node.js permission model is not active. The flags have no protective effect.",
        mitigation:
          "Run cdxgen with Node.js ≥20 and pass --permission on the command line, or remove the redundant flags.",
      });
    }
  }

  // JVM option injection. Keep this enabled for auto-detection because cdxgen
  // may discover JVM projects later, but avoid tracing Java build-tool
  // variables for explicit non-JVM scans such as `-t go`.
  if (auditJvmEnvironment) {
    for (const jvmVar of [
      "MVN_ARGS",
      "GRADLE_ARGS",
      "BAZEL_ARGS",
      "JAVA_TOOL_OPTIONS",
      "JDK_JAVA_OPTIONS",
    ]) {
      const jvmOptions = env[jvmVar] || "";
      recordEnvironmentRead(jvmVar, { source: envSource });
      if (jvmOptions) {
        for (const pattern of JVM_CODE_EXECUTION_PATTERNS) {
          if (pattern.test(jvmOptions)) {
            findings.push({
              type: "code-execution",
              variable: jvmVar,
              severity: "high",
              message: `${jvmVar} contains a JVM agent or module-bypass flag matching '${pattern.source}'. This may allow code injection into Java-based build tools invoked during SBOM generation.`,
              mitigation: `Unset or sanitize ${jvmVar} before scanning Java/Kotlin/Scala projects.`,
            });
          }
        }
      }
    }
  }

  // Proxy interception — informational
  const activeProxy = PROXY_VARS.find((v) => env[v] != null && env[v] !== "");
  if (activeProxy) {
    recordEnvironmentRead(activeProxy, { source: envSource });
    findings.push({
      type: "network-interception",
      variable: activeProxy,
      severity: "low",
      message: `An outbound proxy is configured via ${activeProxy}. Registry lookups, dependency downloads, and SBOM uploads will be routed through this proxy.`,
      mitigation:
        "Verify the proxy is trusted and uses TLS. Remove the variable if not required for this scan.",
    });
  }

  // Credential exposure — detect any env var whose name follows a credential-naming convention.
  for (const [varName, varValue] of Object.entries(env)) {
    if (
      varValue &&
      CREDENTIAL_VAR_PATTERN.test(varName) &&
      !CREDENTIAL_VAR_EXCEPTIONS.has(varName)
    ) {
      recordEnvironmentRead(varName, { source: envSource });
      findings.push({
        type: "credential-exposure",
        variable: varName,
        severity: "low",
        message: `${varName} matches a credential naming pattern and is set in the environment. Build tools or install scripts invoked during SBOM generation may read environment variables.`,
        mitigation: `Unset ${varName} when scanning untrusted repositories. Prefer ephemeral, scoped CI credentials injected at the workflow step rather than inherited shell variables.`,
      });
    }
  }

  // Running as root — skip inside official cdxgen container images, which run as root by design.
  if (
    typeof process.getuid === "function" &&
    process.getuid() === 0 &&
    env?.CDXGEN_IN_CONTAINER !== "true" &&
    env?.RUNNING_IN_SAFER_EXEC_SANDBOX !== "true"
  ) {
    findings.push({
      type: "privilege",
      variable: "UID",
      severity: "high",
      message:
        "cdxgen is running as root (UID 0). Any code executed during SBOM generation—including package manager install hooks—will run with full system privileges.",
      mitigation:
        "Run cdxgen as a non-privileged user. Use a container or VM with a dedicated low-privilege account.",
    });
  }

  // Debug mode leaks internal details
  if (
    ["debug", "verbose"].includes(env.CDXGEN_DEBUG_MODE) ||
    env.SCAN_DEBUG_MODE === "debug"
  ) {
    findings.push({
      type: "debug-exposure",
      variable: "CDXGEN_DEBUG_MODE",
      severity: "low",
      message:
        "Debug/verbose logging is enabled. Sensitive values such as API tokens, file paths, and build-tool output may appear in terminal output or log files.",
      mitigation:
        "Disable CDXGEN_DEBUG_MODE in production and ensure debug log files are not committed or shared.",
    });
  }

  // Deno-specific checks

  // DENO_CERT installs a custom TLS CA; combined with an outbound proxy this enables MITM attacks
  // on SBOM uploads and registry lookups.
  if (
    env.DENO_CERT !== undefined &&
    env.DENO_CERT !== null &&
    env.DENO_CERT !== ""
  ) {
    findings.push({
      type: "environment-variable",
      variable: "DENO_CERT",
      severity: "high",
      message:
        "DENO_CERT is set to a custom TLS certificate authority. A custom CA combined with an outbound proxy can enable man-in-the-middle attacks on registry lookups and SBOM uploads.",
      mitigation:
        "Unset DENO_CERT unless you explicitly require a private CA bundle. Prefer the system trust store.",
    });
  }

  // Deno live permission model: check whether shell execution is broadly granted.
  // cdxgen legitimately needs --allow-run for specific build tools; unrestricted shell access
  // (sh/bash/cmd/powershell being granted) is a strong signal that --allow-all or
  // --allow-run without restrictions was used, which allows package manager hooks to execute
  // arbitrary commands during SBOM generation.
  if (
    typeof globalThis.Deno !== "undefined" &&
    typeof globalThis.Deno?.permissions?.querySync === "function"
  ) {
    try {
      const shellCmds =
        globalThis.Deno.build?.os === "windows"
          ? ["cmd", "powershell"]
          : ["sh", "bash"];
      const shellAllowed = shellCmds.some(
        (cmd) =>
          globalThis.Deno.permissions.querySync({ name: "run", command: cmd })
            .state === "granted",
      );
      if (shellAllowed) {
        findings.push({
          type: "permission-misuse",
          variable: "DENO_PERMISSIONS",
          severity: "high",
          message:
            "cdxgen is running under Deno with unrestricted shell execution (--allow-all or --allow-run without restrictions). Package manager scripts invoked during SBOM generation can execute arbitrary commands.",
          mitigation:
            "Replace --allow-all with granular --allow-run=<tool> flags. Only allow the specific build tools required for this scan.",
        });
      }
    } catch {
      // Deno.permissions.querySync may throw in restricted or future Deno environments; ignore silently.
    }
  }

  return findings;
}
