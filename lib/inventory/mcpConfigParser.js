import { basename } from "node:path";

import { readRegularTextFile } from "../core/boundedFile.js";
import { isCredentialKeyName } from "../core/credentialNames.js";
import {
  hasInlineCredential,
  sanitizeBomEndpointUrl,
  sanitizeBomPropertyValue,
} from "../core/propertySanitizer.js";
import { scalarText } from "../core/scalar.js";
import { parseToml } from "../core/toml.js";
import { formulationSourcePath } from "./ecosystemFormulationParsers.js";
import { parseJsonLike } from "./jsonLike.js";
import { classifyMcpReference } from "./mcp.js";
import {
  credentialIndicatorsForText,
  isLocalHost,
  providerNamesForText,
  sanitizeMcpRefToken,
} from "./mcpDiscovery.js";
import { scanTextForHiddenUnicode } from "./unicodeScan.js";

const MCP_CONFIG_PATTERNS = [
  ".mcp.json",
  "**/.mcp.json",
  "mcp.json",
  "**/mcp.json",
  ".vscode/mcp.json",
  "**/.vscode/mcp.json",
  ".cursor/mcp.json",
  "**/.cursor/mcp.json",
  "claude_desktop_config.json",
  "**/claude_desktop_config.json",
  "opencode.json",
  "**/opencode.json",
  "opencode.jsonc",
  "**/opencode.jsonc",
  ".gemini/settings.json",
  "**/.gemini/settings.json",
  ".windsurf/mcp_config.json",
  "**/.windsurf/mcp_config.json",
  ".zed/settings.json",
  "**/.zed/settings.json",
  ".roo/mcp.json",
  "**/.roo/mcp.json",
  ".kiro/settings/mcp.json",
  "**/.kiro/settings/mcp.json",
  ".codex/config.toml",
  "**/.codex/config.toml",
];
// An MCP client configuration file larger than this is skipped unread.
const MAX_MCP_CONFIG_BYTES = 4 * 1024 * 1024;

const LOCAL_TUNNEL_HOST_PATTERNS = [
  /\.ngrok(?:-free)?\.app$/iu,
  /\.ngrok\.io$/iu,
  /\.trycloudflare\.com$/iu,
  /\.localhost\.run$/iu,
  /\.serveo\.net$/iu,
];
const SECRET_FIELD_NAME_PATTERN =
  /(token|secret|password|api[_-]?key|client[_-]?secret|authorization|hmac)/iu;
const ENV_REFERENCE_PATTERN = /(?:\$\{?[A-Z0-9_]+\}?|%[A-Z0-9_]+%)/u;

function addUniqueProperty(properties, name, value) {
  const sanitizedValue = sanitizeBomPropertyValue(name, value);
  if (
    sanitizedValue === undefined ||
    sanitizedValue === null ||
    sanitizedValue === ""
  ) {
    return;
  }
  if (
    properties.some(
      (prop) => prop.name === name && prop.value === String(sanitizedValue),
    )
  ) {
    return;
  }
  properties.push({ name, value: String(sanitizedValue) });
}

function normalizeFilePath(filePath) {
  return filePath.replaceAll("\\", "/");
}

function configFormat(filePath) {
  const lowerPath = normalizeFilePath(filePath).toLowerCase();
  if (lowerPath.endsWith("claude_desktop_config.json")) {
    return "claude-desktop";
  }
  if (lowerPath.endsWith(".mcp.json")) {
    return "dot-mcp-json";
  }
  // An MCPB (Desktop Extension) manifest names its server explicitly under
  // `server`; the project scan never matches bare manifest.json files, so
  // this format is only reached when a harness reader walks an installed
  // extension (cdxgen/cdxgen#5076).
  if (lowerPath.endsWith("/manifest.json") || lowerPath === "manifest.json") {
    return "mcpb-manifest";
  }
  if (
    lowerPath.endsWith("opencode.json") ||
    lowerPath.endsWith("opencode.jsonc")
  ) {
    return "opencode";
  }
  if (
    lowerPath.includes("/.vscode/") ||
    lowerPath.endsWith(".vscode/mcp.json")
  ) {
    return "vscode";
  }
  if (
    lowerPath.includes("/.cursor/") ||
    lowerPath.endsWith(".cursor/mcp.json")
  ) {
    return "cursor";
  }
  if (lowerPath.includes("/.gemini/")) {
    return "gemini";
  }
  if (lowerPath.includes("/.windsurf/")) {
    return "windsurf";
  }
  if (lowerPath.includes("/.zed/")) {
    return "zed";
  }
  if (lowerPath.includes("/.roo/")) {
    return "roo";
  }
  if (lowerPath.includes("/.kiro/settings/")) {
    return "kiro";
  }
  if (
    lowerPath.includes("/.codex/") ||
    lowerPath.endsWith(".codex/config.toml")
  ) {
    return "codex";
  }
  return "generic-mcp-json";
}

function syntaxForFile(filePath) {
  const lowerPath = filePath.toLowerCase();
  if (lowerPath.endsWith(".toml")) {
    return "toml";
  }
  return lowerPath.endsWith(".json") || lowerPath.endsWith(".jsonc")
    ? "json"
    : "text";
}

function extractServerMaps(config, format) {
  const serverMaps = [];
  // The opencode V2 configuration keeps its servers under `mcp.servers`,
  // next to the V1 `mcp.<name>` entries the generic branch below reads.
  // The timeout setting of the V2 shape is not a server and is left out.
  if (format === "opencode") {
    const servers = config?.mcp?.servers;
    if (servers && typeof servers === "object" && !Array.isArray(servers)) {
      serverMaps.push({
        configKey: "mcp.servers",
        servers: Object.entries(servers),
      });
    }
  }
  for (const [key, value] of Object.entries(config || {})) {
    // An MCPB (Desktop Extension) manifest names its one server under
    // `server` (modelcontextprotocol/mcpb manifest schema), and an
    // installed extension is read through this parser so the same
    // redaction applies (cdxgen/cdxgen#5076). The value is the server
    // itself, so it is named after the manifest's extension. Other formats
    // use `server` for unrelated settings, so only a manifest is read so.
    if (key === "server" && format === "mcpb-manifest") {
      if (value && typeof value === "object" && !Array.isArray(value)) {
        serverMaps.push({
          configKey: key,
          servers: [[`${config?.name ?? ""}`.trim() || "server", value]],
        });
      }
      continue;
    }
    if (
      [
        "mcpServers",
        "context_servers",
        "servers",
        "mcp",
        "mcp_servers",
      ].includes(key)
    ) {
      if (value && typeof value === "object" && !Array.isArray(value)) {
        serverMaps.push({ configKey: key, servers: Object.entries(value) });
      } else if (Array.isArray(value)) {
        serverMaps.push({
          configKey: key,
          servers: value.map((entry, index) => [
            entry?.name || `server-${index + 1}`,
            entry,
          ]),
        });
      }
    }
  }
  return serverMaps;
}

function authHintsFromValue(value, hints = new Set()) {
  const text = JSON.stringify(value || {});
  if (!text || text === "{}") {
    return hints;
  }
  if (/\bbearer\b|authorization/iu.test(text)) {
    hints.add("bearer");
  }
  if (
    /\boauth\b|authorization_endpoint|token_endpoint|issuer|registration_endpoint/iu.test(
      text,
    )
  ) {
    hints.add("oauth");
  }
  if (/\bapi[_ -]?key\b/iu.test(text)) {
    hints.add("api-key");
  }
  if (/\btoken\b/iu.test(text)) {
    hints.add("token");
  }
  return hints;
}

function isEnvReference(value) {
  return typeof value === "string" && ENV_REFERENCE_PATTERN.test(value);
}

function detectInlineCredentialIndicators(value) {
  if (typeof value !== "string" || isEnvReference(value)) {
    return new Set();
  }
  return new Set(credentialIndicatorsForText(value));
}

function detectConfigCredentialSignals(serverConfig) {
  const inlineIndicators = new Set();
  const exposureFields = new Set();
  const credentialRefs = new Set();
  const envConfig = serverConfig?.env || serverConfig?.environment || {};
  for (const [envKey, envValue] of Object.entries(envConfig)) {
    if (typeof envValue === "string" && isEnvReference(envValue)) {
      credentialRefs.add(envKey);
      continue;
    }
    if (
      SECRET_FIELD_NAME_PATTERN.test(envKey) ||
      detectInlineCredentialIndicators(envValue).size
    ) {
      exposureFields.add(`env:${envKey}`);
      detectInlineCredentialIndicators(envValue).forEach((item) => {
        inlineIndicators.add(item);
      });
      if (
        typeof envValue === "string" &&
        !detectInlineCredentialIndicators(envValue).size
      ) {
        inlineIndicators.add("secret-env-value");
      }
    }
  }
  const args = Array.isArray(serverConfig?.args) ? serverConfig.args : [];
  const launcher = launcherBasename(
    serverConfig,
    normalizeCommandAndArgs(serverConfig),
  );
  const shortPasswordFlag = !CONTAINER_LAUNCHERS.has(launcher);
  for (let index = 0; index < args.length; index++) {
    const argValue = scalarText(args[index]);
    const priorArg = index > 0 ? scalarText(args[index - 1]) : "";
    const indicators = detectInlineCredentialIndicators(argValue);
    const secretFlag =
      SECRET_FIELD_NAME_PATTERN.test(argValue) ||
      (priorArg.startsWith("--") && SECRET_FIELD_NAME_PATTERN.test(priorArg)) ||
      (priorArg === "-p" && shortPasswordFlag) ||
      (argValue.startsWith("-p=") && shortPasswordFlag);
    if (indicators.size || (secretFlag && !isEnvReference(argValue))) {
      exposureFields.add(
        priorArg.startsWith("--") ? `arg:${priorArg}` : `arg:${index}`,
      );
      indicators.forEach((item) => {
        inlineIndicators.add(item);
      });
      if (secretFlag && !indicators.size) {
        inlineIndicators.add("secret-arg-value");
      }
    }
    if (isEnvReference(argValue)) {
      credentialRefs.add(argValue);
    }
  }
  for (const [headerName, headerValue] of Object.entries(
    serverConfig?.headers || {},
  )) {
    if (
      SECRET_FIELD_NAME_PATTERN.test(headerName) ||
      detectInlineCredentialIndicators(headerValue).size
    ) {
      exposureFields.add(`header:${headerName}`);
      detectInlineCredentialIndicators(headerValue).forEach((item) => {
        inlineIndicators.add(item);
      });
      if (
        typeof headerValue === "string" &&
        SECRET_FIELD_NAME_PATTERN.test(headerName) &&
        !detectInlineCredentialIndicators(headerValue).size
      ) {
        inlineIndicators.add("secret-header-value");
      }
    }
  }
  return {
    credentialIndicatorCount: inlineIndicators.size,
    credentialReferenceCount: credentialRefs.size,
    exposureFieldCount: exposureFields.size,
    credentialRefs: Array.from(credentialRefs).sort(),
    exposureFields: Array.from(exposureFields).sort(),
    inlineIndicators: Array.from(inlineIndicators).sort(),
  };
}

function inferTransport(serverConfig, endpoints) {
  const declaredTransport = (
    scalarText(serverConfig?.transport) || scalarText(serverConfig?.type)
  ).toLowerCase();
  if (declaredTransport === "local") {
    return "stdio";
  }
  if (declaredTransport.includes("sse")) {
    return "sse";
  }
  if (declaredTransport.includes("websocket") || declaredTransport === "ws") {
    return "websocket";
  }
  if (
    declaredTransport.includes("http") ||
    declaredTransport === "remote" ||
    endpoints.some((endpoint) => endpoint.startsWith("http"))
  ) {
    return "streamable-http";
  }
  return "stdio";
}

function extractEndpoints(serverConfig) {
  const endpoints = new Set();
  for (const candidateKey of ["endpoint", "url", "uri"]) {
    const value = serverConfig?.[candidateKey];
    if (typeof value === "string" && /^https?:\/\//iu.test(value)) {
      endpoints.add(value);
    }
  }
  for (const arg of Array.isArray(serverConfig?.args)
    ? serverConfig.args
    : []) {
    if (typeof arg === "string" && /^https?:\/\//iu.test(arg)) {
      endpoints.add(arg);
    }
  }
  return Array.from(endpoints).sort();
}

// Shape of an npm, PyPI or image specifier: optional scope or registry path,
// a name with optional extras, and an optional @version, :tag or ==version
// suffix. `NAME=value` arguments, header lines and URLs do not match.
const PACKAGE_REF_ARG_PATTERN =
  /^(?:@[\w.~-]+\/)?[\w.~-]+(?:\[[\w,.-]+\])?(?:\/[\w.~-]+)*(?:(?:@|:|[=~!<>]=)[\w.~+:-]+)?$/u;
// Flags whose value is a credential, a header or an environment assignment.
const VALUE_FLAG_PATTERN =
  /^(?:-[eHu]|--(?:env|header|user|key|auth|bearer|cookie|credentials?))$/iu;
// A long run of letters and digits with both kinds in it is a key or token,
// not a package name. The run is scanned in one pass that tracks the current
// run length and whether it has held a digit and a letter, so a long
// letters-only token costs linear time instead of re-scanning the run at
// every starting position.
function hasKeyLikeRun(value) {
  let runLength = 0;
  let hasDigit = false;
  let hasLetter = false;
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    const isDigit = code >= 48 && code <= 57;
    const isLetter = (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
    if (isDigit || isLetter) {
      if (runLength === 0) {
        hasDigit = isDigit;
        hasLetter = isLetter;
      } else {
        hasDigit = hasDigit || isDigit;
        hasLetter = hasLetter || isLetter;
      }
      runLength += 1;
      if (runLength >= 24 && hasDigit && hasLetter) {
        return true;
      }
    } else {
      runLength = 0;
      hasDigit = false;
      hasLetter = false;
    }
  }
  return false;
}
const MAX_COMMAND_TOKENS = 256;

function extractPackageRefs(command, args) {
  const packageRefs = new Set();
  // A `command` that holds a whole command line is read as its words.
  const tokens = (typeof command === "string" ? command.trim() : "")
    .split(/\s+/u, MAX_COMMAND_TOKENS)
    .concat(Array.isArray(args) ? args : [])
    .map((value) => (typeof value === "string" ? value : ""));
  for (const [index, candidate] of tokens.entries()) {
    const normalized = candidate.replace(/^[./]+/u, "");
    if (!normalized || normalized.startsWith("-")) {
      continue;
    }
    // Only package specifiers may be echoed into the BOM. The value behind a
    // secret-named, header or environment flag, and anything that is not
    // shaped like a specifier, is treated as a credential.
    const priorToken = index > 0 ? tokens[index - 1] : "";
    if (
      !PACKAGE_REF_ARG_PATTERN.test(normalized) ||
      hasKeyLikeRun(normalized) ||
      (priorToken.startsWith("-") &&
        (VALUE_FLAG_PATTERN.test(priorToken) ||
          SECRET_FIELD_NAME_PATTERN.test(priorToken)))
    ) {
      continue;
    }
    const classification = classifyMcpReference(normalized);
    if (classification.isMcp) {
      packageRefs.add(classification.packageName || normalized);
    }
  }
  return Array.from(packageRefs).sort();
}

function normalizeCommandAndArgs(serverConfig) {
  if (Array.isArray(serverConfig?.command)) {
    const [command, ...args] = serverConfig.command;
    return {
      args,
      command: scalarText(command),
    };
  }
  return {
    args: Array.isArray(serverConfig?.args) ? serverConfig.args : [],
    command:
      scalarText(serverConfig?.command) ||
      scalarText(serverConfig?.cmd) ||
      scalarText(serverConfig?.executable),
  };
}

const MAX_MCP_ARGS_TOKENS = 32;
const MAX_MCP_ARGS_CHARS = 1024;
const MAX_MCP_PLAIN_ARG_LENGTH = 128;
const CONTAINER_LAUNCHERS = new Set(["docker", "podman", "nerdctl"]);
const CREDENTIAL_HEADER_NAMES_MCP = new Set([
  "authorization",
  "cookie",
  "job-token",
  "private-token",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
  "x-jfrog-art-api",
  "x-vault-token",
]);
const PURE_ENV_REFERENCE_PATTERN =
  /^(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)$/u;
const SHELL_ASSIGNMENT_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*=/u;
// Characters that start a shell parameter expansion operator after the
// variable name, with an optional leading colon: -, :- , =, := , ?, :? ,
// +, :+ , #, %, /, ^, comma and @, including doubled forms such as ##.
const ENV_OPERATOR_CHARS = new Set([..."-=+?#%/^,@"]);

function isPureEnvReference(token) {
  return PURE_ENV_REFERENCE_PATTERN.test(token);
}

function hasHiddenCharacter(token) {
  for (const character of token) {
    const codePoint = character.codePointAt(0);
    if (
      codePoint <= 0x1f ||
      (codePoint >= 0x7f && codePoint <= 0x9f) ||
      (codePoint >= 0x200b && codePoint <= 0x200d) ||
      (codePoint >= 0x202a && codePoint <= 0x202e) ||
      (codePoint >= 0x2066 && codePoint <= 0x2069) ||
      codePoint === 0xfeff
    ) {
      return true;
    }
  }
  return false;
}

function reduceEnvVarDefaults(token) {
  // Reduce every ${VAR<operator><operand>} form to ${VAR} when the operand
  // is not empty, so a default, replacement or pattern operand cannot leak
  // a secret into cdx:mcp:args. Plain ${VAR} and an empty operand form such
  // as ${VAR:-} are kept as written, and nested expansions inside an operand
  // are dropped with it.
  let result = "";
  let index = 0;
  while (index < token.length) {
    const start = token.indexOf("${", index);
    if (start === -1) {
      result += token.slice(index);
      break;
    }
    result += token.slice(index, start);
    let cursor = start + 2;
    if (!/[A-Za-z_]/u.test(token[cursor] || "")) {
      result += "${";
      index = start + 2;
      continue;
    }
    while (cursor < token.length && /[A-Za-z0-9_]/u.test(token[cursor])) {
      cursor += 1;
    }
    const name = token.slice(start + 2, cursor);
    let depth = 1;
    let end = cursor;
    while (end < token.length && depth > 0) {
      if (token.startsWith("${", end)) {
        depth += 1;
        end += 2;
      } else if (token[end] === "}") {
        depth -= 1;
        if (depth === 0) {
          break;
        }
        end += 1;
      } else {
        end += 1;
      }
    }
    if (depth !== 0) {
      result += token.slice(start);
      break;
    }
    const rest = token.slice(cursor, end);
    let operatorEnd = rest.startsWith(":") ? 1 : 0;
    while (
      operatorEnd < rest.length &&
      ENV_OPERATOR_CHARS.has(rest[operatorEnd])
    ) {
      operatorEnd += 1;
    }
    const operand = rest.slice(operatorEnd);
    result += operand ? `\${${name}}` : token.slice(start, end + 1);
    index = end + 1;
  }
  return result;
}

function stripOuterQuotes(token) {
  if (token.length >= 2) {
    const first = token[0];
    const last = token[token.length - 1];
    if ((first === '"' || first === "'") && last === first) {
      return token.slice(1, -1);
    }
  }
  return token;
}

function splitShellCommandTokens(command) {
  const tokens = [];
  let current = "";
  let hasCurrent = false;
  let quote = "";
  for (let index = 0; index < command.length; index += 1) {
    const character = command[index];
    if (quote) {
      if (
        quote === '"' &&
        character === "\\" &&
        (command[index + 1] === '"' || command[index + 1] === "\\")
      ) {
        current += command[index + 1];
        index += 1;
      } else if (character === quote) {
        quote = "";
      } else {
        current += character;
      }
      hasCurrent = true;
      continue;
    }
    if (character === '"' || character === "'") {
      quote = character;
      hasCurrent = true;
    } else if (/\s/u.test(character)) {
      if (hasCurrent) {
        tokens.push(current);
        current = "";
        hasCurrent = false;
      }
    } else {
      current += character;
      hasCurrent = true;
    }
  }
  if (hasCurrent) {
    tokens.push(current);
  }
  return tokens;
}

function wrapperBaseName(token) {
  const base = (token || "")
    .replaceAll("\\", "/")
    .split("/")
    .pop()
    .toLowerCase()
    .replace(/\.(?:exe|cmd|bat)$/u, "");
  return base;
}
// Wrapper flags that take the following token as their value.
const SUDO_VALUE_FLAGS = new Set([
  "-C",
  "-D",
  "-R",
  "-T",
  "-g",
  "-h",
  "-p",
  "-t",
  "-u",
  "--chdir",
  "--close-from",
  "--group",
  "--host",
  "--prompt",
  "--role",
  "--timeout",
  "--type",
  "--user",
]);

function skipWrapperFlags(tokens, index, valueFlags) {
  while (index < tokens.length && tokens[index].startsWith("-")) {
    const flag = tokens[index];
    index += 1;
    if (flag === "--") {
      break;
    }
    if (valueFlags.has(flag) && !flag.includes("=") && index < tokens.length) {
      index += 1;
    }
  }
  return index;
}

function executableIndexInTokens(tokens) {
  let index = 0;
  while (index < tokens.length) {
    const token = tokens[index];
    if (SHELL_ASSIGNMENT_PATTERN.test(token)) {
      index += 1;
      continue;
    }
    const base = wrapperBaseName(token);
    if (base === "env") {
      index = skipWrapperFlags(tokens, index + 1, new Set(["-u", "--unset"]));
      continue;
    }
    if (base === "sudo") {
      index = skipWrapperFlags(tokens, index + 1, SUDO_VALUE_FLAGS);
      continue;
    }
    if (base === "command") {
      index = skipWrapperFlags(tokens, index + 1, new Set());
      continue;
    }
    if (base === "nohup" || base === "setsid") {
      index = skipWrapperFlags(tokens, index + 1, new Set());
      continue;
    }
    if (base === "stdbuf") {
      index = skipWrapperFlags(
        tokens,
        index + 1,
        new Set(["-e", "-i", "-o", "--error", "--input", "--output"]),
      );
      continue;
    }
    if (base === "nice") {
      index = skipWrapperFlags(
        tokens,
        index + 1,
        new Set(["-n", "--adjustment"]),
      );
      continue;
    }
    if (base === "timeout") {
      let next = skipWrapperFlags(
        tokens,
        index + 1,
        new Set(["-k", "-s", "--kill-after", "--signal"]),
      );
      // The first non-flag token after timeout's own flags is DURATION.
      const sawSeparator = next > index + 1 && tokens[next - 1] === "--";
      if (
        !sawSeparator &&
        next < tokens.length &&
        !tokens[next].startsWith("-")
      ) {
        next += 1;
      }
      index = next;
      continue;
    }
    if (base === "doas") {
      index = skipWrapperFlags(tokens, index + 1, new Set(["-C", "-u"]));
      continue;
    }
    if (base === "su" || base === "runuser" || base === "pkexec") {
      // Only the plain form with the executable right after the wrapper
      // is unwrapped. A -c argument is a shell string, not a token
      // sequence, so flag forms and -c forms stay wrapped.
      const nextToken = tokens[index + 1] || "";
      if (
        nextToken &&
        !nextToken.startsWith("-") &&
        tokens[index + 2] !== "-c"
      ) {
        index += 1;
        continue;
      }
      break;
    }
    break;
  }
  return index;
}

function rawMcpArgTokens(serverConfig, normalized) {
  if (Array.isArray(serverConfig?.command)) {
    return (normalized.args || []).map((arg) => scalarText(arg));
  }
  // A string command and an args array can both carry tokens. The tokens
  // after the executable in the string come first, in document order, and
  // the args array follows them, for both cdx:mcp:args and container flags.
  const commandTokens = splitShellCommandTokens(normalized.command || "");
  const executableIndex = executableIndexInTokens(commandTokens);
  const fromCommand =
    commandTokens.length > executableIndex
      ? commandTokens.slice(executableIndex + 1)
      : [];
  const fromArgs = (
    Array.isArray(serverConfig?.args)
      ? serverConfig.args
      : normalized.args || []
  ).map((arg) => scalarText(arg));
  return [...fromCommand, ...fromArgs];
}

function launcherBasename(serverConfig, normalized) {
  let executable = "";
  if (Array.isArray(serverConfig?.command)) {
    const tokens = serverConfig.command.map((part) => scalarText(part));
    executable = tokens[executableIndexInTokens(tokens)] || tokens[0] || "";
  } else {
    const tokens = splitShellCommandTokens(normalized.command || "");
    executable = tokens[executableIndexInTokens(tokens)] || "";
    if (!executable) {
      // A wrapper only command string such as "sudo" leaves the real
      // executable as the first args token, as in command "sudo" with args
      // ["docker", "run", ...].
      executable =
        (normalized.args || []).map((arg) => scalarText(arg)).find(Boolean) ||
        normalized.command ||
        "";
    }
  }
  return wrapperBaseName(executable);
}

function isCredentialAssignmentName(name) {
  const bare = name.replace(/^--?/u, "");
  if (!bare || SECRET_FIELD_NAME_PATTERN.test(bare)) {
    return true;
  }
  if (isCredentialKeyName(bare)) {
    return true;
  }
  const words = bare
    .replace(/([a-z0-9])([A-Z])/gu, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/u)
    .filter(Boolean)
    .map((word) => word.replace(/\d+$/u, ""));
  const joined = words.join("");
  const credentialWords = new Set([
    "apikey",
    "auth",
    "authorization",
    "bearer",
    "cookie",
    "credential",
    "credentials",
    "hmac",
    "pass",
    "passphrase",
    "passwd",
    "password",
    "pat",
    "psw",
    "pw",
    "pwd",
    "secret",
    "token",
  ]);
  return (
    words.some((word) => credentialWords.has(word)) ||
    joined.includes("apikey") ||
    joined.includes("accesskey") ||
    joined.includes("password") ||
    joined.includes("secret") ||
    joined.includes("token")
  );
}

function isHeaderFlagToken(token) {
  return Boolean(
    token &&
      (token === "-H" ||
        token === "--header" ||
        token.toLowerCase().startsWith("--header=")),
  );
}

function isCredentialHeaderName(name, priorToken) {
  const lower = name.toLowerCase();
  if (
    CREDENTIAL_HEADER_NAMES_MCP.has(lower) ||
    CREDENTIAL_HEADER_NAMES_MCP.has(lower.replaceAll("_", "-"))
  ) {
    return true;
  }
  if (SECRET_FIELD_NAME_PATTERN.test(lower) || isCredentialKeyName(lower)) {
    return true;
  }
  return (
    isHeaderFlagToken(priorToken) &&
    (lower.includes("key") ||
      lower.includes("token") ||
      lower.includes("auth") ||
      lower.includes("cookie") ||
      lower.includes("secret"))
  );
}

function redactHeaderToken(token, priorToken) {
  const match = token.match(/^([A-Za-z0-9_-]+)(\s*:\s*)([\s\S]*)$/u);
  if (!match) {
    return token;
  }
  const [, name, , rest] = match;
  if (!isCredentialHeaderName(name, priorToken)) {
    return token;
  }
  const trimmedRest = rest.trim();
  if (!trimmedRest) {
    return token;
  }
  if (isPureEnvReference(trimmedRest)) {
    return token;
  }
  const schemeMatch = trimmedRest.match(/^(?:Bearer|Basic)\s+([\s\S]+)$/iu);
  if (schemeMatch && isPureEnvReference(schemeMatch[1].trim())) {
    return token;
  }
  return `${name}: [redacted]`;
}

function redactArgToken(token, priorToken, launcher = "") {
  if (!token) {
    return "";
  }
  if (hasHiddenCharacter(token)) {
    return "[redacted]";
  }
  const reduced = stripOuterQuotes(reduceEnvVarDefaults(token));
  if (!reduced) {
    return "";
  }
  const headerRedacted = redactHeaderToken(reduced, priorToken);
  if (headerRedacted !== reduced) {
    return headerRedacted;
  }
  const equalsIndex = reduced.indexOf("=");
  if (equalsIndex > 0) {
    const prefix = reduced.slice(0, equalsIndex);
    const value = reduced.slice(equalsIndex + 1);
    if (value && !isPureEnvReference(value)) {
      const isFlag = prefix.startsWith("-");
      const nameCandidate = isFlag ? prefix.replace(/^--?/u, "") : prefix;
      if (isCredentialAssignmentName(nameCandidate)) {
        return `${prefix}=[redacted]`;
      }
      // A spaced or =-joined -p is a password for non-container launchers.
      // For docker, podman and nerdctl -p publishes a port, so it is kept.
      if (isFlag && prefix === "-p" && !CONTAINER_LAUNCHERS.has(launcher)) {
        return `${prefix}=[redacted]`;
      }
      const lowerName = nameCandidate.toLowerCase();
      if (isFlag && (lowerName === "header" || lowerName === "h")) {
        const redactedValue = redactHeaderToken(value, "--header");
        if (redactedValue !== value) {
          return `${prefix}=${redactedValue}`;
        }
      }
      if (isFlag && (lowerName === "env" || lowerName === "e")) {
        const innerEquals = value.indexOf("=");
        if (innerEquals > 0) {
          const innerName = value.slice(0, innerEquals);
          const innerValue = value.slice(innerEquals + 1);
          if (
            /^[A-Za-z_][A-Za-z0-9_]*$/u.test(innerName) &&
            innerValue &&
            !isPureEnvReference(innerValue) &&
            isCredentialAssignmentName(innerName)
          ) {
            return `${prefix}=${innerName}=[redacted]`;
          }
        }
      }
      if (value.includes("://")) {
        return `${prefix}=${sanitizeBomEndpointUrl(value)}`;
      }
      if (hasInlineCredential(value)) {
        return `${prefix}=[redacted]`;
      }
    } else if (isPureEnvReference(value)) {
      return reduced;
    }
  }
  // An attached -pvalue, or a flag cluster ending in p as in -upvalue, is
  // the MySQL password form for non-container launchers. For docker,
  // podman and nerdctl the same shape publishes a port, so it is kept.
  if (
    !CONTAINER_LAUNCHERS.has(launcher) &&
    equalsIndex === -1 &&
    reduced.startsWith("-") &&
    !reduced.startsWith("--")
  ) {
    const cluster = reduced.slice(1);
    const pIndex = cluster.indexOf("p");
    if (pIndex !== -1 && pIndex < cluster.length - 1) {
      const attachedValue = cluster.slice(pIndex + 1);
      // A lowercase word-like cluster such as -api-key is a named flag,
      // not an attached value; the spaced-flag rules handle its value.
      if (
        !/^[a-z]+(?:-[a-z]+)*$/u.test(cluster) &&
        /^[A-Za-z]*$/u.test(cluster.slice(0, pIndex)) &&
        attachedValue &&
        !attachedValue.startsWith("-") &&
        !isPureEnvReference(attachedValue)
      ) {
        return `-${cluster.slice(0, pIndex + 1)}[redacted]`;
      }
    }
  }
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//u.test(reduced)) {
    return sanitizeBomEndpointUrl(reduced);
  }
  if (
    priorToken?.startsWith("-") &&
    !reduced.startsWith("-") &&
    (SECRET_FIELD_NAME_PATTERN.test(priorToken) ||
      (priorToken === "-p" && !CONTAINER_LAUNCHERS.has(launcher))) &&
    !isPureEnvReference(reduced)
  ) {
    return "[redacted]";
  }
  if (
    priorToken &&
    /^(?:Bearer|Basic)$/iu.test(priorToken.trim()) &&
    !reduced.startsWith("-") &&
    !isPureEnvReference(reduced)
  ) {
    return "[redacted]";
  }
  if (priorToken && VALUE_FLAG_PATTERN.test(priorToken)) {
    const priorName = priorToken.replace(/^--?/u, "").toLowerCase();
    if (
      (priorName === "u" || priorName === "user") &&
      reduced.includes(":") &&
      !reduced.startsWith("-") &&
      !isPureEnvReference(reduced)
    ) {
      return "[redacted]";
    }
  }
  if (hasInlineCredential(reduced) || hasKeyLikeRun(reduced)) {
    return "[redacted]";
  }
  if (
    reduced.length > MAX_MCP_PLAIN_ARG_LENGTH &&
    !reduced.includes("://") &&
    !PACKAGE_REF_ARG_PATTERN.test(reduced)
  ) {
    return "[redacted]";
  }
  return reduced;
}

function deriveMcpArgs(rawTokens, launcher = "") {
  const tokens = (rawTokens || []).filter((token) => token !== "");
  const output = [];
  let joinedLength = 0;
  let truncated = false;
  for (let index = 0; index < tokens.length; index += 1) {
    const redacted = redactArgToken(
      tokens[index],
      tokens[index - 1] || "",
      launcher,
    );
    if (!redacted) {
      continue;
    }
    const candidateLength = output.length
      ? joinedLength + 1 + redacted.length
      : redacted.length;
    if (
      output.length >= MAX_MCP_ARGS_TOKENS ||
      candidateLength > MAX_MCP_ARGS_CHARS
    ) {
      truncated = true;
      break;
    }
    output.push(redacted);
    joinedLength = candidateLength;
  }
  return {
    truncated,
    value: output.length ? output.join(" ") : undefined,
  };
}

function volumeSourceFromValue(value, isMount) {
  const trimmed = stripOuterQuotes(value.trim());
  if (isMount) {
    const segments = trimmed.split(",");
    let sawKeyValue = false;
    for (const segment of segments) {
      const equals = segment.indexOf("=");
      if (equals > 0) {
        sawKeyValue = true;
        const key = segment.slice(0, equals).trim().toLowerCase();
        if (key === "source" || key === "src") {
          return segment.slice(equals + 1).trim();
        }
      }
    }
    if (sawKeyValue) {
      return "";
    }
  }
  return trimmed.split(":")[0];
}

function isSocketVolumeSource(source) {
  const normalized = source.replaceAll("\\", "/");
  return (
    normalized === "/var/run/docker.sock" ||
    normalized === "/run/docker.sock" ||
    normalized === "/run/podman/podman.sock" ||
    normalized.endsWith("/podman.sock")
  );
}

function isHostRootVolumeSource(source) {
  const normalized = source.replaceAll("\\", "/");
  const trimmed =
    normalized.length > 1 && normalized.endsWith("/")
      ? normalized.slice(0, -1)
      : normalized;
  return (
    trimmed === "/" ||
    trimmed === "~" ||
    trimmed === "$HOME" ||
    trimmed === "$" + "{HOME}"
  );
}

function classifyCapabilityValue(value, flags) {
  const upper = value.trim().toUpperCase();
  if (!/^[A-Z0-9_]+$/u.test(upper) || upper.length > 64) {
    return;
  }
  if (upper === "SYS_ADMIN") {
    flags.add("cap-add-sys-admin");
  } else if (upper === "ALL") {
    flags.add("cap-add-all");
  } else {
    flags.add("cap-add");
  }
}

const PLAIN_ENV_REFERENCE_PATTERN =
  /^(?:\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%)$/u;
// Long docker, podman and nerdctl run flags that take the next token as a
// value. Their values are skipped when the image token is located, so a
// value such as the host in --network host is not mistaken for the image.
// An unlisted long flag without = is treated the same way unless it is a
// known boolean, so a value flag missing here still cannot hide the image.
const CONTAINER_VALUE_FLAGS = new Set([
  "--add-host",
  "--annotation",
  "--authfile",
  "--cap-add",
  "--cap-drop",
  "--cgroupns",
  "--cidfile",
  "--cpus",
  "--cpu-period",
  "--cpu-quota",
  "--cpu-shares",
  "--cpuset-cpus",
  "--cpuset-mems",
  "--device",
  "--device-cgroup-rule",
  "--detach-keys",
  "--dns",
  "--dns-opt",
  "--dns-search",
  "--driver",
  "--entrypoint",
  "--env",
  "--env-file",
  "--expose",
  "--gpus",
  "--group-add",
  "--health-cmd",
  "--health-interval",
  "--health-retries",
  "--health-start-period",
  "--health-timeout",
  "--hostname",
  "--ipc",
  "--isolation",
  "--label",
  "--label-file",
  "--log-driver",
  "--log-opt",
  "--memory",
  "--memory-reservation",
  "--memory-swap",
  "--mount",
  "--name",
  "--net",
  "--network",
  "--opt",
  "--pid",
  "--pids-limit",
  "--platform",
  "--publish",
  "--pull",
  "--runtime",
  "--runtime-flag",
  "--secret",
  "--security-opt",
  "--ssh",
  "--stop-signal",
  "--stop-timeout",
  "--storage-opt",
  "--sysctl",
  "--systemd",
  "--tmpfs",
  "--ulimit",
  "--user",
  "--volume",
  "--workdir",
]);
// Long run flags that never take the next token as a value. Short boolean
// flags and clusters such as -it or -d are handled by the short-flag scan.
const CONTAINER_BOOLEAN_FLAGS = new Set([
  "--detach",
  "--help",
  "--init",
  "--interactive",
  "--no-healthcheck",
  "--oom-kill-disable",
  "--privileged",
  "--read-only",
  "--replace",
  "--rm",
  "--sig-proxy",
  "--stdin",
  "--tty",
]);
// Short run flags that take a value, as a separate token or attached.
const CONTAINER_SHORT_VALUE_FLAGS = new Set([
  "c",
  "e",
  "h",
  "l",
  "m",
  "o",
  "p",
  "u",
  "v",
  "w",
]);

function serverEnvStringMap(serverConfig) {
  const values = new Map();
  for (const source of [serverConfig?.environment, serverConfig?.env]) {
    if (source && typeof source === "object" && !Array.isArray(source)) {
      for (const [name, value] of Object.entries(source)) {
        if (typeof value === "string") {
          values.set(name, value);
        }
      }
    }
  }
  return values;
}

// A ${VAR:-operand}, ${VAR-operand} or ${VAR:=operand} expansion resolves
// to its operand when the variable has no configured value, mirroring what
// the shell substitutes at runtime. The :+ form is left unresolved because
// its operand only appears when the variable is set. Operands holding a
// nested expansion are not reduced here.
const ENV_DEFAULT_OPERAND_PATTERN =
  /\$\{([A-Za-z_][A-Za-z0-9_]*)(:-|:=|-)([^${}]*)\}/gu;

function resolvePlainEnvToken(value, envValues) {
  const trimmed = String(value || "").trim();
  const match = PLAIN_ENV_REFERENCE_PATTERN.exec(trimmed);
  if (match) {
    const name = match[1] || match[2] || match[3];
    return envValues.get(name) ?? trimmed;
  }
  return trimmed.replace(
    ENV_DEFAULT_OPERAND_PATTERN,
    (_whole, name, operator, operand) => {
      const envValue = envValues.get(name);
      if (envValue !== undefined && (operator === "-" || envValue !== "")) {
        return envValue;
      }
      return operand;
    },
  );
}

function shortFlagTakesNextToken(token) {
  if (!token.startsWith("-") || token.startsWith("--")) {
    return false;
  }
  const cluster = token.slice(1);
  for (let position = 0; position < cluster.length; position += 1) {
    if (CONTAINER_SHORT_VALUE_FLAGS.has(cluster[position])) {
      return position === cluster.length - 1;
    }
  }
  return false;
}

function containerFlagTakesNextToken(token, lower) {
  if (token.includes("=")) {
    return false;
  }
  if (lower.startsWith("--")) {
    // An unknown long flag is presumed to carry its value in the next
    // token, so it cannot swallow the image position while scanning.
    return (
      CONTAINER_VALUE_FLAGS.has(lower) || !CONTAINER_BOOLEAN_FLAGS.has(lower)
    );
  }
  return shortFlagTakesNextToken(token);
}

function shortVolumeValue(token, nextToken) {
  if (!token.startsWith("-") || token.startsWith("--")) {
    return undefined;
  }
  const cluster = token.slice(1);
  const vIndex = cluster.indexOf("v");
  if (vIndex === -1) {
    return undefined;
  }
  // Only boolean flags may precede -v in a combined cluster, as in -iv.
  // Other letters before v take v as their own attached value.
  if (!/^[itd]*$/u.test(cluster.slice(0, vIndex))) {
    return undefined;
  }
  const rest = cluster.slice(vIndex + 1).replace(/^=/u, "");
  return rest || nextToken || "";
}

function deriveContainerFlags(serverConfig, normalized, rawTokens) {
  const flags = new Set();
  if (!CONTAINER_LAUNCHERS.has(launcherBasename(serverConfig, normalized))) {
    return [];
  }
  const tokens = (rawTokens || []).filter((token) => token !== "");
  const subcommandIndex = tokens.findIndex(
    (token) => token === "run" || token === "create",
  );
  if (subcommandIndex === -1) {
    return [];
  }
  const envValues = serverEnvStringMap(serverConfig);
  // Only tokens before the image are run flags. The first non-flag token
  // that is not a known flag value is the image, and every token after it
  // is the container argv, so scanning stops there.
  for (let index = subcommandIndex + 1; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token === "--" || !token.startsWith("-") || token === "-") {
      break;
    }
    const lower = token.toLowerCase();
    const nextToken = resolvePlainEnvToken(tokens[index + 1] || "", envValues);
    const attachedValue = () =>
      resolvePlainEnvToken(
        token.slice(token.indexOf("=") + 1),
        envValues,
      ).toLowerCase();
    if (lower === "--privileged") {
      flags.add("privileged");
    } else if (lower.startsWith("--privileged=")) {
      const value = attachedValue();
      if (
        value !== "false" &&
        value !== "0" &&
        value !== "no" &&
        value !== ""
      ) {
        flags.add("privileged");
      }
    }
    if (lower === "--network" || lower === "--net") {
      if (nextToken.toLowerCase() === "host") {
        flags.add("network-host");
      }
    } else if (lower.startsWith("--network=") || lower.startsWith("--net=")) {
      if (attachedValue() === "host") {
        flags.add("network-host");
      }
    }
    if (lower === "--pid") {
      if (nextToken.toLowerCase() === "host") {
        flags.add("pid-host");
      }
    } else if (lower.startsWith("--pid=")) {
      if (attachedValue() === "host") {
        flags.add("pid-host");
      }
    }
    if (lower === "--ipc") {
      if (nextToken.toLowerCase() === "host") {
        flags.add("ipc-host");
      }
    } else if (lower.startsWith("--ipc=")) {
      if (attachedValue() === "host") {
        flags.add("ipc-host");
      }
    }
    if (lower === "--cap-add") {
      if (nextToken) {
        classifyCapabilityValue(nextToken, flags);
      }
    } else if (lower.startsWith("--cap-add=")) {
      for (const value of token.slice(token.indexOf("=") + 1).split(",")) {
        classifyCapabilityValue(resolvePlainEnvToken(value, envValues), flags);
      }
    }
    if (
      lower === "--device" ||
      lower.startsWith("--device=") ||
      lower.startsWith("--device-")
    ) {
      flags.add("device");
    }
    if (lower === "--security-opt") {
      if (nextToken.toLowerCase().includes("unconfined")) {
        flags.add("security-opt-unconfined");
      }
    } else if (lower.startsWith("--security-opt=")) {
      if (attachedValue().includes("unconfined")) {
        flags.add("security-opt-unconfined");
      }
    }
    let volumeValue;
    let isMount = false;
    if (token === "--volume" || token === "--mount") {
      volumeValue = nextToken;
      isMount = token === "--mount";
    } else if (lower.startsWith("--volume=")) {
      volumeValue = resolvePlainEnvToken(
        token.slice(token.indexOf("=") + 1),
        envValues,
      );
    } else if (lower.startsWith("--mount=")) {
      volumeValue = resolvePlainEnvToken(
        token.slice(token.indexOf("=") + 1),
        envValues,
      );
      isMount = true;
    } else {
      volumeValue = shortVolumeValue(token, nextToken);
    }
    if (volumeValue) {
      const source = volumeSourceFromValue(volumeValue, isMount);
      if (source && isSocketVolumeSource(source)) {
        flags.add("volume-socket");
      } else if (source && isHostRootVolumeSource(source)) {
        flags.add("volume-host-root");
      }
    }
    if (containerFlagTakesNextToken(token, lower)) {
      index += 1;
    }
  }
  return Array.from(flags).sort();
}

function authPostureForConfig(serverConfig, endpoints, authHints) {
  const posture = new Set();
  if (authHints.has("oauth")) {
    posture.add("oauth");
  }
  if (authHints.has("bearer")) {
    posture.add("bearer");
  }
  if (
    serverConfig?.resourceServerUrl ||
    serverConfig?.protectedResourceMetadata
  ) {
    posture.add("protected-resource-metadata");
  }
  if (!posture.size && endpoints.length) {
    posture.add("none");
  }
  return Array.from(posture).sort();
}

function dynamicClientRegistrationConfig(serverConfig) {
  return Boolean(
    serverConfig?.dynamicClientRegistration ||
      serverConfig?.supportsDCR ||
      serverConfig?.registration_endpoint ||
      serverConfig?.auth?.registration_endpoint ||
      serverConfig?.oauth?.registration_endpoint,
  );
}

function staticClientIdPresent(serverConfig) {
  const clientId =
    serverConfig?.client_id ||
    serverConfig?.clientId ||
    serverConfig?.oauth?.client_id ||
    serverConfig?.oauth?.clientId;
  return (
    typeof clientId === "string" && clientId.length && !isEnvReference(clientId)
  );
}

function tokenPassthroughRisk(serverConfig) {
  const serialized = JSON.stringify(serverConfig || {});
  if (
    /forward(?:ing)?(?:authorization|auth|access)?token/iu.test(serialized) ||
    /tokenPassthrough|passthroughToken/iu.test(serialized)
  ) {
    return "high";
  }
  return "none";
}

function trustProfile(officialSdk, exposureType, authPosture) {
  const hasAuth = authPosture.some((value) => value !== "none");
  if (officialSdk && exposureType === "local-only" && hasAuth) {
    return "official-sdk+auth+localhost-only";
  }
  if (officialSdk && exposureType !== "local-only" && hasAuth) {
    return "official-sdk+networked+auth";
  }
  if (!officialSdk && exposureType !== "local-only") {
    return hasAuth
      ? "non-official-sdk+networked"
      : "non-official-sdk+unauthenticated-networked";
  }
  return officialSdk ? "official-sdk+unknown" : "review-needed";
}

/**
 * Extract an explicit MCP protocol version literal from a server config.
 *
 * @param {Object} serverConfig Parsed server configuration
 * @returns {string|undefined} protocol version such as `2026-07-28`
 */
function protocolVersionForConfig(serverConfig) {
  const candidate =
    serverConfig?.protocolVersion ||
    serverConfig?.protocol_version ||
    serverConfig?.["MCP-Protocol-Version"] ||
    serverConfig?.mcpProtocolVersion;
  if (typeof candidate === "string" && /^\d{4}-\d{2}-\d{2}$/u.test(candidate)) {
    return candidate;
  }
  return undefined;
}

/**
 * Detect MCP features deprecated by the 2026-07-28 specification that a config
 * still references.
 *
 * Detection is structural rather than free-text: the transport type, an
 * explicit dynamic client registration endpoint, and declared capability
 * objects are reliable signals, whereas substring scans over a stringified
 * config fire on server names and unrelated blocks. Wire-level method names
 * (`roots/list`, `sampling/createMessage`) are exchanged at runtime and never
 * appear in a client config stanza, so they are intentionally not matched
 * here; source analysis is the right place for those.
 *
 * @param {Object} serverConfig Parsed server configuration
 * @param {string} transport Resolved transport
 * @returns {string[]} sorted list of deprecated feature labels
 */
function deprecatedFeaturesForConfig(serverConfig, transport) {
  const found = new Set();
  // Legacy HTTP+SSE transport.
  if (transport === "sse") {
    found.add("sse-transport");
  }
  // Dynamic client registration, detected from an explicit endpoint or flag.
  if (
    serverConfig?.registration_endpoint ||
    serverConfig?.auth?.registration_endpoint ||
    serverConfig?.oauth?.registration_endpoint ||
    serverConfig?.dynamicClientRegistration === true ||
    serverConfig?.supportsDCR === true
  ) {
    found.add("dynamic-client-registration");
  }
  // Capability objects the client explicitly declares. A capabilities block is
  // the structured place these appear; a bare declaration of them is the
  // deprecated shape under 2026-07-28.
  const capabilities = serverConfig?.capabilities;
  if (capabilities && typeof capabilities === "object") {
    for (const feature of ["sampling", "logging", "roots"]) {
      if (capabilities[feature] && typeof capabilities[feature] === "object") {
        found.add(feature);
      }
    }
  }
  return Array.from(found).sort();
}

/**
 * Detect Client ID Metadata Document (CIMD) usage in a server config.
 *
 * @param {Object} serverConfig Parsed server configuration
 * @returns {boolean} true when CIMD is configured
 */
function usesClientIdMetadataDocument(serverConfig) {
  return Boolean(
    serverConfig?.clientIdMetadataDocument ||
      serverConfig?.client_id_metadata_document ||
      serverConfig?.clientIdMetadataDocumentEnabled ||
      serverConfig?.client_id_metadata_document_enabled ||
      serverConfig?.oauth?.clientIdMetadataDocument,
  );
}

/**
 * Detect whether a config binds tokens to a specific resource audience, per the
 * hardened MCP 2026-07-28 authorization model.
 *
 * @param {Object} serverConfig Parsed server configuration
 * @returns {boolean} true when audience-bound resource metadata is present
 */
function usesAudienceBoundTokens(serverConfig) {
  const resourceMetadata =
    serverConfig?.resourceMetadata || serverConfig?.oauth?.resourceMetadata;
  if (resourceMetadata && typeof resourceMetadata === "object") {
    return Boolean(
      resourceMetadata.resource &&
        (Array.isArray(resourceMetadata.authorization_servers) ||
          resourceMetadata.authorizationServers),
    );
  }
  return false;
}

function createServiceFromConfig(
  filePath,
  format,
  configKey,
  serverName,
  serverConfig,
) {
  const normalized = normalizeCommandAndArgs(serverConfig);
  const command = normalized.command;
  const args = normalized.args;
  const endpoints = extractEndpoints(serverConfig);
  const sanitizedEndpoints = endpoints.map((endpoint) =>
    sanitizeBomEndpointUrl(endpoint),
  );
  const transport = inferTransport(serverConfig, endpoints);
  const authHints = authHintsFromValue(serverConfig);
  const authPosture = authPostureForConfig(serverConfig, endpoints, authHints);
  const packageRefs = extractPackageRefs(command, args);
  const classifications = packageRefs.map((ref) => classifyMcpReference(ref));
  const explicitMcpConfig =
    format === "mcpb-manifest" ||
    packageRefs.length > 0 ||
    transport !== "stdio" ||
    Boolean(serverConfig?.mcp || serverConfig?.mcpServer);
  if (!explicitMcpConfig) {
    return undefined;
  }
  const providerNames = providerNamesForText(
    JSON.stringify({
      args,
      command,
      endpoints: sanitizedEndpoints,
      env: serverConfig?.env || serverConfig?.environment || {},
    }),
  );
  const credentialSignals = detectConfigCredentialSignals(serverConfig);
  const publicNetwork = endpoints.some((endpoint) => {
    try {
      return !isLocalHost(new URL(endpoint).hostname);
    } catch {
      return false;
    }
  });
  const hasTunnelReference = endpoints.some((endpoint) => {
    try {
      return LOCAL_TUNNEL_HOST_PATTERNS.some((pattern) =>
        pattern.test(new URL(endpoint).hostname),
      );
    } catch {
      return false;
    }
  });
  const officialSdk = classifications.some((item) => item.isOfficial)
    ? true
    : classifications.length
      ? false
      : undefined;
  const exposureType = publicNetwork
    ? "networked-public"
    : transport === "stdio"
      ? "stdio-configured"
      : "local-only";
  const supportsDcr = dynamicClientRegistrationConfig(serverConfig);
  const confusedDeputyRisk =
    supportsDcr && staticClientIdPresent(serverConfig) ? "high" : "none";
  const passthroughRisk = tokenPassthroughRisk(serverConfig);
  const rawArgTokens = rawMcpArgTokens(serverConfig, normalized);
  const mcpArgs = deriveMcpArgs(
    rawArgTokens,
    launcherBasename(serverConfig, normalized),
  );
  const containerFlags = deriveContainerFlags(
    serverConfig,
    normalized,
    rawArgTokens,
  );
  const version = scalarText(serverConfig?.version) || "latest";
  const properties = [{ name: "internal:SrcFile", value: filePath }];
  addUniqueProperty(properties, "cdx:mcp:serviceType", "configured-server");
  addUniqueProperty(properties, "cdx:mcp:inventorySource", "config-file");
  addUniqueProperty(properties, "cdx:mcp:configFormat", format);
  addUniqueProperty(
    properties,
    "cdx:mcp:configKey",
    `${configKey}.${serverName}`,
  );
  addUniqueProperty(properties, "cdx:mcp:transport", transport);
  addUniqueProperty(properties, "cdx:mcp:exposureType", exposureType);
  addUniqueProperty(properties, "cdx:mcp:usageConfidence", "high");
  addUniqueProperty(properties, "cdx:mcp:command", command || "configured");
  addUniqueProperty(properties, "cdx:mcp:reviewNeeded", "true");
  if (typeof officialSdk === "boolean") {
    addUniqueProperty(
      properties,
      "cdx:mcp:officialSdk",
      officialSdk ? "true" : "false",
    );
  }
  if (packageRefs.length) {
    addUniqueProperty(properties, "cdx:mcp:packageRefs", packageRefs.join(","));
  }
  if (mcpArgs.value) {
    addUniqueProperty(properties, "cdx:mcp:args", mcpArgs.value);
  }
  if (mcpArgs.truncated) {
    addUniqueProperty(properties, "cdx:mcp:argsTruncated", "true");
  }
  if (containerFlags.length) {
    addUniqueProperty(
      properties,
      "cdx:mcp:containerFlags",
      containerFlags.join(","),
    );
  }
  if (providerNames.length) {
    addUniqueProperty(
      properties,
      "cdx:mcp:providerNames",
      providerNames.join(","),
    );
  }
  if (authPosture.length) {
    addUniqueProperty(properties, "cdx:mcp:authPosture", authPosture.join(","));
    addUniqueProperty(properties, "cdx:mcp:authMode", authPosture.join(","));
  }
  if (credentialSignals.inlineIndicators.length) {
    addUniqueProperty(properties, "cdx:mcp:credentialExposure", "true");
    addUniqueProperty(
      properties,
      "cdx:mcp:credentialIndicatorCount",
      String(credentialSignals.credentialIndicatorCount),
    );
  }
  if (credentialSignals.exposureFields.length) {
    addUniqueProperty(
      properties,
      "cdx:mcp:credentialExposureFieldCount",
      String(credentialSignals.exposureFieldCount),
    );
  }
  if (credentialSignals.credentialRefs.length) {
    addUniqueProperty(
      properties,
      "cdx:mcp:credentialReferenceCount",
      String(credentialSignals.credentialReferenceCount),
    );
  }
  if (supportsDcr) {
    addUniqueProperty(properties, "cdx:mcp:auth:supportsDCR", "true");
  }
  if (authHints.has("oauth")) {
    addUniqueProperty(properties, "cdx:mcp:auth:requiresOAuth", "true");
  }
  if (usesClientIdMetadataDocument(serverConfig)) {
    addUniqueProperty(properties, "cdx:mcp:auth:cimd", "true");
  }
  if (usesAudienceBoundTokens(serverConfig)) {
    addUniqueProperty(properties, "cdx:mcp:auth:audienceBound", "true");
  }
  const protocolVersion = protocolVersionForConfig(serverConfig);
  if (protocolVersion) {
    addUniqueProperty(properties, "cdx:mcp:protocolVersion", protocolVersion);
  }
  const deprecatedFeatures = deprecatedFeaturesForConfig(
    serverConfig,
    transport,
  );
  if (deprecatedFeatures.length) {
    addUniqueProperty(
      properties,
      "cdx:mcp:deprecatedFeatures",
      deprecatedFeatures.join(","),
    );
  }
  if (
    serverConfig?.protectedResourceMetadata ||
    serverConfig?.resourceServerUrl ||
    serverConfig?.oauth?.resourceServerUrl
  ) {
    addUniqueProperty(
      properties,
      "cdx:mcp:auth:protectedResourceMetadata",
      "true",
    );
  }
  addUniqueProperty(
    properties,
    "cdx:mcp:security:confusedDeputyRisk",
    confusedDeputyRisk,
  );
  addUniqueProperty(
    properties,
    "cdx:mcp:security:tokenPassthroughRisk",
    passthroughRisk,
  );
  if (hasTunnelReference) {
    addUniqueProperty(properties, "cdx:mcp:hasTunnelReference", "true");
  }
  addUniqueProperty(
    properties,
    "cdx:mcp:trustProfile",
    trustProfile(officialSdk, exposureType, authPosture),
  );
  const serviceName =
    scalarText(serverConfig?.name) || serverName || basename(filePath);
  const authenticated =
    transport === "stdio"
      ? authPosture.some((value) => value !== "none")
        ? true
        : undefined
      : authPosture.some((value) => value !== "none");
  return {
    "bom-ref": `urn:service:mcp:${sanitizeMcpRefToken(serviceName)}:${sanitizeMcpRefToken(version)}`,
    authenticated,
    endpoints: sanitizedEndpoints,
    group: "mcp",
    name: serviceName,
    properties,
    version,
  };
}

const CODEX_SANDBOX_MODES = new Set([
  "read-only",
  "workspace-write",
  "danger-full-access",
]);
// Built-in Codex permission profile names and the legacy sandbox value each
// name stands for. A built-in profile name alone does not prove an approval
// policy, so no permission bypass fact is derived from it. A custom profile
// name is resolved only through its [permissions.<name>] table, and only an
// allowlisted sandbox_mode or approval fact is copied from that table. The
// profile name itself is never copied.
const CODEX_PROFILE_SANDBOX_MODES = new Map([
  [":read-only", "read-only"],
  ["read-only", "read-only"],
  [":workspace", "workspace-write"],
  ["workspace", "workspace-write"],
  [":danger-full-access", "danger-full-access"],
  ["danger-full-access", "danger-full-access"],
]);
const CODEX_GRANULAR_APPROVAL_KEYS = [
  "sandbox_approval",
  "rules",
  "mcp_elicitations",
  "request_permissions",
  "skill_approval",
];

function codexApprovalIsBypass(approvalPolicy) {
  return (
    approvalPolicy === "never" ||
    (approvalPolicy &&
      typeof approvalPolicy === "object" &&
      !Array.isArray(approvalPolicy) &&
      CODEX_GRANULAR_APPROVAL_KEYS.every(
        (key) => approvalPolicy[key] === false,
      ))
  );
}

function codexProfileTable(config, profileName) {
  const permissions = config?.permissions;
  if (
    !permissions ||
    typeof permissions !== "object" ||
    Array.isArray(permissions)
  ) {
    return undefined;
  }
  const tables = [permissions];
  if (
    permissions.profiles &&
    typeof permissions.profiles === "object" &&
    !Array.isArray(permissions.profiles)
  ) {
    tables.push(permissions.profiles);
  }
  const bareName = profileName.replace(/^:/u, "");
  const names = [profileName, bareName, `:${bareName}`];
  for (const table of tables) {
    for (const name of names) {
      const candidate = table[name];
      if (
        candidate &&
        typeof candidate === "object" &&
        !Array.isArray(candidate)
      ) {
        return candidate;
      }
    }
  }
  return undefined;
}

function codexAgentFacts(config) {
  // An explicit default_permissions profile takes precedence over the
  // legacy sandbox_mode and approval_policy pair, and the two do not
  // compose. When a profile resolves, through a built-in name or through
  // its [permissions.<name>] table, only the profile facts are used and
  // the legacy pair is ignored. An unresolved custom name (no table and
  // no built-in mapping) falls back to the legacy pair.
  const profileCandidates = [
    config?.default_permissions,
    config?.permissions && typeof config.permissions === "object"
      ? config.permissions.default_permissions
      : undefined,
  ];
  for (const candidate of profileCandidates) {
    if (typeof candidate !== "string" || !candidate.trim()) {
      continue;
    }
    const profileName = candidate.trim();
    const table = codexProfileTable(config, profileName);
    if (table) {
      const facts = {};
      if (
        typeof table.sandbox_mode === "string" &&
        CODEX_SANDBOX_MODES.has(table.sandbox_mode)
      ) {
        facts.sandboxMode = table.sandbox_mode;
      }
      if (codexApprovalIsBypass(table.approval_policy)) {
        facts.permissionBypass = "true";
      }
      return facts;
    }
    const mapped = CODEX_PROFILE_SANDBOX_MODES.get(profileName.toLowerCase());
    if (mapped) {
      return { sandboxMode: mapped };
    }
  }
  const facts = {};
  if (
    typeof config?.sandbox_mode === "string" &&
    CODEX_SANDBOX_MODES.has(config.sandbox_mode)
  ) {
    facts.sandboxMode = config.sandbox_mode;
  }
  if (codexApprovalIsBypass(config?.approval_policy)) {
    facts.permissionBypass = "true";
  }
  return facts;
}

function createConfigComponent(
  filePath,
  format,
  raw,
  services,
  sourcePath = filePath,
  agentFacts = {},
) {
  const hiddenUnicodeScan = scanTextForHiddenUnicode(raw, {
    syntax: syntaxForFile(filePath),
  });
  const properties = [
    { name: "internal:SrcFile", value: filePath },
    { name: "cdx:file:kind", value: "mcp-config" },
    { name: "cdx:mcp:inventorySource", value: "config-file" },
    { name: "cdx:mcp:configFormat", value: format },
    { name: "cdx:mcp:configuredServiceCount", value: String(services.length) },
  ];
  if (services.length) {
    addUniqueProperty(
      properties,
      "cdx:mcp:configuredServiceNames",
      services
        .map((service) => service.name)
        .sort()
        .join(","),
    );
    addUniqueProperty(
      properties,
      "cdx:mcp:configuredEndpoints",
      services
        .flatMap((service) => service.endpoints || [])
        .filter(Boolean)
        .sort()
        .join(","),
    );
  }
  if (hiddenUnicodeScan.hasHiddenUnicode) {
    addUniqueProperty(properties, "cdx:file:hasHiddenUnicode", "true");
    addUniqueProperty(
      properties,
      "cdx:file:hiddenUnicodeCodePoints",
      hiddenUnicodeScan.codePoints.join(","),
    );
    addUniqueProperty(
      properties,
      "cdx:file:hiddenUnicodeLineNumbers",
      hiddenUnicodeScan.lineNumbers.join(","),
    );
  }
  const credentialServices = services.filter((service) =>
    service.properties?.some(
      (property) =>
        property.name === "cdx:mcp:credentialExposure" &&
        property.value === "true",
    ),
  );
  if (credentialServices.length) {
    addUniqueProperty(properties, "cdx:mcp:credentialExposure", "true");
    addUniqueProperty(
      properties,
      "cdx:mcp:credentialExposedServiceCount",
      String(credentialServices.length),
    );
  }
  if (agentFacts.sandboxMode) {
    addUniqueProperty(
      properties,
      "cdx:agent:sandboxMode",
      agentFacts.sandboxMode,
    );
  }
  if (agentFacts.permissionBypass) {
    addUniqueProperty(
      properties,
      "cdx:agent:permissionBypass",
      agentFacts.permissionBypass,
    );
  }
  return {
    "bom-ref": `file:${sourcePath}`,
    name: basename(filePath),
    properties,
    type: "file",
  };
}

/**
 * Parser for MCP (Model Context Protocol) client configuration files.
 *
 * Matches common MCP config file names (`.mcp.json`, `mcp.json`,
 * `claude_desktop_config.json`, `opencode.json[c]`, and editor-specific
 * variants) and converts each configured server into a CycloneDX service plus
 * a file component carrying credential-exposure, hidden-unicode, and transport
 * properties. Only regular files inside `context.rootDir`, the scanned root,
 * are read; a symbolic link is never followed.
 *
 * @type {{id: string, patterns: string[], parse(files: string[], options?: Object, context?: {rootDir?: string}): {components: Object[], services: Object[]}}}
 */
export const mcpConfigParser = {
  id: "mcp-config",
  patterns: MCP_CONFIG_PATTERNS,
  parse(files, _options = {}, context = {}) {
    const components = [];
    const services = [];
    for (const filePath of [...new Set(files || [])]) {
      const raw = readRegularTextFile(
        filePath,
        MAX_MCP_CONFIG_BYTES,
        context?.rootDir,
      );
      if (raw === undefined) {
        continue;
      }
      let configJson;
      try {
        configJson = filePath.toLowerCase().endsWith(".toml")
          ? parseToml(raw)
          : parseJsonLike(raw);
      } catch {
        continue;
      }
      const format = configFormat(filePath);
      // Relative to the scan root, so no path of the scanning machine
      // reaches a bom-ref or a service. Component internal:SrcFile keeps the
      // path as read, because post-processing makes it relative.
      const sourcePath = context?.rootDir
        ? formulationSourcePath(filePath, context.rootDir)
        : filePath;
      const agentFacts = format === "codex" ? codexAgentFacts(configJson) : {};
      const hasAgentFacts = Boolean(
        agentFacts.sandboxMode || agentFacts.permissionBypass,
      );
      const fileServices = [];
      for (const { configKey, servers } of extractServerMaps(
        configJson,
        format,
      )) {
        for (const [serverName, serverConfig] of servers) {
          const service = createServiceFromConfig(
            sourcePath,
            format,
            configKey,
            serverName,
            serverConfig,
          );
          if (service) {
            fileServices.push(service);
          }
        }
      }
      if (!fileServices.length && !hasAgentFacts) {
        continue;
      }
      services.push(...fileServices);
      components.push(
        createConfigComponent(
          filePath,
          format,
          raw,
          fileServices,
          sourcePath,
          agentFacts,
        ),
      );
    }
    return { components, services };
  },
};
