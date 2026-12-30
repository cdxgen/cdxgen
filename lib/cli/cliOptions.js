/**
 * CLI argument → options conversion for cdxgen.
 *
 * Extracts the complex arg-to-options mapping from `bin/cdxgen.js` into
 * pure, testable functions with no side-effects (no process.exit, no
 * console output).
 *
 * Architecture note: This module is a helper and must NOT import from
 * `lib/cli/index.js` or `lib/stages/`. See AGENTS.md "Module layering
 * rules".
 *
 */

import { realpathSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";

import { isSecureMode, readEnvironmentVariable } from "../core/activity.js";
import {
  isContainerOrOsScan,
  PROJECT_TYPE_ALIASES,
  splitProjectTypes,
} from "../core/env.js";
import { safeExistsSync } from "../core/fs.js";
import {
  METADATA_PROPERTY_CONFIG_KEYS,
  parseMetadataProperties,
} from "../core/metadataProperties.js";
import { toCamel } from "../core/paths.js";
import { sanitizeBomUrl } from "../core/propertySanitizer.js";
import { isAiInventoryOnlyScan } from "../inventory/aiInventory.js";
import {
  DEFAULT_CDX_SPEC_VERSION,
  normalizeCycloneDxComponentTypeFilter,
} from "../inventory/bomUtils.js";
import { isHbomOnlyProjectTypes } from "../inventory/hbom.js";
import {
  SLICES_FILE_DEFAULTS,
  SLICES_FILE_OPTIONS,
} from "../inventory/sliceFileOptions.js";

/**
 * CycloneDX spec versions accepted as generation targets in v13.
 * 1.4 and 1.5 are below the floor; output downgrade is still supported
 * internally by postgen.js.
 * @type {number[]}
 */
const ACCEPTED_SPEC_VERSIONS = [1.6, 1.7, 2.0];

/**
 * Whether a binary name is the cbom command: `cbom` itself, or `cbom`
 * followed by `-`, `_` or `.` and a suffix (`cbom-cli`, `cbom.js`), compared
 * without regard to case. A name that merely contains the word (`cbomb`,
 * `my-cbom-lint`) is another program.
 *
 * @param {string|undefined} commandName Name the binary was invoked under
 * @returns {boolean} True for the cbom command and its aliases
 */
export function isCbomCommandName(commandName) {
  const name = `${commandName || ""}`.toLowerCase();
  if (name === "cbom") {
    return true;
  }
  return (
    name.length > "cbom-".length &&
    name.startsWith("cbom") &&
    ["-", "_", "."].includes(name[4])
  );
}

/**
 * Validate the `--spec-version` value against the v13 spec floor (1.6).
 *
 * Returns `null` when the value is an accepted generation target, or an
 * actionable error string when it is rejected. The error message for
 * sub-floor versions (1.4 / 1.5) explains that output downgrade still
 * exists, so users are not left without a migration path.
 *
 * @param {number} specVersion  The parsed `--spec-version` value.
 * @param {string} [commandName]  The invoked binary name for the message.
 * @returns {string|null}  Error message, or `null` when valid.
 */
export function validateSpecVersion(specVersion, commandName = "cdxgen") {
  if (specVersion === 1.4 || specVersion === 1.5) {
    return (
      `${commandName}: --spec-version ${specVersion} is below the v13 spec floor (1.6) and is no longer accepted as a generation target. ` +
      "Accepted values: --spec-version 1.6, --spec-version 1.7, or --spec-version 2.0. " +
      `Generating with 1.6 or 1.7 produces a 1.6 or 1.7 document — it will not emit CycloneDX ${specVersion}. ` +
      `cdxgen still contains the ${specVersion} output-downgrade logic and it remains reachable by library callers that pass \`specVersion: ${specVersion}\` to createBom(); only the CLI target is restricted. ` +
      `To get a ${specVersion} document from the CLI, generate 1.6 and convert the result with an external tool such as \`cyclonedx-cli convert --output-version v1_${String(specVersion).split(".")[1]}\`. ` +
      "See MIGRATING-TO-V13.md for details."
    );
  }
  if (!ACCEPTED_SPEC_VERSIONS.includes(Number(specVersion))) {
    const shown = Number.isNaN(Number(specVersion))
      ? `'${specVersion}' (not a number)`
      : String(specVersion);
    return `${commandName}: --spec-version ${shown} is not supported. Accepted values: 1.6, 1.7, 2.0.`;
  }
  return null;
}

/**
 * The set of valid CycloneDX lifecycle values for the `post-build`
 * lifecycle that have dedicated SBOM support.
 * @type {ReadonlySet<string>}
 */
const POST_BUILD_SUPPORTED_PROJECT_TYPES = new Set([
  "csharp",
  "dotnet",
  "container",
  "docker",
  "podman",
  "oci",
  "android",
  "apk",
  "aab",
  "go",
  "golang",
  "rust",
  "rust-lang",
  "cargo",
  "caxa",
]);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * The notice for formulation that cdxgen turned on by itself. It names what
 * turned formulation on, and, when the BOM is submitted to a server, the
 * warning also names that server, as it does for an explicit
 * --include-formulation.
 *
 * @param {object} options The options object
 * @param {string} reasons What turned formulation on, such as "CI=true"
 * @returns {OptionsWarning} The notice.
 */
function autoFormulationNotice(options, reasons) {
  if (options.serverUrl) {
    return {
      level: "warn",
      message: `WARNING: Automatically collecting formulation information for ${reasons}. The formulation section may include sensitive data such as emails and secrets. This data will be submitted to '${sanitizeBomUrl(options.serverUrl)}' automatically. Pass --no-include-formulation to leave it out.`,
    };
  }
  return {
    level: "info",
    message: `NOTE: Automatically collecting formulation information for ${reasons}. The section may include sensitive data such as emails and secrets. Pass --no-include-formulation to leave it out.\nPlease review the generated SBOM before distribution or LLM training.`,
  };
}

/**
 * Options objects whose formulation and profile notes were already reported, so the CLI,
 * which applies the advanced options twice, prints each note once.
 */
const formulationRefusalNoted = new WeakSet();
const secureFormulationNoteNoted = new WeakSet();
const configOperationalNoteNoted = new WeakSet();
const evidenceRefusalNoted = new WeakSet();

/**
 * The note for a crypto scan whose evidence step the operator turned off.
 * JavaScript, TypeScript and .NET are the languages whose sources the crypto
 * pass reads itself; every other language depends on the evidence step, so
 * the note names them unless only those types were asked for.
 *
 * @param {object} options The options object
 * @returns {OptionsWarning} The note
 */
function evidenceRefusalNotice(options) {
  let message =
    "NOTE: Evidence is off (--no-evidence), so the BOM has no data-flow or call-stack evidence and leaves out the algorithms that only atom or another evidence tool finds. JavaScript, TypeScript and .NET projects are still scanned for cryptography directly.";
  const projectTypes = [options.projectType ?? []]
    .flat()
    .flatMap((projectType) => `${projectType}`.split(","))
    .map((projectType) => projectType.trim().toLowerCase());
  const scannedTypes = new Set([
    ...PROJECT_TYPE_ALIASES.js,
    ...PROJECT_TYPE_ALIASES.csharp,
  ]);
  if (
    !projectTypes.length ||
    !projectTypes.every((projectType) => scannedTypes.has(projectType))
  ) {
    message +=
      " Algorithms used in other languages, such as Java, Python, PHP, Ruby, Go and Rust, come mostly or wholly from the evidence step and may be missing.";
  }
  return { level: "info", message };
}

/**
 * Check whether a value was explicitly provided by the user (i.e., is not
 * the yargs default). Yargs always populates default values, so we cannot
 * simply check for truthiness.
 *
 * We detect "user-provided" by checking whether the actual value differs
 * from the declared yargs default. This is robust for primitive types
 * (number, string, boolean) which is the case for all cdxgen CLI flags.
 *
 * @param {*} value    The value from the parsed args
 * @param {*} yaDefault The default declared in yargs `.option()`
 * @returns {boolean}  True when the user explicitly set this flag
 */
export function isUserProvided(value, yaDefault) {
  return value !== undefined && value !== yaDefault;
}

/**
 * The value the operator gave an option on the command line or through its
 * CDXGEN_* environment variable. yargs also fills options in from defaults
 * and from a config file, which cannot be told apart in its output.
 *
 * @param {string} option kebab-case option name
 * @param {object} [context]
 * @param {string[]} [context.argv] Raw command-line arguments
 * @param {object} [context.env] Environment variables
 * @param {boolean} [context.boolean] Read the option as a boolean flag
 * @returns {string|boolean|undefined} The operator's value, or undefined
 */
export function operatorOptionChoice(
  option,
  { argv = process.argv.slice(2), env = process.env, boolean = false } = {},
) {
  const spellings = [...new Set([option, toCamel(option)])];
  const toBoolean = (value) =>
    ["true", "1"].includes(`${value}`.trim().toLowerCase());
  let choice;
  for (let i = 0; i < argv.length; i++) {
    const arg = `${argv[i]}`;
    if (arg === "--") {
      break;
    }
    for (const name of spellings) {
      if (boolean && arg === `--no-${name}`) {
        choice = false;
      } else if (arg === `--${name}`) {
        const next = argv[i + 1] === undefined ? "" : `${argv[i + 1]}`;
        if (!boolean) {
          choice = next;
          i++;
        } else if (["true", "false"].includes(next.toLowerCase())) {
          choice = toBoolean(next);
          i++;
        } else {
          choice = true;
        }
      } else if (arg.startsWith(`--${name}=`)) {
        const value = arg.slice(name.length + 3);
        choice = boolean ? toBoolean(value) : value;
      }
    }
  }
  if (choice !== undefined) {
    return choice;
  }
  const envValue =
    env[`CDXGEN_${option.toUpperCase().replaceAll("-", "_")}`] ?? "";
  if (`${envValue}`.trim() === "") {
    return undefined;
  }
  return boolean ? toBoolean(envValue) : `${envValue}`;
}

/**
 * Profiles that turn crypto collection on (see applyAdvancedOptions).
 */
const CRYPTO_PROFILES = ["research", "deep-learning", "ml-deep"];

/**
 * Make the operator's choice about running the scanned project's own code
 * final. A config file is read from the working directory, which is usually
 * the scanned project, so it carries that project's trust. Neither the config
 * file nor a profile or lifecycle may turn installs on when the operator
 * disabled them, and secure mode keeps installs off unless the operator
 * passes --install-deps. Introspection keeps the project's build tools
 * running with installs off, which is likewise the operator's decision, so
 * introspection asked for only by the config file does not do that. Secure
 * mode uses a C/C++ compilation database only when the operator names one,
 * since a database can come with the code it describes; yargs resolves the
 * option from the config file as well, so a `compile-commands` that does not
 * come from the command line or the environment is dropped there.
 *
 * Querying the scanning host is the operator's decision too. With crypto
 * collection on, an explicit --include-formulation adds the host's crypto
 * libraries, certificates, authorized keys and keychain items (see
 * addFormulationSection), so formulation or crypto collection asked for only
 * by the config file is marked like formulation no flag asked for.
 *
 * **Mutates `options` in place.**
 *
 * @param {object} options The options object, after applyAdvancedOptions
 * @param {object} [context]
 * @param {object} [context.projectConfig] Sanitized config file contents
 * @param {boolean} [context.isSecureMode] Whether cdxgen runs in secure mode
 * @param {string} [context.invokedCommandName] Binary name (e.g. "cbom"),
 *                                              which can turn on crypto
 * @param {string[]} [context.argv] Raw command-line arguments
 * @param {object} [context.env] Environment variables
 * @returns {string[]} The options that were dropped
 */
export function applyOperatorToolingChoice(options, context = {}) {
  const { projectConfig, argv, env } = context;
  const secureMode = context.isSecureMode ?? isSecureMode;
  const installChoice = operatorOptionChoice("install-deps", {
    argv,
    env,
    boolean: true,
  });
  if (installChoice === false || (secureMode && installChoice !== true)) {
    options.installDeps = false;
  }
  // An AI-only scan (`-t ai`, `-t mcp`, or a combination such as
  // `-t ai,mcp`) reads agent configurations and source signals, so it never
  // needs the dependencies of the manifests it meets, and installing them
  // would run the scanned project's own code for nothing. Installs stay an
  // explicit choice for these types; a mixed selection such as `-t js,ai`
  // follows the JavaScript default.
  if (
    installChoice === undefined &&
    isAiInventoryOnlyScan(options) &&
    options.installDeps !== false
  ) {
    options.installDeps = false;
  }
  const configAsksIntrospect =
    ["true", "1"].includes(`${projectConfig?.introspect}`.toLowerCase()) ||
    projectConfig?.profile === "introspect";
  if (
    options.introspect === true &&
    configAsksIntrospect &&
    operatorOptionChoice("introspect", { argv, env, boolean: true }) !== true &&
    operatorOptionChoice("profile", { argv, env }) !== "introspect"
  ) {
    options.introspectFromConfigFile = true;
  }
  // yargs keeps a config file's value for a boolean option unless it is a
  // string, and a list or a number turns the option on like true does, so
  // every value but a missing or false one counts as the file asking.
  const configAsks = (option) =>
    [option, toCamel(option)].some(
      (key) =>
        ![undefined, null, false, "false"].includes(projectConfig?.[key]),
    );
  const formulationFromConfigFile =
    options.includeFormulation &&
    configAsks("include-formulation") &&
    operatorOptionChoice("include-formulation", {
      argv,
      env,
      boolean: true,
    }) !== true;
  const cryptoFromConfigFile =
    options.includeCrypto &&
    (configAsks("include-crypto") ||
      CRYPTO_PROFILES.includes(projectConfig?.profile)) &&
    !isCbomCommandName(context.invokedCommandName) &&
    operatorOptionChoice("include-crypto", { argv, env, boolean: true }) !==
      true &&
    !CRYPTO_PROFILES.includes(operatorOptionChoice("profile", { argv, env }));
  if (formulationFromConfigFile || cryptoFromConfigFile) {
    options.formulationAutomatic = true;
  }
  const dropped = [];
  if (
    secureMode &&
    (options.compileCommands ?? options["compile-commands"]) !== undefined &&
    operatorOptionChoice("compile-commands", { argv, env }) === undefined
  ) {
    delete options.compileCommands;
    delete options["compile-commands"];
    dropped.push("compile-commands");
  }
  return dropped;
}

/**
 * Tell which of the options that expand into others the config file chose.
 * A profile or technique the operator did not give on the command line or
 * through its CDXGEN_* environment variable, but the config file sets, came
 * from the config file.
 *
 * @param {object} projectConfig Sanitized config file contents
 * @param {object} [context]
 * @param {string[]} [context.argv] Raw command-line arguments
 * @param {object} [context.env] Environment variables
 * @returns {{profileFromConfigFile: boolean, techniqueFromConfigFile: boolean}}
 */
export function configFileSelections(projectConfig, context = {}) {
  const fromConfig = (option) =>
    projectConfig?.[option] !== undefined &&
    operatorOptionChoice(option, { argv: context.argv, env: context.env }) ===
      undefined;
  return {
    profileFromConfigFile: fromConfig("profile"),
    techniqueFromConfigFile: fromConfig("technique"),
  };
}

/**
 * Mark the TEA servers that a config file named. The TEA token belongs to the
 * operator, while a config file is read from the working directory, usually
 * the scanned project, so a TEI to fetch or a server to publish to that only
 * the config file names is contacted without the token.
 *
 * **Mutates `options` in place.**
 *
 * @param {object} options The options object
 * @param {object} [context]
 * @param {object} [context.projectConfig] Sanitized config file contents
 * @param {string[]} [context.argv] Raw command-line arguments
 * @param {object} [context.env] Environment variables
 * @returns {string[]} The TEA options whose requests go without the token
 */
export function markConfigFileTeaTargets(options, context = {}) {
  const { projectConfig, argv, env } = context;
  const fromConfig = (option) =>
    [option, toCamel(option)].some(
      (key) => projectConfig?.[key] !== undefined,
    ) && operatorOptionChoice(option, { argv, env }) === undefined;
  const marked = [];
  if (options.teaFetch && fromConfig("tea-fetch")) {
    options.teaFetchFromConfigFile = true;
    marked.push("tea-fetch");
  }
  if (options.teaPublish && fromConfig("tea-publish")) {
    options.teaPublishFromConfigFile = true;
    marked.push("tea-publish");
  }
  return marked;
}

/**
 * Keep the operator's Dependency-Track API key for a server the operator
 * named. A config file is read from the working directory, usually the
 * scanned project, and yargs resolves `server-url` and `api-key` on their
 * own, so a `server-url` that only the config file names would be paired with
 * an API key from the command line or the environment. It is dropped
 * instead, unless the API key is the one the same file supplies.
 *
 * **Mutates `options` in place.**
 *
 * @param {object} options The options object
 * @param {object} [context]
 * @param {object} [context.projectConfig] Sanitized config file contents
 * @param {string[]} [context.argv] Raw command-line arguments
 * @param {object} [context.env] Environment variables
 * @returns {boolean} true when the config file's server-url was dropped
 */
export function dropConfigFileServerUrl(options, context = {}) {
  const { projectConfig, argv, env } = context;
  const configValue = (option) =>
    projectConfig?.[option] ?? projectConfig?.[toCamel(option)];
  if (
    !options.serverUrl ||
    !options.apiKey ||
    configValue("server-url") === undefined ||
    operatorOptionChoice("server-url", { argv, env }) !== undefined ||
    `${options.apiKey}` === `${configValue("api-key") ?? ""}`
  ) {
    return false;
  }
  delete options.serverUrl;
  delete options["server-url"];
  return true;
}

/**
 * Whether the BOM may be uploaded to the server an option names. With an
 * active internal package policy, a server that only the config file names
 * must be a host the operator trusts: the file is usually part of the scanned
 * project, and the BOM holds the internal names. Registry settings of the
 * project do not count, or the project could vouch for its own server.
 *
 * Asked right before the upload, because detection can turn the policy on
 * during the scan.
 *
 * @param {string} option `server-url` or `tea-publish`
 * @param {string} url Its value
 * @param {object} context
 * @param {object} context.policy The package policy of the run
 * @param {object} [context.projectConfig] Sanitized config file contents
 * @param {string[]} [context.argv] Raw command-line arguments
 * @param {object} [context.env] Environment variables
 * @returns {boolean}
 */
export function mayUploadBomTo(option, url, context) {
  const { policy, projectConfig, argv, env } = context;
  if (
    !policy.active ||
    [option, toCamel(option)].every(
      (key) => projectConfig?.[key] === undefined,
    ) ||
    operatorOptionChoice(option, { argv, env }) !== undefined
  ) {
    return true;
  }
  let target;
  try {
    target = new URL(url);
  } catch {
    return false;
  }
  const port = target.port || (target.protocol === "http:" ? "80" : "443");
  return policy
    .confinementHosts()
    .some(
      (host) =>
        host.hostname === target.hostname && (!host.port || host.port === port),
    );
}

/**
 * The options naming a slices file that atom, dosai and the other analyzers
 * write, and that a later step of the same run, or of a later run, reads back
 * as the project's evidence. Re-exported from lib/inventory/
 * sliceFileOptions.js, where the evidence phase reads the same names.
 */
export { SLICES_FILE_DEFAULTS, SLICES_FILE_OPTIONS };

/**
 * The CLI flag an option names, computed the same way yargs turns a camel
 * case option into its hyphenated flag.
 *
 * @param {string} option Camel case option name such as `dataFlowSlicesFile`
 * @returns {string} Matching CLI flag such as `--data-flow-slices-file`
 */
const slicesFileFlag = (option) =>
  `--${option.replace(/[A-Z]/g, (letter) => `-${letter.toLowerCase()}`)}`;

/**
 * Determine whether a path exists inside a directory once symbolic links
 * are resolved.
 *
 * @param {string} root directory
 * @param {string} target path to check
 * @returns {boolean} true when target exists and lies inside root
 */
function existsInside(root, target) {
  if (!safeExistsSync(target)) {
    return false;
  }
  let relativePath;
  try {
    relativePath = relative(realpathSync(root), realpathSync(target));
  } catch {
    return false;
  }
  return (
    relativePath === "" ||
    (relativePath !== ".." &&
      !relativePath.startsWith(`..${sep}`) &&
      !isAbsolute(relativePath))
  );
}

/**
 * Find the slices files that already exist inside the scanned directory. A
 * run writes its slices files during generation, so one that exists before
 * it starts came with the scanned tree, and in secure mode it is not read
 * back as the project's evidence. A relative path is checked against both
 * the working directory and the scan path, since analyzers resolve it
 * against either.
 *
 * @param {object} options The options object
 * @param {object} context
 * @param {string} context.scanPath Directory being scanned
 * @param {string} [context.cwd] Working directory, process.cwd() when absent
 * @param {boolean} [context.isSecureMode] Whether cdxgen runs in secure mode
 * @returns {{option: string, path: string}[]} The slices files found, by
 *   option, empty outside secure mode
 */
export function findInTreeSlicesFiles(options, context) {
  const secureMode = context.isSecureMode ?? isSecureMode;
  const { scanPath, cwd = process.cwd() } = context;
  if (!secureMode || !scanPath) {
    return [];
  }
  const found = [];
  for (const option of SLICES_FILE_OPTIONS) {
    const value = options[option];
    if (typeof value !== "string" || !value.length) {
      continue;
    }
    const planted = [resolve(cwd, value), resolve(scanPath, value)].find(
      (candidate) => existsInside(scanPath, candidate),
    );
    if (planted) {
      found.push({ option, path: planted });
    }
  }
  return found;
}

/**
 * Keep a config file from changing how an audit the operator asked for runs.
 * The config file is read from the working directory, usually the scanned
 * project, while the operator turns the audit on with --bom-audit or
 * CDXGEN_BOM_AUDIT. A profile can cancel the audit or strip the component
 * properties its rules read, and the bom-audit-* options narrow what it
 * checks, so neither is taken from the config file in that case. In secure
 * mode, where the audit gates the run, no bom-audit option, `bom-audit`
 * itself included, is taken from the config file.
 *
 * **Mutates `projectConfig` in place.**
 *
 * @param {object} projectConfig Sanitized config file contents
 * @param {object} [context]
 * @param {string[]} [context.argv] Raw command-line arguments
 * @param {object} [context.env] Environment variables
 * @param {boolean} [context.isSecureMode] Whether cdxgen runs in secure mode
 * @returns {string[]} The config keys that were removed
 */
export function dropConfigAuditOverrides(projectConfig, context = {}) {
  if (!projectConfig) {
    return [];
  }
  const isAuditOption = (key) =>
    key.startsWith("bom-audit") || key.startsWith("bomAudit");
  const operatorAudit =
    operatorOptionChoice("bom-audit", {
      argv: context.argv,
      env: context.env,
      boolean: true,
    }) === true;
  const secureMode = context.isSecureMode === true;
  if (!operatorAudit && !secureMode) {
    return [];
  }
  const removed = Object.keys(projectConfig).filter(
    (key) => isAuditOption(key) || (operatorAudit && key === "profile"),
  );
  for (const key of removed) {
    delete projectConfig[key];
  }
  return removed;
}

/**
 * Combine the custom metadata properties of every source (discussion 4391):
 * the `--metadata-property` flag, the CDXGEN_METADATA_PROPERTY and
 * CDXGEN_METADATA_PROPERTIES environment variables, and a config file's
 * `metadata-property` or `metadataProperties` entry.
 *
 * yargs would let the highest-precedence source replace the others outright,
 * so each is read on its own and they are merged instead. A name set by more
 * than one source takes its values from the one that wins in the usual order
 * — the command line, then the environment, then the config file — while a
 * source may repeat a name for a multi-valued property.
 *
 * @param {object} args Parsed yargs argv
 * @param {object} [context]
 * @param {string[]} [context.argv] Raw command-line arguments, which tell a
 *   flag on the command line from one yargs filled in from elsewhere
 * @param {object} [context.projectConfig] The sanitized config file contents.
 *   Without it, a programmatic caller's `args` are taken as the config.
 * @returns {{name: string, value: string}[]} The merged properties
 */
export function resolveMetadataProperties(
  args,
  { argv = process.argv, projectConfig } = {},
) {
  const flagGiven = argv.some((argument) =>
    ["--metadata-property", "--metadataProperty"].includes(
      `${argument}`.split("=")[0],
    ),
  );
  const fromConfig = projectConfig
    ? METADATA_PROPERTY_CONFIG_KEYS.flatMap((key) =>
        parseMetadataProperties(projectConfig[key]),
      )
    : flagGiven
      ? []
      : [
          ...parseMetadataProperties(args?.metadataProperty),
          ...parseMetadataProperties(args?.metadataProperties),
        ];
  const sources = [
    flagGiven ? parseMetadataProperties(args?.metadataProperty) : [],
    [
      ...parseMetadataProperties(
        readEnvironmentVariable("CDXGEN_METADATA_PROPERTY"),
      ),
      ...parseMetadataProperties(
        readEnvironmentVariable("CDXGEN_METADATA_PROPERTIES"),
      ),
    ],
    fromConfig,
  ];
  const properties = [];
  const claimedNames = new Set();
  for (const source of sources) {
    const sourceNames = new Set();
    for (const aprop of source) {
      if (
        claimedNames.has(aprop.name) ||
        properties.some(
          (prop) => prop.name === aprop.name && prop.value === aprop.value,
        )
      ) {
        continue;
      }
      properties.push(aprop);
      sourceNames.add(aprop.name);
    }
    for (const name of sourceNames) {
      claimedNames.add(name);
    }
  }
  return properties;
}

/**
 * Apply command-name-based defaults to the raw parsed args. When cdxgen is
 * invoked via a symlink or alias (e.g. `obom`, `cbom`, `spdxgen`, `aibom`),
 * certain args receive implicit values.
 *
 * **Pure function** — returns a shallow copy of `args` with mutations; the
 * original `args` object is not modified.
 *
 * @param {object} args               Parsed yargs argv
 * @param {string} invokedCommandName Binary name without extension
 * @returns {object} A shallow copy of args with alias-based defaults applied
 */
export function applyCommandNameDefaults(args, invokedCommandName) {
  const result = { ...args };

  if (invokedCommandName.includes("obom") && !result.type) {
    result.type = ["os"];
  }
  if (invokedCommandName.includes("spdxgen") && !result.format) {
    result.format = "spdx";
  }
  if (invokedCommandName.includes("aibom") && !result.type) {
    result.type = ["ai"];
    result.includeFormulation = true;
    if (!result.bomAuditCategories) {
      result.bomAuditCategories = "ai-bom";
    }
  }

  return result;
}

/**
 * Build the initial `options` object from parsed CLI args. This performs
 * the field renames and derived-value computations that create the shape
 * expected by `createBom`.
 *
 * @param {object} args               Parsed yargs argv (after command-name
 *                                    defaults have been applied)
 * @param {object} context
 * @param {string} context.filePath          Resolved source path
 * @param {boolean} context.isRemoteOrPurl   True when source is a URL or purl
 * @param {string[]} [context.argv]          Raw command-line arguments
 * @param {object} [context.projectConfig]   Sanitized config file contents
 * @returns {object} The initial options object
 */
/**
 * Resolve the BOM output target.
 *
 * `-` is the stdout marker and is kept literal rather than resolved to a path,
 * so downstream logic recognizes it before any sandbox check treats it as a
 * writable file. Under secure mode the default filename is resolved to an
 * absolute path so the permission prompt names a real location.
 *
 * @param {object} args Parsed CLI arguments
 * @param {object} context Resolution context
 * @param {string} context.filePath Scan path
 * @param {boolean} context.isRemoteOrPurl Whether the scan target is remote
 * @returns {string} Output path, or "-" for stdout
 */
function resolveOutputTarget(args, { filePath, isRemoteOrPurl }) {
  if (args.output === "-") {
    return "-";
  }
  if (!isSecureMode || args.output !== "bom.json") {
    return args.output;
  }
  return isRemoteOrPurl
    ? resolve(args.output)
    : resolve(join(filePath, args.output));
}

/**
 * Resolve the introspection opt-in from the flag and the environment.
 *
 * The parser maps `CDXGEN_INTROSPECT` onto the same boolean the flag sets, so
 * a value outside the documented opt-in vocabulary — an exported but empty
 * variable most of all — arrives indistinguishable from `--no-introspect`.
 * The command line is therefore the authority on refusal, and the environment
 * speaks only through `true` and `1`. An unmentioned flag stays undefined so a
 * profile can still enable it.
 *
 * @param {Object} args Parsed CLI arguments.
 * @param {string[]} argv Raw command-line arguments the parser was given.
 * @returns {boolean|undefined} The requested state, or undefined when nothing asked.
 */
function resolveIntrospectOption(args, argv) {
  const refused =
    args.introspect === false &&
    argv.some((argument) =>
      ["--no-introspect", "--introspect=false"].includes(argument),
    );
  if (refused) {
    return false;
  }
  return args.introspect === true ||
    ["true", "1"].includes(readEnvironmentVariable("CDXGEN_INTROSPECT"))
    ? true
    : undefined;
}

/**
 * Whether the operator explicitly refused formulation with
 * `--no-include-formulation`, `--include-formulation=false` or
 * `CDXGEN_INCLUDE_FORMULATION=false`.
 *
 * @param {string[]} argv Raw command-line arguments the parser was given.
 * @returns {boolean} True when formulation was refused explicitly.
 */
function isFormulationRefused(argv) {
  return (
    operatorOptionChoice("include-formulation", {
      argv,
      boolean: true,
      env: {
        CDXGEN_INCLUDE_FORMULATION: readEnvironmentVariable(
          "CDXGEN_INCLUDE_FORMULATION",
        ),
      },
    }) === false
  );
}

/**
 * Whether the operator explicitly refused a boolean option with
 * `--no-<option>`, `--<option>=false` or `CDXGEN_<OPTION>=false`. The yargs
 * default is false as well, so only the raw arguments tell the two apart.
 *
 * @param {string} option Option name in kebab case
 * @param {string[]} argv Raw command-line arguments the parser was given.
 * @returns {boolean} True when the option was refused explicitly.
 */
function isOptionRefused(option, argv) {
  const variable = `CDXGEN_${option.toUpperCase().replaceAll("-", "_")}`;
  return (
    operatorOptionChoice(option, {
      argv,
      boolean: true,
      env: { [variable]: readEnvironmentVariable(variable) },
    }) === false
  );
}

export function buildInitialOptions(
  args,
  { filePath, isRemoteOrPurl, argv = process.argv, projectConfig },
) {
  const metadataProperties = resolveMetadataProperties(args, {
    argv,
    projectConfig,
  });
  const res = Object.assign({}, args, {
    projectType: splitProjectTypes(args.type),
    excludeType: splitProjectTypes(args.excludeType),
    multiProject: args.recurse,
    noBabel: args.noBabel || args.babel === false,
    project: args.projectId,
    deep: args.deep || args.evidence,
    // Evidence, profiles, techniques, cbom and saasbom switch deep mode on as
    // well. Options that need the user's own --deep read this one.
    deepRequested: args.deep === true,
    aiProvenance: args.aiProvenance,
    output: resolveOutputTarget(args, { filePath, isRemoteOrPurl }),
    exclude: args.exclude || args.excludeRegex,
    include: args.include || args.includeRegex,
    noIgnore: args.noIgnore,
    gitAiNotesRef: args.gitAiNotesRef || "refs/notes/ai",
    metadataProperties: metadataProperties.length
      ? metadataProperties
      : undefined,
    // Introspection: the flag or the documented environment opt-in. An
    // explicit --no-introspect stays `false` and beats both, while an
    // unmentioned flag stays undefined so a profile can still enable it.
    introspect: resolveIntrospectOption(args, argv),
    // An explicit --no-include-formulation (or CDXGEN_INCLUDE_FORMULATION
    // set to false) is the operator's refusal, which no automatic trigger
    // such as CI=true, a profile, obom or cbom may override. The yargs
    // default is also false, so only the raw arguments tell them apart.
    includeFormulationRefused: isFormulationRefused(argv) || undefined,
    // An explicit --no-evidence or --no-deep, which the cbom command and the
    // profiles must not override. A config file cannot set `evidence`.
    evidenceRefused: isOptionRefused("evidence", argv) || undefined,
    deepRefused: isOptionRefused("deep", argv) || undefined,
    // License normalization and enrichment are on by default; the only escape
    // hatch is the corresponding environment variable.
    licenseEnhance:
      readEnvironmentVariable("CDXGEN_LICENSE_ENHANCE") !== "false",
    licenseEnrich: readEnvironmentVariable("CDXGEN_LICENSE_ENRICH") !== "false",
    licensePolicy:
      args.licensePolicy || readEnvironmentVariable("CDXGEN_LICENSE_POLICY"),
    licenseRef:
      args.licenseRef === true ||
      readEnvironmentVariable("CDXGEN_LICENSE_REF") === "true",
  });

  // A command default such as aibom's does not outrank the refusal either.
  if (res.includeFormulationRefused) {
    res.includeFormulation = false;
  }
  if (res.licenseEnhance !== undefined) {
    process.env.CDXGEN_LICENSE_ENHANCE = String(res.licenseEnhance);
  }
  if (res.licenseEnrich !== undefined) {
    process.env.CDXGEN_LICENSE_ENRICH = String(res.licenseEnrich);
  }
  if (res.licensePolicy !== undefined) {
    process.env.CDXGEN_LICENSE_POLICY = String(res.licensePolicy);
  } else {
    delete process.env.CDXGEN_LICENSE_POLICY;
  }
  if (res.licenseRef !== undefined) {
    process.env.CDXGEN_LICENSE_REF = String(res.licenseRef);
  }

  return res;
}

/**
 * Check whether the supplied project types include an OS inventory type
 * (`os` or an alias such as `linux`, `windows`, `macos`).
 *
 * @param {string|string[]|undefined|null} projectTypes Project types.
 * @returns {boolean} True when an OS inventory type is requested.
 */
function hasOsProjectType(projectTypes) {
  if (!projectTypes) {
    return false;
  }
  const values = Array.isArray(projectTypes) ? projectTypes : [projectTypes];
  const osTypes = new Set(["os", ...(PROJECT_TYPE_ALIASES.os || [])]);
  return values
    .flatMap((projectType) => `${projectType}`.split(","))
    .some((projectType) => osTypes.has(projectType.trim().toLowerCase()));
}

// Whether the requested project types, given once, repeated or as a comma
// separated list, include a name.
function namesProjectType(projectTypes, name) {
  return [projectTypes ?? []]
    .flat()
    .flatMap((projectType) => `${projectType}`.split(","))
    .some((projectType) => projectType.trim().toLowerCase() === name);
}

/**
 * @typedef {object} OptionsWarning
 * @property {"info"|"warn"|"error"} level   Severity level
 * @property {string}                message Human-readable description
 */

/**
 * Apply command-specific, standard, and security overrides to the options
 * object. This covers:
 *
 * - Dedup of `projectType`
 * - `cbom` / `saasbom` command overrides
 * - `cdxgen-secure` mode
 * - Dry-run mode
 * - Standards-driven specVersion default
 * - HBOM formulation suppression
 *
 * **Mutates `options` in place** and returns a list of warnings that the
 * caller should surface to the user (e.g. via `console.warn`).
 *
 * @param {object} options               The options object from Phase 2
 * @param {object} context
 * @param {string} context.invokedCommandName  Binary name (e.g. "cbom")
 * @param {boolean} context.userSetSpecVersion True when the user explicitly
 *                                             passed `--spec-version`
 * @param {boolean} [context.isDryRun=false]   Current dry-run state
 * @returns {OptionsWarning[]} Warnings to surface to the user
 */
export function applyPostConstructionOverrides(options, context) {
  const { invokedCommandName, userSetSpecVersion, isDryRun = false } = context;
  const warnings = [];

  if (options.projectType && Array.isArray(options.projectType)) {
    options.projectType = Array.from(new Set(options.projectType));
  }

  // --- cbom / saasbom command overrides ----------------------------------
  // The command name comes from an entry file such as bin/cbom.js, or from the
  // name of a link: `cbom` and names such as `cbom-cli` take the crypto pass.
  // saasbom is recognised by substring, in the same way as the obom, aibom
  // and spdxgen names are.
  const isCbomCommand = isCbomCommandName(invokedCommandName);
  const isSaasbomCommand =
    !isCbomCommand && invokedCommandName.includes("saasbom");
  if (isCbomCommand || isSaasbomCommand) {
    if (isCbomCommand) {
      if (normalizeCycloneDxComponentTypeFilter(options.componentType).length) {
        warnings.push({
          level: "error",
          message:
            "The cbom command does not support --component-type. Use cdxgen with --include-crypto when you need component-type filtering.",
        });
      }
      // Crypto evidence collection analyses source code with atom, which is
      // meaningless and extremely slow for OS inventories (discussion #4310).
      // Refuse the combination and direct users to obom.
      if (hasOsProjectType(options.projectType)) {
        warnings.push({
          level: "error",
          message:
            "The cbom command does not support OS inventory project types (-t os). Use the obom command instead to generate an OBOM for an operating system installation.",
        });
        return warnings;
      }
      options.includeCrypto = true;
    }
    if (isSaasbomCommand && options.evidenceRefused) {
      delete options.evidenceRefused;
      warnings.push({
        level: "warn",
        message:
          "--no-evidence has no effect on the saasbom command, since the SaaSBOM is built from the evidence.",
      });
    }
    options.evidence = !options.evidenceRefused;
    // Only set the default spec version if the user did not explicitly provide one
    if (!userSetSpecVersion) {
      options.specVersion = DEFAULT_CDX_SPEC_VERSION;
    }
    // Only the cbom command takes --no-deep: deep mode is what saasbom's
    // evidence relies on.
    if (isSaasbomCommand) {
      delete options.deepRefused;
    }
    options.deep = !options.deepRefused;
  }

  // "cbom" names a command and not a project type, so as a type it selects
  // no packages and turns nothing on. With the crypto pass on, the crypto
  // assets are collected whatever the type says.
  if (!options.includeCrypto && namesProjectType(options.projectType, "cbom")) {
    warnings.push({
      level: "warn",
      message:
        "cbom is not a project type, so -t cbom collects no cryptographic assets. Use the cbom command, or add --include-crypto.",
    });
  }

  // --- cdxgen-secure command overrides -----------------------------------
  if (invokedCommandName.includes("cdxgen-secure")) {
    warnings.push({
      level: "info",
      message:
        "NOTE: Secure mode only restricts cdxgen from performing certain activities such as package installation. It does not provide security guarantees in the presence of malicious code.",
    });
    options.installDeps = false;
  }

  // --- Dry-run mode overrides --------------------------------------------
  // options.dryRun covers the requests the early detection in activity.js
  // does not see, such as --dryRun or a dry-run key in a config file.
  if (isDryRun || options.dryRun) {
    options.installDeps = false;
  }

  // --- Introspection CI gate threshold -----------------------------------
  if (options.introspectFailBelow !== undefined) {
    const threshold = Number(options.introspectFailBelow);
    if (!Number.isFinite(threshold) || threshold < 0 || threshold > 100) {
      warnings.push({
        level: "error",
        message:
          "--introspect-fail-below requires a number between 0 and 100, where absent means the gate never fails.",
      });
    } else {
      options.introspectFailBelow = threshold;
    }
  }

  // When a standard is requested, the minimum spec version is 1.6
  if (options.standard) {
    if (!userSetSpecVersion) {
      options.specVersion = DEFAULT_CDX_SPEC_VERSION;
    } else if (options.specVersion < 1.6) {
      warnings.push({
        level: "warn",
        message:
          "WARNING: Standards (definition.standards) requires CycloneDX specifications version 1.6 or above. Overriding the version to 1.6 automatically.",
      });
      options.specVersion = 1.6;
    }
  }

  // --- HBOM formulation suppression --------------------------------------
  const isHbomOnly = isHbomOnlyProjectTypes(options.projectType);
  if (options.includeFormulation && isHbomOnly) {
    warnings.push({
      level: "info",
      message:
        "NOTE: Ignoring formulation collection for HBOM-only invocations because the resulting hardware BOM does not need workflow or dependency-tree enrichment.",
    });
    options.includeFormulation = false;
  } else if (options.includeFormulation) {
    if (options.serverUrl) {
      warnings.push({
        level: "warn",
        message: `WARNING: The formulation section may include sensitive data such as emails and secrets. This data will be submitted to '${sanitizeBomUrl(options.serverUrl)}' automatically.`,
      });
    } else {
      warnings.push({
        level: "info",
        message:
          "NOTE: The formulation section may include sensitive data such as emails and secrets.\nPlease review the generated SBOM before distribution or LLM training.",
      });
    }
  }

  return warnings;
}

/**
 * Apply advanced option expansion based on `profile`, `lifecycle`, and
 * `technique` settings. This is the extracted form of the
 * `applyAdvancedOptions()` function that was previously inline in
 * `bin/cdxgen.js`.
 *
 * **Mutates `options` in place.**
 *
 * Design note: Several profiles unconditionally override user flags like
 * `deep`, `evidence`, and `installDeps`. This is intentional — the profile
 * is a "meta-flag" that sets a curated combination. When users select a
 * profile, they opt into its opinionated defaults.
 *
 * @param {object} options    The options object
 * @param {object} [context]
 * @param {boolean} [context.isSecureMode]  Whether cdxgen runs in secure mode
 * @param {string} [context.invokedCommandName] Binary name (e.g. "cbom"),
 *                                              which can turn on formulation
 * @param {boolean} [context.profileFromConfigFile] The profile came from a
 *   config file, so it neither turns on evidence nor adds a project type
 *   that inventories the host
 * @param {boolean} [context.techniqueFromConfigFile] The technique came from
 *   a config file, so it does not turn on evidence
 * @returns {OptionsWarning[]} Warnings for the caller
 */
export function applyAdvancedOptions(options, context = {}) {
  const secureMode = context.isSecureMode ?? isSecureMode;
  const warnings = [];
  // Evidence collection hands project-named values to atom and its helpers,
  // so only the operator turns it on.
  const profileEnablesEvidence = context.profileFromConfigFile !== true;
  const techniqueEnablesEvidence = context.techniqueFromConfigFile !== true;
  const isHbomOnly = isHbomOnlyProjectTypes(options.projectType);
  const includeFormulationBeforeProfiles = options.includeFormulation === true;
  const formulationRefused = options.includeFormulationRefused === true;
  const introspectExplicitlyDisabled = options.introspect === false;

  // --- Profile expansion -------------------------------------------------
  switch (options.profile) {
    case "appsec":
      options.deep = true;
      options.bomAudit = true;
      break;
    case "research":
      options.deep = true;
      options.evidence = options.evidence || profileEnablesEvidence;
      options.includeCrypto = true;
      break;
    case "operational":
      if (context.profileFromConfigFile) {
        // The os type inventories the host, which only the operator may
        // select.
        if (
          !hasOsProjectType(options.projectType) &&
          !configOperationalNoteNoted.has(options)
        ) {
          configOperationalNoteNoted.add(options);
          warnings.push({
            level: "info",
            message:
              "NOTE: The operational profile comes from a config file, so it does not add the os project type. Pass '--profile operational' or '-t os' on the command line to inventory this host.",
          });
        }
      } else if (options?.projectType) {
        // Avoid duplicate "os" entries when the user already specified it
        if (!options.projectType.includes("os")) {
          options.projectType.push("os");
        }
      } else {
        options.projectType = ["os"];
      }
      options.bomAudit = true;
      break;
    case "threat-modeling":
      options.deep = true;
      options.evidence = options.evidence || profileEnablesEvidence;
      options.bomAudit = true;
      break;
    case "license-compliance":
      process.env.FETCH_LICENSE = "true";
      break;
    case "introspect":
      options.introspect = true;
      options.introspectAnnotate = options.introspectAnnotate !== false;
      // The ledger's own record of what ran; formulation is where a consumer
      // looks for the build environment the SBOM was produced in.
      options.includeFormulation = !isHbomOnly && !formulationRefused;
      options.evidence = options.evidence || profileEnablesEvidence;
      break;
    case "ml-tiny":
      process.env.FETCH_LICENSE = "true";
      options.deep = false;
      options.evidence = false;
      options.includeCrypto = false;
      options.installDeps = false;
      // The BOM audit stays as requested, since the profile may come from
      // the scanned project's config file.
      break;
    case "machine-learning":
    case "ml":
      process.env.FETCH_LICENSE = "true";
      options.deep = true;
      options.evidence = false;
      options.includeCrypto = false;
      // A profile may skip installs but never turn them back on once they
      // were disabled, which would run the scanned project's code.
      options.installDeps = !secureMode && options.installDeps !== false;
      break;
    case "deep-learning":
    case "ml-deep":
      process.env.FETCH_LICENSE = "true";
      options.deep = true;
      options.evidence = options.evidence || profileEnablesEvidence;
      options.includeCrypto = true;
      options.installDeps = !secureMode && options.installDeps !== false;
      options.bomAudit = true;
      break;
    default:
      break;
  }

  // --- Lifecycle expansion -----------------------------------------------
  switch (options.lifecycle) {
    case "pre-build":
      options.installDeps = false;
      break;
    case "post-build":
      if (
        !options.projectType ||
        !POST_BUILD_SUPPORTED_PROJECT_TYPES.has(options.projectType[0])
      ) {
        warnings.push({
          level: "error",
          message:
            "PREVIEW: post-build lifecycle SBOM generation is supported only for limited project types.",
        });
      }
      // The project is already built, so installs are on only where they
      // would have been anyway: a disabled install stays disabled.
      if (options.installDeps !== false) {
        options.installDeps = true;
      }
      break;
    default:
      break;
  }

  // --- Technique expansion -----------------------------------------------
  if (options?.technique && Array.isArray(options.technique)) {
    if (options.technique.includes("source-code-analysis")) {
      options.deep = true;
      options.evidence = options.evidence || techniqueEnablesEvidence;
    }
  }

  // An explicit --no-evidence wins over every profile and technique, as
  // --no-deep does for the cbom command.
  if (options.evidenceRefused) {
    options.evidence = false;
  }
  if (options.deepRefused && isCbomCommandName(context.invokedCommandName)) {
    options.deep = false;
  }
  if (
    options.evidenceRefused &&
    options.includeCrypto &&
    !evidenceRefusalNoted.has(options)
  ) {
    evidenceRefusalNoted.add(options);
    warnings.push(evidenceRefusalNotice(options));
  }

  // An explicit --no-introspect negates the introspect profile's headline
  // capability while keeping the bundle's other effects: the user asked for
  // the profile minus introspection.
  if (options.profile === "introspect" && introspectExplicitlyDisabled) {
    options.introspect = false;
    warnings.push({
      level: "info",
      message:
        "NOTE: Introspection stays off because --no-introspect was passed explicitly; the other introspect profile settings still apply.",
    });
  }

  // --- Auto-formulation: BOM audit, profiles, CI, obom and cbom ----------
  // Formulation is included without a flag when a BOM audit reads it, when
  // the research or introspect profile runs, in CI (CI=true), and for obom
  // (an OS project type such as os, linux or windows) and cbom output
  // (cdxgen#859). These runs are where the build environment and inputs are
  // wanted next to the inventory. Formulation does not supply the CISA 2026
  // generation context element: CISA-MIN-004 reads metadata.lifecycles.
  // An explicit --no-include-formulation wins over every trigger.
  const profileAddsFormulation =
    ["research", "introspect"].includes(options.profile) &&
    !includeFormulationBeforeProfiles;
  const autoFormulationReasons = [];
  if (options.bomAudit) {
    autoFormulationReasons.push("a BOM audit");
  }
  if (profileAddsFormulation) {
    autoFormulationReasons.push(`the ${options.profile} profile`);
  }
  if ((readEnvironmentVariable("CI") || "").toLowerCase() === "true") {
    autoFormulationReasons.push("CI=true");
  }
  if (hasOsProjectType(options.projectType)) {
    autoFormulationReasons.push("an OS project type");
  }
  if (isCbomCommandName(context.invokedCommandName)) {
    autoFormulationReasons.push("the cbom command");
  }
  if (autoFormulationReasons.length && !isHbomOnly) {
    const reasons = autoFormulationReasons.join(", ");
    if (formulationRefused) {
      options.includeFormulation = false;
      if (!formulationRefusalNoted.has(options)) {
        formulationRefusalNoted.add(options);
        warnings.push({
          level: "info",
          message: `NOTE: Formulation stays off because it was refused explicitly (--no-include-formulation, --include-formulation=false or CDXGEN_INCLUDE_FORMULATION=false), although ${reasons} would include it.`,
        });
      }
    } else if (!options.includeFormulation) {
      if (options.serverUrl && secureMode) {
        // Secure mode refuses to submit formulation to a server, so an
        // automatic default must not turn a secure run into a failed one.
        if (!secureFormulationNoteNoted.has(options)) {
          secureFormulationNoteNoted.add(options);
          warnings.push({
            level: "info",
            message: `NOTE: Formulation is not collected automatically for ${reasons} because secure mode does not submit formulation to '${sanitizeBomUrl(options.serverUrl)}'. Pass --include-formulation to request it.`,
          });
        }
      } else {
        warnings.push(autoFormulationNotice(options, reasons));
        options.includeFormulation = true;
      }
    } else if (profileAddsFormulation) {
      warnings.push(autoFormulationNotice(options, reasons));
    }
    // Formulation that no flag asked for leaves out the scanning host's
    // certificates, authorized keys and keychain items (see
    // addFormulationSection).
    if (options.includeFormulation && !includeFormulationBeforeProfiles) {
      options.formulationAutomatic = true;
    }
  }

  // --- Slices files of a container or OS scan ------------------------------
  // The analyzers that write slices files parse source trees, and a container
  // image or an OS installation has none: the scan argument is an image
  // reference that would be resolved as a path, and the layers hold installed
  // packages rather than manifests (issue 4874). A slices file named for such
  // a scan would be read back as evidence for a tree it does not describe, so
  // the arguments are ignored. A value equal to its yargs default need not
  // have been passed by the operator, so only the other values are named.
  if (isContainerOrOsScan(options)) {
    const ignoredSliceFiles = [];
    for (const option of SLICES_FILE_OPTIONS) {
      const value = options[option];
      if (typeof value !== "string" || !value.length) {
        continue;
      }
      if (SLICES_FILE_DEFAULTS[option] !== value) {
        ignoredSliceFiles.push(slicesFileFlag(option));
      }
      delete options[option];
    }
    if (ignoredSliceFiles.length) {
      const typeLabel = Array.isArray(options.projectType)
        ? options.projectType.join(", ")
        : options.projectType;
      warnings.push({
        level: "info",
        message: `NOTE: Ignoring the slice file arguments ${ignoredSliceFiles.join(", ")} for the ${typeLabel} scan, since there is no source tree for them to describe.`,
      });
    }
  }

  return warnings;
}

/**
 * Build the complete `options` object from parsed CLI arguments.
 *
 * This is the single entry point that replaces the ~330 lines of inline
 * imperative code in `bin/cdxgen.js`. It orchestrates all four phases:
 *
 * 1. Command-name alias expansion
 * 2. Initial options construction (field renames, derived values)
 * 3. Post-construction overrides (dedup, command flags, specVersion)
 * 4. Advanced options (profile, lifecycle, technique)
 *
 * Returns both the options object and a list of warnings that the caller
 * (typically `bin/cdxgen.js`) should surface to the user.
 *
 * @param {object} args               Raw parsed yargs argv
 * @param {object} context
 * @param {string} context.invokedCommandName  Binary name without extension
 * @param {string} context.filePath            Resolved source path
 * @param {boolean} context.isRemoteOrPurl     True for URL/purl sources
 * @param {boolean} context.userSetSpecVersion True when the user explicitly
 *                                             passed `--spec-version`
 * @param {boolean} [context.isDryRun=false]   Dry-run mode
 * @param {boolean} [context.isSecureMode]     Secure mode
 * @param {object} [context.projectConfig]     Sanitized config file contents,
 *                                             whose metadata properties merge
 *                                             with the other sources'
 * @param {string[]} [context.argv]            Raw command-line arguments,
 *                                             process.argv when absent
 * @param {object} [context.env]               The environment the operator
 *                                             launched cdxgen with,
 *                                             process.env when absent
 * @returns {{ options: object, warnings: OptionsWarning[] }}
 */
export function buildOptionsFromArgs(args, context) {
  const {
    invokedCommandName,
    filePath,
    isRemoteOrPurl,
    userSetSpecVersion,
    isDryRun = false,
    projectConfig,
    argv,
  } = context;

  const expandedArgs = applyCommandNameDefaults(args, invokedCommandName);
  const options = buildInitialOptions(expandedArgs, {
    filePath,
    isRemoteOrPurl,
    projectConfig,
    ...(argv ? { argv } : {}),
  });
  const phase3Warnings = applyPostConstructionOverrides(options, {
    invokedCommandName,
    userSetSpecVersion,
    isDryRun,
  });
  const phase4Warnings = applyAdvancedOptions(options, {
    isSecureMode: context.isSecureMode,
    invokedCommandName,
    ...configFileSelections(projectConfig, { argv, env: context.env }),
  });

  return {
    options,
    warnings: [...phase3Warnings, ...phase4Warnings],
  };
}
