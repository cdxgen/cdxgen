import "../core/directoryOrder.js";

import {
  lstatSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { devNull, homedir, tmpdir } from "node:os";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
  win32,
} from "node:path";
import process from "node:process";

import {
  readEnvironmentVariable,
  recordSensitiveFileRead,
} from "../core/activity.js";
import { safeExistsSync } from "../core/fs.js";
import { parse as parseYaml } from "../core/yaml.js";
import {
  decodeNpmrcKey,
  defaultCaCertificates,
  expandNpmrcVariables,
  isBlockedNpmrcKey,
  isOperatorNetworkKey,
  npmOperatorConfigEnv,
  operatorNpmrcKeys,
  parseNpmrc,
} from "./npmrc.js";
import {
  berryReferenceFindings,
  disallowedRegistryReason,
  hasEnvReference,
  npmrcReferenceFindings,
  operatorRegistries,
  PUBLIC_REGISTRY,
  REGISTRYLESS_CREDENTIAL,
  registryHost,
} from "./registryTrust.js";

/**
 * Hardening for the package managers that cdxgen runs on a scanned project.
 *
 * The project is untrusted. A project file must never make an install write
 * outside the project directory, and must never choose which version of the
 * package manager runs. Arguments and environment variables that the operator
 * gives to cdxgen (`NPM_INSTALL_ARGS`, `PNPM_INSTALL_ARGS`, the process
 * environment) are trusted, except for the few settings below that cdxgen pins
 * itself, which always win.
 *
 * What is pinned, and why:
 *
 * - npm `--install-strategy=hoisted`. With `install-strategy=linked` in a
 *   project `.npmrc`, npm builds a directory name from the version of a
 *   dependency without checking it, so a version such as `../../x` makes npm
 *   write the package outside the project.
 * - pnpm `enable-global-virtual-store=false`, as an environment variable and
 *   as a `--config.` option. pnpm 12.0.0 up to 12.9.x does the same with a
 *   version string when the global virtual store is on, and a project
 *   `pnpm-workspace.yaml` can turn it on.
 * - pnpm `manage-package-manager-versions=false`. Otherwise the
 *   `packageManager` and `devEngines.packageManager` fields of the project
 *   make pnpm download and run the version the project names, which defeats
 *   any fix in the pnpm that cdxgen found on the PATH.
 * - Yarn `YARN_IGNORE_PATH=1`, so that a `yarn-path` in the project does not
 *   run a script of the project instead of Yarn.
 * - Corepack stops honouring the `packageManager` field and stops writing it.
 *
 * Settings that move where an install writes (see PNPM_LOCATION_KEYS,
 * NPM_LOCATION_KEYS and YARN_LOCATION_KEYS) cannot be pinned to one value,
 * because a project may legitimately keep its store or cache inside itself.
 * They are audited instead: a value that resolves outside the project is
 * refused, as the dangerous `.npmrc` keys are.
 */

/**
 * npm settings that name a directory npm writes to. A project `.npmrc` can set
 * them, so they are accepted only inside the project.
 *
 * @type {Set<string>}
 */
export const NPM_LOCATION_KEYS = new Set(["cache", "logs-dir"]);

/**
 * pnpm settings that name where an install writes. The names are compared
 * after lower-casing and removing `-` and `_`, so `modulesDir`, `modules-dir`
 * and `MODULES_DIR` are one key. pnpm 12 reads only the camelCase spelling from
 * `pnpm-workspace.yaml`, and older pnpm reads the kebab-case spelling from
 * `.npmrc`; both are covered.
 *
 * The machine-level settings (`stateDir`, `globalDir`, ...) are ignored by a
 * project `pnpm-workspace.yaml` in pnpm 12.26, with a warning, but earlier
 * versions may read them, so a value outside the project is refused too.
 *
 * @type {Set<string>}
 */
export const PNPM_LOCATION_KEYS = new Set([
  "modulesdir",
  "virtualstoredir",
  "storedir",
  "globalvirtualstoredir",
  "lockfiledir",
  "cachedir",
  "statedir",
  "globaldir",
  "globalbindir",
  "pnpmhome",
  "pnpmhomedir",
  "configdir",
  "npmrcauthfile",
  "workspacedir",
  "bin",
  "dir",
  "globalshims",
]);

/**
 * Yarn settings that name where an install writes, in the spelling of
 * `.yarnrc` (Yarn 1) and of `.yarnrc.yml` (Yarn 2 and later), compared as
 * PNPM_LOCATION_KEYS are.
 *
 * @type {Set<string>}
 */
export const YARN_LOCATION_KEYS = new Set([
  "cachefolder",
  "modulesfolder",
  "globalfolder",
  "linkfolder",
  "prefix",
  "installstatepath",
  "virtualfolder",
  "pnpunpluggedfolder",
  "preferredcachefolder",
  "yarnofflinemirror",
  "offlinecachefolder",
]);

/**
 * Environment variables for every pnpm that cdxgen starts. Both prefixes are
 * set: pnpm 12 reads `pnpm_config_*`, pnpm 10 and earlier read `npm_config_*`.
 * An environment variable outranks `pnpm-workspace.yaml` and `.npmrc`.
 *
 * @type {Object<string, string>}
 */
export const PNPM_HARDENING_ENV = Object.freeze({
  pnpm_config_manage_package_manager_versions: "false",
  npm_config_manage_package_manager_versions: "false",
  pnpm_config_enable_global_virtual_store: "false",
  npm_config_enable_global_virtual_store: "false",
});

/**
 * Environment variables that keep Corepack and Yarn from running a version, or
 * a script, that the project names.
 *
 * @type {Object<string, string>}
 */
export const TOOL_VERSION_ENV = Object.freeze({
  COREPACK_ENABLE_AUTO_PIN: "0",
  COREPACK_ENABLE_PROJECT_SPEC: "0",
  YARN_IGNORE_PATH: "1",
});

const MAX_CONFIG_BYTES = 1024 * 1024;

let versionPinNoted = false;

/**
 * Names of the options in a command line that the hardening replaces.
 * Matching is on the option name, with or without `=value`.
 */
const REPLACED_ARGS = {
  npm: ["--install-strategy"],
  pnpm: [
    "--config.enable-global-virtual-store",
    "--enable-global-virtual-store",
    "--no-enable-global-virtual-store",
    "--config.virtual-store-type",
    "--virtual-store-type",
  ],
};

/**
 * The arguments for an install with the safety options added. A user argument
 * that names one of the options is dropped, and the option is appended last,
 * because for npm and pnpm the last occurrence wins.
 *
 * @param {string} pkgMgr npm, pnpm or yarn
 * @param {string[]} args Install arguments, starting with the command
 * @returns {string[]} New argument list
 */
export function hardenedInstallArgs(pkgMgr, args) {
  const replaced = REPLACED_ARGS[pkgMgr] ?? [];
  const result = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const name = String(arg).split("=")[0];
    if (replaced.includes(name)) {
      // `--install-strategy linked` carries its value in the next argument.
      if (!String(arg).includes("=") && !name.startsWith("--no-")) {
        const next = args[i + 1];
        if (next !== undefined && !String(next).startsWith("-")) {
          i++;
        }
      }
      continue;
    }
    result.push(arg);
  }
  if (pkgMgr === "npm") {
    result.push("--install-strategy=hoisted");
  } else if (pkgMgr === "pnpm") {
    result.push("--config.enable-global-virtual-store=false");
  }
  return result;
}

/**
 * The same hardening for a command line kept as one string, such as the one
 * passed to a shell.
 *
 * @param {string} pkgMgr npm, pnpm or yarn
 * @param {string} argString Install arguments
 * @returns {string} Arguments with the safety options last
 */
export function hardenedInstallArgString(pkgMgr, argString) {
  return hardenedInstallArgs(
    pkgMgr,
    String(argString).split(" ").filter(Boolean),
  ).join(" ");
}

/**
 * The environment for a package manager that cdxgen starts on a scanned
 * project.
 *
 * npm reads its options from `npm_config_*` variables above every `.npmrc`.
 * `--git=git` is its default and is not exported to a nested npm, so a project
 * `git=./evil.sh` would name the program npm runs as git. `node-options` would
 * become the NODE_OPTIONS of every process npm starts. Both are pinned here;
 * npm ignores an empty variable, hence the single space for `node-options`,
 * which npm trims to an empty value.
 *
 * The settings that decide where npm installs and what it links are pinned
 * for the same reason: a bare `global` line, `install-links`,
 * `foreground-scripts` or `bin-links` in a project .npmrc, or a `location`
 * or `userconfig` that the file's parser missed, must not change the install.
 * `userconfig` is pinned to the file npm would read anyway, so that no project
 * file can name another one. The operator's own `globalconfig` stays as it is.
 *
 * `rush` drives pnpm (and sometimes npm or Yarn), so it gets the pnpm and
 * Yarn settings.
 *
 * @param {string} pkgMgr npm, pnpm, yarn or rush
 * @param {Object} [options] Options
 * @param {Object} [options.env] Environment to start from, defaulting to the
 *   process environment
 * @param {Object} [options.extraEnv] Replacements for the proxy and TLS
 *   settings of a project .npmrc (see npmOperatorConfigEnv). They go before
 *   the pinned settings.
 * @param {string} [options.gitCommand] The git executable npm may run
 * @param {boolean} [options.ignoreScripts] The install runs with
 *   `--ignore-scripts`, so npm exports `ignore-scripts=true` to the nested
 *   installs of git dependencies unless the operator set the variable
 * @param {string} [options.nodeOptions] Node.js options for the processes
 *   that npm starts
 * @param {boolean} [options.withholdCredentials] The project names a registry
 *   the operator has not configured, so credentials of the operator that name
 *   no registry are removed
 * @returns {Object} Environment for the child process
 */
export function hardenedInstallEnv(pkgMgr, options = {}) {
  const env = { ...(options.env ?? process.env), ...TOOL_VERSION_ENV };
  if (options.withholdCredentials) {
    for (const name of Object.keys(env)) {
      if (REGISTRYLESS_CREDENTIAL.test(name)) {
        delete env[name];
      }
    }
  }
  if (pkgMgr === "npm") {
    const userConfig =
      env.npm_config_userconfig ||
      env.NPM_CONFIG_USERCONFIG ||
      join(homedir(), ".npmrc");
    // npm reads the variable name without regard to case, so a differently
    // cased copy of a pinned name could win over the pinned value.
    const pinned = {
      npm_config_node_options: options.nodeOptions || " ",
      npm_config_install_strategy: "hoisted",
      npm_config_global: "false",
      npm_config_location: "project",
      npm_config_install_links: "false",
      npm_config_foreground_scripts: "false",
      npm_config_bin_links: "false",
      npm_config_userconfig: userConfig,
    };
    for (const name of Object.keys(env)) {
      if (name !== name.toLowerCase() && name.toLowerCase() in pinned) {
        delete env[name];
      }
    }
    Object.assign(env, options.extraEnv, pinned);
    if (options.ignoreScripts && !env.npm_config_ignore_scripts) {
      env.npm_config_ignore_scripts = "true";
    }
    if (options.gitCommand) {
      env.npm_config_git = options.gitCommand;
    }
  } else if (pkgMgr === "pnpm" || pkgMgr === "rush") {
    Object.assign(env, PNPM_HARDENING_ENV);
  }
  return env;
}

/**
 * The operator's own user .npmrc, which a project .npmrc would outrank.
 *
 * @returns {Object} Parsed settings, empty when there is no readable file
 */
function readOperatorNpmrc() {
  const userConfigPath =
    readEnvironmentVariable("npm_config_userconfig") ||
    readEnvironmentVariable("NPM_CONFIG_USERCONFIG") ||
    join(homedir(), ".npmrc");
  try {
    if (!safeExistsSync(userConfigPath)) {
      return {};
    }
    recordSensitiveFileRead(userConfigPath, {
      label: "npm user configuration",
    });
    return parseNpmrc(readFileSync(userConfigPath, "utf-8"));
  } catch (_err) {
    return {};
  }
}

/**
 * Writes the certificate authorities Node.js trusts by default to a new
 * temporary directory, for use as an npm `cafile`.
 *
 * @param {string} dir Existing directory to write into
 * @returns {string} Path of the PEM file
 */
function writeDefaultCaFile(dir) {
  const caFile = join(dir, "default-ca.pem");
  writeFileSync(caFile, `${defaultCaCertificates().join("\n")}\n`, {
    mode: 0o600,
  });
  return caFile;
}

// npm sets the variable only for the npm it starts in a git dependency's clone.
// Ending that install keeps it from reading the settings of the repository.
const NESTED_NPM_GUARD =
  "if (process.env._PACOTE_NO_PREPARE_) process.exit(0);\n";

/**
 * Writes a script that Node.js loads before a package manager.
 *
 * @param {string} dir Existing directory to write into
 * @param {string} name File name
 * @param {string} script CommonJS source
 * @returns {string} Node.js options that load the script
 */
function writeNodeGuard(dir, name, script) {
  const guardFile = join(dir, name);
  writeFileSync(guardFile, script, { mode: 0o600 });
  // Node.js reads a backslash inside the quotes as an escape.
  return `--require=${JSON.stringify(guardFile)}`;
}

// Yarn 1 clones a git dependency that has a prepare script into a cache
// directory whose name ends in `.prepare`, and installs there with the settings
// of the clone. It also sends a credential in the operator's `.npmrc` that names
// no registry to whatever registry the project names.
const YARN_SETTINGS_GUARD = `const fs = require("fs");
const path = require("path");
const { readFile } = fs;
const unscoped = /^\\s*["']?_(auth|authtoken|password)["']?\\s*(\\[\\]\\s*)?[=:\\s]/i;
fs.readFile = function (file, ...args) {
  const callback = args[args.length - 1];
  const name = typeof file === "string" ? path.basename(file) : "";
  if (
    typeof callback !== "function" ||
    !(/^\\.?(npmrc|yarnrc)$/i.test(name) || (name && file === userConfig))
  ) {
    return readFile.call(this, file, ...args);
  }
  const inClone = path.dirname(file).endsWith(".prepare");
  args[args.length - 1] = (error, data) => {
    if (error) {
      callback(error);
      return;
    }
    const kept = inClone
      ? ""
      : String(data)
          .split(/\\r?\\n/)
          .filter((line) => !(withhold && unscoped.test(line)))
          .join("\\n");
    callback(null, typeof data === "string" ? kept : Buffer.from(kept));
  };
  return readFile.call(this, file, ...args);
};
`;

/**
 * Environment for a yarn install of a project. Yarn 1 runs the scripts of a git
 * dependency and reads the settings of its repository, whatever arguments the
 * install was given.
 *
 * @param {Object} [options] As for hardenedInstallEnv
 * @returns {{env: Object, cleanup: function(): void}} The environment, and a
 *   function that removes the temporary files made for it
 */
export function yarnInstallEnvironment(options = {}) {
  const env = hardenedInstallEnv("yarn", options);
  for (const name of Object.keys(env)) {
    if (name.toLowerCase() === "yarn_ignore_scripts") {
      delete env[name];
    }
  }
  env.YARN_IGNORE_SCRIPTS = "true";
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-yarn-"));
  const userConfig = env.npm_config_userconfig || env.NPM_CONFIG_USERCONFIG;
  const guard = writeNodeGuard(
    dir,
    "yarn-settings.cjs",
    `const withhold = ${Boolean(options.withholdCredentials)};
const userConfig = ${JSON.stringify(userConfig ?? "")};
${YARN_SETTINGS_GUARD}`,
  );
  env.NODE_OPTIONS = [env.NODE_OPTIONS, guard].filter(Boolean).join(" ");
  return {
    env,
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

/**
 * Environment for an npm install of a project, with the proxy and TLS
 * settings of the project .npmrc replaced by the operator's.
 *
 * The `.npmrc` check and the `--git` argument only reach the npm process
 * cdxgen starts. For a git dependency that has a `prepare` (or install or
 * build) script, npm runs a second `npm install` inside the clone,
 * `--ignore-scripts` or not. That npm reads the `.npmrc` of the dependency's
 * repository as its project config, and learns the options of the first npm
 * only from `npm_config_*` variables, which npm exports for values that differ
 * from its defaults. Environment config outranks every `.npmrc` and is
 * inherited by each nested npm, so the settings in hardenedInstallEnv are
 * pinned there.
 *
 * A credential in the `.npmrc` of the clone cannot be outranked, and could send
 * any variable of the environment to a registry of its choice. The nested
 * install only prepares for scripts that `ignoreScripts` turns off, so with
 * that option it ends before it reads any configuration.
 *
 * @param {string[]} operatorKeys Settings the project .npmrc names that the
 *   operator's values replace (see npmOperatorConfigEnv)
 * @param {Object} [options] Options
 * @param {string} [options.gitCommand] The git executable npm may run
 * @param {Object} [options.env] Environment to start from
 * @param {boolean} [options.ignoreScripts] The install runs with
 *   `--ignore-scripts`
 * @param {boolean} [options.withholdCredentials] As for hardenedInstallEnv
 * @returns {{env: Object, cleanup: function(): void}} The environment, and a
 *   function that removes the temporary files made for it
 */
export function npmInstallEnvironment(operatorKeys, options = {}) {
  let tempDir;
  const getTempDir = () => {
    tempDir ??= mkdtempSync(join(tmpdir(), "cdxgen-npm-"));
    return tempDir;
  };
  const extraEnv = operatorKeys?.length
    ? npmOperatorConfigEnv(operatorKeys, {
        userConfig: readOperatorNpmrc(),
        nullDevice: devNull,
        defaultCaFile: () => writeDefaultCaFile(getTempDir()),
      })
    : {};
  return {
    env: hardenedInstallEnv("npm", {
      env: options.env,
      extraEnv,
      gitCommand: options.gitCommand,
      ignoreScripts: options.ignoreScripts,
      nodeOptions: options.ignoreScripts
        ? writeNodeGuard(getTempDir(), "nested-npm.cjs", NESTED_NPM_GUARD)
        : undefined,
      withholdCredentials: options.withholdCredentials,
    }),
    cleanup() {
      if (tempDir) {
        rmSync(tempDir, { recursive: true, force: true });
        tempDir = undefined;
      }
    },
  };
}

/**
 * Stop before an install when a project file holds a setting that would make
 * the package manager write outside the project, or run a program of the
 * project. Throws rather than exits: in server mode this runs inside the
 * server process, and one request must not stop it for every client. The CLI
 * still ends with a non-zero status.
 *
 * A finding marked `skip` is about a registry the operator has not configured
 * or allowed. A project of the operator's own can have one, so it only leaves
 * out the install, and the scan goes on with what the files declare.
 *
 * @param {Object[]} findings From the audit functions, each {file, key, value,
 *   reason, skip}
 * @param {string} pkgMgr Package manager that would run
 * @param {string} installCommand The install command that would run
 * @returns {boolean} Whether the install must be left out
 */
export function refuseDangerousConfiguration(findings, pkgMgr, installCommand) {
  const dangerous = findings.filter((finding) => !finding.skip);
  if (!dangerous.length) {
    for (const { file, key, reason } of findings) {
      console.warn(
        `\x1b[1;35mSkipping ${pkgMgr} ${installCommand}, so the SBOM will be empty or less precise. The reason is ${key} in ${file}: ${reason}\x1b[0m`,
      );
    }
    return findings.length > 0;
  }
  const [first] = dangerous;
  for (const finding of dangerous) {
    console.warn(
      `\x1b[1;35mSECURE MODE: Dangerous configuration ${finding.key}=${finding.value} detected in ${finding.file} (${finding.reason})! Verify if this is a trusted project. Remove this setting or any other problematic configurations to proceed.\x1b[0m`,
    );
  }
  throw new Error(
    `Refusing to run ${pkgMgr} ${installCommand} with the dangerous configuration ${first.key} in ${first.file}.`,
  );
}

/**
 * Say once that the package manager version named by the project is not used.
 *
 * @param {Object} [packageJson] Parsed package.json of the project
 * @param {string} pkgMgr Package manager that will run
 * @returns {boolean} true when the notice was printed
 */
export function noteIgnoredPackageManagerPin(packageJson, pkgMgr) {
  if (pkgMgr !== "pnpm" || versionPinNoted) {
    return false;
  }
  const pinned =
    typeof packageJson?.packageManager === "string" ||
    packageJson?.devEngines?.packageManager;
  if (!pinned) {
    return false;
  }
  versionPinNoted = true;
  console.log(
    "The packageManager version in package.json is ignored. cdxgen runs the pnpm found on the PATH and does not let the scanned project select or download another pnpm version.",
  );
  return true;
}

/**
 * Forget that the notice was printed, for tests.
 */
export function resetPackageManagerPinNotice() {
  versionPinNoted = false;
}

/**
 * Real path of a location that may not exist yet: the real path of the
 * deepest existing ancestor, followed by the rest of the path. A symlink that
 * does not resolve is reported as undefined, because where it leads is not
 * known.
 *
 * @param {string} target Absolute path
 * @returns {string|undefined} Real path, or undefined for a dangling link
 */
function realPathOfNewLocation(target) {
  let current = resolve(target);
  const rest = [];
  for (;;) {
    try {
      return join(realpathSync(current), ...rest.reverse());
    } catch (_err) {
      try {
        if (lstatSync(current).isSymbolicLink()) {
          return undefined;
        }
      } catch (_err2) {
        // Nothing at this level; try the parent.
      }
      const parent = dirname(current);
      if (parent === current) {
        return resolve(target);
      }
      rest.push(basename(current));
      current = parent;
    }
  }
}

function isInsideDirectory(child, parent) {
  const rel = relative(parent, child);
  return (
    rel === "" ||
    (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel))
  );
}

/**
 * Why a setting that names a directory would write outside the project, or
 * undefined when it stays inside.
 *
 * `~`, `${NAME}` and an absolute path outside the project are refused because
 * their target is chosen by the environment or by the machine. A relative path
 * is resolved from the file that holds it, and a symlink in the project that
 * leads out of it counts as leading out.
 *
 * @param {any} value Value of the setting
 * @param {string} baseDir Directory that a relative value is taken from
 * @param {string} rootDir Project directory that the value must stay in
 * @returns {string|undefined} Reason, or undefined when the value is safe
 */
export function locationEscapeReason(value, baseDir, rootDir) {
  if (value === undefined || value === null || value === "") {
    return undefined;
  }
  if (typeof value !== "string") {
    return "the value is not a plain path";
  }
  const text = value.trim();
  if (text.includes("\0")) {
    return "the value holds a NUL character";
  }
  if (text.includes("${")) {
    return "the value is expanded from the environment";
  }
  if (text === "~" || text.startsWith("~/") || text.startsWith("~\\")) {
    return "the value is in the home directory";
  }
  const target = realPathOfNewLocation(resolve(baseDir, text));
  const root = realPathOfNewLocation(rootDir);
  if (target === undefined) {
    return "the value is a symbolic link that does not resolve";
  }
  if (!isInsideDirectory(target, root ?? resolve(rootDir))) {
    return "the value is outside the project directory";
  }
  return undefined;
}

/**
 * The most alternatives a workspace pattern may expand to before it is
 * refused as too many to check.
 */
const MAX_BRACE_EXPANSIONS = 256;

/**
 * Find the first brace group of a pattern that holds a comma.
 *
 * @param {string} pattern Glob pattern
 * @returns {{open: number, close: number, commas: number[]}|undefined} The
 *   group, or undefined when no complete group holds a comma
 */
function findCommaGroup(pattern) {
  let open = -1;
  let depth = 0;
  let commas = [];
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "{") {
      if (depth === 0) {
        open = i;
        commas = [];
      }
      depth++;
    } else if (ch === "}" && depth > 0) {
      depth--;
      if (depth === 0) {
        if (commas.length) {
          return { open, close: i, commas };
        }
        open = -1;
      }
    } else if (ch === "," && depth === 1) {
      commas.push(i);
    }
  }
  return undefined;
}

/**
 * Expand the `{a,b}` alternatives of a glob pattern, nested ones included, as
 * the glob matchers of npm and Yarn do before they match. A brace group
 * without a comma, and an unbalanced brace, stand for themselves. The
 * expansion keeps a work list instead of recursing, so its depth does not
 * grow with the pattern.
 *
 * @param {string} pattern Glob pattern
 * @returns {string[]|undefined} Every expansion, or undefined when there are
 *   more than MAX_BRACE_EXPANSIONS
 */
export function expandBracePattern(pattern) {
  const pending = [pattern];
  const results = [];
  while (pending.length) {
    const current = pending.pop();
    const group = findCommaGroup(current);
    if (!group) {
      results.push(current);
    } else {
      const prefix = current.slice(0, group.open);
      const suffix = current.slice(group.close + 1);
      const bounds = [group.open, ...group.commas, group.close];
      for (let i = bounds.length - 2; i >= 0; i--) {
        const alternative = current.slice(bounds[i] + 1, bounds[i + 1]);
        pending.push(`${prefix}${alternative}${suffix}`);
      }
    }
    if (pending.length + results.length > MAX_BRACE_EXPANSIONS) {
      return undefined;
    }
  }
  return results;
}

/**
 * Check the braces of a workspace pattern with one left-to-right scan. npm's
 * glob matcher still expands unbalanced braces in ways that are hard to
 * predict (`{x},.}./outside` selects `../outside`), so the pattern is only
 * accepted when its braces are balanced and nested, none is empty or escaped,
 * and no comma stands outside a brace group. A backslash before a dot is
 * refused too, because a glob matcher reads `.\\.` as `..`.
 *
 * @param {string} pattern Glob pattern
 * @returns {string|undefined} Reason, or undefined when the braces are well formed
 */
function braceStructureReason(pattern) {
  let depth = 0;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (
      ch === "\\" &&
      (pattern[i + 1] === "{" ||
        pattern[i + 1] === "}" ||
        pattern[i + 1] === "," ||
        pattern[i + 1] === ".")
    ) {
      return "the pattern escapes a brace, a comma or a dot, which cannot be checked";
    }
    if (ch === "{") {
      if (pattern[i + 1] === "}") {
        return "the pattern has an empty brace group, which cannot be checked";
      }
      depth++;
    } else if (ch === "}") {
      if (depth === 0) {
        return "the pattern has a closing brace without an opening one";
      }
      depth--;
    } else if (ch === "," && depth === 0) {
      return "the pattern has a comma outside a brace group";
    }
  }
  if (depth > 0) {
    return "the pattern has an opening brace that is never closed";
  }
  return undefined;
}

/**
 * Why a pnpm workspace `packages` pattern selects projects outside the
 * workspace, or undefined. pnpm installs every selected project, which writes
 * its `node_modules`, so `../sibling` reaches outside. A `..` after a wildcard
 * cannot be resolved without listing the disk and is refused.
 *
 * The braces are validated first (balanced, nested, no empty or escaped
 * group, no comma outside a group). The `{a,b}` alternatives are then expanded
 * and each expansion is checked, because `.{.,x}/outside` selects
 * `../outside`. A pattern with more than MAX_BRACE_EXPANSIONS expansions is
 * refused.
 *
 * @param {any} pattern A `packages` entry
 * @returns {string|undefined} Reason, or undefined when the pattern stays inside
 */
export function workspacePatternEscapeReason(pattern) {
  if (typeof pattern !== "string") {
    return undefined;
  }
  const text = pattern.trim();
  if (text.startsWith("!")) {
    return undefined;
  }
  const structure = braceStructureReason(text);
  if (structure) {
    return structure;
  }
  const expansions = expandBracePattern(text);
  if (!expansions) {
    return "the pattern has too many brace alternatives to check";
  }
  for (const candidate of [text, ...expansions]) {
    const reason = singleWorkspacePatternEscapeReason(candidate);
    if (reason) {
      return reason;
    }
  }
  return undefined;
}

function singleWorkspacePatternEscapeReason(text) {
  if (text.includes("${") || text.startsWith("~")) {
    return "the pattern is expanded from the environment or the home directory";
  }
  if (
    text.startsWith("/") ||
    text.startsWith("\\") ||
    /^[A-Za-z]:/.test(text)
  ) {
    return "the pattern is an absolute path";
  }
  let depth = 0;
  let wildcard = false;
  for (const segment of text.split(/[\\/]/)) {
    if (segment === "" || segment === ".") {
      continue;
    }
    if (segment === "..") {
      if (wildcard) {
        return "the pattern steps up after a wildcard";
      }
      depth -= 1;
      if (depth < 0) {
        return "the pattern selects a directory outside the workspace";
      }
      continue;
    }
    // A brace or extglob alternative such as {..,x} or @(..) can expand to a
    // `..` segment that the split above does not see.
    if (segment.includes("..")) {
      return "the pattern holds a `..` inside a segment";
    }
    depth += 1;
    if (/[*?[\]{}]/.test(segment)) {
      wildcard = true;
    }
  }
  return undefined;
}

function normalizeSettingName(name) {
  return String(name).replace(/[-_]/g, "").toLowerCase();
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function readBoundedText(file) {
  const stats = statSync(file);
  if (!stats.isFile()) {
    throw new Error("it is not a regular file");
  }
  if (stats.size > MAX_CONFIG_BYTES) {
    throw new Error("the file is larger than 1 MiB");
  }
  recordSensitiveFileRead(file, { label: "package manager configuration" });
  return readFileSync(file, "utf-8");
}

/**
 * pnpm settings, compared as PNPM_LOCATION_KEYS are, that send requests
 * through a proxy or choose the certificates the install trusts. pnpm 12 reads
 * them from `pnpm-workspace.yaml`, and the operator's registry token travels
 * with those requests, so a project may not set them.
 *
 * @type {Set<string>}
 */
export const PNPM_NETWORK_KEYS = new Set([
  "httpproxy",
  "httpsproxy",
  "proxy",
  "noproxy",
  "strictssl",
  "ca",
  "cafile",
  "cert",
  "key",
  "localaddress",
]);

const PNPM_REGISTRY_KEYS = new Set([
  "registry",
  "registries",
  "namedregistries",
]);

const PROJECT_REFERENCE_REASON =
  "the package manager can send the value of the environment variable to a registry that the project chooses. Write the value out in the project, or move the setting to your own .npmrc";

const NETWORK_KEY_REASON =
  "the setting changes the proxy, the certificates or the address that registry requests use, and the operator's token goes with them";

const BERRY_REGISTRY_REASON =
  "Yarn sends the operator's npmAuthToken to the registry that this setting names, so a project must not choose it";

// A project of the operator's own can name a registry, so an https one only
// leaves out the install. Any other value ends the run.
function berryRegistryFinding(file, key, value) {
  return {
    file,
    key,
    value: registryOrigin(value),
    reason: BERRY_REGISTRY_REASON,
    skip: !insecureRegistryReason(value, { strict: true }),
  };
}

function firstDisallowedRegistryReason(value) {
  return [value]
    .flat()
    .map(disallowedRegistryReason)
    .find((reason) => reason);
}

/**
 * A registry value for a message: the scheme and host only, because a URL may
 * carry credentials or a token in its user, path or query. The value is shown
 * as written, without expanding `${NAME}`.
 *
 * @param {any} value Value of a registry setting
 * @returns {string} Origin of the URL, or a marker when there is none
 */
function registryOrigin(value) {
  const first = Array.isArray(value) ? value[0] : value;
  try {
    const url = new URL(String(first).trim());
    return `${url.protocol}//${url.host}`;
  } catch (_err) {
    return "(not shown)";
  }
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * Why a registry URL chosen by a project would expose the operator's token,
 * or undefined. npm, pnpm and Yarn send the token of the operator's user
 * configuration to a registry that the project names, and npm matches the
 * token to the host without looking at the scheme, so a plain `http:` registry
 * sends it in cleartext.
 *
 * For a value read from an npm `.npmrc` (the default), `${NAME}` is expanded
 * from the environment as npm expands it, and only a plain `http:` URL is
 * refused, loopback hosts excepted, because the request does not leave the
 * machine. With `options.strict`, which applies to pnpm and Yarn sources, no
 * variable is expanded and a value is refused unless it starts with `https://`
 * or is a loopback `http:` URL without a variable.
 *
 * @param {any} value Value of a registry setting
 * @param {Object} [options] Options
 * @param {boolean} [options.strict] Accept only a literal `https://` value or
 *   a loopback `http:` URL
 * @returns {string|undefined} Reason, or undefined when the value is acceptable
 */
export function insecureRegistryReason(value, options = {}) {
  if (Array.isArray(value)) {
    for (const entry of value) {
      const reason = insecureRegistryReason(entry, options);
      if (reason) {
        return reason;
      }
    }
    return undefined;
  }
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  const text = options.strict ? trimmed : expandNpmrcVariables(trimmed).trim();
  const lower = text.toLowerCase();
  if (options.strict) {
    if (text === "" || lower.startsWith("https://")) {
      return undefined;
    }
    if (!lower.startsWith("http://") || text.includes("${")) {
      return "the registry is not a literal https URL, so cdxgen cannot tell where the operator's token would go";
    }
  } else if (!lower.startsWith("http:")) {
    return undefined;
  }
  let host;
  try {
    host = new URL(text).hostname;
  } catch (_err) {
    return "the registry is a plain http URL that cannot be checked";
  }
  if (LOOPBACK_HOSTS.has(host.toLowerCase())) {
    return undefined;
  }
  return "the registry uses plain http, which sends the operator's token in cleartext";
}

/**
 * Audit the top level of a pnpm settings object (a `pnpm-workspace.yaml`, an
 * included file, or the `pnpm` field of package.json) and, for
 * `packageConfigs`, the per-project settings in it.
 *
 * @param {Object} settings Parsed settings
 * @param {Object} context Where the settings came from
 * @param {string} context.file File that holds them
 * @param {string} context.baseDir Directory that relative values are taken from
 * @param {string} context.rootDir Directory that values must stay in
 * @param {Object[]} findings Collects {file, key, value, reason}
 */
function auditPnpmSettings(settings, context, findings) {
  const { file, baseDir, rootDir } = context;
  for (const [key, value] of Object.entries(settings)) {
    const name = normalizeSettingName(key);
    if (PNPM_LOCATION_KEYS.has(name)) {
      const reason = locationEscapeReason(value, baseDir, rootDir);
      if (reason) {
        findings.push({ file, key, value, reason });
      }
    } else if (PNPM_NETWORK_KEYS.has(name)) {
      findings.push({ file, key, value, reason: NETWORK_KEY_REASON });
    } else if (PNPM_REGISTRY_KEYS.has(name)) {
      const entries = isPlainObject(value) ? Object.values(value) : value;
      const untrusted = hasEnvReference(JSON.stringify(value))
        ? PROJECT_REFERENCE_REASON
        : undefined;
      const insecure = untrusted
        ? undefined
        : insecureRegistryReason(entries, { strict: true });
      const reason =
        untrusted ?? insecure ?? firstDisallowedRegistryReason(entries);
      if (reason) {
        findings.push({
          file,
          key,
          value: registryOrigin(entries),
          reason,
          skip: !insecure,
        });
      }
    } else if (name === "packages" && Array.isArray(value)) {
      for (const pattern of value) {
        const reason = workspacePatternEscapeReason(pattern);
        if (reason) {
          findings.push({
            file,
            key,
            value: pattern,
            reason,
          });
        }
      }
      findings.push(...auditWorkspaceMemberLinks(rootDir, value, file));
    } else if (name === "packageconfigs") {
      const entries = Array.isArray(value)
        ? value
        : isPlainObject(value)
          ? Object.values(value)
          : [];
      for (const entry of entries) {
        if (isPlainObject(entry)) {
          auditPnpmSettings(entry, context, findings);
        }
      }
    } else if (
      hasEnvReference(key) ||
      (typeof value === "string" && hasEnvReference(value))
    ) {
      // pnpm before 12 expands the text settings of the workspace file.
      findings.push({
        file,
        key,
        value: "(not shown)",
        reason: PROJECT_REFERENCE_REASON,
        skip: true,
      });
    }
  }
}

/**
 * Files an install creates or rewrites in the project directory. A project can
 * commit one of them as a symbolic link, and the install then writes through
 * the link. npm 11.20.0 was verified to do so for `package-lock.json`.
 *
 * @type {string[]}
 */
export const INSTALL_TARGET_FILES = [
  "node_modules",
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  ".yarn",
  ".pnpm-store",
];

/**
 * Check that the files an install writes are not links that lead outside the
 * project directory.
 *
 * @param {string} projectDir Directory of the package.json that is installed
 * @returns {Object[]} Findings, each {file, key, value, reason}
 */
export function auditInstallTargetLinks(projectDir) {
  const findings = [];
  const root = realPathOfNewLocation(projectDir) ?? resolve(projectDir);
  for (const name of INSTALL_TARGET_FILES) {
    const file = join(projectDir, name);
    try {
      if (!lstatSync(file).isSymbolicLink()) {
        continue;
      }
    } catch (_err) {
      continue;
    }
    const real = realPathOfNewLocation(file);
    if (real === undefined || !isInsideDirectory(real, root)) {
      findings.push({
        file,
        key: name,
        value: "(symbolic link)",
        reason:
          "the install would write through a link that leaves the project",
      });
    }
  }
  return findings;
}

const MEMBER_WALK_LIMIT = 100000;
const MEMBER_WALK_SKIP = new Set(["node_modules", ".git"]);

/**
 * Check the directories that workspace patterns can select for links that
 * lead out of the workspace. npm 11.20.0 and pnpm 12.26.0 both follow a
 * committed link such as `packages/evil -> /elsewhere` and write a
 * `node_modules` into its target, so a pattern that is harmless as text still
 * reaches outside through such a link.
 *
 * Each pattern is walked from the part before its first wildcard, as deep as
 * the pattern can match (without limit for `**`), skipping `node_modules` and
 * `.git`. A link anywhere on that walk whose target is a directory outside the
 * workspace is a finding.
 *
 * @param {string} workspaceDir Directory the patterns are relative to
 * @param {any[]} patterns Workspace patterns
 * @param {string} file File that holds the patterns
 * @returns {Object[]} Findings, each {file, key, value, reason}
 */
export function auditWorkspaceMemberLinks(workspaceDir, patterns, file) {
  const findings = [];
  const root = realPathOfNewLocation(workspaceDir) ?? resolve(workspaceDir);
  const reported = new Set();
  const report = (linkPath, reason) => {
    if (reported.has(linkPath)) {
      return;
    }
    reported.add(linkPath);
    findings.push({
      file,
      key: "(workspace member)",
      value: relative(workspaceDir, linkPath) || ".",
      reason,
    });
  };
  const leavesWorkspace = (path) => {
    let stat;
    try {
      stat = statSync(path);
    } catch (_err) {
      // A link that does not resolve selects nothing.
      return false;
    }
    const real = realPathOfNewLocation(path);
    return stat.isDirectory() && !isInsideDirectory(real, root);
  };
  let walked = 0;
  const expandedPatterns = [];
  for (const entry of patterns ?? []) {
    if (typeof entry !== "string" || entry.trim().startsWith("!")) {
      continue;
    }
    // A pattern that is refused, or has too many alternatives, is a finding of
    // its own and is not walked.
    if (workspacePatternEscapeReason(entry)) {
      continue;
    }
    expandedPatterns.push(...expandBracePattern(entry.trim()));
  }
  for (const pattern of expandedPatterns) {
    const segments = pattern
      .trim()
      .split(/[\\/]/)
      .filter((s) => s && s !== ".");
    const firstWildcard = segments.findIndex((s) => /[*?[\]{}()!+@]/.test(s));
    const prefix =
      firstWildcard === -1 ? segments : segments.slice(0, firstWildcard);
    const rest = firstWildcard === -1 ? [] : segments.slice(firstWildcard);
    const maxDepth = rest.includes("**")
      ? Number.POSITIVE_INFINITY
      : rest.length;
    // The fixed part of the pattern, and each directory on the way to it.
    let start = workspaceDir;
    let blocked = false;
    for (const segment of prefix) {
      start = join(start, segment);
      if (leavesWorkspace(start)) {
        report(
          start,
          "a workspace pattern reaches a link that leaves the project, and the install writes node_modules into its target",
        );
        blocked = true;
        break;
      }
    }
    if (blocked || maxDepth === 0) {
      continue;
    }
    const pending = [[start, 0]];
    while (pending.length) {
      const [dir, depth] = pending.pop();
      let entries;
      try {
        entries = readdirSync(dir, { withFileTypes: true });
      } catch (_err) {
        continue;
      }
      for (const entry of entries) {
        walked += 1;
        if (walked > MEMBER_WALK_LIMIT) {
          findings.push({
            file,
            key: "(workspace member)",
            value: pattern,
            reason: `the workspace patterns reach more than ${MEMBER_WALK_LIMIT} entries, too many to check for links that leave the project`,
          });
          return findings;
        }
        if (MEMBER_WALK_SKIP.has(entry.name)) {
          continue;
        }
        const full = join(dir, entry.name);
        if (entry.isSymbolicLink()) {
          if (leavesWorkspace(full)) {
            report(
              full,
              "a workspace member is a link that leaves the project, and the install writes node_modules into its target",
            );
          }
          continue;
        }
        if (entry.isDirectory() && depth + 1 < maxDepth) {
          pending.push([full, depth + 1]);
        }
      }
    }
  }
  return findings;
}

/**
 * Check the `workspaces` field of a package.json, which npm and Yarn install,
 * for patterns and links that select directories outside the project.
 *
 * @param {string} projectDir Directory of the package.json
 * @param {Object} [packageJson] Parsed package.json
 * @returns {Object[]} Findings, each {file, key, value, reason}
 */
export function auditPackageJsonWorkspaces(projectDir, packageJson) {
  const field = packageJson?.workspaces;
  const patterns = Array.isArray(field)
    ? field
    : Array.isArray(field?.packages)
      ? field.packages
      : [];
  const file = join(projectDir, "package.json");
  const findings = [];
  for (const pattern of patterns) {
    const reason = workspacePatternEscapeReason(pattern);
    if (reason) {
      findings.push({ file, key: "workspaces", value: pattern, reason });
    }
  }
  findings.push(...auditWorkspaceMemberLinks(projectDir, patterns, file));
  return findings;
}

/**
 * The `pnpm-workspace.yaml` that pnpm would use for a directory: the nearest
 * one in the directory or above it.
 *
 * @param {string} startDir Directory pnpm runs in
 * @returns {string|undefined} Path of the file
 */
export function findPnpmWorkspaceFile(startDir) {
  let current = resolve(startDir);
  for (;;) {
    const candidate = join(current, "pnpm-workspace.yaml");
    if (safeExistsSync(candidate)) {
      return candidate;
    }
    const parent = dirname(current);
    if (parent === current) {
      return undefined;
    }
    current = parent;
  }
}

/**
 * Check the pnpm settings of a project for any that would make an install
 * write outside the project.
 *
 * The places pnpm reads, as verified on pnpm 12.26.0: `pnpm-workspace.yaml`
 * (nearest one above the project too), the files its `include` map names with
 * a `./` or `../` path (an included file with `'*'` may set any setting), and
 * `packageConfigs`. Anchors and merge keys are resolved by the YAML parser as
 * pnpm resolves them. pnpm refuses a duplicate key and so does the parser here.
 * A config dependency cannot supply a path setting (pnpm rejects it), and its
 * hooks do not run with `--ignore-pnpmfile`, so `configDependencies` is not
 * a finding. The `pnpm` field of package.json is checked as well, because
 * pnpm 10 and earlier read settings from it.
 *
 * @param {string} projectDir Directory of the package.json that is installed
 * @param {Object} [packageJson] Parsed package.json of the project
 * @returns {Object[]} Findings, each {file, key, value, reason}
 */
export function auditPnpmProjectConfig(projectDir, packageJson = undefined) {
  const findings = [];
  const manifest = join(projectDir, "package.json");
  if (isPlainObject(packageJson?.pnpm)) {
    auditPnpmSettings(
      packageJson.pnpm,
      { file: manifest, baseDir: projectDir, rootDir: projectDir },
      findings,
    );
  }
  const workspaceFile = findPnpmWorkspaceFile(projectDir);
  if (!workspaceFile) {
    return findings;
  }
  const workspaceDir = dirname(workspaceFile);
  const readSettings = (file) => {
    try {
      const parsed = parseYaml(readBoundedText(file), { merge: true });
      return isPlainObject(parsed) ? parsed : {};
    } catch (err) {
      findings.push({
        file,
        key: "(file)",
        value: "",
        reason: `the file cannot be checked: ${err?.message ?? err}`,
      });
      return undefined;
    }
  };
  const settings = readSettings(workspaceFile);
  if (!settings) {
    return findings;
  }
  auditPnpmSettings(
    settings,
    { file: workspaceFile, baseDir: workspaceDir, rootDir: workspaceDir },
    findings,
  );
  if (isPlainObject(settings.include)) {
    for (const source of Object.keys(settings.include)) {
      // A source that is not a path names a config dependency. A path may be
      // written with Windows separators.
      const slashed = source.replaceAll("\\", "/");
      if (
        !slashed.startsWith("./") &&
        !slashed.startsWith("../") &&
        !isAbsolute(source) &&
        !win32.isAbsolute(source)
      ) {
        continue;
      }
      const includeFile = resolve(workspaceDir, slashed);
      const real = realPathOfNewLocation(includeFile);
      const root = realPathOfNewLocation(workspaceDir);
      if (
        (win32.isAbsolute(source) && !isAbsolute(source)) ||
        real === undefined ||
        !isInsideDirectory(real, root)
      ) {
        findings.push({
          file: workspaceFile,
          key: "include",
          value: source,
          reason: "the included file is outside the project directory",
        });
        continue;
      }
      if (!safeExistsSync(includeFile)) {
        continue;
      }
      const included = readSettings(includeFile);
      if (included) {
        auditPnpmSettings(
          included,
          {
            file: includeFile,
            baseDir: dirname(includeFile),
            rootDir: workspaceDir,
          },
          findings,
        );
      }
    }
  }
  return findings;
}

/**
 * Split one line of a Yarn 1 `.yarnrc` into the tokens Yarn's own reader
 * produces: a double-quoted string (JSON-decoded), a word, a comma or a colon.
 * A word is the text up to a space, comma or colon and starts with a letter,
 * digit, `/`, `.` or `-`. A `#` that starts a token begins a comment.
 *
 * @param {string} line One line, without its line break
 * @returns {{type: string, value?: string}[]|undefined} The tokens, or
 *   undefined when the line holds text that Yarn does not read as a token
 */
function tokenizeYarnrcLine(line) {
  const tokens = [];
  let i = 0;
  while (i < line.length) {
    const ch = line[i];
    if (ch === " ") {
      i++;
    } else if (ch === "#") {
      break;
    } else if (ch === ",") {
      tokens.push({ type: "comma" });
      i++;
    } else if (ch === ":") {
      tokens.push({ type: "colon" });
      i++;
    } else if (ch === '"') {
      let end = i + 1;
      while (end < line.length && line[end] !== '"') {
        end += line[end] === "\\" ? 2 : 1;
      }
      if (end >= line.length) {
        return undefined;
      }
      try {
        tokens.push({
          type: "string",
          value: JSON.parse(line.slice(i, end + 1)),
        });
      } catch (_err) {
        return undefined;
      }
      i = end + 1;
    } else if (/^[A-Za-z0-9/.-]$/.test(ch)) {
      let end = i;
      while (end < line.length && !" ,:".includes(line[end])) {
        end++;
      }
      tokens.push({ type: "string", value: line.slice(i, end) });
      i = end;
    } else {
      return undefined;
    }
  }
  return tokens;
}

/**
 * The name a `.yarnrc` option has once Yarn has removed the `--` and the
 * command prefixes that it accepts: `--install.modules-folder`,
 * `--*.modules-folder` and `modules-folder` are one option.
 *
 * @param {string} key Key as written
 * @returns {string} Key without the prefixes
 */
function yarnrcOptionName(key) {
  let name = key.startsWith("--") ? key.slice(2) : key;
  for (;;) {
    const dot = name.indexOf(".");
    if (dot <= 0) {
      return name;
    }
    name = name.slice(dot + 1);
  }
}

/**
 * Read the `.yarnrc` of Yarn 1 as Yarn does: `key value`, `key "value"`,
 * `key: value`, `"key" "value"` and `key1, key2 value` lines, with `#`
 * comments. A key is returned under the option name Yarn derives from it.
 * A line that does not have that shape is returned in `unreadable`, because
 * whatever Yarn makes of it is not known.
 *
 * @param {string} content File content
 * @returns {{entries: {key: string, value: string}[], unreadable: string[]}}
 *   The settings, and the lines that could not be read
 */
export function parseYarnrc(content) {
  const entries = [];
  const unreadable = [];
  for (const line of content.split(/\r\n|\r|\n/)) {
    const tokens = tokenizeYarnrcLine(line);
    if (tokens === undefined) {
      unreadable.push(line);
      continue;
    }
    if (!tokens.length) {
      continue;
    }
    const keys = [];
    let index = 0;
    for (;;) {
      if (tokens[index]?.type !== "string") {
        break;
      }
      keys.push(tokens[index].value);
      index++;
      if (tokens[index]?.type === "comma") {
        index++;
        continue;
      }
      break;
    }
    if (tokens[index]?.type === "colon") {
      index++;
    }
    const valueToken = tokens[index];
    if (
      !keys.length ||
      valueToken?.type !== "string" ||
      tokens.length !== index + 1
    ) {
      unreadable.push(line);
      continue;
    }
    for (const key of keys) {
      entries.push({ key: yarnrcOptionName(key), value: valueToken.value });
    }
  }
  return { entries, unreadable };
}

/**
 * Yarn settings, compared as PNPM_LOCATION_KEYS are, that send requests
 * through a proxy or choose the certificates the install trusts. They are in
 * the spelling of Yarn 1 (`.yarnrc`, `.npmrc`) and of Yarn 2 and later
 * (`.yarnrc.yml`).
 *
 * @type {Set<string>}
 */
export const YARN_NETWORK_KEYS = new Set([
  "httpproxy",
  "httpsproxy",
  "proxy",
  "noproxy",
  "strictssl",
  "enablestrictssl",
  "ca",
  "cafile",
  "cafilepath",
  "httpscafilepath",
  "httpscertfilepath",
  "httpskeyfilepath",
  "cert",
  "key",
  "localaddress",
  "unsafehttpwhitelist",
  "networksettings",
]);

/**
 * Audit Yarn settings that were read from a file, for settings that move the
 * install, send requests elsewhere or load code.
 *
 * @param {string} file File the settings came from
 * @param {Object} settings Setting name to value, for a mapping
 * @param {string} projectDir Directory that location values must stay in
 * @param {Object[]} findings Collects {file, key, value, reason}
 * @param {Object} [options] Options
 * @param {boolean} [options.berry] The file is a `.yarnrc.yml`
 */
function auditYarnSettings(file, settings, projectDir, findings, options = {}) {
  for (const [key, value] of Object.entries(settings)) {
    const name = normalizeSettingName(key);
    // Yarn 2 and later load each plugin as code at startup, before and
    // whatever --ignore-scripts says.
    if (
      options.berry &&
      name === "plugins" &&
      Array.isArray(value) &&
      value.length
    ) {
      findings.push({
        file,
        key,
        value: value
          .map((p) => (isPlainObject(p) ? p.path || p.spec : p))
          .join(", "),
        reason: "Yarn loads the plugins as code when it starts",
      });
      continue;
    }
    if (YARN_NETWORK_KEYS.has(name)) {
      findings.push({ file, key, value, reason: NETWORK_KEY_REASON });
      continue;
    }
    if (name === "registry") {
      const insecure = insecureRegistryReason(value, { strict: true });
      const reason = insecure ?? disallowedRegistryReason(value);
      if (reason) {
        findings.push({
          file,
          key,
          value: registryOrigin(value),
          reason,
          skip: !insecure,
        });
      }
      continue;
    }
    if (name === "npmregistryserver") {
      findings.push(berryRegistryFinding(file, key, value));
      continue;
    }
    if (options.berry && name === "npmscopes" && isPlainObject(value)) {
      for (const scopeSettings of Object.values(value)) {
        if (!isPlainObject(scopeSettings)) {
          continue;
        }
        for (const [scopeKey, scopeValue] of Object.entries(scopeSettings)) {
          if (normalizeSettingName(scopeKey) === "npmregistryserver") {
            findings.push(berryRegistryFinding(file, scopeKey, scopeValue));
          }
        }
      }
      continue;
    }
    if (!YARN_LOCATION_KEYS.has(name)) {
      continue;
    }
    const reason = locationEscapeReason(value, projectDir, projectDir);
    if (reason) {
      findings.push({ file, key, value, reason });
    }
  }
}

/**
 * Check the Yarn settings of a project for any that would make an install
 * write outside the project, send the operator's token through a proxy or to a
 * plain http registry, or load code. `.yarnrc` is read as Yarn 1.22.22 reads it
 * (see parseYarnrc) and a line that cannot be read is a finding. A
 * `.yarnrc.yml` that begins with the `# yarn lockfile v1` header is read by
 * Yarn 2 and later with that same reader, so it is checked the same way, and a
 * `.yarnrc.yml` that is not a mapping is a finding. `.yarnrc.yml` uses the
 * setting names of Yarn 2 and later, which are not verified here beyond the
 * proxy, certificate and registry settings.
 *
 * @param {string} projectDir Directory of the package.json that is installed
 * @param {Object} [options] Options
 * @param {Set<string>} [options.skipFiles] Resolved paths of files that are not
 *   audited, such as the operator's own configuration
 * @param {Set<string>} [options.trustedHosts] Registry hosts the operator
 *   configured (see operatorRegistries)
 * @returns {Object[]} Findings, each {file, key, value, reason}
 */
export function auditYarnProjectConfig(projectDir, options = {}) {
  const findings = [];
  const unreadableLine = (file, line) => ({
    file,
    key: "(line)",
    value: line.trim().slice(0, 80),
    reason: "the line cannot be read the way Yarn reads it",
  });
  const checkLegacy = (file, text) => {
    const { entries, unreadable } = parseYarnrc(text);
    for (const { key, value } of entries) {
      auditYarnSettings(file, { [key]: value }, projectDir, findings);
    }
    for (const line of unreadable) {
      findings.push(unreadableLine(file, line));
    }
  };
  for (const name of [".yarnrc", ".yarnrc.yml"]) {
    const file = join(projectDir, name);
    if (options.skipFiles?.has(resolve(file)) || !safeExistsSync(file)) {
      continue;
    }
    try {
      const text = readBoundedText(file);
      if (name === ".yarnrc") {
        checkLegacy(file, text);
        continue;
      }
      if (/^\s*#\s*yarn lockfile v1/i.test(text)) {
        checkLegacy(file, text);
        continue;
      }
      const settings = parseYaml(text, { merge: true });
      if (isPlainObject(settings)) {
        auditYarnSettings(file, settings, projectDir, findings, {
          berry: true,
        });
        const reported = new Set(findings.map((finding) => finding.key));
        const references = berryReferenceFindings(
          settings,
          options.trustedHosts ?? new Set([registryHost(PUBLIC_REGISTRY)]),
          (top) =>
            reported.has(top) ||
            YARN_LOCATION_KEYS.has(normalizeSettingName(top)) ||
            YARN_NETWORK_KEYS.has(normalizeSettingName(top)) ||
            top === "npmRegistryServer",
        );
        findings.push(...references.map((finding) => ({ file, ...finding })));
      } else if (settings !== null && settings !== undefined) {
        findings.push({
          file,
          key: "(file)",
          value: "",
          reason: "the file is not a mapping of settings",
        });
      }
    } catch (err) {
      findings.push({
        file,
        key: "(file)",
        value: "",
        reason: `the file cannot be checked: ${err?.message ?? err}`,
      });
    }
  }
  return findings;
}

/**
 * Check the project `.npmrc` before an install and report what has to change.
 *
 * - A key on the npm blocklist, a key that is not written the way npm decodes
 *   it (see decodeNpmrcKey), a proxy or TLS key under a registry or scope
 *   prefix, and a location key whose value leaves the project are findings.
 * - A `registry` or `@scope:registry` value that is a plain http URL is a
 *   finding, because the operator's token would travel in cleartext, and so is
 *   one whose host CDXGEN_ALLOWED_HOSTS does not name.
 * - A reference to an environment variable is a finding, except in a
 *   credential for a registry the operator configured (see registryTrust).
 * - The plain proxy and TLS keys are not findings for npm, which gets the
 *   operator's values instead; they are returned in `operatorKeys`, together
 *   with the OPERATOR_NPMRC_POLICY_KEYS the file names.
 * - For pnpm the pnpm location keys apply, as pnpm 10 and earlier read them
 *   from `.npmrc`; pnpm 12 ignores them there. Yarn 1 reads its location keys
 *   (`cache-folder`, `yarn-offline-mirror`, ...) from `.npmrc` as well as from
 *   `.yarnrc`, so they apply for Yarn (see auditYarnProjectConfig).
 *
 * @param {string} npmrcFile Path of the .npmrc
 * @param {string} pkgMgr npm, pnpm or yarn
 * @param {Object} [options] Options
 * @param {Object} [options.parsed] The parsed file, when the caller has it
 * @param {string} [options.basePath] Directory the package manager runs in. A
 *   relative location value is checked as resolved from the directory of the
 *   file and from this directory, and either may not leave its project.
 * @param {Set<string>} [options.trustedHosts] Registry hosts the operator
 *   configured (see operatorRegistries)
 * @returns {{findings: Object[], operatorKeys: string[]}} What was found
 */
export function auditNpmrcFile(npmrcFile, pkgMgr, options = {}) {
  const findings = [];
  const replaced = new Set();
  const dir = dirname(npmrcFile);
  const basePath = options.basePath ? resolve(options.basePath) : dir;
  const parsed = options.parsed ?? {};
  const references = new Map(
    npmrcReferenceFindings(parsed, {
      trustedHosts: options.trustedHosts,
      defaultRegistry: parsed.registry,
    }).map((finding) => [finding.key, finding]),
  );
  for (const [key, value] of Object.entries(parsed)) {
    // pnpm before 12 and Yarn 1 read the proxy and TLS keys from .npmrc and
    // send the operator's token through them. `noproxy` only lists hosts that
    // skip the proxy, so it is no finding for them.
    if (
      isBlockedNpmrcKey(key, {
        operatorKeysReplaced: pkgMgr === "npm",
        exemptOperatorKeys: ["noproxy"],
      })
    ) {
      findings.push({
        file: npmrcFile,
        key,
        value,
        reason: isOperatorNetworkKey(key)
          ? NETWORK_KEY_REASON
          : "the setting changes which program runs or where it installs",
      });
      continue;
    }
    const names = decodeNpmrcKey(key).names;
    // Judged before any check that would expand the value for its message.
    if (references.has(key)) {
      findings.push({ file: npmrcFile, ...references.get(key) });
      continue;
    }
    if (pkgMgr === "npm") {
      for (const name of operatorNpmrcKeys(key)) {
        replaced.add(name);
      }
    }
    const registry = names.some(
      (name) =>
        name === "registry" ||
        (name.startsWith("@") && name.endsWith(":registry")),
    );
    if (registry) {
      const insecure = insecureRegistryReason(value, {
        strict: pkgMgr !== "npm",
      });
      const reason = insecure ?? firstDisallowedRegistryReason(value);
      if (reason) {
        findings.push({
          file: npmrcFile,
          key,
          value: registryOrigin(value),
          reason,
          skip: !insecure,
        });
        continue;
      }
    }
    for (const candidate of names) {
      const normalized = normalizeSettingName(candidate);
      const location =
        pkgMgr === "npm"
          ? NPM_LOCATION_KEYS.has(candidate)
          : pkgMgr === "pnpm"
            ? PNPM_LOCATION_KEYS.has(normalized)
            : pkgMgr === "yarn" && YARN_LOCATION_KEYS.has(normalized);
      if (!location) {
        continue;
      }
      const locationValue = Array.isArray(value) ? value.join(",") : value;
      const reason =
        locationEscapeReason(locationValue, dir, dir) ??
        (basePath === dir
          ? undefined
          : locationEscapeReason(locationValue, basePath, basePath));
      if (reason) {
        findings.push({ file: npmrcFile, key, value, reason });
      }
      break;
    }
  }
  return { findings, operatorKeys: [...replaced] };
}

/**
 * Directories whose `.npmrc`, `.yarnrc` and `.yarnrc.yml` the package manager
 * reads when it runs in `basePath`.
 *
 * - npm reads the `.npmrc` of the project and of the workspace root (a
 *   `package.json` with `workspaces` above the project).
 * - pnpm reads the `.npmrc` of the project and of the directory of the
 *   `pnpm-workspace.yaml` it finds.
 * - Yarn reads every `.yarnrc`, `.yarnrc.yml` and `.npmrc` from the filesystem
 *   root down to the project, so every ancestor directory is listed. The
 *   operator's own files, in the home directory, are not audited, unless the
 *   home directory is inside the scan root. The same holds for the `.npmrc` of
 *   the home directory with npm.
 *
 * @param {string} basePath Directory of the package.json that is installed
 * @param {string} pkgMgr npm, pnpm or yarn
 * @param {Object} [options] Options
 * @param {string} [options.scanRoot] The directory the scan started in
 * @param {string} [options.homeDir] The operator's home directory, defaulting
 *   to the home directory of the current user
 * @returns {{directories: string[], workspaceRoots: string[], skipFiles:
 *   Set<string>}} The directories to audit, the workspace roots among those
 *   the install reads, and the operator's files that are not audited
 */
function installConfigDirectories(basePath, pkgMgr, options = {}) {
  const start = resolve(basePath);
  const scanRoot = options.scanRoot ? resolve(options.scanRoot) : start;
  const home = resolve(options.homeDir ?? homedir());
  const skipFiles = new Set();
  if (!isInsideDirectory(home, scanRoot)) {
    const names =
      pkgMgr === "yarn" ? [".npmrc", ".yarnrc", ".yarnrc.yml"] : [".npmrc"];
    for (const name of names) {
      skipFiles.add(join(home, name));
    }
  }
  const userConfig = readEnvironmentVariable("npm_config_userconfig");
  if (userConfig) {
    skipFiles.add(resolve(userConfig));
  }
  const directories = [start];
  const workspaceRoots = [];
  const addDirectory = (dir) => {
    if (!directories.includes(dir)) {
      directories.push(dir);
    }
  };
  let current = start;
  for (;;) {
    const parent = dirname(current);
    if (parent === current) {
      break;
    }
    current = parent;
    if (pkgMgr === "yarn") {
      addDirectory(current);
    }
    if (pkgMgr === "pnpm") {
      continue;
    }
    const manifestFile = join(current, "package.json");
    let isWorkspaceRoot = false;
    try {
      isWorkspaceRoot = Boolean(
        JSON.parse(readBoundedText(manifestFile))?.workspaces,
      );
    } catch (err) {
      // A package.json that is not JSON is no workspace root for npm or Yarn
      // either, but one that exists and cannot be read within the size limit
      // may be, and is audited (and refused) as one.
      isWorkspaceRoot =
        !(err instanceof SyntaxError) && safeExistsSync(manifestFile);
    }
    if (isWorkspaceRoot) {
      workspaceRoots.push(current);
      addDirectory(current);
    }
  }
  if (pkgMgr === "pnpm") {
    const workspaceFile = findPnpmWorkspaceFile(start);
    if (workspaceFile) {
      const dir = dirname(workspaceFile);
      workspaceRoots.push(dir);
      addDirectory(dir);
    }
  }
  return { directories, workspaceRoots, skipFiles };
}

/**
 * Audit every file that can change a JavaScript install of the project in
 * `basePath`, before the package manager runs: the `.npmrc` of the project and
 * of every directory the install reads (see installConfigDirectories), the
 * Yarn and pnpm settings, the `workspaces` of the project and of the
 * workspace root, and the links the install writes through.
 *
 * npm and pnpm use the `.npmrc` and workspace of the root when the project is
 * a workspace member, and Yarn reads the files of every directory from the
 * filesystem root down, so a project is not safe because its own directory is
 * clean.
 *
 * @param {string} basePath Directory of the package.json that is installed
 * @param {string} pkgMgr npm, pnpm or yarn
 * @param {Object} [options] Options
 * @param {string} [options.scanRoot] The directory the scan started in
 * @param {string} [options.homeDir] The operator's home directory, whose
 *   configuration files are not audited; defaults to the user's home directory
 * @param {Object} [options.packageJson] Parsed package.json of the project
 * @returns {{findings: Object[], operatorKeys: string[],
 *   withholdCredentials: boolean}} What was found, the settings of the .npmrc
 *   files that the operator's values replace, and whether the project names a
 *   registry the operator has not configured
 */
export function auditJavaScriptInstallConfig(basePath, pkgMgr, options = {}) {
  const findings = [];
  const operatorKeys = new Set();
  const { directories, workspaceRoots, skipFiles } = installConfigDirectories(
    basePath,
    pkgMgr,
    options,
  );
  const { trustedHosts } = operatorRegistries({
    scanRoot: options.scanRoot ?? basePath,
    homeDir: options.homeDir,
  });
  // The registry variables of the operator outrank a project's default one.
  const hasDefaultOverride = Boolean(
    readEnvironmentVariable("npm_config_registry") ||
      readEnvironmentVariable("NPM_CONFIG_REGISTRY"),
  );
  const projectRegistries = [];
  for (const dir of directories) {
    const npmrcFile = join(dir, ".npmrc");
    if (!skipFiles.has(resolve(npmrcFile)) && safeExistsSync(npmrcFile)) {
      try {
        const parsed = parseNpmrc(readBoundedText(npmrcFile));
        projectRegistries.push(
          ...Object.entries(parsed)
            .filter(
              ([key]) =>
                key.endsWith(":registry") ||
                (key === "registry" && !hasDefaultOverride),
            )
            .map(([, value]) => value),
        );
        const audit = auditNpmrcFile(npmrcFile, pkgMgr, {
          parsed,
          basePath,
          trustedHosts,
        });
        findings.push(...audit.findings);
        for (const key of audit.operatorKeys) {
          operatorKeys.add(key);
        }
      } catch (err) {
        // The package manager reads a file cdxgen could not check, such as
        // one over the size limit, so the install does not run.
        findings.push({
          file: npmrcFile,
          key: "(file)",
          value: "",
          reason: `the file cannot be checked: ${err?.message ?? err}`,
        });
      }
    }
    if (pkgMgr === "yarn") {
      findings.push(
        ...auditYarnProjectConfig(dir, { skipFiles, trustedHosts }),
      );
      const yarnrc = join(dir, ".yarnrc");
      if (!hasDefaultOverride && !skipFiles.has(resolve(yarnrc))) {
        projectRegistries.push(...yarnrcRegistries(yarnrc));
      }
    }
  }
  const resolvedBase = resolve(basePath);
  const targets = new Set([resolvedBase, ...workspaceRoots]);
  for (const dir of targets) {
    findings.push(...auditInstallTargetLinks(dir));
  }
  if (pkgMgr === "pnpm") {
    findings.push(...auditPnpmProjectConfig(basePath, options.packageJson));
  }
  if (pkgMgr === "npm" || pkgMgr === "yarn") {
    findings.push(...auditPackageJsonWorkspaces(basePath, options.packageJson));
    for (const dir of workspaceRoots) {
      let manifest;
      const manifestFile = join(dir, "package.json");
      try {
        manifest = JSON.parse(readBoundedText(manifestFile));
      } catch (err) {
        findings.push({
          file: manifestFile,
          key: "(file)",
          value: "",
          reason: `the file cannot be checked: ${err?.message ?? err}`,
        });
        continue;
      }
      findings.push(...auditPackageJsonWorkspaces(dir, manifest));
    }
  }
  const withholdCredentials = projectRegistries.some(
    (value) => !trustedHosts.has(registryHost([value].flat()[0])),
  );
  return {
    findings,
    operatorKeys: [...operatorKeys],
    withholdCredentials,
  };
}

/** The registries a project `.yarnrc` names, none when it cannot be read. */
function yarnrcRegistries(file) {
  try {
    if (!safeExistsSync(file)) {
      return [];
    }
    return parseYarnrc(readBoundedText(file))
      .entries.filter(
        ({ key }) => key === "registry" || key.endsWith(":registry"),
      )
      .map(({ value }) => value);
  } catch (_err) {
    // auditYarnProjectConfig refuses a file it cannot read.
    return [];
  }
}

/**
 * Check the `.npmrc` files that `rush install` hands to the package manager it
 * starts, for references to environment variables and for hosts that
 * CDXGEN_ALLOWED_HOSTS does not name.
 *
 * @param {string} rushDir Directory of rush.json
 * @param {Object} [options] Options
 * @param {string} [options.homeDir] The operator's home directory
 * @returns {Object[]} Findings, each {file, key, value, reason}
 */
export function auditRushRegistryConfig(rushDir, options = {}) {
  const { trustedHosts } = operatorRegistries({
    scanRoot: rushDir,
    homeDir: options.homeDir,
  });
  const configDir = join(rushDir, "common", "config");
  const directories = [join(configDir, "rush")];
  try {
    for (const name of readdirSync(join(configDir, "subspaces"))) {
      directories.push(join(configDir, "subspaces", name));
    }
  } catch (_err) {
    // A project without subspaces.
  }
  const findings = [];
  for (const dir of directories) {
    for (const name of [".npmrc", ".npmrc-publish"]) {
      const file = join(dir, name);
      if (!safeExistsSync(file)) {
        continue;
      }
      try {
        const parsed = parseNpmrc(readBoundedText(file));
        for (const finding of npmrcReferenceFindings(parsed, {
          trustedHosts,
          defaultRegistry: parsed.registry,
        })) {
          findings.push({ file, ...finding });
        }
        for (const [key, value] of Object.entries(parsed)) {
          if (key !== "registry" && !key.endsWith(":registry")) {
            continue;
          }
          const reason = disallowedRegistryReason([value].flat()[0]);
          if (reason) {
            findings.push({
              file,
              key,
              value: "(not shown)",
              reason,
              skip: true,
            });
          }
        }
      } catch (err) {
        findings.push({
          file,
          key: "(file)",
          value: "",
          reason: `the file cannot be checked: ${err?.message ?? err}`,
        });
      }
    }
  }
  return findings;
}
