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
  defaultCaCertificates,
  isBlockedNpmrcKey,
  npmOperatorConfigEnv,
  npmrcKeyCandidates,
  operatorNpmrcKeys,
  parseNpmrc,
} from "./npmrc.js";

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
 * @returns {Object} Environment for the child process
 */
export function hardenedInstallEnv(pkgMgr, options = {}) {
  const env = { ...(options.env ?? process.env), ...TOOL_VERSION_ENV };
  if (pkgMgr === "npm") {
    Object.assign(env, options.extraEnv, {
      npm_config_node_options: " ",
      npm_config_install_strategy: "hoisted",
    });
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
 * @param {string[]} operatorKeys Settings the project .npmrc names that the
 *   operator's values replace (see npmOperatorConfigEnv)
 * @param {Object} [options] Options
 * @param {string} [options.gitCommand] The git executable npm may run
 * @param {Object} [options.env] Environment to start from
 * @returns {{env: Object, cleanup: function(): void}} The environment, and a
 *   function that removes the temporary files made for it
 */
export function npmInstallEnvironment(operatorKeys, options = {}) {
  let caDir;
  const extraEnv = operatorKeys?.length
    ? npmOperatorConfigEnv(operatorKeys, {
        userConfig: readOperatorNpmrc(),
        nullDevice: devNull,
        defaultCaFile: () => {
          caDir = mkdtempSync(join(tmpdir(), "cdxgen-npm-ca-"));
          return writeDefaultCaFile(caDir);
        },
      })
    : {};
  return {
    env: hardenedInstallEnv("npm", {
      env: options.env,
      extraEnv,
      gitCommand: options.gitCommand,
    }),
    cleanup() {
      if (caDir) {
        rmSync(caDir, { recursive: true, force: true });
        caDir = undefined;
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
 * @param {Object[]} findings From the audit functions, each {file, key, value, reason}
 * @param {string} pkgMgr Package manager that would run
 * @param {string} installCommand The install command that would run
 */
export function refuseDangerousConfiguration(findings, pkgMgr, installCommand) {
  if (!findings.length) {
    return;
  }
  const [first] = findings;
  for (const finding of findings) {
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
 * Why a pnpm workspace `packages` pattern selects projects outside the
 * workspace, or undefined. pnpm installs every selected project, which writes
 * its `node_modules`, so `../sibling` reaches outside. A `..` after a wildcard
 * cannot be resolved without listing the disk and is refused.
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
  if (statSync(file).size > MAX_CONFIG_BYTES) {
    throw new Error("the file is larger than 1 MiB");
  }
  recordSensitiveFileRead(file, { label: "package manager configuration" });
  return readFileSync(file, "utf-8");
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
  for (const pattern of patterns ?? []) {
    if (typeof pattern !== "string" || pattern.trim().startsWith("!")) {
      continue;
    }
    if (workspacePatternEscapeReason(pattern)) {
      continue;
    }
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
      // A source that is not a path names a config dependency.
      if (
        !source.startsWith("./") &&
        !source.startsWith("../") &&
        !isAbsolute(source) &&
        !win32.isAbsolute(source)
      ) {
        continue;
      }
      const includeFile = resolve(workspaceDir, source);
      const real = realPathOfNewLocation(includeFile);
      const root = realPathOfNewLocation(workspaceDir);
      if (real === undefined || !isInsideDirectory(real, root)) {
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
 * Read the `.yarnrc` of Yarn 1: one `key value` or `key "value"` per line.
 *
 * @param {string} content File content
 * @returns {Object} Settings
 */
function parseYarnrc(content) {
  const result = {};
  for (const rawLine of content.split(/\r\n|\r|\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const match = /^(--)?(\S+)\s+(.*)$/.exec(line);
    if (!match) {
      continue;
    }
    let value = match[3].trim();
    if (
      value.length >= 2 &&
      (value.startsWith('"') || value.startsWith("'")) &&
      value.endsWith(value[0])
    ) {
      value = value.slice(1, -1);
    }
    result[match[2]] = value;
  }
  return result;
}

/**
 * Check the Yarn settings of a project for any that would make an install
 * write outside the project. `.yarnrc` is verified against Yarn 1.22.22
 * (`cache-folder` and `modules-folder` escaped). `.yarnrc.yml` uses the same
 * check on the setting names of Yarn 2 and later, which is not verified here.
 *
 * @param {string} projectDir Directory of the package.json that is installed
 * @returns {Object[]} Findings, each {file, key, value, reason}
 */
export function auditYarnProjectConfig(projectDir) {
  const findings = [];
  const check = (file, settings) => {
    for (const [key, value] of Object.entries(settings)) {
      const name = normalizeSettingName(key);
      // Yarn 2 and later load each plugin as code at startup, before and
      // whatever --ignore-scripts says.
      if (
        file.endsWith(".yml") &&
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
      if (!YARN_LOCATION_KEYS.has(name)) {
        continue;
      }
      const reason = locationEscapeReason(value, projectDir, projectDir);
      if (reason) {
        findings.push({ file, key, value, reason });
      }
    }
  };
  for (const [name, parse] of [
    [".yarnrc", parseYarnrc],
    [".yarnrc.yml", (text) => parseYaml(text, { merge: true })],
  ]) {
    const file = join(projectDir, name);
    if (!safeExistsSync(file)) {
      continue;
    }
    try {
      const settings = parse(readBoundedText(file));
      if (isPlainObject(settings)) {
        check(file, settings);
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
 * - A key on the npm blocklist, a proxy or TLS key under a registry or scope
 *   prefix, and a location key whose value leaves the project are findings.
 * - The plain proxy and TLS keys are not findings for npm, which gets the
 *   operator's values instead; they are returned in `operatorKeys`.
 * - For pnpm the pnpm location keys apply, as pnpm 10 and earlier read them
 *   from `.npmrc`; pnpm 12 ignores them there. Yarn keeps its own settings in
 *   `.yarnrc` (see auditYarnProjectConfig).
 *
 * @param {string} npmrcFile Path of the .npmrc
 * @param {string} pkgMgr npm, pnpm or yarn
 * @param {Object} [options] Options
 * @param {Object} [options.parsed] The parsed file, when the caller has it
 * @returns {{findings: Object[], operatorKeys: string[]}} What was found
 */
export function auditNpmrcFile(npmrcFile, pkgMgr, options = {}) {
  const findings = [];
  const replaced = new Set();
  const dir = dirname(npmrcFile);
  for (const [key, value] of Object.entries(options.parsed ?? {})) {
    if (isBlockedNpmrcKey(key, { operatorKeysReplaced: pkgMgr === "npm" })) {
      findings.push({
        file: npmrcFile,
        key,
        value,
        reason: "the setting changes which program runs or where it installs",
      });
      continue;
    }
    if (pkgMgr === "npm") {
      for (const name of operatorNpmrcKeys(key)) {
        replaced.add(name);
      }
    }
    for (const candidate of npmrcKeyCandidates(key)) {
      const location =
        pkgMgr === "npm"
          ? NPM_LOCATION_KEYS.has(candidate)
          : pkgMgr === "pnpm" &&
            PNPM_LOCATION_KEYS.has(normalizeSettingName(candidate));
      if (!location) {
        continue;
      }
      const reason = locationEscapeReason(
        Array.isArray(value) ? value.join(",") : value,
        dir,
        dir,
      );
      if (reason) {
        findings.push({ file: npmrcFile, key, value, reason });
      }
      break;
    }
  }
  return { findings, operatorKeys: [...replaced] };
}
