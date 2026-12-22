// Running a locally installed bun for a project that has no text lockfile.
//
// The project is untrusted, so bun never runs in it. What bun needs is copied
// to a private temporary directory, the registry settings are rewritten into
// files cdxgen writes itself, and scripts stay disabled.

import { closeSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import {
  basename,
  delimiter,
  dirname,
  join,
  relative,
  resolve,
  sep,
} from "node:path";
import process from "node:process";

import {
  DEBUG_MODE,
  isAllowedHttpHost,
  isDryRun,
  isSecureMode,
  readEnvironmentVariable,
  recordSensitiveFileRead,
} from "../core/activity.js";
import { openRegularFile, realPathWithin } from "../core/boundedFile.js";
import {
  getAllFiles,
  getTmpDir,
  isAllowedCommand,
  safeCopyFileSync,
  safeExistsSync,
  safeMkdirSync,
  safeMkdtempSync,
  safeRmSync,
  safeSpawnSync,
  TIMEOUT_MS,
} from "../core/fs.js";
import { findOnPath } from "../core/invocation.js";
import { isPathInsideProject } from "../core/lockPaths.js";
import { redactPackageManagerOutput } from "../core/outputRedaction.js";
import { isWin } from "../core/paths.js";
import { isDependencyInstallAllowed } from "../core/projectTooling.js";
import { parseToml } from "../core/toml.js";
import {
  insecureRegistryReason,
  workspacePatternEscapeReason,
} from "../parsers/installHardening.js";
import { decodeNpmrcKey, parseNpmrc } from "../parsers/npmrc.js";
import { readProjectFile } from "./bunutils.js";

/** The command that writes a text lockfile for a project that has none. */
export const BUN_LOCK_COMMAND =
  "bun install --lockfile-only --save-text-lockfile";

const MAX_COPIED_TEXT_BYTES = 5 * 1024 * 1024;
const MAX_COPIED_BINARY_BYTES = 100 * 1024 * 1024;
const MAX_COPIED_MANIFESTS = 5000;
const CONVERSION_TIMEOUT_MS = 120_000;
// Nothing listens on port 1, so a bun older than `--offline` cannot download
// anything either.
const UNREACHABLE_PROXY = "http://127.0.0.1:1";
const DEFAULT_REGISTRY = "https://registry.npmjs.org/";
// bun takes these over the default registry of a project.
const REGISTRY_VARIABLES = [
  "BUN_CONFIG_REGISTRY",
  "npm_config_registry",
  "NPM_CONFIG_REGISTRY",
];

// A token of the operator that names no registry, which bun sends to whatever
// default registry the project names.
const REGISTRYLESS_TOKEN =
  /^(bun_config_token|npm_config_(token|username|_auth|_authtoken|_password))$/iu;

// The lockfiles that make a project another package manager's, or that already
// say what bun installed.
const LOCKFILE_NAMES = [
  "bun.lock",
  "bun.lockb",
  "package-lock.json",
  "npm-shrinkwrap.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "deno.lock",
];

const DEPENDENCY_FIELDS = [
  "dependencies",
  "devDependencies",
  "optionalDependencies",
  "peerDependencies",
  "overrides",
  "resolutions",
];

// Environment files of a project that could name a registry for bun.
const ENV_FILES = [
  ".env",
  ".env.local",
  ".env.development",
  ".env.production",
  ".env.test",
];

function parseJson(text) {
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === "object" ? parsed : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The bun executable to run for a `bun` found on PATH. On Windows an
 * npm-installed bun is a `bun.cmd` shim, which cannot be started without a
 * shell, so the `bun.exe` of the package behind it is used.
 *
 * @param {string|undefined} found File found on PATH
 * @returns {string|undefined} The executable, or undefined
 */
export function resolveBunExecutable(found) {
  if (!found || !/\.(cmd|bat|ps1)$/iu.test(found)) {
    return found;
  }
  const executable = join(
    dirname(found),
    "node_modules",
    "bun",
    "bin",
    "bun.exe",
  );
  return safeExistsSync(executable) ? executable : undefined;
}

/**
 * The bun to run: one found on PATH outside the scanned project, version 1.2
 * or later. It is started by its full path, or by name with its directory put
 * first on PATH when CDXGEN_ALLOWED_COMMANDS lists only the name.
 *
 * @returns {{command: string, env: Object}|{reason: string}}
 */
function findBun(projectDir, env) {
  const notFound = { reason: "bun 1.2 or newer was not found on PATH" };
  const bun = resolveBunExecutable(findOnPath("bun"));
  if (!bun || realPathWithin(bun, projectDir)) {
    return notFound;
  }
  let command = bun;
  let commandEnv = env;
  if (!isAllowedCommand(bun)) {
    if (!isAllowedCommand("bun")) {
      return { reason: "bun is not in CDXGEN_ALLOWED_COMMANDS" };
    }
    const pathKey =
      Object.keys(env).find((key) => key.toUpperCase() === "PATH") || "PATH";
    command = "bun";
    commandEnv = {
      ...env,
      [pathKey]: [dirname(bun), env[pathKey]].filter(Boolean).join(delimiter),
    };
  }
  const result = safeSpawnSync(command, ["--version"], {
    cwd: getTmpDir(),
    env: commandEnv,
    timeout: CONVERSION_TIMEOUT_MS,
  });
  const [major, minor] = String(result.stdout || "")
    .trim()
    .split(".")
    .map(Number);
  return major > 1 || (major === 1 && minor >= 2)
    ? { command, env: commandEnv }
    : notFound;
}

/**
 * Copy a regular file of the project into the temporary directory, when it
 * stays inside the project and is under the size cap.
 */
function copyProjectFile(projectDir, targetDir, path, maxBytes) {
  const source = resolve(projectDir, path);
  // Windows looks for a command in the working directory first, so no file of
  // the project may take bun's name there.
  if (
    !isPathInsideProject(source, projectDir) ||
    /^bun(\.(exe|com|cmd|bat))?$/iu.test(basename(source))
  ) {
    return false;
  }
  const opened = openRegularFile(source, projectDir);
  if (!opened) {
    return false;
  }
  closeSync(opened.fd);
  if (opened.size > maxBytes) {
    return false;
  }
  const target = join(targetDir, relative(resolve(projectDir), source));
  safeMkdirSync(dirname(target), { recursive: true });
  safeCopyFileSync(source, target);
  return true;
}

/** The `package.json` files of a project, the root first, without installed ones. */
function projectManifests(projectDir, options) {
  const root = join(resolve(projectDir), "package.json");
  const others = getAllFiles(projectDir, "**/package.json", options)
    .map((file) => resolve(file))
    .filter(
      (file) =>
        file !== root &&
        !relative(resolve(projectDir), file)
          .split(sep)
          .includes("node_modules"),
    );
  return [root, ...others].slice(0, MAX_COPIED_MANIFESTS);
}

/**
 * Copy the manifests and the patches bun reads into the temporary directory.
 */
function copyManifests(projectDir, workDir, manifests) {
  for (const manifest of manifests) {
    copyProjectFile(projectDir, workDir, manifest, MAX_COPIED_TEXT_BYTES);
  }
  const root = parseJson(
    readProjectFile(projectDir, projectDir, "package.json"),
  );
  for (const patch of Object.values(root?.patchedDependencies || {})) {
    if (typeof patch === "string") {
      copyProjectFile(projectDir, workDir, patch, MAX_COPIED_TEXT_BYTES);
    }
  }
}

/**
 * Convert a binary `bun.lockb` to the text `bun.lock` with a locally installed
 * bun. bun never runs in the scanned project: the lockfile, the `package.json`
 * files and the patches are copied to a private temporary directory, without
 * `bunfig.toml`, `.npmrc` or `.env`, and bun runs there offline with scripts
 * disabled. Nothing is run when installs are disabled, or in dry-run or secure
 * mode.
 *
 * @param {string} lockbFile Path to bun.lockb
 * @param {Object} [options] CLI options (`installDeps`)
 * @returns {{lockFile: string, cleanup: Function}|undefined} The text lockfile
 *   and the function that removes its directory, or undefined
 */
export function convertBunBinaryLockfile(lockbFile, options = {}) {
  if (!isDependencyInstallAllowed(options) || isDryRun || isSecureMode) {
    return undefined;
  }
  const projectDir = dirname(resolve(lockbFile));
  const env = {
    ...process.env,
    BUN_OPTIONS: bunOptions(isWin ? "NUL" : "/dev/null"),
    HTTP_PROXY: UNREACHABLE_PROXY,
    HTTPS_PROXY: UNREACHABLE_PROXY,
    http_proxy: UNREACHABLE_PROXY,
    https_proxy: UNREACHABLE_PROXY,
    NO_PROXY: "",
    no_proxy: "",
  };
  const bun = findBun(projectDir, env);
  if (bun.reason) {
    return undefined;
  }
  const tempDir = safeMkdtempSync(join(getTmpDir(), "cdxgen-bun-lockb-"));
  const cleanup = () => safeRmSync(tempDir, { recursive: true, force: true });
  let converted;
  try {
    const workDir = join(tempDir, "project");
    safeMkdirSync(workDir);
    if (
      !copyProjectFile(
        projectDir,
        workDir,
        "bun.lockb",
        MAX_COPIED_BINARY_BYTES,
      )
    ) {
      return undefined;
    }
    copyManifests(projectDir, workDir, projectManifests(projectDir, options));
    const result = safeSpawnSync(
      bun.command,
      [
        "install",
        "--offline",
        "--frozen-lockfile",
        "--save-text-lockfile",
        "--lockfile-only",
        "--ignore-scripts",
      ],
      {
        cwd: workDir,
        env: { ...bun.env, BUN_INSTALL_CACHE_DIR: join(tempDir, "cache") },
        timeout: CONVERSION_TIMEOUT_MS,
      },
    );
    const lockFile = join(workDir, "bun.lock");
    if (result.status === 0 && safeExistsSync(lockFile)) {
      converted = { lockFile, cleanup };
    } else if (DEBUG_MODE) {
      console.log(redactPackageManagerOutput(result.stderr || ""));
    }
    return converted;
  } finally {
    if (!converted) {
      cleanup();
    }
  }
}

/** BUN_OPTIONS that keep bun from loading environment files or installing. */
function bunOptions(config) {
  return [
    readEnvironmentVariable("BUN_OPTIONS"),
    "--no-env-file",
    "--no-install",
    `--config=${config}`,
  ]
    .filter(Boolean)
    .join(" ");
}

/**
 * Whether the manifest of a directory makes it a bun project: `-t bun`, a
 * `packageManager` or `devEngines.packageManager` naming bun, or else a
 * `bunfig.toml` when nothing names another package manager.
 *
 * @param {string} dir Directory of the package.json
 * @param {Object} packageJson Parsed package.json
 * @param {Object} [options] CLI options (`projectType`)
 * @returns {boolean} true for a bun project
 */
export function isBunManifest(dir, packageJson, options = {}) {
  const types = [options.projectType].flat().filter(Boolean);
  if (types.includes("bun")) {
    return true;
  }
  const declared = packageJson?.packageManager;
  if (typeof declared === "string" && declared) {
    return declared.split("@")[0] === "bun";
  }
  const engines = [packageJson?.devEngines?.packageManager]
    .flat()
    .filter((engine) => typeof engine?.name === "string");
  if (engines.length) {
    return engines.some((engine) => engine.name === "bun");
  }
  if (
    types.some((type) => ["npm", "pnpm", "yarn"].includes(type)) ||
    packageJson?.engines?.yarn
  ) {
    return false;
  }
  return safeExistsSync(join(dir, "bunfig.toml"));
}

/** Whether a directory, or one above it inside the scan, holds a lockfile. */
function hasLockfile(dir, scanRoot) {
  let current = dir;
  while (isPathInsideProject(current, scanRoot)) {
    if (LOCKFILE_NAMES.some((name) => safeExistsSync(join(current, name)))) {
      return true;
    }
    if (dirname(current) === current) {
      break;
    }
    current = dirname(current);
  }
  return false;
}

/**
 * The bun projects of a scan that have no lockfile. A workspace member belongs
 * to the project at the top, so only the outermost directory of each is given.
 *
 * @param {string[]} packageJsonFiles The package.json files of the scan
 * @param {string} scanRoot Directory the scan started in
 * @param {Object} [options] CLI options
 * @returns {string[]} Project directories
 */
export function findUnlockedBunProjects(
  packageJsonFiles,
  scanRoot,
  options = {},
) {
  const root = resolve(scanRoot);
  const directories = [];
  for (const file of [...packageJsonFiles].sort(
    (a, b) => resolve(a).length - resolve(b).length,
  )) {
    const dir = dirname(resolve(file));
    if (directories.some((found) => isPathInsideProject(dir, found))) {
      continue;
    }
    const manifest = parseJson(readProjectFile(dir, dir, "package.json"));
    if (
      manifest &&
      isBunManifest(dir, manifest, options) &&
      !hasLockfile(dir, root)
    ) {
      directories.push(dir);
    }
  }
  return directories;
}

/**
 * Why the dependency specifiers of a manifest cannot be given to bun: a path
 * that leaves the project would make bun read host files.
 */
function specifierEscapeReason(value, baseDir, rootDir) {
  if (value && typeof value === "object") {
    for (const nested of Object.values(value)) {
      const reason = specifierEscapeReason(nested, baseDir, rootDir);
      if (reason) {
        return reason;
      }
    }
    return undefined;
  }
  if (typeof value !== "string") {
    return undefined;
  }
  let path;
  if (/^(file|link|portal):/u.test(value)) {
    path = value.slice(value.indexOf(":") + 1);
  } else if (/^(\.{1,2}([\\/]|$)|[\\/]|~|[A-Za-z]:)/u.test(value)) {
    path = value;
  }
  if (path === undefined) {
    return undefined;
  }
  return path.startsWith("~") ||
    !isPathInsideProject(resolve(baseDir, path), rootDir)
    ? "a local dependency points outside the project"
    : undefined;
}

/** The host a git or tarball specifier downloads from. */
function specifierHost(value) {
  if (/^(github:|[\w.-]+\/[\w.-]+(#.*)?$)/u.test(value)) {
    return ["github.com", "api.github.com"];
  }
  if (/^(git|git\+\w+|https?|ssh):/u.test(value)) {
    try {
      return [new URL(value).hostname];
    } catch {
      return [""];
    }
  }
  return [];
}

/**
 * Check the manifests of a project before bun reads them, and collect the
 * local tarballs and remote hosts they name.
 */
function inspectManifests(projectDir, manifests) {
  const tarballs = [];
  const hosts = new Set();
  for (const file of manifests) {
    const baseDir = dirname(file);
    const manifest = parseJson(readProjectFile(projectDir, projectDir, file));
    if (!manifest) {
      continue;
    }
    const workspaces = Array.isArray(manifest.workspaces)
      ? manifest.workspaces
      : manifest.workspaces?.packages || [];
    for (const pattern of workspaces) {
      if (workspacePatternEscapeReason(pattern)) {
        return { reason: "a workspace pattern points outside the project" };
      }
    }
    for (const group of [
      ...DEPENDENCY_FIELDS.map((field) => manifest[field]),
      manifest.catalog,
      manifest.catalogs,
      manifest.workspaces?.catalog,
      manifest.workspaces?.catalogs,
    ]) {
      const reason = specifierEscapeReason(group, baseDir, projectDir);
      if (reason) {
        return { reason };
      }
      for (const value of Object.values(group || {})) {
        if (typeof value !== "string") {
          continue;
        }
        if (/\.(tgz|tar\.gz|tar)$/iu.test(value) && !value.includes("://")) {
          tarballs.push(resolve(baseDir, value.replace(/^(file|link):/u, "")));
        }
        for (const host of specifierHost(value)) {
          hosts.add(host);
        }
      }
    }
  }
  return { tarballs, hosts };
}

/** Why a registry URL cannot be handed to bun, or undefined. */
function registryReason(url) {
  if (typeof url !== "string" || url.includes("$")) {
    return "a registry is not a literal URL";
  }
  const reason = insecureRegistryReason(url, { strict: true });
  if (reason) {
    return reason;
  }
  try {
    const parsed = new URL(url);
    return parsed.username || parsed.password || /[\s;#"'\\]/u.test(url)
      ? "a registry URL holds credentials or characters that cannot be carried over"
      : undefined;
  } catch {
    return "a registry is not a URL";
  }
}

/**
 * A credential as it goes into a generated file. A reference to an environment
 * variable is kept as the project wrote it, but only for a registry the
 * operator uses: a project could otherwise have any variable of this machine
 * sent to a host of its choice. A literal is replaced by a reference to a
 * variable cdxgen sets for bun, so that no token is written to disk.
 *
 * @returns {{text: string}|{reason: string}}
 */
function carryCredential(value, host, trustedHosts, secrets, braces) {
  if (/\$(\{|\w)/u.test(value)) {
    if (!/^\$(\{\w+\??\}|\w+)$/u.test(value)) {
      return { reason: "a registry credential mixes text and a variable" };
    }
    return trustedHosts.has(host)
      ? { text: value }
      : {
          reason: `the project sends an environment variable to ${host}, a registry that your own .npmrc, .bunfig.toml or NPM_CONFIG_REGISTRY does not name`,
        };
  }
  const name = `CDXGEN_BUN_SECRET_${Object.keys(secrets).length}`;
  secrets[name] = value;
  return { text: braces ? `\${${name}}` : `$${name}` };
}

/** The registry and scope lines of a project `.npmrc` for the generated one. */
function carryNpmrc(content, secrets, hosts, trustedHosts) {
  const lines = [];
  for (const [key, value] of Object.entries(parseNpmrc(content))) {
    const { names, undecodable } = decodeNpmrcKey(key);
    const concerns = names.some((name) =>
      /registry|_auth|_password|username|certfile|keyfile/iu.test(name),
    );
    if (!concerns) {
      continue;
    }
    if (undecodable || key.includes("${") || /[\s=;#]/u.test(key)) {
      return { reason: "an .npmrc registry key cannot be read safely" };
    }
    if (typeof value !== "string") {
      return { reason: "an .npmrc registry setting is a list" };
    }
    if (key === "registry" || /^@[^:/]+:registry$/u.test(key)) {
      const reason = registryReason(value);
      if (reason) {
        return { reason };
      }
      hosts.add(new URL(value).hostname);
      lines.push(`${key}=${value}`);
    } else if (
      /^\/\/[^\s]+:(_authToken|_auth|_password|username)$/u.test(key)
    ) {
      const url = `https:${key.slice(0, key.lastIndexOf(":"))}`;
      const { text, reason } = URL.canParse(url)
        ? carryCredential(value, new URL(url).host, trustedHosts, secrets, true)
        : { reason: "an .npmrc registry key cannot be read safely" };
      if (reason) {
        return { reason };
      }
      lines.push(`${key}=${text}`);
    } else {
      return { reason: `the .npmrc setting ${key} cannot be carried over` };
    }
  }
  return { lines };
}

/** The `[install]` registry and scopes of a bunfig.toml, as TOML lines. */
function carryBunfig(content, secrets, hosts, trustedHosts) {
  let install;
  try {
    install = parseToml(content).install;
  } catch {
    return { reason: "bunfig.toml cannot be parsed" };
  }
  const entry = (value) => {
    const table = typeof value === "string" ? { url: value } : value;
    if (
      !table ||
      typeof table !== "object" ||
      Object.keys(table).some(
        (key) => !["url", "token", "username", "password"].includes(key),
      )
    ) {
      return { reason: "a bunfig.toml registry has an unknown form" };
    }
    const reason = registryReason(table.url);
    if (reason) {
      return { reason };
    }
    hosts.add(new URL(table.url).hostname);
    const fields = [`url = ${JSON.stringify(table.url)}`];
    for (const key of ["token", "username", "password"]) {
      if (table[key] === undefined) {
        continue;
      }
      if (typeof table[key] !== "string") {
        return { reason: "a bunfig.toml credential is not a string" };
      }
      const { text, reason: refused } = carryCredential(
        table[key],
        new URL(table.url).host,
        trustedHosts,
        secrets,
        false,
      );
      if (refused) {
        return { reason: refused };
      }
      fields.push(`${key} = ${JSON.stringify(text)}`);
    }
    return { toml: `{ ${fields.join(", ")} }` };
  };
  const lines = [];
  if (install?.registry !== undefined) {
    const { toml, reason } = entry(install.registry);
    if (reason) {
      return { reason };
    }
    lines.push("[install]", `registry = ${toml}`);
  }
  const scopes = Object.entries(install?.scopes || {});
  if (scopes.length) {
    lines.push("[install.scopes]");
    for (const [scope, value] of scopes) {
      const { toml, reason } = entry(value);
      if (reason) {
        return { reason };
      }
      lines.push(`${JSON.stringify(scope)} = ${toml}`);
    }
  }
  return { lines };
}

/** The registries the operator's own configuration names. */
function operatorRegistries() {
  const home = readEnvironmentVariable("HOME") || homedir();
  const urls = [
    readEnvironmentVariable("BUN_CONFIG_REGISTRY"),
    readEnvironmentVariable("npm_config_registry"),
    readEnvironmentVariable("NPM_CONFIG_REGISTRY"),
  ];
  const read = (file) => {
    if (!safeExistsSync(file) || statSync(file).size > MAX_COPIED_TEXT_BYTES) {
      return undefined;
    }
    recordSensitiveFileRead(file, { label: "bun user configuration" });
    return readProjectFile(dirname(file), dirname(file), file);
  };
  const npmrc = read(join(home, ".npmrc"));
  for (const [key, value] of Object.entries(parseNpmrc(npmrc || ""))) {
    if (key === "registry" || key.endsWith(":registry")) {
      urls.push(value);
    }
  }
  for (const directory of [
    readEnvironmentVariable("XDG_CONFIG_HOME"),
    home,
  ].filter(Boolean)) {
    const bunfig = read(join(directory, ".bunfig.toml"));
    if (!bunfig) {
      continue;
    }
    try {
      const install = parseToml(bunfig).install;
      for (const value of [
        install?.registry,
        ...Object.values(install?.scopes || {}),
      ]) {
        urls.push(typeof value === "string" ? value : value?.url);
      }
    } catch {
      // bun reports a file it cannot read
    }
  }
  return urls
    .filter(Boolean)
    .map((url) => (URL.canParse(url) ? new URL(url) : undefined));
}

/** The workspace root above the scanned directory that holds this project. */
function outerWorkspaceRoot(projectDir, scanRoot) {
  let current = dirname(projectDir);
  while (current !== dirname(current)) {
    if (
      !isPathInsideProject(current, scanRoot) &&
      parseJson(readProjectFile(current, current, "package.json"))?.workspaces
    ) {
      return current;
    }
    current = dirname(current);
  }
  return undefined;
}

/**
 * The registry settings of a project, ready to be written next to the copied
 * manifests, or the reason they cannot be carried over.
 */
function projectRegistrySettings(projectDir, trustedHosts) {
  const secrets = {};
  const hosts = new Set();
  for (const name of ENV_FILES) {
    const content = readProjectFile(projectDir, projectDir, name);
    if (
      content
        ?.split("\n")
        .some((line) =>
          /^\s*(export\s+)?(bun_config_|npm_config_)[^=]*(registry|token)\s*=/iu.test(
            line,
          ),
        )
    ) {
      return { reason: `${name} sets a registry, and cdxgen does not load it` };
    }
  }
  const files = {};
  for (const [name, carry] of [
    [".npmrc", carryNpmrc],
    ["bunfig.toml", carryBunfig],
  ]) {
    const path = join(projectDir, name);
    const content = readProjectFile(projectDir, projectDir, name);
    if (content === undefined) {
      if (safeExistsSync(path)) {
        return { reason: `${name} cannot be read` };
      }
      files[name] = [];
      continue;
    }
    recordSensitiveFileRead(path, { label: "bun registry configuration" });
    const carried = carry(content, secrets, hosts, trustedHosts);
    if (carried.reason) {
      return { reason: carried.reason };
    }
    files[name] = carried.lines;
  }
  // The operator's own bunfig.toml takes precedence over a project .npmrc for
  // the default registry, but not over a project bunfig.toml.
  const fromNpmrc = files[".npmrc"].find((line) =>
    line.startsWith("registry="),
  );
  const toml = files["bunfig.toml"];
  if (fromNpmrc && !toml.some((line) => line.startsWith("registry = "))) {
    const url = fromNpmrc.slice("registry=".length);
    toml.unshift("[install]", `registry = { url = ${JSON.stringify(url)} }`);
  }
  const registryLine = toml.find((line) => line.startsWith("registry = "));
  const defaultRegistryHost = registryLine
    ? new URL(JSON.parse(/url = ("[^"]*")/u.exec(registryLine)[1])).host
    : undefined;
  return { files, secrets, hosts, defaultRegistryHost };
}

/**
 * Write the text lockfile of a bun project that has none, with a locally
 * installed bun. bun runs in a private temporary directory that holds the
 * project's manifests, patches and local tarballs and the registry settings
 * cdxgen accepted, with scripts disabled. The project is not written to.
 *
 * @param {string} projectDir Directory of the project
 * @param {string} scanRoot Directory the scan started in
 * @param {Object} [options] CLI options (`installDeps`)
 * @returns {{lockFile: string, cleanup: Function}|{reason: string}|
 *   {noDependencies: boolean}} The lockfile and the function that removes its
 *   directory, why there is none, or that there is nothing to lock
 */
export function generateBunLockfile(projectDir, scanRoot, options = {}) {
  if (!isDependencyInstallAllowed(options)) {
    return { reason: "dependency installation is disabled" };
  }
  if (isDryRun || isSecureMode) {
    return { reason: "bun is not run in dry-run or secure mode" };
  }
  const root = resolve(projectDir);
  if (outerWorkspaceRoot(root, resolve(scanRoot))) {
    return {
      reason: "the project is a member of a workspace above the scanned path",
    };
  }
  const operatorUrls = operatorRegistries();
  const trustedHosts = new Set([
    new URL(DEFAULT_REGISTRY).host,
    ...operatorUrls.filter(Boolean).map((url) => url.host),
  ]);
  const settings = projectRegistrySettings(root, trustedHosts);
  if (settings.reason) {
    return { reason: settings.reason };
  }
  const manifests = projectManifests(root, options);
  const inspected = inspectManifests(root, manifests);
  if (inspected.reason) {
    return { reason: inspected.reason };
  }
  if (readEnvironmentVariable("CDXGEN_ALLOWED_HOSTS")) {
    const hosts = [
      new URL(DEFAULT_REGISTRY).hostname,
      ...operatorUrls.map((url) => url?.hostname ?? ""),
      ...settings.hosts,
      ...inspected.hosts,
    ];
    const refused = hosts.find((host) => !isAllowedHttpHost(host));
    if (refused !== undefined) {
      return {
        reason: `the host ${refused} is not in CDXGEN_ALLOWED_HOSTS`,
      };
    }
  }
  const env = {
    ...process.env,
    ...settings.secrets,
    BUN_OPTIONS: bunOptions("bunfig.toml"),
  };
  // A variable naming the public registry, as `npx` sets one, must not take the
  // private names of a project that has its own registry there.
  if (settings.defaultRegistryHost) {
    const trusted = trustedHosts.has(settings.defaultRegistryHost);
    for (const name of Object.keys(env)) {
      if (
        (REGISTRY_VARIABLES.includes(name) &&
          env[name]?.replace(/\/?$/u, "/") === DEFAULT_REGISTRY) ||
        (!trusted && REGISTRYLESS_TOKEN.test(name))
      ) {
        delete env[name];
      }
    }
  }
  const bun = findBun(root, env);
  if (bun.reason) {
    return { reason: bun.reason };
  }
  const tempDir = safeMkdtempSync(join(getTmpDir(), "cdxgen-bun-lock-"));
  const cleanup = () => safeRmSync(tempDir, { recursive: true, force: true });
  let generated;
  try {
    const workDir = join(tempDir, "project");
    safeMkdirSync(workDir);
    copyManifests(root, workDir, manifests);
    for (const tarball of inspected.tarballs) {
      copyProjectFile(root, workDir, tarball, MAX_COPIED_BINARY_BYTES);
    }
    for (const [name, lines] of Object.entries(settings.files)) {
      writeFileSync(join(workDir, name), `${lines.join("\n")}\n`, {
        mode: 0o600,
      });
    }
    const extraArgs = readEnvironmentVariable("BUN_INSTALL_ARGS");
    const result = safeSpawnSync(
      bun.command,
      [
        "install",
        ...(extraArgs ? extraArgs.split(" ").filter(Boolean) : []),
        "--lockfile-only",
        "--save-text-lockfile",
        "--ignore-scripts",
      ],
      {
        cwd: workDir,
        env: { ...bun.env, BUN_INSTALL_CACHE_DIR: join(tempDir, "cache") },
        timeout: TIMEOUT_MS,
      },
    );
    const lockFile = join(workDir, "bun.lock");
    if (result.status === 0) {
      // bun writes no lockfile for a project with nothing to lock
      if (!safeExistsSync(lockFile)) {
        return { noDependencies: true };
      }
      generated = { lockFile, cleanup };
    } else if (DEBUG_MODE) {
      console.log(redactPackageManagerOutput(result.stderr || ""));
    }
    return generated || { reason: "bun install failed" };
  } finally {
    if (!generated) {
      cleanup();
    }
  }
}
