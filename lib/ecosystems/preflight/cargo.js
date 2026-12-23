/**
 * Pre-flight of `cargo` and rusi.
 *
 * A dependency without `registry =` is looked up on crates.io, and `[patch]`
 * does not stop cargo from asking about the name. What a git crate or a patch
 * of the configuration depends on is not read. The check reads the manifests
 * of the workspace, its path dependencies and Cargo.lock, and
 * follows source replacement in the configuration files cargo would read: the
 * working directory and its parents, then CARGO_HOME. When an internal crate
 * would be asked of an untrusted registry, a run with a lock file goes on
 * offline.
 */

import { basename, dirname, join, resolve } from "node:path";

import { safeSpawnSync } from "../../core/fs.js";
import { registerPreflight } from "../../core/packageTools.js";
import { stripTrailingSlashes } from "../../core/paths.js";
import {
  ancestors,
  childBase,
  findUp,
  flagValues,
  homeDir,
  isDirectory,
  isFile,
  isOrganizationRepository,
  isTrustedLocation,
  listDirectory,
  madeSafe,
  readTomlConfig,
  safe,
  settle,
  Unshowable,
  unsafe,
} from "./nativeShared.js";

const CRATES_IO = "https://index.crates.io/";

const CRATES_IO_INDEXES = new Set([
  "https://github.com/rust-lang/crates.io-index",
  "https://index.crates.io",
  "sparse+https://index.crates.io",
]);

/** Subcommands that resolve the dependencies of the project and nothing else. */
const PROJECT_SUBCOMMANDS = new Set([
  "bench",
  "build",
  "b",
  "check",
  "c",
  "clippy",
  "doc",
  "d",
  "fetch",
  "generate-lockfile",
  "metadata",
  "package",
  "run",
  "r",
  "test",
  "t",
  "tree",
  "update",
  "vendor",
]);

const DEPENDENCY_TABLES = [
  "dependencies",
  "dev-dependencies",
  "dev_dependencies",
  "build-dependencies",
  "build_dependencies",
];

const MAX_MANIFESTS = 2000;

/**
 * The address of an index, as cargo tells sources apart: a `sparse+` index is
 * not the git index of the same URL. Lock files write `registry+` before the
 * latter.
 */
const normalizeIndex = (url) =>
  stripTrailingSlashes(String(url ?? "").replace(/^registry\+/, ""));

/** The sources and registries of the configuration cargo would read. */
function readCargoConfig(cwd, env) {
  const home = env.CARGO_HOME
    ? resolve(cwd, env.CARGO_HOME)
    : join(homeDir(env), ".cargo");
  const directories = [
    ...new Set([...ancestors(cwd).map((dir) => join(dir, ".cargo")), home]),
  ];
  const sources = new Map();
  const registries = new Map();
  let patched = false;
  // The farthest file first, so that a nearer one has the last word.
  for (const dir of directories.reverse()) {
    // Cargo reads the file without an extension when both exist.
    const file = isFile(join(dir, "config")) ? "config" : "config.toml";
    const config = readTomlConfig(join(dir, file));
    if (!config) {
      continue;
    }
    if (config.include !== undefined) {
      throw new Unshowable("a cargo configuration file includes others");
    }
    patched ||= config.patch !== undefined;
    for (const [table, merged] of [
      [config.source, sources],
      [config.registries, registries],
    ]) {
      for (const [name, value] of Object.entries(table ?? {})) {
        merged.set(name, { ...merged.get(name), ...value });
      }
    }
  }
  for (const [name, value] of Object.entries(env)) {
    const match = name.match(/^CARGO_REGISTRIES_(.+)_INDEX$/);
    if (match && value) {
      const registry =
        [...registries.keys()].find(
          (key) => key.toUpperCase().replaceAll("-", "_") === match[1],
        ) ?? match[1].toLowerCase().replaceAll("_", "-");
      registries.set(registry, { ...registries.get(registry), index: value });
    }
  }
  return { sources, registries, patched };
}

/**
 * Whether a registry, after source replacement, may be told internal names.
 *
 * @param {Object} config From `readCargoConfig`
 * @param {Object} policy Package policy
 * @param {{name?: string, url?: string}} registry The registry as declared
 */
function isTrustedRegistry({ sources, registries }, policy, { name, url }) {
  let index = url;
  if (!index && name !== "crates-io") {
    index = registries.get(name)?.index;
    if (!index) {
      return false;
    }
  }
  const isCratesIo =
    !index || CRATES_IO_INDEXES.has(normalizeIndex(String(index)));
  // Cargo replaces a registry by the address of a `[source]` table, whatever
  // the table is called.
  let source = isCratesIo
    ? sources.get("crates-io")
    : [...sources.values()].find(
        (value) => normalizeIndex(value.registry) === normalizeIndex(index),
      );
  index = isCratesIo ? CRATES_IO : index;
  for (let hop = 0; source?.["replace-with"]; hop++) {
    const target = source["replace-with"];
    source = sources.get(target);
    index = source?.registry ?? registries.get(target)?.index ?? source?.git;
    if (source?.["local-registry"] || source?.directory) {
      return true;
    }
    if (hop > 8 || (!source && !index)) {
      return false;
    }
  }
  return isTrustedLocation(policy, index);
}

/** The directories a `members` entry names. */
function expandMember(root, pattern) {
  let found = [root];
  for (const segment of pattern.split(/[\\/]/).filter(Boolean)) {
    if (segment === "**" || /[?[\]{}]/.test(segment)) {
      throw new Unshowable("its workspace members cannot be listed");
    }
    if (!segment.includes("*")) {
      found = found.map((dir) => join(dir, segment));
      continue;
    }
    const match = new RegExp(
      `^${segment.split("*").map(escapeRegExp).join(".*")}$`,
    );
    found = found.flatMap((dir) =>
      listDirectory(dir)
        .filter((entry) => match.test(entry.name))
        .map((entry) => join(dir, entry.name))
        .filter(isDirectory),
    );
  }
  return found.filter((dir) => isFile(join(dir, "Cargo.toml")));
}

const escapeRegExp = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function workspaceRoot(manifest) {
  const named = readTomlConfig(manifest)?.package?.workspace;
  if (named) {
    return join(resolve(dirname(manifest), named), "Cargo.toml");
  }
  for (const dir of ancestors(dirname(manifest))) {
    const file = join(dir, "Cargo.toml");
    if (isFile(file) && readTomlConfig(file)?.workspace) {
      return file;
    }
  }
  return manifest;
}

function dependencyTables(document) {
  const tables = [];
  const scopes = [document, ...Object.values(document.target ?? {})];
  for (const scope of scopes) {
    tables.push(...DEPENDENCY_TABLES.map((name) => scope?.[name]));
  }
  tables.push(document.workspace?.dependencies, document.replace);
  tables.push(...Object.values(document.patch ?? {}));
  return tables.filter(Boolean);
}

/**
 * Every dependency the manifests of a project declare, through its workspace
 * members and path dependencies.
 */
function readDependencies(manifest) {
  const root = workspaceRoot(manifest);
  const queue = [root, manifest];
  const seen = new Set();
  const dependencies = [];
  while (queue.length) {
    const file = queue.shift();
    if (seen.has(file)) {
      continue;
    }
    if (seen.size >= MAX_MANIFESTS) {
      throw new Unshowable("it has too many manifests to check");
    }
    seen.add(file);
    const document = readTomlConfig(file);
    if (!document) {
      throw new Unshowable("a manifest it depends on is missing");
    }
    const dir = dirname(file);
    for (const member of document.workspace?.members ?? []) {
      queue.push(
        ...expandMember(dir, member).map((each) => join(each, "Cargo.toml")),
      );
    }
    for (const table of dependencyTables(document)) {
      for (const [key, spec] of Object.entries(table)) {
        const detail = typeof spec === "object" ? spec : {};
        if (detail.workspace) {
          continue;
        }
        if (detail.path) {
          queue.push(join(resolve(dir, detail.path), "Cargo.toml"));
        }
        dependencies.push({
          name: detail.package ?? key.split(":")[0],
          path: detail.path,
          git: detail.git,
          registry: detail.registry,
          url: detail["registry-index"],
        });
      }
    }
  }
  return { root, dependencies };
}

/**
 * Whether cargo would ask an untrusted registry about an internal crate of one
 * project.
 *
 * @returns {{exposed: boolean, locked: boolean}}
 */
function inspectProject(manifest, cwd, env, policy) {
  const config = readCargoConfig(cwd, env);
  const { root, dependencies } = readDependencies(manifest);
  const internal = (name) =>
    Boolean(policy.isInternal({ type: "cargo", name }));
  const lockedPackages = [...new Set([root, manifest])].map(
    (file) => readTomlConfig(join(dirname(file), "Cargo.lock"))?.package,
  );
  const lock = lockedPackages.some(Boolean)
    ? lockedPackages.flatMap((packages) => packages ?? [])
    : undefined;
  const cratesIoTrusted = isTrustedRegistry(config, policy, {
    name: "crates-io",
  });
  // What a git crate depends on is only known from a lock file. One the
  // organization hosts may depend on internal crates.
  const unknownDependencies = (dependency) =>
    !lock?.some(
      (entry) =>
        entry.name === dependency.name &&
        String(entry.source).startsWith("git+"),
    ) &&
    (internal(dependency.name) ||
      (!cratesIoTrusted && isOrganizationRepository(policy, dependency.git)));
  let exposed = dependencies.some((dependency) => {
    if (dependency.git) {
      return unknownDependencies(dependency);
    }
    if (dependency.path || !internal(dependency.name)) {
      return false;
    }
    return !isTrustedRegistry(config, policy, {
      name: dependency.registry ?? "crates-io",
      url: dependency.url,
    });
  });
  // A `[patch]` of the configuration adds crates whose manifests are not read.
  exposed ||=
    config.patched &&
    (!cratesIoTrusted ||
      [...config.registries.keys()].some(
        (name) => !isTrustedRegistry(config, policy, { name }),
      ));
  for (const entry of lock ?? []) {
    const source = String(entry.source ?? "");
    if (/^(registry|sparse)\+/.test(source) && internal(entry.name)) {
      const url = normalizeIndex(source);
      const name = [...config.registries.entries()].find(
        ([, value]) => normalizeIndex(value.index) === normalizeIndex(url),
      )?.[0];
      exposed ||= !isTrustedRegistry(config, policy, { name, url });
    }
  }
  return { exposed, locked: Boolean(lock) };
}

const EXPOSED_REASON =
  "an internal crate would be looked up in an untrusted registry, give it a registry or replace crates.io with a trusted one";

function checkCargo({ toolArgs, cwd, options, policy }) {
  if (
    toolArgs.some((arg) => arg === "--config" || arg.startsWith("--config="))
  ) {
    return unsafe("configuration is given on the command line");
  }
  const subcommand = toolArgs.find(
    (arg, at) =>
      !arg.startsWith("-") &&
      !arg.startsWith("+") &&
      !["--color", "-Z", "-C"].includes(toolArgs[at - 1]),
  );
  if (!PROJECT_SUBCOMMANDS.has(subcommand) || toolArgs.includes("-C")) {
    return unsafe("this cargo subcommand cannot be checked");
  }
  const named = flagValues(toolArgs, "--manifest-path")[0];
  const manifest = named ? resolve(cwd, named) : findUp(cwd, ["Cargo.toml"]);
  if (!manifest) {
    return unsafe("no Cargo.toml was found");
  }
  const { exposed, locked } = inspectProject(
    manifest,
    cwd,
    childBase(options),
    policy,
  );
  if (!exposed) {
    return safe();
  }
  return locked
    ? madeSafe({ env: { CARGO_NET_OFFLINE: "true" } })
    : unsafe(EXPOSED_REASON);
}

/** The directories below `root` that hold a Cargo.toml. */
function crateDirectories(root) {
  const found = [];
  const queue = [root];
  for (let visited = 0; queue.length; visited++) {
    if (visited > MAX_MANIFESTS) {
      throw new Unshowable("it has too many directories to check");
    }
    const dir = queue.shift();
    for (const entry of listDirectory(dir)) {
      if (entry.name === "Cargo.toml") {
        found.push(dir);
      } else if (
        entry.isDirectory() &&
        !["target", "node_modules", ".git"].includes(basename(entry.name))
      ) {
        queue.push(join(dir, entry.name));
      }
    }
  }
  return found;
}

function inspectRusi({ toolArgs, cwd, options, policy }) {
  if (toolArgs[0] === "cache") {
    return safe();
  }
  const root = resolve(cwd, flagValues(toolArgs, "--dir")[0] ?? ".");
  const projects = toolArgs.includes("--discover")
    ? crateDirectories(root).map((dir) => [join(dir, "Cargo.toml"), dir])
    : [[findUp(root, ["Cargo.toml"]), cwd]];
  let exposed = false;
  let locked = true;
  for (const [manifest, dir] of projects) {
    if (!manifest) {
      return unsafe("no Cargo.toml was found");
    }
    const found = inspectProject(manifest, dir, childBase(options), policy);
    exposed ||= found.exposed;
    locked &&= !found.exposed || found.locked;
  }
  if (!exposed) {
    return safe();
  }
  return locked
    ? madeSafe({ env: { CARGO_NET_OFFLINE: "true" } })
    : unsafe(EXPOSED_REASON);
}

const offlineSupport = new Map();

/** Whether the rusi subcommand documents `--offline`. */
function rusiHasOffline(command, mode, options) {
  const key = `${command}\0${mode}`;
  if (!offlineSupport.has(key)) {
    const probe = safeSpawnSync(command, [mode, "--help"], {
      shell: false,
      ...(options?.env && { env: options.env }),
    });
    offlineSupport.set(
      key,
      probe?.status === 0 && /(^|\s)--offline(\s|$)/m.test(`${probe.stdout}`),
    );
  }
  return offlineSupport.get(key);
}

function checkRusi(context) {
  const { command, args, toolArgs, options } = context;
  const result = settle(inspectRusi)(context);
  if (
    result.verdict === "unsafe" &&
    args?.length === toolArgs.length &&
    rusiHasOffline(command, toolArgs[0], options)
  ) {
    return madeSafe({ args: [...args, "--offline"] });
  }
  return result;
}

registerPreflight("cargo", settle(checkCargo));
registerPreflight("rusi", checkRusi);
