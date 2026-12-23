/**
 * Pre-flight of SwiftPM and sourcekitten.
 *
 * A git dependency is fetched from the address that names it. A registry
 * dependency is asked of the registry configured for its scope, and SwiftPM
 * has none unless a configuration names it. With an untrusted registry, a
 * project whose lock file holds no internal registry package is resolved from
 * that file alone.
 *
 * SwiftPM reads one of several user configuration directories, depending on
 * the platform and on links between them, so a registry any of them names
 * counts. What the project names for a scope replaces the user's.
 */

import { dirname, join, resolve } from "node:path";

import { registerPreflight } from "../../core/packageTools.js";
import {
  childBase,
  endsWithToolArgs,
  findUp,
  flagValues,
  homeDir,
  isTrustedLocation,
  madeSafe,
  overlapsPrefix,
  readJsonConfig,
  safe,
  settle,
  unsafe,
} from "./nativeShared.js";

const RESOLVED_ONLY = "--only-use-versions-from-resolved-file";

const SCM_TO_REGISTRY = [
  "--replace-scm-with-registry",
  "--use-registry-identity-for-scm",
];

/** The user's configuration directories and the project's. */
function configDirectories(packageDir, env, configPath) {
  const home = homeDir(env);
  const user = configPath
    ? [configPath]
    : [
        join(env.XDG_CONFIG_HOME || join(home, ".config"), "swiftpm"),
        join(home, "Library", "org.swift.swiftpm"),
        join(home, ".swiftpm"),
      ].flatMap((base) => [join(base, "configuration"), base]);
  return { user, project: [join(packageDir, ".swiftpm", "configuration")] };
}

function readSettings({ user, project }, env) {
  const registries = new Map();
  const mirrors = [];
  const registriesOf = (dir) =>
    Object.entries(
      readJsonConfig(join(dir, "registries.json"))?.registries ?? {},
    );
  for (const dir of user) {
    for (const [scope, value] of registriesOf(dir)) {
      const key = scope.toLowerCase();
      registries.set(key, [...(registries.get(key) ?? []), value?.url]);
    }
  }
  for (const dir of project) {
    for (const [scope, value] of registriesOf(dir)) {
      registries.set(scope.toLowerCase(), [value?.url]);
    }
  }
  for (const file of [
    ...[...user, ...project].map((dir) => join(dir, "mirrors.json")),
    ...(env.SWIFTPM_MIRROR_CONFIG ? [env.SWIFTPM_MIRROR_CONFIG] : []),
  ]) {
    const config = readJsonConfig(file);
    mirrors.push(...(config?.object ?? []));
  }
  return { registries, mirrors };
}

/** A swift identifier from a repository URL or a registry identity. */
function swiftName(text) {
  const path = String(text)
    .replace(/^[a-z+]+:\/\//i, "")
    .replace(/^[^/@]+@([^:/]+):/, "$1/")
    .replace(/\.git\/?$/, "");
  const parts = path.split("/").filter(Boolean);
  if (parts.length > 1) {
    return {
      type: "swift",
      namespace: parts.slice(0, -1).join("/"),
      name: parts.at(-1),
    };
  }
  const [scope, ...rest] = path.split(".");
  return rest.length
    ? { type: "swift", namespace: scope, name: rest.join(".") }
    : { type: "swift", name: path };
}

function couldBeInScope(descriptor, scope) {
  return [`${scope}.`, `${scope}/`].some((prefix) =>
    overlapsPrefix(descriptor, prefix),
  );
}

function checkSwift({ toolArgs, args, cwd, options, policy }) {
  const at = toolArgs.findIndex((arg) =>
    ["package", "build", "test", "run"].includes(arg),
  );
  if (at < 0) {
    return toolArgs.some((arg) =>
      /^-{1,2}(version|print-target-info)$/.test(arg),
    )
      ? safe()
      : unsafe("this swift command cannot be checked");
  }
  if (
    toolArgs[at] === "package" &&
    toolArgs.some((arg) =>
      ["clean", "reset", "describe", "dump-package", "purge-cache"].includes(
        arg,
      ),
    )
  ) {
    return safe();
  }
  const env = childBase(options);
  const named = flagValues(toolArgs, "--package-path")[0];
  const manifest = named
    ? join(resolve(cwd, named), "Package.swift")
    : findUp(cwd, ["Package.swift"]);
  const packageDir = manifest ? dirname(manifest) : cwd;
  const configPath = flagValues(toolArgs, "--config-path")[0];
  const { registries, mirrors } = readSettings(
    configDirectories(packageDir, env, configPath && resolve(cwd, configPath)),
    env,
  );
  for (const url of flagValues(toolArgs, "--default-registry-url")) {
    registries.set("[default]", [url]);
  }
  // A mirror of an internal repository is another place the name is sent.
  if (
    mirrors.some(
      ({ original, mirror }) =>
        !isTrustedLocation(policy, mirror) &&
        (policy.isInternal(swiftName(original)) ||
          (String(original).includes("://") && policy.isTrustedHost(original))),
    )
  ) {
    return unsafe("a mirror sends an internal package to an untrusted host");
  }
  const untrusted = [...registries].filter(
    ([, urls]) => !urls.every((url) => isTrustedLocation(policy, url)),
  );
  const fromScm = toolArgs.some((arg) => SCM_TO_REGISTRY.includes(arg));
  const exposed = untrusted.some(
    ([scope]) =>
      scope === "[default]" ||
      policy
        .internalPatternsFor("swift")
        .some((descriptor) => couldBeInScope(descriptor, scope)),
  );
  if (!exposed && !(fromScm && untrusted.length)) {
    return safe();
  }
  const resolved = readJsonConfig(join(packageDir, "Package.resolved"));
  const pins = resolved?.pins ?? resolved?.object?.pins;
  if (
    fromScm ||
    !pins ||
    // `update` looks for new versions whatever the lock file holds.
    toolArgs.includes("update") ||
    !endsWithToolArgs(args, toolArgs) ||
    pins.some(
      (pin) =>
        pin.kind === "registry" && policy.isInternal(swiftName(pin.identity)),
    )
  ) {
    return unsafe(
      "a registry that is not trusted could be asked about an internal package",
    );
  }
  if (
    args.some((arg) =>
      [
        RESOLVED_ONLY,
        "--force-resolved-versions",
        "--disable-automatic-resolution",
      ].includes(arg),
    )
  ) {
    return safe();
  }
  // `args` may start with the tool, as with `xcrun swift`.
  const insert = args.length - toolArgs.length + at + 1;
  return madeSafe({
    args: [...args.slice(0, insert), RESOLVED_ONLY, ...args.slice(insert)],
  });
}

/** sourcekitten asks SourceKit about source code and builds nothing. */
function checkSourcekitten({ toolArgs }) {
  return [
    "structure",
    "index",
    "module-info",
    "syntax",
    "format",
    "version",
  ].includes(toolArgs[0])
    ? safe()
    : unsafe("this sourcekitten command may build the package");
}

registerPreflight("swift", settle(checkSwift));
registerPreflight("sourcekitten", settle(checkSourcekitten));
