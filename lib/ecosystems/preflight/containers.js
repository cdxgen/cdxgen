/**
 * Pre-flight of container tools.
 *
 * An image whose reference names a registry is fetched from that registry. A
 * reference without one goes to Docker Hub with docker and nerdctl, and to the
 * `unqualified-search-registries` with podman, so an internal name written
 * that way is refused unless those hosts are trusted, or the operator typed
 * that image as what to scan. A registry mirror is told the name too.
 */

import { join } from "node:path";
import process from "node:process";

import {
  PACKAGE_TOOL_FAMILIES,
  registerPreflight,
} from "../../core/packageTools.js";
import {
  childBase,
  homeDir,
  isTrustedLocation,
  listDirectory,
  readJsonConfig,
  readTomlConfig,
  safe,
  settle,
  unsafe,
} from "./nativeShared.js";

const HUB_HOSTS = new Set([
  "docker.io",
  "index.docker.io",
  "registry-1.docker.io",
]);

/** Flags of `run` and `create` that take no value. */
const RUN_SWITCHES = new Set([
  "--rm",
  "-i",
  "-t",
  "-it",
  "-ti",
  "-d",
  "-q",
  "-P",
  "--detach",
  "--init",
  "--interactive",
  "--no-healthcheck",
  "--privileged",
  "--publish-all",
  "--quiet",
  "--read-only",
  "--tty",
]);

/** Flags of `run` and `create` that take the next argument. */
const RUN_VALUES = new Set([
  "-c",
  "-e",
  "-h",
  "-l",
  "-m",
  "-p",
  "-u",
  "-v",
  "-w",
  "--add-host",
  "--annotation",
  "--authfile",
  "--cap-add",
  "--cap-drop",
  "--cpus",
  "--device",
  "--dns",
  "--entrypoint",
  "--env",
  "--env-file",
  "--gpus",
  "--group-add",
  "--hostname",
  "--ipc",
  "--isolation",
  "--label",
  "--memory",
  "--mount",
  "--name",
  "--network",
  "--net",
  "--pid",
  "--platform",
  "--publish",
  "--pull",
  "--restart",
  "--security-opt",
  "--shm-size",
  "--stop-signal",
  "--tmpfs",
  "--ulimit",
  "--user",
  "--userns",
  "--volume",
  "--workdir",
]);

const GLOBAL_VALUES = new Set([
  "--config",
  "--connection",
  "--context",
  "--host",
  "--log-level",
  "--namespace",
  "--url",
  "-H",
  "-c",
  "-l",
  "-n",
]);

const PACKAGE_COMMANDS =
  /(^|[\s;&|])(bundle|gem|npm|pnpm|yarn|pip|uv|poetry|mvn|gradle|go|cargo|composer|dotnet|apt-get|apk)([\s;&|]|$)/;

/** The arguments from the subcommand on. */
function afterGlobals(args) {
  let at = 0;
  while (args[at]?.startsWith("-")) {
    at += GLOBAL_VALUES.has(args[at]) ? 2 : 1;
  }
  return args.slice(at);
}

/** The image a `run` or `create` uses, and what it runs in it. */
function runImage(args) {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!arg.startsWith("-")) {
      return { image: arg, command: args.slice(i + 1) };
    }
    if (RUN_VALUES.has(arg)) {
      i++;
    } else if (!RUN_SWITCHES.has(arg) && !arg.includes("=")) {
      return undefined;
    }
  }
  return undefined;
}

/**
 * Read an image reference.
 *
 * @returns {{registry: string|undefined, namespace: string, name: string}|undefined}
 *   Undefined for a reference to something already on this machine
 */
function readReference(reference) {
  const transport = reference.match(/^([a-z][a-z-]*):(\/\/)?/);
  let text = reference;
  if (transport && transport[1] === "docker" && transport[2]) {
    text = reference.slice(transport[0].length);
  } else if (
    /^(dir|docker-archive|docker-daemon|oci|oci-archive|containers-storage|sif|tarball):/.test(
      reference,
    )
  ) {
    return undefined;
  }
  if (/^(sha256:)?[0-9a-f]{64}$/.test(text)) {
    return undefined;
  }
  const bare = text.split("@")[0];
  const parts = bare.split("/");
  const first = parts.length > 1 ? parts[0] : "";
  const hasRegistry =
    first === "localhost" || first.includes(".") || first.includes(":");
  const path = hasRegistry ? parts.slice(1) : parts;
  return {
    registry: hasRegistry ? first.toLowerCase() : undefined,
    namespace: path.slice(0, -1).join("/"),
    name: path.at(-1).split(":")[0],
  };
}

/** The registries.conf files podman, buildah and skopeo read. */
function registriesConfiguration(env) {
  const user = join(
    env.XDG_CONFIG_HOME || join(homeDir(env), ".config"),
    "containers",
  );
  const override = env.CONTAINERS_REGISTRIES_CONF;
  const main = readTomlConfig(join(user, "registries.conf"))
    ? user
    : "/etc/containers";
  const dropIns = ["/etc/containers", user].flatMap((base) => {
    const dir = join(base, "registries.conf.d");
    return listDirectory(dir)
      .filter((entry) => entry.name.endsWith(".conf"))
      .map((entry) => join(dir, entry.name))
      .sort();
  });
  // Short names that podman was once asked about.
  const remembered = join(
    env.XDG_CACHE_HOME || join(homeDir(env), ".cache"),
    "containers",
    "short-name-aliases.conf",
  );
  const merged = { search: [], aliases: {}, registries: [] };
  for (const file of [
    override || join(main, "registries.conf"),
    ...dropIns,
    remembered,
  ]) {
    const config = readTomlConfig(file);
    if (!config) {
      continue;
    }
    // Whether the drop-in files apply beside a named file differs between
    // versions, so there only their mirrors are taken.
    if (!override || file === override) {
      merged.search = config["unqualified-search-registries"] ?? merged.search;
      Object.assign(merged.aliases, config.aliases);
    }
    merged.registries.push(...(config.registry ?? []));
  }
  return merged;
}

/** Whether a `[[registry]]` prefix, which may start with `*.`, is of a host. */
function isOfHost(prefix, registry) {
  const host = prefix.split("/")[0];
  return host.startsWith("*.")
    ? registry.endsWith(host.slice(1))
    : host === registry;
}

/** The mirrors that would be told about an image of a registry. */
function mirrorsOf(tool, registry, env) {
  const home = homeDir(env);
  const config = env.XDG_CONFIG_HOME || join(home, ".config");
  if (tool === "docker") {
    if (!HUB_HOSTS.has(registry)) {
      return [];
    }
    return [
      "/etc/docker/daemon.json",
      join(home, ".docker", "daemon.json"),
      join(config, "docker", "daemon.json"),
    ].flatMap((file) => readJsonConfig(file)?.["registry-mirrors"] ?? []);
  }
  if (tool === "nerdctl") {
    const host = HUB_HOSTS.has(registry) ? "docker.io" : registry;
    return [
      "/etc/containerd/certs.d",
      "/etc/nerdctl/certs.d",
      join(config, "containerd", "certs.d"),
      join(config, "nerdctl", "certs.d"),
    ]
      .flatMap((base) =>
        [host, "_default"].map((name) => join(base, name, "hosts.toml")),
      )
      .flatMap((file) => {
        const hosts = readTomlConfig(file);
        return [
          ...Object.keys(hosts?.host ?? {}),
          ...(hosts?.server ? [hosts.server] : []),
        ];
      });
  }
  return registriesConfiguration(env)
    .registries.filter((entry) =>
      isOfHost(String(entry.prefix || entry.location || ""), registry),
    )
    .flatMap((entry) => [
      ...(entry.location ? [entry.location] : []),
      ...(entry.mirror ?? []).map((mirror) => mirror.location),
    ])
    .filter((location) => String(location).split("/")[0] !== registry);
}

/** Whether podman runs here, so that its configuration is the one read. */
function isLocalPodman(args, env) {
  return (
    process.platform === "linux" &&
    !env.CONTAINER_HOST &&
    !env.CONTAINER_CONNECTION &&
    !args.some((arg) => /^(--remote|--connection|--url)/.test(arg))
  );
}

const trustedHost = (policy, location) =>
  isTrustedLocation(
    policy,
    String(location).includes("://") ? location : `https://${location}`,
  );

/** The reason an image cannot be fetched, or nothing. */
function checkImage(reference, { tool, toolArgs, options, policy }) {
  const image = readReference(reference);
  if (!image) {
    return undefined;
  }
  const env = childBase(options);
  const identifier = {
    type: "docker",
    namespace: image.namespace,
    name: image.name,
    registry: image.registry,
  };
  const internal = policy.isInternal(identifier);
  // The host of the image the operator typed may be told about that image.
  const allowed = (registry) =>
    trustedHost(policy, registry) ||
    policy.isScanTarget(`https://${registry}`, identifier);
  let registries = [image.registry];
  if (!image.registry) {
    if (!internal) {
      return undefined;
    }
    registries = ["docker.io"];
    if (["podman", "buildah", "skopeo"].includes(tool)) {
      if (!isLocalPodman(toolArgs, env)) {
        return "an internal image has no registry and the search list cannot be read";
      }
      const config = registriesConfiguration(env);
      const short = reference.replace(/^docker:\/\//, "").split(/[:@]/)[0];
      const alias = config.aliases[short];
      registries = alias ? [String(alias).split("/")[0]] : config.search;
    }
    if (!registries.length) {
      return "the registries an internal image would be asked of cannot be read";
    }
    if (!registries.every(allowed)) {
      return "an internal image without a registry would be asked of a public one, write it with its registry";
    }
  }
  if (!internal && !registries.every(allowed)) {
    return undefined;
  }
  const mirrored = registries.some((registry) =>
    mirrorsOf(tool, registry, env).some(
      (mirror) => !trustedHost(policy, mirror),
    ),
  );
  return mirrored
    ? "a registry mirror that is not trusted would be told about the image"
    : undefined;
}

/** The image references a command fetches, or undefined when unknown. */
function fetchedImages(tool, args) {
  let [subcommand, ...rest] = afterGlobals(args);
  if (["image", "container"].includes(subcommand)) {
    [subcommand, ...rest] = rest;
  }
  const words = rest.filter(
    (arg, at) =>
      !arg.startsWith("-") &&
      !["--platform", "--authfile", "--arch", "--os"].includes(rest[at - 1]),
  );
  if (["run", "create"].includes(subcommand)) {
    const found = runImage(rest);
    if (!found) {
      return undefined;
    }
    // Only a flag before the image is one of the tool; the last one counts.
    const flags = rest.slice(0, rest.length - found.command.length - 1);
    const pull = flags.reduce(
      (value, arg, at) =>
        arg.startsWith("--pull=")
          ? arg.slice("--pull=".length)
          : arg === "--pull"
            ? flags[at + 1]
            : value,
      undefined,
    );
    return {
      images: pull === "never" ? [] : [found.image],
      command: found.command,
    };
  }
  if (
    [
      "attach",
      "commit",
      "cp",
      "events",
      "exec",
      "kill",
      "logs",
      "machine",
      "network",
      "port",
      "restart",
      "start",
      "stats",
      "system",
      "top",
      "volume",
      "wait",
      "prune",
    ].includes(subcommand)
  ) {
    return { images: [] };
  }
  if (subcommand === "pull") {
    return { images: words };
  }
  if (tool === "skopeo" && ["inspect", "copy"].includes(subcommand)) {
    return { images: words };
  }
  if (
    tool === "crane" &&
    ["manifest", "config", "digest"].includes(subcommand)
  ) {
    return { images: words };
  }
  if (tool === "oras" && ["manifest", "discover"].includes(subcommand)) {
    return { images: words.slice(-1) };
  }
  if (subcommand === "manifest" && words[0] === "inspect") {
    return { images: words.slice(1) };
  }
  return undefined;
}

function checkContainer(context) {
  const { tool, toolArgs, policy } = context;
  if (toolArgs.some((arg) => /^--(registries-conf|hosts-dir)\b/.test(arg))) {
    return unsafe("its registry configuration is named on the command line");
  }
  const fetched = fetchedImages(tool, toolArgs);
  if (!fetched) {
    return unsafe("the images this command fetches cannot be told");
  }
  // A package tool in a container reads configuration that is not seen here.
  if (
    fetched.command &&
    PACKAGE_COMMANDS.test(fetched.command.join(" ")) &&
    [
      "gem",
      "npm",
      "pypi",
      "maven",
      "golang",
      "cargo",
      "composer",
      "nuget",
    ].some((type) => policy.internalPatternsFor(type).length)
  ) {
    return unsafe("it runs a package tool in a container");
  }
  for (const reference of fetched.images) {
    const reason = checkImage(reference, context);
    if (reason) {
      return unsafe(reason);
    }
  }
  return safe();
}

registerPreflight(PACKAGE_TOOL_FAMILIES.containers, settle(checkContainer));
