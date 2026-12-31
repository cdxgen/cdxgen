/**
 * Pre-flight of `go` and golem.
 *
 * The framework gives every Go tool `policy.childEnv`, which appends the
 * internal patterns to GOPRIVATE, GONOPROXY and GONOSUMDB as it finds them in
 * the environment. A value written by `go env -w` lives in a file that those
 * variables would override, so it is read here and merged in. The other
 * settings of the file, such as GOPROXY and GOFLAGS, are not set on the child
 * and stay in force.
 *
 * Patterns the policy took from Go's own settings are covered as long as the
 * child's variables hold those globs, which is why the values of all three are
 * carried into each other.
 *
 * GONOPROXY is only widened when GOPROXY has an entry that is not trusted. An
 * organization whose proxy serves its internal modules keeps using it.
 */

import { resolve } from "node:path";

import { safeSpawnSync } from "../../core/fs.js";
import {
  PACKAGE_TOOL_FAMILIES,
  registerPreflight,
} from "../../core/packageTools.js";
import { goEnvFilePath, readGoEnvFile } from "../../parsers/internalRoutes.js";
import {
  childBase,
  homeDir,
  isTrustedLocation,
  madeSafe,
  readConfig,
  safe,
  settle,
} from "./nativeShared.js";

const PUBLIC_PROXY = "https://proxy.golang.org,direct";

const PRIVACY_VARIABLES = ["GOPRIVATE", "GONOPROXY", "GONOSUMDB"];

/** A value that marks where the policy appended its globs. */
const MARKER = "-";

/** The variables of the file `go env -w` writes. */
function readGoEnv(env, cwd) {
  const path = goEnvFilePath(env, homeDir(env));
  return readGoEnvFile((path && readConfig(resolve(cwd, path))) || "")
    .variables;
}

function entries(value) {
  return String(value ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry && entry !== "none");
}

function joined(...lists) {
  return [...new Set(lists.flat())].join(",");
}

function checkGo({ cwd, options, policy }) {
  const env = childBase(options);
  const file = readGoEnv(env, cwd);
  const get = (name) => env[name] || file[name] || "";
  const goPrivate = get("GOPRIVATE");
  // Unset, the other two take the value of GOPRIVATE.
  const noProxy = get("GONOPROXY") || goPrivate;
  const noSum = get("GONOSUMDB") || goPrivate;
  const proxyTrusted = (get("GOPROXY") || PUBLIC_PROXY)
    .split(/[,|]/)
    .map((entry) => entry.trim())
    .filter((entry) => entry && entry !== "off" && entry !== "direct")
    .every((entry) => isTrustedLocation(policy, entry));
  const globs = entries(
    policy.childEnv(
      { GOPRIVATE: MARKER, GONOPROXY: MARKER, GONOSUMDB: MARKER },
      "go",
    ).GOPRIVATE,
  ).filter((entry) => entry !== MARKER);

  // The policy read the settings of cdxgen's own environment, which a child
  // may be started without.
  const own = childBase();
  const privateValue = joined(
    entries(goPrivate),
    PRIVACY_VARIABLES.flatMap((name) => entries(own[name])),
    globs,
  );
  const sumValue = joined(
    entries(noSum),
    entries(privateValue),
    entries(noProxy),
  );
  const proxyValue = proxyTrusted
    ? joined(entries(noProxy))
    : joined(entries(noProxy), entries(privateValue), entries(noSum));
  const result = {};
  let changed = false;
  for (const [name, value, before] of [
    ["GOPRIVATE", privateValue, goPrivate],
    ["GONOSUMDB", sumValue, noSum],
    ["GONOPROXY", proxyValue, noProxy],
  ]) {
    // `none` keeps GONOPROXY from taking the value of GOPRIVATE.
    const next = value || (privateValue ? "none" : "");
    if (next) {
      result[name] = next;
    }
    changed ||= joined(entries(next)) !== joined(entries(before));
  }
  return changed
    ? madeSafe({ env: result })
    : { ...safe(), ...(Object.keys(result).length ? { env: result } : {}) };
}

const offlineSupport = new Map();

/** Whether `golem analyze` documents `--offline`. */
function golemHasOffline(command, options) {
  if (!offlineSupport.has(command)) {
    const probe = safeSpawnSync(command, ["analyze", "--help"], {
      shell: false,
      ...(options?.env && { env: options.env }),
    });
    offlineSupport.set(
      command,
      probe?.status === 0 &&
        /(^|\s)--?offline(\s|$)/m.test(`${probe.stdout}\n${probe.stderr}`),
    );
  }
  return offlineSupport.get(command);
}

function checkGolem(context) {
  const { command, args, toolArgs, options } = context;
  let result;
  try {
    result = settle(checkGo)(context);
  } catch {
    result = { verdict: "unsafe", reason: "its Go configuration failed" };
  }
  if (
    result.verdict === "unsafe" &&
    toolArgs[0] === "analyze" &&
    args?.length === toolArgs.length &&
    // golem rejects --offline together with --mod mod, which may download.
    !(args.includes("--mod") && args[args.indexOf("--mod") + 1] === "mod") &&
    golemHasOffline(command, options)
  ) {
    return madeSafe({ args: [...args, "--offline"] });
  }
  return result;
}

registerPreflight(
  PACKAGE_TOOL_FAMILIES.go.filter((tool) => tool !== "golem"),
  settle(checkGo),
);
registerPreflight("golem", checkGolem);
