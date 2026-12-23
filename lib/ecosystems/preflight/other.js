/**
 * Pre-flight of conan, mix, rebar3, cabal, stack, dart, flutter, elm, helm,
 * terraform and tofu.
 *
 * cdxgen starts none of them but helm, to render a chart it copied, and helm
 * downloads nothing to render a chart that is a directory. The others are safe
 * only for commands that read local files, or with their own offline switch.
 */

import { resolve } from "node:path";

import {
  PACKAGE_TOOL_FAMILIES,
  registerPreflight,
} from "../../core/packageTools.js";
import {
  childBase,
  isDirectory,
  safe,
  settle,
  unsafe,
} from "./nativeShared.js";

/** Flags of `helm template` and `helm lint` that take the next argument. */
const HELM_VALUES = new Set([
  "-a",
  "-f",
  "-n",
  "-s",
  "--api-versions",
  "--kube-version",
  "--name-template",
  "--namespace",
  "--output-dir",
  "--set",
  "--set-file",
  "--set-json",
  "--set-literal",
  "--set-string",
  "--show-only",
  "--values",
]);

const HELM_SWITCHES = new Set([
  "--debug",
  "--generate-name",
  "--include-crds",
  "--is-upgrade",
  "--no-hooks",
  "--skip-crds",
  "--skip-tests",
  "--strict",
]);

function checkHelm({ toolArgs, cwd }) {
  const [subcommand, ...rest] = toolArgs;
  if (["version", "env", "help"].includes(subcommand)) {
    return safe();
  }
  if (!["template", "lint"].includes(subcommand)) {
    return unsafe("this helm command may download charts");
  }
  const words = [];
  for (let i = 0; i < rest.length; i++) {
    const name = rest[i].split("=")[0];
    if (!rest[i].startsWith("-")) {
      words.push(rest[i]);
    } else if (HELM_VALUES.has(name)) {
      i += rest[i].includes("=") ? 0 : 1;
    } else if (!HELM_SWITCHES.has(name)) {
      return unsafe("a helm flag may download charts");
    }
  }
  const chart = words.at(-1);
  return words.length && words.length <= 2 && isDirectory(resolve(cwd, chart))
    ? safe()
    : unsafe("the chart is not a directory on this machine");
}

/** Arguments with which a tool asks no remote about a package. */
const OFFLINE_SWITCHES = {
  cabal: ["--offline"],
  conan: ["--no-remote", "-nr"],
  dart: ["--offline"],
  flutter: ["--offline"],
};

/** Subcommands that read what is on this machine. */
const LOCAL_COMMANDS = {
  terraform: ["fmt", "output", "show", "validate", "version"],
  tofu: ["fmt", "output", "show", "validate", "version"],
};

function checkOther({ tool, toolArgs, options }) {
  // What follows `--` goes to the program that is run.
  const end = toolArgs.indexOf("--");
  const own = end < 0 ? toolArgs : toolArgs.slice(0, end);
  // Only `pub` of dart and flutter is known to honor the switch; `dart run`
  // hands it to the program.
  const honored = !["dart", "flutter"].includes(tool) || own[0] === "pub";
  if (
    (honored && OFFLINE_SWITCHES[tool]?.some((flag) => own.includes(flag))) ||
    LOCAL_COMMANDS[tool]?.includes(toolArgs[0]) ||
    (tool === "mix" && ["1", "true"].includes(childBase(options).HEX_OFFLINE))
  ) {
    return safe();
  }
  return unsafe("where it resolves packages from cannot be checked");
}

registerPreflight("helm", settle(checkHelm));
registerPreflight(
  PACKAGE_TOOL_FAMILIES.other.filter((tool) => tool !== "helm"),
  settle(checkOther),
);
