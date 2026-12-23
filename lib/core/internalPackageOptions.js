/**
 * The command line options of the internal package policy, shared by every
 * entry point that accepts them.
 */

import process from "node:process";

import { toCamel } from "./paths.js";

/**
 * yargs definitions, by option name. They have no `choices`, since yargs would
 * apply those to a project configuration's value too; the policy checks the
 * level itself.
 */
export const INTERNAL_PACKAGE_OPTIONS = Object.freeze({
  "internal-package-prefix": {
    description:
      "Package names that are internal, such as @acme/, pkg:maven/com.acme or acme-*. Internal names are sent only to --internal-registry hosts. Repeat the flag for several patterns.",
    nargs: 1,
    type: "array",
  },
  "internal-package-prefix-file": {
    description: "File with one internal package pattern per line.",
    nargs: 1,
    type: "array",
  },
  "internal-registry": {
    description:
      "URL or host of a registry, mirror or forge that may receive internal package names. Repeat the flag for several.",
    nargs: 1,
    type: "array",
  },
  "internal-package-policy": {
    description:
      "How much a run gives up to keep internal names in: metadata-only, safe (default) or strict.",
    type: "string",
  },
  "internal-package-detect": {
    type: "boolean",
    default: true,
    description:
      "Treat names that the configuration routes only to another registry as internal. Pass --no-internal-package-detect to turn this off.",
  },
  "internal-registry-only": {
    type: "boolean",
    default: false,
    description:
      "Run package tools in a sandbox that reaches only --internal-registry hosts and loopback. A tool that cannot be confined is skipped.",
  },
  "egress-report": {
    description:
      "Write a report of the hosts contacted and the requests withheld to this file.",
    type: "string",
  },
});

/**
 * Every value a flag is given on a command line, in order. A flag without a
 * value yields an empty string, which the policy refuses.
 */
function flagValues(argv, option) {
  const flags = new Set([`--${option}`, `--${toCamel(option)}`]);
  const values = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = String(argv[i]);
    if (arg === "--") {
      break;
    }
    const equals = arg.indexOf("=");
    if (equals > 0 && flags.has(arg.slice(0, equals))) {
      values.push(arg.slice(equals + 1));
    } else if (flags.has(arg)) {
      const next = String(argv[i + 1] ?? "");
      values.push(next.startsWith("--") ? "" : next);
      i++;
    }
  }
  return values;
}

/**
 * The policy options of a run, with the operator's values kept apart from the
 * project's. yargs merges both into one value per option, so the operator's
 * are read from the command line here; the policy reads the CDXGEN_*
 * variables itself.
 *
 * @param {Object} input
 * @param {string[]} [input.argv] Command line arguments, without the program
 * @param {Object} [input.projectConfig] Sanitized project configuration
 * @returns {Object} Options for `createPackagePolicy`
 */
export function internalPackageOptions({
  argv = process.argv.slice(2),
  projectConfig = {},
} = {}) {
  const project = (option) =>
    projectConfig[option] ?? projectConfig[toCamel(option)];
  const detect = argv.reduce((choice, arg) => {
    if (arg === "--no-internal-package-detect") {
      return false;
    }
    return arg === "--internal-package-detect=false" ? false : choice;
  }, undefined);
  const registryOnly = argv.reduce((choice, arg) => {
    const [flag, value] = String(arg).split("=", 2);
    if (
      flag === "--internal-registry-only" ||
      flag === "--internalRegistryOnly"
    ) {
      return value !== "false";
    }
    return flag === "--no-internal-registry-only" ? false : choice;
  }, undefined);
  return {
    internalRegistryOnly: registryOnly,
    internalPackagePrefix: flagValues(argv, "internal-package-prefix"),
    internalPackagePrefixFile: flagValues(argv, "internal-package-prefix-file"),
    internalRegistry: flagValues(argv, "internal-registry"),
    internalPackagePolicy: flagValues(argv, "internal-package-policy").at(-1),
    internalPackageDetect: detect,
    projectInternalPackagePrefix: project("internal-package-prefix"),
    projectInternalPackagePolicy: project("internal-package-policy"),
  };
}
