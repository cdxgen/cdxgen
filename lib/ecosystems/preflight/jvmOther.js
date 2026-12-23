/**
 * The pre-flight checks of sbt, Mill, Leiningen, the Clojure CLI, Bazel and
 * scala-cli. None of them can be told from outside which groups a repository
 * may be asked for.
 *
 * sbt is safe when a repositories file lists only trusted hosts and replaces
 * the repositories of the build (`sbt.override.build.repos`), which cdxgen can
 * switch on. The others add repositories from the project's build files, which
 * are programs or cannot be overridden as a whole, so they are not run.
 *
 * What this cannot cover for sbt: the build definition is a program, and it
 * can open its own connections or replace the resolvers after the override.
 */

import "../../core/directoryOrder.js";

import { readdirSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";

import { parseMavenArgs } from "../../core/env.js";
import { safeExistsSync } from "../../core/fs.js";
import {
  PACKAGE_TOOL_FAMILIES,
  registerPreflight,
  SBT_LAUNCHER,
} from "../../core/packageTools.js";
import {
  childVariables,
  isHarmlessJvmOptions,
  isLocalFileUrl,
  javaUserHome,
  readOptionalFile,
  systemProperties,
} from "./maven.js";

/** Variables whose options reach the JVM that sbt starts. */
const SBT_OPTION_VARIABLES = [
  "JAVA_TOOL_OPTIONS",
  "JVM_OPTS",
  "JDK_JAVA_OPTIONS",
  "JAVA_OPTS",
  "SBT_OPTS",
];

const SBT_ROUTE_PROPERTIES = [
  "sbt.repository.config",
  "sbt.override.build.repos",
  "sbt.boot.",
  "sbt.global.base",
  "sbt.ivy.",
  "sbt.coursier",
  "coursier.",
  "user.home",
  "http.",
  "https.",
  "socks",
  "java.net.",
  "javax.net.",
];

/** Words of a build that can replace the repositories sbt was given. */
const RESOLVER_OVERRIDES =
  /\b(externalResolvers|fullResolvers|appResolvers|csrResolvers|bootResolvers|allResolvers|coursierResolvers|overrideBuildResolvers|csrConfiguration|ivyConfiguration|dependencyResolution|moduleConfigurations)\b|sbt\.(override\.build\.repos|repository\.config)/;

function isSbtRouteProperty(key) {
  return SBT_ROUTE_PROPERTIES.some((prefix) => key.startsWith(prefix));
}

/** Whether the options a project supplies to sbt leave the route alone. */
function projectOptionsAreHarmless(cwd) {
  const jvm = (readOptionalFile(join(cwd, ".jvmopts")) || "")
    .split("\n")
    .filter((line) => !line.trim().startsWith("#"))
    .flatMap((line) => parseMavenArgs(line.trim()));
  if (!isHarmlessJvmOptions(jvm, isSbtRouteProperty)) {
    return false;
  }
  const sbt = (readOptionalFile(join(cwd, ".sbtopts")) || "")
    .split("\n")
    .filter((line) => !line.trim().startsWith("#"))
    .flatMap((line) => parseMavenArgs(line.trim()));
  const options = [];
  for (const token of sbt) {
    if (token.startsWith("-J")) {
      options.push(token.slice(2));
    } else if (token.startsWith("-D")) {
      options.push(token);
    } else if (!["-batch", "-no-colors", "-v", "-debug"].includes(token)) {
      return false;
    }
  }
  return isHarmlessJvmOptions(options, isSbtRouteProperty);
}

/**
 * The build definition: every `.sbt` file, of subprojects and of the meta
 * builds too, and the Scala sources under a `project` directory. Undefined
 * when the tree is too large to read.
 */
function buildFilesOf(cwd) {
  const files = [];
  const queue = [cwd];
  let seen = 0;
  while (queue.length) {
    const dir = queue.shift();
    const inProject = relative(cwd, dir).split(sep).includes("project");
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (++seen > 50000) {
        return undefined;
      }
      if (entry.isDirectory()) {
        if (!["node_modules", "target", ".git"].includes(entry.name)) {
          queue.push(join(dir, entry.name));
        }
      } else if (
        entry.name.endsWith(".sbt") ||
        (inProject && entry.name.endsWith(".scala"))
      ) {
        files.push(join(dir, entry.name));
      }
    }
  }
  return files;
}

/**
 * Whether sbt would hand the command to its thin client, which sbt 2 does
 * unless it is told `--server`.
 */
function usesThinClient(toolArgs, cwd, variable) {
  if (toolArgs.includes("--client") || toolArgs.includes("-client")) {
    return true;
  }
  if (toolArgs.includes("--server")) {
    return false;
  }
  const version = /^\s*sbt\.version\s*=\s*(\d+)/m.exec(
    readOptionalFile(join(cwd, "project", "build.properties")) || "",
  );
  return (
    variable("SBT_NATIVE_CLIENT") === "true" ||
    Number(version?.[1] || 1) >= 2 ||
    safeExistsSync(join(cwd, "project", "target", "active.json"))
  );
}

/**
 * Whether every entry of an sbt repositories file is local or on a trusted
 * host. A predefined name other than the local ones means a public host.
 */
function repositoriesAreTrusted(content, policy) {
  let entries = 0;
  let inSection = false;
  for (const raw of content.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    if (line.startsWith("[")) {
      inSection = line === "[repositories]";
      continue;
    }
    if (!inSection) {
      continue;
    }
    entries++;
    const colon = line.indexOf(":");
    const name = (colon < 0 ? line : line.slice(0, colon)).trim();
    if (colon < 0) {
      if (!["local", "maven-local"].includes(name)) {
        return false;
      }
      continue;
    }
    const [url, ...patterns] = line
      .slice(colon + 1)
      .split(",")
      .map((part) => part.trim());
    // A pattern with its own scheme would not go to the URL before it.
    if (patterns.some((part) => part.includes("://"))) {
      return false;
    }
    const local = url.startsWith("file:") && isLocalFileUrl(url);
    if (
      !local &&
      (url.includes("${") ||
        !/^https?:\/\//i.test(url) ||
        !policy.isTrustedHost(url))
    ) {
      return false;
    }
  }
  return entries > 0;
}

/**
 * The pre-flight check of `sbt`.
 *
 * @param {Object} context What `registerPreflight` hands to a check
 * @returns {{verdict: string, args?: string[], reason?: string}}
 */
export function sbtPreflight({ args, options, cwd, policy, toolArgs }) {
  const unsafe = (reason) => ({ verdict: "unsafe", reason });
  const variable = childVariables(options);
  const workingDir = resolve(cwd);
  // `java -jar` starts the launcher itself, which has no client.
  const launcher = (args || []).some((arg) => SBT_LAUNCHER.test(arg));
  if (!launcher && usesThinClient(toolArgs, workingDir, variable)) {
    return unsafe("a running sbt server would answer with its own settings");
  }
  if (!projectOptionsAreHarmless(workingDir)) {
    return unsafe("its project gives sbt options that cannot be checked");
  }
  const buildFiles = buildFilesOf(workingDir);
  if (!buildFiles) {
    return unsafe("its build is too large to check for other resolvers");
  }
  if (
    buildFiles.some((file) =>
      RESOLVER_OVERRIDES.test(readOptionalFile(file) || ""),
    )
  ) {
    return unsafe("its build replaces the resolvers");
  }
  const operatorArgs = [
    ...SBT_OPTION_VARIABLES.flatMap((name) => parseMavenArgs(variable(name))),
    ...toolArgs.map((arg) => (arg.startsWith("-J") ? arg.slice(2) : arg)),
  ];
  const properties = systemProperties(operatorArgs);
  const override = properties.get("sbt.override.build.repos");
  if (override !== undefined && override !== "true") {
    return unsafe("the repositories of the build are left in place");
  }
  const base =
    properties.get("sbt.global.base") ||
    join(javaUserHome(variable, properties), ".sbt");
  const repositories = resolve(
    workingDir,
    properties.get("sbt.repository.config") || join(base, "repositories"),
  );
  const content = readOptionalFile(repositories);
  if (content === undefined || !repositoriesAreTrusted(content, policy)) {
    return unsafe(
      "no repositories file limits it to repositories on trusted hosts",
    );
  }
  if (override === "true") {
    return { verdict: "safe" };
  }
  const all = (args || []).map(String);
  // Both sbt's script and `java -jar` take the property first.
  const own = all.filter(
    (arg, i) => !SBT_LAUNCHER.test(all[i + 1]) && !SBT_LAUNCHER.test(arg),
  );
  if (
    own.length !== toolArgs.length ||
    own.some((arg, i) => arg !== toolArgs[i])
  ) {
    return unsafe("its command line cannot be extended");
  }
  return {
    verdict: "made-safe",
    args: ["-Dsbt.override.build.repos=true", ...all],
  };
}

/**
 * The check of the tools whose resolution cannot be restricted from outside.
 *
 * @param {Object} context What `registerPreflight` hands to a check
 * @returns {{verdict: string, reason?: string}}
 */
export function unroutablePreflight({ tool, toolArgs }) {
  // Stopping the Bazel server reads no build file.
  const command = toolArgs.find((arg) => !arg.startsWith("-"));
  if (tool === "bazel" && command === "shutdown") {
    return { verdict: "safe" };
  }
  return {
    verdict: "unsafe",
    reason: "its repositories cannot be restricted from outside the project",
  };
}

registerPreflight("sbt", sbtPreflight);
registerPreflight(
  PACKAGE_TOOL_FAMILIES["jvm-other"].filter((tool) => tool !== "sbt"),
  unroutablePreflight,
);
