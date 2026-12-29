// What an extracted filesystem of a firmware image is, and which services it
// starts that matter for its security.
//
// The scripts of an image are hostile text that can hold passwords. They are
// read, never run, and only the answer to a question leaves this module: no
// command line, no path and no name of a script.

import "../core/directoryOrder.js";

import { readdirSync } from "node:fs";
import process from "node:process";

import { readRegularTextFile } from "../core/boundedFile.js";
import { resolveInRootfs, rootfsReadPath } from "../core/rootfsLinks.js";
import { APK_INSTALLED_DB_PATHS } from "./apkInstalledDb.js";
import { firmwareProperty } from "./firmwareModel.js";
import {
  isRootfsFile,
  readRootfsIdentity,
  statPath,
} from "./openwrtPackages.js";
import { OPKG_DB_PATHS } from "./opkgInstalledDb.js";

const MAX_SCRIPT_BYTES = 256 * 1024;
const MAX_SCRIPT_LINES = 10000;
const MAX_LINE_LENGTH = 4096;
const MAX_SCRIPTS = 1024;
const MAX_VARIABLES = 256;

const PACKAGE_DATABASES = [
  ...OPKG_DB_PATHS.map((path) => `${path}/status`),
  ...APK_INSTALLED_DB_PATHS,
  "var/lib/dpkg/status",
  "var/lib/rpm/Packages",
  "var/lib/rpm/rpmdb.sqlite",
  "usr/lib/sysimage/rpm/rpmdb.sqlite",
];

const PROGRAM_DIRS = ["bin", "sbin", "usr/bin", "usr/sbin"];

const TELNET_SERVERS = new Set(["telnetd", "utelnetd", "in.telnetd"]);
const REMOTE_SHELLS = new Set([
  "in.rshd",
  "in.rlogind",
  "in.rexecd",
  "rshd",
  "rlogind",
  "rexecd",
]);
const SHELLS = new Set([
  "sh",
  "ash",
  "bash",
  "csh",
  "dash",
  "hush",
  "ksh",
  "mksh",
  "tcsh",
  "zsh",
]);
const NETWORK_PIPES = new Set(["nc", "ncat", "netcat", "socat"]);

// Words that stand before the command they run.
const PREFIXES = new Set([
  "!",
  "{",
  "command",
  "do",
  "else",
  "env",
  "exec",
  "if",
  "nice",
  "nohup",
  "setsid",
  "sudo",
  "then",
  "time",
  "until",
  "while",
]);

// Helpers of init scripts that take the program as an argument.
const LAUNCHERS = new Set([
  "daemon",
  "procd_set_param",
  "respawn",
  "service_start",
  "start-stop-daemon",
  "start_daemon",
]);

function isDirectory(rootDir, location) {
  const path = resolveInRootfs(rootDir, location);
  return Boolean(path && statPath(path)?.isDirectory());
}

function list(rootDir, location) {
  try {
    return readdirSync(rootfsReadPath(rootDir, location)).sort();
  } catch {
    return [];
  }
}

function readLines(rootDir, location) {
  const text = readRegularTextFile(
    rootfsReadPath(rootDir, location),
    MAX_SCRIPT_BYTES,
    rootDir,
  );
  if (!text || text.slice(0, 1024).includes("\0")) {
    return [];
  }
  return text
    .replaceAll("\\\r\n", " ")
    .replaceAll("\\\n", " ")
    .split("\n", MAX_SCRIPT_LINES)
    .map((line) => line.slice(0, MAX_LINE_LENGTH).trim());
}

const baseName = (word) => word.slice(word.lastIndexOf("/") + 1);

// The words of a command without quotes. Quoting is not followed further: a
// blank inside quotes splits a word, which no question asked here depends on.
function splitWords(command) {
  return command
    .replaceAll('"', "")
    .replaceAll("'", "")
    .split(/\s+/)
    .filter(Boolean);
}

/**
 * Judge the program and arguments of one command.
 *
 * @param {string[]} words Program and arguments
 * @returns {{telnetd: boolean, networkShell: boolean}} What it starts
 */
function judgeProgram(words) {
  let [program, ...args] = words;
  program = baseName(program || "");
  if (["busybox", "toybox", "tcpd"].includes(program) && args.length) {
    [program, ...args] = args;
    program = baseName(program);
  }
  if (SHELLS.has(program) && args[0] === "-c") {
    return judgeProgram(args.slice(1));
  }
  const telnetd = TELNET_SERVERS.has(program);
  // `telnetd -l /bin/sh` asks for no password, and netcat with a shell is one.
  const givesShell = args.some((argument) =>
    SHELLS.has(
      baseName(argument.replace(/^(?:-[a-z]|EXEC:|SYSTEM:)/i, "")).split(
        ",",
        1,
      )[0],
    ),
  );
  return {
    telnetd,
    networkShell:
      REMOTE_SHELLS.has(program) ||
      ((telnetd || NETWORK_PIPES.has(program)) && givesShell),
  };
}

// The program of a launcher such as `start-stop-daemon -S -x /sbin/telnetd`.
function launchedWords(launcher, args) {
  if (launcher === "start-stop-daemon") {
    const isStop = args.some((word) =>
      /^(?:-[A-Z]*K[A-Z]*|--stop)$/.test(word),
    );
    const index = args.findIndex((word) =>
      /^(?:-x|--exec|-a|--startas|-[a-zA-Z]*x)$/.test(word),
    );
    if (isStop || index === -1) {
      return [];
    }
    const separator = args.indexOf("--");
    return [
      args[index + 1] || "",
      ...(separator === -1 ? [] : args.slice(separator + 1)),
    ];
  }
  if (launcher === "procd_set_param") {
    return args[0] === "command" ? args.slice(1) : [];
  }
  const start = args.findIndex((word) => !word.startsWith("-"));
  return start === -1 ? [] : args.slice(start);
}

/**
 * Judge the commands of a shell script. Assignments such as
 * `DAEMON=/usr/sbin/telnetd` are followed, since most init scripts name their
 * program that way. A comment, a test for the file and a `killall` do not
 * count.
 *
 * @param {string[]} lines Lines of the script
 * @returns {{telnetd: boolean, networkShell: boolean}} What it starts
 */
function judgeScript(lines) {
  const variables = new Map();
  const result = { telnetd: false, networkShell: false };
  for (const line of lines) {
    if (!line || line.startsWith("#")) {
      continue;
    }
    const [code] = line.split(/\s#/, 1);
    for (const part of code.split(/[;&|()`]+/)) {
      const words = splitWords(part).map((word) => {
        const name = /^\$\{?([A-Za-z_][A-Za-z0-9_]{0,63})\}?$/.exec(word)?.[1];
        return variables.get(name) ?? word;
      });
      let index = 0;
      while (index < words.length) {
        const assignment = /^([A-Za-z_][A-Za-z0-9_]{0,63})=(.*)$/.exec(
          words[index],
        );
        if (assignment) {
          if (variables.size < MAX_VARIABLES) {
            variables.set(assignment[1], assignment[2]);
          }
        } else if (
          !PREFIXES.has(words[index]) &&
          words[index] !== "local" &&
          words[index] !== "export"
        ) {
          break;
        }
        index++;
      }
      let command = words.slice(index);
      const launcher = baseName(command[0] || "");
      if (LAUNCHERS.has(launcher)) {
        command = launchedWords(launcher, command.slice(1));
      }
      const verdict = judgeProgram(command);
      result.telnetd ||= verdict.telnetd;
      result.networkShell ||= verdict.networkShell;
    }
  }
  return result;
}

// `telnet stream tcp nowait root /usr/sbin/telnetd telnetd`, in which the
// first argument is the name the program is given.
function judgeInetd(lines) {
  return lines
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => {
      const words = splitWords(line).slice(5);
      const program = baseName(words[0] || "");
      const args = words.slice(1);
      if (SHELLS.has(program)) {
        return { telnetd: false, networkShell: true };
      }
      if (["busybox", "tcpd", "toybox"].includes(program)) {
        // The name decides which applet runs.
        return SHELLS.has(baseName(args[0] || ""))
          ? { telnetd: false, networkShell: true }
          : judgeProgram(args);
      }
      return judgeProgram(words);
    });
}

function judgeXinetd(lines) {
  const verdicts = [];
  let service = new Map();
  for (const line of lines) {
    if (line === "}" || line.startsWith("service")) {
      if (
        service.get("disable") !== "yes" &&
        service.get("server") !== undefined
      ) {
        const server = service.get("server");
        const args = splitWords(service.get("server_args") || "");
        verdicts.push(
          SHELLS.has(baseName(server))
            ? { telnetd: false, networkShell: true }
            : judgeProgram([server, ...args]),
        );
      }
      service = new Map();
      continue;
    }
    const separator = line.indexOf("=");
    if (separator > 0 && !line.startsWith("#")) {
      service.set(
        line.slice(0, separator).replace("+", "").trim(),
        line.slice(separator + 1).trim(),
      );
    }
  }
  return verdicts;
}

// `id:runlevels:action:process` of System V, and `tty::action:process` of
// BusyBox.
function judgeInittab(lines) {
  return lines
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => line.split(":"))
    .filter(([, , action]) => action && action !== "off")
    .map((fields) =>
      judgeScript([
        fields
          .slice(3)
          .join(":")
          .replace(/^[-@+]+/, ""),
      ]),
    );
}

/**
 * The scripts that run when the system starts. With run levels, a script in
 * /etc/init.d runs only when a start link leads to it. Without any start link,
 * every script there counts.
 *
 * @param {string} rootDir Root filesystem
 * @returns {string[]} Paths below the root
 */
function startScripts(rootDir) {
  const scripts = [
    "init",
    "linuxrc",
    "etc/preinit",
    "etc/rc",
    "etc/rc.local",
    "etc/rc.sysinit",
    "etc/init.d/rcS",
    "etc/init.d/rc.local",
  ];
  const links = [
    "etc/rc.d",
    "etc/rcS.d",
    ...[1, 2, 3, 4, 5].flatMap((level) => [
      `etc/rc${level}.d`,
      `etc/rc.d/rc${level}.d`,
    ]),
  ].flatMap((directory) =>
    list(rootDir, directory)
      .filter((name) => /^S\d/.test(name))
      .map((name) => `${directory}/${name}`),
  );
  scripts.push(
    ...(links.length
      ? links
      : ["etc/init.d", "init.d"].flatMap((directory) =>
          list(rootDir, directory)
            // BusyBox runs S01 to S99, and K scripts stop a service.
            .filter((name) => !/^K\d/.test(name))
            .map((name) => `${directory}/${name}`),
        )),
  );
  return [...new Set(scripts)].slice(0, MAX_SCRIPTS);
}

// The commands of the systemd units that a target wants. A socket starts the
// service that has its name.
function judgeSystemd(rootDir) {
  const parents = ["etc/systemd/system", "usr/lib/systemd/system"];
  if (!resolveInRootfs(rootDir, "usr/lib/systemd/system")) {
    parents.push("lib/systemd/system");
  }
  const units = new Set();
  for (const parent of parents) {
    for (const directory of list(rootDir, parent)) {
      if (!/\.(?:wants|requires)$/.test(directory)) {
        continue;
      }
      for (const name of list(rootDir, `${parent}/${directory}`)) {
        units.add(name);
        if (name.endsWith(".socket")) {
          const base = name.slice(0, -".socket".length);
          units.add(`${base}.service`).add(`${base}@.service`);
        }
      }
    }
  }
  const verdicts = [];
  for (const name of [...units].slice(0, MAX_SCRIPTS)) {
    // An instance such as `shell@1.service` has the unit file `shell@.service`.
    const file = name.replace(/@[^.]*\./, "@.");
    const parent = parents.find((path) =>
      isRootfsFile(rootDir, `${path}/${file}`),
    );
    if (!parent || !file.endsWith(".service")) {
      continue;
    }
    for (const line of readLines(rootDir, `${parent}/${file}`)) {
      const match = /^ExecStart(?:Pre|Post)?\s*=\s*[-@:+!]*(.*)$/.exec(line);
      if (match) {
        verdicts.push(judgeProgram(splitWords(match[1])));
      }
    }
  }
  return verdicts;
}

function runtimeFacts(rootDir) {
  const verdicts = [
    ...startScripts(rootDir).map((path) =>
      judgeScript(readLines(rootDir, path)),
    ),
    ...judgeInittab(readLines(rootDir, "etc/inittab")),
    ...judgeInetd(readLines(rootDir, "etc/inetd.conf")),
    ...judgeXinetd(readLines(rootDir, "etc/xinetd.conf")),
    ...list(rootDir, "etc/xinetd.d")
      .slice(0, MAX_SCRIPTS)
      .flatMap((name) =>
        judgeXinetd(readLines(rootDir, `etc/xinetd.d/${name}`)),
      ),
    ...judgeSystemd(rootDir),
  ];
  return {
    telnetd: verdicts.some(({ telnetd }) => telnetd),
    networkShell: verdicts.some(({ networkShell }) => networkShell),
  };
}

// The writable part of a device: the upper and work directories of overlayfs
// (`cow` in OpenBMC), the state file of OpenWrt, or settings with no programs.
function isOverlayTree(rootDir, hasPrograms) {
  const hasUpper = isDirectory(rootDir, "upper") || isDirectory(rootDir, "cow");
  if (hasUpper && (isDirectory(rootDir, "work") || !hasPrograms)) {
    return true;
  }
  return (
    !hasPrograms &&
    (list(rootDir, ".").includes(".fs_state") ||
      (isDirectory(rootDir, "etc") && !isDirectory(rootDir, "lib")))
  );
}

/**
 * Say what an extracted filesystem is.
 *
 * @param {string} rootDir Directory with the extracted files
 * @returns {{isRootfs: boolean, isOverlay: boolean, os: {id?: string, version?:
 *   string, name?: string}, properties: {name: string, value: string}[]}}
 *   `isRootfs` is true for a filesystem with programs or a package database,
 *   and `isOverlay` for a writable one that goes over a read-only root. The
 *   properties are the `cdx:firmware:` facts of the filesystem component. A
 *   fact that does not hold has no property.
 */
export function describeFirmwareRootfs(rootDir) {
  const hasPrograms = PROGRAM_DIRS.some((path) => isDirectory(rootDir, path));
  const hasSystemDir = ["etc", "usr", "lib"].some((path) =>
    isDirectory(rootDir, path),
  );
  const isOverlay = isOverlayTree(rootDir, hasPrograms);
  const isRootfs =
    !isOverlay &&
    ((hasPrograms && hasSystemDir) ||
      PACKAGE_DATABASES.some((path) => isRootfsFile(rootDir, path)));
  const os = isRootfs || isOverlay ? readRootfsIdentity(rootDir) : {};
  const properties = [];
  const add = (name, value) => {
    if (value) {
      properties.push(firmwareProperty(name, value));
    }
  };
  add("overlay", isOverlay);
  add("os:id", os.id);
  add("os:version", os.version);
  add("os:name", os.name);
  if (isRootfs || isOverlay) {
    const { telnetd, networkShell } = runtimeFacts(rootDir);
    add("runtime:telnetd", telnetd);
    add("runtime:networkShell", networkShell);
  }
  if (isRootfs && process.platform !== "win32") {
    const mode = statPath(rootfsReadPath(rootDir, "."))?.mode;
    add("rootWorldWritable", Boolean(mode & 0o002));
  }
  return { isRootfs, isOverlay, os, properties };
}
