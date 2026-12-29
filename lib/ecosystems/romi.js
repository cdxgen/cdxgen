/**
 * Bridge to romi, the firmware inspector of cdxgen-plugins-bin. This module is
 * the only place that starts it. No failure stops the BOM: each one is
 * returned with a code, and the caller states it on the image.
 *
 * The report is described by thirdparty/romi/JSON_ATTRIBUTE_REFERENCE.md in
 * cdxgen-plugins-bin.
 */

import { join, resolve } from "node:path";

import { isDryRun } from "../core/activity.js";
import { readRegularTextFile } from "../core/boundedFile.js";
import {
  getTmpDir,
  MAX_BUFFER,
  safeExistsSync,
  safeMkdtempSync,
  safeRmSync,
  safeSpawnSync,
} from "../core/fs.js";
import { printToolOutput } from "../core/toolOutput.js";
import { firmwareText } from "../inventory/firmwareModel.js";
import { romiReportProblem } from "../inventory/firmwareReportShape.js";
import { pluginEnvCommand, resolvePluginBinary } from "../inventory/plugins.js";

/**
 * Major version that this bridge expects, as for cdxrs. A mismatch means a
 * ROMI_CMD that belongs to another release.
 */
const ROMI_VERSION_MAJOR = "4";

const MEBIBYTE = 1024 * 1024;

/** romi stops on its own much earlier. This ends a run that hangs. */
const RUN_TIMEOUT_MS = 20 * 60_000;
const VERSION_TIMEOUT_MS = 30_000;

const versions = new Map();

const failed = (code, message) => ({ failure: { code, message } });

function versionOf(command) {
  if (!versions.has(command)) {
    const result = safeSpawnSync(command, ["--version"], {
      shell: false,
      timeout: VERSION_TIMEOUT_MS,
    });
    const match =
      result?.status === 0
        ? /^romi (\d+\.\d+\.\d+\S*)/.exec(`${result.stdout}`)
        : null;
    versions.set(command, match?.[1]);
  }
  return versions.get(command);
}

/**
 * Find the romi command. `ROMI_CMD` wins over the installed plugins.
 *
 * @returns {{command: string, version: string}|{failure: {code: string,
 *   message: string}}} The command and its version, or why there is none
 */
export function romiCommand() {
  if (isDryRun) {
    return failed("helper-not-run", "a dry run does not start romi");
  }
  const command = resolvePluginBinary("romi");
  if (!command) {
    return failed(
      "helper-missing",
      "romi is not installed, so the image was not opened. Install @cdxgen/cdxgen-plugins-bin or set ROMI_CMD",
    );
  }
  const version = versionOf(command);
  if (!version) {
    return failed(
      "helper-missing",
      pluginEnvCommand("romi")
        ? "ROMI_CMD does not name a working romi, so the image was not opened"
        : "the installed romi could not be started, so the image was not opened",
    );
  }
  if (version.split(".")[0] !== ROMI_VERSION_MAJOR) {
    return failed(
      "helper-version",
      `romi ${version} is not supported, version ${ROMI_VERSION_MAJOR} is needed`,
    );
  }
  return { command, version };
}

/** Limits given by the user. romi's own defaults apply to the others. */
function limitArguments(options) {
  const args = [];
  const maxDepth = Number(options.firmwareMaxDepth);
  if (Number.isInteger(maxDepth) && maxDepth > 0) {
    args.push("--max-depth", `${maxDepth}`);
  }
  const maxBytes = Number(options.firmwareMaxBytes);
  if (Number.isFinite(maxBytes) && maxBytes > 0) {
    args.push("--max-input", `${Math.ceil(maxBytes / MEBIBYTE)}`);
  }
  return args;
}

/** romi's own error line, without the paths that were given to it. */
function failureText(result, paths) {
  const line = `${result?.stderr || ""}`
    .split("\n")
    .find((candidate) => candidate.startsWith("romi: "));
  if (!line) {
    return result?.error?.code === "ETIMEDOUT"
      ? "romi did not finish in time"
      : `romi ended with status ${result?.status ?? "unknown"}`;
  }
  let text = line.slice("romi: ".length);
  for (const path of paths) {
    text = text.replaceAll(path, "the image");
  }
  return firmwareText(text, 200);
}

function runRomi(subcommand, file, extraArguments, options) {
  const romi = romiCommand();
  if (romi.failure) {
    return romi;
  }
  const image = resolve(file);
  const privateDir = safeMkdtempSync(join(getTmpDir(), "cdxgen-romi-"));
  const output = join(privateDir, "report.json");
  try {
    const result = safeSpawnSync(
      romi.command,
      [
        subcommand,
        image,
        "--output",
        output,
        ...extraArguments,
        ...limitArguments(options),
      ],
      { shell: false, timeout: RUN_TIMEOUT_MS },
    );
    if (result?.status !== 0 || !safeExistsSync(output)) {
      printToolOutput(options, result?.stdout, result?.stderr);
      return failed("helper-failed", failureText(result, [image, privateDir]));
    }
    // The report repeats text of an untrusted image, so it is held to the same
    // bound as the output of any other helper.
    const text = readRegularTextFile(output, MAX_BUFFER);
    if (text === undefined) {
      return failed(
        "report-too-large",
        `the report is above the ${MAX_BUFFER} byte limit of CDXGEN_MAX_BUFFER`,
      );
    }
    let report;
    try {
      report = JSON.parse(text);
    } catch {
      return failed("report-invalid", "the report is not valid JSON");
    }
    const problem = romiReportProblem(report);
    return problem ? failed("report-invalid", problem) : { report };
  } finally {
    safeRmSync(privateDir, { recursive: true, force: true });
  }
}

/**
 * Describe a firmware image.
 *
 * @param {string} file Path of the image
 * @param {{firmwareMaxDepth?: number, firmwareMaxBytes?: number}} [options]
 *   CLI options
 * @returns {{report: Object}|{failure: {code: string, message: string}}} A
 *   valid `romi/1` report, or why there is none
 */
export function romiScan(file, options = {}) {
  return runRomi("scan", file, [], options);
}

/**
 * Describe a firmware image and write its filesystems and the SBOM documents
 * embedded in it below a directory. The `extractedTo` of a node is relative to
 * that directory.
 *
 * @param {string} file Path of the image
 * @param {string} destDir Directory that does not exist or is empty. The
 *   caller removes it.
 * @param {{firmwareMaxDepth?: number, firmwareMaxBytes?: number}} [options]
 *   CLI options
 * @returns {{report: Object}|{failure: {code: string, message: string}}} A
 *   valid `romi/1` report, or why there is none
 */
export function romiExtract(file, destDir, options = {}) {
  return runRomi(
    "extract",
    file,
    ["--dest", resolve(destDir), "--select", "filesystems,sboms"],
    options,
  );
}
