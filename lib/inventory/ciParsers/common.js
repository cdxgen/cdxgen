import { realpathSync } from "node:fs";
import { basename, isAbsolute, join, relative, resolve, sep } from "node:path";
import process from "node:process";

import { readScanFileText } from "../../core/boundedFile.js";
import { thoughtLog } from "../../core/logger.js";
import {
  redactCommandCredentials,
  sanitizeBomPropertyValue,
  sanitizeBomText,
} from "../../core/propertySanitizer.js";
import { registerRunReset } from "../../core/runState.js";

/**
 * Longest workflow-, stage- or job-level text that is repeated on every child
 * task or component. Without a bound the BOM grows with the length of that
 * text multiplied by the number of children.
 */
const MAX_SHARED_TEXT_LENGTH = 512;
let sharedTextCutNoted = false;

/**
 * Shorten parent-level text before it is repeated on every child. Lists and
 * maps found where the CI system expects text are serialised first.
 *
 * @param {*} value Text, or the list or map found in its place
 * @returns {*} The text, cut to 512 characters and followed by an ellipsis
 *   when it is longer. Other scalars are returned unchanged.
 */
export function boundSharedText(value) {
  const text =
    value && typeof value === "object" ? JSON.stringify(value) : value;
  if (typeof text !== "string" || text.length <= MAX_SHARED_TEXT_LENGTH) {
    return text;
  }
  if (!sharedTextCutNoted) {
    sharedTextCutNoted = true;
    thoughtLog(
      `CI text of ${text.length} characters that is repeated on every job or step is cut to ${MAX_SHARED_TEXT_LENGTH} characters.`,
    );
  }
  return `${text.slice(0, MAX_SHARED_TEXT_LENGTH)}…`;
}

// CI files of this run that a parser could not analyse.
const ciParseFailures = [];

/**
 * Record a CI file that a parser could not analyse, so that a BOM audit can
 * tell an empty result from a file it never read. A secure-mode audit fails
 * on any recorded file.
 *
 * @param {string} parserId Parser id, such as `github-actions`
 * @param {string} file Path of the file
 * @param {unknown} error Error the parser raised
 * @returns {void}
 */
export function recordCiParseFailure(parserId, file, error) {
  ciParseFailures.push({
    file: `${file}`,
    parserId,
    reason: `${error?.message || error}`.slice(0, 200),
  });
}

/**
 * The CI files of this run that a parser could not analyse.
 *
 * @returns {{parserId: string, file: string, reason: string}[]} One entry
 *   per failure, in the order they happened
 */
export function getCiParseFailures() {
  return [...ciParseFailures];
}

/**
 * Forget the recorded CI parse failures.
 *
 * @returns {void}
 */
export function resetCiParseFailures() {
  ciParseFailures.length = 0;
}

registerRunReset("ci-parsers:failures", resetCiParseFailures);

const UNSAFE_NAME_CHARACTERS =
  /[\p{Cc}\u2028\u2029\u202A-\u202E\u2066-\u2069]/gu;

/**
 * Real path of a directory, or the path itself when it cannot be resolved.
 *
 * @param {string} dir Directory
 * @returns {string} Path with links resolved
 */
function realOrSelf(dir) {
  try {
    return realpathSync(dir);
  } catch {
    return dir;
  }
}

/**
 * Give each scan root of a scan of several the text written in front of its
 * files: its path relative to the working directory, or, for a root outside
 * the working directory, only its base name, so that no path of the machine
 * reaches the BOM. Two roots that would get the same text are told apart by a
 * number after the first.
 *
 * @param {string[]} roots Resolved scan roots
 * @returns {string[]} One label per root
 */
function labelRoots(roots) {
  const cwd = realOrSelf(process.cwd());
  const bases = roots.map((root) => {
    const inside = relative(cwd, realOrSelf(root));
    if (inside === "") {
      return ".";
    }
    // Only a ".." segment leads out of the working directory; a name such as
    // "..foo" is an ordinary directory.
    const leavesCwd =
      inside === ".." ||
      inside.startsWith(`..${sep}`) ||
      inside.startsWith("../") ||
      isAbsolute(inside);
    return leavesCwd ? basename(root) || "root" : inside;
  });
  // Roots are given their labels in the order of their real paths, and a label
  // that is taken gets a number, so the labels depend on the directories and
  // not on the order or the spelling of the arguments. A directory that is
  // itself called `scan#2` takes part in the same order.
  const labels = [...bases];
  const used = new Set();
  const order = roots
    .map((root, index) => ({ index, real: realOrSelf(root) }))
    .sort((a, b) => (a.real < b.real ? -1 : a.real > b.real ? 1 : 0));
  for (const { index } of order) {
    let label = bases[index];
    for (let n = 2; used.has(label); n++) {
      label = `${bases[index]}#${n}`;
    }
    used.add(label);
    labels[index] = label;
  }
  return labels;
}

/**
 * Name a CI file relative to the scan root that holds it. A parser records the
 * name as it was handed the file: absolute in one pass, relative to the
 * working directory or to a root in another. All three spellings of one file
 * must give one name.
 *
 * With one root the name is the path inside it. With several roots two files
 * of the same name in different roots must stay apart, so the name starts
 * with the label of the root.
 *
 * @param {string} file File name as recorded
 * @param {string[]} roots Resolved scan roots
 * @param {string[]} labels One label per root, from labelRoots
 * @returns {string} Path relative to the root, with the label of the root in
 *   front of it when there are several, or the base name for a file outside
 *   every root
 */
function nameRelativeToRoots(file, roots, labels) {
  for (const [index, root] of roots.entries()) {
    // A scan of a link reads the files through its real path.
    const realRoot = realOrSelf(root);
    const candidates = isAbsolute(file)
      ? [file]
      : [resolve(file), resolve(root, file)];
    for (const candidate of candidates) {
      for (const base of new Set([root, realRoot])) {
        const inside = relative(base, candidate);
        if (inside && !inside.startsWith("..") && !isAbsolute(inside)) {
          return roots.length === 1 ? inside : join(labels[index], inside);
        }
      }
    }
  }
  return basename(file);
}

/**
 * Name the CI files that no parser could read in the metadata of the BOM, one
 * `cdx:ci:unparsedFile` property per file. An empty component list alone does
 * not tell a reader whether a project has no CI dependencies or whether its
 * CI file was never understood.
 *
 * @param {Object} bomJson BOM document, changed in place
 * @param {string|string[]} [sourceDir] Directory that was scanned, or the
 *   directories of a scan of several, used to make the file paths relative
 * @returns {Object} The same `bomJson`
 */
export function appendCiParseFailureProperties(bomJson, sourceDir) {
  const failures = getCiParseFailures();
  if (!bomJson || !failures.length) {
    return bomJson;
  }
  // A second post-processing pass, such as the one that adds evidence, is not
  // told the scan root and works on a BOM that already names the files.
  if (
    !sourceDir?.length &&
    bomJson.metadata?.properties?.some((p) => p.name === "cdx:ci:unparsedFile")
  ) {
    return bomJson;
  }
  const roots = [
    ...new Set(
      (Array.isArray(sourceDir) ? sourceDir : [sourceDir || "."]).map((dir) =>
        resolve(dir),
      ),
    ),
  ];
  const labels = labelRoots(roots);
  const values = new Set();
  for (const failure of failures) {
    const file = nameRelativeToRoots(failure.file, roots, labels);
    // A file name is attacker-controlled text, so it is cleaned like any other
    // property value: a token-shaped name is redacted, and control characters,
    // line separators and the bidirectional controls that reorder displayed
    // text are replaced by U+FFFD. Nothing is backslash-escaped, so a name
    // that spells out a backslash and u001b stays distinguishable from one that
    // holds ESC. Only a platform whose separator is a backslash has its
    // separators written as slashes.
    values.add(
      sanitizeBomPropertyValue(
        "cdx:ci:unparsedFile",
        `${failure.parserId}: ${sep === "\\" ? file.replaceAll("\\", "/") : file}`,
      ).replace(UNSAFE_NAME_CHARACTERS, "\uFFFD"),
    );
  }
  if (!bomJson.metadata) {
    bomJson.metadata = {};
  }
  if (!Array.isArray(bomJson.metadata.properties)) {
    bomJson.metadata.properties = [];
  }
  for (const value of [...values].sort()) {
    if (
      !bomJson.metadata.properties.some(
        (p) => p.name === "cdx:ci:unparsedFile" && p.value === value,
      )
    ) {
      bomJson.metadata.properties.push({ name: "cdx:ci:unparsedFile", value });
    }
  }
  return bomJson;
}

/**
 * The largest CI configuration file read. A larger file is skipped.
 *
 * @type {number}
 */
export const MAX_CI_FILE_BYTES = 4 * 1024 * 1024;

/**
 * Read a CI configuration file found in the scanned tree. The file must be a
 * regular file no larger than MAX_CI_FILE_BYTES that resolves inside rootDir,
 * so a symbolic link out of the tree is not followed.
 *
 * @param {string} f path of the file
 * @param {string} [rootDir] scanned project root
 * @returns {string} the text
 * @throws {Error} when the file cannot be read under those rules
 */
export function readCiFile(f, rootDir) {
  const raw = readScanFileText(f, MAX_CI_FILE_BYTES, rootDir);
  if (raw === undefined) {
    throw new Error(`Skipped ${f}: not a regular file inside the scan root`);
  }
  return raw;
}

/**
 * Turn a scalar read from a CI YAML file into the string a CycloneDX
 * property, name or description must hold. YAML reads an unquoted `2024`,
 * `1.0` or `true` as a number or boolean, and schema validation then
 * rejects the BOM. Missing and empty values, and mappings, which have no
 * scalar form, give undefined.
 *
 * @param {*} value Raw value from the parsed YAML
 * @returns {string|undefined} The string form, or undefined when there is none
 */
export function toScalarString(value) {
  if (typeof value === "string") {
    return value.length ? value : undefined;
  }
  if (
    typeof value === "number" ||
    typeof value === "boolean" ||
    typeof value === "bigint"
  ) {
    return String(value);
  }
  return undefined;
}

/**
 * Turn a YAML scalar or a sequence of scalars into a list of strings, as
 * toScalarString() does for each element. Elements without a scalar form are
 * dropped.
 *
 * @param {*} value A scalar, an array, or anything else
 * @returns {string[]} The string forms, possibly empty
 */
export function toScalarStringList(value) {
  const items = Array.isArray(value) ? value : [value];
  return items.map((item) => toScalarString(item)).filter(Boolean);
}

/**
 * Ensure all step objects in the array are unique (CycloneDX `uniqueItems: true`).
 *
 * Identical steps are disambiguated by appending a ` (N)` counter to the step name.
 * The first occurrence is always left unchanged.
 *
 * @param {Object[]} steps
 * @returns {Object[]|undefined}
 */
export function disambiguateSteps(steps) {
  if (!steps?.length) {
    return undefined;
  }
  const seenKeys = new Map();
  return steps.map((step) => {
    const key = JSON.stringify(step);
    const count = seenKeys.get(key) ?? 0;
    seenKeys.set(key, count + 1);
    if (count === 0) {
      return step;
    }
    return { ...step, name: `${step.name} (${count + 1})` };
  });
}

function sanitizeProperties(properties, seen) {
  if (!Array.isArray(properties)) {
    return;
  }
  for (const property of properties) {
    if (!property || typeof property !== "object" || seen.has(property)) {
      continue;
    }
    seen.add(property);
    if (typeof property.value === "string") {
      const value = String(property.name).endsWith(":command")
        ? redactCommandCredentials(property.value)
        : property.value;
      property.value = sanitizeBomPropertyValue(property.name, value);
    }
  }
}

function sanitizeFormulationEntry(entry, seen) {
  if (!entry || typeof entry !== "object" || seen.has(entry)) {
    return;
  }
  seen.add(entry);
  for (const field of ["name", "description"]) {
    if (typeof entry[field] === "string") {
      // Step names often repeat the command they run.
      entry[field] = sanitizeBomText(redactCommandCredentials(entry[field]));
    }
  }
  sanitizeProperties(entry.properties, seen);
  if (Array.isArray(entry.commands)) {
    for (const command of entry.commands) {
      if (typeof command?.executed === "string") {
        command.executed = sanitizeBomText(
          redactCommandCredentials(command.executed),
        );
      }
      sanitizeProperties(command?.properties, seen);
    }
  }
  if (Array.isArray(entry.tasks)) {
    for (const task of entry.tasks) {
      sanitizeFormulationEntry(task, seen);
    }
  }
  if (Array.isArray(entry.steps) && entry.steps.length) {
    for (const step of entry.steps) {
      sanitizeFormulationEntry(step, seen);
    }
    // Two steps that differed only in a removed credential are now equal.
    entry.steps = disambiguateSteps(entry.steps);
  }
}

/**
 * Sanitize, in place, the text a formulation parser copied from a scanned
 * file: the names, descriptions and properties of its workflows, tasks,
 * steps, components and services, and the commands of its steps. URL
 * userinfo, queries and fragments are removed and known token shapes are
 * redacted, as in every other BOM property. Commands, step names and
 * `*:command` properties also lose credential values passed as literal
 * arguments (see redactCommandCredentials()). Identifiers such as `bom-ref`,
 * `purl` and `version` are left alone.
 *
 * @param {Object} result Parser result with workflows, components, services and properties
 * @returns {Object} The same result
 */
export function sanitizeFormulationResult(result) {
  if (!result || typeof result !== "object") {
    return result;
  }
  const seen = new WeakSet();
  for (const key of ["workflows", "components", "services"]) {
    if (Array.isArray(result[key])) {
      for (const entry of result[key]) {
        sanitizeFormulationEntry(entry, seen);
      }
    }
  }
  sanitizeProperties(result.properties, seen);
  return result;
}
