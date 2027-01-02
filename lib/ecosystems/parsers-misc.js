import "../core/directoryOrder.js";

import { randomUUID } from "node:crypto";
import { readdirSync, readFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import {
  sep as _sep,
  basename,
  dirname,
  isAbsolute,
  join,
  posix,
  relative,
  resolve,
} from "node:path";

import { build, Purl } from "@cdxgen/cdx-purl";

import {
  DEBUG_MODE,
  hasDangerousUnicode,
  readEnvironmentVariable,
} from "../core/activity.js";
import { readRegularTextFile, realPathWithin } from "../core/boundedFile.js";
import { recordDegradation } from "../core/buildLedger.js";
import { deferFailOnError } from "../core/deferredExit.js";
import { shouldFetchLicense } from "../core/env.js";
import {
  followsExternalSymlinks,
  getTmpDir,
  isScanFile,
  safeExistsSync,
  safeSpawnSync,
  safeWriteSync,
  temporaryFiles,
} from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { redactPackageManagerOutput } from "../core/outputRedaction.js";
import { isWin, stripTrailingSlashes } from "../core/paths.js";
import {
  isProjectToolingAllowed,
  reportProjectToolingSkipped,
} from "../core/projectTooling.js";
import {
  droppedNixParameters,
  encodeNixQueryValue,
  hasTokenShape,
  isNixFlakeParameterName,
  isValidNixDir,
  isValidNixHost,
  isValidNixParameter,
  isValidNixRef,
  isValidNixRepositoryName,
  sanitizeBomReferenceUrl,
  sanitizeNixInputUrl,
} from "../core/propertySanitizer.js";
import { registerRunReset } from "../core/runState.js";
import { scalarText } from "../core/scalar.js";
import { mesonWrapDB } from "../core/state.js";
import {
  readableEntries,
  reportUnparseableFile,
} from "../core/unparseableFile.js";
import { isGitHubUrl } from "../core/urls.js";
import {
  parse as _load,
  isAlias,
  isMap,
  isSeq,
  parseAllDocuments,
} from "../core/yaml.js";
import { recordCiParseFailure } from "../inventory/ciParsers/common.js";
import { parseWorkflowFile } from "../inventory/ciParsers/githubActions.js";
import {
  gatedGet,
  prefetchEnabled,
  prefetchedResponse,
  prefetchJson,
} from "../inventory/fetchBatch.js";
import { findRefusedLookup, mayRequest } from "../inventory/lookupGate.js";
import {
  applyPurl,
  mapConanPkgRefToPurlStringAndNameAndVersion,
  nixGenericPurl,
  purlFromUrlString,
  tryBuildPurl,
} from "../inventory/purl.js";
import {
  getLicenses,
  spdxLicenses,
  toLicenseChoice,
} from "../inventory/spdx.js";
import {
  cmakeFetchDependencies,
  cmakeSetVariables,
  expandCmakeVariables,
  parseCmakeCommands,
} from "../parsers/cmakeLists.js";
import { isValidIdnEmail } from "../parsers/email.js";
import { submodulePurlCoordinates } from "../parsers/gitmodules.js";
import { mixLockComponents } from "../parsers/mixLock.js";
import { composerDeclaredNames } from "./composerNames.js";
import {
  MAX_COMPOSER_INSTALLED_BYTES,
  readComposerInstalled,
} from "./composerVendor.js";
import { getDartMetadata } from "./ecosystems.js";
import { parsePkgJson } from "./parsers-js.js";

/**
 * Upper bound for the server URL of an OpenAPI specification. The URL is
 * repeated in front of every path, so its length multiplies with the number of
 * paths and an unbounded one turns a small attacker-crafted document into
 * gigabytes of endpoints; genuine server URLs are far shorter.
 *
 * @type {number}
 */
const MAX_OPENAPI_SERVER_URL_LENGTH = 2048;

/**
 * Whether a package registry can hold a pubspec.lock entry.
 *
 * The entry's `source` names where the package comes from. `sdk` packages ship
 * with the Dart or Flutter SDK, `path` packages live in the working tree, and
 * `git` packages come from a repository. None is published on a registry, and
 * asking about them leaks their names and imports a look-alike's metadata.
 *
 * @param {Object} packageData One pubspec.lock `packages` entry.
 * @returns {boolean}
 */
function canPubRegistryServe(packageData) {
  const source = packageData?.source;
  return source === undefined || source === "hosted";
}

/**
 * Method to parse pubspec.lock files.
 *
 * @param pubLockData Contents of lock data
 * @param lockFile Filename for setting evidence
 *
 * @returns {Object}
 */
export async function parsePubLockData(pubLockData, lockFile) {
  if (!pubLockData) {
    return [];
  }
  const pkgList = [];
  const rootList = [];
  let data;
  try {
    data = _load(pubLockData);
  } catch (err) {
    reportUnparseableFile(lockFile, "dart", err);
    return [];
  }
  const lookupList = [];
  for (const [packageName, packageData] of readableEntries(
    data?.packages,
    lockFile,
    "dart",
  )) {
    const pkg = {
      name: packageName,
      version: scalarText(packageData.version),
      properties: [],
    };
    // older dart versions don't have sha256
    if (packageData.description?.sha256) {
      pkg._integrity = `sha256-${packageData.description?.sha256}`;
    }
    if (
      packageData.description?.url &&
      packageData.description?.url !== "https://pub.dev"
    ) {
      pkg.properties.push({
        name: "cdx:pub:registry",
        value: packageData.description.url,
      });
    }
    const purlString = new Purl({
      type: "pub",
      namespace: "" || null,
      name: pkg.name,
      version: pkg.version || null,
    })
      .toString()
      .replace(/%2F/g, "/");
    pkg["bom-ref"] = decodeURIComponent(purlString);
    if (packageData.dependency === "direct main") {
      pkg.scope = "required";
      rootList.push(pkg);
    } else if (packageData.dependency === "transitive") {
      pkg.scope = "required";
    } else if (packageData.dependency === "direct dev") {
      pkg.scope = "optional";
    }
    if (lockFile) {
      pkg.properties.push({
        name: "internal:SrcFile",
        value: lockFile,
      });
      pkg.evidence = {
        identity: {
          field: "purl",
          confidence: 1,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: 1,
              value: lockFile,
            },
          ],
        },
      };
    }
    pkgList.push(pkg);
    if (canPubRegistryServe(packageData)) {
      lookupList.push(pkg);
    }
  }
  if (shouldFetchLicense()) {
    // getDartMetadata enriches in place, so the sdk, path and git packages
    // stay in pkgList with the lockfile's answers and are simply not handed
    // to it.
    await getDartMetadata(lookupList);
  }
  return { rootList, pkgList };
}

/**
 * Parses a Dart pub package's pubspec.yaml content and returns a list containing
 * a single component object with name, description, version, homepage, and purl.
 *
 * @param {string} pubYamlData Raw YAML string contents of a pubspec.yaml file
 * @param {string} [pubYamlFile] File the contents were read from
 * @returns {Object[]} List containing a single Dart package component object
 */
export function parsePubYamlData(pubYamlData, pubYamlFile) {
  const pkgList = [];
  let yamlObj;
  try {
    yamlObj = _load(pubYamlData);
  } catch (err) {
    reportUnparseableFile(pubYamlFile, "dart", err);
  }
  if (!yamlObj) {
    return pkgList;
  }
  const name = scalarText(yamlObj.name);
  if (!name) {
    reportUnparseableFile(
      pubYamlFile,
      "dart",
      "The pubspec.yaml does not name its package, so the package is missing from the BOM.",
    );
    return pkgList;
  }
  const pkg = {
    name,
    description: yamlObj.description,
    version: scalarText(yamlObj.version) || undefined,
    homepage: { url: yamlObj.homepage },
  };
  const purlString = new Purl({
    type: "pub",
    namespace: "" || null,
    name: pkg.name,
    version: pkg.version || null,
  })
    .toString()
    .replace(/%2F/g, "/");
  pkg.purl = purlString;
  pkg["bom-ref"] = decodeURIComponent(purlString);
  pkgList.push(pkg);
  return pkgList;
}

/**
 * Parses Helm chart YAML data (Chart.yaml or repository index.yaml) and returns
 * a list of Helm chart component objects including the chart itself and any
 * declared dependencies or index entries.
 *
 * @param {string} helmData Raw YAML string contents of a Helm Chart.yaml or index.yaml file
 * @param {string} [helmFile] File the contents were read from. A YAML file
 *   other than a chart file can be a template, which is not valid YAML until it
 *   is rendered, so only a chart file is reported when it cannot be parsed.
 * @returns {Object[]} List of Helm chart component objects with name, version, and optional homepage/repository
 */
export function parseHelmYamlData(helmData, helmFile) {
  const chartFile = /^chart\.(yaml|lock)$/i.test(basename(helmFile || ""))
    ? helmFile
    : undefined;
  const pkgList = [];
  let yamlObj;
  try {
    yamlObj = _load(helmData);
  } catch (err) {
    reportUnparseableFile(chartFile, "helm", err);
  }
  if (!yamlObj) {
    return pkgList;
  }
  if (yamlObj.name && yamlObj.version) {
    const pkg = {
      name: scalarText(yamlObj.name),
      description: yamlObj.description || "",
      version: scalarText(yamlObj.version),
    };
    if (yamlObj.home) {
      pkg["homepage"] = { url: yamlObj.home };
    }
    pkgList.push(pkg);
  }
  for (const [, hd] of readableEntries(
    yamlObj.dependencies,
    chartFile,
    "helm",
  )) {
    if (!hd.name) {
      continue;
    }
    const pkg = {
      name: scalarText(hd.name),
      version: scalarText(hd.version), // This could have * so not precise
    };
    if (hd.repository) {
      pkg["repository"] = { url: hd.repository };
    }
    pkgList.push(pkg);
  }
  for (const [, versions] of readableEntries(
    yamlObj.entries,
    chartFile,
    "helm",
  )) {
    for (const [, hd] of readableEntries(versions, chartFile, "helm")) {
      if (hd.name && hd.version) {
        const pkg = {
          name: scalarText(hd.name),
          version: scalarText(hd.version),
          description: hd.description || "",
        };
        if (hd.sources && Array.isArray(hd.sources) && hd.sources.length) {
          pkg["repository"] = { url: hd.sources[0] };
          if (hd.home && hd.home !== hd.sources[0]) {
            pkg["homepage"] = { url: hd.home };
          }
        }
        if (hd.home && !pkg["homepage"]) {
          pkg["homepage"] = { url: hd.home };
        }
        if (hd.digest) {
          pkg._integrity = `sha256-${hd.digest}`;
        }

        pkgList.push(pkg);
      }
    }
  }
  return pkgList;
}

/**
 * Recursively walks a parsed YAML/JSON object structure to find container image
 * references stored under common keys (image, repository, dockerImage, etc.) and
 * appends discovered image and service entries to pkgList while tracking seen
 * images in imgList to avoid duplicates.
 *
 * @param {Object|Array|string} keyValueObj The object, array, or string node to inspect
 * @param {Object[]} pkgList Accumulator array that receives {image} and {service} entries
 * @param {string[]} imgList Accumulator array of image name strings already seen
 * @param {WeakSet<Object>} [visited] Nodes that were already walked
 * @returns {string[]} The updated imgList
 */
export function recurseImageNameLookup(
  keyValueObj,
  pkgList,
  imgList,
  visited = new WeakSet(),
) {
  if (typeof keyValueObj === "string" || keyValueObj instanceof String) {
    return imgList;
  }
  // A YAML alias resolves to the very object of its anchor, so the parsed
  // document is a graph and the same node can be reached over many paths.
  // Walk each node once: a second visit cannot find an image the first did not
  if (keyValueObj && typeof keyValueObj === "object") {
    if (visited.has(keyValueObj)) {
      return imgList;
    }
    visited.add(keyValueObj);
  }
  if (Array.isArray(keyValueObj)) {
    for (const ele of keyValueObj) {
      if (typeof ele !== "string") {
        recurseImageNameLookup(ele, pkgList, imgList, visited);
      }
    }
  } else if (Object.keys(keyValueObj).length) {
    let imageLike =
      keyValueObj.image ||
      keyValueObj.repository ||
      keyValueObj.dockerImage ||
      keyValueObj.mavenImage ||
      keyValueObj.gradleImage ||
      keyValueObj.packImage ||
      keyValueObj.koImage ||
      keyValueObj.kanikoImage;
    if (
      !imageLike &&
      keyValueObj.name &&
      typeof keyValueObj.name === "string" &&
      keyValueObj.name.includes("/")
    ) {
      imageLike = keyValueObj.name;
    }
    if (
      imageLike &&
      typeof imageLike === "string" &&
      !imgList.includes(imageLike)
    ) {
      if (imageLike.includes("VERSION")) {
        // Expand the VERSION tag default, then remove every other
        // complete ${...} expression whole; stripping each "}" would
        // leave a second expression's opening "${" behind.
        imageLike = imageLike
          .replace(/:\$\{VERSION:-([^}]*)\}/g, ":$1")
          .replace(/:\$\{VERSION:([^}]*)\}/g, ":$1")
          .replaceAll(":%VERSION%", ":latest")
          .replace(/\$\{[^}]*\}/g, "");
      }
      pkgList.push({ image: imageLike });
      pkgList.push({ service: keyValueObj.name || imageLike });
      imgList.push(imageLike);
    }
    for (const key of Object.keys(keyValueObj)) {
      // Skip unwanted blocks to improve performance
      if (["schema", "openAPIV3Schema", "names", "status"].includes(key)) {
        continue;
      }
      const valueObj = keyValueObj[key];
      if (!valueObj) {
        continue;
      }
      // Arrays are walked by the recursive call. Do not iterate them again here
      if (Object.keys(valueObj).length && typeof valueObj !== "string") {
        recurseImageNameLookup(valueObj, pkgList, imgList, visited);
      }
    }
  }
  return imgList;
}

/**
 * Upper bound for a Dockerfile statement after its build arguments are
 * substituted. An ARG default may use earlier ARGs, so a chain that uses the
 * previous ARG twice doubles the value with every line and a few hundred bytes
 * exhaust the heap; genuine image references are a few hundred characters.
 *
 * @type {number}
 */
const MAX_SUBSTITUTED_STATEMENT_LENGTH = 4096;

function findBracedExpansionEnd(statement, dollarIndex) {
  let depth = 1;
  let index = dollarIndex + 2;
  while (index < statement.length) {
    if (statement[index] === "$" && statement[index + 1] === "{") {
      depth += 1;
      index += 2;
    } else if (statement[index] === "}") {
      depth -= 1;
      if (depth === 0) {
        return index;
      }
      index += 1;
    } else {
      index += 1;
    }
  }
  return -1;
}

function isBuildArgNameStart(character) {
  return (
    (character >= "A" && character <= "Z") ||
    (character >= "a" && character <= "z") ||
    character === "_"
  );
}

function isBuildArgNameCharacter(character) {
  return (
    isBuildArgNameStart(character) || (character >= "0" && character <= "9")
  );
}

function expandBuildArgFragment(statement, buildArgs, depth) {
  if (depth > 8) {
    return statement;
  }
  let result = "";
  const appendText = (text) => {
    result += text;
    if (result.length > MAX_SUBSTITUTED_STATEMENT_LENGTH) {
      throw new Error("substituted statement grew past the length limit");
    }
  };
  let index = 0;
  while (index < statement.length) {
    if (statement[index] === "$" && statement[index + 1] === "{") {
      const end = findBracedExpansionEnd(statement, index);
      if (end === -1) {
        appendText(statement.slice(index));
        break;
      }
      const inner = statement.slice(index + 2, end);
      const nameMatch = /^([A-Za-z_][A-Za-z0-9_]*)/.exec(inner);
      if (!nameMatch) {
        appendText(statement.slice(index, end + 1));
        index = end + 1;
        continue;
      }
      const argName = nameMatch[1];
      const operatorPart = inner.slice(argName.length);
      const isSet = buildArgs.has(argName);
      const argValue = isSet ? buildArgs.get(argName) : "";
      const expandOperand = (operand) =>
        expandBuildArgFragment(operand, buildArgs, depth + 1);
      let replacement = null;
      if (operatorPart === "") {
        replacement = isSet ? argValue : null;
      } else if (operatorPart.startsWith(":-")) {
        replacement =
          !isSet || argValue === ""
            ? expandOperand(operatorPart.slice(2))
            : argValue;
      } else if (operatorPart.startsWith("-")) {
        replacement = !isSet ? expandOperand(operatorPart.slice(1)) : argValue;
      } else if (operatorPart.startsWith(":+")) {
        replacement =
          isSet && argValue !== "" ? expandOperand(operatorPart.slice(2)) : "";
      } else if (operatorPart.startsWith("+")) {
        replacement = isSet ? expandOperand(operatorPart.slice(1)) : "";
      } else if (operatorPart.startsWith(":?")) {
        replacement = !isSet || argValue === "" ? null : argValue;
      } else if (operatorPart.startsWith("?")) {
        replacement = !isSet ? null : argValue;
      } else if (operatorPart.startsWith(":=")) {
        replacement =
          !isSet || argValue === ""
            ? expandOperand(operatorPart.slice(2))
            : argValue;
      } else if (operatorPart.startsWith("=")) {
        replacement = !isSet ? expandOperand(operatorPart.slice(1)) : argValue;
      }
      appendText(
        replacement === null ? statement.slice(index, end + 1) : replacement,
      );
      index = end + 1;
      continue;
    }
    if (
      statement[index] === "$" &&
      index + 1 < statement.length &&
      isBuildArgNameStart(statement[index + 1])
    ) {
      let nameEnd = index + 1;
      while (
        nameEnd < statement.length &&
        isBuildArgNameCharacter(statement[nameEnd])
      ) {
        nameEnd += 1;
      }
      const argName = statement.slice(index + 1, nameEnd);
      appendText(
        buildArgs.has(argName)
          ? buildArgs.get(argName)
          : statement.slice(index, nameEnd),
      );
      index = nameEnd;
      continue;
    }
    appendText(statement[index]);
    index += 1;
  }
  return result;
}

function substituteBuildArgs(statement, buildArgs) {
  try {
    return expandBuildArgFragment(statement, buildArgs, 0);
  } catch (_err) {
    // Keeps its `$`, so the caller treats the statement as unresolved
    thoughtLog(
      `Leaving a Dockerfile statement unsubstituted: it grew past ${MAX_SUBSTITUTED_STATEMENT_LENGTH} characters once its build arguments were applied.`,
    );
    return statement;
  }
}

function containerFileStripOuterQuotes(value) {
  if (
    value.length >= 2 &&
    ((value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'")))
  ) {
    return value.slice(1, -1);
  }
  return value;
}

function containerFileHeredocDelimiters(text) {
  const delimiters = [];
  let inSingle = false;
  let inDouble = false;
  let index = 0;
  while (index < text.length) {
    const character = text[index];
    if (inSingle) {
      if (character === "'") {
        inSingle = false;
      }
      index += 1;
      continue;
    }
    if (inDouble) {
      if (character === "\\") {
        index += 2;
        continue;
      }
      if (character === '"') {
        inDouble = false;
      }
      index += 1;
      continue;
    }
    if (character === "'") {
      inSingle = true;
      index += 1;
      continue;
    }
    if (character === '"') {
      inDouble = true;
      index += 1;
      continue;
    }
    if (character === "\\") {
      index += 2;
      continue;
    }
    if (
      character === "#" &&
      (index === 0 || /[\s;|&()]/.test(text[index - 1]))
    ) {
      break;
    }
    if (character === "<" && text[index + 1] === "<") {
      if (text[index + 2] === "<") {
        index += 3;
        continue;
      }
      let position = index + 2;
      if (text[position] === "-") {
        position += 1;
      }
      while (text[position] === " " || text[position] === "\t") {
        position += 1;
      }
      let delimiter = "";
      if (text[position] === "'" || text[position] === '"') {
        const quote = text[position];
        position += 1;
        const start = position;
        while (position < text.length && text[position] !== quote) {
          position += 1;
        }
        delimiter = text.slice(start, position);
        if (text[position] === quote) {
          position += 1;
        }
      } else {
        const start = position;
        while (
          position < text.length &&
          /[A-Za-z0-9_.-]/.test(text[position])
        ) {
          position += 1;
        }
        delimiter = text.slice(start, position);
      }
      if (delimiter) {
        delimiters.push(delimiter);
      }
      index = Math.max(position, index + 2);
      continue;
    }
    index += 1;
  }
  return delimiters;
}

function containerFileLogicalLines(fileContents) {
  const physicalLines = String(fileContents ?? "")
    .split("\n")
    .map((line) => (line.endsWith("\r") ? line.slice(0, -1) : line));
  let escapeCharacter = "\\";
  for (const rawLine of physicalLines) {
    const trimmed = rawLine.trim();
    if (trimmed === "") {
      continue;
    }
    if (!trimmed.startsWith("#")) {
      break;
    }
    const directive = /^#\s*escape\s*=\s*(\S)/i.exec(trimmed);
    if (directive && (directive[1] === "\\" || directive[1] === "`")) {
      escapeCharacter = directive[1];
    }
  }
  const trimmedEndLength = (text) => text.replace(/[ \t]+$/, "").length;
  // BuildKit continues a line only on an odd count of trailing escape
  // characters: a doubled escape is a literal escape in the line text, so
  // `RUN echo a\\` ends the instruction instead of swallowing the next one.
  const endsWithEscape = (text) => {
    const end = trimmedEndLength(text);
    let count = 0;
    while (count < end && text[end - 1 - count] === escapeCharacter) {
      count += 1;
    }
    return count % 2 === 1;
  };
  const stripEscape = (text) => text.slice(0, trimmedEndLength(text) - 1);
  const logicalLines = [];
  let index = 0;
  while (index < physicalLines.length) {
    const firstLine = physicalLines[index];
    const trimmed = firstLine.trim();
    if (trimmed === "" || trimmed.startsWith("#")) {
      index += 1;
      continue;
    }
    const lineNumber = index + 1;
    let text = firstLine;
    while (endsWithEscape(text)) {
      text = stripEscape(text);
      index += 1;
      while (
        index < physicalLines.length &&
        physicalLines[index].trim().startsWith("#")
      ) {
        index += 1;
      }
      if (index >= physicalLines.length) {
        break;
      }
      text += physicalLines[index];
    }
    index += 1;
    const heredocBodies = [];
    logicalLines.push({ text, line: lineNumber, heredocBodies });
    const keyword = /^\s*([A-Za-z]+)\b/.exec(text)?.[1]?.toUpperCase();
    if (keyword === "RUN" || keyword === "COPY") {
      for (const delimiter of containerFileHeredocDelimiters(text)) {
        const bodyLines = [];
        while (index < physicalLines.length) {
          const bodyLine = physicalLines[index];
          index += 1;
          if (bodyLine.trim() === delimiter) {
            break;
          }
          bodyLines.push(bodyLine);
        }
        heredocBodies.push(bodyLines.join("\n"));
      }
    }
  }
  return logicalLines;
}

function containerFileReadRawToken(text, start) {
  let position = start;
  while (position < text.length && /\s/.test(text[position])) {
    position += 1;
  }
  if (position >= text.length) {
    return null;
  }
  let value = "";
  let inSingle = false;
  let inDouble = false;
  while (position < text.length) {
    const character = text[position];
    if (inSingle) {
      if (character === "'") {
        inSingle = false;
      } else {
        value += character;
      }
      position += 1;
      continue;
    }
    if (inDouble) {
      if (character === "\\" && position + 1 < text.length) {
        value += text[position + 1];
        position += 2;
        continue;
      }
      if (character === '"') {
        inDouble = false;
      } else {
        value += character;
      }
      position += 1;
      continue;
    }
    if (/\s/.test(character)) {
      break;
    }
    if (character === "'") {
      inSingle = true;
      position += 1;
      continue;
    }
    if (character === '"') {
      inDouble = true;
      position += 1;
      continue;
    }
    if (character === "\\" && position + 1 < text.length) {
      value += text[position + 1];
      position += 2;
      continue;
    }
    value += character;
    position += 1;
  }
  return { value, end: position };
}

function containerFileParseRunFlags(rest) {
  const result = {
    commandText: rest,
    mountTypes: [],
    insecure: false,
    networkModes: [],
    devices: [],
  };
  const valueFlags = new Set([
    "--mount",
    "--security",
    "--network",
    "--device",
    "--ssh",
    "--secret",
    "--env",
    "--transfer",
  ]);
  let position = 0;
  for (;;) {
    let probe = position;
    while (probe < rest.length && /\s/.test(rest[probe])) {
      probe += 1;
    }
    if (rest[probe] !== "-" || rest[probe + 1] !== "-") {
      position = probe;
      break;
    }
    const first = containerFileReadRawToken(rest, probe);
    if (!first) {
      position = probe;
      break;
    }
    let flagName = first.value;
    let value = null;
    let end = first.end;
    const equalsIndex = first.value.indexOf("=");
    if (equalsIndex >= 0) {
      flagName = first.value.slice(0, equalsIndex);
      value = first.value.slice(equalsIndex + 1);
    } else if (valueFlags.has(flagName.toLowerCase())) {
      const next = containerFileReadRawToken(rest, end);
      if (next && !next.value.startsWith("[")) {
        value = next.value;
        end = next.end;
      }
    }
    const normalizedFlag = flagName.toLowerCase();
    if (normalizedFlag === "--mount" && value) {
      const parts = value.split(",");
      let foundType = false;
      for (const part of parts) {
        const partEquals = part.indexOf("=");
        if (
          partEquals > 0 &&
          part.slice(0, partEquals).trim().toLowerCase() === "type"
        ) {
          const mountType = part
            .slice(partEquals + 1)
            .trim()
            .toLowerCase();
          if (mountType) {
            result.mountTypes.push(mountType);
            foundType = true;
          }
        }
      }
      if (!foundType && parts.length) {
        const firstPart = parts[0].trim().toLowerCase();
        if (firstPart) {
          result.mountTypes.push(firstPart.includes("/") ? "bind" : firstPart);
        }
      }
    } else if (normalizedFlag === "--security") {
      if (value && value.trim().toLowerCase() === "insecure") {
        result.insecure = true;
      }
    } else if (normalizedFlag === "--network") {
      if (value) {
        result.networkModes.push(value.trim().toLowerCase());
      }
    } else if (normalizedFlag === "--device") {
      if (value) {
        result.devices.push(value.trim());
      }
    }
    position = end;
  }
  result.commandText = rest.slice(position);
  return result;
}

function containerFileTokenizeShell(text) {
  const tokens = [];
  let current = "";
  let hasCurrent = false;
  let inSingle = false;
  let inDouble = false;
  const flush = () => {
    if (hasCurrent) {
      tokens.push({ type: "word", value: current });
      current = "";
      hasCurrent = false;
    }
  };
  let index = 0;
  while (index < text.length) {
    const character = text[index];
    if (inSingle) {
      if (character === "'") {
        inSingle = false;
      } else {
        current += character;
      }
      index += 1;
      continue;
    }
    if (inDouble) {
      if (
        character === "\\" &&
        index + 1 < text.length &&
        '"$`\\'.includes(text[index + 1])
      ) {
        current += text[index + 1];
        index += 2;
        continue;
      }
      if (character === '"') {
        inDouble = false;
      } else {
        current += character;
      }
      index += 1;
      continue;
    }
    if (
      character === " " ||
      character === "\t" ||
      character === "\r" ||
      character === "\n"
    ) {
      flush();
      index += 1;
      continue;
    }
    if (character === "'") {
      hasCurrent = true;
      inSingle = true;
      index += 1;
      continue;
    }
    if (character === '"') {
      hasCurrent = true;
      inDouble = true;
      index += 1;
      continue;
    }
    if (character === "\\") {
      hasCurrent = true;
      if (index + 1 < text.length) {
        current += text[index + 1];
        index += 2;
      } else {
        index += 1;
      }
      continue;
    }
    if (character === "#" && !hasCurrent) {
      break;
    }
    if (character === "`") {
      flush();
      tokens.push({ type: "op", value: "`" });
      index += 1;
      continue;
    }
    if (";&|()".includes(character)) {
      flush();
      if (
        (character === "&" && text[index + 1] === "&") ||
        (character === "|" && text[index + 1] === "|")
      ) {
        tokens.push({ type: "op", value: character + character });
        index += 2;
      } else {
        tokens.push({ type: "op", value: character });
        index += 1;
      }
      continue;
    }
    if (character === ">" || character === "<") {
      flush();
      if (
        character === "<" &&
        text[index + 1] === "<" &&
        text[index + 2] === "<"
      ) {
        tokens.push({ type: "op", value: "<<<" });
        index += 3;
        continue;
      }
      let operator = character;
      index += 1;
      if (text[index] === character) {
        operator += character;
        index += 1;
      }
      if (text[index] === "&") {
        operator += "&";
        index += 1;
      }
      tokens.push({ type: "op", value: operator });
      continue;
    }
    hasCurrent = true;
    current += character;
    index += 1;
  }
  flush();
  return tokens;
}

function containerFileModeGrantsSetuid(mode) {
  if (!mode) {
    return false;
  }
  const token = mode.trim();
  if (/^[0-7]{3,4}$/.test(token)) {
    return (Number.parseInt(token, 8) & 0o6000) !== 0;
  }
  for (const segment of token.split(",")) {
    const match = /^([ugoa]*)([+=-])(.*)$/.exec(segment.trim());
    if (!match) {
      continue;
    }
    const [, classes, operator, permissions] = match;
    if (operator === "-") {
      continue;
    }
    if (
      (classes === "" ||
        classes.includes("u") ||
        classes.includes("g") ||
        classes.includes("a")) &&
      permissions.includes("s")
    ) {
      return true;
    }
  }
  return false;
}

function containerFileBaseCommand(word) {
  const parts = word.split("/").filter(Boolean);
  return (parts[parts.length - 1] || "").toLowerCase();
}

function containerFileCandidateGrantsSetuid(commandWord, args) {
  const command = containerFileBaseCommand(commandWord);
  if (command === "setcap") {
    if (!args.length) {
      return false;
    }
    return !(
      args.includes("-r") && !args.some((argument) => argument.includes("+"))
    );
  }
  if (command === "chmod") {
    if (args.some((argument) => argument.startsWith("--reference"))) {
      return false;
    }
    let index = 0;
    while (
      index < args.length &&
      args[index].startsWith("-") &&
      args[index] !== "-"
    ) {
      if (args[index] === "--reference") {
        index += 2;
      } else {
        index += 1;
      }
    }
    if (index >= args.length) {
      return false;
    }
    return containerFileModeGrantsSetuid(args[index]);
  }
  if (command === "install") {
    let mode = null;
    for (let index = 0; index < args.length; index += 1) {
      const argument = args[index];
      if (argument === "--") {
        break;
      }
      if (argument.startsWith("--mode=")) {
        mode = argument.slice("--mode=".length);
        continue;
      }
      if (argument === "--mode") {
        mode = args[index + 1] || null;
        index += 1;
        continue;
      }
      if (argument.startsWith("--")) {
        continue;
      }
      if (argument.length > 1 && argument.startsWith("-")) {
        const modeIndex = argument.indexOf("m");
        if (modeIndex > 0) {
          const attached = argument.slice(modeIndex + 1);
          mode = attached || args[index + 1] || null;
          if (!attached) {
            index += 1;
          }
        }
      }
    }
    return containerFileModeGrantsSetuid(mode);
  }
  return false;
}

function containerFileIsShellCommand(word) {
  const command = containerFileBaseCommand(word);
  return (
    command === "sh" ||
    command === "bash" ||
    command === "zsh" ||
    command === "dash"
  );
}

function containerFileShellScriptArgument(args) {
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    if (/^-[A-Za-z]+$/.test(argument)) {
      if (argument.includes("c")) {
        return args[index + 1] ?? null;
      }
      continue;
    }
    break;
  }
  return null;
}

function containerFileSegmentCommand(words) {
  const transparent = new Set([
    "sudo",
    "if",
    "while",
    "until",
    "do",
    "then",
    "else",
    "elif",
    "time",
    "command",
    "env",
    "exec",
    "xargs",
    "{",
    "!",
  ]);
  let index = 0;
  while (index < words.length) {
    const word = words[index];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) {
      index += 1;
      continue;
    }
    const base = containerFileBaseCommand(word);
    if (transparent.has(word) || transparent.has(base)) {
      index += 1;
      continue;
    }
    if (base === "busybox" || base === "toybox") {
      index += 1;
      continue;
    }
    if (word.startsWith("-")) {
      index += 1;
      continue;
    }
    break;
  }
  if (index >= words.length) {
    return null;
  }
  return { command: words[index], args: words.slice(index + 1) };
}

function containerFilePipelineGrantsSetuid(tokens, depth) {
  const segments = [[]];
  for (const token of tokens) {
    if (token.type === "op" && token.value === "|") {
      segments.push([]);
    } else {
      segments[segments.length - 1].push(token);
    }
  }
  for (let index = 0; index + 1 < segments.length; index += 1) {
    const wordsOf = (segment) =>
      segment
        .filter((token) => token.type === "word")
        .map((token) => token.value);
    const left = containerFileSegmentCommand(wordsOf(segments[index]));
    const right = containerFileSegmentCommand(wordsOf(segments[index + 1]));
    if (!left || !right || !containerFileIsShellCommand(right.command)) {
      continue;
    }
    if (containerFileShellScriptArgument(right.args) !== null) {
      continue;
    }
    const leftCommand = containerFileBaseCommand(left.command);
    if (leftCommand === "echo") {
      if (containerFileShellGrantsSetuid(left.args.join(" "), depth + 1)) {
        return true;
      }
    } else if (leftCommand === "printf") {
      for (const argument of left.args) {
        if (containerFileShellGrantsSetuid(argument, depth + 1)) {
          return true;
        }
      }
    }
  }
  return false;
}

function containerFileHeredocPipedIntoShell(tokens, heredocIndex) {
  const separators = new Set([";", "&", "&&", "||", "(", ")", "`"]);
  for (let index = heredocIndex + 1; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token.type !== "op") {
      continue;
    }
    if (token.value === "|") {
      const words = [];
      for (let next = index + 1; next < tokens.length; next += 1) {
        const nextToken = tokens[next];
        if (nextToken.type === "op") {
          break;
        }
        words.push(nextToken.value);
      }
      const segment = containerFileSegmentCommand(words);
      return Boolean(
        segment &&
          containerFileIsShellCommand(segment.command) &&
          containerFileShellScriptArgument(segment.args) === null,
      );
    }
    if (separators.has(token.value)) {
      return false;
    }
  }
  return false;
}

function containerFileExecutedHeredocBodies(commandText, bodies) {
  if (!bodies?.length) {
    return [];
  }
  const tokens = containerFileTokenizeShell(commandText);
  const heredocIndexes = [];
  tokens.forEach((token, index) => {
    if (token.type === "op" && token.value === "<<") {
      heredocIndexes.push(index);
    }
  });
  const separators = new Set([";", "&", "&&", "||", "|", "(", ")", "`"]);
  if (heredocIndexes.length !== bodies.length) {
    const words = tokens
      .filter((token) => token.type === "word")
      .map((token) => token.value);
    const segment = containerFileSegmentCommand(words);
    if (
      !segment ||
      containerFileIsShellCommand(segment.command) ||
      containerFileHeredocPipedIntoShell(tokens, -1)
    ) {
      return bodies;
    }
    return [];
  }
  const executed = [];
  heredocIndexes.forEach((heredocIndex, bodyIndex) => {
    let segmentStart = -1;
    for (let index = heredocIndex - 1; index >= 0; index -= 1) {
      const token = tokens[index];
      if (token.type === "op" && separators.has(token.value)) {
        segmentStart = index;
        break;
      }
    }
    const words = tokens
      .slice(segmentStart + 1, heredocIndex)
      .filter((token) => token.type === "word")
      .map((token) => token.value);
    const segment = containerFileSegmentCommand(words);
    if (
      !segment ||
      containerFileIsShellCommand(segment.command) ||
      containerFileHeredocPipedIntoShell(tokens, heredocIndex)
    ) {
      executed.push(bodies[bodyIndex]);
    }
  });
  return executed;
}

function containerFileShellGrantsSetuid(text, depth = 0) {
  if (depth > 8) {
    return false;
  }
  const tokens = containerFileTokenizeShell(text);
  const transparent = new Set([
    "sudo",
    // The command in an if/while/until condition slot runs too, so the
    // following word stays in command position after these keywords.
    "if",
    "while",
    "until",
    "do",
    "then",
    "else",
    "elif",
    "time",
    "command",
    "env",
    "exec",
    "xargs",
    "{",
    "!",
    "busybox",
    "toybox",
  ]);
  let expectCommand = true;
  let redirectTarget = false;
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token.type === "op") {
      if (token.value.includes(">") || token.value.includes("<")) {
        redirectTarget = true;
      } else if (token.value === ")") {
        expectCommand = false;
        redirectTarget = false;
      } else {
        expectCommand = true;
        redirectTarget = false;
      }
      continue;
    }
    if (redirectTarget) {
      redirectTarget = false;
      continue;
    }
    if (!expectCommand) {
      continue;
    }
    const word = token.value;
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) {
      continue;
    }
    if (
      transparent.has(word) ||
      transparent.has(containerFileBaseCommand(word))
    ) {
      continue;
    }
    if (word.startsWith("-")) {
      continue;
    }
    const args = [];
    let skipTarget = false;
    let hereString = null;
    let hereStringNext = false;
    for (let next = index + 1; next < tokens.length; next += 1) {
      const nextToken = tokens[next];
      if (nextToken.type === "op") {
        if (nextToken.value === "<<<") {
          // A here-string feeds the next word to the command on stdin,
          // where a shell reads it as the script it executes.
          hereStringNext = true;
          skipTarget = false;
          continue;
        }
        if (nextToken.value.includes(">") || nextToken.value.includes("<")) {
          skipTarget = true;
          continue;
        }
        break;
      }
      if (hereStringNext) {
        hereString = nextToken.value;
        hereStringNext = false;
        continue;
      }
      if (skipTarget) {
        skipTarget = false;
        continue;
      }
      args.push(nextToken.value);
    }
    if (containerFileCandidateGrantsSetuid(word, args)) {
      return true;
    }
    if (containerFileIsShellCommand(word)) {
      const script = containerFileShellScriptArgument(args);
      if (script && containerFileShellGrantsSetuid(script, depth + 1)) {
        return true;
      }
      if (hereString && containerFileShellGrantsSetuid(hereString, depth + 1)) {
        return true;
      }
    }
    expectCommand = false;
  }
  return containerFilePipelineGrantsSetuid(tokens, depth);
}

function containerFileRunGrantsSetuid(commandText) {
  const trimmed = commandText.trim();
  if (trimmed.startsWith("[")) {
    let depth = 0;
    let inString = false;
    let escaped = false;
    let end = -1;
    for (let index = 0; index < trimmed.length; index += 1) {
      const character = trimmed[index];
      if (inString) {
        if (escaped) {
          escaped = false;
        } else if (character === "\\") {
          escaped = true;
        } else if (character === '"') {
          inString = false;
        }
        continue;
      }
      if (character === '"') {
        inString = true;
      } else if (character === "[") {
        depth += 1;
      } else if (character === "]") {
        depth -= 1;
        if (depth === 0) {
          end = index;
          break;
        }
      }
    }
    const jsonText = end >= 0 ? trimmed.slice(0, end + 1) : trimmed;
    try {
      const argv = JSON.parse(jsonText);
      if (
        Array.isArray(argv) &&
        argv.length &&
        argv.every((value) => typeof value === "string")
      ) {
        let commandIndex = 0;
        const wrapper = containerFileBaseCommand(argv[0]);
        if (wrapper === "busybox" || wrapper === "toybox") {
          commandIndex = 1;
          while (
            commandIndex < argv.length &&
            argv[commandIndex].startsWith("-")
          ) {
            commandIndex += 1;
          }
          if (commandIndex >= argv.length) {
            return false;
          }
        }
        const command = containerFileBaseCommand(argv[commandIndex]);
        if (containerFileIsShellCommand(command)) {
          const script = containerFileShellScriptArgument(
            argv.slice(commandIndex + 1),
          );
          if (script) {
            return containerFileShellGrantsSetuid(script, 1);
          }
          return false;
        }
        return containerFileCandidateGrantsSetuid(
          argv[commandIndex],
          argv.slice(commandIndex + 1),
        );
      }
    } catch (_err) {
      // Fall through to the shell scan for text that only looks like JSON.
    }
  }
  return containerFileShellGrantsSetuid(commandText);
}

/**
 * Parses the contents of a Dockerfile or Containerfile and returns a list of
 * base image objects referenced by FROM instructions, substituting ARG default
 * values where possible and skipping multi-stage build alias references.
 * The entry for the final stage image also carries the dockerfile facts
 * collected from that stage: its effective USER, RUN security and mount
 * flags, and whether a RUN step granted setuid or setgid bits or file
 * capabilities. Each fact has a companion property with the 1-based line of
 * the instruction that established it. A final stage with no USER instruction
 * and no inheritable stage USER carries no finalUser property, and an
 * unresolved USER reference is reported as `unknown`.
 *
 * @param {string} fileContents Raw string contents of the Dockerfile/Containerfile
 * @returns {Object[]} Array of objects with an image property for each unique base image
 */
export function parseContainerFile(fileContents) {
  const globalArgs = new Map();
  const stages = [];
  const stageByName = new Map();
  const imagesSet = new Set();
  let currentStage = null;
  let seenFrom = false;
  const newRunFacts = () => ({
    mountTypes: new Set(),
    mountLine: null,
    insecure: false,
    insecureLine: null,
    networkModes: new Set(),
    networkLine: null,
    devices: new Set(),
    devicesLine: null,
    grantsSetuid: false,
    grantsLine: null,
  });
  // A stage sees its own ENV and ARG values. A global ARG reaches the stage
  // only when the stage redeclares it with a bare `ARG name`, which copies
  // the global value into the stage scope above.
  const stageArgs = (stage) => {
    const merged = new Map();
    if (stage) {
      // Docker expansion lets an ENV value override an ARG of the same
      // name, so stage args go in first and env values overwrite them.
      for (const [name, value] of stage.args) {
        merged.set(name, value);
      }
      for (const [name, value] of stage.env) {
        merged.set(name, value);
      }
    }
    return merged;
  };
  for (const { text, line, heredocBodies } of containerFileLogicalLines(
    fileContents,
  )) {
    const trimmed = text.trim();
    if (!trimmed) {
      continue;
    }
    const instruction = /^([A-Za-z]+)\s*(.*)$/s.exec(trimmed);
    if (!instruction) {
      continue;
    }
    const keyword = instruction[1].toUpperCase();
    const rest = instruction[2] || "";
    if (keyword === "ARG") {
      const argText = rest.trim();
      if (!argText) {
        continue;
      }
      const firstToken = argText.split(/\s+/)[0];
      const equalsIndex = firstToken.indexOf("=");
      const argName = (
        equalsIndex >= 0 ? firstToken.slice(0, equalsIndex) : firstToken
      ).trim();
      if (!argName) {
        continue;
      }
      const argValue =
        equalsIndex >= 0
          ? containerFileStripOuterQuotes(firstToken.slice(equalsIndex + 1))
          : null;
      if (!seenFrom) {
        if (argValue === null) {
          globalArgs.delete(argName);
        } else {
          const resolvedValue = argValue.includes("$")
            ? substituteBuildArgs(argValue, globalArgs)
            : argValue;
          globalArgs.set(argName, resolvedValue);
        }
      } else if (currentStage) {
        if (argValue === null) {
          if (globalArgs.has(argName)) {
            currentStage.args.set(argName, globalArgs.get(argName));
          } else {
            currentStage.args.delete(argName);
          }
        } else {
          const resolvedValue = argValue.includes("$")
            ? substituteBuildArgs(argValue, stageArgs(currentStage))
            : argValue;
          currentStage.args.set(argName, resolvedValue);
        }
      }
      continue;
    }
    if (keyword === "FROM") {
      const tokens = rest
        .split(/\s+/)
        .filter(Boolean)
        .map((token) => containerFileStripOuterQuotes(token));
      let tokenIndex = 0;
      while (
        tokenIndex < tokens.length &&
        tokens[tokenIndex].startsWith("--")
      ) {
        if (
          tokens[tokenIndex].includes("=") ||
          tokens[tokenIndex].toLowerCase() !== "--platform"
        ) {
          tokenIndex += 1;
        } else {
          tokenIndex += 2;
        }
      }
      if (tokenIndex >= tokens.length) {
        continue;
      }
      const rawImage = tokens[tokenIndex];
      let alias = null;
      for (let index = tokenIndex + 1; index < tokens.length - 1; index += 1) {
        if (tokens[index].toUpperCase() === "AS") {
          alias = tokens[index + 1];
          break;
        }
      }
      let resolvedImage = rawImage;
      if (resolvedImage.includes("$")) {
        // Only args declared before the first FROM expand a FROM line. An
        // ARG set inside an earlier stage is out of scope here.
        resolvedImage = substituteBuildArgs(resolvedImage, globalArgs);
        if (resolvedImage.includes("$") && DEBUG_MODE) {
          console.log(
            `Unable to substitute build arguments in '${trimmed}' statement.`,
          );
        }
      }
      const baseStage = resolvedImage.includes("$")
        ? null
        : stageByName.get(resolvedImage.toLowerCase()) || null;
      const stage = {
        name: alias,
        baseImage: baseStage
          ? baseStage.baseImage
          : resolvedImage && !resolvedImage.includes("$")
            ? resolvedImage
            : null,
        user: baseStage?.user ? { ...baseStage.user } : null,
        args: new Map(),
        env: baseStage ? new Map(baseStage.env) : new Map(),
        runs: newRunFacts(),
      };
      if (!baseStage && stage.baseImage) {
        imagesSet.add(stage.baseImage);
      }
      stages.push(stage);
      if (alias) {
        stageByName.set(alias.toLowerCase(), stage);
      }
      currentStage = stage;
      seenFrom = true;
      continue;
    }
    if (!currentStage) {
      continue;
    }
    if (keyword === "USER") {
      const token = rest.trim().split(/\s+/).filter(Boolean)[0];
      if (!token) {
        continue;
      }
      let value = containerFileStripOuterQuotes(token);
      if (value.includes("$")) {
        value = substituteBuildArgs(value, stageArgs(currentStage));
      }
      if (!value || value.includes("$")) {
        value = "unknown";
      }
      currentStage.user = { value: value.trim(), line };
      continue;
    }
    if (keyword === "ENV") {
      const tokens = [];
      let position = 0;
      for (;;) {
        const token = containerFileReadRawToken(rest, position);
        if (!token) {
          break;
        }
        tokens.push(token.value);
        position = token.end;
      }
      if (tokens.length && tokens[0].includes("=")) {
        for (const pair of tokens) {
          const pairEquals = pair.indexOf("=");
          if (pairEquals <= 0) {
            continue;
          }
          const envName = pair.slice(0, pairEquals);
          let envValue = pair.slice(pairEquals + 1);
          if (envValue.includes("$")) {
            envValue = substituteBuildArgs(envValue, stageArgs(currentStage));
          }
          currentStage.env.set(envName, envValue);
        }
      } else if (tokens.length) {
        const envName = tokens[0];
        let envValue = tokens.slice(1).join(" ");
        if (envValue.includes("$")) {
          envValue = substituteBuildArgs(envValue, stageArgs(currentStage));
        }
        currentStage.env.set(envName, envValue);
      }
      continue;
    }
    if (keyword === "RUN") {
      const parsed = containerFileParseRunFlags(rest);
      const facts = currentStage.runs;
      if (parsed.mountTypes.length) {
        if (facts.mountLine === null) {
          facts.mountLine = line;
        }
        for (const mountType of parsed.mountTypes) {
          facts.mountTypes.add(mountType);
        }
      }
      if (parsed.insecure && !facts.insecure) {
        facts.insecure = true;
        facts.insecureLine = line;
      }
      if (parsed.networkModes.length) {
        if (facts.networkLine === null) {
          facts.networkLine = line;
        }
        for (const networkMode of parsed.networkModes) {
          facts.networkModes.add(networkMode);
        }
      }
      if (parsed.devices.length) {
        if (facts.devicesLine === null) {
          facts.devicesLine = line;
        }
        for (const device of parsed.devices) {
          facts.devices.add(device);
        }
      }
      if (!facts.grantsSetuid) {
        const executedBodies = containerFileExecutedHeredocBodies(
          parsed.commandText,
          heredocBodies,
        );
        if (
          containerFileRunGrantsSetuid(parsed.commandText) ||
          executedBodies.some((body) => containerFileShellGrantsSetuid(body))
        ) {
          facts.grantsSetuid = true;
          facts.grantsLine = line;
        }
      }
    }
  }
  const entries = Array.from(imagesSet).map((image) => {
    return { image };
  });
  const finalStage = stages[stages.length - 1];
  if (finalStage?.baseImage && imagesSet.has(finalStage.baseImage)) {
    const entry = entries.find(
      (candidate) => candidate.image === finalStage.baseImage,
    );
    const properties = [];
    const addProperty = (name, value) => {
      properties.push({ name, value: String(value) });
    };
    if (finalStage.user) {
      addProperty("cdx:dockerfile:finalUser", finalStage.user.value);
      addProperty("cdx:dockerfile:finalUserLine", finalStage.user.line);
    }
    const facts = finalStage.runs;
    if (facts.insecure) {
      addProperty("cdx:dockerfile:insecureRun", "true");
      addProperty("cdx:dockerfile:insecureRunLine", facts.insecureLine);
    }
    if (facts.mountTypes.size) {
      addProperty(
        "cdx:dockerfile:mountTypes",
        [...facts.mountTypes].sort().join(","),
      );
      addProperty("cdx:dockerfile:mountTypesLine", facts.mountLine);
    }
    if (facts.grantsSetuid) {
      addProperty("cdx:dockerfile:grantsSetuid", "true");
      addProperty("cdx:dockerfile:grantsSetuidLine", facts.grantsLine);
    }
    if (facts.networkModes.size) {
      addProperty(
        "cdx:dockerfile:networkModes",
        [...facts.networkModes].sort().join(","),
      );
      addProperty("cdx:dockerfile:networkModesLine", facts.networkLine);
    }
    if (facts.devices.size) {
      addProperty(
        "cdx:dockerfile:devices",
        [...facts.devices].sort().join(","),
      );
      addProperty("cdx:dockerfile:devicesLine", facts.devicesLine);
    }
    if (properties.length && entry) {
      entry.properties = properties;
    }
  }
  return entries;
}

/**
 * Parses a Bitbucket Pipelines YAML file and extracts all Docker image references
 * used as build environments and pipe references (docker:// pipes are normalized).
 *
 * @param {string} fileContents Raw string contents of the bitbucket-pipelines.yml file
 * @returns {Object[]} Array of objects with an image property for each referenced image or pipe
 */
export function parseBitbucketPipelinesFile(fileContents) {
  const imgList = [];

  let privateImageBlockFound = false;

  for (let line of fileContents.split("\n")) {
    line = line.trim();
    if (line.startsWith("#")) {
      continue; // skip commented out lines
    }

    // Assume this is a private build image object
    if (line.startsWith("name:") && privateImageBlockFound) {
      const imageName = line.split("name:").pop().trim();

      imgList.push({
        image: imageName,
      });

      privateImageBlockFound = false;
    }

    // Docker image usage
    if (line.startsWith("image:")) {
      const imageName = line.split("image:").pop().trim();

      /**
       * Assume this is a private build image object
       * See: https://support.atlassian.com/bitbucket-cloud/docs/use-docker-images-as-build-environments/#Using-private-build-images
       */
      if (imageName === "") {
        privateImageBlockFound = true;
        continue;
      }
      /**
       * Assume this is a public build image
       * See: https://support.atlassian.com/bitbucket-cloud/docs/use-docker-images-as-build-environments/#Using-public-build-images
       */

      imgList.push({
        image: imageName,
      });
    }

    // Pipe usage
    if (line.startsWith("- pipe:")) {
      let pipeName = line.split("- pipe:").pop().trim();

      if (pipeName.startsWith("docker://")) {
        pipeName = pipeName.replace("docker://", "");
      }

      imgList.push({
        image: pipeName,
      });
    }
  }

  return imgList;
}

/**
 * Largest manifest read by the workload walker. Larger input degrades to no
 * workload facts instead of exhausting memory on a hostile file.
 *
 * @type {number}
 */
export const MAX_CONTAINER_SPEC_BYTES = 4 * 1024 * 1024;

/**
 * Host paths that expose a container runtime socket when mounted.
 *
 * @type {Set<string>}
 */
const HOST_SOCKET_PATHS = new Set([
  "/var/run/docker.sock",
  "/run/docker.sock",
  "/run/containerd/containerd.sock",
  "/var/run/crio/crio.sock",
  "/run/podman/podman.sock",
]);

/**
 * Immediate parent directories of the known host socket paths. Mounting
 * one of these directories exposes the socket inside it just as mounting
 * the socket file itself does.
 *
 * @type {Set<string>}
 */
const HOST_SOCKET_PARENT_PATHS = new Set(
  [...HOST_SOCKET_PATHS].map((socketPath) =>
    socketPath.slice(0, socketPath.lastIndexOf("/")),
  ),
);

/**
 * Whether a host path is the parent directory of a known host socket.
 *
 * @param {string} value Candidate host path
 * @returns {boolean} True for /var/run, /run, and the other socket parents
 */
function isHostSocketParentPath(value) {
  if (typeof value !== "string") {
    return false;
  }
  return HOST_SOCKET_PARENT_PATHS.has(value.replace(/\/+$/, ""));
}

/**
 * Pod spec and template metadata paths by workload kind.
 *
 * @type {Object<string, {podSpec: string[], templateMetadata: string[]}>}
 */
const WORKLOAD_KIND_PATHS = {
  Pod: { podSpec: ["spec"], templateMetadata: ["metadata"] },
  Deployment: {
    podSpec: ["spec", "template", "spec"],
    templateMetadata: ["spec", "template", "metadata"],
  },
  ReplicaSet: {
    podSpec: ["spec", "template", "spec"],
    templateMetadata: ["spec", "template", "metadata"],
  },
  StatefulSet: {
    podSpec: ["spec", "template", "spec"],
    templateMetadata: ["spec", "template", "metadata"],
  },
  DaemonSet: {
    podSpec: ["spec", "template", "spec"],
    templateMetadata: ["spec", "template", "metadata"],
  },
  ReplicationController: {
    podSpec: ["spec", "template", "spec"],
    templateMetadata: ["spec", "template", "metadata"],
  },
  Job: {
    podSpec: ["spec", "template", "spec"],
    templateMetadata: ["spec", "template", "metadata"],
  },
  CronJob: {
    podSpec: ["spec", "jobTemplate", "spec", "template", "spec"],
    templateMetadata: ["spec", "jobTemplate", "spec", "template", "metadata"],
  },
  PodTemplate: {
    podSpec: ["template", "spec"],
    templateMetadata: ["template", "metadata"],
  },
};

/**
 * Container list fields in walk order, with the kind label recorded for each.
 *
 * @type {Array<[string, string]>}
 */
const CONTAINER_LIST_FIELDS = [
  ["containers", "container"],
  ["initContainers", "initContainer"],
  ["ephemeralContainers", "ephemeralContainer"],
];

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function isYamlPlainObject(value) {
  if (!isPlainObject(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Resolve YAML merge keys in a parsed value. The yaml wrapper expands
 * aliases but keeps the `<<` key, and manifests use merge keys to share a
 * container or service definition. Shared objects stay shared through the
 * cache, so an anchored subtree is transformed once.
 *
 * @param {Object} value Parsed YAML value
 * @param {Map<Object, Object>} [cache] Transformed objects by source object
 * @returns {Object} The value with merge keys applied
 */
function resolveYamlMergeKeys(value, cache = new Map()) {
  if (Array.isArray(value)) {
    const cached = cache.get(value);
    if (cached) {
      return cached;
    }
    const out = [];
    cache.set(value, out);
    for (const entry of value) {
      out.push(resolveYamlMergeKeys(entry, cache));
    }
    return out;
  }
  if (!isYamlPlainObject(value)) {
    return value;
  }
  const cached = cache.get(value);
  if (cached) {
    return cached;
  }
  const out = {};
  cache.set(value, out);
  const mergeValue = value["<<"];
  const sources = Array.isArray(mergeValue)
    ? mergeValue
    : mergeValue
      ? [mergeValue]
      : [];
  for (let i = sources.length - 1; i >= 0; i--) {
    const source = resolveYamlMergeKeys(sources[i], cache);
    if (isYamlPlainObject(source)) {
      for (const [key, entry] of Object.entries(source)) {
        out[key] = entry;
      }
    }
  }
  for (const [key, entry] of Object.entries(value)) {
    if (key !== "<<") {
      out[key] = resolveYamlMergeKeys(entry, cache);
    }
  }
  return out;
}

/**
 * Whether a string is a short token that is safe to copy into a property.
 *
 * @param {unknown} value Candidate value
 * @param {number} [maxLength] Largest accepted length
 * @returns {boolean} True when the value is a plain token
 */
function isSafeToken(value, maxLength = 128) {
  if (typeof value !== "string" || !value || value.length > maxLength) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    const ch = value[i];
    const ok =
      (code >= 48 && code <= 57) ||
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122) ||
      ch === "." ||
      ch === "_" ||
      ch === "-" ||
      (i === 0 && ch === "/");
    if (!ok) {
      return false;
    }
  }
  return true;
}

/**
 * Whether a string is a device class or driver token. These names commonly
 * carry a slash, as in `nvidia.com/gpu`, which the plain token check rejects.
 *
 * @param {unknown} value Candidate value
 * @param {number} [maxLength] Largest accepted length
 * @returns {boolean} True when the value is a device token
 */
function isSafeDeviceToken(value, maxLength = 128) {
  if (
    typeof value !== "string" ||
    !value ||
    value.length > maxLength ||
    value.startsWith("/") ||
    value.endsWith("/") ||
    value.includes("..")
  ) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    const ch = value[i];
    const ok =
      (code >= 48 && code <= 57) ||
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122) ||
      ch === "." ||
      ch === "_" ||
      ch === "-" ||
      ch === "/";
    if (!ok) {
      return false;
    }
  }
  return true;
}

function safePathValue(value) {
  if (typeof value !== "string" || !value || value.length > 512) {
    return undefined;
  }
  for (const ch of value) {
    if (ch <= " " || ch === "," || ch === '"') {
      return undefined;
    }
  }
  return value;
}

function boolPropertyValue(value) {
  if (value === true || value === "true") {
    return "true";
  }
  if (value === false || value === "false") {
    return "false";
  }
  return undefined;
}

function intPropertyValue(value) {
  if (typeof value === "number" && Number.isInteger(value)) {
    return String(value);
  }
  if (typeof value === "string" && /^-?\d+$/.test(value)) {
    return value;
  }
  return undefined;
}

function sortedUniqueValues(values) {
  return [...new Set(values)].sort();
}

/**
 * Whether any string value in a security context contains a template marker.
 * A templated value renders to something the manifest does not state, so
 * facts derived from it would be guesses. The walk is bounded and guards
 * against shared or cyclic objects from YAML aliases.
 *
 * @param {unknown} value Security context value
 * @returns {boolean} True when a value contains a template marker
 */
function securityContextHasTemplateMarker(value) {
  const seen = new Set();
  const stack = [value];
  let inspected = 0;
  while (stack.length && inspected < 500) {
    const current = stack.pop();
    inspected += 1;
    if (typeof current === "string") {
      if (current.includes("{{")) {
        return true;
      }
      continue;
    }
    if (!current || typeof current !== "object" || seen.has(current)) {
      continue;
    }
    seen.add(current);
    if (Array.isArray(current)) {
      stack.push(...current);
    } else {
      stack.push(...Object.values(current));
    }
  }
  return false;
}

function pushWorkloadProperty(properties, name, value) {
  if (value === undefined || value === null || value === "") {
    return;
  }
  const text = String(value);
  if (!properties.some((p) => p.name === name && p.value === text)) {
    properties.push({ name, value: text });
  }
}

function normalizeWorkloadImageRef(image) {
  let result = String(image).trim();
  if (result.includes("${") || result.includes("%VERSION%")) {
    // A VERSION tag default expands to the value the manifest states.
    // Every other complete ${...} expression is removed whole instead of
    // leaving its opening brace behind, so no braces reach the bom-ref.
    result = result
      .replace(/:\$\{VERSION:-([^}]*)\}/g, ":$1")
      .replace(/:\$\{VERSION:([^}]*)\}/g, ":$1")
      .replaceAll(":%VERSION%", ":latest")
      .replace(/\$\{[^}]*\}/g, "");
  }
  return result;
}

function bomRefSegment(value) {
  return String(value || "").replace(/[^A-Za-z0-9._-]/g, "-");
}

function makeLineLocator(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\n") {
      starts.push(i + 1);
    }
  }
  return (offset) => {
    if (typeof offset !== "number" || offset < 0) {
      return undefined;
    }
    let low = 0;
    let high = starts.length - 1;
    while (low <= high) {
      const mid = Math.floor((low + high) / 2);
      if (starts[mid] <= offset) {
        low = mid + 1;
      } else {
        high = mid - 1;
      }
    }
    return high + 1;
  };
}

function resolveCstNode(node, doc) {
  let current = node;
  const seen = new Set();
  while (current && isAlias(current) && !seen.has(current)) {
    seen.add(current);
    let resolved;
    try {
      resolved = current.resolve(doc);
    } catch {
      break;
    }
    if (!resolved || resolved === current) {
      break;
    }
    current = resolved;
  }
  return current;
}

function cstPair(mapNode, key, doc) {
  const resolved = resolveCstNode(mapNode, doc);
  if (!resolved || !isMap(resolved) || !Array.isArray(resolved.items)) {
    return undefined;
  }
  return resolved.items.find((pair) => pair?.key?.value === key);
}

function cstChildValue(mapNode, key, doc) {
  const pair = cstPair(mapNode, key, doc);
  return pair ? resolveCstNode(pair.value, doc) : undefined;
}

function cstKeyLine(mapNode, key, doc, lineOf) {
  const pair = cstPair(mapNode, key, doc);
  const offset = pair?.key?.range?.[0];
  return typeof offset === "number" ? lineOf(offset) : undefined;
}

function cstNodeLine(node, doc, lineOf) {
  const resolved = resolveCstNode(node, doc);
  const offset = resolved?.range?.[0];
  return typeof offset === "number" ? lineOf(offset) : undefined;
}

function cstNavigate(rootNode, path, doc) {
  let current = rootNode;
  for (const key of path) {
    current = cstChildValue(current, key, doc);
    if (!current) {
      return undefined;
    }
  }
  return current;
}

function jsNavigate(root, path) {
  let current = root;
  for (const key of path) {
    if (!isPlainObject(current)) {
      return undefined;
    }
    current = current[key];
  }
  return current;
}

/**
 * Flatten a parsed document into workload documents, expanding the items of a
 * `List` and of a typed list such as `PodList`. An item of a typed list without
 * a `kind` takes the list's kind without "List".
 *
 * @param {Object} jsRoot Parsed value
 * @param {Object} cstRoot CST root node for the same value
 * @param {Object} doc YAML document the nodes belong to
 * @param {Object[]} out Accumulator
 * @returns {Object[]} The accumulator
 */
function flattenWorkloadDocuments(jsRoot, cstRoot, doc, out) {
  const kind = isPlainObject(jsRoot) ? jsRoot.kind : undefined;
  const typedList =
    typeof kind === "string" &&
    kind !== "List" &&
    kind.endsWith("List") &&
    typeof jsRoot.apiVersion === "string";
  if ((kind === "List" || typedList) && Array.isArray(jsRoot.items)) {
    const itemsNode = cstChildValue(cstRoot, "items", doc);
    const cstItems = itemsNode && isSeq(itemsNode) ? itemsNode.items : [];
    const itemKind = typedList ? kind.slice(0, -"List".length) : undefined;
    jsRoot.items.forEach((item, index) => {
      const typed =
        itemKind && isPlainObject(item) && !item.kind
          ? { ...item, kind: itemKind }
          : item;
      flattenWorkloadDocuments(typed, cstItems[index], doc, out);
    });
    return out;
  }
  out.push({ js: jsRoot, cstRoot, document: doc });
  return out;
}

function capabilityTokens(value) {
  if (!Array.isArray(value)) {
    return [];
  }
  const tokens = [];
  for (const entry of value) {
    if (typeof entry !== "string") {
      continue;
    }
    const token = entry.trim().toUpperCase();
    if (/^[A-Z][A-Z0-9_]*$/.test(token)) {
      tokens.push(token);
    }
  }
  return sortedUniqueValues(tokens);
}

function addSharingTokensFromObject(sharing, tokens) {
  if (!isPlainObject(sharing)) {
    return;
  }
  for (const [rawKey, rawValue] of Object.entries(sharing)) {
    const key = rawKey.toLowerCase();
    if (key === "timeslicing" && isPlainObject(rawValue)) {
      tokens.add("timeSlicing");
      const rename = boolPropertyValue(rawValue.renameByDefault);
      if (rename) {
        tokens.add(`timeSlicingRenameByDefault=${rename}`);
      }
      const fail = boolPropertyValue(rawValue.failRequestsGreaterThanOne);
      if (fail) {
        tokens.add(`timeSlicingFailRequestsGreaterThanOne=${fail}`);
      }
      if (Array.isArray(rawValue.resources)) {
        for (const resource of rawValue.resources) {
          if (isPlainObject(resource)) {
            const replicas = intPropertyValue(resource.replicas);
            if (replicas) {
              tokens.add(`timeSlicingReplicas=${replicas}`);
            }
            break;
          }
        }
      }
    } else if (key === "mps" && isPlainObject(rawValue)) {
      tokens.add("mps");
      if (isPlainObject(rawValue)) {
        const rename = boolPropertyValue(rawValue.renameByDefault);
        if (rename) {
          tokens.add(`mpsRenameByDefault=${rename}`);
        }
        const fail = boolPropertyValue(rawValue.failRequestsGreaterThanOne);
        if (fail) {
          tokens.add(`mpsFailRequestsGreaterThanOne=${fail}`);
        }
        if (Array.isArray(rawValue.resources)) {
          for (const resource of rawValue.resources) {
            if (isPlainObject(resource)) {
              const replicas = intPropertyValue(resource.replicas);
              if (replicas) {
                tokens.add(`mpsReplicas=${replicas}`);
              }
              break;
            }
          }
        }
      }
    } else if (key === "mig") {
      tokens.add("mig");
    }
  }
}

/**
 * Whether a device-plugin style `sharing` object carries a timeSlicing or
 * mps resources list with a replicas count. That list is the shape the
 * NVIDIA device plugin config uses to state sharing, so its presence is
 * what distinguishes plugin configuration from an application config that
 * merely mentions sharing or timeSlicing keys.
 *
 * @param {Object} sharing Parsed sharing value
 * @returns {boolean} True when a replicas count is stated
 */
function sharingHasReplicaResources(sharing) {
  if (!isPlainObject(sharing)) {
    return false;
  }
  for (const [rawKey, rawValue] of Object.entries(sharing)) {
    const key = rawKey.toLowerCase();
    if (key !== "timeslicing" && key !== "mps") {
      continue;
    }
    if (!isPlainObject(rawValue) || !Array.isArray(rawValue.resources)) {
      continue;
    }
    if (
      rawValue.resources.some(
        (resource) =>
          isPlainObject(resource) &&
          intPropertyValue(resource.replicas) !== undefined,
      )
    ) {
      return true;
    }
  }
  return false;
}

function collectBundleFacts(documents) {
  const deviceClasses = new Map();
  const resourceClaims = new Map();
  const gpuSharingTokens = new Set();
  for (const entry of documents) {
    const doc = entry.js;
    if (!isPlainObject(doc) || typeof doc.kind !== "string") {
      continue;
    }
    const metadata = isPlainObject(doc.metadata) ? doc.metadata : {};
    if (doc.kind === "DeviceClass") {
      const name = typeof metadata.name === "string" ? metadata.name : "";
      const driver = doc.spec?.driver;
      if (isSafeDeviceToken(name) && isSafeDeviceToken(driver)) {
        deviceClasses.set(name, driver);
      }
    } else if (
      doc.kind === "ResourceClaim" ||
      doc.kind === "ResourceClaimTemplate"
    ) {
      const name = typeof metadata.name === "string" ? metadata.name : "";
      if (!name) {
        continue;
      }
      const namespace =
        typeof metadata.namespace === "string" ? metadata.namespace.trim() : "";
      const classNames = [];
      const requests =
        doc.spec?.devices?.requests || doc.spec?.spec?.devices?.requests;
      if (Array.isArray(requests)) {
        for (const request of requests) {
          const className = request?.deviceClassName;
          if (isSafeDeviceToken(className)) {
            classNames.push(className);
          }
        }
      }
      resourceClaims.set(`${namespace}\0${name}`, {
        name,
        namespace,
        deviceClassNames: sortedUniqueValues(classNames),
      });
    } else if (doc.kind === "ConfigMap" && isPlainObject(doc.data)) {
      for (const dataValue of Object.values(doc.data)) {
        if (typeof dataValue !== "string" || dataValue.length > 65536) {
          continue;
        }
        const lowered = dataValue.toLowerCase();
        if (
          !lowered.includes("sharing") &&
          !lowered.includes("timeslicing") &&
          !lowered.includes("mps") &&
          !lowered.includes("migstrategy") &&
          !lowered.includes("configversion")
        ) {
          continue;
        }
        let parsed;
        try {
          parsed = dataValue.trim().startsWith("{")
            ? JSON.parse(dataValue)
            : _load(dataValue);
        } catch {
          continue;
        }
        if (!isPlainObject(parsed)) {
          continue;
        }
        // Only a value with a known device plugin top level key is treated
        // as device plugin configuration. An arbitrary application config
        // that happens to carry a timeSlicing key is not GPU sharing.
        const recognised = [
          "sharing",
          "Sharing",
          "mps",
          "MPS",
          "migStrategy",
          "configVersion",
        ].some((key) => Object.hasOwn(parsed, key));
        if (!recognised) {
          continue;
        }
        // The plugin shape states sharing with a timeSlicing or mps
        // resources list carrying replicas. Without that list the value
        // is application configuration that mentions the same words, and
        // a bare migStrategy or configVersion key does not rescue it.
        const sharing = parsed.sharing || parsed.Sharing;
        if (!sharingHasReplicaResources(sharing)) {
          continue;
        }
        addSharingTokensFromObject(sharing, gpuSharingTokens);
        addSharingTokensFromObject(
          { mps: parsed.mps ?? parsed.MPS, timeSlicing: parsed.timeSlicing },
          gpuSharingTokens,
        );
      }
    } else if (doc.kind === "ClusterPolicy") {
      gpuSharingTokens.add("clusterPolicy");
      if (
        doc.spec?.migManager?.enabled === true ||
        doc.spec?.migManager?.config
      ) {
        gpuSharingTokens.add("mig");
      }
    } else if (doc.kind === "Node") {
      const labels = isPlainObject(metadata.labels) ? metadata.labels : {};
      const strategy = labels["nvidia.com/gpu.sharing-strategy"];
      if (typeof strategy === "string" && strategy.trim()) {
        const normalized = strategy.trim().toLowerCase();
        if (normalized === "time-slicing" || normalized === "timeslicing") {
          gpuSharingTokens.add("timeSlicing");
        } else if (normalized === "mps") {
          gpuSharingTokens.add("mps");
        } else if (normalized === "mig") {
          gpuSharingTokens.add("mig");
        } else if (normalized === "none") {
          gpuSharingTokens.add("none");
        } else if (isSafeToken(normalized)) {
          gpuSharingTokens.add(normalized);
        }
      }
    }
  }
  return { deviceClasses, resourceClaims, gpuSharingTokens };
}

function apparmorFacts(containerName, containerContext, annotations) {
  const field = containerContext?.appArmorProfile;
  if (isPlainObject(field)) {
    return {
      type: isSafeToken(field.type) ? field.type : undefined,
      name: isSafeToken(field.localhostRef) ? field.localhostRef : undefined,
    };
  }
  if (!isPlainObject(annotations) || !containerName) {
    return {};
  }
  const raw =
    annotations[
      `container.apparmor.security.beta.kubernetes.io/${containerName}`
    ];
  if (typeof raw !== "string" || !raw.trim() || raw.length > 256) {
    return {};
  }
  const value = raw.trim();
  if (value === "unconfined") {
    return { type: "Unconfined" };
  }
  const slash = value.indexOf("/");
  if (slash > 0) {
    const profile = value.slice(0, slash);
    const rest = value.slice(slash + 1);
    if (profile === "runtime" && rest === "default") {
      return { type: "RuntimeDefault" };
    }
    if (profile === "localhost") {
      return {
        type: "Localhost",
        name: isSafeToken(rest) ? rest : undefined,
      };
    }
    if (isSafeToken(profile)) {
      return {
        type: profile,
        name: isSafeToken(rest) ? rest : undefined,
      };
    }
    return {};
  }
  return { name: isSafeToken(value) ? value : undefined };
}

function extractWorkloadContainers(entry, bundle, lineOf, out) {
  const doc = entry.js;
  const kindInfo = WORKLOAD_KIND_PATHS[doc.kind];
  if (!kindInfo) {
    return;
  }
  const podSpec = jsNavigate(doc, kindInfo.podSpec);
  if (!isPlainObject(podSpec)) {
    return;
  }
  const metadata = isPlainObject(doc.metadata) ? doc.metadata : {};
  const workloadName =
    typeof metadata.name === "string" ? metadata.name.trim() : "";
  if (workloadName.includes("{{")) {
    // An unrendered Helm template reached through a plain manifest scan is
    // not a manifest. Rendered charts arrive here with concrete values.
    return;
  }
  const namespace =
    typeof metadata.namespace === "string" ? metadata.namespace.trim() : "";
  const templateMetadata =
    jsNavigate(doc, kindInfo.templateMetadata) ||
    (kindInfo.templateMetadata.length === 1 ? metadata : undefined);
  const annotations = isPlainObject(templateMetadata?.annotations)
    ? templateMetadata.annotations
    : isPlainObject(metadata.annotations)
      ? metadata.annotations
      : undefined;
  const cstPodSpec = cstNavigate(
    entry.cstRoot,
    kindInfo.podSpec,
    entry.document,
  );
  const podContext = isPlainObject(podSpec.securityContext)
    ? podSpec.securityContext
    : {};
  const volumes = Array.isArray(podSpec.volumes) ? podSpec.volumes : [];
  const volumeTypeByName = new Map();
  const volumeHostPathByName = new Map();
  for (const volume of volumes) {
    if (!isPlainObject(volume)) {
      continue;
    }
    const typeKey = Object.keys(volume).find((key) => key !== "name");
    if (typeKey && typeof volume.name === "string") {
      volumeTypeByName.set(volume.name, typeKey);
    }
    const hostPath = safePathValue(volume.hostPath?.path);
    if (hostPath && typeof volume.name === "string") {
      volumeHostPathByName.set(volume.name, hostPath);
    }
  }
  const sysctls = Array.isArray(podContext.sysctls)
    ? sortedUniqueValues(
        podContext.sysctls
          .map((sysctl) => sysctl?.name)
          .filter((name) => isSafeToken(name)),
      )
    : [];
  const workloadLine = cstKeyLine(
    entry.cstRoot,
    "kind",
    entry.document,
    lineOf,
  );
  const podClaims = Array.isArray(podSpec.resourceClaims)
    ? podSpec.resourceClaims.filter(isPlainObject)
    : [];
  const ordinalCounts = new Map();
  for (const [listField, containerKind] of CONTAINER_LIST_FIELDS) {
    const containers = Array.isArray(podSpec[listField])
      ? podSpec[listField]
      : [];
    if (!containers.length) {
      continue;
    }
    const cstSeq = cstChildValue(cstPodSpec, listField, entry.document);
    const cstItems = cstSeq && isSeq(cstSeq) ? cstSeq.items : [];
    containers.forEach((container, index) => {
      if (!isPlainObject(container)) {
        return;
      }
      const containerName =
        typeof container.name === "string" ? container.name.trim() : "";
      if (
        containerName.includes("{{") ||
        (typeof container.image === "string" && container.image.includes("{{"))
      ) {
        return;
      }
      const ordinalKey = `${containerKind}\0${containerName}`;
      const ordinal = ordinalCounts.get(ordinalKey) || 0;
      ordinalCounts.set(ordinalKey, ordinal + 1);
      const bomRefParts = [
        `urn:cdxgen:k8s:${bomRefSegment(doc.kind)}/${bomRefSegment(namespace)}/${bomRefSegment(workloadName)}`,
        `${containerKind}:${bomRefSegment(containerName)}`,
        String(ordinal),
      ];
      const bomRef = `${bomRefParts[0]}#${bomRefParts[1]}#${bomRefParts[2]}`;
      const properties = [];
      if (isSafeToken(doc.kind)) {
        pushWorkloadProperty(properties, "cdx:k8s:workload:kind", doc.kind);
      }
      if (isSafeToken(workloadName)) {
        pushWorkloadProperty(properties, "cdx:k8s:workload:name", workloadName);
      }
      if (isSafeToken(namespace)) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:workload:namespace",
          namespace,
        );
      }
      pushWorkloadProperty(properties, "cdx:k8s:workload:line", workloadLine);
      if (isSafeToken(containerName)) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:container:name",
          containerName,
        );
      }
      let containerLine = cstKeyLine(
        resolveCstNode(cstItems[index], entry.document),
        "name",
        entry.document,
        lineOf,
      );
      if (containerLine === undefined) {
        containerLine =
          cstNodeLine(cstItems[index], entry.document, lineOf) ??
          cstKeyLine(cstPodSpec, listField, entry.document, lineOf);
      }
      pushWorkloadProperty(properties, "cdx:k8s:container:line", containerLine);
      pushWorkloadProperty(
        properties,
        "cdx:k8s:container:containerKind",
        containerKind,
      );
      const imageRef =
        typeof container.image === "string" && container.image.trim()
          ? normalizeWorkloadImageRef(container.image)
          : undefined;
      if (imageRef && !/\s/.test(imageRef) && imageRef.length <= 512) {
        pushWorkloadProperty(properties, "cdx:k8s:imageRef", imageRef);
      }
      for (const field of ["hostNetwork", "hostPID", "hostIPC", "hostUsers"]) {
        const value = boolPropertyValue(podSpec[field]);
        if (value) {
          pushWorkloadProperty(properties, `cdx:k8s:workload:${field}`, value);
        }
      }
      if (isSafeToken(podSpec.runtimeClassName)) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:workload:runtimeClassName",
          podSpec.runtimeClassName,
        );
      }
      const automount = boolPropertyValue(podSpec.automountServiceAccountToken);
      if (automount) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:workload:automountServiceAccountToken",
          automount,
        );
      }
      const podRunAsUser = intPropertyValue(podContext.runAsUser);
      const podRunAsNonRoot = boolPropertyValue(podContext.runAsNonRoot);
      const podSeccomp = isSafeToken(podContext.seccompProfile?.type)
        ? podContext.seccompProfile.type
        : undefined;
      if (podRunAsUser) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:workload:runAsUser",
          podRunAsUser,
        );
      }
      if (podRunAsNonRoot) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:workload:runAsNonRoot",
          podRunAsNonRoot,
        );
      }
      if (podSeccomp) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:workload:seccompProfileType",
          podSeccomp,
        );
      }
      const containerContext = isPlainObject(container.securityContext)
        ? container.securityContext
        : {};
      const securityTemplated = securityContextHasTemplateMarker(
        container.securityContext,
      );
      if (!securityTemplated) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:container:privileged",
          boolPropertyValue(containerContext.privileged) || "false",
        );
      }
      const allowEscalation = boolPropertyValue(
        containerContext.allowPrivilegeEscalation,
      );
      if (allowEscalation) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:container:allowPrivilegeEscalation",
          allowEscalation,
        );
      }
      const runAsUser =
        intPropertyValue(containerContext.runAsUser) || podRunAsUser;
      if (runAsUser) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:container:runAsUser",
          runAsUser,
        );
      }
      const runAsNonRoot =
        boolPropertyValue(containerContext.runAsNonRoot) || podRunAsNonRoot;
      if (runAsNonRoot) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:container:runAsNonRoot",
          runAsNonRoot,
        );
      }
      if (!securityTemplated) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:container:readOnlyRootFilesystem",
          boolPropertyValue(containerContext.readOnlyRootFilesystem) || "false",
        );
      }
      const capsAdd = capabilityTokens(containerContext.capabilities?.add);
      if (capsAdd.length) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:container:capabilitiesAdd",
          capsAdd.join(","),
        );
      }
      const capsDrop = capabilityTokens(containerContext.capabilities?.drop);
      if (capsDrop.length) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:container:capabilitiesDrop",
          capsDrop.join(","),
        );
      }
      const seccomp =
        (isSafeToken(containerContext.seccompProfile?.type)
          ? containerContext.seccompProfile.type
          : undefined) || podSeccomp;
      if (seccomp && !securityTemplated) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:container:seccompProfileType",
          seccomp,
        );
      }
      const apparmor = apparmorFacts(
        containerName,
        containerContext,
        annotations,
      );
      if (apparmor.type) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:container:apparmorProfileType",
          apparmor.type,
        );
      }
      if (apparmor.name) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:container:apparmorProfileName",
          apparmor.name,
        );
      }
      if (isSafeToken(containerContext.procMount)) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:container:procMount",
          containerContext.procMount,
        );
      }
      const hostProcess = boolPropertyValue(
        containerContext.windowsOptions?.hostProcess ??
          podContext.windowsOptions?.hostProcess,
      );
      if (hostProcess) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:container:hostProcess",
          hostProcess,
        );
      }
      const selinux =
        (isPlainObject(containerContext.seLinuxOptions)
          ? containerContext.seLinuxOptions
          : undefined) ||
        (isPlainObject(podContext.seLinuxOptions)
          ? podContext.seLinuxOptions
          : undefined);
      if (selinux) {
        if (isSafeToken(selinux.type)) {
          pushWorkloadProperty(
            properties,
            "cdx:k8s:container:selinuxType",
            selinux.type,
          );
        }
        if (isSafeToken(selinux.user)) {
          pushWorkloadProperty(
            properties,
            "cdx:k8s:container:selinuxUser",
            selinux.user,
          );
        }
        if (isSafeToken(selinux.role)) {
          pushWorkloadProperty(
            properties,
            "cdx:k8s:container:selinuxRole",
            selinux.role,
          );
        }
      }
      // Pod volumes are available to every container but only reach the
      // ones that mount them, so each container carries the host paths
      // and types of its own mounts only.
      const mountedVolumeHostPaths = [];
      const mountedVolumeTypes = [];
      if (Array.isArray(container.volumeMounts)) {
        for (const mount of container.volumeMounts) {
          if (!isPlainObject(mount) || typeof mount.name !== "string") {
            continue;
          }
          const mountedHostPath = volumeHostPathByName.get(mount.name);
          if (mountedHostPath) {
            mountedVolumeHostPaths.push(mountedHostPath);
          }
          const mountedType = volumeTypeByName.get(mount.name);
          if (mountedType) {
            mountedVolumeTypes.push(mountedType);
          }
        }
      }
      if (sortedUniqueValues(mountedVolumeHostPaths).length) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:volumeHostPaths",
          sortedUniqueValues(mountedVolumeHostPaths).join(","),
        );
      }
      if (sortedUniqueValues(mountedVolumeTypes).length) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:volumeTypes",
          sortedUniqueValues(mountedVolumeTypes).join(","),
        );
      }
      if (sysctls.length) {
        pushWorkloadProperty(properties, "cdx:k8s:sysctls", sysctls.join(","));
      }
      const socketMounts = new Set();
      if (Array.isArray(container.volumeMounts)) {
        for (const mount of container.volumeMounts) {
          if (!isPlainObject(mount)) {
            continue;
          }
          const hostPath = volumeHostPathByName.get(mount.name);
          if (
            hostPath &&
            (HOST_SOCKET_PATHS.has(hostPath) ||
              isHostSocketParentPath(hostPath))
          ) {
            socketMounts.add(hostPath);
          }
          if (
            HOST_SOCKET_PATHS.has(mount.mountPath) &&
            volumeTypeByName.get(mount.name) === "hostPath"
          ) {
            socketMounts.add(mount.mountPath);
          }
        }
      }
      if (socketMounts.size) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:hostSocketMounts",
          sortedUniqueValues([...socketMounts]).join(","),
        );
      }
      const hostPortCount = Array.isArray(container.ports)
        ? container.ports.filter((port) => {
            const value = intPropertyValue(port?.hostPort);
            return value !== undefined && Number(value) !== 0;
          }).length
        : 0;
      if (hostPortCount > 0) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:container:hostPortCount",
          String(hostPortCount),
        );
      }
      const resources = isPlainObject(container.resources)
        ? container.resources
        : {};
      const limits = isPlainObject(resources.limits) ? resources.limits : {};
      const requests = isPlainObject(resources.requests)
        ? resources.requests
        : {};
      const limitKeys = sortedUniqueValues(
        Object.keys(limits).filter((key) => safePathValue(key)),
      );
      if (limitKeys.length) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:resourceLimits",
          limitKeys.join(","),
        );
      }
      const requestKeys = sortedUniqueValues(
        Object.keys(requests).filter((key) => safePathValue(key)),
      );
      if (requestKeys.length) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:resourceRequests",
          requestKeys.join(","),
        );
      }
      const gpuValues = new Map();
      for (const source of [requests, limits]) {
        for (const [key, rawValue] of Object.entries(source)) {
          const isGpu =
            key === "nvidia.com/gpu" ||
            key === "nvidia.com/gpu.shared" ||
            key.startsWith("nvidia.com/mig-") ||
            key === "amd.com/gpu";
          if (!isGpu) {
            continue;
          }
          const value =
            typeof rawValue === "number" || typeof rawValue === "string"
              ? String(rawValue)
              : "";
          if (/^[A-Za-z0-9._-]+$/.test(value)) {
            gpuValues.set(key, value);
          }
        }
      }
      if (gpuValues.size) {
        const pairs = [...gpuValues.entries()]
          .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
          .map(([key, value]) => `${key}=${value}`);
        pushWorkloadProperty(
          properties,
          "cdx:k8s:gpuResources",
          pairs.join(","),
        );
      }
      const claimPairs = [];
      const deviceClassNames = new Set();
      if (Array.isArray(resources.claims)) {
        for (const claim of resources.claims) {
          if (!isPlainObject(claim) || typeof claim.name !== "string") {
            continue;
          }
          const claimName = claim.name;
          if (!isSafeToken(claimName)) {
            continue;
          }
          const podClaim = podClaims.find((entry) => entry.name === claimName);
          const claimObjectName =
            (typeof podClaim?.resourceClaimName === "string" &&
              podClaim.resourceClaimName) ||
            (typeof podClaim?.resourceClaimTemplateName === "string" &&
              podClaim.resourceClaimTemplateName) ||
            claimName;
          const claimObject = bundle.resourceClaims.get(
            `${namespace}\0${claimObjectName}`,
          );
          const classes = claimObject?.deviceClassNames || [];
          if (classes.length) {
            for (const className of classes) {
              claimPairs.push(`${claimName}:${className}`);
              deviceClassNames.add(className);
            }
          } else {
            claimPairs.push(claimName);
          }
        }
      }
      if (claimPairs.length) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:resourceClaims",
          sortedUniqueValues(claimPairs).join(","),
        );
      }
      if (deviceClassNames.size) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:deviceClassNames",
          sortedUniqueValues([...deviceClassNames]).join(","),
        );
        const drivers = [...deviceClassNames]
          .filter((className) => bundle.deviceClasses.has(className))
          .map(
            (className) =>
              `${className}=${bundle.deviceClasses.get(className)}`,
          )
          .sort();
        if (drivers.length) {
          pushWorkloadProperty(
            properties,
            "cdx:k8s:deviceClassDrivers",
            drivers.join(","),
          );
        }
      }
      if (
        (gpuValues.size || claimPairs.length) &&
        bundle.gpuSharingTokens.size
      ) {
        pushWorkloadProperty(
          properties,
          "cdx:k8s:gpuSharing",
          sortedUniqueValues([...bundle.gpuSharingTokens]).join(","),
        );
      }
      properties.sort((a, b) =>
        a.name === b.name
          ? a.value < b.value
            ? -1
            : a.value > b.value
              ? 1
              : 0
          : a.name < b.name
            ? -1
            : 1,
      );
      out.push({
        bomRef,
        name: containerName || workloadName || imageRef || doc.kind,
        containerName,
        containerKind,
        imageRef,
        workloadKind: doc.kind,
        workloadName,
        namespace,
        properties,
      });
    });
  }
}

function composeSecurityOptTokens(value) {
  if (!Array.isArray(value)) {
    return [];
  }
  const tokens = [];
  for (const entry of value) {
    if (typeof entry !== "string" || entry.length > 256) {
      continue;
    }
    const trimmed = entry.trim();
    if (trimmed.startsWith("apparmor:")) {
      const profile = trimmed.slice("apparmor:".length);
      if (isSafeToken(profile)) {
        tokens.push(`apparmor:${profile}`);
      }
    } else if (trimmed.startsWith("seccomp:")) {
      const profile = trimmed.slice("seccomp:".length);
      if (profile === "unconfined" || profile === "default") {
        tokens.push(`seccomp:${profile}`);
      } else if (profile) {
        tokens.push("seccomp:custom");
      }
    } else if (trimmed === "label=disable") {
      tokens.push("label=disable");
    } else if (trimmed.startsWith("label=type:")) {
      const typeName = trimmed.slice("label=type:".length);
      if (isSafeToken(typeName)) {
        tokens.push(`labelType:${typeName}`);
      } else {
        tokens.push("label");
      }
    } else if (
      trimmed === "no-new-privileges" ||
      trimmed.startsWith("no-new-privileges:")
    ) {
      tokens.push("no-new-privileges");
    } else if (trimmed.startsWith("unmask=")) {
      tokens.push("unmask");
    } else if (trimmed.includes("=")) {
      const head = trimmed.split("=")[0];
      if (isSafeToken(head)) {
        tokens.push(head);
      }
    } else if (isSafeToken(trimmed)) {
      tokens.push(trimmed);
    }
  }
  return sortedUniqueValues(tokens);
}

function composeVolumeSources(value) {
  const sources = [];
  const socketMounts = new Set();
  if (!Array.isArray(value)) {
    return { sources, socketMounts };
  }
  for (const entry of value) {
    let source;
    let target;
    if (typeof entry === "string") {
      // A Windows drive prefix such as C:\ or C:/ belongs to the source, so
      // the split starts after it instead of at the drive colon.
      const drive = /^[A-Za-z]:[\\/]/.exec(entry);
      const prefix = drive ? drive[0] : "";
      const parts = entry.slice(prefix.length).split(":");
      if (parts.length >= 2) {
        source = prefix + parts[0];
        target = parts[1];
      } else if (prefix) {
        source = prefix + parts[0];
      }
    } else if (isPlainObject(entry)) {
      source = typeof entry.source === "string" ? entry.source : undefined;
      target = typeof entry.target === "string" ? entry.target : undefined;
    }
    const safeSource = safePathValue(source);
    if (safeSource) {
      sources.push(safeSource);
    }
    if (
      safeSource &&
      (HOST_SOCKET_PATHS.has(safeSource) || isHostSocketParentPath(safeSource))
    ) {
      socketMounts.add(safeSource);
    } else if (
      safeSource &&
      typeof target === "string" &&
      HOST_SOCKET_PATHS.has(target)
    ) {
      socketMounts.add(target);
    }
  }
  return { sources: sortedUniqueValues(sources), socketMounts };
}

function composeDeviceSources(value) {
  const sources = [];
  if (!Array.isArray(value)) {
    return sources;
  }
  for (const entry of value) {
    let source;
    if (typeof entry === "string") {
      source = entry.split(":")[0];
    } else if (isPlainObject(entry)) {
      source =
        (typeof entry.source === "string" && entry.source) ||
        (typeof entry.path === "string" && entry.path) ||
        undefined;
    }
    const safeSource = safePathValue(source);
    if (safeSource) {
      sources.push(safeSource);
    }
  }
  return sortedUniqueValues(sources);
}

function composeGpuDeviceTokens(service) {
  const tokens = new Set();
  const addDevice = (device) => {
    if (!isPlainObject(device)) {
      return;
    }
    let driver =
      typeof device.driver === "string" && isSafeDeviceToken(device.driver)
        ? device.driver
        : undefined;
    if (!driver && Array.isArray(device.capabilities)) {
      if (
        device.capabilities.some(
          (cap) => typeof cap === "string" && cap.toLowerCase() === "gpu",
        )
      ) {
        driver = "gpu";
      }
    }
    if (!driver) {
      return;
    }
    let count = "1";
    if (typeof device.count === "number" || typeof device.count === "string") {
      const text = String(device.count);
      if (/^[A-Za-z0-9._-]+$/.test(text)) {
        count = text;
      }
    }
    tokens.add(`${driver}=${count}`);
  };
  const deployDevices =
    service?.deploy?.resources?.devices ||
    service?.deploy?.resources?.reservations?.devices;
  if (Array.isArray(deployDevices)) {
    deployDevices.forEach(addDevice);
  }
  const legacy = service?.gpus;
  const legacyList = Array.isArray(legacy) ? legacy : legacy ? [legacy] : [];
  for (const entry of legacyList) {
    if (typeof entry === "string" || typeof entry === "number") {
      const text = String(entry);
      if (text === "all") {
        tokens.add("gpu=all");
      } else if (/^\d+$/.test(text)) {
        tokens.add(`gpu=${text}`);
      }
    } else {
      addDevice(entry);
    }
  }
  return sortedUniqueValues([...tokens]);
}

/**
 * Extracts workload and Compose service facts from container spec text.
 *
 * The returned descriptors carry the frozen bom-ref, the image reference as
 * written in the manifest, and sorted cdx properties. Environment values,
 * command arguments, Secret and ConfigMap data, and free text annotations
 * are never copied. The AppArmor annotation contributes only the profile
 * type and, for a localhost profile, the profile name.
 *
 * @param {string} dcData Raw YAML string contents of the container spec file
 * @returns {{workloads: Object[], composeServices: Object[]}} Workload container and Compose service descriptors
 */
export function parseContainerWorkloads(dcData) {
  const workloads = [];
  const composeServices = [];
  if (
    typeof dcData !== "string" ||
    !dcData.trim() ||
    dcData.length > MAX_CONTAINER_SPEC_BYTES
  ) {
    return { workloads, composeServices };
  }
  let documents;
  try {
    documents = parseAllDocuments(dcData);
  } catch {
    return { workloads, composeServices };
  }
  if (!Array.isArray(documents)) {
    return { workloads, composeServices };
  }
  const lineOf = makeLineLocator(dcData);
  const flattened = [];
  for (const doc of documents) {
    if (doc.errors?.length) {
      continue;
    }
    let jsValue;
    try {
      jsValue = resolveYamlMergeKeys(doc.toJS());
    } catch {
      continue;
    }
    if (jsValue === undefined || jsValue === null) {
      continue;
    }
    flattenWorkloadDocuments(jsValue, doc.contents, doc, flattened);
  }
  const bundle = collectBundleFacts(flattened);
  // Compose service ordinals count every document in this parse, so the
  // same service name in a later document does not reuse the first
  // document's bom-ref. A service name seen once still gets #0.
  const composeOrdinals = new Map();
  for (const entry of flattened) {
    if (!isPlainObject(entry.js)) {
      continue;
    }
    if (WORKLOAD_KIND_PATHS[entry.js.kind]) {
      extractWorkloadContainers(entry, bundle, lineOf, workloads);
    }
    if (isPlainObject(entry.js.services)) {
      const cstServices = cstChildValue(
        entry.cstRoot,
        "services",
        entry.document,
      );
      for (const [serviceName, serviceValue] of Object.entries(
        entry.js.services,
      )) {
        const service = isPlainObject(serviceValue) ? serviceValue : {};
        const properties = [];
        if (isSafeToken(serviceName)) {
          pushWorkloadProperty(
            properties,
            "cdx:compose:service:name",
            serviceName,
          );
        }
        pushWorkloadProperty(
          properties,
          "cdx:compose:service:line",
          cstKeyLine(cstServices, serviceName, entry.document, lineOf),
        );
        const imageRef =
          typeof service.image === "string" && service.image.trim()
            ? normalizeWorkloadImageRef(service.image)
            : undefined;
        if (
          imageRef &&
          !/\s/.test(imageRef) &&
          !imageRef.includes("{{") &&
          imageRef.length <= 512
        ) {
          pushWorkloadProperty(
            properties,
            "cdx:compose:service:imageRef",
            imageRef,
          );
        }
        const privileged = boolPropertyValue(service.privileged);
        if (privileged) {
          pushWorkloadProperty(
            properties,
            "cdx:compose:service:privileged",
            privileged,
          );
        }
        const capAdd = capabilityTokens(service.cap_add);
        if (capAdd.length) {
          pushWorkloadProperty(
            properties,
            "cdx:compose:service:capAdd",
            capAdd.join(","),
          );
        }
        const capDrop = capabilityTokens(service.cap_drop);
        if (capDrop.length) {
          pushWorkloadProperty(
            properties,
            "cdx:compose:service:capDrop",
            capDrop.join(","),
          );
        }
        if (service.pid === "host") {
          pushWorkloadProperty(properties, "cdx:compose:service:pid", "host");
        }
        if (service.ipc === "host") {
          pushWorkloadProperty(properties, "cdx:compose:service:ipc", "host");
        }
        if (service.network_mode === "host") {
          pushWorkloadProperty(
            properties,
            "cdx:compose:service:networkMode",
            "host",
          );
        }
        const securityOpt = composeSecurityOptTokens(service.security_opt);
        if (securityOpt.length) {
          pushWorkloadProperty(
            properties,
            "cdx:compose:service:securityOpt",
            securityOpt.join(","),
          );
        }
        const devices = composeDeviceSources(service.devices);
        if (devices.length) {
          pushWorkloadProperty(
            properties,
            "cdx:compose:service:devices",
            devices.join(","),
          );
        }
        const volumes = composeVolumeSources(service.volumes);
        if (volumes.sources.length) {
          pushWorkloadProperty(
            properties,
            "cdx:compose:service:volumeSources",
            volumes.sources.join(","),
          );
        }
        if (volumes.socketMounts.size) {
          pushWorkloadProperty(
            properties,
            "cdx:compose:service:hostSocketMounts",
            sortedUniqueValues([...volumes.socketMounts]).join(","),
          );
        }
        const readOnly = boolPropertyValue(service.read_only);
        if (readOnly) {
          pushWorkloadProperty(
            properties,
            "cdx:compose:service:readOnly",
            readOnly,
          );
        }
        if (
          (typeof service.user === "string" ||
            typeof service.user === "number") &&
          /^[A-Za-z0-9_.\-]+(:[A-Za-z0-9_.\-]+)?$/.test(String(service.user))
        ) {
          pushWorkloadProperty(
            properties,
            "cdx:compose:service:user",
            String(service.user),
          );
        }
        const gpuDevices = composeGpuDeviceTokens(service);
        if (gpuDevices.length) {
          pushWorkloadProperty(
            properties,
            "cdx:compose:service:gpuDevices",
            gpuDevices.join(","),
          );
        }
        properties.sort((a, b) =>
          a.name === b.name
            ? a.value < b.value
              ? -1
              : a.value > b.value
                ? 1
                : 0
            : a.name < b.name
              ? -1
              : 1,
        );
        const serviceKey = bomRefSegment(serviceName);
        const serviceOrdinal = composeOrdinals.get(serviceKey) || 0;
        composeOrdinals.set(serviceKey, serviceOrdinal + 1);
        composeServices.push({
          bomRef: `urn:cdxgen:compose:${serviceKey}#${serviceOrdinal}`,
          name: serviceName,
          serviceName,
          imageRef:
            imageRef &&
            !/\s/.test(imageRef) &&
            !imageRef.includes("{{") &&
            imageRef.length <= 512
              ? imageRef
              : undefined,
          properties,
        });
      }
    }
  }
  return { workloads, composeServices };
}

/**
 * Parses container specification data such as Docker Compose files, Kubernetes
 * manifests, Tekton tasks, Skaffold configs, or Kustomize overlays (YAML, possibly
 * multi-document) and returns a list of image, service, and OCI spec entries.
 * Workload kinds use the structured walker. Other kinds keep the recursive
 * image lookup, so Tekton, Skaffold, and Kustomize inputs are unchanged.
 *
 * @param {string} dcData Raw YAML string contents of the container spec file
 * @returns {Object[]} Array of objects with image, service, or ociSpec properties
 */
export function parseContainerSpecData(dcData) {
  const pkgList = [];
  const imgList = [];
  if (
    typeof dcData !== "string" ||
    !dcData.trim() ||
    dcData.length > MAX_CONTAINER_SPEC_BYTES
  ) {
    return pkgList;
  }
  let documents;
  try {
    documents = parseAllDocuments(dcData);
  } catch {
    return pkgList;
  }
  if (!Array.isArray(documents)) {
    return pkgList;
  }
  for (const doc of documents) {
    if (doc.errors?.length) {
      continue;
    }
    let yamlObj;
    try {
      yamlObj = resolveYamlMergeKeys(doc.toJS());
    } catch {
      continue;
    }
    if (!yamlObj || typeof yamlObj !== "object") {
      continue;
    }
    const flattened = [];
    flattenWorkloadDocuments(yamlObj, doc.contents, doc, flattened);
    for (const entry of flattened) {
      yamlObj = entry.js;
      if (!yamlObj || typeof yamlObj !== "object") {
        continue;
      }
      if (isPlainObject(yamlObj.services)) {
        for (const serv of Object.keys(yamlObj.services)) {
          pkgList.push({
            service: serv,
          });
          const aservice = yamlObj.services[serv] || {};
          // Track locally built images
          if (aservice.build) {
            if (
              Object.keys(aservice.build).length &&
              aservice.build.dockerfile
            ) {
              pkgList.push({
                ociSpec: aservice.build.dockerfile,
              });
            } else {
              if (aservice.build === "." || aservice.build === "./") {
                pkgList.push({
                  ociSpec: "Dockerfile",
                });
              } else {
                pkgList.push({
                  ociSpec: aservice.build,
                });
              }
            }
          } else if (
            typeof aservice.image === "string" &&
            aservice.image &&
            !imgList.includes(normalizeWorkloadImageRef(aservice.image))
          ) {
            const imgFullName = normalizeWorkloadImageRef(aservice.image);
            pkgList.push({
              image: imgFullName,
            });
            imgList.push(imgFullName);
          }
        }
      }
      let handledByWalker = false;
      const kindInfo = WORKLOAD_KIND_PATHS[yamlObj.kind];
      if (kindInfo) {
        const podSpec = jsNavigate(yamlObj, kindInfo.podSpec);
        if (isPlainObject(podSpec)) {
          handledByWalker = true;
          for (const [listField] of CONTAINER_LIST_FIELDS) {
            const containers = Array.isArray(podSpec[listField])
              ? podSpec[listField]
              : [];
            for (const container of containers) {
              if (
                !isPlainObject(container) ||
                typeof container.image !== "string" ||
                !container.image.trim()
              ) {
                continue;
              }
              const imgFullName = normalizeWorkloadImageRef(container.image);
              if (!imgList.includes(imgFullName)) {
                pkgList.push({ image: imgFullName });
                pkgList.push({
                  service:
                    typeof container.name === "string" && container.name
                      ? container.name
                      : imgFullName,
                });
                imgList.push(imgFullName);
              }
            }
          }
        }
      }
      if (!handledByWalker) {
        // Tekton tasks and kustomize have spec. Skaffold has build
        const recurseBlock = yamlObj.spec || yamlObj.build || yamlObj.images;
        if (recurseBlock) {
          recurseImageNameLookup(recurseBlock, pkgList, imgList);
        }
      }
    }
  }
  return pkgList;
}

/**
 * Identifies the data flow direction of a Privado processing object based on its
 * sinkId value: "write" sinks map to "inbound", "read" sinks to "outbound", and
 * HTTP/gRPC sinks to "bi-directional".
 *
 * @param {Object} processingObj Privado processing object, expected to have a sinkId property
 * @returns {string} Flow direction string: "inbound", "outbound", "bi-directional", or "unknown"
 */
export function identifyFlow(processingObj) {
  let flow = "unknown";
  if (processingObj.sinkId) {
    const sinkId = processingObj.sinkId.toLowerCase();
    if (sinkId.endsWith("write")) {
      flow = "inbound";
    } else if (sinkId.endsWith("read")) {
      flow = "outbound";
    } else if (sinkId.includes("http") || sinkId.includes("grpc")) {
      flow = "bi-directional";
    }
  }
  return flow;
}

function convertProcessing(processing_list) {
  const data_list = [];
  for (const p of processing_list) {
    data_list.push({
      classification: p.sourceId || p.sinkId,
      flow: identifyFlow(p),
    });
  }
  return data_list;
}

/**
 * Parses a Privado data flow JSON file and returns a list of service objects
 * enriched with data classifications, endpoints, trust-boundary flag, violations,
 * and git metadata properties extracted from the scan result.
 *
 * @param {string} f Path to the Privado scan result JSON file
 * @returns {Object[]} List of service component objects suitable for a SaaSBOM
 */
export function parsePrivadoFile(f) {
  const pData = readFileSync(f, { encoding: "utf-8" });
  const servlist = [];
  if (!pData) {
    return servlist;
  }
  const jsonData = JSON.parse(pData);
  const aservice = {
    "x-trust-boundary": false,
    properties: [],
    data: [],
    endpoints: [],
  };
  if (jsonData.repoName) {
    aservice.name = jsonData.repoName;
    aservice.properties = [
      {
        name: "internal:SrcFile",
        value: f,
      },
    ];
    // Capture git metadata info
    if (jsonData.gitMetadata) {
      aservice.version = jsonData.gitMetadata.commitId || "";
      aservice.properties.push({
        name: "internal:privadoCoreVersion",
        value: jsonData.privadoCoreVersion || "",
      });
      aservice.properties.push({
        name: "internal:privadoCLIVersion",
        value: jsonData.privadoCLIVersion || "",
      });
      aservice.properties.push({
        name: "internal:localScanPath",
        value: jsonData.localScanPath || "",
      });
    }
    // Capture processing
    if (jsonData.processing?.length) {
      aservice.data = aservice.data.concat(
        convertProcessing(jsonData.processing),
      );
    }
    // Capture sink processing
    if (jsonData.sinkProcessing?.length) {
      aservice.data = aservice.data.concat(
        convertProcessing(jsonData.sinkProcessing),
      );
    }
    // Find endpoints
    if (jsonData.collections) {
      const endpoints = [];
      for (const c of jsonData.collections) {
        for (const occ of c.collections) {
          for (const e of occ.occurrences) {
            if (e.endPoint) {
              endpoints.push(e.endPoint);
            }
          }
        }
      }
      aservice.endpoints = endpoints;
    }
    // Capture violations
    if (jsonData.violations) {
      for (const v of jsonData.violations) {
        aservice.properties.push({
          name: "internal:privado_violations",
          value: v.policyId,
        });
      }
    }
    // If there are third party libraries detected, then there are cross boundary calls happening
    if (jsonData.dataFlow?.third_parties?.length) {
      aservice["x-trust-boundary"] = true;
    }
    servlist.push(aservice);
  }
  return servlist;
}

/**
 * Parses an OpenAPI specification (JSON or YAML string) and returns a list
 * containing a single service object with name, version, endpoints, and
 * authentication flag derived from the spec's info, servers, paths, and
 * securitySchemes sections.
 *
 * @param {string} oaData Raw JSON or YAML string contents of an OpenAPI specification
 * @returns {Object[]} List containing a single service component object
 */
export function parseOpenapiSpecData(oaData) {
  const servlist = [];
  if (!oaData) {
    return servlist;
  }
  try {
    if (oaData.startsWith("openapi:")) {
      oaData = _load(oaData);
    } else {
      oaData = JSON.parse(oaData);
    }
  } catch (_e) {
    return servlist;
  }

  const name = oaData.info?.title
    ? oaData.info.title.replace(/ /g, "-")
    : "default-name";
  const version = oaData.info?.version ? oaData.info.version : "latest";
  const aservice = {
    "bom-ref": `urn:service:${name}:${version}`,
    name,
    description: oaData.description || "",
    version,
  };
  let serverName = [];
  const serverUrl = oaData.servers?.[0]?.url;
  if (
    serverUrl &&
    (typeof serverUrl !== "string" ||
      serverUrl.length > MAX_OPENAPI_SERVER_URL_LENGTH)
  ) {
    thoughtLog(
      `Ignoring the OpenAPI server URL: it is not a string of at most ${MAX_OPENAPI_SERVER_URL_LENGTH} characters.`,
    );
  }
  // Without a usable server URL the endpoints are the bare paths
  if (
    serverUrl &&
    typeof serverUrl === "string" &&
    serverUrl.length <= MAX_OPENAPI_SERVER_URL_LENGTH
  ) {
    serverName = serverUrl;
    if (!serverName.startsWith("http") || !serverName.includes("//")) {
      serverName = `http://${serverName}`;
    }
  }
  if (oaData.paths) {
    const endpoints = [];
    for (const route of Object.keys(oaData.paths)) {
      let sep = "";
      if (!route.startsWith("/")) {
        sep = "/";
      }
      endpoints.push(`${serverName}${sep}${route}`);
    }
    aservice.endpoints = endpoints;
  }
  let authenticated = false;
  if (oaData.components?.securitySchemes) {
    authenticated = true;
  }
  aservice.authenticated = authenticated;
  servlist.push(aservice);
  return servlist;
}

/**
 * Parses Haskell Cabal freeze file content and extracts package name and version
 * pairs from constraint lines (lines containing " ==").
 *
 * @param {string} cabalData Raw string contents of a Cabal freeze file
 * @returns {Object[]} List of package objects with name and version fields
 */
export function parseCabalData(cabalData) {
  const pkgList = [];
  if (!cabalData) {
    return pkgList;
  }
  cabalData.split("\n").forEach((l) => {
    if (!l.includes(" ==")) {
      return;
    }
    l = l.replaceAll("\r", "");
    if (l.includes(" ==")) {
      const tmpA = l.split(" ==");
      // Continuation lines of the "constraints:" field are indented. A Cabal
      // package name never contains a dot, so a dot left after the "any."
      // qualifier belongs to another qualifier form (setup., pkg-1.2:).
      let name = tmpA[0].trim();
      if (name.startsWith("constraints:")) {
        name = name.slice("constraints:".length).trim();
      }
      if (name.startsWith("any.")) {
        name = name.slice("any.".length).trim();
      }
      if (name.includes(".")) {
        return;
      }
      const version = tmpA[1].replace(",", "").trim();
      if (name && version) {
        pkgList.push({
          name,
          version,
        });
      }
    }
  });
  return pkgList;
}

/**
 * Parses an Elixir mix.lock file and lists the Hex packages and the git
 * checkouts it locks.
 *
 * @param {string} mixData Raw string contents of a mix.lock file
 * @returns {Object[]} List of package objects with name and version fields,
 *   the checksum of a Hex package and the purl of a git checkout
 */
export function parseMixLockData(mixData) {
  return mixLockComponents(mixData);
}

/**
 * Parses a GitHub Actions workflow YAML file and returns its action components
 * together with the dependency edges the workflow parser recorded, which for a
 * workflow joined to an actions lockfile are the edges from each direct action
 * to the transitive actions its composites call. Components pass the same
 * filter as `parseGitHubWorkflowData`.
 *
 * @param {string} f Path to the GitHub Actions workflow YAML file
 * @param {string} [rootDir] Scanned project root. The workflow path is
 * recorded relative to it.
 * @returns {{ components: Object[], dependencies: Object[] }} Action components
 * with purl, properties and evidence, plus the workflow's dependency edges
 */
export function parseGitHubWorkflowDataWithEdges(f, rootDir) {
  let components;
  let dependencies;
  try {
    ({ components, dependencies } = parseWorkflowFile(f, undefined, rootDir));
  } catch (err) {
    // One workflow cdxgen cannot analyse must not end the scan of the others.
    console.warn(`Unable to analyse the GitHub workflow ${f}:`, err.message);
    recordCiParseFailure("github-actions", f, err);
    return { components: [], dependencies: [] };
  }
  return {
    components: components.filter(
      (component) =>
        component.scope === "required" ||
        component.properties?.some(
          (property) =>
            property?.name === "cdx:github:step:usesCargo" &&
            property?.value === "true",
        ),
    ),
    dependencies,
  };
}

/**
 * Parses a GitHub Actions workflow YAML file and returns a list of action
 * components for each step that uses an external action (steps with a "uses"
 * field). Each component captures the action name, group, version/commit SHA,
 * version pinning type, job context (runner, permissions, environment), and
 * workflow-level metadata (triggers, concurrency, write permissions).
 *
 * @param {string} f Path to the GitHub Actions workflow YAML file
 * @param {string} [rootDir] Scanned project root. The workflow path is
 * recorded relative to it.
 * @returns {Object[]} List of action component objects with purl, properties, and evidence
 */
export function parseGitHubWorkflowData(f, rootDir) {
  return parseGitHubWorkflowDataWithEdges(f, rootDir).components;
}

/**
 * Parse Google Cloud Build YAML data and extract container image steps as packages.
 *
 * @param {string} cbwData Raw YAML string of a Cloud Build configuration file
 * @returns {Object[]} Array of package objects parsed from the build steps
 */
export function parseCloudBuildData(cbwData) {
  const pkgList = [];
  const keys_cache = {};
  if (!cbwData) {
    return pkgList;
  }
  let yamlObj;
  try {
    yamlObj = _load(cbwData);
  } catch (err) {
    console.warn(
      `Skipping the Cloud Build file: the YAML document is not usable (${err.message}).`,
    );
    return pkgList;
  }
  if (!yamlObj) {
    return pkgList;
  }
  if (yamlObj.steps) {
    for (const step of yamlObj.steps) {
      if (step.name) {
        const tmpA = step.name.split(":");
        if (tmpA.length === 2) {
          let group = dirname(tmpA[0]);
          const name = basename(tmpA[0]);
          if (group === ".") {
            group = "";
          }
          const version = tmpA[1];
          const key = `${group}-${name}-${version}`;
          if (!keys_cache[key] && name && version) {
            keys_cache[key] = key;
            pkgList.push({
              group,
              name,
              version,
            });
          }
        }
      }
    }
  }
  return pkgList;
}

/**
 * The scope of the package references a Conan requirement section holds. Every
 * other section, such as `[generators]` or `[options]`, holds none.
 *
 * @type {Object<string, string>}
 */
const CONAN_REQUIREMENT_SCOPES = {
  requires: "required",
  tool_requires: "optional",
  test_requires: "optional",
  build_requires: "optional",
};

/**
 * Whether a node of a Conan 1 lock graph is reached only through
 * `build_requires` edges from its root, so its packages are tool
 * dependencies of the build rather than part of the product.
 *
 * @param {Object} nodes The `graph_lock.nodes` map of node key to node
 * @returns {{ required: Set<string>, reachable: Set<string> }} The node keys
 *   the root reaches through `requires` edges alone, and through every edge
 */
function conanGraphLockReach(nodes) {
  const required = new Set();
  const reachable = new Set();
  if (!nodes["0"]) {
    return { required, reachable };
  }
  const requiresOf = (node) =>
    Array.isArray(node.requires) ? node.requires : [];
  const buildRequiresOf = (node) =>
    Array.isArray(node.build_requires) ? node.build_requires : [];
  const walk = (edgesOf, seen) => {
    const stack = ["0"];
    seen.add("0");
    while (stack.length) {
      const node = nodes[stack.pop()];
      for (const key of edgesOf(node)) {
        if (!nodes[key] || seen.has(key)) {
          continue;
        }
        seen.add(key);
        stack.push(key);
      }
    }
  };
  walk(requiresOf, required);
  walk((node) => [...requiresOf(node), ...buildRequiresOf(node)], reachable);
  return { required, reachable };
}

/**
 * Parse Conan lock file data (conan.lock) and return the package list, dependency map,
 * and parent component dependencies.
 *
 * Supports both the legacy `graph_lock.nodes` format (Conan 1.x) and the newer
 * `requires` format (Conan 2.x). A Conan 2.x lock lists its build, Python and
 * configuration requirements beside the host requirements, and a Conan 1.x
 * lock marks a node the graph reaches only through `build_requires` edges as
 * optional, since only the host requirements ship.
 *
 * @param {string} conanLockData Raw JSON string of the Conan lock file
 * @param {string} [conanLockFile] File the contents were read from
 * @returns {{ pkgList: Object[], dependencies: Object, parentComponentDependencies: string[] }}
 */
export function parseConanLockData(conanLockData, conanLockFile) {
  const pkgList = [];
  const dependencies = {};
  const parentComponentDependencies = [];

  if (!conanLockData) {
    return { pkgList, dependencies, parentComponentDependencies };
  }

  let lockFile;
  try {
    lockFile = JSON.parse(conanLockData);
  } catch (err) {
    reportUnparseableFile(conanLockFile, "cpp", err);
  }
  if (
    !lockFile ||
    (!lockFile.graph_lock?.nodes &&
      !lockFile.requires &&
      !lockFile.build_requires &&
      !lockFile.python_requires &&
      !lockFile.config_requires)
  ) {
    return { pkgList, dependencies, parentComponentDependencies };
  }

  if (lockFile.graph_lock?.nodes) {
    const depends = Object.fromEntries(
      readableEntries(lockFile.graph_lock.nodes, conanLockFile, "cpp"),
    );
    const nodeKeyToBomRefMap = {};
    const { required, reachable } = conanGraphLockReach(depends);

    for (const nk of Object.keys(depends)) {
      if (!depends[nk].ref) continue;

      const [purl, name, version] = mapConanPkgRefToPurlStringAndNameAndVersion(
        depends[nk].ref,
      );
      if (purl === null) continue;

      const bomRef = decodeURIComponent(purl);
      pkgList.push({
        name,
        version,
        purl,
        "bom-ref": bomRef,
        ...(reachable.has(nk) && !required.has(nk)
          ? { scope: "optional" }
          : {}),
      });

      nodeKeyToBomRefMap[nk] = bomRef;
    }

    for (const nk of Object.keys(depends)) {
      let requirementNodeKeys = [];
      if (Array.isArray(depends[nk].requires))
        requirementNodeKeys = requirementNodeKeys.concat(depends[nk].requires);
      if (Array.isArray(depends[nk].build_requires))
        requirementNodeKeys = requirementNodeKeys.concat(
          depends[nk].build_requires,
        );

      for (const dependencyNodeKey of requirementNodeKeys) {
        const dependencyBomRef = nodeKeyToBomRefMap[dependencyNodeKey];
        if (!dependencyBomRef) continue;

        const dependentBomRef = nodeKeyToBomRefMap[nk];
        if (dependentBomRef) {
          if (!(dependentBomRef in dependencies))
            dependencies[dependentBomRef] = [];
          if (!dependencies[dependentBomRef].includes(dependencyBomRef))
            dependencies[dependentBomRef].push(dependencyBomRef);
        } else if (nk === "0") {
          // parent component for which the conan.lock was generated
          if (!parentComponentDependencies.includes(dependencyBomRef))
            parentComponentDependencies.push(dependencyBomRef);
        }
      }
    }
  } else {
    const readLockSection = (refs, scope) => {
      if (!Array.isArray(refs)) {
        return;
      }
      for (const ref of refs) {
        if (typeof ref !== "string") {
          reportUnparseableFile(
            conanLockFile,
            "cpp",
            "Some package references of the lock file are not text, so those packages are missing from the BOM.",
          );
          continue;
        }
        // Conan appends the time the recipe was fetched as %<timestamp>.
        const pinnedRef = ref.split("%").shift();
        const [purl, name, version] =
          mapConanPkgRefToPurlStringAndNameAndVersion(pinnedRef);
        if (purl !== null) {
          pkgList.push({
            name,
            version,
            purl,
            "bom-ref": decodeURIComponent(purl),
            scope,
          });
        }
      }
    };
    readLockSection(lockFile.requires, "required");
    readLockSection(lockFile.build_requires, "optional");
    readLockSection(lockFile.python_requires, "optional");
    readLockSection(lockFile.config_requires, "optional");
  }
  return { pkgList, dependencies, parentComponentDependencies };
}

/**
 * Parse a Conan conanfile.txt and extract required and optional packages.
 *
 * Package references are read only inside a requirement section:
 * `[requires]` scopes its references required, and `[tool_requires]`,
 * `[test_requires]` and `[build_requires]` scope theirs optional, since tool
 * and test requirements do not ship with the product. Any other section
 * header, matched as the whole line, ends the requirement section. A `#` that
 * follows whitespace begins a comment, while one attached to the reference
 * names its recipe revision. A reference whose version is a range
 * expression, such as `fmt/[>=10 <11]`, constrains rather than pins, so its
 * component carries no version and keeps the range in the
 * `cdx:conan:declaredVersionRange` property.
 *
 * @param {string} conanData Raw text contents of a conanfile.txt
 * @returns {Object[]} Array of package objects with purl, name, version, and scope
 */
export function parseConanData(conanData) {
  const pkgList = [];
  if (!conanData) {
    return pkgList;
  }
  let scope;
  let inRequirementSection = false;
  conanData.split("\n").forEach((l) => {
    const line = l.replaceAll("\r", "").trim();
    const header = /^\[([^\]]+)\]$/.exec(line);
    if (header) {
      scope = CONAN_REQUIREMENT_SCOPES[header[1]];
      inRequirementSection = scope !== undefined;
      return;
    }
    if (!inRequirementSection) {
      return;
    }
    const reference = line.replace(/\s#.*$/, "");
    // The line must start with sequence non-whitespace characters, followed by a slash,
    // followed by at least one more non-whitespace character.
    // Provides a heuristic for locating Conan package references inside conanfile.txt files.
    if (!reference.match(/^[^\s\/]+\/\S+/)) {
      return;
    }
    const [purl, name, version] =
      mapConanPkgRefToPurlStringAndNameAndVersion(reference);
    if (purl === null) {
      return;
    }
    const versionRange = /^\[.*\]$/.exec(version || "")?.[0];
    pkgList.push({
      name,
      ...(version && !versionRange ? { version } : {}),
      purl,
      "bom-ref": decodeURIComponent(purl),
      scope,
      ...(versionRange
        ? {
            properties: [
              {
                name: "cdx:conan:declaredVersionRange",
                value: versionRange,
              },
            ],
          }
        : {}),
    });
  });
  return pkgList;
}

/**
 * Construct a generic package component object for collider-managed packages.
 *
 * @param {string} name Package name
 * @param {Object} pkgData Locked package entry from collider.lock
 * @param {string} lockFile Source lock file path
 * @param {string} dependencyKind Whether the package is direct or transitive
 * @returns {Object|undefined} Package component
 */
function buildColliderComponent(name, pkgData, lockFile, dependencyKind) {
  if (!name) {
    return undefined;
  }
  pkgData = pkgData || {};
  dependencyKind = dependencyKind || "transitive";
  const version = pkgData?.version || "";
  const purl = build({
    type: "generic",
    namespace: "" || null,
    name: name,
    version: version || undefined || null,
  });
  const properties = [
    {
      name: "cdx:collider:dependencyKind",
      value: dependencyKind,
    },
  ];
  if (lockFile) {
    properties.unshift({
      name: "internal:SrcFile",
      value: lockFile,
    });
  }
  const wrapHash =
    typeof pkgData?.wrap_hash === "string" ? pkgData.wrap_hash.trim() : "";
  const wrapHashMatch = wrapHash.match(/^sha256:([0-9A-Fa-f]{64})$/);
  if (wrapHash) {
    properties.push({
      name: "cdx:collider:wrapHash",
      value: wrapHash,
    });
  }
  properties.push({
    name: "cdx:collider:hasWrapHash",
    value: wrapHashMatch ? "true" : "false",
  });
  if (wrapHash && !wrapHashMatch) {
    properties.push({
      name: "cdx:collider:wrapHashInvalid",
      value: "true",
    });
  }
  let originReference;
  if (typeof pkgData?.origin === "string" && pkgData.origin.trim()) {
    try {
      const originUrl = new URL(pkgData.origin.trim());
      const originHadSensitiveParts = Boolean(
        originUrl.username ||
          originUrl.password ||
          originUrl.search ||
          originUrl.hash,
      );
      originUrl.username = "";
      originUrl.password = "";
      originUrl.search = "";
      originUrl.hash = "";
      originReference = originUrl.toString();
      properties.push({
        name: "cdx:collider:origin",
        value: originReference,
      });
      properties.push({
        name: "cdx:collider:originScheme",
        value: originUrl.protocol.replace(":", ""),
      });
      if (originUrl.host) {
        properties.push({
          name: "cdx:collider:originHost",
          value: originUrl.host,
        });
      }
      if (originHadSensitiveParts) {
        properties.push({
          name: "cdx:collider:originSanitized",
          value: "true",
        });
      }
    } catch {
      thoughtLog("Ignoring invalid Collider origin URL");
    }
  }
  const component = {
    name,
    version,
    purl,
    "bom-ref": decodeURIComponent(purl),
    properties,
  };
  if (dependencyKind === "direct") {
    component.scope = "required";
  }
  if (wrapHashMatch) {
    component.hashes = [
      {
        alg: "SHA-256",
        content: wrapHashMatch[1].toLowerCase(),
      },
    ];
  }
  if (originReference) {
    component.externalReferences = [
      {
        type: "distribution",
        url: originReference,
      },
    ];
  }
  return component;
}

/**
 * Parse Collider lock file data (collider.lock) and return the package list and
 * parent component dependencies.
 *
 * @param {string} colliderLockData Raw JSON string of the Collider lock file
 * @param {string} lockFile Source lock file path
 * @returns {{ pkgList: Object[], dependencies: Object, parentComponentDependencies: string[] }}
 */
export function parseColliderLockData(colliderLockData, lockFile) {
  const pkgList = [];
  const dependencies = {};
  const parentComponentDependencies = [];
  if (!colliderLockData) {
    return { pkgList, dependencies, parentComponentDependencies };
  }
  let parsedLockFile;
  try {
    parsedLockFile = JSON.parse(colliderLockData);
  } catch {
    return { pkgList, dependencies, parentComponentDependencies };
  }
  const addedBomRefs = new Set();
  const directDependencies = parsedLockFile.dependencies || {};
  const packages = parsedLockFile.packages || {};
  for (const [name, pkgData] of Object.entries(directDependencies)) {
    const component = buildColliderComponent(name, pkgData, lockFile, "direct");
    if (!component) {
      continue;
    }
    if (!addedBomRefs.has(component["bom-ref"])) {
      pkgList.push(component);
      addedBomRefs.add(component["bom-ref"]);
    }
    if (!parentComponentDependencies.includes(component["bom-ref"])) {
      parentComponentDependencies.push(component["bom-ref"]);
    }
    if (!(component["bom-ref"] in dependencies)) {
      dependencies[component["bom-ref"]] = [];
    }
  }
  for (const [name, pkgData] of Object.entries(packages)) {
    const component = buildColliderComponent(
      name,
      pkgData,
      lockFile,
      "transitive",
    );
    if (!component || addedBomRefs.has(component["bom-ref"])) {
      continue;
    }
    pkgList.push(component);
    addedBomRefs.add(component["bom-ref"]);
    if (!(component["bom-ref"] in dependencies)) {
      dependencies[component["bom-ref"]] = [];
    }
  }
  return { pkgList, dependencies, parentComponentDependencies };
}

// Limits for reading flake.nix. A flake.nix is untrusted input.
const NIX_MAX_FILE_CHARS = 8 * 1024 * 1024;
const NIX_MAX_NESTING = 64;
const NIX_UNKNOWN = Symbol("nix-unknown");
// Keys of the attribute tree that no attribute name can collide with: the
// number of bindings of the inputs that have a computed name, and the mark of
// the `inputs` set itself.
const NIX_DYNAMIC = Symbol("nix-dynamic-names");
const NIX_IS_INPUTS = Symbol("nix-inputs-set");

class NixSyntaxError extends Error {
  /**
   * @param {string} message What was wrong
   * @param {boolean} [atEnd] The text ended in the middle of a construct, so
   * what was read before it is complete as far as it goes
   */
  constructor(message, atEnd = false) {
    super(message);
    this.atEnd = atEnd;
  }
}

const isNixObject = (value) => typeof value === "object" && value !== null;

/**
 * Skip the `${ ... }` interpolation whose opening brace was just consumed.
 *
 * @param {string} text Nix source
 * @param {number} pos Index just after `${`
 * @param {number} depth Nesting of strings inside interpolations
 * @returns {number} Index just after the closing brace
 */
function skipNixInterpolation(text, pos, depth) {
  let braces = 1;
  const length = text.length;
  while (pos < length) {
    const ch = text[pos];
    if (ch === "{") {
      braces++;
    } else if (ch === "}") {
      braces--;
      if (braces === 0) {
        return pos + 1;
      }
    } else if (ch === '"' || (ch === "'" && text[pos + 1] === "'")) {
      pos = readNixString(text, pos, depth).end;
      continue;
    } else if (ch === "#") {
      const eol = text.indexOf("\n", pos);
      pos = eol === -1 ? length : eol;
      continue;
    } else if (ch === "/" && text[pos + 1] === "*") {
      const close = text.indexOf("*/", pos + 2);
      pos = close === -1 ? length : close + 2;
      continue;
    }
    pos++;
  }
  throw new NixSyntaxError("unterminated interpolation", true);
}

/**
 * The character a backslash escape stands for in a Nix string: `\n`, `\r` and
 * `\t` are the control characters, any other character stands for itself
 * (`\\`, `\"`, `\$`).
 *
 * @param {string} character The character after the backslash
 * @returns {string} The character the escape stands for
 */
function nixEscape(character) {
  return { n: "\n", r: "\r", t: "\t" }[character] ?? character;
}

/**
 * Read the double-quoted or indented (`''`) string that starts at `pos`.
 *
 * @param {string} text Nix source
 * @param {number} pos Index of the opening quote
 * @param {number} depth Nesting of strings inside interpolations
 * @returns {{ value: string, interpolated: boolean, end: number }} The text
 * of the string, whether it holds an interpolation, and the index after it
 */
function readNixString(text, pos, depth) {
  if (depth > NIX_MAX_NESTING) {
    throw new NixSyntaxError("strings nested too deeply");
  }
  const length = text.length;
  let value = "";
  let interpolated = false;
  if (text[pos] === '"') {
    pos++;
    while (pos < length) {
      const ch = text[pos];
      if (ch === "\\") {
        value += nixEscape(text[pos + 1] ?? "");
        pos += 2;
      } else if (ch === '"') {
        return { value, interpolated, end: pos + 1 };
      } else if (ch === "$" && text[pos + 1] === "{") {
        interpolated = true;
        pos = skipNixInterpolation(text, pos + 2, depth + 1);
      } else {
        value += ch;
        pos++;
      }
    }
    throw new NixSyntaxError("unterminated string", true);
  }
  pos += 2;
  while (pos < length) {
    const ch = text[pos];
    if (ch === "'" && text[pos + 1] === "'") {
      const next = text[pos + 2];
      if (next === "'") {
        value += "''";
        pos += 3;
      } else if (next === "$") {
        value += "$";
        pos += 3;
      } else if (next === "\\") {
        value += nixEscape(text[pos + 3] ?? "");
        pos += 4;
      } else {
        return { value, interpolated, end: pos + 2 };
      }
    } else if (ch === "$" && text[pos + 1] === "{") {
      interpolated = true;
      pos = skipNixInterpolation(text, pos + 2, depth + 1);
    } else {
      value += ch;
      pos++;
    }
  }
  throw new NixSyntaxError("unterminated string", true);
}

const NIX_URI_CHAR = /[A-Za-z0-9%/?:@&=+,\-_.!~*']/;
const NIX_ID_START = /[A-Za-z_]/;
const NIX_ID_CHAR = /[A-Za-z0-9_'-]/;

/**
 * A lazy tokenizer for the part of Nix that flake.nix files use. Whitespace
 * and comments are skipped; tokens are identifiers (`id`), strings (`str`),
 * unquoted URIs (`uri`), numbers (`num`), single punctuation characters (`p`)
 * and the end of the input (`eof`).
 */
class NixLexer {
  constructor(text) {
    this.text = text;
    this.pos = 0;
    this.pending = [];
  }

  peek() {
    if (!this.pending.length) {
      this.pending.push(this.lex());
    }
    return this.pending[0];
  }

  peekAt(index) {
    while (this.pending.length <= index) {
      this.pending.push(this.lex());
    }
    return this.pending[index];
  }

  next() {
    return this.pending.length ? this.pending.shift() : this.lex();
  }

  unread(token) {
    this.pending.unshift(token);
  }

  lex() {
    const text = this.text;
    const length = text.length;
    for (;;) {
      const ch = text[this.pos];
      if (ch === undefined) {
        return { t: "eof" };
      }
      if (ch === "#") {
        const eol = text.indexOf("\n", this.pos);
        this.pos = eol === -1 ? length : eol;
      } else if (ch === "/" && text[this.pos + 1] === "*") {
        const close = text.indexOf("*/", this.pos + 2);
        this.pos = close === -1 ? length : close + 2;
      } else if (/\s/.test(ch)) {
        this.pos++;
      } else {
        break;
      }
    }
    const ch = text[this.pos];
    if (ch === '"' || (ch === "'" && text[this.pos + 1] === "'")) {
      const str = readNixString(text, this.pos, 0);
      this.pos = str.end;
      return { t: "str", v: str.value, interpolated: str.interpolated };
    }
    if (NIX_ID_START.test(ch)) {
      let end = this.pos + 1;
      while (end < length && NIX_ID_CHAR.test(text[end])) {
        end++;
      }
      const word = text.slice(this.pos, end);
      if (
        text[end] === ":" &&
        end + 1 < length &&
        NIX_URI_CHAR.test(text[end + 1]) &&
        /^[A-Za-z][A-Za-z0-9+.-]*$/.test(word)
      ) {
        let uriEnd = end + 1;
        while (uriEnd < length && NIX_URI_CHAR.test(text[uriEnd])) {
          uriEnd++;
        }
        this.pos = uriEnd;
        return { t: "uri", v: text.slice(end - word.length, uriEnd) };
      }
      this.pos = end;
      return { t: "id", v: word };
    }
    if (ch >= "0" && ch <= "9") {
      let end = this.pos + 1;
      while (end < length && text[end] >= "0" && text[end] <= "9") {
        end++;
      }
      const digits = text.slice(this.pos, end);
      this.pos = end;
      return { t: "num", v: digits };
    }
    this.pos++;
    return { t: "p", v: ch };
  }
}

const isNixPunct = (token, chars) => token.t === "p" && chars.includes(token.v);

/**
 * Consume tokens up to and including the `;` that ends the current binding,
 * keeping track of brackets, `let ... in` and `with x;` / `assert x;`, whose
 * own semicolons do not end it. Each `let` scope has its own count of pending
 * `with` semicolons, so a `with` inside a let binding is closed by its own
 * semicolon. A closing bracket that belongs to the enclosing attribute set
 * ends the binding without being consumed.
 *
 * @param {NixLexer} lexer Token source
 */
function skipNixToSemicolon(lexer) {
  let depth = 0;
  const scopes = [{ depth: 0, pending: 0 }];
  for (;;) {
    const token = lexer.next();
    if (token.t === "eof") {
      throw new NixSyntaxError("unexpected end of file", true);
    }
    const top = scopes[scopes.length - 1];
    if (isNixPunct(token, "{[(")) {
      depth++;
    } else if (isNixPunct(token, "}])")) {
      if (depth === 0) {
        lexer.unread(token);
        return;
      }
      depth--;
    } else if (token.t === "id") {
      if (token.v === "let") {
        scopes.push({ depth, pending: 0 });
      } else if (token.v === "in") {
        if (scopes.length > 1 && top.depth === depth) {
          scopes.pop();
        }
      } else if (
        (token.v === "with" || token.v === "assert") &&
        top.depth === depth
      ) {
        top.pending++;
      }
    } else if (isNixPunct(token, ";") && top.depth === depth) {
      if (top.pending > 0) {
        top.pending--;
      } else if (scopes.length === 1) {
        return;
      }
    }
  }
}

function assignNixAttribute(target, path, value) {
  let current = target;
  for (let i = 0; i < path.length - 1; i++) {
    let child = current[path[i]];
    if (!isNixObject(child)) {
      child = Object.create(null);
      current[path[i]] = child;
    }
    current = child;
  }
  const last = path[path.length - 1];
  if (!(isNixObject(current[last]) && value === NIX_UNKNOWN)) {
    current[last] = value;
  }
}

/**
 * The attribute set at `path` in `target`, created when it is not there.
 */
function ensureNixAttributeSet(target, path) {
  let current = target;
  for (const key of path) {
    if (!isNixObject(current[key])) {
      current[key] = Object.create(null);
    }
    current = current[key];
  }
  return current;
}

/**
 * Whether the `{` at the next token opens an attribute set and not the
 * argument pattern of a function (`{ self, nixpkgs }: ...`). A set starts
 * with `}`, `inherit`, a dynamic name, or a name followed by `=` or `.`; a
 * pattern has a name followed by `,`, `?`, `@` or `}`, or starts with `...`.
 *
 * @param {NixLexer} lexer Token source, positioned at the `{`
 * @returns {boolean} true for an attribute set
 */
function nixBraceOpensAttributeSet(lexer) {
  const first = lexer.peekAt(1);
  if (isNixPunct(first, "}$")) {
    return true;
  }
  if (first.t === "id" && first.v === "inherit") {
    return true;
  }
  if (first.t === "id" || first.t === "str") {
    return isNixPunct(lexer.peekAt(2), "=.");
  }
  return false;
}

/**
 * Read the value of the binding `path = value;` into `target`. Attribute sets
 * are read in place, so what was read survives a later syntax error; strings,
 * URIs and booleans are stored; any other expression is skipped and read as
 * unknown. A `let ... in` in front of a set is skipped, and a set followed by
 * more expression (`{ ... } // x`) is kept while the rest is skipped.
 *
 * @param {NixLexer} lexer Token source, positioned after the `=`
 * @param {Object} target Attribute tree the binding belongs to
 * @param {string[]} path Attribute path of the binding
 * @param {boolean} usable Whether the path is known (no dynamic name)
 * @param {number} depth Attribute set nesting
 */
function parseNixBinding(lexer, target, path, usable, depth) {
  let token = lexer.peek();
  while (token.t === "id" && token.v === "let") {
    lexer.next();
    let lets = 1;
    while (lets > 0) {
      const inner = lexer.next();
      if (inner.t === "eof") {
        throw new NixSyntaxError("unexpected end of file in let", true);
      }
      if (inner.t === "id" && inner.v === "let") {
        lets++;
      } else if (inner.t === "id" && inner.v === "in") {
        lets--;
      }
    }
    token = lexer.peek();
  }
  if (
    token.t === "id" &&
    token.v === "rec" &&
    isNixPunct(lexer.peekAt(1), "{")
  ) {
    lexer.next();
    token = lexer.peek();
  }
  let value = NIX_UNKNOWN;
  let consumed = false;
  if (token.t === "str" || token.t === "uri") {
    lexer.next();
    value = token.interpolated ? NIX_UNKNOWN : token.v;
    consumed = true;
  } else if (token.t === "id" && (token.v === "true" || token.v === "false")) {
    lexer.next();
    value = token.v === "true";
    consumed = true;
  } else if (
    token.t === "num" &&
    token.v.length <= 15 &&
    isNixPunct(lexer.peekAt(1), ";")
  ) {
    // An integer such as `revCount = 3;`, when nothing follows it.
    lexer.next();
    value = Number(token.v);
    consumed = true;
  } else if (
    isNixPunct(token, "{") &&
    depth < NIX_MAX_NESTING &&
    nixBraceOpensAttributeSet(lexer)
  ) {
    lexer.next();
    const attributes =
      usable && path.length
        ? ensureNixAttributeSet(target, path)
        : Object.create(null);
    if (depth === 0 && usable && path.length === 1 && path[0] === "inputs") {
      attributes[NIX_IS_INPUTS] = true;
    }
    parseNixAttributeSet(lexer, attributes, depth + 1);
    if (isNixPunct(lexer.peek(), ";")) {
      lexer.next();
    } else {
      skipNixToSemicolon(lexer);
    }
    return;
  }
  if (!consumed) {
    skipNixToSemicolon(lexer);
  } else if (isNixPunct(lexer.peek(), ";")) {
    lexer.next();
  } else {
    value = NIX_UNKNOWN;
    skipNixToSemicolon(lexer);
  }
  if (usable && path.length) {
    assignNixAttribute(target, path, value);
  }
}

/**
 * Read the bindings of an attribute set whose `{` was just consumed, up to
 * and including its `}`. A dotted path such as `a.b.c = v;` sets the nested
 * attribute, and repeated paths merge. Attribute sets are filled in as they
 * are read, so a syntax error keeps everything read before it.
 *
 * @param {NixLexer} lexer Token source
 * @param {Object} target Attribute tree to fill
 * @param {number} depth Attribute set nesting
 */
function parseNixAttributeSet(lexer, target, depth) {
  for (;;) {
    let token = lexer.next();
    if (token.t === "eof") {
      throw new NixSyntaxError(
        "unexpected end of file in an attribute set",
        true,
      );
    }
    if (isNixPunct(token, "}")) {
      return;
    }
    if (token.t === "id" && token.v === "inherit") {
      skipNixToSemicolon(lexer);
      continue;
    }
    const path = [];
    let usable = true;
    for (;;) {
      if (token.t === "id") {
        path.push(token.v);
      } else if (token.t === "str") {
        if (token.interpolated) {
          usable = false;
        } else {
          path.push(token.v);
        }
      } else if (isNixPunct(token, "$") && isNixPunct(lexer.peek(), "{")) {
        usable = false;
        lexer.next();
        let braces = 1;
        while (braces > 0) {
          const inner = lexer.next();
          if (inner.t === "eof") {
            throw new NixSyntaxError("unterminated attribute name", true);
          }
          if (isNixPunct(inner, "{")) {
            braces++;
          } else if (isNixPunct(inner, "}")) {
            braces--;
          }
        }
      } else {
        throw new NixSyntaxError("expected an attribute name");
      }
      if (isNixPunct(lexer.peek(), ".")) {
        lexer.next();
        token = lexer.next();
        continue;
      }
      break;
    }
    if (!isNixPunct(lexer.next(), "=")) {
      throw new NixSyntaxError("expected = after an attribute name");
    }
    if (
      !usable &&
      (target[NIX_IS_INPUTS] || (depth === 0 && path[0] === "inputs"))
    ) {
      target[NIX_DYNAMIC] = (target[NIX_DYNAMIC] || 0) + 1;
    }
    parseNixBinding(lexer, target, path, usable, depth);
  }
}

/**
 * Read the top-level attribute set of a flake.nix into a tree. Everything
 * that is not an attribute binding of a literal attribute set (functions,
 * `let` blocks, `outputs`) is skipped. The read is one pass over the text and
 * never throws: a syntax error is logged once and the tree read so far is
 * returned.
 *
 * @param {string} text flake.nix source
 * @param {string} fileName Name used in the log message
 * @returns {Object} Attribute tree; nested attribute sets are objects
 */
function parseNixFlakeSource(text, fileName = "flake.nix") {
  const root = Object.create(null);
  try {
    if (text.length > NIX_MAX_FILE_CHARS) {
      throw new NixSyntaxError("the file is too large");
    }
    const lexer = new NixLexer(text);
    let token = lexer.peek();
    while (token.t === "id" && token.v === "let") {
      lexer.next();
      let lets = 1;
      while (lets > 0) {
        const inner = lexer.next();
        if (inner.t === "eof") {
          throw new NixSyntaxError("unexpected end of file in let", true);
        }
        if (inner.t === "id" && inner.v === "let") {
          lets++;
        } else if (inner.t === "id" && inner.v === "in") {
          lets--;
        }
      }
      token = lexer.peek();
    }
    if (token.t === "id" && token.v === "rec") {
      lexer.next();
      token = lexer.peek();
    }
    if (isNixPunct(token, "{")) {
      if (!nixBraceOpensAttributeSet(lexer)) {
        throw new NixSyntaxError("the file is a function, not a flake");
      }
      lexer.next();
      parseNixAttributeSet(lexer, root, 0);
    } else if (token.t !== "eof") {
      throw new NixSyntaxError("the file does not start with an attribute set");
    }
  } catch (error) {
    console.warn(`Failed to fully parse ${fileName}: ${error.message}`);
  }
  return root;
}

const NIX_FULL_REV = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;
const NIX_FORGE_HOSTS = new Map([
  ["github.com", "github"],
  ["www.github.com", "github"],
  ["gitlab.com", "gitlab"],
  ["bitbucket.org", "bitbucket"],
]);
const NIX_ARCHIVE_EXTENSIONS = [
  ".tar.gz",
  ".tar.xz",
  ".tar.bz2",
  ".tar.zst",
  ".tgz",
  ".zip",
];

function stripNixArchiveExtension(name) {
  for (const extension of NIX_ARCHIVE_EXTENSIONS) {
    if (name.endsWith(extension)) {
      return name.slice(0, -extension.length);
    }
  }
  return name;
}

function safeDecode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * A ref without the `refs/heads/` or `refs/tags/` prefix, so one branch or
 * tag is one version whichever way it was written.
 */
function stripNixRefPrefix(ref) {
  return ref.replace(/^refs\/(?:heads|tags)\//, "");
}

function setRefOrRev(descriptor, refOrRev) {
  if (!refOrRev) {
    return;
  }
  if (NIX_FULL_REV.test(refOrRev)) {
    descriptor.rev = refOrRev.toLowerCase();
  } else {
    const ref = stripNixRefPrefix(refOrRev);
    if (ref && isValidNixRef(ref)) {
      descriptor.ref = ref;
    } else if (ref) {
      warnInvalidNixParameter("ref");
    }
  }
}

/**
 * Say that a parameter of a flake reference was left out because its value is
 * not what the parameter means. The warning names the parameter and never the
 * value, which can be a credential.
 *
 * @param {string} name Parameter name
 */
function warnInvalidNixParameter(name) {
  if (nixWarned) {
    const key = `${nixInputLabel}\0${name}`;
    if (nixWarned.has(key)) {
      return;
    }
    nixWarned.add(key);
  }
  console.warn(
    `Ignoring the ${name} of ${nixInputLabel}: its value is not a valid ${name}.`,
  );
}

// The warnings already given while one lock node is read, so a value that
// both its `locked` and its `original` reference hold is named once.
let nixWarned;

/**
 * Run a function so that each warning about an ignored parameter is given
 * once per input or node.
 *
 * @param {Function} fn Function that parses references
 * @returns {*} What the function returns
 */
function withNixWarningsOnce(fn) {
  const previous = nixWarned;
  nixWarned = new Set();
  try {
    return fn();
  } finally {
    nixWarned = previous;
  }
}

// What the warnings call the reference being read: the input or the lock node
// the caller is working on, by name.
let nixInputLabel = "a flake reference";

/**
 * Run a function with the warnings of flake reference parsing naming an
 * input or lock node.
 *
 * @param {string} name Name of the input or node
 * @param {Function} fn Function that parses its references
 * @returns {*} What the function returns
 */
function withNixInputLabel(name, fn) {
  const previous = nixInputLabel;
  nixInputLabel = `the flake input ${JSON.stringify(String(name).slice(0, 100))}`;
  try {
    return fn();
  } finally {
    nixInputLabel = previous;
  }
}

/**
 * Work out which forge repository a URL names, if any: a git remote
 * (`https://github.com/o/r.git`) or the archive of a ref or revision
 * (`https://github.com/o/r/archive/<ref>.tar.gz`).
 *
 * @param {string} urlString Remote URL
 * @param {boolean} isGitRemote Whether the URL is a git remote
 * @returns {Object|undefined} forge, owner, repo and the ref or rev, when the
 * URL names a repository on github.com, gitlab.com or bitbucket.org
 */
function nixForgeFromUrl(urlString, isGitRemote) {
  let url;
  try {
    url = new URL(urlString);
  } catch {
    return undefined;
  }
  // A URL with a port (the default port is not kept by URL) is another
  // server than the public forge.
  if (url.port) {
    return undefined;
  }
  let host = url.hostname.toLowerCase();
  const parts = url.pathname
    .split("/")
    .filter(Boolean)
    .map((part) => safeDecode(part));
  const found = {};
  if (host === "api.github.com" && parts[0] === "repos") {
    host = "github.com";
    parts.shift();
    if (parts[2] === "tarball" || parts[2] === "zipball") {
      setRefOrRev(found, parts.slice(3).join("/"));
      parts.length = 2;
    }
  } else if (host === "codeload.github.com") {
    host = "github.com";
    if (parts.length >= 4) {
      setRefOrRev(found, parts.slice(3).join("/"));
      parts.length = 2;
    }
  }
  const forge = NIX_FORGE_HOSTS.get(host);
  if (!forge || parts.length < 2) {
    return undefined;
  }
  let owner;
  let repo;
  let rest = [];
  if (forge === "gitlab") {
    const dash = parts.indexOf("-");
    const repoIndex =
      dash === -1 ? (isGitRemote ? parts.length - 1 : 1) : dash - 1;
    if (repoIndex < 1) {
      return undefined;
    }
    owner = parts.slice(0, repoIndex).join("/");
    repo = parts[repoIndex];
    rest = parts.slice(dash === -1 ? repoIndex + 1 : dash + 1);
  } else {
    [owner, repo] = parts;
    rest = parts.slice(2);
  }
  repo = repo.endsWith(".git") ? repo.slice(0, -4) : repo;
  if (!owner || !repo) {
    return undefined;
  }
  if (isGitRemote) {
    if (rest.length) {
      return undefined;
    }
    return { forge, owner, repo, ...found };
  }
  if (!found.ref && !found.rev) {
    if (forge === "github" && rest[0] === "archive") {
      let name = stripNixArchiveExtension(rest.slice(1).join("/"));
      name = name.replace(/^refs\/(?:tags|heads)\//, "");
      setRefOrRev(found, name);
    } else if (forge === "gitlab" && rest[0] === "archive") {
      setRefOrRev(found, rest[1]);
    } else if (forge === "bitbucket" && rest[0] === "get") {
      setRefOrRev(found, stripNixArchiveExtension(rest.slice(1).join("/")));
    } else {
      return undefined;
    }
  }
  return { forge, owner, repo, ...found };
}

/**
 * Parse a flake reference, either the URL-like form of
 * https://nix.dev/manual/nix/latest/command-ref/new-cli/nix3-flake#flake-references
 * (`github:owner/repo/ref?dir=sub`, `git+https://...`, `path:./x`,
 * `nixpkgs/nixos-24.11`) or the attribute form a flake input can take.
 *
 * The result has a `kind` (github, gitlab, sourcehut, git, mercurial,
 * tarball, file, path, indirect), `owner`, `repo`, `ref`, `rev`, `dir`,
 * `host`, `url`, `path` and `id` as far as the reference gives them, and a
 * `forge` ("github", "gitlab" or "bitbucket") only when it identifies a
 * repository on that forge's public host.
 *
 * @param {string|Object} reference Flake reference string, or attribute set
 * with `type`, `owner`, `repo`, `ref`, `rev`, `dir`, `host`, `url`, `id` or
 * `path`
 * @returns {Object|undefined} Parsed reference, or undefined when it is not
 * a reference this parser understands
 */
export function parseFlakeReference(reference) {
  return sanitizeNixReferenceDir(parseFlakeReferenceUnchecked(reference));
}

/**
 * Keep the `dir` of a reference only when it is a relative path inside the
 * repository. An absolute path, `..` and an empty segment make it unusable:
 * it is dropped and kept as `droppedDir`, so the repository is still named.
 *
 * @param {Object|undefined} descriptor Parsed reference
 * @returns {Object|undefined} The reference with a usable or no `dir`
 */
function sanitizeNixReferenceDir(descriptor) {
  if (typeof descriptor?.dir !== "string") {
    return descriptor;
  }
  const segments = descriptor.dir.replace(/\/$/, "").split("/");
  // A Windows drive or UNC path, a backslash and control characters are as
  // unusable as an absolute path: none is a path inside the repository.
  const usable =
    descriptor.dir.length <= 1024 &&
    isValidNixDir(descriptor.dir) &&
    !descriptor.dir.startsWith("/") &&
    !/^[A-Za-z]:(?:\/|$)/.test(descriptor.dir) &&
    !descriptor.dir.includes("\\") &&
    ![...descriptor.dir].some((character) => character.charCodeAt(0) < 32) &&
    segments.every((segment) => segment !== "" && segment !== "..");
  const { dir, ...rest } = descriptor;
  if (!usable) {
    warnInvalidNixParameter("dir");
    return { ...rest, droppedDir: dir };
  }
  const cleaned = segments.filter((segment) => segment !== ".").join("/");
  return cleaned ? { ...rest, dir: cleaned } : rest;
}

/**
 * The parameters of a flake reference query. Nix decodes percent escapes and
 * nothing else, so a `+` stays a plus (`ref=v1.0+build`); the first value of
 * a name wins.
 *
 * @param {string} text Query text, without the leading `?`
 * @returns {Map<string, string>} Parameter values by name
 */
function nixQueryParameters(text) {
  const parameters = new Map();
  for (const parameter of text.split("&")) {
    const equals = parameter.indexOf("=");
    if (equals < 1) {
      continue;
    }
    const name = safeDecode(parameter.slice(0, equals));
    if (!parameters.has(name)) {
      parameters.set(name, safeDecode(parameter.slice(equals + 1)));
    }
  }
  return parameters;
}

function parseFlakeReferenceUnchecked(reference) {
  let attrs;
  let text;
  if (typeof reference === "string") {
    text = reference;
  } else if (isNixObject(reference) && typeof reference.type === "string") {
    attrs = reference;
    const str = (key) =>
      typeof attrs[key] === "string" && attrs[key] ? attrs[key] : undefined;
    const type = attrs.type.toLowerCase();
    const descriptor = { kind: type };
    for (const key of ["owner", "repo", "dir", "host", "id", "path"]) {
      descriptor[key] = str(key);
    }
    setRefOrRev(descriptor, str("ref"));
    if (str("rev")) {
      if (isValidNixParameter("rev", str("rev"))) {
        descriptor.rev = str("rev").toLowerCase();
      } else {
        warnInvalidNixParameter("rev");
      }
    }
    if (type === "github" || type === "gitlab" || type === "sourcehut") {
      if (!descriptor.owner || !descriptor.repo) {
        return undefined;
      }
      return finishNixReference(descriptor);
    }
    if (type === "git" || type === "mercurial" || type === "hg") {
      if (!str("url")) {
        return undefined;
      }
      const prefix = type === "git" ? "git" : "hg";
      const url = str("url");
      const parsed = parseFlakeReferenceUnchecked(
        /^(?:git|hg)\+/.test(url) ? url : `${prefix}+${url}`,
      );
      if (!parsed) {
        return undefined;
      }
      return { ...parsed, ...stripUndefined(descriptor), kind: parsed.kind };
    }
    if (type === "tarball" || type === "file") {
      if (!str("url")) {
        return undefined;
      }
      return {
        ...(parseFlakeReferenceUnchecked(`${type}+${str("url")}`) || {}),
        ...stripUndefined(descriptor),
      };
    }
    if (type === "path") {
      return descriptor.path
        ? { kind: "path", path: descriptor.path }
        : undefined;
    }
    if (type === "indirect") {
      return descriptor.id ? { ...descriptor, kind: "indirect" } : undefined;
    }
    return undefined;
  } else {
    return undefined;
  }
  let value = text.trim();
  if (!value || value.length > 4096) {
    return undefined;
  }
  const hash = value.indexOf("#");
  if (hash !== -1) {
    value = value.slice(0, hash);
  }
  let query = new Map();
  const queryStart = value.indexOf("?");
  if (queryStart !== -1) {
    query = nixQueryParameters(value.slice(queryStart + 1));
    value = value.slice(0, queryStart);
  }
  const descriptor = {};
  const finishWithQuery = (result) => {
    const refParam = query.get("ref");
    if (refParam) {
      const ref = stripNixRefPrefix(refParam);
      if (ref && isValidNixRef(ref)) {
        result.ref = ref;
      } else if (ref) {
        warnInvalidNixParameter("ref");
      }
    }
    const revParam = query.get("rev");
    if (revParam) {
      if (isValidNixParameter("rev", revParam)) {
        result.rev = revParam.toLowerCase();
      } else {
        warnInvalidNixParameter("rev");
      }
    }
    const dir = query.get("dir");
    if (dir) {
      result.dir = dir;
    }
    const host = query.get("host");
    if (host) {
      // An unusable host is kept: it makes the reference name no public
      // forge, and no locator is built from it.
      result.host = host;
    }
    return finishNixReference(result);
  };
  const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(value);
  if (!scheme) {
    if (
      value.startsWith("/") ||
      value.startsWith("./") ||
      value.startsWith("../") ||
      value === "."
    ) {
      return { kind: "path", path: value };
    }
    const indirect = /^([A-Za-z][A-Za-z0-9_-]*)(?:\/(.+))?$/.exec(value);
    if (!indirect) {
      return undefined;
    }
    descriptor.kind = "indirect";
    descriptor.id = indirect[1];
    setRefOrRev(descriptor, indirect[2] && safeDecode(indirect[2]));
    return finishWithQuery(descriptor);
  }
  const name = scheme[1].toLowerCase();
  const rest = value.slice(scheme[0].length);
  if (name === "github" || name === "gitlab" || name === "sourcehut") {
    // Nix drops empty segments: github:o//r is o/r and a trailing slash
    // names no ref.
    const segments = rest
      .split("/")
      .filter(Boolean)
      .map((segment) => safeDecode(segment));
    if (segments.length < 2) {
      return undefined;
    }
    descriptor.kind = name;
    descriptor.owner = segments[0];
    descriptor.repo = segments[1];
    setRefOrRev(descriptor, segments.slice(2).join("/"));
    return finishWithQuery(descriptor);
  }
  if (name === "flake") {
    const parsed = parseFlakeReferenceUnchecked(rest);
    return parsed?.kind === "indirect" ? parsed : undefined;
  }
  if (name === "path") {
    return rest ? { kind: "path", path: rest } : undefined;
  }
  const [transport, inner] = name.includes("+")
    ? [name.slice(0, name.indexOf("+")), name.slice(name.indexOf("+") + 1)]
    : [name, undefined];
  if (transport === "git" || transport === "hg" || transport === "mercurial") {
    const url = inner ? `${inner}:${rest}` : `${name}:${rest}`;
    descriptor.kind = transport === "git" ? "git" : "mercurial";
    descriptor.url = url;
    if (transport === "git") {
      const forge = nixForgeFromUrl(url, true);
      if (forge && !query.get("host")) {
        Object.assign(descriptor, forge);
      }
    }
    return finishWithQuery(descriptor);
  }
  if (transport === "tarball" || transport === "file") {
    const url = inner ? `${inner}:${rest}` : `${name}:${rest}`;
    descriptor.kind = transport;
    descriptor.url = url;
    const forge =
      transport === "tarball" ? nixForgeFromUrl(url, false) : undefined;
    if (forge) {
      Object.assign(descriptor, forge);
    }
    return finishWithQuery(descriptor);
  }
  if (name === "http" || name === "https") {
    const url = `${name}:${rest}`;
    descriptor.kind = "tarball";
    descriptor.url = url;
    const forge = nixForgeFromUrl(url, false);
    if (forge) {
      Object.assign(descriptor, forge);
    }
    return finishWithQuery(descriptor);
  }
  return undefined;
}

function stripUndefined(object) {
  return Object.fromEntries(
    Object.entries(object).filter(([, value]) => value !== undefined),
  );
}

/**
 * Set `forge` on a reference that names a repository on a public forge host.
 */
function finishNixReference(descriptor) {
  if (descriptor.host && !isValidNixHost(descriptor.host)) {
    // The host is kept, so that the reference names no public forge, but no
    // locator is built from it.
    warnInvalidNixParameter("host");
  }
  if (!descriptor.forge) {
    const defaultHosts = {
      github: ["github.com"],
      gitlab: ["gitlab.com"],
    };
    const hosts = defaultHosts[descriptor.kind];
    if (
      hosts &&
      descriptor.owner &&
      descriptor.repo &&
      (!descriptor.host ||
        hosts.includes(withoutTrailingDot(descriptor.host).toLowerCase()))
    ) {
      descriptor.forge = descriptor.kind;
    }
  }
  return stripUndefined(descriptor);
}

/**
 * The purl of a flake reference that identifies a repository on GitHub or
 * Bitbucket: `pkg:github/owner/repo@version`, with the commit as the version
 * when the reference pins one, else the ref, and `dir` as the subpath. Names
 * are lowercased, as the purl rules for these hosts say. GitLab has no
 * registered purl type, so a GitLab reference gets no purl here; see
 * {@link flakeGitlabPurl}.
 *
 * @param {Object} descriptor Result of parseFlakeReference
 * @returns {string|null} The purl, or null when the reference names no forge
 * repository
 */
export function flakeReferencePurl(descriptor) {
  if (
    !["github", "bitbucket"].includes(descriptor?.forge) ||
    !descriptor.owner ||
    !descriptor.repo
  ) {
    return null;
  }
  return tryBuildPurl({
    type: descriptor.forge,
    namespace: descriptor.owner.toLowerCase(),
    name: descriptor.repo.toLowerCase(),
    version: descriptor.rev || descriptor.ref || undefined,
    subpath: descriptor.dir || undefined,
  });
}

/**
 * The purl of a flake reference that identifies a repository on gitlab.com.
 * GitLab is not a registered purl type, so the package is a `pkg:generic`
 * purl named `name`, with the repository as the `vcs_url` qualifier, the
 * commit or ref as the version and `dir` as the subpath. Callers also set
 * `cdx:purl:proposedType=gitlab` on the component.
 *
 * @param {string} name Component name
 * @param {Object} descriptor Result of parseFlakeReference
 * @returns {string|null} The purl, or null when the reference is not a
 * gitlab.com repository
 */
function flakeGitlabPurl(name, descriptor) {
  if (descriptor?.forge !== "gitlab" || !descriptor.owner || !descriptor.repo) {
    return null;
  }
  return tryBuildPurl({
    type: "generic",
    name,
    version: descriptor.rev || descriptor.ref || undefined,
    qualifiers: {
      vcs_url: nixVcsLocator(
        "git",
        `https://gitlab.com/${descriptor.owner}/${descriptor.repo}`,
        descriptor.rev || descriptor.ref,
      ),
    },
    subpath: descriptor.dir || undefined,
  });
}

/**
 * Write a flake reference descriptor back as `github:owner/repo/ref` style
 * text, for references that were given as attributes.
 */
function formatFlakeReference(descriptor) {
  const refOrRev = descriptor.rev || descriptor.ref;
  const query = new Map();
  const addQuery = (...keys) => {
    for (const key of keys) {
      const value =
        key === "dir"
          ? descriptor.dir || descriptor.droppedDir
          : descriptor[key];
      if (value) {
        query.set(key, value);
      }
    }
  };
  const suffix = () =>
    query.size
      ? `?${[...query].map(([key, value]) => `${key}=${encodeNixQueryValue(value)}`).join("&")}`
      : "";
  const kind = descriptor.kind;
  if (
    ["github", "gitlab", "sourcehut"].includes(kind) &&
    descriptor.owner &&
    descriptor.repo
  ) {
    addQuery("dir", "host");
    return `${kind}:${descriptor.owner}/${descriptor.repo}${refOrRev ? `/${encodeNixQueryValue(refOrRev)}` : ""}${suffix()}`;
  }
  if (kind === "indirect" && descriptor.id) {
    addQuery("dir");
    return `flake:${descriptor.id}${refOrRev ? `/${encodeNixQueryValue(refOrRev)}` : ""}${suffix()}`;
  }
  if (kind === "path" && descriptor.path) {
    return `path:${descriptor.path}`;
  }
  const prefixes = {
    git: "git+",
    mercurial: "hg+",
    tarball: "tarball+",
    file: "file+",
  };
  if (prefixes[kind] && descriptor.url) {
    if (kind === "git" || kind === "mercurial") {
      if (descriptor.ref) {
        query.set("ref", descriptor.ref);
      }
      if (descriptor.rev) {
        query.set("rev", descriptor.rev);
      }
    }
    addQuery("dir");
    return `${prefixes[kind]}${descriptor.url}${suffix()}`;
  }
  return undefined;
}

const nixString = (value) =>
  typeof value === "string" && value.trim() ? value.trim() : undefined;

/**
 * Add the documented parameters of an input given as attributes to its
 * reference text, so the attribute form and the URL form of one input keep
 * the same parameters in `cdx:nix:input_url`, and go through the same
 * validation. Those that the text already has (`ref`, `rev`, `dir` and
 * `host`, which come from the parsed reference) are not repeated, and a
 * parameter in the query of the `url` attribute is kept as well. A boolean
 * is written as Nix writes it in a URL, `1` or `0`.
 *
 * @param {string|undefined} text Reference text
 * @param {Object} spec Attribute set of the input
 * @returns {string|undefined} The text with the other documented parameters
 */
function withNixAttributeParameters(text, spec) {
  if (!text) {
    return text;
  }
  const written = new Set(
    [...nixQueryParameters(text.split("?")[1] ?? "").keys()].map((key) =>
      key.toLowerCase(),
    ),
  );
  const extra = new Map();
  const url = nixString(spec.url);
  if (url?.includes("?")) {
    for (const [key, value] of nixQueryParameters(
      url.slice(url.indexOf("?") + 1).split("#")[0],
    )) {
      extra.set(key.toLowerCase(), [key, value]);
    }
  }
  for (const [key, raw] of Object.entries(spec)) {
    const value =
      typeof raw === "boolean"
        ? raw
          ? "1"
          : "0"
        : typeof raw === "number" && Number.isFinite(raw)
          ? String(raw)
          : nixString(raw);
    if (typeof value === "string" && value) {
      extra.set(key.toLowerCase(), [key, value]);
    }
  }
  const added = [...extra]
    .filter(
      ([lower, [key]]) =>
        isNixFlakeParameterName(key) &&
        !["ref", "rev", "dir", "host"].includes(lower) &&
        !written.has(lower),
    )
    .map(([, [key, value]]) => `${key}=${encodeNixQueryValue(value)}`);
  if (!added.length) {
    return text;
  }
  return `${text}${text.includes("?") ? "&" : "?"}${added.join("&")}`;
}

/**
 * Read the inputs of a parsed flake.nix tree: one record per input that
 * names a source, and the `follows` relations that name none.
 *
 * @param {Object} tree Result of parseNixFlakeSource
 * @returns {{ inputs: Object[], followedBy: Object[], skipped: string[] }} The inputs, each with
 * name, reference text, parsed reference, flake flag and nested follows, and
 * top-level `name.follows = "target"` pairs
 */
function readNixFlakeInputs(tree) {
  const inputs = [];
  const followedBy = [];
  const skipped = [];
  const computed = (tree[NIX_DYNAMIC] || 0) + (tree.inputs?.[NIX_DYNAMIC] || 0);
  if (computed) {
    skipped.push(`${computed} input(s) with a computed name`);
  }
  if (!isNixObject(tree.inputs)) {
    if (tree.inputs !== undefined) {
      skipped.push("inputs (not a literal attribute set)");
    }
    return { inputs, followedBy, skipped };
  }
  for (const [name, spec] of Object.entries(tree.inputs)) {
    if (!isNixObject(spec)) {
      skipped.push(`${JSON.stringify(name)} (not a literal attribute set)`);
      continue;
    }
    if (!name) {
      skipped.push('"" (empty name)');
      continue;
    }
    const follows = nixString(spec.follows);
    if (follows) {
      followedBy.push({ name, target: follows.split("/")[0] });
    }
    const url = nixString(spec.url);
    let text = url;
    let reference;
    if (typeof spec.type === "string") {
      reference = withNixInputLabel(name, () => parseFlakeReference(spec));
      // An input given as attributes is written the way the URL-like form
      // writes it, so both forms of one input read alike.
      text = withNixAttributeParameters(
        (reference && formatFlakeReference(reference)) || url,
        spec,
      );
    }
    if (!reference && url) {
      reference = withNixInputLabel(name, () => parseFlakeReference(url));
    }
    if (!url && !reference) {
      if (spec.url !== undefined || spec.type !== undefined) {
        skipped.push(
          `${JSON.stringify(name)} (the ${spec.url === undefined ? "type" : "url"} is not a literal reference)`,
        );
      }
      continue;
    }
    const nested = [];
    if (isNixObject(spec.inputs)) {
      for (const [child, childSpec] of Object.entries(spec.inputs)) {
        const target = isNixObject(childSpec) && nixString(childSpec.follows);
        if (target) {
          nested.push(`${child}=${target}`);
        }
      }
    }
    inputs.push({
      name,
      text,
      reference,
      flake: spec.flake !== false,
      nested,
    });
  }
  return { inputs, followedBy, skipped };
}

/**
 * Properties that describe how a flake reference was written, beyond what its
 * purl says: a `dir` that is not a relative path inside the repository is not
 * used as the purl subpath, and is recorded here instead.
 *
 * @param {Object|undefined} reference Parsed flake reference
 * @returns {Object[]} Component properties
 */
function nixReferenceProperties(reference) {
  const dropped = reference?.droppedDir;
  // A dir that holds query text may be a credential, and is not recorded.
  return dropped && !/[?&]/.test(dropped) && !hasTokenShape(dropped)
    ? [{ name: "cdx:nix:unusableDir", value: dropped }]
    : [];
}

/**
 * The properties of a Nix component with every control character in a value
 * (NUL and the others below U+0020, and DEL) replaced by U+FFFD, which a
 * consumer can show and a JSON reader does not choke on.
 *
 * @param {Object[]} properties Component properties
 * @returns {Object[]} The cleaned properties
 */
function cleanNixProperties(properties) {
  return properties.map((property) =>
    typeof property.value === "string" && /\p{Cc}/u.test(property.value)
      ? { ...property, value: property.value.replace(/\p{Cc}/gu, "\uFFFD") }
      : property,
  );
}

/**
 * Method to parse flake.nix files
 *
 * The inputs are read from the `inputs` attribute of the top-level attribute
 * set, in every form flakes use (`inputs = { a.url = ...; b = { ... }; }`,
 * `inputs.a.url = ...;`, attribute-style `type`/`owner`/`repo` inputs). An
 * input that names a repository on GitHub or Bitbucket gets a `pkg:github/...`
 * or `pkg:bitbucket/...` purl. A GitLab input is a `pkg:generic` purl with a
 * `vcs_url` qualifier and `cdx:purl:proposedType=gitlab`. An input on another
 * host (GitHub Enterprise, a self-hosted GitLab) is a `pkg:generic` purl with
 * that host as the `vcs_url`, and any other input keeps a plain `pkg:generic`
 * purl.
 *
 * @param {String} flakeNixFile flake.nix file to parse
 * @returns {Object} Object containing package information, no dependencies,
 * and the bom-refs of the inputs as `rootInputs`
 */
export function parseFlakeNix(flakeNixFile) {
  const pkgList = [];
  const dependencies = [];
  const rootInputs = [];

  if (!safeExistsSync(flakeNixFile)) {
    return { pkgList, dependencies, rootInputs };
  }

  try {
    const flakeContent = readFileSync(flakeNixFile, "utf-8");
    const tree = parseNixFlakeSource(flakeContent, flakeNixFile);
    const { inputs, followedBy, skipped } = readNixFlakeInputs(tree);
    if (skipped.length) {
      console.warn(
        `Skipped flake input(s) of ${flakeNixFile} that name no source: ${skipped.slice(0, 5).join(", ")}`,
      );
    }
    const byName = new Map();
    for (const input of inputs) {
      if (byName.has(input.name)) {
        continue;
      }
      const forgePurl = flakeReferencePurl(input.reference);
      const gitlabPurl = forgePurl
        ? null
        : flakeGitlabPurl(input.name, input.reference);
      const locators =
        forgePurl || gitlabPurl ? {} : nixReferenceLocators(input.reference);
      const located = Object.keys(locators).length > 0;
      const pinned = input.reference?.rev || input.reference?.ref || "";
      const pkg = {
        name: input.name,
        version:
          forgePurl || gitlabPurl
            ? pinned
            : located || nixHostIgnored(input.reference)
              ? pinned || "latest"
              : "latest",
        description: `Nix flake input: ${input.name}`,
        scope: "required",
        properties: [
          {
            name: "internal:SrcFile",
            value: flakeNixFile,
          },
          { name: "cdx:nix:inputName", value: input.name },
        ],
        evidence: {
          identity: {
            field: "purl",
            confidence: 0.8,
            methods: [
              {
                technique: "manifest-analysis",
                confidence: 0.8,
                value: flakeNixFile,
              },
            ],
          },
        },
      };
      if (input.text) {
        // Documented parameters with a value of another kind were dropped;
        // ref, rev, host and dir were already named when the reference was
        // read.
        const unnamed = droppedNixParameters(input.text).filter(
          (name) => !["ref", "rev", "host", "dir"].includes(name),
        );
        if (unnamed.length) {
          console.warn(
            `Ignoring the ${[...new Set(unnamed)].join(", ")} of the flake input ${JSON.stringify(input.name.slice(0, 100))}: the value is not valid for the parameter.`,
          );
        }
        // The reference as written, without the credentials a URL can hold.
        pkg.properties.push({
          name: "cdx:nix:input_url",
          value: sanitizeNixInputUrl(input.text),
        });
      }
      pkg.properties.push(...nixReferenceProperties(input.reference));
      if (!input.flake) {
        pkg.properties.push({ name: "cdx:nix:flake", value: "false" });
      }
      for (const follow of input.nested) {
        pkg.properties.push({ name: "cdx:nix:inputFollows", value: follow });
      }
      if (forgePurl) {
        pkg.purl = forgePurl;
      } else if (gitlabPurl) {
        pkg.purl = gitlabPurl;
        pkg.properties.push({ name: "cdx:purl:proposedType", value: "gitlab" });
      } else {
        pkg.purl = nixGenericPurl(
          input.name,
          pkg.version,
          located ? locators : undefined,
          located ? input.reference?.dir : undefined,
        );
        pkg.properties.push({
          name: "cdx:purl:proposedType",
          value: input.reference?.kind === "gitlab" ? "gitlab" : "nix",
        });
      }
      pkg["bom-ref"] = pkg.purl
        ? decodeURIComponent(pkg.purl)
        : `library:${input.name}:${pkg.version || "latest"}`;
      pkg.properties = cleanNixProperties(pkg.properties);
      const source = nixReferenceSource(input.reference);
      if (source) {
        nixPackageSources.set(pkg, [source]);
      }
      byName.set(input.name, pkg);
      pkgList.push(pkg);
      rootInputs.push(pkg["bom-ref"]);
    }
    for (const { name, target } of followedBy) {
      byName
        .get(target)
        ?.properties.push({ name: "cdx:nix:followedBy", value: name });
    }
  } catch (error) {
    console.warn(`Failed to parse ${flakeNixFile}: ${error.message}`);
  }

  return { pkgList, dependencies, rootInputs };
}

const nixLockString = (value, field) => {
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== "string") {
    throw new TypeError(`${field} is not a string`);
  }
  return value || undefined;
};

/**
 * A copy of the `locked` object of a lock node without the fields that are
 * not what their name says: a `narHash` that is no hash, a `lastModified`
 * that is no whole number, an `owner` or `repo` that is no forge name. They
 * are checked as their flake.nix counterparts are, and a warning names the
 * field, never the value. A `host` stays, since leaving it out would name a
 * public forge instead of the server the lock names; an unusable host gives
 * the node no locator.
 *
 * @param {Object} locked The `locked` object of a lock node
 * @returns {Object} The object without the invalid fields
 */
function checkedNixLockFields(locked) {
  const checked = { ...locked };
  const checks = [
    ["narHash", (value) => isValidNixParameter("narhash", value)],
    [
      "lastModified",
      (value) => isValidNixParameter("lastmodified", String(value)),
    ],
    ["owner", isValidNixRepositoryName],
    ["repo", isValidNixRepositoryName],
  ];
  for (const [field, isValid] of checks) {
    const value = checked[field];
    if (
      value !== undefined &&
      value !== null &&
      (typeof value === "string" || typeof value === "number") &&
      !isValid(value)
    ) {
      warnInvalidNixParameter(field.toLowerCase());
      delete checked[field];
    }
  }
  return checked;
}

/**
 * Build the component of one flake.lock node.
 *
 * @param {string} nodeName Name of the node
 * @param {Object} nodeData The node
 * @param {string} flakeLockFile Path of the lock file
 * @returns {Object|undefined} The component, or undefined for a node that
 * locks nothing (the root, or an input that is only a `follows`)
 * @throws {TypeError} When a field of the node has the wrong type
 */
function buildNixLockPackage(nodeName, nodeData, flakeLockFile) {
  if (!isNixObject(nodeData)) {
    throw new TypeError("the node is not an object");
  }
  if (nodeData.locked === undefined) {
    return undefined;
  }
  if (!isNixObject(nodeData.locked)) {
    throw new TypeError("locked is not an object");
  }
  const locked = withNixInputLabel(nodeName, () =>
    checkedNixLockFields(nodeData.locked),
  );
  let rev = nixLockString(locked.rev, "rev");
  let ref = nixLockString(locked.ref, "ref");
  // The version, the purl and the properties take only a revision and a ref
  // that are what they say they are.
  if (rev && !isValidNixParameter("rev", rev)) {
    rev = undefined;
  }
  if (ref && !isValidNixRef(ref)) {
    ref = undefined;
  }
  const narHash = nixLockString(locked.narHash, "narHash");
  let lastModified;
  if (locked.lastModified !== undefined && locked.lastModified !== null) {
    if (
      typeof locked.lastModified !== "number" &&
      typeof locked.lastModified !== "string"
    ) {
      throw new TypeError("lastModified is not a number");
    }
    lastModified = String(locked.lastModified);
  }
  // Fields that name the source must be strings, or no purl can be built.
  for (const field of ["type", "owner", "repo", "host", "url", "dir"]) {
    nixLockString(locked[field], field);
  }

  // A node on GitHub, GitLab or Bitbucket, whether it is typed as such or is
  // a git remote or archive of one, is named by its forge purl.
  const reference = withNixInputLabel(nodeName, () =>
    parseFlakeReference(locked),
  );
  const forgePurl = flakeReferencePurl(reference);
  const gitlabPurl = forgePurl ? null : flakeGitlabPurl(nodeName, reference);
  const locators =
    forgePurl || gitlabPurl ? {} : nixReferenceLocators(reference);
  let version = "latest";
  if (forgePurl || gitlabPurl) {
    version = reference.rev || reference.ref || "";
  } else if (rev) {
    // A node with a repository to find is pinned by its whole commit.
    version = Object.keys(locators).length ? rev : rev.substring(0, 7);
  } else if (ref) {
    version = ref;
  }

  const pkg = {
    name: nodeName,
    version: version,
    description: `Nix flake dependency: ${nodeName}`,
    scope: "required",
    properties: [
      {
        name: "internal:SrcFile",
        value: flakeLockFile,
      },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1.0,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1.0,
            value: flakeLockFile,
          },
        ],
      },
    },
  };

  if (narHash) {
    pkg.properties.push({ name: "cdx:nix:nar_hash", value: narHash });
  }
  if (lastModified) {
    pkg.properties.push({
      name: "cdx:nix:last_modified",
      value: lastModified,
    });
  }
  if (rev) {
    pkg.properties.push({ name: "cdx:nix:revision", value: rev });
  }
  if (ref) {
    pkg.properties.push({ name: "cdx:nix:ref", value: ref });
  }
  pkg.properties.push(...nixReferenceProperties(reference));

  const urls = nixLockedUrls(locked, reference, rev, ref);
  if (urls.vcsUrl) {
    pkg.properties.push({ name: "cdx:nix:vcs_url", value: urls.vcsUrl });
  }
  if (urls.downloadUrl) {
    pkg.properties.push({
      name: "cdx:nix:download_url",
      value: urls.downloadUrl,
    });
  }

  let purl = forgePurl || gitlabPurl;
  if (gitlabPurl) {
    pkg.properties.push({ name: "cdx:purl:proposedType", value: "gitlab" });
  } else if (!purl) {
    pkg.properties.push({
      name: "cdx:purl:proposedType",
      value: reference?.kind === "gitlab" ? "gitlab" : "nix",
    });
    purl = nixGenericPurl(
      nodeName,
      version,
      Object.keys(locators).length ? locators : undefined,
      Object.keys(locators).length ? reference?.dir : undefined,
    );
  }
  pkg.properties = cleanNixProperties(pkg.properties);
  const original = isNixObject(nodeData.original)
    ? nixReferenceSource(
        withNixInputLabel(nodeName, () =>
          parseFlakeReference(nodeData.original),
        ),
      )
    : undefined;
  const sources = [original, nixReferenceSource(reference)].filter(Boolean);
  if (sources.length) {
    nixPackageSources.set(pkg, sources);
  }
  if (purl) {
    pkg.purl = purl;
    pkg["bom-ref"] = decodeURIComponent(purl);
  } else {
    pkg["bom-ref"] = `library:${nodeName}:${version}`;
  }
  return pkg;
}

/**
 * Follow an `inputs` target of a flake.lock node to the name of the node it
 * names: a string is the node, and an array is a `follows` path that starts
 * at the root and goes down through the `inputs` of each node.
 *
 * @param {Object} nodes The `nodes` of the lock file
 * @param {string|string[]} target Value of an entry of `inputs`
 * @param {number} depth Recursion guard
 * @returns {string|undefined} Node name, or undefined when the target names no
 * node
 */
function resolveNixLockTarget(nodes, target, depth = 0) {
  if (typeof target === "string") {
    return Object.hasOwn(nodes, target) ? target : undefined;
  }
  if (!Array.isArray(target) || !target.length || depth > 16) {
    return undefined;
  }
  let current = "root";
  for (const step of target) {
    const inputs = isNixObject(nodes[current]) ? nodes[current].inputs : null;
    if (
      typeof step !== "string" ||
      !isNixObject(inputs) ||
      !Object.hasOwn(inputs, step)
    ) {
      return undefined;
    }
    current = resolveNixLockTarget(nodes, inputs[step], depth + 1);
    if (!current) {
      return undefined;
    }
  }
  return current;
}

/**
 * Merge the components that have the same bom-ref into one, keeping the first
 * and adding the properties of the others that it does not have. Lock nodes
 * of one repository and revision, and inputs that name one repository, have
 * one purl, and each of them adds its own `cdx:nix:inputName`.
 *
 * @param {Object[]} pkgs Components
 * @returns {Object[]} The components, one per bom-ref
 */
export function mergeNixPackages(pkgs) {
  const byRef = new Map();
  for (const pkg of pkgs) {
    const first = byRef.get(pkg["bom-ref"]);
    if (!first) {
      byRef.set(pkg["bom-ref"], pkg);
      continue;
    }
    first.properties = first.properties || [];
    for (const prop of pkg.properties || []) {
      if (
        !first.properties.some(
          (p) => p.name === prop.name && p.value === prop.value,
        )
      ) {
        first.properties.push(prop);
      }
    }
  }
  return [...byRef.values()];
}

/**
 * Merge dependency entries by ref: one entry per ref, the union of the
 * `dependsOn` lists, in the order they were first seen, with no ref depending
 * on itself.
 *
 * @param {Object[]} dependencies Dependency entries
 * @returns {Object[]} One entry per ref; entries left with nothing to depend
 * on are dropped
 */
export function mergeNixDependencies(dependencies) {
  const byRef = new Map();
  for (const dependency of dependencies) {
    let targets = byRef.get(dependency.ref);
    if (!targets) {
      targets = new Set();
      byRef.set(dependency.ref, targets);
    }
    for (const target of dependency.dependsOn || []) {
      if (target !== dependency.ref) {
        targets.add(target);
      }
    }
  }
  return [...byRef]
    .filter(([, targets]) => targets.size)
    .map(([ref, targets]) => ({ ref, dependsOn: [...targets] }));
}

/**
 * Build a function that gives, for a flake.lock node that locks nothing, the
 * bom-refs of the components it leads to through other such nodes. The nodes
 * that lock nothing are grouped into strongly connected components with an
 * iterative walk, and the answer is worked out once per group, so a long
 * chain costs time in proportion to its length, a cycle gives every member
 * what the whole cycle reaches, and nothing can exhaust the stack.
 *
 * @param {Function} targetsOf Gives the names of the nodes a node's inputs
 * name
 * @param {Map<string, string>} refByNode bom-ref of each node that has a
 * component
 * @param {string[]} nodeNames Names of all nodes
 * @returns {Function} Takes a node name, returns an array of bom-refs
 */
function nixPassThroughRefs(targetsOf, refByNode, nodeNames) {
  const passing = nodeNames.filter(
    (name) => name !== "root" && !refByNode.has(name),
  );
  const isPassing = new Set(passing);
  const result = new Map();
  const index = new Map();
  const low = new Map();
  const onStack = new Set();
  const stack = [];
  let counter = 0;
  const finish = (members) => {
    const inGroup = new Set(members);
    let only = null;
    let refs = null;
    const add = (list) => {
      if (!refs && !only) {
        only = list;
        return;
      }
      if (!refs) {
        refs = new Set(only);
        only = null;
      }
      for (const ref of list) {
        refs.add(ref);
      }
    };
    for (const member of members) {
      for (const target of targetsOf(member)) {
        if (refByNode.has(target)) {
          add([refByNode.get(target)]);
        } else if (isPassing.has(target) && !inGroup.has(target)) {
          add(result.get(target));
        }
      }
    }
    const answer = refs ? [...refs] : only || [];
    for (const member of members) {
      result.set(member, answer);
    }
  };
  for (const root of passing) {
    if (index.has(root)) {
      continue;
    }
    const frames = [{ name: root, targets: targetsOf(root), next: 0 }];
    index.set(root, counter);
    low.set(root, counter++);
    stack.push(root);
    onStack.add(root);
    while (frames.length) {
      const frame = frames[frames.length - 1];
      if (frame.next < frame.targets.length) {
        const target = frame.targets[frame.next++];
        if (!isPassing.has(target)) {
          continue;
        }
        if (!index.has(target)) {
          index.set(target, counter);
          low.set(target, counter++);
          stack.push(target);
          onStack.add(target);
          frames.push({ name: target, targets: targetsOf(target), next: 0 });
        } else if (onStack.has(target)) {
          low.set(frame.name, Math.min(low.get(frame.name), index.get(target)));
        }
        continue;
      }
      frames.pop();
      if (low.get(frame.name) === index.get(frame.name)) {
        const members = [];
        let member;
        do {
          member = stack.pop();
          onStack.delete(member);
          members.push(member);
        } while (member !== frame.name);
        finish(members);
      }
      if (frames.length) {
        const parent = frames[frames.length - 1].name;
        low.set(parent, Math.min(low.get(parent), low.get(frame.name)));
      }
    }
  }
  return (name) => result.get(name) || [];
}

/**
 * Method to parse flake.lock files
 *
 * A node that is not shaped as a lock file node is left out with one warning,
 * and the rest of the file is still read. The `inputs` of each node become
 * dependency edges, with `follows` paths resolved, so every locked node that
 * the root reaches has an incoming edge.
 *
 * @param {String} flakeLockFile flake.lock file to parse
 * @returns {Object} Object containing locked dependency information:
 * `pkgList`, `dependencies`, the bom-refs of the root's inputs as
 * `rootInputs`, the same by input name as `rootInputsByName`, and
 * `hasRootInputs`, which is true when the lock file names inputs of the root
 */
export function parseFlakeLock(flakeLockFile) {
  const pkgList = [];
  const dependencies = [];
  const rootInputs = [];
  const rootInputsByName = Object.create(null);
  let hasRootInputs = false;
  const result = () => ({
    pkgList,
    dependencies,
    rootInputs,
    rootInputsByName,
    hasRootInputs,
  });

  if (!safeExistsSync(flakeLockFile)) {
    return result();
  }

  try {
    const lockContent = readFileSync(flakeLockFile, "utf-8");
    const lockData = JSON.parse(lockContent);
    const nodes = lockData?.nodes;
    if (!isNixObject(nodes)) {
      return result();
    }
    const refByNode = new Map();
    const malformed = [];
    const nodePackages = [];
    for (const [nodeName, nodeData] of Object.entries(nodes)) {
      if (nodeName === "root") {
        continue;
      }
      try {
        const pkg = withNixWarningsOnce(() =>
          buildNixLockPackage(nodeName, nodeData, flakeLockFile),
        );
        if (pkg) {
          nodePackages.push(pkg);
          refByNode.set(nodeName, pkg["bom-ref"]);
        }
      } catch (error) {
        malformed.push(`${nodeName} (${error.message})`);
      }
    }
    if (malformed.length) {
      console.warn(
        `Skipped ${malformed.length} malformed node(s) of ${flakeLockFile}: ${malformed.slice(0, 5).join(", ")}`,
      );
    }

    // The root's direct inputs. The root dependency edge itself is built by
    // createNixBom, which is the only place that knows the parent
    // component's real bom-ref.
    const rootInputTable = isNixObject(nodes.root?.inputs)
      ? nodes.root.inputs
      : {};
    hasRootInputs = Object.keys(rootInputTable).length > 0;
    // Nodes of one repository and revision (`flake-utils` and
    // `flake-utils_2`) have one purl, so they are one component.
    pkgList.push(...mergeNixPackages(nodePackages));
    const pkgByRef = new Map(pkgList.map((pkg) => [pkg["bom-ref"], pkg]));
    for (const [inputName, target] of Object.entries(rootInputTable)) {
      const ref = refByNode.get(resolveNixLockTarget(nodes, target));
      if (ref) {
        rootInputs.push(ref);
        rootInputsByName[inputName] = ref;
        pkgByRef.get(ref).properties.push({
          name: "cdx:nix:inputName",
          value: inputName,
        });
      }
    }

    // The edges between locked nodes. A node that locks nothing (it has no
    // component) is passed through to the nodes it leads to.
    const targetsOf = (nodeName) => {
      const inputs = isNixObject(nodes[nodeName]) && nodes[nodeName].inputs;
      if (!isNixObject(inputs)) {
        return [];
      }
      const names = new Set();
      for (const target of Object.values(inputs)) {
        const targetName = resolveNixLockTarget(nodes, target);
        if (targetName) {
          names.add(targetName);
        }
      }
      return [...names];
    };
    const edges = [];
    const passedThrough = nixPassThroughRefs(
      targetsOf,
      refByNode,
      Object.keys(nodes),
    );
    for (const [nodeName, ref] of refByNode) {
      const dependsOn = new Set();
      for (const targetName of targetsOf(nodeName)) {
        if (refByNode.has(targetName)) {
          dependsOn.add(refByNode.get(targetName));
        } else if (targetName !== "root") {
          for (const dep of passedThrough(targetName)) {
            dependsOn.add(dep);
          }
        }
      }
      edges.push({ ref, dependsOn: [...dependsOn] });
    }
    dependencies.push(...mergeNixDependencies(edges));
  } catch (error) {
    console.warn(`Failed to parse ${flakeLockFile}: ${error.message}`);
  }

  return result();
}

/**
 * Derive version-control and download URLs for a flake lock `locked` node.
 *
 * flake.lock records a `type` discriminator (github, gitlab, sourcehut,
 * bitbucket, path, tarball, …). Only the git-hosted forge types carry enough
 * information to reconstruct a resolvable archive URL; local `path` inputs have
 * none and are left without URLs so downstream tooling does not chase a
 * non-existent artefact.
 *
 * @param {object} locked The `locked` object from a flake.lock node
 * @param {object} [reference] The node as parsed by parseFlakeReference
 * @param {string} [rev] The revision of the node, when it is a valid one
 * @param {string} [ref] The ref of the node, when it is a valid one
 * @returns {{vcsUrl: string|null, downloadUrl: string|null}} derived
 * locators: `vcsUrl` is the VCS locator, as the `vcs_url` qualifier of a
 * purl writes it (`git+https://host/path@revision`), and `downloadUrl` the
 * address of an archive
 */
function nixLockedUrls(locked, reference, rev, ref) {
  const { type, owner, repo } = locked;
  let vcsUrl = null;
  let downloadUrl = null;
  // Only the revision and ref that were checked, never the raw lock values.
  const commit = rev || undefined;
  const revision = commit || ref || undefined;
  if (
    typeof type === "string" &&
    typeof owner === "string" &&
    typeof repo === "string" &&
    type &&
    owner &&
    repo
  ) {
    const lower = type.toLowerCase();
    // GitHub Enterprise and self-hosted GitLab name their host. A host that
    // is not a plain host name leaves the node without URLs: the public forge
    // is not the server the lock file names.
    const host = nixHostName(locked.host);
    if (locked.host !== undefined && locked.host !== null && !host) {
      return { vcsUrl: null, downloadUrl: null };
    }
    if (lower === "github") {
      const base = `https://${host || "github.com"}/${owner}/${repo}`;
      vcsUrl = nixVcsLocator("git", base, revision);
      if (commit) {
        downloadUrl = `${base}/archive/${commit}.tar.gz`;
      }
    } else if (lower === "gitlab") {
      const base = `https://${host || "gitlab.com"}/${owner}/${repo}`;
      vcsUrl = nixVcsLocator("git", base, revision);
      if (commit) {
        downloadUrl = `${base}/-/archive/${commit}/${repo}-${commit}.tar.gz`;
      }
    } else if (lower === "bitbucket") {
      vcsUrl = nixVcsLocator(
        "git",
        `https://bitbucket.org/${owner}/${repo}`,
        revision,
      );
      if (commit) {
        downloadUrl = `https://bitbucket.org/${owner}/${repo}/get/${commit}.tar.gz`;
      }
    } else if (lower === "sourcehut" || lower === "sr.ht") {
      vcsUrl = nixVcsLocator(
        "git",
        `https://${host || "git.sr.ht"}/${owner}/${repo}`,
        revision,
      );
    }
  }
  if (!vcsUrl && !downloadUrl) {
    // A git remote, tarball or file, or a repository on a public forge that
    // the lock file names by its URL.
    const forgeHosts = {
      github: "github.com",
      gitlab: "gitlab.com",
      bitbucket: "bitbucket.org",
    };
    if (reference?.forge && reference.owner && reference.repo) {
      vcsUrl = nixVcsLocator(
        "git",
        `https://${forgeHosts[reference.forge]}/${reference.owner}/${reference.repo}`,
        reference.rev || reference.ref,
      );
    } else {
      vcsUrl = nixReferenceLocators(reference).vcs_url || null;
      downloadUrl = nixReferenceLocators(reference).download_url || null;
    }
  }
  return { vcsUrl, downloadUrl };
}

/**
 * Whether a reference names a host that cannot be used. The reference then
 * has no locator, but its ref or revision still versions the component, as
 * it does in `cdx:nix:input_url`.
 *
 * @param {Object|undefined} reference Result of parseFlakeReference
 * @returns {boolean} true when a host is given and is not usable
 */
function nixHostIgnored(reference) {
  return Boolean(reference?.host) && !isValidNixHost(reference.host);
}

/**
 * A host name or host:port that is safe to put in a URL, or undefined.
 *
 * @param {*} host Value of a flake `host` attribute or parameter
 * @returns {string|undefined} The host, or undefined when it is not a plain
 * host name
 */
function nixHostName(host) {
  return isValidNixHost(host) ? withoutTrailingDot(host) : undefined;
}

/**
 * A host without the dot that makes its name fully qualified, the port kept:
 * `example.com.:8080` and `example.com:8080` are one server.
 *
 * @param {string} host Host name with an optional port
 * @returns {string} The host without a trailing dot
 */
function withoutTrailingDot(host) {
  return host.replace(/\.(?=:\d+$|$)/u, "");
}

/**
 * The repository a git or mercurial remote names, without credentials, query
 * or `.git`. The transport stays what the remote uses (https, http, ssh or
 * git), with its port. The `git` account of an ssh remote is the
 * conventional name of the shared user, not a secret, and stays in `url`;
 * any other user name is dropped.
 *
 * @param {string} urlString Remote URL (`https://...`, `ssh://git@host/...`)
 * @returns {{ transport: string, host: string, path: string, url: string }|undefined}
 * The parts of the repository address and the address, or undefined for a
 * local or malformed remote
 */
function nixRemoteRepository(urlString) {
  let url;
  try {
    url = new URL(urlString);
  } catch {
    return undefined;
  }
  const transports = {
    "http:": "http",
    "https:": "https",
    "ssh:": "ssh",
    "git+ssh:": "ssh",
    "ssh+git:": "ssh",
    "git:": "git",
  };
  const transport = transports[url.protocol];
  const path = url.pathname.replace(/\/+$/, "").replace(/\.git$/, "");
  const hostname = withoutTrailingDot(url.hostname.toLowerCase());
  if (
    !transport ||
    !hostname ||
    path.length < 2 ||
    hasTokenShape(safeDecode(path))
  ) {
    return undefined;
  }
  // The default port of the transport is the same server as no port.
  const defaultPorts = { ssh: "22", git: "9418", http: "80", https: "443" };
  const port = url.port && url.port !== defaultPorts[transport] ? url.port : "";
  const host = `${hostname}${port ? `:${port}` : ""}`;
  const account =
    transport === "ssh" && url.username === "git" && !url.password
      ? "git@"
      : "";
  return {
    transport,
    host,
    path,
    url: `${transport}://${account}${host}${path}`,
  };
}

/**
 * The address of an archive, without credentials, query or fragment.
 *
 * @param {string} urlString http(s) URL of a tarball or file
 * @returns {string|undefined} The URL, or undefined for any other scheme
 */
function nixArchiveUrl(urlString) {
  let url;
  try {
    url = new URL(urlString);
  } catch {
    return undefined;
  }
  if (
    !["http:", "https:"].includes(url.protocol) ||
    !url.hostname ||
    hasTokenShape(safeDecode(url.pathname))
  ) {
    return undefined;
  }
  return `${url.protocol}//${withoutTrailingDot(url.host)}${url.pathname}`;
}

/**
 * The repository a reference that is not on a public forge names, with the
 * version control tool: a git or mercurial remote, a GitHub or GitLab
 * reference with its own `host`, or a sourcehut reference.
 *
 * @param {Object|undefined} descriptor Result of parseFlakeReference
 * @returns {{ tool: string, transport: string, host: string, path: string, url: string }|undefined}
 * The tool (`git` or `hg`), the parts of the address and the address of the
 * repository
 */
function nixReferenceRepository(descriptor) {
  if (!descriptor || descriptor.forge) {
    return undefined;
  }
  // A host that is not a plain host name names no server we can address.
  const host = nixHostName(descriptor.host);
  if (descriptor.host && !host) {
    return undefined;
  }
  const hosted = (defaultHost) => {
    const name = host || defaultHost;
    if (!name || !descriptor.owner || !descriptor.repo) {
      return undefined;
    }
    const path = `/${descriptor.owner}/${descriptor.repo}`;
    return {
      transport: "https",
      host: name.toLowerCase(),
      path,
      url: `https://${name}${path}`,
    };
  };
  let repository;
  let tool = "git";
  switch (descriptor.kind) {
    case "github":
    case "gitlab":
      repository = hosted();
      break;
    case "sourcehut":
      repository = hosted("git.sr.ht");
      break;
    case "git":
      repository = descriptor.url && nixRemoteRepository(descriptor.url);
      break;
    case "mercurial":
      tool = "hg";
      repository = descriptor.url && nixRemoteRepository(descriptor.url);
      break;
    default:
      break;
  }
  return repository ? { tool, ...repository } : undefined;
}

/**
 * The VCS locator of a repository, in the form the purl specification uses
 * for `vcs_url`: `<tool>+<transport>://<host>/<path>[@<revision>]`.
 *
 * @param {string} tool `git` or `hg`
 * @param {string} url Address of the repository
 * @param {string} [revision] Commit, tag or branch
 * @returns {string} The locator
 */
function nixVcsLocator(tool, url, revision) {
  return `${tool}+${url}${revision ? `@${encodeNixRevision(revision)}` : ""}`;
}

/**
 * A revision as it is written after the `@` of a VCS locator. `#` would start
 * the sub-path of the locator, `?` and white space end it, and `%` would be
 * read as an escape, so those are percent-encoded. An `@` stays: a revision
 * is whatever follows the first `@` after the repository path. The escape
 * letters stay out of `@`, `:` and `/` on purpose, since a BOM reference made
 * from the purl must not hold `%40`, `%3A` or `%2F`.
 *
 * @param {string} revision Commit, tag or branch
 * @returns {string} The encoded revision
 */
function encodeNixRevision(revision) {
  return revision.replace(/[%#?\s]/g, (character) =>
    encodeURIComponent(character),
  );
}

/**
 * Where the source of a reference that is not on a public forge can be
 * found, as the `vcs_url` and `download_url` qualifiers of the component's
 * purl. `vcs_url` is the VCS locator of the repository of a git or mercurial
 * remote, of a GitHub or GitLab reference with its own `host`, or of a
 * sourcehut reference, with the pinned commit, tag or branch; `download_url`
 * is the address of a tarball or file.
 *
 * @param {Object|undefined} descriptor Result of parseFlakeReference
 * @returns {{ vcs_url?: string, download_url?: string }} The locators that
 * the reference gives
 */
function nixReferenceLocators(descriptor) {
  if (!descriptor || descriptor.forge) {
    return {};
  }
  const repository = nixReferenceRepository(descriptor);
  if (repository) {
    return {
      vcs_url: nixVcsLocator(
        repository.tool,
        repository.url,
        descriptor.rev || descriptor.ref,
      ),
    };
  }
  if (["tarball", "file"].includes(descriptor.kind) && descriptor.url) {
    const downloadUrl = nixArchiveUrl(descriptor.url);
    if (downloadUrl) {
      return { download_url: downloadUrl };
    }
  }
  return {};
}

// What each component of a flake input or lock node names as its source, kept
// apart from the component so that merging an input with its lock node
// compares the parts and never parses the text of a locator back.
const nixPackageSources = new WeakMap();

/**
 * The sources a Nix component names by locator: a repository (tool, host,
 * path, `dir`) or an archive (scheme, host, path, `dir`), as read from the
 * reference. The revision is not part of it: a flake.nix names a branch and
 * its flake.lock names the commit. A lock node has the source of its
 * `original` reference first, which is the text of the flake.nix input, and
 * the source of the `locked` reference second, which can be another host when
 * a server redirected a tarball to its immutable address.
 *
 * @param {Object} pkg Component from parseFlakeNix or parseFlakeLock
 * @returns {Object[]} The sources, none when the component names no locator
 * (a registry id, a `path:` input)
 */
export function nixPackageSource(pkg) {
  return nixPackageSources.get(pkg) || [];
}

// Hosts whose repository paths are not case sensitive.
const NIX_CASE_INSENSITIVE_HOSTS = new Set([
  "github.com",
  "gitlab.com",
  "bitbucket.org",
  "git.sr.ht",
]);

/**
 * A repository path as compared when merging: lower case on a host that
 * ignores case, as written on any other, where `Mixed` and `mixed` can be two
 * repositories.
 *
 * @param {string} host Lower-case host, with its port if it has one
 * @param {string} path Repository path
 * @returns {string} The path to compare
 */
function nixFoldPathCase(host, path) {
  return NIX_CASE_INSENSITIVE_HOSTS.has(host) ? path.toLowerCase() : path;
}

/**
 * The structured source of a reference.
 *
 * @param {Object|undefined} descriptor Result of parseFlakeReference
 * @returns {Object|undefined} Repository or archive source, or undefined
 */
function nixReferenceSource(descriptor) {
  if (!descriptor) {
    return undefined;
  }
  const dir = descriptor.dir || "";
  if (descriptor.forge === "gitlab" && descriptor.owner && descriptor.repo) {
    return {
      kind: "repository",
      tool: "git",
      host: "gitlab.com",
      path: `/${descriptor.owner}/${descriptor.repo}`.toLowerCase(),
      dir,
    };
  }
  if (descriptor.forge) {
    return undefined;
  }
  const repository = nixReferenceRepository(descriptor);
  if (repository) {
    return {
      kind: "repository",
      tool: repository.tool,
      host: repository.host,
      path: nixFoldPathCase(repository.host, repository.path),
      dir,
    };
  }
  if (["tarball", "file"].includes(descriptor.kind) && descriptor.url) {
    const archive = nixArchiveUrl(descriptor.url);
    if (archive) {
      const url = new URL(archive);
      return {
        kind: "archive",
        scheme: url.protocol,
        host: withoutTrailingDot(url.host),
        path: url.pathname,
        dir,
      };
    }
  }
  return undefined;
}

/**
 * Parse composer.json file
 *
 * A manifest that does not parse, or that is not an object, names no project
 * and records `php.composer.manifest-unreadable`. A `name`, `version` or
 * `description` of the wrong type is read as absent.
 *
 * @param {string} composerJsonFile composer.json file
 *
 * @returns {Object} Object with rootRequires and parent component
 */
export function parseComposerJson(composerJsonFile) {
  const moduleParent = {};
  let composerData;
  try {
    composerData = JSON.parse(
      readFileSync(composerJsonFile, { encoding: "utf-8" }),
    );
  } catch (_err) {
    composerData = undefined;
  }
  if (!isJsonObject(composerData)) {
    recordDegradation("php.composer.manifest-unreadable", {
      ecosystem: "php",
      tool: "composer",
      impact: "components",
      path: composerJsonFile,
      detail:
        "The composer.json does not parse as a JSON object, so it names no project and its direct requirements are unknown.",
    });
    return { rootRequires: {}, moduleParent };
  }
  const rootRequires = {
    ...(isJsonObject(composerData.require) ? composerData.require : {}),
    ...(isJsonObject(composerData["require-dev"])
      ? composerData["require-dev"]
      : {}),
  };
  const pkgName = composerData.name;
  if (typeof pkgName !== "string" || !pkgName) {
    return { rootRequires, moduleParent };
  }
  let group = dirname(pkgName);
  if (group === ".") {
    group = "";
  }
  const name = basename(pkgName);
  const version =
    typeof composerData.version === "string" ? composerData.version : undefined;
  const purl = tryBuildPurl({
    type: "composer",
    namespace: group || null,
    name,
    version: version || null,
  });
  if (!purl) {
    return { rootRequires, moduleParent };
  }
  moduleParent.group = group;
  moduleParent.name = name;
  moduleParent.type = "application";
  moduleParent.version = version;
  if (typeof composerData.description === "string") {
    moduleParent.description = composerData.description;
  }
  if (composerData.license) {
    moduleParent.licenses = getLicenses({
      expression: composerData.license,
    });
  }
  moduleParent.purl = purl;
  moduleParent["bom-ref"] = decodeURIComponent(purl);
  return { rootRequires, moduleParent };
}

/**
 * @param {unknown} value Parsed JSON value
 * @returns {boolean} Whether it is an object and not an array or null
 */
function isJsonObject(value) {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

/**
 * Parse the `require` and `require-dev` maps of a composer.json manifest and
 * build one declared-dependency package object per entry, together with the
 * dependency-graph entry that lists them against the component that declares
 * them.
 *
 * The entries describe what the manifest declares, never what is installed:
 * Composer constraints are not versions, so none is invented. The constraint
 * as the manifest wrote it travels in the `cdx:composer:declaredVersionRange`
 * property, and a CycloneDX 1.7 document additionally marks the entries
 * `isExternal: true`, since a dependency the install step provides is not
 * part of the assembled product. Platform requirements (`php`, `ext-*`,
 * `lib-*`, `hhvm`) are constraints on the runtime, never Composer packages,
 * and are skipped the way the composer.lock parser skips them.
 *
 * @param {string} composerJsonFile Path to the composer.json file
 * @param {string} parentBomRef Bom-ref of the component that declares the
 *   dependencies; when set, the returned dependency graph lists the entries
 *   against it
 * @returns {{ components: Object[], dependencies: Object[] }} Declared
 *   dependency package objects and the dependency-graph entry for the parent;
 *   empty lists when the manifest does not parse
 */
export function parseComposerManifestDependencies(
  composerJsonFile,
  parentBomRef,
) {
  const components = [];
  const dependsOn = [];
  const dependencies = [];
  const seen = new Set();
  let composerData;
  try {
    composerData = JSON.parse(
      readFileSync(composerJsonFile, { encoding: "utf-8" }),
    );
  } catch (_err) {
    return { components, dependencies };
  }
  const depGroups = [
    { key: "require", scope: "required" },
    { key: "require-dev", scope: "optional" },
  ];
  for (const { key, scope } of depGroups) {
    const deps = composerData?.[key];
    if (!deps || typeof deps !== "object") {
      continue;
    }
    for (const [depName, constraint] of Object.entries(deps)) {
      if (!depName || typeof constraint !== "string") {
        continue;
      }
      if (isComposerPlatformRequirement(depName)) {
        continue;
      }
      let group = dirname(depName);
      if (group === ".") {
        group = "";
      }
      const name = basename(depName);
      const purlString = tryBuildPurl({
        type: "composer",
        namespace: group || null,
        name,
      });
      if (!purlString || seen.has(purlString)) {
        continue;
      }
      seen.add(purlString);
      components.push({
        group,
        name,
        purl: purlString,
        "bom-ref": decodeURIComponent(purlString),
        type: "library",
        scope,
        isExternal: true,
        properties: [
          {
            name: "cdx:composer:declaredVersionRange",
            value: constraint,
          },
        ],
      });
      dependsOn.push(decodeURIComponent(purlString));
    }
  }
  if (parentBomRef && dependsOn.length) {
    dependencies.push({
      ref: parentBomRef,
      dependsOn: dependsOn.sort(),
    });
  }
  return { components, dependencies };
}

// Composer's platform packages stand for what the runtime provides, and none
// is installable, so none has a purl or an edge in the dependency graph. These
// are the ones that describe PHP: PHP and its build flavours, HHVM, and the
// extensions and system libraries PHP was built with. composer,
// composer-plugin-api and composer-runtime-api are platform packages too, but
// they describe Composer, so they are left out.
// https://github.com/composer/composer/blob/2.10.3/src/Composer/Repository/PlatformRepository.php#L39
const COMPOSER_PLATFORM_NAMES = new Set([
  "php",
  "php-64bit",
  "php-ipv6",
  "php-zts",
  "php-debug",
  "hhvm",
]);

function isComposerPlatformRequirement(name) {
  return (
    COMPOSER_PLATFORM_NAMES.has(name) ||
    name.startsWith("ext-") ||
    name.startsWith("lib-")
  );
}

// What the lock records about the platform is a constraint, or the version a
// project told Composer to assume. It is a fact about the project's
// requirements, never the version of anything that runs, so it is kept as a
// property and never becomes a component.
const COMPOSER_PLATFORM_SECTIONS = [
  ["platform", "cdx:composer:platform:"],
  ["platform-dev", "cdx:composer:platformDev:"],
  ["platform-overrides", "cdx:composer:platformOverride:"],
];
const COMPOSER_REQUIRE_PREFIX = "cdx:composer:require:";
const MAX_COMPOSER_PLATFORM_VALUE_LENGTH = 256;
// A dist URL or version longer than these leaves the URL's version
// placeholders unfilled. Together they bound the length of the filled URL.
const MAX_COMPOSER_DIST_URL_LENGTH = 4096;
const MAX_COMPOSER_DIST_VERSION_LENGTH = 256;
// A real lock names a few dozen platform packages per map at most; the cap
// keeps a crafted one from turning each map into thousands of properties.
const MAX_COMPOSER_PLATFORM_ENTRIES = 128;

function isComposerPlatformKey(key) {
  return /^[A-Za-z0-9._-]{1,100}$/.test(key);
}

/**
 * The value a platform entry carries as a property: a constraint or version
 * string, or `false`, which `config.platform` uses to disable a package:
 * https://github.com/composer/composer/blob/2.10.3/src/Composer/Repository/PlatformRepository.php#L125
 *
 * @param {unknown} value value from the lock
 * @returns {string|undefined} property value, or undefined when it is not one
 */
function composerPlatformValue(value) {
  if (value === false) {
    return "false";
  }
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  if (
    !trimmed ||
    trimmed.length > MAX_COMPOSER_PLATFORM_VALUE_LENGTH ||
    hasDangerousUnicode(trimmed) ||
    /[\t\n\r]/.test(trimmed)
  ) {
    return undefined;
  }
  return trimmed;
}

/**
 * Turn a map of platform entries into properties named `<prefix><name>`, in
 * name order, at most MAX_COMPOSER_PLATFORM_ENTRIES of them. Over the cap the
 * PHP and HHVM entries are kept first, since `ext-*` sorts before `php`. An
 * array (Composer writes an empty section as `[]`) or any other shape holds no
 * entries.
 *
 * @param {unknown} entries map of requirement name to constraint
 * @param {string} prefix property name prefix
 * @param {(a: string) => boolean} [keep] which names to keep
 * @returns {{name: string, value: string}[]} properties
 */
function composerPlatformProperties(entries, prefix, keep = () => true) {
  if (!entries || typeof entries !== "object" || Array.isArray(entries)) {
    return [];
  }
  const kept = [];
  for (const key of Object.keys(entries).sort()) {
    const value = composerPlatformValue(entries[key]);
    if (value !== undefined && isComposerPlatformKey(key) && keep(key)) {
      kept.push({ key, value });
    }
  }
  let selected = kept;
  if (kept.length > MAX_COMPOSER_PLATFORM_ENTRIES) {
    const runtimes = kept.filter(({ key }) => COMPOSER_PLATFORM_NAMES.has(key));
    const others = kept
      .filter(({ key }) => !COMPOSER_PLATFORM_NAMES.has(key))
      .slice(0, MAX_COMPOSER_PLATFORM_ENTRIES - runtimes.length);
    const chosen = new Set([...runtimes, ...others]);
    selected = kept.filter((entry) => chosen.has(entry));
  }
  return selected.map(({ key, value }) => ({ name: `${prefix}${key}`, value }));
}

/**
 * A CycloneDX `organizationalContact` from an author record in package
 * metadata. The schema asserts `idn-email` on the address, so one that is not
 * a valid address is dropped rather than failing BOM validation; an author with
 * neither a name nor a valid address yields nothing.
 *
 * @param {{name?: string, email?: unknown}} author Author as the manifest has it
 * @returns {Array<{name?: string, email?: string}>} Zero or one contact
 */
function contactFromAuthor(author) {
  const contact = {};
  if (typeof author?.name === "string" && author.name.trim()) {
    contact.name = author.name;
  }
  const email = typeof author?.email === "string" ? author.email.trim() : "";
  if (isValidIdnEmail(email)) {
    contact.email = email;
  }
  return Object.keys(contact).length ? [contact] : [];
}

/**
 * The names one Composer package stands in for: those it `provide`s, and
 * those it `replace`s at a version, as a monorepo package does for its parts
 * with `self.version`. A `replace` of `*` only keeps a package, mostly a
 * polyfill, from being installed, and platform names (`ext-*`, `php`, ...)
 * are not packages.
 *
 * @param {Object} pkg Package entry of a lock or of installed.json
 * @returns {string[]} Replaced and provided package names
 */
function composerStandInNames(pkg) {
  return [
    ...(isJsonObject(pkg.replace)
      ? Object.keys(pkg.replace).filter((name) => pkg.replace[name] !== "*")
      : []),
    ...(isJsonObject(pkg.provide) ? Object.keys(pkg.provide) : []),
  ].filter((name) => !isComposerPlatformRequirement(name));
}

/**
 * The entry of a lock or of installed.json that can become a component: an
 * object with a string name and a version that is a string or a number.
 *
 * @param {unknown} pkg Entry
 * @returns {{version: string, purl: string, group: string, name: string}|undefined}
 */
function composerPackageCoordinates(pkg) {
  if (!isJsonObject(pkg) || typeof pkg.name !== "string" || !pkg.name) {
    return undefined;
  }
  if (!["string", "number"].includes(typeof pkg.version) || !pkg.version) {
    return undefined;
  }
  let group = dirname(pkg.name);
  if (group === ".") {
    group = "";
  }
  const name = basename(pkg.name);
  const version = pkg.version.toString();
  const purl = tryBuildPurl({
    type: "composer",
    namespace: group || null,
    name,
    version,
  });
  return purl ? { version, purl, group, name } : undefined;
}

/**
 * Turn the package entries of a composer.lock or an installed.json into
 * components, the dependency edges between them and the packages the root
 * requires. A requirement is resolved to the package of that name, else to
 * the packages that replace or provide it.
 *
 * @param {Object<string, unknown[]>} packagesByScope Entries under the
 *   CycloneDX scope (`required` or `optional`) they get
 * @param {Object} [rootRequires] require sections of the root composer.json
 * @param {string} srcFile File the entries were read from
 * @param {{vendorDir: string, scanRoot: string}} [installation] Where the
 *   packages are installed. Without it no package gets `internal:DeclaredNames`
 *   or `cdx:composer:namesFrom`, and nothing but the given entries is read.
 * @returns {{pkgList: Object[], dependenciesList: Object[], rootList: Object[]}}
 */
function composerPackagesToBom(
  packagesByScope,
  rootRequires,
  srcFile,
  installation,
) {
  const pkgList = [];
  const rootList = [];
  const dependencies = new Map();
  const purlByName = new Map();
  const standIns = new Map();
  const entries = [];
  // Platform requirements (php, hhvm, ext-*, lib-*) are never Composer
  // package names and must not be used to identify root packages.
  const rootNames = new Set(
    Object.keys(rootRequires || {}).filter(
      (name) => !isComposerPlatformRequirement(name),
    ),
  );
  // Pass 1: Collect all packages
  for (const [scope, packages] of Object.entries(packagesByScope)) {
    for (const pkg of Object.values(
      packages && typeof packages === "object" ? packages : {},
    )) {
      const coordinates = composerPackageCoordinates(pkg);
      if (!coordinates) {
        continue;
      }
      const { group, name, purl, version } = coordinates;
      const license = [pkg.license]
        .flat()
        .filter((value) => typeof value === "string");
      const apkg = {
        group,
        name,
        purl,
        "bom-ref": decodeURIComponent(purl),
        version,
        repository: pkg.source,
        // Composer defines a license array as a choice between them.
        license: license.length
          ? toLicenseChoice(Array.isArray(pkg.license) ? license : pkg.license)
          : undefined,
        description:
          typeof pkg.description === "string" ? pkg.description : undefined,
        scope,
        properties: [
          {
            name: "internal:SrcFile",
            value: srcFile,
          },
        ],
        evidence: {
          identity: {
            field: "purl",
            confidence: 1,
            methods: [
              {
                technique: "manifest-analysis",
                confidence: 1,
                value: srcFile,
              },
            ],
          },
        },
      };
      if (typeof pkg.dist?.url === "string" && pkg.dist.url) {
        // Fill placeholders like %prettyVersion% with the version. Both
        // strings come from the file, so the version goes in through a
        // replacer function, which keeps `$'`, `$&` and `` $` `` in it
        // literal, and both placeholders are filled in one pass, so the
        // inserted text is never searched again.
        let distUrl = pkg.dist.url;
        if (
          distUrl.length <= MAX_COMPOSER_DIST_URL_LENGTH &&
          version.length <= MAX_COMPOSER_DIST_VERSION_LENGTH
        ) {
          distUrl = distUrl.replace(
            /%(?:prettyVersion|version)%/g,
            () => version,
          );
        }
        apkg.distribution = { url: distUrl };
      }
      if (Array.isArray(pkg.authors)) {
        const authors = pkg.authors.flatMap(contactFromAuthor);
        if (authors.length) {
          apkg.authors = authors;
        }
      }
      if (Array.isArray(pkg.keywords)) {
        const tags = pkg.keywords.filter((tag) => typeof tag === "string");
        if (tags.length) {
          apkg.tags = tags;
        }
      }
      if (isJsonObject(pkg.autoload)) {
        const namespaces = [];
        for (const [loader, prefixes] of Object.entries(pkg.autoload)) {
          if (loader.startsWith("psr") && isJsonObject(prefixes)) {
            // An empty prefix names no namespace
            namespaces.push(
              ...Object.keys(prefixes)
                .map((ns) => ns.trim())
                .filter(Boolean),
            );
          }
        }
        if (namespaces.length) {
          apkg.properties.push({
            name: "internal:Namespaces",
            // atom reads this list too, and older releases do not trim the names
            value: namespaces.join(","),
          });
        }
      }
      apkg.properties.push(
        ...composerPlatformProperties(
          pkg.require,
          COMPOSER_REQUIRE_PREFIX,
          isComposerPlatformRequirement,
        ),
      );
      pkgList.push(apkg);
      dependencies.set(purl, new Set());
      purlByName.set(pkg.name, purl);
      for (const standIn of composerStandInNames(pkg)) {
        if (!standIns.has(standIn)) {
          standIns.set(standIn, []);
        }
        standIns.get(standIn).push(purl);
      }
      entries.push({ pkg, apkg });
    }
  }
  if (installation?.scanRoot) {
    const declared = composerDeclaredNames(
      entries.map(({ pkg }) => pkg),
      { ...installation, srcFile },
    );
    for (const { pkg, apkg } of entries) {
      const found = declared.get(pkg);
      if (!found) {
        continue;
      }
      if (found.names.length) {
        apkg.properties.push({
          name: "internal:DeclaredNames",
          value: found.names.join(", "),
        });
      }
      apkg.properties.push({
        name: "cdx:composer:namesFrom",
        value: found.namesFrom,
      });
    }
  }
  const resolveName = (name) =>
    purlByName.has(name) ? [purlByName.get(name)] : standIns.get(name) || [];
  // Pass 2: Construct dependency tree
  for (const { pkg, apkg } of entries) {
    if (!isJsonObject(pkg.require)) {
      continue;
    }
    for (const depName of Object.keys(pkg.require)) {
      for (const target of resolveName(depName)) {
        if (target !== apkg.purl) {
          dependencies.get(apkg.purl).add(target);
        }
      }
    }
  }
  const rootPurls = new Set([...rootNames].flatMap(resolveName));
  for (const { apkg } of entries) {
    if (rootPurls.has(apkg.purl)) {
      rootList.push(apkg);
    }
  }
  const dependenciesList = [...dependencies].map(([ref, dependsOn]) => ({
    ref,
    dependsOn: [...dependsOn].sort(),
  }));
  return { pkgList, dependenciesList, rootList };
}

/**
 * Parse composer lock file
 *
 * @param {string} pkgLockFile composer.lock file
 * @param {array} rootRequires require section from composer.json
 * @param {{vendorDir: string, scanRoot: string}} [installation] Vendor
 *   directory of the lock and the directory nothing is read outside of. With
 *   it, packages get the `internal:DeclaredNames` and
 *   `cdx:composer:namesFrom` properties of composerDeclaredNames.
 * @returns {{pkgList: Object[], dependenciesList: Object[], rootList: Object[], platformProperties: {name: string, value: string}[]}|Array}
 *   The locked packages, the dependency edges between them, the packages the
 *   root requires, and the lock's `platform`, `platform-dev` and
 *   `platform-overrides` entries as `cdx:composer:*` properties. The platform
 *   entries are constraints and assumed versions, not the PHP that runs; the
 *   caller puts them on the module component. Every locked package carries its
 *   own `php`, `hhvm`, `ext-*` and `lib-*` requirements as
 *   `cdx:composer:require:<name>` properties. A lock that is not valid JSON
 *   gives an empty array.
 */
export function parseComposerLock(pkgLockFile, rootRequires, installation) {
  let lockData;
  let platformProperties = [];
  if (safeExistsSync(pkgLockFile)) {
    try {
      lockData = JSON.parse(readFileSync(pkgLockFile, { encoding: "utf-8" }));
    } catch (_e) {
      console.error("Invalid composer.lock file:", pkgLockFile);
      return [];
    }
  }
  const packages = {};
  if (lockData) {
    for (const [section, prefix] of COMPOSER_PLATFORM_SECTIONS) {
      platformProperties = platformProperties.concat(
        composerPlatformProperties(lockData[section], prefix),
      );
    }
    const { isInstalled } = installation ?? {};
    for (const [section, scope] of [
      ["packages", "required"],
      ["packages-dev", "optional"],
    ]) {
      const entries = lockData[section];
      if (entries) {
        packages[scope] =
          isInstalled && Array.isArray(entries)
            ? entries.filter((entry) =>
                isInstalled(entry, section === "packages-dev"),
              )
            : entries;
      }
    }
  }
  return {
    ...composerPackagesToBom(packages, rootRequires, pkgLockFile, installation),
    platformProperties,
  };
}

/**
 * Whether an installed.json entry names a package: `vendor/package` with a
 * version, which every entry Composer writes has.
 *
 * @param {unknown} pkg Entry
 * @returns {boolean}
 */
function isInstalledComposerEntry(pkg) {
  return !!composerPackageCoordinates(pkg) && /^[^/]+\/[^/]+$/.test(pkg.name);
}

/**
 * Parse the `composer/installed.json` Composer keeps in a vendor directory,
 * which records what is installed there. Composer 2 writes
 * `{packages, dev, dev-package-names}`, and Composer 1 a bare array. The
 * packages named in `dev-package-names` are optional, the others required.
 *
 * Another file of the same name is told apart by its content: it must be one
 * of the two shapes, and be empty or hold at least one entry with a
 * `vendor/package` name and a version. Entries that do not are skipped.
 *
 * @param {string} installedFile composer/installed.json file
 * @param {Object} [rootRequires] require sections of the composer.json
 * @param {string} [scanRoot] Directory the file must resolve inside
 * @param {{vendorDir: string, scanRoot: string}} [installation] As for
 *   parseComposerLock
 * @returns {{pkgList: Object[], dependenciesList: Object[], rootList: Object[], platformProperties: Object[], unreadable?: boolean}|undefined}
 *   The shape parseComposerLock returns, or undefined for a file that is not
 *   Composer's. A file that cannot be read or parsed has no packages and
 *   `unreadable` set.
 */
export function parseComposerInstalled(
  installedFile,
  rootRequires,
  scanRoot,
  installation,
) {
  let installed;
  try {
    installed = readComposerInstalled(installedFile, scanRoot);
  } catch (_err) {
    console.error("Unable to read", installedFile);
    recordDegradation("php.composer.installed-unreadable", {
      ecosystem: "php",
      tool: "composer",
      impact: "components",
      path: installedFile,
      detail: `The installed.json is not valid JSON, is larger than ${MAX_COMPOSER_INSTALLED_BYTES} bytes or does not resolve to a file inside the scanned directory, so the packages of its vendor directory are not listed.`,
    });
    return {
      pkgList: [],
      dependenciesList: [],
      rootList: [],
      platformProperties: [],
      unreadable: true,
    };
  }
  const entries = installed?.packages;
  if (!entries || (entries.length && !entries.some(isInstalledComposerEntry))) {
    return undefined;
  }
  return {
    ...parseComposerEntries(
      entries,
      installed.devPackageNames,
      installedFile,
      rootRequires,
      installation,
    ),
    platformProperties: [],
  };
}

/**
 * Turn the entries of an installed.json into components and edges. Entries that
 * do not name a package are skipped.
 *
 * @param {unknown[]} entries Package entries
 * @param {unknown[]} devPackageNames Names of the optional packages
 * @param {string} srcFile File the entries were read from
 * @param {Object} [rootRequires] require sections of the composer.json
 * @param {{vendorDir: string, scanRoot: string}} [installation] As for
 *   parseComposerLock
 * @returns {{pkgList: Object[], dependenciesList: Object[], rootList: Object[]}}
 */
export function parseComposerEntries(
  entries,
  devPackageNames,
  srcFile,
  rootRequires,
  installation,
) {
  const devNames = new Set(devPackageNames);
  const packages = { required: [], optional: [] };
  for (const pkg of entries.filter(isInstalledComposerEntry)) {
    packages[devNames.has(pkg.name) ? "optional" : "required"].push(pkg);
  }
  return composerPackagesToBom(packages, rootRequires, srcFile, installation);
}

function convertStdoutToList(result) {
  if (result.status !== 0 || result.error) {
    return undefined;
  }
  const stdout = result.stdout;
  if (stdout) {
    const cmdOutput = Buffer.from(stdout).toString();
    return cmdOutput
      .trim()
      .toLowerCase()
      .split("\n")
      .filter((p) => p.length > 2 && p.includes("."))
      .sort();
  }
  return undefined;
}

/**
 * Method to execute dpkg --listfiles to determine the files provided by a given package
 *
 * @param {string} pkgName deb package name
 * @returns
 */
export function executeDpkgList(pkgName) {
  const result = safeSpawnSync("dpkg", ["--listfiles", "--no-pager", pkgName]);
  return convertStdoutToList(result);
}

/**
 * Method to execute dnf repoquery to determine the files provided by a given package
 *
 * @param {string} pkgName deb package name
 * @returns
 */
export function executeRpmList(pkgName) {
  let result = safeSpawnSync("dnf", ["repoquery", "-l", pkgName]);
  // Fallback to rpm
  if (result.status !== 0 || result.error) {
    result = safeSpawnSync("rpm", ["-ql", pkgName]);
  }
  return convertStdoutToList(result);
}

/**
 * Method to execute apk -L info to determine the files provided by a given package
 *
 * @param {string} pkgName deb package name
 * @returns
 */
export function executeApkList(pkgName) {
  const result = safeSpawnSync("apk", ["-L", "info", pkgName]);
  return convertStdoutToList(result);
}

/**
 * Method to execute alpm -Ql to determine the files provided by a given package
 *
 * @param {string} pkgName deb package name
 * @returns
 */
export function executeAlpmList(pkgName) {
  const result = safeSpawnSync("pacman", ["-Ql", pkgName]);
  return convertStdoutToList(result);
}

/**
 * Method to execute equery files to determine the files provided by a given package
 *
 * @param {string} pkgName deb package name
 * @returns
 */
export function executeEqueryList(pkgName) {
  const result = safeSpawnSync("equery", ["files", pkgName]);
  return convertStdoutToList(result);
}

/**
 * Parse swift dependency tree output json object
 *
 * @param {Array} pkgList Package list
 * @param {Array} dependenciesList Dependencies
 * @param {string} jsonObject Swift dependencies json object
 * @param {string} pkgFile Package.swift file
 */
export function parseSwiftJsonTreeObject(
  pkgList,
  dependenciesList,
  jsonObject,
  pkgFile,
) {
  let purl;
  const urlOrPath = jsonObject.url || jsonObject.path;
  if (jsonObject?.url?.startsWith("http")) {
    const version = jsonObject.version;
    purl = purlFromUrlString("swift", urlOrPath, version);
  } else {
    // Local swift packages have no remote URL and therefore no valid swift
    // namespace (cdx-purl requires host/owner). Construct the component
    // directly without a purl.
    purl = null;
  }
  const rootPkg = applyPurl(
    {
      name: purl ? purl.name : jsonObject.name,
      group: purl ? purl.namespace : "",
      version: purl ? purl.version : jsonObject.version,
    },
    purl ? purl.toString() : null,
    jsonObject.name,
  );
  const properties = [];
  if (jsonObject.name && jsonObject.name !== rootPkg.name) {
    properties.push({
      name: "cdx:swift:packageName",
      value: jsonObject.name,
    });
  }
  if (jsonObject?.path?.includes("checkouts")) {
    const relativeCheckoutPath = relative(dirname(pkgFile), jsonObject.path);
    if (!relativeCheckoutPath.startsWith("..")) {
      properties.push({
        name: "cdx:swift:localCheckoutPath",
        value: relativeCheckoutPath,
      });
    }
  }
  if (urlOrPath) {
    if (urlOrPath.startsWith("http")) {
      rootPkg.repository = { url: urlOrPath };
    } else {
      rootPkg.type = "application";
      properties.push({
        name: "internal:SrcPath",
        value: urlOrPath,
      });
      if (pkgFile) {
        properties.push({
          name: "internal:SrcFile",
          value: pkgFile,
        });
      }
    }
  }
  if (properties.length) {
    rootPkg.properties = properties;
  }
  pkgList.push(rootPkg);
  const depList = new Set();
  if (jsonObject.dependencies) {
    for (const dependency of jsonObject.dependencies) {
      const res = parseSwiftJsonTreeObject(
        pkgList,
        dependenciesList,
        dependency,
        pkgFile,
      );
      depList.add(res);
    }
  }
  dependenciesList.push({
    ref: rootPkg["bom-ref"],
    dependsOn: [...depList].sort(),
  });
  return rootPkg["bom-ref"];
}

/**
 * Parse swift dependency tree output
 * @param {string} rawOutput Swift dependencies json output
 * @param {string} pkgFile Package.swift file
 */
export function parseSwiftJsonTree(rawOutput, pkgFile) {
  if (!rawOutput) {
    return {};
  }
  const pkgList = [];
  const dependenciesList = [];
  try {
    const jsonData = JSON.parse(rawOutput);
    parseSwiftJsonTreeObject(pkgList, dependenciesList, jsonData, pkgFile);
  } catch (e) {
    if (DEBUG_MODE) {
      console.log(e);
    }
    return {};
  }
  const rootList = pkgList.filter((p) => p.type === "application");
  return {
    rootList,
    pkgList,
    dependenciesList,
  };
}

/**
 * Parse swift package resolved file
 * @param {string} resolvedFile Package.resolved file
 */
export function parseSwiftResolved(resolvedFile) {
  const pkgList = [];
  if (safeExistsSync(resolvedFile)) {
    try {
      const pkgData = JSON.parse(
        readFileSync(resolvedFile, { encoding: "utf-8" }),
      );
      let resolvedList = [];
      if (pkgData.pins) {
        resolvedList = pkgData.pins;
      } else if (pkgData.object?.pins) {
        resolvedList = pkgData.object.pins;
      }
      for (const adep of resolvedList) {
        const locationOrUrl = adep.location || adep.repositoryURL;
        const version = adep.state?.version || adep.state?.revision;
        // A pin with no remote URL (a local checkout) has no valid swift
        // namespace, so it becomes a component without a purl instead of
        // aborting the rest of the file.
        const purl = purlFromUrlString("swift", locationOrUrl, version);
        const name =
          purl?.name ||
          adep.identity ||
          adep.package ||
          (locationOrUrl ? basename(locationOrUrl).replace(/\.git$/, "") : "");
        if (!name) {
          continue;
        }
        const rootPkg = {
          name,
          group: purl?.namespace || "",
          version: purl ? purl.version : version,
          properties: [
            {
              name: "internal:SrcFile",
              value: resolvedFile,
            },
          ],
          evidence: {
            identity: {
              field: purl ? "purl" : "name",
              confidence: 1,
              methods: [
                {
                  technique: "manifest-analysis",
                  confidence: 1,
                  value: resolvedFile,
                },
              ],
            },
          },
        };
        applyPurl(rootPkg, purl ? purl.toString() : null);
        if (locationOrUrl) {
          rootPkg.repository = { url: locationOrUrl };
        }
        pkgList.push(rootPkg);
      }
    } catch (_err) {
      // continue regardless of error
    }
  }
  return pkgList;
}

/**
 * Compute the bom-ref of a `swift package show-dependencies` node the same
 * way parseSwiftJsonTreeObject does.
 *
 * @param {Object} node show-dependencies node
 * @returns {undefined|string} bom-ref
 */
function swiftTreeNodeRef(node) {
  if (node?.url?.startsWith("http")) {
    const purl = purlFromUrlString("swift", node.url, node.version);
    if (purl) {
      return decodeURIComponent(purl.toString());
    }
  }
  return node?.name;
}

function swiftTreeNodeKeys(node) {
  const repoName = stripTrailingSlashes((node?.url || "").split("?")[0])
    .split("/")
    .pop()
    ?.replace(/\.git$/, "");
  return [node?.identity, node?.name, repoName]
    .filter(Boolean)
    .map((k) => String(k).toLowerCase());
}

// Target types that are part of what the package builds and ships
const SWIFT_PRODUCTION_TARGET_TYPES = new Set([
  "executable",
  "macro",
  "plugin",
]);

/**
 * Identify the targets of a Swift package that are part of what it ships.
 *
 * Production targets are the non-test targets that are part of a product,
 * executables, macros, plugins, targets nothing else depends on, and every
 * target they depend on. The remaining non-test targets only serve tests,
 * such as snapshot or fixture helper libraries.
 *
 * @param {Object} dumpJson `swift package dump-package` document
 * @returns {Set<string>} Lowercase names of the production targets
 */
export function collectSwiftProductionTargets(dumpJson) {
  const targets = dumpJson?.targets || [];
  const targetsByName = new Map(
    targets.map((t) => [String(t?.name || "").toLowerCase(), t]),
  );
  const localTargetRefs = (target) => {
    const refs = [];
    for (const adep of target?.dependencies || []) {
      const name = adep?.target?.[0] ?? adep?.byName?.[0];
      if (name && targetsByName.has(String(name).toLowerCase())) {
        refs.push(String(name).toLowerCase());
      }
    }
    return refs;
  };
  const productTargets = new Set(
    (dumpJson?.products || []).flatMap((p) =>
      (p?.targets || []).map((t) => String(t).toLowerCase()),
    ),
  );
  const referencedTargets = new Set(targets.flatMap((t) => localTargetRefs(t)));
  const productionTargets = new Set();
  const stack = targets
    .filter(
      (t) =>
        !isSwiftTestTarget(t) &&
        (productTargets.has(String(t.name).toLowerCase()) ||
          SWIFT_PRODUCTION_TARGET_TYPES.has(t.type) ||
          !referencedTargets.has(String(t.name).toLowerCase())),
    )
    .map((t) => String(t.name).toLowerCase());
  while (stack.length) {
    const name = stack.pop();
    if (productionTargets.has(name)) {
      continue;
    }
    productionTargets.add(name);
    stack.push(...localTargetRefs(targetsByName.get(name)));
  }
  return productionTargets;
}

/**
 * Classify the dependencies of a Swift package into the packages its shipped
 * code needs and the packages only its tests need.
 *
 * Production targets are the non-test targets that are part of a product,
 * executables, macros, plugins, targets nothing else depends on, and every
 * target they depend on. The remaining non-test targets only serve tests
 * (test-support libraries). A package is test-only when only test and
 * test-support targets reference its products or use its plugins. With the dependency graph from
 * `swift package show-dependencies`, the packages reachable only through
 * test-only packages are test-only as well; a package reachable from a
 * production dependency, or from a declared dependency no target references,
 * stays required.
 *
 * Target dependencies reference products either as
 * `{"product": [name, package]}` or `{"byName": [name]}`; SwiftPM resolves a
 * `byName` product through the package of the same name. When a production
 * `byName` reference names neither a local target nor a package, the
 * classification is abandoned rather than risking a required package being
 * scoped optional.
 *
 * @param {Object|String} dumpJson `swift package dump-package` document, parsed or as text
 * @param {Object|String} [treeJson] `swift package show-dependencies --format json` document, parsed or as text
 * @returns {Object} `{ optionalRefs, requiredRefs, optionalNames, requiredNames }`:
 *   bom-refs from the dependency graph, and lowercase package identities,
 *   names, and repository names (the only result without a graph)
 */
export function classifySwiftDependencyScopes(dumpJson, treeJson) {
  // Command output may be handed over unparsed
  const parseJson = (value) => {
    if (typeof value !== "string") {
      return value;
    }
    try {
      return JSON.parse(value);
    } catch (_e) {
      return undefined;
    }
  };
  dumpJson = parseJson(dumpJson);
  treeJson = parseJson(treeJson);
  const empty = {
    optionalRefs: new Set(),
    requiredRefs: new Set(),
    optionalNames: new Set(),
    requiredNames: new Set(),
  };
  const targets = dumpJson?.targets || [];
  if (!targets.length) {
    return empty;
  }
  const targetsByName = new Map(
    targets.map((t) => [String(t?.name || "").toLowerCase(), t]),
  );
  const productionTargets = collectSwiftProductionTargets(dumpJson);
  const packageKeys = (target) => {
    const keys = [];
    const unresolved = [];
    for (const adep of target?.dependencies || []) {
      if (adep?.product) {
        keys.push(String(adep.product[1] ?? adep.product[0]).toLowerCase());
      } else if (adep?.byName?.[0]) {
        const name = String(adep.byName[0]).toLowerCase();
        if (!targetsByName.has(name)) {
          unresolved.push(name);
        }
      }
    }
    // Build tool plugins count for the target that uses them, so a plugin
    // used only by test targets is test-only
    for (const ausage of target?.pluginUsages || []) {
      if (ausage?.plugin?.[1]) {
        keys.push(String(ausage.plugin[1]).toLowerCase());
      }
    }
    return { keys, unresolved };
  };
  const directNodes = treeJson?.dependencies || [];
  const nodesByKey = new Map();
  for (const node of directNodes) {
    for (const key of swiftTreeNodeKeys(node)) {
      if (!nodesByKey.has(key)) {
        nodesByKey.set(key, node);
      }
    }
  }
  const prodKeys = new Set();
  const testKeys = new Set();
  for (const target of targets) {
    const isProduction =
      !isSwiftTestTarget(target) &&
      productionTargets.has(String(target.name).toLowerCase());
    const { keys, unresolved } = packageKeys(target);
    const bucket = isProduction ? prodKeys : testKeys;
    for (const key of keys) {
      bucket.add(key);
    }
    for (const name of unresolved) {
      // byName products resolve through the package of the same name
      if (!treeJson || nodesByKey.has(name)) {
        bucket.add(name);
      } else if (isProduction) {
        return empty;
      }
    }
  }
  if (!treeJson) {
    return {
      ...empty,
      optionalNames: new Set([...testKeys].filter((k) => !prodKeys.has(k))),
      requiredNames: prodKeys,
    };
  }
  // Package graph keyed by bom-ref
  const childrenByRef = new Map();
  const keysByRef = new Map();
  const collectGraph = (node) => {
    const ref = swiftTreeNodeRef(node);
    if (!ref || childrenByRef.has(ref)) {
      return ref;
    }
    childrenByRef.set(ref, new Set());
    keysByRef.set(ref, swiftTreeNodeKeys(node));
    for (const child of node?.dependencies || []) {
      const childRef = collectGraph(child);
      if (childRef) {
        childrenByRef.get(ref).add(childRef);
      }
    }
    return ref;
  };
  const prodRoots = [];
  const testRoots = [];
  for (const node of directNodes) {
    const ref = collectGraph(node);
    const keys = swiftTreeNodeKeys(node);
    const usedByProduction = keys.some((k) => prodKeys.has(k));
    const usedByTests = keys.some((k) => testKeys.has(k));
    if (usedByTests && !usedByProduction) {
      testRoots.push(ref);
    } else {
      // Production dependencies, and declared dependencies no target uses
      prodRoots.push(ref);
    }
  }
  const reach = (roots) => {
    const seen = new Set();
    const pending = [...roots];
    while (pending.length) {
      const ref = pending.pop();
      if (!ref || seen.has(ref)) {
        continue;
      }
      seen.add(ref);
      pending.push(...(childrenByRef.get(ref) || []));
    }
    return seen;
  };
  const requiredRefs = reach(prodRoots);
  const optionalRefs = new Set(
    [...reach(testRoots)].filter((ref) => !requiredRefs.has(ref)),
  );
  // Components from Package.resolved can carry a different version or URL
  // spelling than the graph, so the package names are reported as well
  const namesOf = (refs) =>
    new Set([...refs].flatMap((ref) => keysByRef.get(ref) || []));
  return {
    optionalRefs,
    requiredRefs,
    optionalNames: namesOf(optionalRefs),
    requiredNames: namesOf(requiredRefs),
  };
}

/**
 * Decide whether a dump-package target is a test target. The `type` field is
 * usually the string `"test"`, but manifest APIs have also been observed
 * representing it as an object.
 *
 * @param {Object} atarget dump-package target
 * @returns {boolean} `true` for test targets
 */
export function isSwiftTestTarget(atarget) {
  return atarget?.type === "test" || atarget?.type?.test === true;
}

/**
 * Parse a CMake-generated dot/graphviz file and extract components and their dependency
 * relationships.
 *
 * The first `digraph` entry becomes the parent component. Subsequent `node` entries
 * with a `label` attribute are treated as direct dependencies, while commented
 * `node -> node` relationships are used to construct the dependency graph.
 *
 * @param {string} dotFile Path to the CMake-generated dot file
 * @param {string} pkgType PackageURL type to assign to extracted packages (e.g. `"generic"`)
 * @param {Object} options CLI options; may contain `projectGroup`, `projectName`, and `projectVersion`
 * @returns {{ parentComponent: Object, pkgList: Object[], dependenciesList: Object[] }}
 */
export function parseCmakeDotFile(dotFile, pkgType, options = {}) {
  const dotGraphData = readFileSync(dotFile, { encoding: "utf-8" });
  const pkgList = [];
  const dependenciesMap = {};
  const pkgBomRefMap = {};
  let parentComponent = {};
  dotGraphData.split("\n").forEach((l) => {
    l = l.replaceAll("\r", "").trim();
    if (l === "\n" || l.startsWith("#")) {
      return;
    }
    let name = "";
    const group = "";
    const version = "";
    let path;
    if (l.startsWith("digraph")) {
      const tmpA = l.split(" ");
      if (tmpA && tmpA.length > 1) {
        name = tmpA[1].replace(/"/g, "");
      }
    } else if (l.startsWith('"node')) {
      // Direct dependencies are represented as nodes
      if (l.includes("label =")) {
        const tmpA = l.split('label = "');
        if (tmpA && tmpA.length > 1) {
          name = tmpA[1].split('"')[0];
        }
        if (name.includes("\\n")) {
          name = name.split("\\n")[0];
        } else if (name.includes(_sep)) {
          path = name;
          name = basename(name);
        }
      } else if (l.includes("// ")) {
        // Indirect dependencies are represented with comments
        const tmpA = l.split("// ");
        if (tmpA?.length) {
          const relationship = tmpA[1];
          if (relationship.includes("->")) {
            const tmpB = relationship.split(" -> ");
            if (tmpB && tmpB.length === 2) {
              if (tmpB[0].includes(_sep)) {
                tmpB[0] = basename(tmpB[0]);
              }
              if (tmpB[1].includes(_sep)) {
                tmpB[1] = basename(tmpB[1]);
              }
              const ref = pkgBomRefMap[tmpB[0]];
              const depends = pkgBomRefMap[tmpB[1]];
              if (ref && depends) {
                if (!dependenciesMap[ref]) {
                  dependenciesMap[ref] = new Set();
                }
                dependenciesMap[ref].add(depends);
              }
            }
          }
        }
      }
    }
    if (!Object.keys(parentComponent).length) {
      parentComponent = {
        group: options.projectGroup || "",
        name: "project-name" in options ? options.projectName : name,
        version: options.projectVersion || "",
        type: "application",
      };
      parentComponent["purl"] = build({
        type: pkgType,
        namespace: parentComponent.group || null,
        name: parentComponent.name,
        version: parentComponent.version || null,
        subpath: path || null,
      });
      parentComponent["bom-ref"] = decodeURIComponent(parentComponent["purl"]);
    } else if (name) {
      const apkg = {
        name: name,
        type: pkgType,
        purl: build({
          type: pkgType,
          namespace: group || null,
          name: name,
          version: version || null,
          subpath: path ? path.replace(/^\/+/, "") : null,
        }),
      };
      apkg["bom-ref"] = decodeURIComponent(apkg["purl"]);
      pkgList.push(apkg);
      pkgBomRefMap[name] = apkg["bom-ref"];
    }
  });
  const dependenciesList = [];
  for (const pk of Object.keys(dependenciesMap)) {
    const dependsOn = Array.from(dependenciesMap[pk] || []).sort();
    dependenciesList.push({
      ref: pk,
      dependsOn,
    });
  }
  return {
    parentComponent,
    pkgList,
    dependenciesList,
  };
}

/** CMake `URL_HASH` algorithm names, their CycloneDX spelling and hex length. */
const CMAKE_HASH_ALGORITHMS = {
  MD5: ["MD5", 32],
  SHA1: ["SHA-1", 40],
  SHA256: ["SHA-256", 64],
  SHA384: ["SHA-384", 96],
  SHA512: ["SHA-512", 128],
  SHA3_256: ["SHA3-256", 64],
  SHA3_384: ["SHA3-384", 96],
  SHA3_512: ["SHA3-512", 128],
};

/** Keywords of the CMake `find_*` commands; they are never package names. */
const CMAKE_FIND_KEYWORDS = new Set([
  "BYPASS_PROVIDER",
  "CMAKE_FIND_ROOT_PATH_BOTH",
  "COMPONENTS",
  "CONFIG",
  "CONFIGS",
  "DOC",
  "ENV",
  "EXACT",
  "GLOBAL",
  "HINTS",
  "MODULE",
  "NAMES",
  "NAMES_PER_DIR",
  "NO_CACHE",
  "NO_CMAKE_BUILDS_PATH",
  "NO_CMAKE_ENVIRONMENT_PATH",
  "NO_CMAKE_FIND_ROOT_PATH",
  "NO_CMAKE_INSTALL_PREFIX",
  "NO_CMAKE_PACKAGE_REGISTRY",
  "NO_CMAKE_PATH",
  "NO_CMAKE_SYSTEM_PACKAGE_REGISTRY",
  "NO_CMAKE_SYSTEM_PATH",
  "NO_DEFAULT_PATH",
  "NO_MODULE",
  "NO_PACKAGE_ROOT_PATH",
  "NO_POLICY_SCOPE",
  "NO_SYSTEM_ENVIRONMENT_PATH",
  "ONLY_CMAKE_FIND_ROOT_PATH",
  "OPTIONAL",
  "OPTIONAL_COMPONENTS",
  "PATHS",
  "PATH_SUFFIXES",
  "QUIET",
  "REGISTRY_VIEW",
  "REQUIRED",
  "VALIDATOR",
]);

const CMAKE_FIND_COMMANDS = new Set([
  "find_package",
  "find_library",
  "find_dependency",
  "find_file",
]);

/**
 * A CMake argument without its surrounding quotes. CMake reads `"..."` (and
 * the legacy `'...'`) as one quoted argument, so `""` is an empty argument
 * rather than a two-character name.
 *
 * @param {string} arg One whitespace-separated argument of a `find_*` command
 * @returns {string} The argument without one pair of matching quotes
 */
function cmakeUnquotedArg(arg) {
  const first = arg.charAt(0);
  if (
    (first === '"' || first === "'") &&
    arg.length > 1 &&
    arg.endsWith(first)
  ) {
    return arg.slice(1, -1);
  }
  return arg;
}

// Upper bound on the expanded arguments of a project() line. Every project()
// line is read until one yields a name, so each has to stay cheap to reject.
const MAX_CMAKE_PROJECT_ARGS_LENGTH = 4096;

/**
 * A download URL that is safe to publish: http(s) or ftp only, with any user
 * information, query string and fragment removed.
 *
 * @param {string} url URL as written in the build file
 * @returns {string|undefined} The cleaned URL, or undefined when it is not one
 */
function publishableDownloadUrl(url) {
  if (!url || url.includes("${")) {
    return undefined;
  }
  try {
    const parsed = new URL(url);
    if (!["http:", "https:", "ftp:"].includes(parsed.protocol)) {
      return undefined;
    }
    parsed.username = "";
    parsed.password = "";
    parsed.search = "";
    parsed.hash = "";
    return parsed.toString();
  } catch {
    return undefined;
  }
}

/**
 * The repository and version of a GitHub source archive URL:
 * `https://github.com/<owner>/<repo>/archive/<ref>.zip` (also `refs/tags/...`
 * and `.tar.gz`) and
 * `https://github.com/<owner>/<repo>/releases/download/<tag>/<file>`.
 *
 * @param {string} url Download URL
 * @returns {{owner: string, repo: string, version: string}|undefined}
 */
function githubArchiveCoordinates(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return undefined;
  }
  if (parsed.hostname !== "github.com") {
    return undefined;
  }
  const segments = parsed.pathname.split("/").filter(Boolean);
  if (segments.length < 4) {
    return undefined;
  }
  const [owner, repo, section, ...rest] = segments;
  let version;
  if (section === "archive") {
    let ref = rest.join("/");
    for (const prefix of ["refs/tags/", "refs/heads/"]) {
      if (ref.startsWith(prefix)) {
        ref = ref.slice(prefix.length);
      }
    }
    for (const ext of [".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip"]) {
      if (ref.endsWith(ext)) {
        ref = ref.slice(0, -ext.length);
        break;
      }
    }
    version = ref;
  } else if (section === "releases" && rest[0] === "download" && rest[1]) {
    version = rest[1];
  }
  if (!version) {
    return undefined;
  }
  return { owner, repo: repo.replace(/\.git$/, ""), version };
}

/**
 * The source archive of the WrapDB release a Meson dependency name resolved to,
 * as a distribution reference carrying the archive's hash. The hash describes
 * that release's archive, which is not known to be the version the project
 * builds, so it belongs to the reference rather than to the component.
 *
 * @param {Object} awrap WrapDB entry
 * @returns {Object|undefined} External reference, or undefined without a URL
 */
function wrapDbReference(awrap) {
  const url = publishableDownloadUrl(awrap?.analyzed_source_url);
  if (!url) {
    return undefined;
  }
  const reference = {
    type: "distribution",
    url,
    comment:
      `WrapDB release ${awrap.name_with_version || awrap.analyzed_version || ""}`.trim(),
  };
  if (/^[0-9a-fA-F]{64}$/.test(awrap.analyzed_source_hash || "")) {
    reference.hashes = [
      { alg: "SHA-256", content: awrap.analyzed_source_hash.toLowerCase() },
    ];
  }
  return reference;
}

/**
 * The component for a dependency a CMake file downloads at configure time
 * (`FetchContent_Declare`, `ExternalProject_Add`, `CPMAddPackage`).
 *
 * A git repository becomes a `github` purl, or a `generic` one with a
 * `vcs_url`, at its tag or commit. A GitHub archive URL becomes a `github` purl
 * at the ref it names. Any other URL becomes a `generic` purl with a
 * `download_url`, and a `URL_HASH` becomes a hash. A version that still holds an
 * unresolved `${VAR}` is left out rather than published.
 *
 * @param {Object} dep Dependency facts from `cmakeFetchDependencies`
 * @param {string} srcFile The CMake file the dependency was read from
 * @returns {Object} The component
 */
export function cmakeFetchDependencyComponent(dep, srcFile) {
  const resolved = (value) =>
    value && !value.includes("${") ? value : undefined;
  let version = resolved(dep.gitTag) || resolved(dep.version);
  let coords;
  const gitUrl = publishableDownloadUrl(dep.gitRepository);
  const downloadUrl = publishableDownloadUrl(dep.url);
  if (gitUrl) {
    coords = submodulePurlCoordinates(gitUrl, version);
  } else if (downloadUrl) {
    const archive = githubArchiveCoordinates(downloadUrl);
    if (archive) {
      version = version || archive.version;
      coords = {
        type: "github",
        namespace: archive.owner,
        name: archive.repo,
        version,
      };
    } else {
      coords = {
        type: "generic",
        name: dep.name,
        version: version || null,
        qualifiers: { download_url: downloadUrl },
      };
    }
  }
  const purl =
    (coords && tryBuildPurl(coords)) ||
    tryBuildPurl({ type: "generic", name: dep.name, version: version || null });
  const confidence = version ? 0.6 : 0.3;
  const component = {
    name: dep.name,
    version: version || "",
    type: "library",
    evidence: {
      identity: {
        field: "purl",
        confidence,
        methods: [
          {
            technique: "manifest-analysis",
            confidence,
            value: `Filename ${srcFile}`,
          },
        ],
      },
    },
    properties: [
      { name: "cdx:cmake:depKind", value: dep.kind },
      { name: "cdx:cmake:resolvedVia", value: "cmake-lists" },
    ],
  };
  applyPurl(component, purl, `library:${dep.name}:${version || ""}`);
  const [alg, content] = (dep.urlHash || "").split("=");
  const [cdxAlg, hexLength] = CMAKE_HASH_ALGORITHMS[alg?.toUpperCase()] || [];
  if (
    cdxAlg &&
    content?.length === hexLength &&
    /^[0-9a-fA-F]+$/.test(content)
  ) {
    component.hashes = [{ alg: cdxAlg, content: content.toLowerCase() }];
  }
  return component;
}

const MAX_MESON_WRAPS = 256;
const MAX_MESON_WRAP_BYTES = 64 * 1024;
// A wrap states its version and revision once, and every dependency it
// provides carries a copy of both into the BOM. The cap also keeps the version
// pattern in upstreamVersionOf() off long input.
const MAX_MESON_WRAP_VERSION_LENGTH = 128;

function upstreamVersionOf(text) {
  if (typeof text !== "string") {
    return undefined;
  }
  const value = text.trim().replace(/^v(?=\d)/, "");
  if (value.length > MAX_MESON_WRAP_VERSION_LENGTH) {
    return undefined;
  }
  return /^\d+(\.\d+)*([-+._~][0-9A-Za-z.]+)?$/.test(value) ? value : undefined;
}

// `brotli-1.1.0`, `brotli-1.1.0.tar.gz`: the version after the last `-` that
// starts a number.
function versionFromArchiveName(name) {
  if (typeof name !== "string") {
    return undefined;
  }
  const stem = name.replace(/\.(tar\.gz|tar\.xz|tar\.bz2|tgz|zip|tar)$/i, "");
  const dash = stem.search(/-\d[^-]*$/);
  return dash === -1 ? undefined : upstreamVersionOf(stem.slice(dash + 1));
}

/**
 * Read the wrap files of a meson project's subprojects directory: which
 * dependency names each wrap provides, and the version it pins.
 * https://mesonbuild.com/Wrap-dependency-system-manual.html
 *
 * A WrapDB wrap records `wrapdb_version = <upstream>-<wrap revision>`; any wrap
 * names its unpacked `directory` and its archive, which carry the upstream
 * version; a git wrap pins a `revision` that is often a version tag.
 *
 * @param {string} subprojectsDir path of the subprojects directory
 * @returns {Map<string, {wrap: string, version: string, source: string, revision?: string}>}
 *   by provided dependency name, lower-case
 */
export function readMesonWraps(subprojectsDir) {
  const provided = new Map();
  let wrapFiles = [];
  try {
    wrapFiles = readdirSync(subprojectsDir)
      .filter((name) => name.endsWith(".wrap"))
      .sort()
      .slice(0, MAX_MESON_WRAPS);
  } catch {
    return provided;
  }
  for (const wrapFile of wrapFiles) {
    // A regular file only: a FIFO named *.wrap would block a plain read.
    const text = readRegularTextFile(
      join(subprojectsDir, wrapFile),
      MAX_MESON_WRAP_BYTES,
    );
    if (text === undefined) {
      continue;
    }
    // Section and key names come from the scanned file, so neither table may
    // inherit from Object.prototype: `[__proto__]` would otherwise name it.
    const sections = Object.create(null);
    let section = "";
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#") || line.startsWith(";")) {
        continue;
      }
      if (line.startsWith("[") && line.endsWith("]")) {
        section = line.slice(1, -1).trim();
        sections[section] = sections[section] || Object.create(null);
        continue;
      }
      const equals = line.indexOf("=");
      if (equals <= 0 || !section) {
        continue;
      }
      sections[section][line.slice(0, equals).trim()] = line
        .slice(equals + 1)
        .trim();
    }
    const body = sections["wrap-file"] || sections["wrap-git"] || {};
    let version;
    let source;
    let revision;
    if (body.wrapdb_version) {
      const dash = body.wrapdb_version.lastIndexOf("-");
      version = upstreamVersionOf(
        dash > 0 ? body.wrapdb_version.slice(0, dash) : body.wrapdb_version,
      );
      revision = dash > 0 ? body.wrapdb_version.slice(dash + 1) : undefined;
      if (revision?.length > MAX_MESON_WRAP_VERSION_LENGTH) {
        revision = undefined;
      }
      source = "wrapdb_version";
    }
    if (!version && sections["wrap-file"]) {
      version =
        versionFromArchiveName(body.directory) ||
        versionFromArchiveName(body.source_filename);
      source = version ? "directory" : undefined;
    }
    if (!version && sections["wrap-git"]) {
      version = upstreamVersionOf(body.revision);
      source = version ? "revision" : undefined;
    }
    if (!version) {
      continue;
    }
    const wrap = wrapFile.slice(0, -".wrap".length);
    const entry = { wrap, version, source, ...(revision ? { revision } : {}) };
    const names = new Set([wrap.toLowerCase()]);
    const provide = sections.provide || {};
    for (const [key, value] of Object.entries(provide)) {
      if (key === "dependency_names" || key === "program_names") {
        for (const name of value.split(",")) {
          if (name.trim()) {
            names.add(name.trim().toLowerCase());
          }
        }
      } else {
        names.add(key.toLowerCase());
      }
    }
    for (const name of names) {
      if (!provided.has(name)) {
        provided.set(name, entry);
      }
    }
  }
  return provided;
}

/**
 * The wraps read so far in this run, by the real path of their subprojects
 * directory. Every meson file of a directory, and every directory whose
 * `subprojects` links to the same place, shares one read: the limits in
 * {@link readMesonWraps} bound one call, and the number of calls is set by the
 * scanned tree.
 */
let mesonWrapsByDirectory = new Map();

/**
 * Discard the wraps read in this run. Tests only.
 */
export function resetMesonWrapsCache() {
  mesonWrapsByDirectory = new Map();
}

registerRunReset("meson:wraps", resetMesonWrapsCache);

/**
 * Read the wraps of a subprojects directory once per run.
 *
 * @param {string} subprojectsDir path of the subprojects directory
 * @param {string} [scanRoot] directory the subprojects directory must resolve
 *   inside; unbounded when not given
 * @returns {Map<string, {wrap: string, version: string, source: string, revision?: string}>}
 *   as {@link readMesonWraps}; empty when the directory does not exist or
 *   links out of scanRoot
 */
function readMesonWrapsOnce(subprojectsDir, scanRoot) {
  if (
    scanRoot &&
    !followsExternalSymlinks() &&
    !realPathWithin(subprojectsDir, scanRoot)
  ) {
    return new Map();
  }
  let realDir;
  try {
    realDir = realpathSync(subprojectsDir);
  } catch {
    return new Map();
  }
  let wraps = mesonWrapsByDirectory.get(realDir);
  if (!wraps) {
    wraps = readMesonWraps(realDir);
    mesonWrapsByDirectory.set(realDir, wraps);
  }
  return wraps;
}

/**
 * Parse a CMake-like build file (CMakeLists.txt, meson.build, etc.) and extract the
 * parent component and list of dependency packages.
 *
 * Handles `set`, `project`, `find_package`, `find_library`, `find_dependency`,
 * `find_file` and `dependency()` directives (CMake command names in any case),
 * and, for CMake files, the dependencies downloaded at configure time by
 * `FetchContent_Declare`, `ExternalProject_Add` and `CPMAddPackage`.
 * Uses the MesonWrapDB to improve name resolution confidence.
 *
 * @param {string} cmakeListFile Path to the CMake-like build file
 * @param {string} pkgType PackageURL type to assign to extracted packages (e.g. `"generic"`)
 * @param {Object} options CLI options; may contain `projectGroup`, `projectName`, and `projectVersion`,
 *   and `scanRoot`, the directory being scanned, which a meson `subprojects`
 *   directory must then resolve inside
 * @returns {{ parentComponent: Object, pkgList: Object[] }}
 */
export function parseCmakeLikeFile(cmakeListFile, pkgType, options = {}) {
  const rawData = readFileSync(cmakeListFile, { encoding: "utf-8" });
  // The wraps a meson project ships pin the versions of the subprojects its
  // dependency() calls fall back to.
  const mesonWraps = basename(cmakeListFile).startsWith("meson")
    ? readMesonWrapsOnce(
        join(dirname(cmakeListFile), "subprojects"),
        options.scanRoot,
      )
    : new Map();
  let cmakeListData = rawData;
  const pkgList = [];
  const pkgAddedMap = {};
  const versionSpecifiersMap = {};
  const versionsMap = {};
  let parentComponent = {};
  const templateValues = new Map();
  // The parent component is built the same way whether its name and version
  // came from the parsed project() command or from the line loop below.
  const toParentComponent = (parentName, parentVersion) => {
    const component = {
      group: options.projectGroup || "",
      name: parentName,
      version: parentVersion || options.projectVersion || "",
      type: "application",
    };
    const purl = tryBuildPurl({
      type: pkgType,
      namespace: component.group || null,
      name: component.name,
      version: component.version || null,
      subpath: null,
    });
    // A project() name that cannot form a purl leaves the parent unset
    // rather than aborting the scan.
    if (!purl) {
      thoughtLog(
        `Skipping the parent component ${component.name} because its name does not form a valid purl.`,
      );
      return {};
    }
    component["purl"] = purl;
    component["bom-ref"] = decodeURIComponent(purl);
    return component;
  };
  // A dependency fetched at configure time is the same package a find_package()
  // of the same name asks for: the fetched component, with its source and pin,
  // stands for both.
  const fetchedNames = new Set();
  if (!basename(cmakeListFile).startsWith("meson")) {
    const fetchedRefs = new Set();
    for (const dep of cmakeFetchDependencies(rawData)) {
      const component = cmakeFetchDependencyComponent(dep, cmakeListFile);
      if (fetchedRefs.has(component["bom-ref"])) {
        continue;
      }
      fetchedRefs.add(component["bom-ref"]);
      fetchedNames.add(dep.name.toLowerCase());
      pkgList.push(component);
    }
    // A project() call may span several lines, which the line loop below
    // cannot rejoin, so the parent name and version are read from the parsed
    // commands instead. The first argument is the project name and the
    // VERSION keyword is followed by the version.
    const commands = parseCmakeCommands(rawData);
    const variables = cmakeSetVariables(commands);
    const projectCommand = commands.find(
      (command) => command.name === "project",
    );
    if (projectCommand?.args.length) {
      const args = projectCommand.args.map((arg) =>
        expandCmakeVariables(arg, variables),
      );
      const parentName = args[0].replace(":", "").trim();
      let parentVersion;
      const versionIndex = args.findIndex(
        (arg) => arg.toLowerCase() === "version",
      );
      if (versionIndex > -1 && args.length > versionIndex + 1) {
        parentVersion = args[versionIndex + 1];
      }
      // A `${VAR}` that no `set()` in this file defines stays literal. It is
      // not a version, and percent-encoding it into a purl publishes the
      // variable name as the version, so the field is left empty instead.
      // CMakeCache.txt carries the evaluated value when a build tree exists.
      if (parentVersion?.includes("$")) {
        parentVersion = undefined;
      }
      if (parentName.length && !parentName.includes("$")) {
        parentComponent = toParentComponent(parentName, parentVersion);
      }
    }
  }
  cmakeListData = cmakeListData
    .replace(/^ {2}/g, "")
    .replace(/\(\r\n/g, "(")
    .replace(/\(\n/g, "(")
    .replace(/,\r\n/g, ",")
    .replace(/,\n/g, ",");
  cmakeListData.split("\n").forEach((l) => {
    l = l.replaceAll("\r", "").trim();
    if (l === "\n" || l.startsWith("#")) {
      return;
    }
    const group = "";
    const path = undefined;
    const name_list = [];
    // CMake command names are case-insensitive: `PROJECT(...)` and
    // `Find_Package(...)` are the same commands as their lower-case spellings.
    const openParen = l.indexOf("(");
    const command =
      openParen > 0 ? l.slice(0, openParen).trim().toLowerCase() : "";
    let commandArgs = openParen > 0 ? l.slice(openParen + 1) : "";
    if (command === "set") {
      const tmpA = commandArgs.replace(")", "").trim().split(" ");
      if (tmpA && tmpA.length === 2) {
        templateValues.set(tmpA[0], tmpA[1]);
      }
    } else if (command === "project" && !Object.keys(parentComponent).length) {
      // The references the line holds are looked up, rather than every variable
      // of the file being tried on every project() line that has no name yet.
      commandArgs = expandCmakeVariables(
        commandArgs,
        templateValues,
        MAX_CMAKE_PROJECT_ARGS_LENGTH,
      );
      const tmpB = commandArgs
        .trim()
        .replace(/["']/g, "")
        .replace(/ /g, ",")
        .split(")")[0]
        .split(",")
        .filter((v) => v.length > 1);
      const parentName = tmpB.length > 0 ? tmpB[0].replace(":", "").trim() : "";
      let parentVersion;
      // In case of meson.build we can find the version number after the word version
      // thanks to our replaces and splits
      const versionIndex = tmpB.findIndex(
        (v) => v?.toLowerCase() === "version",
      );
      if (versionIndex > -1 && tmpB.length > versionIndex) {
        parentVersion = tmpB[versionIndex + 1];
      }
      // A `${VAR}` that no `set()` in this file defines stays literal. It is
      // not a version, and percent-encoding it into a purl publishes the
      // variable name as the version, so the field is left empty instead.
      // CMakeCache.txt carries the evaluated value when a build tree exists.
      if (parentVersion?.includes("$")) {
        parentVersion = undefined;
      }
      if (parentName?.length && !parentName.includes("$")) {
        parentComponent = toParentComponent(parentName, parentVersion);
      }
    } else if (CMAKE_FIND_COMMANDS.has(command)) {
      let tmpB = commandArgs
        .split(")")[0]
        .split(" ")
        .map((v) => cmakeUnquotedArg(v));
      tmpB = tmpB.filter(
        (v) =>
          !CMAKE_FIND_KEYWORDS.has(v) &&
          !v.includes("$") &&
          !v.startsWith("CMAKE_") &&
          v.length,
      );
      // find_package(Catch2)
      // find_package(GTest REQUIRED)
      // find_package(Boost 1.79 COMPONENTS date_time)
      // find_library(PTHREADPOOL_LIB pthreadpool REQUIRED)
      // find_library and find_file name the cache variable that receives the
      // result in their first argument, so that argument is a destination
      // rather than a package. Every other command in this list opens with a
      // package name, including names such as `ZLIB` that read like a
      // variable.
      // Their names are the values after NAMES, or else the one argument after
      // the variable; the remaining arguments are search paths and options.
      if (command === "find_library" || command === "find_file") {
        const tokens = commandArgs
          .split(")")[0]
          .split(" ")
          .map((v) => cmakeUnquotedArg(v))
          .filter((v) => v.length);
        const namesAt = tokens.indexOf("NAMES");
        let names = tokens.slice(1, 2);
        if (namesAt > -1) {
          names = [];
          for (const token of tokens.slice(namesAt + 1)) {
            if (CMAKE_FIND_KEYWORDS.has(token)) {
              break;
            }
            names.push(token);
          }
        }
        tmpB = names.filter((v) => !v.includes("$") && !v.startsWith("CMAKE_"));
      }
      if (tmpB.length) {
        const working_name = tmpB[0];
        name_list.push(working_name);
        // find_dependency forwards its arguments to find_package
        // (CMakeFindDependencyMacro), so the first argument is the package and
        // a numeric second argument is its version; no argument after that
        // becomes a component.
        if (
          (command === "find_package" || command === "find_dependency") &&
          tmpB.length > 1
        ) {
          if (
            /^\d+/.test(tmpB[1]) &&
            !tmpB[1].includes("${") &&
            !tmpB[1].startsWith("@")
          ) {
            versionsMap[working_name] = tmpB[1];
          }
        } else {
          for (const n of tmpB) {
            if (n.match(/^\d/)) {
              continue;
            }
            if (n.includes(_sep)) {
              if (n.includes(".so") || n.includes(".a") || n.includes(".dll")) {
                name_list.push(basename(n));
              }
            } else {
              name_list.push(n);
            }
          }
        }
      }
    } else if (l.includes("dependency(")) {
      if (!l.includes("_dependency") && !l.includes(".dependency")) {
        const depMatch = l.match(/dependency\(\s*['"]?([^'",)\s]+)['"]?/);
        const depName = depMatch?.[1]?.trim();
        if (depName) {
          name_list.push(depName);
          const versionMatch = l.match(/version\s*:\s*['"]?([^'",)\s]+)['"]?/);
          const depVersion = versionMatch?.[1]?.trim();
          if (depVersion) {
            if (depVersion.includes(">") || depVersion.includes("<")) {
              // We have a version specifier
              versionSpecifiersMap[depName] = depVersion;
            } else if (
              /^\d+/.test(depVersion) &&
              !depVersion.includes("${") &&
              !depVersion.startsWith("@")
            ) {
              // We have a valid version
              versionsMap[depName] = depVersion;
            }
          }
        }
      }
    }
    for (let n of name_list) {
      const props = [];
      let confidence = 0;
      let wrapReference;
      if (
        n &&
        n.length > 1 &&
        !pkgAddedMap[n] &&
        !fetchedNames.has(n.toLowerCase()) &&
        !n.startsWith(_sep) &&
        !n.startsWith("@")
      ) {
        n = n.replace(/"/g, "");
        const scrapedName = n;
        // Can this be replaced with a db lookup?
        for (const wrapkey of Object.keys(mesonWrapDB)) {
          const awrap = mesonWrapDB[wrapkey];
          if (
            awrap.PkgProvides.includes(n) ||
            awrap.PkgProvides.includes(n.toLowerCase())
          ) {
            // Use the new name
            n = wrapkey;
            wrapReference = wrapDbReference(awrap);
            props.push({ name: "cdx:meson:wrapdb:wrap", value: wrapkey });
            if (awrap.analyzed_version) {
              props.push({
                name: "cdx:meson:wrapdb:latestVersion",
                value: awrap.analyzed_version,
              });
            }
            props.push({
              name: "internal:PkgProvides",
              value: awrap.PkgProvides.join("|"),
            });
            // Our confidence has improved from 0 since there is a matching wrap so we know the correct name
            // and url. We lack the version details.
            confidence = 0.5;
            break;
          }
        }
        // A wrap match renames the package, so the same directive reached under
        // its scraped name and under its wrap name describe one component. Both
        // spellings are remembered to keep the second arrival out of the list.
        if (pkgAddedMap[n]) {
          pkgAddedMap[scrapedName] = true;
          continue;
        }
        // The version maps are keyed by the name the directive spelled, which a
        // wrap match has since replaced, so the scraped name is the fallback.
        const versionSpecifier =
          versionSpecifiersMap[n] || versionSpecifiersMap[scrapedName];
        let version = versionsMap[n] || versionsMap[scrapedName] || "";
        const localWrap =
          mesonWraps.get(scrapedName.toLowerCase()) ||
          mesonWraps.get(n.toLowerCase());
        if (localWrap && !version) {
          version = localWrap.version;
          props.push({ name: "cdx:meson:wrap", value: localWrap.wrap });
          props.push({
            name: "cdx:meson:wrap:versionSource",
            value: localWrap.source,
          });
          if (localWrap.revision) {
            props.push({
              name: "cdx:meson:wrap:revision",
              value: localWrap.revision,
            });
          }
          // A pinned wrap is a stronger identity than a name match alone.
          confidence = Math.max(confidence, 0.7);
        }
        if (versionSpecifier) {
          props.push({
            name: "cdx:build:versionSpecifiers",
            value: versionSpecifier,
          });
        }
        const purl = tryBuildPurl({
          type: pkgType,
          namespace: group || null,
          name: n,
          version: version || null,
          subpath: path || null,
        });
        // A name that cannot form a purl is skipped rather than aborting the
        // scan. Both spellings are marked as seen so a repeated bad name is
        // logged once.
        if (!purl) {
          thoughtLog(
            `Skipping a CMake dependency named ${scrapedName} because its name does not form a valid purl.`,
            { file: cmakeListFile },
          );
          pkgAddedMap[n] = true;
          pkgAddedMap[scrapedName] = true;
          continue;
        }
        const apkg = {
          name: n,
          version,
          type: pkgType,
          purl,
          evidence: {
            identity: {
              field: "purl",
              confidence,
              methods: [
                {
                  technique: "source-code-analysis",
                  confidence: 0.5,
                  value: `Filename ${cmakeListFile}`,
                },
              ],
            },
          },
          properties: props,
        };
        if (wrapReference) {
          apkg.externalReferences = [wrapReference];
        }
        apkg["bom-ref"] = decodeURIComponent(apkg["purl"]);
        pkgList.push(apkg);
        pkgAddedMap[n] = true;
        pkgAddedMap[scrapedName] = true;
      }
    }
  });
  return {
    parentComponent,
    pkgList,
  };
}

/**
 * Parse an atom C/C++ usage-slice report into per-file package usage data.
 *
 * Walks the `objectSlices` of an atom report, collecting resolved method names
 * and full names per source file while skipping include globals and compiler
 * internals.
 *
 * @param {object} sliceData Parsed atom usage-slice report.
 * @returns {Object<string, Set<string>>|undefined} Map of file name to the set
 *   of used symbols, or undefined when sliceData is empty.
 */
export function parseCUsageSlice(sliceData) {
  if (!sliceData) {
    return undefined;
  }
  const usageData = {};
  const objectSlices = sliceData.objectSlices || [];
  for (const slice of objectSlices) {
    // One malformed slice must not cost the slices after it.
    try {
      const fileName = slice?.fileName || "";
      const isInclude = (slice?.code || "").startsWith("#include");
      if (
        (!fileName && !isInclude) ||
        fileName.startsWith("<includes") ||
        fileName.startsWith("<global") ||
        fileName.includes("__")
      ) {
        continue;
      }
      const allLines = (fileName && usageData[fileName]) || new Set();
      if (slice.fullName && slice.fullName.length > 3) {
        if (isInclude) {
          // an included file keeps the symbols already recorded for it
          usageData[slice.fullName] = usageData[slice.fullName] || new Set();
        } else {
          allLines.add(slice.fullName);
        }
      }
      for (const ausage of slice.usages || []) {
        const calls = (ausage?.invokedCalls || []).concat(
          ausage?.argToCalls || [],
        );
        for (const acall of calls) {
          const resolvedMethod = acall?.resolvedMethod;
          if (resolvedMethod && !resolvedMethod.includes("->")) {
            allLines.add(resolvedMethod);
          }
        }
      }
      if (fileName && allLines.size) {
        usageData[fileName] = allLines;
      }
    } catch (err) {
      thoughtLog("Skipping a C usage slice that could not be read.", {
        error: err?.message,
      });
    }
  }
  return usageData;
}

/**
 * The build hash cargo appends to dep-info file and directory names: a hyphen
 * followed by sixteen lowercase hex characters.
 */
const cargoDepInfoHashSuffix = /-[0-9a-f]{16}$/;

/**
 * Strip the trailing `-<hash16>` build hash from a cargo dep-info file or
 * directory name. `unicode_ident-48f6b0cff4e40796` becomes `unicode_ident`,
 * and the strip is anchored on the hash so the hyphenated directory
 * `proc-macro2-f6573390390f0fc6` becomes `proc-macro2` rather than `proc`. A
 * name that is nothing but the hash is returned unchanged, because an empty
 * name would match every package.
 *
 * @param {String} name File or directory name cargo wrote
 *
 * @returns {String} The name without its build hash
 */
function stripCargoDepInfoHash(name) {
  const stripped = name.replace(cargoDepInfoHashSuffix, "");
  return stripped || name;
}

/**
 * Whether a path segment is one of cargo's sixteen-character lowercase hex
 * build hashes.
 *
 * @param {String} segment A single path segment
 *
 * @returns {boolean} true for a hash segment
 */
function isCargoDepInfoHash(segment) {
  return /^[0-9a-f]{16}$/.test(segment);
}

/**
 * The cargo home candidates a dep-info source path may sit under, with
 * separators normalized for matching: `$CARGO_HOME` when it is set and the
 * default `~/.cargo`. Both are kept, because a dep-info file can predate a
 * later `CARGO_HOME` change. Sources are never recognised by a literal
 * `.cargo` path segment, which a relocated cargo home does not have.
 *
 * @returns {String[]} Absolute cargo home directories in matching form
 */
function cargoHomeCandidates() {
  const homes = [];
  const configuredHome = readEnvironmentVariable("CARGO_HOME");
  if (configuredHome) {
    homes.push(configuredHome);
  }
  homes.push(join(homedir(), ".cargo"));
  return homes
    .map((home) => stripTrailingSlashes(resolve(home).replaceAll(_sep, "/")))
    .filter((home, index, all) => home && all.indexOf(home) === index);
}

/**
 * Whether a path equals or sits inside a directory, both already carrying `/`
 * separators. Windows paths compare without regard to case, like the file
 * system itself does.
 *
 * @param {String} pathValue Path with `/` separators
 * @param {String} dir Directory with `/` separators
 *
 * @returns {boolean} true when the path is the directory or inside it
 */
function pathIsInside(pathValue, dir) {
  const left = isWin ? pathValue.toLowerCase() : pathValue;
  const right = isWin ? dir.toLowerCase() : dir;
  return left === right || left.startsWith(`${right}/`);
}

/**
 * Put a source path a dep-info file records into the form the BOM keeps.
 * Sources under a cargo home are re-based onto the machine-independent
 * `.cargo/registry/...` and `.cargo/git/...` spelling, so no absolute path
 * with a user name in it reaches a component. Anything else keeps the path
 * rustc wrote, or becomes relative to the crate root when that root is known,
 * so a workspace source is never turned into a `.cargo/` path that exists
 * nowhere.
 *
 * rustc writes a source of the workspace it builds relative to that
 * workspace, and a source of a path dependency outside of it as an absolute
 * path. With the source roots known, a relative path is first located below
 * its workspace, so both spellings of one file give the same result.
 *
 * @param {String} sourcePath Source path, separators already normalized to `/`
 * @param {String[]} cargoHomes Cargo home candidates in matching form
 * @param {String[]} crateRoots Directories in matching form; a source is
 *   recorded relative to the first one that holds it
 * @param {String[]} sourceRoots Workspace roots in matching form a relative
 *   source path can start from
 *
 * @returns {String} The path to record
 */
function normalizeCargoSourcePath(
  sourcePath,
  cargoHomes,
  crateRoots,
  sourceRoots,
) {
  for (const home of cargoHomes) {
    if (pathIsInside(sourcePath, home)) {
      return `.cargo/${sourcePath.slice(home.length + 1)}`;
    }
  }
  const locatedPath = locateCargoSource(sourcePath, sourceRoots);
  if (isAbsolute(locatedPath)) {
    for (const crateRoot of crateRoots) {
      if (pathIsInside(locatedPath, crateRoot)) {
        return locatedPath.slice(crateRoot.length + 1);
      }
    }
  }
  return sourcePath;
}

/**
 * Find the absolute path of a source that rustc recorded relative to a
 * workspace root. With several candidate roots, as when workspaces share one
 * target directory, the first one that has the file is used.
 *
 * @param {String} sourcePath Source path with `/` separators
 * @param {String[]} sourceRoots Candidate workspace roots in matching form
 *
 * @returns {String} The absolute path, or the given path when it is absolute
 *   already or belongs to no candidate
 */
function locateCargoSource(sourcePath, sourceRoots) {
  if (!sourceRoots.length || isAbsolute(sourcePath)) {
    return sourcePath;
  }
  const candidates = sourceRoots.map((root) =>
    normalizeDepInfoPath(`${root}/${sourcePath}`),
  );
  if (candidates.length === 1) {
    return candidates[0];
  }
  return candidates.find((file) => safeExistsSync(file)) || sourcePath;
}

/**
 * Put a directory into the form dep-info source paths are matched in: with
 * `/` separators and without a trailing one.
 *
 * @param {String} directory Directory path
 * @returns {String} The directory in matching form
 */
function cargoMatchingPath(directory) {
  return stripTrailingSlashes(String(directory).replaceAll(_sep, "/"));
}

/**
 * Collapse `.` and `..` in a dep-info source path, keeping a leading `//`
 * that names a Windows UNC share, which `posix.normalize` would reduce to `/`.
 *
 * @param {string} sourcePath Path with `/` separators
 * @returns {string} Normalized path
 */
function normalizeDepInfoPath(sourcePath) {
  const normalized = posix.normalize(sourcePath);
  return sourcePath.startsWith("//") && !normalized.startsWith("//")
    ? `/${normalized}`
    : normalized;
}

/**
 * Function to parse the .d make files rustc writes beside its artifacts.
 *
 * The key is the crate name the file name carries: the `.d` extension and a
 * trailing `-<hash16>` build hash are stripped, so `zstd_sys-<hash16>.d`
 * yields `zstd_sys` and `build_script_build.d` yields `build_script_build`
 * instead of the shared `build_script_build.d` key every build script used to
 * overwrite. Turning the crate name into its package name is the caller's
 * job; see collectCargoDepInfoFiles.
 *
 * Only the bare `path:` rule per prerequisite is read, not the target rules,
 * because the target rules repeat the same paths space-separated and a path
 * with a space in it cannot be split reliably.
 *
 * @param {String} dfile .d file path
 * @param {Object} [context] Optional context
 * @param {String|String[]} [context.crateRoot] Crate root directory; absolute
 *   sources under it are recorded relative to it. With several directories,
 *   the first one that holds the source is used.
 * @param {String[]} [context.sourceRoots] Workspace roots a relative source
 *   path can start from. Such a path is located below its workspace first, and
 *   then recorded relative to the crate root like an absolute one.
 *
 * @returns {Object} pkgFilesMap Object with crate name and list of files
 */
export function parseMakeDFile(dfile, context = {}) {
  const pkgFilesMap = {};
  const dData = readFileSync(dfile, { encoding: "utf-8" });
  const pkgName = stripCargoDepInfoHash(basename(dfile).replace(/[.]d$/, ""));
  const crateRoots = [context.crateRoot || []].flat().map(cargoMatchingPath);
  const sourceRoots = (context.sourceRoots || []).map(cargoMatchingPath);
  const cargoHomes = cargoHomeCandidates();
  const filesList = new Set();
  // rustc separates the paths with `\` on Windows and ends each rule with a
  // colon on every platform. It escapes a space in a path as `\ `, which is
  // undone before the separators are converted.
  for (const rawLine of dData.split("\n")) {
    const line = rawLine
      .replaceAll("\r", "")
      .replaceAll("\\ ", " ")
      .replaceAll("\\", "/");
    if (!line.endsWith(".rs:")) {
      continue;
    }
    // A source pulled in through `include!` or `#[path]` is recorded as the
    // compiler resolved it, `src/../build/macros.rs`, while the build script
    // that compiles the same file records `build/macros.rs`. Without the
    // `..` collapsed, one file becomes two identical file components once
    // the paths are shortened, and `components` fails uniqueItems.
    filesList.add(
      normalizeCargoSourcePath(
        normalizeDepInfoPath(line.slice(0, -1)),
        cargoHomes,
        crateRoots,
        sourceRoots,
      ),
    );
  }
  pkgFilesMap[pkgName] = Array.from(filesList);
  return pkgFilesMap;
}

/**
 * Map a crate name to the package name the lock file uses. `cargo metadata`
 * is exact, including renames declared with `[lib] name = ...`. Without it,
 * the known package names decide: rustc replaces `-` with `_` in artifact
 * file names, so the owning package is the known one whose name normalizes
 * to the crate name. Nothing is guessed when no package names are known,
 * because a package such as `encoding_rs` spells its crate name with a real
 * underscore.
 *
 * @param {String} crateName Crate name from a dep-info file name
 * @param {Map<string, string>} crateToPackage Crate to package names from
 *   `cargo metadata`
 * @param {Set<string>} [knownPackages] Package names the scan resolved
 *
 * @returns {String} The package name to key the dep-info under
 */
function mapCargoCrateToPackage(crateName, crateToPackage, knownPackages) {
  if (crateToPackage.has(crateName)) {
    return crateToPackage.get(crateName);
  }
  if (!knownPackages?.size) {
    return crateName;
  }
  const normalizedName = crateName.replace(/_/g, "-");
  return knownPackages.has(normalizedName) ? normalizedName : crateName;
}

/**
 * Attribute one dep-info file to the package that owns it.
 *
 * Rust 1.100 groups build output under `build/<package>/<hash16>/out/`, and
 * the package directory carries the Cargo.lock name, hyphens included, which
 * is why the owner comes from the directory rather than the file name cargo
 * no longer treats as the place for the hash. Older toolchains write
 * `build/<package>-<hash16>/build_script_build-<hash16>.d` for a build script
 * and `deps/<crate>-<hash16>.d` for a library, where the crate name needs the
 * mapping to become the package name. Both layouts must keep working, because
 * a build directory can hold artefacts from several toolchains.
 *
 * @param {String} dfile .d file path
 * @param {Map<string, string>} crateToPackage Crate to package names from
 *   `cargo metadata`
 * @param {Set<string>} [knownPackages] Package names the scan resolved
 *
 * @returns {String} The package name to key the dep-info under
 */
function cargoDepInfoOwner(dfile, crateToPackage, knownPackages) {
  const segments = String(dfile).replaceAll("\\", "/").split("/");
  const fileName = segments[segments.length - 1];
  const crateName = stripCargoDepInfoHash(fileName.replace(/[.]d$/, ""));
  for (let i = segments.length - 2; i >= 0; i--) {
    if (segments[i] !== "build") {
      continue;
    }
    const following = segments.length - i - 1;
    // Rust 1.100 layout: build/<package>/<hash16>/out/<file>, with the
    // profile directory in front of `build` and any nesting after `out`.
    if (
      following >= 4 &&
      segments[i + 3] === "out" &&
      isCargoDepInfoHash(segments[i + 2])
    ) {
      return segments[i + 1];
    }
    // Pre-1.100 layout: build/<package>-<hash16>/build_script_build-<hash16>.d
    if (following === 2) {
      const owner = stripCargoDepInfoHash(segments[i + 1]);
      if (owner !== segments[i + 1]) {
        return owner;
      }
    }
  }
  return mapCargoCrateToPackage(crateName, crateToPackage, knownPackages);
}

/**
 * Build the lookup that names the workspaces a dep-info file can come from.
 *
 * cargo builds each workspace in its own directory unless `CARGO_TARGET_DIR`
 * or a `build-dir` setting makes several share one. The nearest build
 * directory above the file decides, and among workspaces that share it, or
 * when no build directory holds the file, those that have the owning package
 * as a member.
 *
 * @param {Array<{root: string, buildDirectories: string[], members: Set<string>}>} workspaces
 *   Workspaces of the scan
 *
 * @returns {(dfile: string, owner: string) => string[]} Lookup from a dep-info
 *   file and its owning package to candidate workspace roots
 */
function createCargoWorkspaceLookup(workspaces) {
  const directoryKey = (directory) =>
    isWin ? directory.toLowerCase() : directory;
  const byBuildDirectory = new Map();
  const byMember = new Map();
  const add = (index, key, workspace) => {
    if (!index.has(key)) {
      index.set(key, new Set());
    }
    index.get(key).add(workspace);
  };
  for (const workspace of workspaces) {
    for (const directory of workspace.buildDirectories) {
      add(byBuildDirectory, directoryKey(resolve(directory)), workspace);
    }
    for (const member of workspace.members) {
      add(byMember, member, workspace);
    }
  }
  return (dfile, owner) => {
    const members = byMember.get(owner);
    let directory = dirname(resolve(dfile));
    let builders = byBuildDirectory.get(directoryKey(directory));
    while (!builders && dirname(directory) !== directory) {
      directory = dirname(directory);
      builders = byBuildDirectory.get(directoryKey(directory));
    }
    let candidates = [...(builders || members || [])];
    if (candidates.length > 1 && members) {
      const owning = candidates.filter((workspace) => members.has(workspace));
      candidates = owning.length ? owning : candidates;
    }
    return candidates.map((workspace) => workspace.root);
  };
}

/**
 * Collect the dep-info files a scan found into a map keyed by package name,
 * which is the key `parseCargoData` and `parseCargoTomlData` look up.
 *
 * A package owns several dep-info files: a proc macro compiled for the build
 * host as well as the target, a library plus its build script, or two feature
 * sets. Their source lists are unioned, not overwritten, and the dep-info of
 * a build script lands on the package its directory names. When a known
 * package set is given, dep-info that resolves to no known package is stale
 * output of an earlier build in the same directory and is dropped.
 *
 * @param {Array<string>} makeDFiles .d file paths
 * @param {Object} [context] Collection context
 * @param {Map<string, string>} [context.crateToPackage] Crate to package
 *   names from `cargo metadata`
 * @param {Set<string>|Array<string>} [context.knownPackages] Package names
 *   the scan resolved
 * @param {String|String[]} [context.crateRoot] Crate root directories passed
 *   through to parseMakeDFile
 * @param {Array<{root: string, buildDirectories: string[], members: Set<string>}>} [context.workspaces]
 *   Workspaces of the scan, with the directories cargo builds each one in and
 *   the package names of its members. A source path that is relative to its
 *   workspace root is resolved through them.
 *
 * @returns {Object} pkgFilesMap Object with package name and list of files
 */
export function collectCargoDepInfoFiles(makeDFiles, context = {}) {
  const crateToPackage =
    context.crateToPackage instanceof Map ? context.crateToPackage : new Map();
  const knownPackages = context.knownPackages
    ? new Set(context.knownPackages)
    : undefined;
  const sourceRootsOf = createCargoWorkspaceLookup(context.workspaces || []);
  const filesByOwner = new Map();
  for (const dfile of makeDFiles || []) {
    const owner = cargoDepInfoOwner(dfile, crateToPackage, knownPackages);
    if (!owner || (knownPackages && !knownPackages.has(owner))) {
      continue;
    }
    const [fileList] = Object.values(
      parseMakeDFile(dfile, {
        crateRoot: context.crateRoot,
        sourceRoots: sourceRootsOf(dfile, owner),
      }),
    );
    if (!fileList?.length) {
      continue;
    }
    // One set per owner, so a file costs its own entries and not a copy of
    // everything collected for the owner before it.
    let ownerFiles = filesByOwner.get(owner);
    if (!ownerFiles) {
      ownerFiles = new Set();
      filesByOwner.set(owner, ownerFiles);
    }
    for (const file of fileList) {
      ownerFiles.add(file);
    }
  }
  const pkgFilesMap = {};
  for (const [owner, ownerFiles] of filesByOwner) {
    pkgFilesMap[owner] = Array.from(ownerFiles);
  }
  return pkgFilesMap;
}

/**
 * Pods whose `:git` source in Podfile.lock is not a web URL, such as an ssh
 * remote or a local path. Their podspec cannot be fetched, and a spec
 * repository pod of the same name and version may be a different project, so
 * the full scan leaves them with what the lockfile says.
 *
 * @type {WeakSet<object>}
 */
const podsWithoutWebGitSource = new WeakSet();

/**
 * Whether a Podfile.lock `:git` value is a web URL whose raw podspec can be
 * requested. The test is case-sensitive, like the `http` prefix test in
 * fullScanCocoaPod.
 *
 * @param {unknown} gitSource `:git` value from the lockfile
 * @returns {boolean} true for an http or https URL
 */
function isWebGitSource(gitSource) {
  return (
    typeof gitSource === "string" &&
    (gitSource.startsWith("https://") || gitSource.startsWith("http://"))
  );
}

/**
 * Resolve a path a lockfile names against the lockfile's directory, refusing
 * absolute paths and any that leave the scanned directory. The value comes
 * from the scanned project, so it must not steer the scan at files outside
 * it. The bound is the scan root, not the lockfile's directory: a React
 * Native `ios/Podfile` names its pods as `../node_modules/...`.
 *
 * @param {String} projectPath Directory of the Podfile.lock
 * @param {String} value Path as the lockfile writes it
 * @param {String} [scanRoot] Directory the scan was asked for; the lockfile's
 *   directory when not given
 * @returns {String|undefined} The resolved path, or undefined when refused
 */
function resolveInsideScan(projectPath, value, scanRoot = projectPath) {
  if (typeof value !== "string" || !value.length) {
    return undefined;
  }
  if (
    isAbsolute(value) ||
    /^[a-zA-Z]:[\\/]/.test(value) ||
    value.startsWith("\\\\")
  ) {
    return undefined;
  }
  const resolved = resolve(projectPath, value);
  const back = relative(resolve(scanRoot), resolved);
  if (back.startsWith("..") || isAbsolute(back)) {
    return undefined;
  }
  return resolved;
}

/**
 * Whether a pod name can be used as a file name. Pod names come from the
 * lockfile and are joined onto directories.
 *
 * @param {String} podName Root pod name
 * @returns {Boolean}
 */
function isSafePodFileName(podName) {
  return (
    typeof podName === "string" &&
    podName.length > 0 &&
    !podName.includes("/") &&
    !podName.includes("\\") &&
    !podName.includes("\0") &&
    podName !== "." &&
    podName !== ".."
  );
}

/**
 * Whether an entry of the PODS section names a pod: either the text of a pod
 * without dependencies, or a map from that text to the list of dependencies.
 *
 * @param {unknown} entry Entry of the parsed PODS section
 * @returns {boolean} true when the entry can be read
 */
function isPodEntry(entry) {
  if (typeof entry === "string") {
    return true;
  }
  const lists =
    entry && typeof entry === "object" && !Array.isArray(entry)
      ? Object.values(entry)
      : [];
  return (
    lists.length > 0 &&
    lists.every(
      (list) =>
        Array.isArray(list) && list.every((pod) => typeof pod === "string"),
    )
  );
}

/**
 * Parse the contents of a 'Podfile.lock'
 *
 * @param {Object} podfileLock The content of the podfile.lock as an Object
 * @param {String} projectPath The path to the project root
 * @param {String} [scanRoot] Directory the scan was asked for. Local `:path`
 *   and `:podspec` sources outside it, and local podspecs that link out of it,
 *   are not read. Defaults to projectPath.
 * @returns {Map} Map of all dependencies with their direct dependencies
 */
export async function parsePodfileLock(podfileLock, projectPath, scanRoot) {
  const dependencies = new Map();
  // A Podfile without pods leaves a lock file without a PODS section
  const listedPods = podfileLock["PODS"] ?? [];
  const pods = Array.isArray(listedPods) ? listedPods.filter(isPodEntry) : [];
  if (pods.length !== listedPods.length) {
    reportUnparseableFile(
      join(projectPath, "Podfile.lock"),
      "cocoa",
      "Some entries of PODS are not in the expected shape, so those pods are missing from the BOM.",
    );
  }
  // Every subspec of a pod (`A/Core`, `A/UI`, ...) shares the external source
  // of its root pod, so that source is resolved once per root pod and not
  // once per entry of PODS.
  const externalSourceProperties = new Map();
  for (const pod of pods) {
    const dependency = {};
    if (pod.constructor === Object) {
      for (const key in pod) {
        dependency.metadata = parseCocoaDependency(key);
        const subDependencies = new Set();
        for (const subPod of pod[key]) {
          subDependencies.add(parseCocoaDependency(subPod, false));
        }
        dependency.dependencies = Array.from(subDependencies);
      }
    } else {
      dependency.metadata = parseCocoaDependency(pod);
    }
    const podName = dependency.metadata.name.includes("/")
      ? dependency.metadata.name.substring(
          0,
          dependency.metadata.name.indexOf("/"),
        )
      : dependency.metadata.name;
    if (externalSourceProperties.has(podName)) {
      // Each entry gets its own copy, since later stages add to the properties
      // of a single pod; the values themselves are shared.
      const properties = externalSourceProperties.get(podName);
      if (properties) {
        dependency.metadata.properties = properties.map((property) => ({
          ...property,
        }));
      }
    } else if (
      podfileLock["EXTERNAL SOURCES"]?.[podName] &&
      isSafePodFileName(podName)
    ) {
      const externalPod = podfileLock["EXTERNAL SOURCES"][podName];
      if (externalPod[":git"]) {
        // The podspec of a checked out pod, which `pod install` writes
        // alongside the sources it downloaded. Reading it needs no request,
        // so it answers before any raw repository URL.
        const localPodspec = join(
          projectPath,
          "Pods",
          "Local Podspecs",
          `${podName}.podspec.json`,
        );
        if (isScanFile(localPodspec, scanRoot || projectPath)) {
          dependency.metadata.properties = [
            {
              name: "cdx:pods:podspecLocation",
              value: localPodspec,
            },
          ];
        } else if (isWebGitSource(externalPod[":git"])) {
          // The location is recorded in the BOM, so a password or token in
          // the URL is left out.
          let projectRepo = sanitizeBomReferenceUrl(externalPod[":git"]);
          if (isGitHubUrl(projectRepo)) {
            projectRepo = projectRepo.replace(
              "github.com",
              "raw.githubusercontent.com",
            );
          }
          if (projectRepo.endsWith(".git")) {
            projectRepo = projectRepo.substring(0, projectRepo.length - 4);
          }
          // The commit the lockfile recorded in CHECKOUT OPTIONS names the
          // exact revision CocoaPods checked out, so its podspec is asked
          // for directly instead of probing the default branch names. It
          // wins over a branch, whose head may have moved since.
          const checkoutCommit =
            podfileLock["CHECKOUT OPTIONS"]?.[podName]?.[":commit"];
          const projectRepoBranchOrTag =
            typeof checkoutCommit === "string" &&
            /^[0-9a-f]{7,64}$/i.test(checkoutCommit)
              ? checkoutCommit
              : externalPod[":tag"]
                ? `refs/tags/${externalPod[":tag"]}`
                : externalPod[":branch"]
                  ? `refs/heads/${externalPod[":branch"]}`
                  : "refs/heads/<DEFAULT>";
          dependency.metadata.properties = [
            {
              name: "cdx:pods:podspecLocation",
              value: `${projectRepo}/${projectRepoBranchOrTag}/${podName}.podspec`,
            },
          ];
        } else {
          podsWithoutWebGitSource.add(dependency.metadata);
        }
      } else if (externalPod[":path"]) {
        const projectLocation = resolveInsideScan(
          projectPath,
          externalPod[":path"],
          scanRoot,
        );
        if (projectLocation) {
          dependency.metadata.properties = [
            {
              name: "cdx:pods:projectDir",
              value: projectLocation,
            },
          ];
          let podspec = join(projectLocation, `${podName}.podspec`);
          if (!isScanFile(podspec, scanRoot || projectPath)) {
            podspec = `${podspec}.json`;
          }
          if (isScanFile(podspec, scanRoot || projectPath)) {
            dependency.metadata.properties.push({
              name: "cdx:pods:podspecLocation",
              value: podspec,
            });
          }
        }
      } else if (externalPod[":podspec"]) {
        const podspecLocation = resolveInsideScan(
          projectPath,
          externalPod[":podspec"],
          scanRoot,
        );
        if (
          podspecLocation &&
          (!safeExistsSync(podspecLocation) ||
            isScanFile(podspecLocation, scanRoot || projectPath))
        ) {
          dependency.metadata.properties = [
            {
              name: "cdx:pods:projectDir",
              value: dirname(podspecLocation),
            },
            {
              name: "cdx:pods:podspecLocation",
              value: podspecLocation,
            },
          ];
        }
      }
      externalSourceProperties.set(podName, dependency.metadata.properties);
    }
    dependencies.set(dependency.metadata.name, dependency);
  }
  if (
    !["false", "0"].includes(readEnvironmentVariable("COCOA_MERGE_SUBSPECS"))
  ) {
    // name\0value pairs already on each parent pod
    const parentPropertyKeys = new Map();
    for (const subspecComponentName of [...dependencies.keys()].filter((name) =>
      name.includes("/"),
    )) {
      const subspecComponent = dependencies.get(subspecComponentName);
      const mainComponentName = subspecComponentName.split("/")[0];
      let mainComponent = dependencies.get(mainComponentName);
      if (!mainComponent) {
        mainComponent = {
          metadata: {
            name: mainComponentName,
            version: subspecComponent.metadata.version,
          },
        };
        if (podsWithoutWebGitSource.has(subspecComponent.metadata)) {
          podsWithoutWebGitSource.add(mainComponent.metadata);
        }
        dependencies.set(mainComponentName, mainComponent);
      }
      // Append to the main pod's lists in place. Rebuilding them from a copy
      // of the previous content for every subspec is quadratic in the number
      // of subspecs of a pod, which a lockfile under 1 MB can push into minutes.
      if (subspecComponent.dependencies) {
        if (mainComponent.dependencies) {
          for (const subspecDependency of subspecComponent.dependencies) {
            mainComponent.dependencies.push(subspecDependency);
          }
        } else {
          mainComponent.dependencies = subspecComponent.dependencies;
        }
      }
      if (!mainComponent.metadata.properties) {
        mainComponent.metadata.properties = [];
      }
      mainComponent.metadata.properties.push({
        name: "cdx:pods:Subspec",
        value: subspecComponentName.substring(
          subspecComponentName.indexOf("/") + 1,
        ),
      });
      // Subspecs of one pod share their external source properties, and a
      // parent listed in PODS carries its own copies. Add each pair once.
      let propertyKeys = parentPropertyKeys.get(mainComponent);
      if (!propertyKeys) {
        propertyKeys = new Set(
          mainComponent.metadata.properties.map(
            ({ name, value }) => `${name}\0${value}`,
          ),
        );
        parentPropertyKeys.set(mainComponent, propertyKeys);
      }
      for (const property of subspecComponent.metadata.properties || []) {
        const propertyKey = `${property.name}\0${property.value}`;
        if (!propertyKeys.has(propertyKey)) {
          propertyKeys.add(propertyKey);
          mainComponent.metadata.properties.push(property);
        }
      }
      dependencies.delete(subspecComponentName);
    }
    for (const [dependencyName, dependency] of dependencies) {
      if (dependency.dependencies) {
        dependency.dependencies.forEach((dep) => {
          dep.name = dep.name.split("/")[0];
        });
        dependency.dependencies = [
          ...new Map(
            dependency.dependencies
              .filter((dep) => dep.name !== dependencyName)
              .map((dep) => [dep.name, dep]),
          ).values(),
        ];
        if (dependency.dependencies.length === 0) {
          delete dependency.dependencies;
        }
      }
    }
  }
  return dependencies;
}

/**
 * Parse all targets and their direct dependencies from the 'Podfile'
 *
 * @param {Object} target A JSON-object representing a target
 * @param {Map} allDependencies The map containing all parsed direct dependencies for a target
 * @param {String} [prefix=undefined] Prefix to add to the targets name
 */
export function parsePodfileTargets(
  target,
  allDependencies,
  prefix = undefined,
) {
  const targetName = (prefix ? `${prefix}/` : "") + target.name;
  const targetDependencies = new Set(
    prefix && allDependencies.has(prefix)
      ? allDependencies.get(prefix)
      : targetName !== "Pods"
        ? allDependencies.get("Pods")
        : [],
  );
  if (target["dependencies"]) {
    for (const targetDependency of target["dependencies"]) {
      if (targetDependency.constructor === Object) {
        targetDependencies.add(Object.keys(targetDependency)[0]);
      } else {
        targetDependencies.add(targetDependency);
      }
    }
  }
  allDependencies.set(targetName, Array.from(targetDependencies));
  if (target.children) {
    const childPrefix = targetName === "Pods" ? undefined : targetName;
    for (const childTarget of target.children) {
      parsePodfileTargets(childTarget, allDependencies, childPrefix);
    }
  }
}

/**
 * Parse a single line representing a dependency
 *
 * @param {String} dependencyLine The line that should be parsed as a dependency
 * @param {boolean} [parseVersion=true] Include parsing the version of the dependency
 * @returns {Object} Object representing a dependency
 */
export function parseCocoaDependency(dependencyLine, parseVersion = true) {
  const dependencyData = dependencyLine.split(" (");
  const dependency = { name: dependencyData[0] };
  if (parseVersion) {
    dependency.version = dependencyData[1].substring(
      0,
      dependencyData[1].length - 1,
    );
  }
  return dependency;
}

/**
 * Execute the 'pod'-command with parameters
 *
 * Without a path, and without permission to run the project's tooling, `pod`
 * starts in the temporary directory. cdxgen's own working directory is often
 * the scanned project, and a version manager shim would pick the Ruby from
 * the files there.
 *
 * @param {String[]} parameters The parameters for the command
 * @param {String} path The path where the command should be executed
 * @param {Object} options CLI options
 * @returns {Object} The result of running the command
 */
export function executePodCommand(parameters, path, options) {
  if (DEBUG_MODE) {
    if (path) {
      console.log("Executing pod", parameters.join(" "), "in", path);
    } else {
      console.log("Executing pod", parameters.join(" "));
    }
  }
  const result = safeSpawnSync(
    readEnvironmentVariable("POD_CMD") || "pod",
    parameters,
    {
      cwd: path || (isProjectToolingAllowed(options) ? undefined : getTmpDir()),
      shell: isWin,
    },
  );
  if (result.status !== 0 || result.error) {
    if (result?.stderr?.includes("Unable to find a pod")) {
      console.log(
        "Try again by running 'pod install' before invoking 'cdxgen'.",
      );
    }
    if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true") {
      recordDegradation("cocoa.pods.missing", {
        ecosystem: "cocoa",
        tool: "pod",
        impact: "transitive-deps",
        command: `pod ${parameters.join(" ")}`,
        exitCode: typeof result.status === "number" ? result.status : undefined,
        detail:
          "The pod command did not succeed, so the cocoapods dependency graph was not resolved.",
      });
      console.log(
        "Consider using the cdxgen container image (`ghcr.io/cdxgen/cdxgen`), which includes cocoapods and additional build tools.",
      );
    } else if (!DEBUG_MODE) {
      console.log(
        "Something went wrong when trying to execute cocoapods -- Set the environment variable 'CDXGEN_DEBUG_MODE=debug' to troubleshoot cocoapods related errors",
      );
    }
    if (options.failOnError || DEBUG_MODE) {
      if (result.stdout) {
        console.log(redactPackageManagerOutput(result.stdout));
      }
      if (result.stderr) {
        console.log(redactPackageManagerOutput(result.stderr));
      }
      deferFailOnError(options, {
        ecosystem: "cocoa",
        tool: "pod",
        detail: "the pod command failed",
      });
    }
  }
  return result;
}

/**
 * How many directories, starting with that of a local pod, are searched for the
 * package.json of the npm package the pod belongs to. The directory is text
 * from Podfile.lock: it need not exist and may have any number of segments.
 */
const MAX_POD_PACKAGE_JSON_SEARCH_LEVELS = 32;

/**
 * Method that handles object creation for cocoa pods.
 *
 * @param {Object} dependency The dependency that is to be transformed into an SBOM object
 * @param {Object} options CLI options
 * @param {String} [type="library"] The type of Object to create
 * @param {String} [scanRoot] Directory the scan was asked for, which the
 *   `package.json` of a pod installed from node_modules must resolve inside.
 *   Defaults to the directory of that file
 * @returns {Object} An object representing the pod in SBOM-format
 */
export async function buildObjectForCocoaPod(
  dependency,
  options,
  type = "library",
  scanRoot = undefined,
) {
  let component;
  if (
    !["false", "0"].includes(
      readEnvironmentVariable("COCOA_RESOLVE_FROM_NODE"),
    ) &&
    dependency.properties?.find(({ name }) => name === "cdx:pods:projectDir")
  ) {
    let tmpDir = dependency.properties.find(
      ({ name }) => name === "cdx:pods:projectDir",
    ).value;
    const exclusionDirs = readEnvironmentVariable(
      "COCOA_RESOLVE_FROM_NODE_EXCLUSION_DIRS",
    )
      ? readEnvironmentVariable("COCOA_RESOLVE_FROM_NODE_EXCLUSION_DIRS").split(
          ",",
        )
      : [];
    if (
      tmpDir &&
      !exclusionDirs.some((dir) =>
        `${tmpDir.replaceAll("\\", "/")}/`.includes(
          `/${dir.replaceAll("\\", "/")}/`.replaceAll("//", "/"),
        ),
      ) &&
      tmpDir.indexOf("node_modules") !== -1
    ) {
      let levels = 0;
      do {
        const packageJson = join(tmpDir, "package.json");
        const npmPackages = isScanFile(packageJson, scanRoot)
          ? await parsePkgJson(packageJson)
          : [];
        if (npmPackages.length === 1) {
          component = npmPackages[0];
          component.type = "library";
          component.properties = component.properties.concat(
            {
              name: "cdx:pods:PodName",
              value: dependency.name,
            },
            dependency.properties,
          );
          tmpDir = undefined;
        } else {
          tmpDir = dirname(tmpDir);
        }
      } while (
        tmpDir &&
        tmpDir.indexOf("node_modules") !== -1 &&
        ++levels < MAX_POD_PACKAGE_JSON_SEARCH_LEVELS
      );
    }
  }
  if (!component) {
    let name = dependency.name;
    let subspec = null;
    const locationOfSubspec = dependency.name.indexOf("/");
    if (locationOfSubspec !== -1) {
      name = dependency.name.substring(0, locationOfSubspec);
      subspec = dependency.name.substring(locationOfSubspec + 1);
    }
    component = {
      ...dependency,
      type,
    };
    if (subspec) {
      if (!component.properties) {
        component.properties = [];
      }
      component.properties.push({
        name: "cdx:pods:Subspec",
        value: subspec,
      });
    }
    const purl = build({
      type: "cocoapods",
      namespace: "" || null,
      name: name,
      version: component.version || null,
      subpath: subspec || null,
    });
    component["purl"] = purl;
    component["bom-ref"] = decodeURIComponent(purl);
    if (
      options &&
      !["false", "0"].includes(readEnvironmentVariable("COCOA_FULL_SCAN"))
    ) {
      await fullScanCocoaPod(dependency, component, options);
    }
  }
  return component;
}

/**
 * The podspec URLs to try, in the order `fullScanCocoaPod` tries them.
 *
 * A location carrying `<DEFAULT>` stands for "the repository's default branch",
 * which the lockfile does not name, so both conventional names are probed and
 * each is probed twice: CocoaPods publishes some podspecs as `.podspec` and
 * some as `.podspec.json` at the same path.
 *
 * @param {String} podspecLocation Location with an unresolved `<DEFAULT>`.
 * @returns {Array<String>} Candidate URLs, most likely first.
 */
function podspecCandidates(podspecLocation) {
  const candidates = [];
  for (const branchName of ["main", "master"]) {
    const resolved = podspecLocation.replace("<DEFAULT>", branchName);
    candidates.push(resolved, `${resolved}.json`);
  }
  return candidates;
}

/**
 * The names a pod goes by. A subspec such as `Firebase/Core` is served by the
 * pod before the slash.
 *
 * @param {Object} pod Pod metadata object or component
 * @returns {Array<Object>}
 */
function podIdentifiers(pod) {
  return [
    {
      type: "cocoapods",
      name: `${pod?.name || ""}`.split("/")[0],
      purl: pod?.purl,
      properties: pod?.properties,
    },
  ];
}

/**
 * Podspec documents, prefetched by {@link prefetchCocoaPodspecs}.
 *
 * Module state for the same reason as the other prefetch maps: the reader is
 * several call frames below the point where the whole pod list is in hand. A
 * miss means the scan issues its own request.
 */
let cocoaPodspecPrefetch = new Map();

/**
 * Discard prefetched podspecs. Tests only.
 */
export function resetCocoaPodspecPrefetch() {
  cocoaPodspecPrefetch = new Map();
}

registerRunReset("cocoapods:podspecs", resetCocoaPodspecPrefetch);

/**
 * Prefetch the remote podspecs a full CocoaPods scan is about to read.
 *
 * The probe is speculative — up to four URLs per pod — so batching all of them
 * at once would issue requests the serial path never makes: a pod whose podspec
 * sits on `main` is one request there and would be four here. Instead each
 * candidate position is its own round, and a round carries only the pods that
 * every earlier round missed. That is the same set of requests the serial path
 * makes, in the same order of preference, with the pods within a round
 * overlapped rather than queued. Rounds are bounded at four however many pods
 * there are.
 *
 * @param {Array<Object>} dependencies Pod metadata objects, each optionally
 *   carrying a `cdx:pods:podspecLocation` property.
 * @returns {Promise<void>}
 */
export async function prefetchCocoaPodspecs(dependencies) {
  if (!prefetchEnabled() || !Array.isArray(dependencies)) {
    return;
  }
  if (["false", "0"].includes(readEnvironmentVariable("COCOA_FULL_SCAN"))) {
    return;
  }
  let pending = [];
  for (const dependency of dependencies || []) {
    const location = dependency?.properties?.find(
      ({ name }) => name === "cdx:pods:podspecLocation",
    )?.value;
    if (location?.startsWith("http")) {
      const candidates = podspecCandidates(location);
      // A pod that is skipped here is counted when the scan reaches it.
      if (!findRefusedLookup(candidates, podIdentifiers(dependency))) {
        pending.push(candidates);
      }
    }
  }
  if (!pending.length) {
    return;
  }
  const rounds = Math.max(...pending.map((candidates) => candidates.length));
  for (let position = 0; position < rounds && pending.length; position++) {
    const requests = [];
    const seen = new Set();
    for (const candidates of pending) {
      const url = candidates[position];
      if (!url || seen.has(url) || cocoaPodspecPrefetch.has(url)) {
        continue;
      }
      seen.add(url);
      requests.push({ url, responseType: "text" });
    }
    if (requests.length) {
      for (const [key, value] of await prefetchJson(requests)) {
        cocoaPodspecPrefetch.set(key, value);
      }
    }
    // A pod whose candidate resolved is done; the rest fall through to the next
    // position, exactly as the serial probe would.
    pending = pending.filter(
      (candidates) => !cocoaPodspecPrefetch.get(candidates[position])?.ok,
    );
  }
}

async function fullScanCocoaPod(dependency, component, options) {
  let result;
  if (
    component.properties?.find(
      ({ name }) => name === "cdx:pods:podspecLocation",
    )
  ) {
    let podspecLocation = component.properties.find(
      ({ name }) => name === "cdx:pods:podspecLocation",
    ).value;
    if (
      component.properties.find(({ name }) => name === "cdx:pods:projectDir")
    ) {
      component.properties.push({
        name: "internal:SrcFile",
        value: podspecLocation,
      });
    }
    // A Ruby podspec is a program that only `pod` can read, and it comes from
    // the scanned project or a repository its lockfile names. Without
    // permission to run the project's tooling, only JSON podspecs are read,
    // directly and without `pod`.
    const toolingAllowed = isProjectToolingAllowed(options);
    const isRemote = podspecLocation.startsWith("http");
    let replacements = [];
    if (
      podspecLocation.endsWith(".podspec") &&
      readEnvironmentVariable("COCOA_PODSPEC_REPLACEMENTS")
    ) {
      replacements = readEnvironmentVariable(
        "COCOA_PODSPEC_REPLACEMENTS",
      ).split(";");
    } else if (
      podspecLocation.endsWith(".json") &&
      readEnvironmentVariable("COCOA_PODSPEC_JSON_REPLACEMENTS")
    ) {
      replacements = readEnvironmentVariable(
        "COCOA_PODSPEC_JSON_REPLACEMENTS",
      ).split(";");
    }
    let podspecContent;
    if (isRemote) {
      let httpResult;
      // An internal pod keeps what the lockfile says about it.
      if (
        !mayRequest(
          podspecCandidates(podspecLocation),
          podIdentifiers(dependency),
        )
      ) {
        return;
      }
      for (const candidate of podspecCandidates(podspecLocation)) {
        if (!toolingAllowed && !candidate.endsWith(".json")) {
          continue;
        }
        try {
          httpResult =
            prefetchedResponse(cocoaPodspecPrefetch, candidate) ||
            (await gatedGet(candidate, {
              responseType: "text",
              identifier: podIdentifiers(dependency)[0],
            }));
          podspecLocation = candidate;
        } catch (_err) {
          continue;
        }
        component.properties.find(
          ({ name }) => name === "cdx:pods:podspecLocation",
        ).value = podspecLocation;
        podspecContent = httpResult.body;
        break;
      }
      // A location none of the candidates served contributes nothing: the
      // component keeps what the lockfile already said about the pod.
      if (podspecContent === undefined) {
        return;
      }
    } else if (!toolingAllowed && !podspecLocation.endsWith(".json")) {
      reportProjectToolingSkipped(
        options,
        "cocoa.podspec.tooling-disabled",
        "Skipping 'pod ipc spec' for Ruby podspecs since dependency installation is disabled. Their pods keep the details from Podfile.lock.",
        {
          ecosystem: "cocoa",
          tool: "pod",
          impact: "licenses",
          detail:
            "Dependency installation is disabled, so Ruby podspecs were not evaluated and their pods lack license and author details.",
        },
      );
      return;
    } else if (replacements.length || !toolingAllowed) {
      podspecContent = readFileSync(podspecLocation, "utf-8");
    }
    if (podspecContent !== undefined) {
      for (const replacement of replacements) {
        const replacementPair = replacement.split("=");
        let match = replacementPair[0].replaceAll("<NEWLINE>", "\n");
        if (match.startsWith("/") && match.endsWith("/")) {
          match = new RegExp(match.substring(1, match.length - 1), "g");
        }
        const repl = replacementPair[1].replaceAll("<NEWLINE>", "\n");
        podspecContent = podspecContent.replaceAll(match, repl);
      }
    }
    if (!toolingAllowed) {
      // Only JSON podspecs reach this point, and they need no `pod`
      result = { stdout: podspecContent };
    } else {
      if (podspecContent !== undefined) {
        // A downloaded podspec goes to the temporary directory; a local one
        // with replacements stays beside the original, whose relative paths
        // its Ruby may read.
        podspecLocation = join(
          isRemote ? getTmpDir() : dirname(podspecLocation),
          `${randomUUID()}.${podspecLocation.substring(podspecLocation.lastIndexOf(".") + 1)}`,
        );
        safeWriteSync(podspecLocation, podspecContent);
        temporaryFiles.add(podspecLocation);
      }
      result = executePodCommand(
        ["ipc", "spec", "--silent", podspecLocation],
        undefined,
        options,
      );
    }
  } else if (podsWithoutWebGitSource.has(dependency)) {
    return;
  } else {
    let dependencyName = dependency.name;
    if (dependencyName.includes("/")) {
      dependencyName = dependencyName.substring(0, dependencyName.indexOf("/"));
    }
    // `pod` may not be installed at all, in which case spawn returns a result
    // with no stdout. Calling .trim() on that threw and aborted the whole
    // CocoaPods scan, so any machine without CocoaPods could not generate a
    // BOM from a Podfile.lock it had already parsed successfully.
    const srcFileResult = executePodCommand(
      [
        "spec",
        "which",
        `^${dependencyName}$`,
        "--regex",
        `--version=${dependency.version}`,
      ],
      undefined,
      options,
    );
    if (srcFileResult?.stdout) {
      const srcFileProperty = {
        name: "internal:SrcFile",
        value: srcFileResult.stdout.trim(),
      };
      if (component.properties) {
        component.properties.push(srcFileProperty);
      } else {
        component.properties = [srcFileProperty];
      }
    }
    result = executePodCommand(
      [
        "spec",
        "cat",
        `^${dependencyName}$`,
        "--regex",
        `--version=${dependency.version}`,
      ],
      undefined,
      options,
    );
  }
  // Same reason as above: no `pod` binary means no result to parse.
  const podspecText = result?.stdout;
  if (!podspecText) {
    return;
  }
  let podspec;
  try {
    podspec = JSON.parse(
      podspecText.substring(
        podspecText.indexOf("{"),
        podspecText.lastIndexOf("}") + 1,
      ),
    );
  } catch (_e) {
    return;
  }
  const externalRefs = [];
  if (podspec.authors) {
    component.authors = [];
    if (podspec.authors.constructor === Object) {
      Object.entries(podspec.authors).forEach(([name, email]) => {
        component.authors.push(...contactFromAuthor({ name, email }));
      });
    } else if (podspec.authors.constructor === Array) {
      podspec.authors.forEach((name) => {
        component.authors.push({ name });
      });
    } else {
      component.authors.push({ name: podspec.authors });
    }
  }
  if (podspec.description) {
    component.description = podspec.description;
  } else if (podspec.summary) {
    component.description = podspec.summary;
  }
  if (podspec.documentation_url) {
    externalRefs.push({
      type: "documentation",
      url: podspec.documentation_url,
    });
  } else if (podspec.readme) {
    externalRefs.push({
      type: "documentation",
      url: podspec.readme,
    });
  }
  if (podspec.homepage) {
    externalRefs.push({
      type: "website",
      url: podspec.homepage,
    });
  }
  if (podspec.license) {
    if (podspec.license.constructor === Object) {
      if (podspec.license.type === "Copyright") {
        component.copyright = podspec.license.text;
      } else {
        component.licenses = [{ license: {} }];
        if (spdxLicenses.includes(podspec.license.type)) {
          component.licenses[0].license.id = podspec.license.type;
        } else {
          component.licenses[0].license.name = podspec.license.type;
        }
        const licenseText = [];
        if (podspec.license.text) {
          if (podspec.license.text.startsWith("http")) {
            component.licenses[0].license.url = podspec.license.text;
          } else {
            licenseText.push(podspec.license.text);
          }
        }
        if (podspec.license.file) {
          if (podspec.license.file.startsWith("http")) {
            if (component.licenses[0].license.url) {
              if (licenseText.length !== 0) {
                licenseText.push("");
              }
              licenseText.push(
                `See also: ${component.licenses[0].license.url}`,
              );
            }
            component.licenses[0].license.url = podspec.license.file;
          } else {
            if (licenseText.length !== 0) {
              licenseText.push("");
            }
            licenseText.push(`See license in file '${podspec.license.file}'`);
          }
        }
        if (licenseText.length !== 0) {
          component.licenses[0].license.text = {
            content: licenseText.join("\n"),
          };
        }
      }
    } else {
      if (spdxLicenses.includes(podspec.license)) {
        component.licenses = [{ license: { id: podspec.license } }];
      } else {
        component.licenses = [{ license: { name: podspec.license } }];
      }
    }
  }
  if (podspec.social_media_url) {
    externalRefs.push({
      type: "social",
      url: podspec.social_media_url,
    });
  }
  if (podspec.source) {
    const comment = [];
    if (podspec.source.http) {
      const sourceDistro = {
        type: "source-distribution",
        url: podspec.source.http,
      };
      const hashes = [];
      if (podspec.source.http.sha1) {
        hashes.push({
          alg: "SHA-1",
          content: podspec.source.http.sha1,
        });
      }
      if (podspec.source.http.sha256) {
        hashes.push({
          alg: "SHA-256",
          content: podspec.source.http.sha256,
        });
      }
      if (hashes.length !== 0) {
        sourceDistro.hashes = hashes;
      }
      if (podspec.source.flatten) {
        comment.push(`Flatten: ${podspec.source.flatten}`);
      }
      if (podspec.source.type) {
        comment.push(`Type: ${podspec.source.type}`);
      }
      // The headers authenticate the download against a private artifact
      // store, so the BOM names the ones that are sent and never their values.
      const headerNames = [podspec.source.headers]
        .flat()
        .map((header) => /^\s*([\w!#$%&'*+.^`|~-]+)\s*:/u.exec(header)?.[1])
        .filter(Boolean);
      if (headerNames.length !== 0) {
        comment.push(`Headers: ${headerNames.join(", ")}`);
      }
      if (comment.length !== 0) {
        sourceDistro.comment = comment.join("\n");
      }
      externalRefs.push(sourceDistro);
    } else {
      let url;
      if (podspec.source.git) {
        url = podspec.source.git;
        comment.push("Type: git");
        if (podspec.source.branch) {
          comment.push(`Branch: ${podspec.source.branch}`);
        }
        if (podspec.source.commit) {
          comment.push(`Commit: ${podspec.source.commit}`);
        }
        if (podspec.source.tag) {
          comment.push(`Tag: ${podspec.source.tag}`);
        }
        if (podspec.source.submodules) {
          comment.push(`Submodules: ${podspec.source.submodules}`);
        }
      } else if (podspec.source.hg) {
        url = podspec.source.hg;
        comment.push("Type: hg");
        if (podspec.source.revision) {
          comment.push(`Revision: ${podspec.source.revision}`);
        }
      } else if (podspec.source.svn) {
        url = podspec.source.svn;
        comment.push("Type: svn");
        if (podspec.source.folder) {
          comment.push(`Folder: ${podspec.source.folder}`);
        }
        if (podspec.source.revision) {
          comment.push(`Revision: ${podspec.source.revision}`);
        }
        if (podspec.source.tag) {
          comment.push(`Tag: ${podspec.source.tag}`);
        }
      }
      if (url) {
        externalRefs.push({
          type: "vcs",
          url: url,
          comment: comment.join("\n"),
        });
      } else {
        console.warn(
          `${dependency.name} has property 'source' defined, but it does not contain a URL -- ignoring...`,
        );
      }
    }
  }
  if (externalRefs.length !== 0) {
    component.externalReferences = externalRefs;
  }
}

// xmake writes `platform|arch` section names, `name range#hash` requirement
// keys and short versions. The configuration name is joined into the map key
// of every requirement and repeated in a property of every component, so an
// overlong string would make the parse and the BOM grow with name length
// times requirement count. Anything over the cap is ignored.
const MAX_XMAKE_LOCK_VALUE_LENGTH = 256;

/**
 * Parse an xmake `xmake-requires.lock` file.
 *
 * The lock is a Lua table, written when the `package.requires_lock` policy is
 * enabled. Its top level holds a `__meta__` entry plus one section per build
 * configuration, keyed `platform|arch`; each section maps a requirement key
 * (`"zlib#31fecfc4"`, or `"sol2 v3.2.1#72267bd5"` when the requirement
 * carries a version) to a table with the resolved `version` and the
 * `repo` revision the package definition came from.
 *
 * The same package appears once per configuration, so entries are collapsed
 * by name and version, and the configurations a package was resolved for are
 * kept as a property. A requirement key without a `version` field names a
 * system package xmake did not resolve; it is inventoried without a version.
 *
 * No `xmake` purl type is registered, so packages are identified as generic
 * carrying a `cdx:purl:proposedType=xmake` property, following the
 * convention used for nix and zig.
 *
 * @param {string} lockFile Path to `xmake-requires.lock`
 * @returns {Object[]} Package records for the pinned requirements
 */
export function parseXmakeRequiresLock(lockFile) {
  let text;
  try {
    text = readFileSync(lockFile, "utf-8");
  } catch (error) {
    console.warn(`Failed to read ${lockFile}: ${error.message}`);
    return [];
  }
  const byKey = new Map();
  // The outermost `{` is the file's own table, so a configuration section
  // opens at depth 1 and a requirement inside it at depth 2. Each is dropped
  // again once the brace depth falls back to where it opened.
  const CONFIGURATION_DEPTH = 1;
  const REQUIREMENT_DEPTH = 2;
  let configuration;
  let requirement;
  let depth = 0;
  for (const rawLine of text.split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("--")) {
      continue;
    }
    // `["macosx|arm64"] = {` opens a configuration; `["zlib#hash"] = {` opens
    // a requirement inside one.
    const opener = line.match(/^\[\s*"([^"]+)"\s*\]\s*=\s*\{/u);
    if (opener && depth === CONFIGURATION_DEPTH) {
      // `__meta__` is normally written unquoted, but a lock that quotes it
      // must not become a configuration section either.
      configuration =
        opener[1] === "__meta__" ||
        opener[1].length > MAX_XMAKE_LOCK_VALUE_LENGTH
          ? undefined
          : opener[1];
    } else if (opener && depth === REQUIREMENT_DEPTH && configuration) {
      requirement =
        opener[1].length > MAX_XMAKE_LOCK_VALUE_LENGTH
          ? undefined
          : xmakeRequirementName(opener[1]);
      const key = `${configuration}|${requirement}`;
      if (requirement && !byKey.has(key)) {
        byKey.set(key, { name: requirement, configuration });
      }
    } else if (!opener && configuration && requirement) {
      const version = line.match(/^version\s*=\s*"([^"]*)"/u);
      if (version && version[1].length <= MAX_XMAKE_LOCK_VALUE_LENGTH) {
        const record = byKey.get(`${configuration}|${requirement}`);
        if (record) {
          record.version = version[1];
        }
      }
    }
    depth = Math.max(0, depth + countXmakeBraces(line));
    if (depth <= REQUIREMENT_DEPTH) {
      requirement = undefined;
    }
    if (depth <= CONFIGURATION_DEPTH) {
      configuration = undefined;
    }
  }

  // Collapse the per-configuration entries into one component per resolved
  // coordinate, listing the configurations it was resolved for.
  const merged = new Map();
  for (const record of byKey.values()) {
    const key = `${record.name}@${record.version || ""}`;
    const existing = merged.get(key);
    if (existing) {
      existing.configurations.add(record.configuration);
      continue;
    }
    merged.set(key, {
      name: record.name,
      version: record.version,
      configurations: new Set([record.configuration]),
    });
  }

  const pkgList = [];
  for (const record of merged.values()) {
    // A malformed coordinate in an untrusted lock costs one entry, not the
    // whole scan.
    const purl = tryBuildPurl({
      type: "generic",
      namespace: "xmake",
      name: record.name,
      version: record.version || null,
    });
    if (!purl) {
      continue;
    }
    pkgList.push({
      name: record.name,
      ...(record.version ? { version: record.version } : {}),
      type: "library",
      scope: "required",
      purl,
      "bom-ref": decodeURIComponent(purl),
      properties: [
        { name: "internal:SrcFile", value: lockFile },
        { name: "cdx:purl:proposedType", value: "xmake" },
        {
          name: "cdx:xmake:configurations",
          value: [...record.configurations].sort().join(", "),
        },
      ],
      evidence: {
        identity: {
          field: "purl",
          confidence: 0.5,
          methods: [
            {
              technique: "source-code-analysis",
              confidence: 0.5,
              value: `Filename ${lockFile}`,
            },
          ],
        },
      },
    });
  }
  return pkgList;
}

/**
 * Reduce an xmake requirement key to the package name.
 *
 * Keys look like `zlib#31fecfc4` or `sol2 v3.2.1#72267bd5`: the trailing
 * `#<hash>` identifies the resolved configuration and the optional second
 * token is the requested version range, neither of which is the name.
 *
 * @param {string} key Requirement key as written in the lock
 * @returns {string|undefined} Package name
 */
function xmakeRequirementName(key) {
  const name = key.split("#")[0].trim().split(/\s+/u)[0];
  return name || undefined;
}

/**
 * Net brace change contributed by one line of a Lua table.
 *
 * @param {string} line Line to scan
 * @returns {number} Opens minus closes
 */
function countXmakeBraces(line) {
  let delta = 0;
  for (const char of line) {
    if (char === "{") {
      delta += 1;
    } else if (char === "}") {
      delta -= 1;
    }
  }
  return delta;
}
