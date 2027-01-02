import { readFileSync, realpathSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { URL } from "node:url";

import { build } from "@cdxgen/cdx-purl";

import { DEBUG_MODE } from "../core/activity.js";
import { readRegularFile, realPathWithin } from "../core/boundedFile.js";
import { recordDegradation } from "../core/buildLedger.js";
import {
  getAllFiles,
  isScanFile,
  safeExistsSync,
  safeSpawnSync,
} from "../core/fs.js";
import { boundUntrustedGlobPatterns } from "../core/globPatterns.js";
import { collectLockFileHashes } from "../core/integrity.js";
import { reportMessage } from "../core/messages.js";
import { stripTrailingSlashes } from "../core/paths.js";
import { isSecureModeActive } from "../core/projectTooling.js";
import { sanitizeBomUrl } from "../core/propertySanitizer.js";
import { PYTHON_STD_MODULES } from "../core/state.js";
import { parseToml } from "../core/toml.js";
import { printErrorDetail, printToolOutput } from "../core/toolOutput.js";
import { reportUnparseableFile } from "../core/unparseableFile.js";
import { parse as _load } from "../core/yaml.js";
import { applyPurl, pypiPurl, tryBuildPurl } from "../inventory/purl.js";
import { parseSpdxExpression } from "../inventory/spdxExpression.js";
import {
  decodeRequirementsText,
  isArchiveFileName,
  isRemoteInclude,
  readRequirementLines,
} from "../parsers/pipRequirements.js";
import { getPyMetadata, mergeExternalReferences } from "./ecosystems.js";
import {
  collectPyLockDependencyRelationships,
  collectPyLockFileComponents,
  collectPyLockPackageProperties,
  collectPyLockTopLevelProperties,
  getPyLockPackages,
  isDefaultPypiRegistry,
  isPyLockObject,
  normalizePyLockRegistry,
} from "./pylockutils.js";
import { PythonLockIndex } from "./pythonLockIndex.js";

/**
 * TOML lock files a specific Python manager owns, mapped to the manager and
 * the remediation id that ranks its repair. The failing file itself is the
 * detection: the lock command that regenerates it belongs to the manager
 * that wrote it.
 *
 * @type {Record<string, {manager: string, remediationId: string}>}
 */
const PY_LOCKFILE_DEGRADATIONS = {
  "uv.lock": {
    manager: "uv",
    remediationId: "python.lockfile-unparseable.uv",
  },
  "poetry.lock": {
    manager: "poetry",
    remediationId: "python.lockfile-unparseable.poetry",
  },
  "pdm.lock": {
    manager: "pdm",
    remediationId: "python.lockfile-unparseable.pdm",
  },
};

/**
 * The repair for a TOML lock file that names no single manager, such as
 * PEP 751's `pylock.toml`. Its lock command carries the manager variable, so
 * the shaping fills in whichever manager the project turns out to use.
 *
 * @type {{manager: string, remediationId: string}}
 */
const GENERIC_PY_LOCKFILE_DEGRADATION = {
  manager: "python",
  remediationId: "python.lockfile-unparseable",
};

/**
 * Method to parse python requires_dist attribute found in pypi setup.py
 *
 * @param {String} dist_string string
 */
export function parsePyRequiresDist(dist_string) {
  if (!dist_string) {
    return undefined;
  }
  const tmpA = dist_string.split(" ");
  let name = "";
  let version = "";
  if (!tmpA) {
    return undefined;
  }
  if (tmpA.length === 1) {
    name = tmpA[0];
  } else if (tmpA.length > 1) {
    name = tmpA[0];
    const tmpVersion = tmpA[1];
    version = tmpVersion.split(",")[0].replace(/[();=&glt><]/g, "");
  }
  return {
    name,
    version,
  };
}

/**
 * Method to parse pipfile.lock data
 *
 * @param {Object} lockData JSON data from Pipfile.lock
 * @param {Object[]} [installedMetadata] Components parsed from the installed
 *   `*.dist-info/METADATA` files of this machine, which answer before PyPI
 *   is asked
 */
export async function parsePiplockData(lockData, installedMetadata) {
  const pkgList = [];
  Object.keys(lockData)
    .filter((i) => i !== "_meta")
    .forEach((k) => {
      const depBlock = lockData[k];
      Object.keys(depBlock).forEach((p) => {
        const pkg = depBlock[p];
        if (Object.hasOwn(pkg, "version")) {
          // `===` (arbitrary equality) pins as tightly as `==`, so both are
          // stripped whole rather than leaving a stray `=` behind.
          const versionStr = pkg.version.replace(/^\s*={2,3}\s*/, "");
          pkgList.push({ name: p, version: versionStr });
        }
      });
    });
  // The installed distributions answer first, so PyPI is asked only about
  // the packages they do not cover.
  enrichFromInstalledMetadata(pkgList, installedMetadata);
  return await getPyMetadata(pkgList, false);
}

/**
 * Append a deduplicated name/value property to a component's properties array.
 *
 * @param {object} component Component to mutate.
 * @param {string} name Property name.
 * @param {string} value Property value.
 * @returns {void}
 */
export function addComponentProperty(component, name, value) {
  if (value === undefined || value === null || value === "" || !component) {
    return;
  }
  component.properties = component.properties || [];
  if (
    component.properties.some(
      (property) => property.name === name && property.value === value,
    )
  ) {
    return;
  }
  component.properties.push({
    name,
    value,
  });
}

const PYTHON_DIRECT_REFERENCE_PATTERN =
  /^([A-Za-z0-9_.-]+)(?:\[[^\]]+])?\s*@\s*(\S+)$/;

// A full SHA-1 or SHA-256 commit id.
const GIT_COMMIT_ID_PATTERN = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;

// A PEP 508 distribution name or extra.
const PEP508_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;

// A URL scheme followed by `//`, such as `https://` or `hg+https://`.
const URL_SCHEME_PATTERN = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//;

function isWindowsAbsolutePath(value) {
  return /^[a-zA-Z]:[\\/]/.test(value) || value.startsWith("\\\\");
}

function normalizePythonDependencyKey(value) {
  // Lock files carry PEP 503 names, so manifest keys are normalised the same
  // way: `ruamel.yaml` must match the locked `ruamel-yaml`.
  return normalizePep503Name(value);
}

function extractPythonDependencyKey(value) {
  const manifestSource = parsePyProjectDependencySourceString(value);
  if (manifestSource?.name) {
    return normalizePythonDependencyKey(manifestSource.name);
  }
  const packageMatch =
    typeof value === "string"
      ? value.trim().match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+])?/)
      : undefined;
  return normalizePythonDependencyKey(packageMatch?.[1]);
}

function classifyPythonManifestSourceValue(value) {
  if (typeof value !== "string" || !value.trim()) {
    return undefined;
  }
  const normalizedValue = value.trim();
  const lowerValue = normalizedValue.toLowerCase();
  if (
    lowerValue.startsWith("git+") ||
    lowerValue.startsWith("git://") ||
    lowerValue.startsWith("git@") ||
    lowerValue.startsWith("ssh://git@")
  ) {
    return {
      type: "git",
      value: normalizedValue,
    };
  }
  if (
    lowerValue.startsWith("http://") ||
    lowerValue.startsWith("https://") ||
    lowerValue.startsWith("ftp://")
  ) {
    return {
      type: "url",
      value: normalizedValue,
    };
  }
  if (
    lowerValue.startsWith("file:") ||
    normalizedValue.startsWith("./") ||
    normalizedValue.startsWith("../") ||
    normalizedValue.startsWith("/") ||
    isWindowsAbsolutePath(normalizedValue)
  ) {
    return {
      type: "path",
      value: normalizedValue,
    };
  }
  return undefined;
}

/**
 * A dependency source URL as it may appear in the BOM. User name, password,
 * query and fragment are dropped, since a deploy token or a signed download
 * can travel in any of them. The fragment of a git source is kept when it is
 * a commit id, which is how uv.lock pins the commit it resolved.
 *
 * @param {string} type Source type: `git`, `url` or `path`
 * @param {string} value Source URL or path
 * @returns {string} The value to record
 */
function sanitizePythonSourceUrl(type, value) {
  if (type !== "git" && type !== "url") {
    return value;
  }
  const sanitized = sanitizeBomUrl(value);
  if (type !== "git" || sanitized.includes("#")) {
    return sanitized;
  }
  const fragment = String(value).split("#")[1]?.trim();
  return fragment && GIT_COMMIT_ID_PATTERN.test(fragment)
    ? `${sanitized}#${fragment}`
    : sanitized;
}

function applyManifestSourceProperties(
  component,
  propertyPrefix,
  manifestSource,
) {
  if (!manifestSource?.type || !manifestSource?.value) {
    return;
  }
  addComponentProperty(
    component,
    `${propertyPrefix}:manifestSourceType`,
    manifestSource.type,
  );
  addComponentProperty(
    component,
    `${propertyPrefix}:manifestSource`,
    sanitizePythonSourceUrl(manifestSource.type, manifestSource.value),
  );
}

// Longest git URL, URL or path accepted as a dependency source. The manifest
// states a source once per package name, and every locked version of that
// name gets its own copy as `cdx:pypi:manifestSource`, so the bound keeps the
// BOM linear in the size of the two files. 4096 is PATH_MAX on Linux.
const MAX_MANIFEST_SOURCE_VALUE_LENGTH = 4096;

function recordPythonDependencySource(
  dependencySourceMap,
  dependencyName,
  sourceType,
  sourceValue,
) {
  const normalizedKey = normalizePythonDependencyKey(dependencyName);
  // TOML lets `git`, `url` and `path` hold any type; only a string is a source.
  if (
    !normalizedKey ||
    !sourceType ||
    typeof sourceValue !== "string" ||
    !sourceValue ||
    sourceValue.length > MAX_MANIFEST_SOURCE_VALUE_LENGTH
  ) {
    return;
  }
  dependencySourceMap[normalizedKey] = {
    type: sourceType,
    value: sourceValue,
  };
}

// Every locked version of a package receives one `cdx:pyproject:group`
// property per group recorded for its name, so the BOM grows with
// versions x groups. A project lists a package in a handful of groups with
// short names; the caps keep a crafted manifest from multiplying a lock file
// with thousands of versions by thousands of groups.
const MAX_DEPENDENCY_GROUPS_PER_PACKAGE = 32;
const MAX_DEPENDENCY_GROUP_NAME_LENGTH = 128;

/**
 * Record that a package is a member of a dependency group, once per group
 * and at most MAX_DEPENDENCY_GROUPS_PER_PACKAGE groups per package.
 *
 * @param {Object} groupDepsKeys Map of normalised package name to group names.
 * @param {string} dependencyKey Normalised package name.
 * @param {string} groupName Group name from the manifest.
 * @returns {void}
 */
function recordPythonDependencyGroup(groupDepsKeys, dependencyKey, groupName) {
  if (
    !dependencyKey ||
    typeof groupName !== "string" ||
    !groupName ||
    groupName.length > MAX_DEPENDENCY_GROUP_NAME_LENGTH
  ) {
    return;
  }
  if (!Object.hasOwn(groupDepsKeys, dependencyKey)) {
    groupDepsKeys[dependencyKey] = [];
  }
  const groups = groupDepsKeys[dependencyKey];
  if (
    groups.length >= MAX_DEPENDENCY_GROUPS_PER_PACKAGE ||
    groups.includes(groupName)
  ) {
    return;
  }
  groups.push(groupName);
}

function parsePyProjectDependencySourceString(value) {
  if (typeof value !== "string" || !value.includes("@")) {
    return undefined;
  }
  const directReferenceMatch = value
    .trim()
    .match(PYTHON_DIRECT_REFERENCE_PATTERN);
  if (!directReferenceMatch) {
    return undefined;
  }
  const manifestSource = classifyPythonManifestSourceValue(
    directReferenceMatch[2],
  );
  if (!manifestSource) {
    return undefined;
  }
  return {
    name: directReferenceMatch[1],
    ...manifestSource,
  };
}

function collectPythonManifestSource(pkg) {
  const sourceCandidates = [
    { kind: "git", value: pkg?.source?.git },
    { kind: "git", value: pkg?.vcs?.git },
    { kind: "url", value: pkg?.vcs?.url },
    { kind: "url", value: pkg?.source?.url },
    { kind: "path", value: pkg?.source?.path },
    { kind: "path", value: pkg?.source?.directory },
    { kind: "path", value: pkg?.source?.editable },
    { kind: "path", value: pkg?.source?.virtual },
    { kind: "path", value: pkg?.directory?.path },
    { kind: "url", value: pkg?.archive?.url },
    { kind: "path", value: pkg?.archive?.path },
  ];
  for (const candidate of sourceCandidates) {
    if (typeof candidate.value !== "string" || !candidate.value.trim()) {
      continue;
    }
    const normalizedValue = candidate.value.trim();
    if (candidate.kind === "git") {
      return {
        type: "git",
        value: normalizedValue.startsWith("git+")
          ? normalizedValue
          : `git+${normalizedValue}`,
      };
    }
    const manifestSource = classifyPythonManifestSourceValue(normalizedValue);
    if (manifestSource) {
      return manifestSource;
    }
    return {
      type: candidate.kind,
      value: normalizedValue,
    };
  }
  return undefined;
}

/**
 * Read the source a requirement names directly: `name @ <source>`, or a URL
 * whose `#egg=` fragment holds the requirement.
 *
 * @param {string} value Requirement without marker and options
 * @returns {{egg: (string|undefined), type: (string|undefined), value: (string|undefined)}|undefined}
 *   The source, with the text of the egg fragment when that names the package,
 *   or undefined when the requirement names no package that way
 */
function parsePythonRequirementManifestSource(value) {
  if (typeof value !== "string" || !value.trim()) {
    return undefined;
  }
  const normalizedValue = value.trim();
  const directReferenceMatch = normalizedValue.match(
    PYTHON_DIRECT_REFERENCE_PATTERN,
  );
  if (directReferenceMatch) {
    // `name @ <url>` always names the package. A url whose scheme is not
    // recognised, such as `hg+https://`, is left out of the BOM.
    return { ...classifyPythonManifestSourceValue(directReferenceMatch[2]) };
  }
  const hashIndex = normalizedValue.indexOf("#");
  if (hashIndex < 0 || /\s/.test(normalizedValue)) {
    return undefined;
  }
  const url = normalizedValue.slice(0, hashIndex);
  const egg = normalizedValue
    .slice(hashIndex + 1)
    .split("&")
    .find((part) => part.startsWith("egg="))
    ?.slice("egg=".length);
  // A path parameter such as `;sig=<token>` can be a credential.
  const source = classifyPythonManifestSourceValue(url.split(";", 1)[0]);
  if (!egg || !(source || URL_SCHEME_PATTERN.test(url))) {
    return undefined;
  }
  return { egg, ...source };
}

/**
 * Read and parse a pyproject.toml file, reporting a failure instead of
 * throwing.
 *
 * @param {string} tomlFile Path to the pyproject.toml file
 * @returns {Object|undefined} Parsed TOML data, or undefined when the file
 *   cannot be read or parsed
 */
function readPyProjectToml(tomlFile) {
  try {
    return parseToml(readFileSync(tomlFile, { encoding: "utf-8" }));
  } catch (err) {
    reportMessage(
      "CDX1112",
      { file: tomlFile },
      { ecosystem: "py", subject: tomlFile },
    );
    printErrorDetail(err);
    return undefined;
  }
}

/**
 * Method to parse python pyproject.toml file
 *
 * @param {string} tomlFile pyproject.toml file
 * @returns {Object} Object with parent component, root dependencies, and metadata.
 */
export function parsePyProjectTomlFile(tomlFile) {
  function handleBlock(pkg, atool) {
    for (const k of ["name", "version", "description", "license"]) {
      // We can copy string values as-is
      if (
        !pkg[k] &&
        atool[k] &&
        (typeof atool[k] === "string" || atool[k] instanceof String)
      ) {
        pkg[k] = atool[k];
      }
    }
    if (atool.authors) {
      if (Array.isArray(atool.authors) && atool.authors.length > 0) {
        // Multiple author objects
        if (
          Object.keys(atool.authors[0]).length &&
          (atool.authors[0]?.name || atool.authors[0]?.email)
        ) {
          pkg.authors = atool.authors;
        } else {
          pkg.author = atool.authors.join(", ");
        }
      } else if (
        typeof atool.authors === "string" ||
        atool.authors instanceof String
      ) {
        pkg.author = atool.authors.trim();
      }
    }
    if (atool.homepage) {
      pkg.homepage = { url: atool.homepage };
    }
    if (atool.repository) {
      pkg.repository = { url: atool.repository };
    }
    if (atool.keywords && Array.isArray(atool.keywords)) {
      pkg.tags = atool.keywords.sort();
    }
    if (atool["requires-python"]) {
      pkg.properties = [
        { name: "cdx:pypi:requiresPython", value: atool["requires-python"] },
      ];
    }
  }

  let poetryMode = false;
  let uvMode = false;
  let hatchMode = false;
  const workspacePaths = [];
  const directDepsKeys = {};
  const groupDepsKeys = {};
  const extraDepsKeys = {};
  const dependencySourceMap = {};
  const tomlData = readPyProjectToml(tomlFile);
  const pkg = {};
  if (!tomlData) {
    return {};
  }
  if (
    tomlData?.tool?.poetry ||
    tomlData?.["build-system"]?.["build-backend"]?.startsWith("poetry.core")
  ) {
    poetryMode = true;
  }
  if (tomlData?.tool?.uv) {
    uvMode = true;
  }
  if (tomlData?.["build-system"]?.["build-backend"]?.startsWith("hatchling.")) {
    hatchMode = true;
  }
  if (
    uvMode &&
    tomlData.tool.uv.workspace &&
    Array.isArray(tomlData.tool.uv.workspace?.members)
  ) {
    // Each member pattern is a file search, so the brace expansions of the
    // list are bounded as for other patterns from the scanned tree.
    const { accepted: uvMembers, refused } = boundUntrustedGlobPatterns(
      tomlData.tool.uv.workspace.members,
      { budget: 1024 },
    );
    if (refused.length) {
      const reason = `${refused.length} uv workspace member pattern(s), such as '${refused[0].pattern.substring(0, 64)}', which ${refused[0].reason}`;
      reportMessage(
        "CDX1310",
        { name: "the uv workspace", reason },
        { ecosystem: "py", subject: tomlFile },
      );
    }
    for (const amember of uvMembers) {
      const memberPyProjPaths = amember.endsWith("/*")
        ? amember.replace(/\/\*$/, "/**/pyproject.toml")
        : `${amember}/**/pyproject.toml`;
      workspacePaths.push(memberPyProjPaths);
    }
  }
  // uv and others
  if (tomlData?.project && Object.keys(tomlData.project).length) {
    handleBlock(pkg, tomlData.project);
  }
  if (tomlData?.tool && Object.keys(tomlData.tool).length) {
    for (const atoolKey of Object.keys(tomlData.tool)) {
      const atool = tomlData.tool[atoolKey];
      handleBlock(pkg, atool);
    }
  }
  if (pkg.name) {
    pkg.type = "application";
    const ppurl = build({
      type: "pypi",
      namespace: pkg.group || "" || null,
      name: pkg.name,
      version: pkg.version || "latest" || null,
    });
    pkg["bom-ref"] = decodeURIComponent(ppurl);
    pkg["purl"] = ppurl;
    pkg.evidence = {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: tomlFile,
          },
        ],
      },
    };
  }
  if (Array.isArray(tomlData?.project?.dependencies)) {
    for (const adep of tomlData.project.dependencies) {
      const dependencyKey = extractPythonDependencyKey(adep);
      if (dependencyKey) {
        directDepsKeys[dependencyKey] = true;
      }
      const manifestSource = parsePyProjectDependencySourceString(adep);
      if (manifestSource) {
        recordPythonDependencySource(
          dependencySourceMap,
          manifestSource.name,
          manifestSource.type,
          manifestSource.value,
        );
      }
    }
  }
  const declaredExtras = tomlData?.project?.["optional-dependencies"];
  for (const extra of Object.keys(declaredExtras || {})) {
    if (!Array.isArray(declaredExtras[extra])) {
      continue;
    }
    for (const adep of declaredExtras[extra]) {
      recordPythonDependencyGroup(
        extraDepsKeys,
        extractPythonDependencyKey(adep),
        extra,
      );
    }
  }
  if (tomlData["dependency-groups"]) {
    for (const agroup of Object.keys(tomlData["dependency-groups"])) {
      [tomlData["dependency-groups"][agroup]].flat().forEach((p) => {
        if (typeof p === "string" || p instanceof String) {
          const pname = normalizePythonDependencyKey(
            p.split(/(==|<=|~=|>=)/)[0].split(" ")[0],
          );
          if (!pname) {
            return;
          }
          recordPythonDependencyGroup(groupDepsKeys, pname, agroup);
          const manifestSource = parsePyProjectDependencySourceString(p);
          if (manifestSource) {
            recordPythonDependencySource(
              dependencySourceMap,
              manifestSource.name,
              manifestSource.type,
              manifestSource.value,
            );
          }
        } else {
          return;
        }
      });
    }
  }
  if (tomlData?.tool?.poetry?.dependencies) {
    for (const adep of Object.keys(tomlData?.tool?.poetry?.dependencies)) {
      // poetry keys keep the author's casing (Click = "^8.1"), while every
      // consumer of directDepsKeys looks entries up with the normalised
      // (lowercase, hyphenated) package name, so normalise at the source.
      const poetryDepKey = normalizePythonDependencyKey(adep);
      if (
        !poetryDepKey ||
        [
          "python",
          "py",
          "pytest",
          "pylint",
          "ruff",
          "setuptools",
          "bandit",
        ].includes(poetryDepKey)
      ) {
        continue;
      }
      directDepsKeys[poetryDepKey] = true;
      const poetryDependency = tomlData.tool.poetry.dependencies[adep];
      if (poetryDependency?.git) {
        recordPythonDependencySource(
          dependencySourceMap,
          adep,
          "git",
          poetryDependency.git,
        );
      } else if (poetryDependency?.url) {
        recordPythonDependencySource(
          dependencySourceMap,
          adep,
          "url",
          poetryDependency.url,
        );
      } else if (poetryDependency?.path) {
        recordPythonDependencySource(
          dependencySourceMap,
          adep,
          "path",
          poetryDependency.path,
        );
      }
    } // for
    // Group keys are matched against the normalised package names from the
    // lock file, so they are normalised here too.
    if (tomlData?.tool?.poetry?.group) {
      for (const agroup of Object.keys(tomlData.tool.poetry.group)) {
        for (const adep of Object.keys(
          tomlData.tool.poetry.group[agroup]?.dependencies,
        )) {
          const poetryGroupDepKey = normalizePythonDependencyKey(adep);
          if (!poetryGroupDepKey) {
            continue;
          }
          recordPythonDependencyGroup(groupDepsKeys, poetryGroupDepKey, agroup);
          const poetryDependency =
            tomlData.tool.poetry.group[agroup]?.dependencies?.[adep];
          if (poetryDependency?.git) {
            recordPythonDependencySource(
              dependencySourceMap,
              adep,
              "git",
              poetryDependency.git,
            );
          } else if (poetryDependency?.url) {
            recordPythonDependencySource(
              dependencySourceMap,
              adep,
              "url",
              poetryDependency.url,
            );
          } else if (poetryDependency?.path) {
            recordPythonDependencySource(
              dependencySourceMap,
              adep,
              "path",
              poetryDependency.path,
            );
          }
        }
      } // for
    }
  }
  if (tomlData?.tool?.uv?.sources) {
    for (const adep of Object.keys(tomlData.tool.uv.sources)) {
      const uvSource = Array.isArray(tomlData.tool.uv.sources[adep])
        ? tomlData.tool.uv.sources[adep][0]
        : tomlData.tool.uv.sources[adep];
      if (uvSource?.git) {
        recordPythonDependencySource(
          dependencySourceMap,
          adep,
          "git",
          uvSource.git,
        );
      } else if (uvSource?.url) {
        recordPythonDependencySource(
          dependencySourceMap,
          adep,
          "url",
          uvSource.url,
        );
      } else if (uvSource?.path) {
        recordPythonDependencySource(
          dependencySourceMap,
          adep,
          "path",
          uvSource.path,
        );
      }
    }
  }
  return {
    parentComponent: pkg,
    poetryMode,
    uvMode,
    hatchMode,
    workspacePaths,
    directDepsKeys,
    groupDepsKeys,
    extraDepsKeys,
    dependencySourceMap,
  };
}

// The `python` key of a Poetry dependencies table constrains the interpreter
// the project runs on; it never names a package of the project.
const POETRY_INTERPRETER_KEYS = new Set(["python"]);

// Names of the standard library that are also distributions people install
// from PyPI: the packaging tools and the backports. A requirements entry that
// is only such a name means the distribution.
const STDLIB_NAMED_DISTRIBUTIONS = new Set([
  "argparse",
  "asyncio",
  "configparser",
  "contextvars",
  "dataclasses",
  "enum",
  "importlib",
  "ipaddress",
  "multiprocessing",
  "pathlib",
  "pip",
  "setuptools",
  "ssl",
  "statistics",
  "typing",
  "uuid",
  "wsgiref",
]);
const STDLIB_MODULES = new Set(PYTHON_STD_MODULES);

/**
 * Whether an entry of a manifest names a distribution rather than a module of
 * the standard library that was listed by mistake (`os`, `sys`).
 *
 * @param {string} name Name as the manifest writes it
 * @param {boolean} hasDetail Whether the entry says more than the name: a
 *   specifier, extras, a marker, a hash or a direct reference, none of which a
 *   module can have
 * @returns {boolean} true for a distribution
 */
function namesPythonDistribution(name, hasDetail) {
  const key = name.toLowerCase();
  return (
    hasDetail || !STDLIB_MODULES.has(key) || STDLIB_NAMED_DISTRIBUTIONS.has(key)
  );
}

/**
 * Split a requirement without its marker into the package name, the extras and
 * the text after them: a specifier set or a direct reference.
 *
 * @param {string} text Requirement text
 * @returns {{name: string, extras: string[], rest: string}|undefined} The
 *   parts, or undefined when the text does not start with a package name
 */
function splitPythonRequirement(text) {
  // dotAll, so that `(.*)$` takes whatever follows the name, a U+2028 or
  // U+2029 included. A line separator that `.` cannot cross makes the match
  // fail only after backtracking through the whole name.
  const match = text.match(/^([a-zA-Z0-9_\-.]+)(?:\s*\[([^\]]*)\])?(.*)$/s);
  if (!match) {
    return undefined;
  }
  return {
    name: match[1],
    extras: (match[2] || "")
      .split(",")
      .map((extra) => extra.trim())
      .filter((extra) => PEP508_NAME.test(extra)),
    rest: match[3].trim(),
  };
}

/**
 * Build one declared-dependency component from a requirement string and add
 * its bom-ref to the parent's dependsOn list.
 *
 * The entry describes what the manifest declares, never what is installed: no
 * version is resolved, so the component carries no version. PEP 440 ranges
 * have no vers converter in this code base, so the requirement as the
 * manifest declares it, extras and environment markers included, travels in
 * the `cdx:pypi:declaredVersionRange` property, and the component carries
 * `isExternal: true` on CycloneDX 1.7 the way an install-provided dependency
 * is marked. One base package may be declared more than once, an extras or
 * marker form of it alongside the plain form; each declaration is emitted,
 * and the caller's trim merges them into one component that keeps every
 * declared string. An entry whose name cannot form a valid purl, or that is
 * only the name of a standard library module (see namesPythonDistribution), is
 * dropped rather than emitted wrong.
 *
 * @param {string} requirement Requirement string from a manifest
 * @param {string} scope CycloneDX scope of the declared dependency
 * @param {Object[]} components Component list to append to
 * @param {Set<string>} dependsOn Bom-ref set of the declaring parent
 */
function addDeclaredPypiComponent(requirement, scope, components, dependsOn) {
  if (typeof requirement !== "string" || !requirement.trim()) {
    return;
  }
  const text = requirement.trim();
  const parsed = splitPythonRequirement(text);
  if (
    !parsed ||
    !namesPythonDistribution(parsed.name, text.length > parsed.name.length)
  ) {
    return;
  }
  const purlString = pypiPurl(parsed.name);
  if (!purlString) {
    return;
  }
  const bomRef = decodeURIComponent(purlString);
  components.push({
    name: parsed.name,
    purl: purlString,
    "bom-ref": bomRef,
    type: "library",
    scope,
    isExternal: true,
    properties: [
      {
        name: "cdx:pypi:declaredVersionRange",
        value: text,
      },
    ],
  });
  dependsOn.add(bomRef);
}

/**
 * The declared range of a Poetry dependency entry: the version constraint of
 * a table entry, else the git, URL or path source it names. A git or URL
 * source is cleaned of credentials at parse time, the way the npm flow
 * records its specifiers, so the exported parser never hands a token on.
 *
 * @param {string|Object} declared Value of a Poetry dependencies table entry
 * @returns {string|undefined} The declared value, or undefined
 */
function declaredPoetryRange(declared) {
  if (typeof declared === "string" || declared instanceof String) {
    const value = declared.trim();
    return value.length ? value : undefined;
  }
  if (declared && typeof declared === "object") {
    if (
      (typeof declared.version === "string" ||
        declared.version instanceof String) &&
      declared.version.trim().length
    ) {
      return declared.version.trim();
    }
    for (const key of ["git", "url", "path"]) {
      const value = declared[key];
      if (
        (typeof value === "string" || value instanceof String) &&
        value.trim().length
      ) {
        const text = value.trim();
        return key === "path" ? text : sanitizeBomUrl(text);
      }
    }
  }
  return undefined;
}

/**
 * Build one declared-dependency component for a Poetry dependencies entry,
 * whose package name is the table key.
 *
 * @param {string} name Key of the Poetry dependencies table
 * @param {string|Object} declared Value of the entry
 * @param {string} scope CycloneDX scope of the declared dependency
 * @param {Object[]} components Component list to append to
 * @param {Set<string>} dependsOn Bom-ref set of the declaring parent
 */
function addDeclaredPoetryComponent(
  name,
  declared,
  scope,
  components,
  dependsOn,
) {
  if (
    !name ||
    POETRY_INTERPRETER_KEYS.has(normalizePythonDependencyKey(name))
  ) {
    return;
  }
  const purlString = pypiPurl(name);
  if (!purlString) {
    return;
  }
  const bomRef = decodeURIComponent(purlString);
  const component = {
    name,
    purl: purlString,
    "bom-ref": bomRef,
    type: "library",
    scope,
    isExternal: true,
    properties: [],
  };
  const range = declaredPoetryRange(declared);
  if (range) {
    component.properties.push({
      name: "cdx:pypi:declaredVersionRange",
      value: range,
    });
  }
  if (declared && typeof declared === "object" && declared.optional === true) {
    component.scope = "optional";
  }
  components.push(component);
  dependsOn.add(bomRef);
}

/**
 * Parse the declared dependencies of a pyproject.toml manifest and build one
 * declared-dependency component per entry, together with the dependency-graph
 * entry that lists them against the component that declares them.
 *
 * Read are the PEP 621 `[project] dependencies` (required scope) and
 * `[project.optional-dependencies]` groups (optional scope), and the Poetry
 * `[tool.poetry.dependencies]` table (required, optional when the entry sets
 * `optional = true`) with its `[tool.poetry.group.<name>.dependencies]`
 * tables, whose scope follows the sibling group table's `optional` flag:
 * required by default, optional when the group sets `optional = true`, with
 * an entry-level `optional = true` still winning. The entries describe what
 * the manifest declares, never what is installed, so no version is resolved;
 * see addDeclaredPypiComponent for how the declared range is recorded.
 *
 * @param {string} pyProjectFile Path to the pyproject.toml file
 * @param {string} parentBomRef Bom-ref of the component that declares the
 *   dependencies; when set, the returned dependency graph lists the entries
 *   against it
 * @returns {{components: Object[], dependencies: Object[]}} Declared
 *   dependency components and the dependency-graph entry for the parent;
 *   empty lists when the manifest does not parse
 */
export function parsePyProjectManifestDependencies(
  pyProjectFile,
  parentBomRef,
) {
  const components = [];
  const dependsOn = new Set();
  const tomlData = readPyProjectToml(pyProjectFile);
  if (!tomlData) {
    return { components, dependencies: [] };
  }
  if (Array.isArray(tomlData?.project?.dependencies)) {
    for (const requirement of tomlData.project.dependencies) {
      addDeclaredPypiComponent(requirement, "required", components, dependsOn);
    }
  }
  const optionalDependencies = tomlData?.project?.["optional-dependencies"];
  if (optionalDependencies && typeof optionalDependencies === "object") {
    for (const group of Object.keys(optionalDependencies)) {
      const requirements = optionalDependencies[group];
      if (!Array.isArray(requirements)) {
        continue;
      }
      for (const requirement of requirements) {
        addDeclaredPypiComponent(
          requirement,
          "optional",
          components,
          dependsOn,
        );
      }
    }
  }
  const poetryDependencies = tomlData?.tool?.poetry?.dependencies;
  if (poetryDependencies && typeof poetryDependencies === "object") {
    for (const name of Object.keys(poetryDependencies)) {
      addDeclaredPoetryComponent(
        name,
        poetryDependencies[name],
        "required",
        components,
        dependsOn,
      );
    }
  }
  const poetryGroups = tomlData?.tool?.poetry?.group;
  if (poetryGroups && typeof poetryGroups === "object") {
    for (const group of Object.keys(poetryGroups)) {
      const groupDependencies = poetryGroups[group]?.dependencies;
      if (!groupDependencies || typeof groupDependencies !== "object") {
        continue;
      }
      // The group table next to the dependencies table decides the scope:
      // `optional = true` marks a group `poetry install` leaves out, and a
      // group without the flag, the default `main` group included, installs
      // with the project.
      const groupOptional = poetryGroups[group]?.optional === true;
      for (const name of Object.keys(groupDependencies)) {
        addDeclaredPoetryComponent(
          name,
          groupDependencies[name],
          groupOptional ? "optional" : "required",
          components,
          dependsOn,
        );
      }
    }
  }
  const dependencies = [];
  if (parentBomRef && dependsOn.size) {
    dependencies.push({
      ref: parentBomRef,
      dependsOn: [...dependsOn].sort(),
    });
  }
  return { components, dependencies };
}

/**
 * Parse the sections of a setup.cfg file, a setuptools INI manifest.
 *
 * Entries follow the configparser shapes setuptools reads: a `key = value`
 * or `key: value` line under a `[section]` header, with a value that
 * continues on the following indented lines, one entry per line. Comments
 * open with `#` or `;`. Keys and section names are folded to lower case.
 * Interpolation expressions such as `attr:` are kept as written.
 *
 * @param {string} setupCfgText Contents of the setup.cfg file
 * @returns {Map<string, Map<string, string[]>>} Sections keyed by name, each
 *   holding the entries of the section, values one entry per line
 */
function parseSetupCfgSections(setupCfgText) {
  const sections = new Map();
  let sectionName;
  let entryKey;
  for (const rawLine of `${setupCfgText}`.split(/\r?\n/)) {
    const continues = /^\s/.test(rawLine);
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) {
      continue;
    }
    if (line.startsWith("[") && line.endsWith("]")) {
      sectionName = line.slice(1, -1).trim().toLowerCase();
      if (!sections.has(sectionName)) {
        sections.set(sectionName, new Map());
      }
      entryKey = undefined;
      continue;
    }
    if (!sectionName) {
      continue;
    }
    const section = sections.get(sectionName);
    if (continues && entryKey && section.has(entryKey)) {
      section.get(entryKey).push(line);
      continue;
    }
    // The delimiter is whichever of `=` and `:` comes first, the way
    // configparser reads the line
    const equalsIndex = line.indexOf("=");
    const colonIndex = line.indexOf(":");
    const delimiterIndex =
      equalsIndex === -1
        ? colonIndex
        : colonIndex === -1
          ? equalsIndex
          : Math.min(equalsIndex, colonIndex);
    if (delimiterIndex <= 0) {
      continue;
    }
    entryKey = line.substring(0, delimiterIndex).trim().toLowerCase();
    if (!entryKey) {
      continue;
    }
    section.set(entryKey, [line.substring(delimiterIndex + 1).trim()]);
  }
  return sections;
}

// A plain distribution name a setup.cfg `[metadata]` section may declare. An
// `attr:` or `file:` expression names nothing until setuptools evaluates it.
const SETUP_CFG_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
// A plain version. The same bound as setuptools accepts for a literal.
const SETUP_CFG_VERSION_PATTERN = /^[A-Za-z0-9.+!]{1,32}$/;

/**
 * Parse the declared dependencies of a setup.cfg manifest and build one
 * declared-dependency component per entry, together with the dependency-graph
 * entry that lists them against the component that declares them.
 *
 * Read are the `[options] install_requires` entries (required scope) and the
 * `[options.extras_require]` groups (optional scope), one requirement per
 * line. The entries describe what the manifest declares, never what is
 * installed, so no version is resolved; see addDeclaredPypiComponent for how
 * the declared range is recorded. The project identity the `[metadata]`
 * section declares is returned alongside, so a project whose only manifest is
 * the setup.cfg file can name its subject the way a pyproject.toml does.
 *
 * @param {string} setupCfgFile Path to the setup.cfg file
 * @param {string} parentBomRef Bom-ref of the component that declares the
 *   dependencies; when set, the returned dependency graph lists the entries
 *   against it
 * @returns {{components: Object[], dependencies: Object[], name: (string|undefined), version: (string|undefined)}}
 *   Declared dependency components, the dependency-graph entry for the
 *   parent, and the identity the metadata section declares
 */
export function parseSetupCfgManifestDependencies(setupCfgFile, parentBomRef) {
  const components = [];
  const dependsOn = new Set();
  let sections;
  try {
    sections = parseSetupCfgSections(
      readFileSync(setupCfgFile, { encoding: "utf-8" }),
    );
  } catch (err) {
    reportMessage(
      "CDX1112",
      { file: setupCfgFile },
      { ecosystem: "py", subject: setupCfgFile },
    );
    printErrorDetail(err);
    return { components, dependencies: [] };
  }
  const metadata = sections.get("metadata");
  const name = metadata?.get("name")?.[0];
  const version = metadata?.get("version")?.[0];
  const installRequires = sections.get("options")?.get("install_requires");
  if (installRequires?.length) {
    for (const requirement of installRequires) {
      addDeclaredPypiComponent(requirement, "required", components, dependsOn);
    }
  }
  const extrasRequire = sections.get("options.extras_require");
  if (extrasRequire) {
    for (const requirements of extrasRequire.values()) {
      for (const requirement of requirements) {
        addDeclaredPypiComponent(
          requirement,
          "optional",
          components,
          dependsOn,
        );
      }
    }
  }
  const dependencies = [];
  if (parentBomRef && dependsOn.size) {
    dependencies.push({
      ref: parentBomRef,
      dependsOn: [...dependsOn].sort(),
    });
  }
  return {
    components,
    dependencies,
    name: SETUP_CFG_NAME_PATTERN.test(`${name}`) ? name : undefined,
    version: SETUP_CFG_VERSION_PATTERN.test(`${version}`) ? version : undefined,
  };
}

/**
 * The locked file that `source.url` of a package downloads, which carries the
 * hash of that reference. uv writes the hash on the wheel with the same url,
 * or on an sdist entry that has neither url nor path. poetry lists the one
 * file of a `url` or `file` source.
 *
 * @param {object} pkg Lock file package entry
 * @param {object[]} [files] The files poetry lists for the package
 * @returns {object|undefined} The file entry
 */
function pythonLockSourceFile(pkg, files) {
  const wheel = Array.isArray(pkg.wheels)
    ? pkg.wheels.find((w) => w?.url === pkg.source.url)
    : undefined;
  if (wheel) {
    return wheel;
  }
  if (pkg.sdist && !pkg.sdist.url && !pkg.sdist.path) {
    return pkg.sdist;
  }
  const isFileSource = ["url", "file"].includes(pkg.source.type);
  return isFileSource && Array.isArray(files) && files.length === 1
    ? files[0]
    : undefined;
}

function collectPythonLockDistributionReferences(pkg, files) {
  const externalReferences = [];

  function addExternalReference(type, url, comment, file) {
    if (typeof url !== "string" || !url.trim()) {
      return;
    }
    const normalizedUrl = sanitizePythonSourceUrl(
      type === "vcs" ? "git" : "url",
      url.trim(),
    );
    const reference = {
      type,
      url: normalizedUrl,
      comment,
    };
    const hashes = collectLockFileHashes(file);
    if (hashes) {
      reference.hashes = hashes;
    }
    externalReferences.push(reference);
  }

  addExternalReference(
    "distribution",
    pkg?.archive?.url,
    "archive",
    pkg?.archive,
  );
  addExternalReference("distribution", pkg?.sdist?.url, "sdist", pkg?.sdist);
  if (Array.isArray(pkg?.wheels)) {
    for (const wheel of pkg.wheels) {
      addExternalReference(
        "distribution",
        wheel?.url,
        wheel?.file || wheel?.name || wheel?.filename || "wheel",
        wheel,
      );
    }
  }
  const vcsSource = [
    { kind: "url", value: pkg?.vcs?.url },
    { kind: "git", value: pkg?.vcs?.git },
    { kind: "git", value: pkg?.source?.git },
  ].find(
    (entry) => typeof entry.value === "string" && entry.value.trim().length > 0,
  );
  if (vcsSource) {
    const vcsUrl = vcsSource.value.trim();
    const normalizedVcsUrl =
      vcsSource.kind === "git" && !vcsUrl.startsWith("git+")
        ? `git+${vcsUrl}`
        : vcsUrl;
    addExternalReference("vcs", normalizedVcsUrl, "vcs");
  }
  if (pkg?.source?.url) {
    const manifestSource = classifyPythonManifestSourceValue(pkg.source.url);
    const isVcs = manifestSource?.type === "git";
    addExternalReference(
      isVcs ? "vcs" : "distribution",
      pkg.source.url,
      "source",
      isVcs ? undefined : pythonLockSourceFile(pkg, files),
    );
  }
  const component = {};
  mergeExternalReferences(component, externalReferences);
  return component.externalReferences || [];
}

function normalizePythonLockVersion(version) {
  return version ? `${version}`.trim().toLowerCase() : "";
}

/**
 * The key a locked package and its `[metadata.files]` entries are matched by:
 * the normalised name and the version, separated by a space, which is also
 * how pdm keys the table.
 *
 * @param {string} name Package name
 * @param {string} version Package version
 * @returns {string} The key
 */
function pythonLockMetadataFilesKey(name, version) {
  return `${normalizePythonDependencyKey(name)} ${normalizePythonLockVersion(version)}`;
}

const SDIST_EXTENSIONS = [
  ".tar.gz",
  ".tar.bz2",
  ".tar.xz",
  ".tgz",
  ".tar",
  ".zip",
];

/**
 * The version a wheel or sdist file name carries.
 *
 * A wheel is `<name>-<version>(-<build>)?-<python>-<abi>-<platform>.whl`,
 * where neither the name nor the version contains a hyphen. An sdist is
 * `<name>-<version>.<ext>`, where an older name may still contain hyphens, so
 * the version is the longest part after a hyphen that is one of the versions
 * the package is locked at. Only the tail that could hold such a version is
 * searched, so a long file name costs linear time.
 *
 * @param {string} fileName File name
 * @param {{versions: Set<string>, maxLength: number}} locked The versions the
 *   package is locked at, and the length of the longest
 * @returns {string | undefined} The version, or undefined if none is found
 */
function pythonDistributionFileVersion(fileName, locked) {
  if (typeof fileName !== "string") {
    return undefined;
  }
  const name = fileName.trim().toLowerCase();
  if (name.endsWith(".whl")) {
    const parts = name.slice(0, -4).split("-");
    return parts.length >= 5 && locked.versions.has(parts[1])
      ? parts[1]
      : undefined;
  }
  const extension = SDIST_EXTENSIONS.find((ext) => name.endsWith(ext));
  if (!extension) {
    return undefined;
  }
  const stem = name.slice(0, -extension.length);
  let found;
  for (
    let i = stem.lastIndexOf("-");
    i !== -1 && stem.length - i - 1 <= locked.maxLength;
    i = i > 0 ? stem.lastIndexOf("-", i - 1) : -1
  ) {
    const version = stem.slice(i + 1);
    if (locked.versions.has(version)) {
      found = version;
    }
  }
  return found;
}

/**
 * Index the files of a poetry or pdm lock file by package, handing every
 * entry to one locked name and version at most.
 *
 * poetry 2.x and pdm 4.x list the files in the package entry. pdm writes one
 * entry per combination of extras of a package, each with the same files.
 * Older lock files have a `[metadata.files]` table instead.
 *
 * pdm keys the table by `<name> <version>`. poetry 1.x keys it by the bare
 * name, and when a name is locked at several versions the list holds the files
 * of all of them, so each version only takes the files whose name carries it.
 * Copying the whole list onto every version would otherwise build
 * versions x files components from a lock file of versions + files lines.
 *
 * @param {object} lockTomlObj Parsed lock file
 * @param {object[]} packageEntries The `[[package]]` entries of the lock file
 * @returns {Map<string, object[]>} File entries by {@link pythonLockMetadataFilesKey}
 */
function indexPythonLockMetadataFileEntries(lockTomlObj, packageEntries) {
  const entriesByPackage = new Map();
  for (const apkg of packageEntries) {
    if (Array.isArray(apkg?.files)) {
      const key = pythonLockMetadataFilesKey(apkg.name, apkg.version);
      const files = entriesByPackage.get(key) || new Map();
      for (const fileEntry of apkg.files) {
        files.set(
          `${fileEntry?.file} ${fileEntry?.url} ${fileEntry?.hash}`,
          fileEntry,
        );
      }
      entriesByPackage.set(key, files);
    }
  }
  for (const [key, files] of entriesByPackage) {
    entriesByPackage.set(key, [...files.values()]);
  }
  if (!lockTomlObj?.metadata?.files) {
    return entriesByPackage;
  }
  const lockedVersionsByName = new Map();
  for (const apkg of packageEntries) {
    const nameKey = normalizePythonDependencyKey(apkg?.name);
    if (!nameKey) {
      continue;
    }
    if (!lockedVersionsByName.has(nameKey)) {
      lockedVersionsByName.set(nameKey, { versions: new Set(), maxLength: 0 });
    }
    const locked = lockedVersionsByName.get(nameKey);
    const version = normalizePythonLockVersion(apkg.version);
    locked.versions.add(version);
    locked.maxLength = Math.max(locked.maxLength, version.length);
  }
  const addEntry = (key, fileEntry) => {
    if (!entriesByPackage.has(key)) {
      entriesByPackage.set(key, []);
    }
    entriesByPackage.get(key).push(fileEntry);
  };
  for (const [entryKey, entryValues] of Object.entries(
    lockTomlObj.metadata.files,
  )) {
    if (!Array.isArray(entryValues)) {
      continue;
    }
    // pdm keys the table by "<name> <version>"; only the name is normalised.
    const spaceIndex = entryKey.indexOf(" ");
    const key =
      spaceIndex === -1
        ? normalizePythonDependencyKey(entryKey)
        : `${normalizePythonDependencyKey(entryKey.slice(0, spaceIndex))} ${normalizePythonLockVersion(entryKey.slice(spaceIndex + 1))}`;
    const locked = lockedVersionsByName.get(key);
    if (!locked) {
      // pdm: the key already names the version
      for (const fileEntry of entryValues) {
        addEntry(key, fileEntry);
      }
    } else if (locked.versions.size === 1) {
      const version = locked.versions.values().next().value;
      for (const fileEntry of entryValues) {
        addEntry(`${key} ${version}`, fileEntry);
      }
    } else {
      for (const fileEntry of entryValues) {
        const version = pythonDistributionFileVersion(
          derivePythonLockMetadataFileName(fileEntry),
          locked,
        );
        if (version !== undefined) {
          addEntry(`${key} ${version}`, fileEntry);
        }
      }
    }
  }
  return entriesByPackage;
}

/**
 * Derive a file name for a file entry of a python lock file.
 *
 *  - poetry.lock `[metadata.files]` entries carry a `file` key.
 *  - pdm.lock `[metadata.files]` entries carry a `url` key (no `file`).
 *  - pylock.toml / uv.lock artifacts can carry an explicit `name`, a local
 *    `path`, and/or a `url`.
 *
 * @param {object} fileEntry A single lock-file file entry.
 * @returns {string | undefined} The derived file name, or undefined when none can be derived.
 */
export function derivePythonLockMetadataFileName(fileEntry) {
  if (!fileEntry || typeof fileEntry !== "object") {
    return undefined;
  }
  // Explicit filenames (pylock `name`, poetry `file`) win over derived ones.
  for (const key of ["file", "name"]) {
    const value = fileEntry[key];
    if (typeof value === "string" && value.trim()) {
      return basename(value.trim());
    }
  }
  // Local artifact paths (pylock `path`).
  if (typeof fileEntry.path === "string" && fileEntry.path.trim()) {
    const name = basename(fileEntry.path.trim());
    if (name) {
      return name;
    }
  }
  // Remote artifact URLs (pdm `url`, uv/pylock `url`). Strip the query string
  // and fragment by reading the pathname, and percent-decode the basename.
  if (typeof fileEntry.url === "string" && fileEntry.url.trim()) {
    const rawUrl = fileEntry.url.trim();
    let name;
    try {
      name = basename(new URL(rawUrl).pathname);
    } catch (_err) {
      // Not an absolute URL - treat it as a path-like string.
      name = basename(rawUrl);
    }
    if (name) {
      try {
        name = decodeURIComponent(name);
      } catch (_err) {
        // Ignore malformed URLs and fall through to undefined.
      }
      if (name) {
        return name;
      }
    }
  }
  return undefined;
}

function collectPythonLockMetadataDistributionReferences(fileEntries) {
  const distributionReferences = [];
  for (const fileEntry of fileEntries || []) {
    if (typeof fileEntry?.url !== "string" || !fileEntry.url.trim()) {
      continue;
    }
    const reference = {
      type: "distribution",
      url: sanitizeBomUrl(fileEntry.url.trim()),
      comment: fileEntry.file,
    };
    const hashes = collectLockFileHashes(fileEntry);
    if (hashes) {
      reference.hashes = hashes;
    }
    distributionReferences.push(reference);
  }
  return distributionReferences;
}

/**
 * Normalise a Python distribution name the way PEP 503 does, so an installed
 * distribution and the lockfile entry it belongs to compare equal whatever
 * separator and case each of them used.
 *
 * @param {string} value Distribution name
 * @returns {string|undefined} The normalised name, or undefined for no name
 */
export function normalizePep503Name(value) {
  if (typeof value !== "string" || !value.trim()) {
    return undefined;
  }
  return value
    .trim()
    .toLowerCase()
    .replaceAll(/[-_.]+/g, "-");
}

/**
 * The key an installed distribution and a lockfile entry are matched by: the
 * PEP 503 normalised name and the version.
 *
 * @param {Object} p Component with `name` and `version`
 * @returns {string|undefined} The key, or undefined without a name or version
 */
export function installedMetadataKey(p) {
  const name = normalizePep503Name(p?.name);
  const version = typeof p?.version === "string" ? p.version.trim() : "";
  return name && version ? `${name}@${version}` : undefined;
}

// The installed distributions of a list by their key. A scan matches one list
// against every manifest it finds, so the keys of a list are built once and a
// manifest costs only its own entries.
const installedMetadataIndexCache = new WeakMap();

/**
 * Index the installed distributions by {@link installedMetadataKey}.
 *
 * @param {Object[]} installedMetadata Components parsed from installed
 *   `*.dist-info/METADATA` files
 * @returns {Map<string, Object[]>} The distributions of each key, in list order
 */
function indexInstalledMetadata(installedMetadata) {
  let cached = installedMetadataIndexCache.get(installedMetadata);
  // A list that grew or shrank since it was indexed is indexed again.
  if (cached?.length !== installedMetadata.length) {
    const index = new Map();
    for (const md of installedMetadata) {
      const key = installedMetadataKey(md);
      if (!key) {
        continue;
      }
      const sameKey = index.get(key);
      if (sameKey) {
        sameKey.push(md);
      } else {
        index.set(key, [md]);
      }
    }
    cached = { index, length: installedMetadata.length };
    installedMetadataIndexCache.set(installedMetadata, cached);
  }
  return cached.index;
}

/**
 * Enrich lockfile entries from the installed distributions on this machine,
 * before PyPI is asked.
 *
 * Each entry of `installedMetadata` is a component as
 * {@link parseBdistMetadata} builds it from an installed `*.dist-info/METADATA`
 * file. An entry is matched to the lockfile component with the same PEP 503
 * normalised name and the same version, and fills the fields it lacks, so the
 * registry is left only what the installed distributions do not answer. An
 * installed release of another version describes a different release, so it
 * enriches nothing. The distributions enrich the entries in place; no new
 * components are created.
 *
 * @param {Object[]} pkgList Lockfile components, enriched in place
 * @param {Object[]} installedMetadata Components parsed from installed
 *   `*.dist-info/METADATA` files
 * @returns {Set<string>} The keys of the installations that enriched an entry,
 *   as {@link installedMetadataKey} builds them, so a caller that also walks
 *   the METADATA files can skip those as components
 */
export function enrichFromInstalledMetadata(pkgList, installedMetadata) {
  const byKey = new Map();
  for (const p of pkgList || []) {
    const key = installedMetadataKey(p);
    if (key && !byKey.has(key)) {
      byKey.set(key, p);
    }
  }
  const enriched = new Set();
  if (!byKey.size || !Array.isArray(installedMetadata)) {
    return enriched;
  }
  const installedByKey = indexInstalledMetadata(installedMetadata);
  for (const [key, p] of byKey) {
    for (const md of installedByKey.get(key) || []) {
      enriched.add(key);
      if (!p.description?.trim() && md.description?.trim()) {
        p.description = md.description;
      }
      if (!p.license && md.licenses?.length) {
        // The licence field holds the names a lockfile consumer expects; the
        // CycloneDX licence objects travel in `licenses`.
        p.license = md.licenses
          .map((alicense) => alicense.expression || alicense.license?.name)
          .filter((aname) => aname?.length);
        p.licenses = md.licenses;
      }
      if (!p.homepage && md.homepage) {
        p.homepage = md.homepage;
      }
      if (!p.repository && md.repository) {
        p.repository = md.repository;
      }
      if (!p.author && md.author) {
        p.author = md.author;
      }
    }
  }
  return enriched;
}

// The interpreter cdxgen assumes for a lock file's environment. A marker that
// tests the implementation against it is decidable without a target machine.
const IMPLEMENTATION_CLAUSE_RE =
  /^(platform_python_implementation|implementation_name)\s*(==|!=)\s*(['"])([A-Za-z]+)\3$/;

function implementationClauseIsFalse(clause) {
  const match = IMPLEMENTATION_CLAUSE_RE.exec(clause.trim());
  if (!match) {
    return false;
  }
  const expected = match[1] === "implementation_name" ? "cpython" : "CPython";
  const equal = match[4] === expected;
  return match[2] === "==" ? !equal : equal;
}

/**
 * Whether an environment marker is false for every CPython interpreter. Only
 * `platform_python_implementation` and `implementation_name` clauses are
 * decided; anything else, or a marker with parentheses, is treated as possibly
 * true, so the answer errs towards keeping a package.
 *
 * @param {string} marker PEP 508 environment marker
 * @returns {boolean} true when no CPython environment satisfies the marker
 */
export function markerExcludesCPython(marker) {
  if (typeof marker !== "string" || !marker.trim() || /[()]/.test(marker)) {
    return false;
  }
  // Whitespace is collapsed first, as in parseReqEnvMarkers, so the operators
  // are split on as plain strings. A pattern such as `/\s+or\s+/` takes time
  // quadratic in the length of a whitespace run that no operator follows.
  return marker
    .replace(/\s+/g, " ")
    .split(" or ")
    .every((disjunct) =>
      disjunct.split(" and ").some(implementationClauseIsFalse),
    );
}

/**
 * The purl of a package entry of a lock file.
 *
 * @param {object} apkg Package entry
 * @returns {string} The purl
 */
function pythonLockPurl(apkg) {
  return build({
    type: "pypi",
    namespace: null,
    name: apkg.name,
    version: apkg.version || null,
  });
}

/**
 * The dependencies a package entry of a lock file lists, whatever its format.
 *
 * uv.lock and pylock.toml list tables, pdm.lock requirement strings, and
 * poetry.lock a table of constraints by name, where a value can be a list of
 * alternatives. The extras and development groups of a uv.lock entry are
 * dependencies too: urllib3 has no required ones, only the `brotli`, `socks`
 * and `zstd` extras.
 *
 * @param {object} apkg Package entry
 * @returns {Object[]} The dependencies, as PythonLockIndex.resolve() takes them
 */
function listPythonLockDependencies(apkg) {
  const listed = [
    apkg.dependencies,
    ...Object.values(apkg["dev-dependencies"] || {}),
    ...Object.values(apkg["optional-dependencies"] || {}),
  ]
    .filter(Array.isArray)
    .flat();
  const dependencies = [];
  for (const dependency of listed) {
    if (typeof dependency === "string") {
      const requirement = splitPythonRequirement(dependency.trim());
      if (requirement) {
        const [constraint, marker] = requirement.rest.split(";", 2);
        dependencies.push({ name: requirement.name, constraint, marker });
      }
    } else if (typeof dependency?.name === "string") {
      dependencies.push(dependency);
    }
  }
  if (apkg.dependencies && !Array.isArray(apkg.dependencies)) {
    for (const [name, declared] of Object.entries(apkg.dependencies)) {
      for (const alternative of [declared].flat()) {
        dependencies.push({
          name,
          constraint:
            typeof alternative === "string"
              ? alternative
              : alternative?.version,
          marker: alternative?.markers,
        });
      }
    }
  }
  return dependencies;
}

function recordMarkerEdge(markerEdges, depKey, apkgDep) {
  if (!depKey) {
    return;
  }
  const edge = markerEdges.get(depKey) || {
    total: 0,
    cpythonExcluded: 0,
    markers: new Set(),
  };
  edge.total += 1;
  const marker = typeof apkgDep === "object" ? apkgDep?.marker : undefined;
  if (typeof marker === "string" && marker.trim()) {
    edge.markers.add(marker.trim());
    if (markerExcludesCPython(marker)) {
      edge.cpythonExcluded += 1;
    }
  }
  markerEdges.set(depKey, edge);
}

/**
 * Parse a pyproject.toml at most once per cache.
 *
 * Any number of lock files (poetry.lock, pdm.lock, uv.lock and every
 * pylock.<name>.toml) can sit next to one pyproject.toml and each of them
 * reads it, so parsing the manifest again per lock file costs
 * lock files x manifest size for a tree the scanned project shapes.
 *
 * parsePyLockData() adds to the parent component it gets back, so each call
 * receives its own copy of that component. The key maps are only read.
 *
 * @param {string} pyProjectFile pyproject.toml file
 * @param {Map<string, Object>} [cache] Manifests already parsed, keyed by file
 * @returns {Object} What parsePyProjectTomlFile() returns for the file
 */
function parsePyProjectTomlFileOnce(pyProjectFile, cache) {
  if (!cache) {
    return parsePyProjectTomlFile(pyProjectFile);
  }
  let pyProjMap = cache.get(pyProjectFile);
  if (!pyProjMap) {
    pyProjMap = parsePyProjectTomlFile(pyProjectFile);
    cache.set(pyProjectFile, pyProjMap);
  }
  if (!pyProjMap.parentComponent) {
    return pyProjMap;
  }
  return {
    ...pyProjMap,
    parentComponent: structuredClone(pyProjMap.parentComponent),
  };
}

/**
 * Method to parse python lock files such as poetry.lock, pdm.lock, uv.lock, and pylock.toml.
 *
 * @param {string} lockData Raw TOML text from poetry.lock, pdm.lock, uv.lock, or pylock.toml
 * @param {string} lockFile Lock file name for evidence
 * @param {string} pyProjectFile pyproject.toml file
 * @param {Object} [options] Options
 * @param {Object[]} [options.installedMetadata] Components parsed from the
 *   installed `*.dist-info/METADATA` files of this machine, which answer
 *   before PyPI is asked
 * @param {Map<string, Object>} [options.pyProjectCache] pyproject.toml files
 *   already parsed, shared by the lock files of one scan so that each
 *   manifest is parsed once
 * @param {Map<string, string[]>} [options.workspaceFilesCache] Workspace
 *   member pyproject.toml files already found, keyed by the member pattern
 *   joined to the lock file directory, shared the same way
 * @param {string} [options.projectRoot] Directory being scanned, which the
 *   workspace manifests are named relative to and which the pyproject.toml
 *   beside the lock file must resolve inside. Defaults to the directory of
 *   the lock file
 */
export async function parsePyLockData(
  lockData,
  lockFile,
  pyProjectFile,
  options = {},
) {
  let pkgList = [];
  const rootList = [];
  const dependenciesList = [];
  const depsMap = {};
  const lockedPackages = new PythonLockIndex(normalizePythonDependencyKey);
  const pkgBomRefMap = {};
  // Incoming edges per dependency, with the environment markers they carry.
  const markerEdges = new Map();
  let directDepsKeys = {};
  let groupDepsKeys = {};
  let extraDepsKeys = {};
  let dependencySourceMap = {};
  let parentComponent;
  let workspacePaths;
  let workspaceWarningShown = false;
  let hasWorkspaces = false;
  let pyLockProperties = [];
  // Keep track of any workspace components to be added to the parent component
  const workspaceComponentMap = Object.create(null);
  const workspaceDependencySourceMap = {};
  const workspacePyProjMap = Object.create(null);
  const workspaceRefPyProjMap = {};
  const pkgParentMap = Object.create(null);
  if (!lockData) {
    return { pkgList, dependenciesList };
  }
  if (!pyProjectFile && lockFile) {
    // See if there is a pyproject.toml in the same directory
    const sibling = join(dirname(lockFile), "pyproject.toml");
    if (isScanFile(sibling, options.projectRoot)) {
      pyProjectFile = sibling;
    }
  }
  if (pyProjectFile && safeExistsSync(pyProjectFile)) {
    if (DEBUG_MODE && !options.pyProjectCache?.has(pyProjectFile)) {
      console.log(
        `Parsing ${pyProjectFile} for dependencies and groups information.`,
      );
    }
    const pyProjMap = parsePyProjectTomlFileOnce(
      pyProjectFile,
      options.pyProjectCache,
    );
    directDepsKeys = pyProjMap.directDepsKeys || {};
    groupDepsKeys = pyProjMap.groupDepsKeys || {};
    extraDepsKeys = pyProjMap.extraDepsKeys || {};
    dependencySourceMap = pyProjMap.dependencySourceMap || {};
    parentComponent = pyProjMap.parentComponent;
    workspacePaths = pyProjMap.workspacePaths;
    // `parsePyProjectTomlFile` reports a parse failure and returns an empty map, so a
    // pyproject.toml this parser cannot read leaves `parentComponent` undefined while
    // the lock file still declares workspaces. Building the workspace tree then throws
    // on the first dereference and takes the whole SBOM with it. Degrade to a flattened
    // tree instead - the caller supplies its own parent component, so the components
    // themselves are still reported.
    if (workspacePaths?.length && !parentComponent) {
      reportMessage("CDX1407", {}, { ecosystem: "py", subject: pyProjectFile });
      recordDegradation("python.pyproject-unparseable", {
        ecosystem: "python",
        impact: "transitive-deps",
        path: pyProjectFile,
        detail: `${basename(pyProjectFile)} could not be parsed, so the workspace structure declared in ${basename(lockFile)} was not reconstructed.`,
      });
    }
    if (workspacePaths?.length && parentComponent) {
      if (!hasWorkspaces) {
        hasWorkspaces = true;
      }
      // Parent component is going to have children
      parentComponent.components = [];
      // A member may be listed more than once, or matched by more than one
      // pattern or through more than one symbolic link. Its pyproject.toml is
      // read once, so that its dependencies record it as their parent once.
      const seenWorkspacePyProjFiles = new Set();
      for (const awpath of new Set(workspacePaths)) {
        // The lock files next to one manifest all expand the same patterns
        const workspaceFilesKey = join(dirname(lockFile), awpath);
        let wpyprojfiles = options.workspaceFilesCache?.get(workspaceFilesKey);
        if (!wpyprojfiles) {
          wpyprojfiles = getAllFiles(dirname(lockFile), awpath);
          options.workspaceFilesCache?.set(workspaceFilesKey, wpyprojfiles);
        }
        if (!wpyprojfiles?.length) {
          if (!workspaceWarningShown) {
            reportMessage(
              "CDX1407",
              {},
              {
                ecosystem: "py",
                subject: `no pyproject.toml matches ${awpath} of ${lockFile}`,
              },
            );
            workspaceWarningShown = true;
          }
          continue;
        }
        for (const awpyproj of wpyprojfiles) {
          let memberFile = awpyproj;
          try {
            memberFile = realpathSync(awpyproj);
          } catch (_err) {
            // A path that cannot be resolved stands for itself.
          }
          if (seenWorkspacePyProjFiles.has(memberFile)) {
            continue;
          }
          seenWorkspacePyProjFiles.add(memberFile);
          if (DEBUG_MODE && !options.pyProjectCache?.has(awpyproj)) {
            console.log(
              `Parsing workspace ${awpyproj} to improve the dependency tree.`,
            );
          }
          // Nested workspace is not supported
          const wcompMap = parsePyProjectTomlFileOnce(
            awpyproj,
            options.pyProjectCache,
          );
          if (wcompMap?.parentComponent) {
            wcompMap.parentComponent.properties =
              wcompMap.parentComponent.properties || [];
            wcompMap.parentComponent.properties.push({
              name: "internal:is_workspace",
              value: "true",
            });
            wcompMap.parentComponent.properties.push({
              name: "internal:SrcFile",
              value: awpyproj,
            });
            wcompMap.parentComponent.properties.push({
              name: "internal:virtual_path",
              value: relative(dirname(lockFile), dirname(awpyproj)),
            });
            workspaceComponentMap[wcompMap.parentComponent.name] =
              wcompMap.parentComponent;
            workspacePyProjMap[wcompMap.parentComponent.name] = awpyproj;
            if (wcompMap.parentComponent["bom-ref"]) {
              // Unlike internal:SrcFile, internal:workspaceSrcFile reaches the
              // BOM as it is stored here, so it is kept relative to the scanned
              // directory, as the JavaScript workspace readers keep it.
              workspaceRefPyProjMap[wcompMap.parentComponent["bom-ref"]] =
                relative(options.projectRoot || dirname(lockFile), awpyproj);
            }
            // uv.lock auto normalizes names containing underscores
            if (wcompMap.parentComponent.name.includes("_")) {
              workspaceComponentMap[
                wcompMap.parentComponent.name.replaceAll("_", "-")
              ] = wcompMap.parentComponent;
              workspacePyProjMap[
                wcompMap.parentComponent.name.replaceAll("_", "-")
              ] = awpyproj;
            }
          }
          // The block above already treats an unreadable workspace pyproject.toml as
          // tolerable, so this must not dereference the component it skipped. A
          // workspace member whose manifest cannot be parsed contributes no parent
          // ref, and recording `undefined` as the parent of its dependencies would
          // corrupt the tree for the members that did parse.
          const wparentComponentRef = wcompMap?.parentComponent?.["bom-ref"];
          if (wcompMap?.dependencySourceMap) {
            Object.assign(
              workspaceDependencySourceMap,
              wcompMap.dependencySourceMap,
            );
          }
          // Track the parents of workspace direct dependencies
          if (wcompMap?.directDepsKeys && wparentComponentRef) {
            for (const wdd of Object.keys(wcompMap?.directDepsKeys)) {
              if (!pkgParentMap[wdd]) {
                pkgParentMap[wdd] = new Set();
              }
              pkgParentMap[wdd].add(wparentComponentRef);
            }
          }
        }
      }
    }
  }
  let lockTomlObj;
  try {
    lockTomlObj = parseToml(lockData);
  } catch (err) {
    if (lockFile) {
      // The failing file names the manager whose lock command regenerates
      // it. A standards-named lock file (PEP 751 `pylock.toml`) belongs to
      // no single manager, so it falls back to the generic repair, whose
      // lock command the shaping resolves from whichever manager the
      // project turns out to use.
      const degradation =
        PY_LOCKFILE_DEGRADATIONS[basename(lockFile)] ||
        GENERIC_PY_LOCKFILE_DEGRADATION;
      recordDegradation(degradation.remediationId, {
        ecosystem: "python",
        impact: "transitive-deps",
        path: lockFile,
        detail: `The ${degradation.manager} lock file could not be parsed, so no locked versions were captured from it.`,
      });
      reportMessage(
        "CDX1412",
        { file: lockFile },
        { ecosystem: "py", subject: lockFile },
      );
    } else {
      reportMessage("CDX1412", { file: "passed as text" }, { ecosystem: "py" });
    }
    printErrorDetail(err);
  }
  // Check for workspaces
  if (lockTomlObj?.manifest?.members) {
    const workspaceMembers = Array.isArray(lockTomlObj.manifest.members)
      ? lockTomlObj.manifest.members
      : [];
    if (workspaceMembers && !hasWorkspaces) {
      hasWorkspaces = true;
    }
    // A member is one component of the parent, however many times the lock
    // file names it and whichever of its spellings (`my_lib`, `my-lib`) it uses.
    const addedWorkspaceComponents = new Set();
    const warnedMembers = new Set();
    for (const amember of new Set(workspaceMembers)) {
      if (amember === parentComponent?.name) {
        continue;
      }
      // a lock file read without its pyproject.toml has no parent to hold
      // the members, which is said once for the whole lock file
      if (!parentComponent) {
        if (!workspaceWarningShown) {
          console.log(
            `The workspace members in ${lockFile || "the lock file"} are read without a pyproject.toml, so there is no project to list them under.`,
          );
          workspaceWarningShown = true;
        }
        continue;
      }
      if (workspaceComponentMap[amember]) {
        if (addedWorkspaceComponents.has(workspaceComponentMap[amember])) {
          continue;
        }
        addedWorkspaceComponents.add(workspaceComponentMap[amember]);
        parentComponent.components = parentComponent.components || [];
        parentComponent.components.push(workspaceComponentMap[amember]);
      } else {
        if (!workspaceWarningShown && !warnedMembers.has(`${amember}`)) {
          warnedMembers.add(`${amember}`);
          reportMessage(
            "CDX1310",
            {
              name: amember,
              reason: "its metadata could not be identified",
            },
            {
              ecosystem: "py",
              subject: `${workspacePyProjMap[amember] || pyProjectFile}`,
            },
          );
        }
      }
    }
  }
  const pyLockMode = isPyLockObject(lockTomlObj);
  if (pyLockMode) {
    pyLockProperties = collectPyLockTopLevelProperties(lockTomlObj);
    if (parentComponent) {
      parentComponent.properties = parentComponent.properties || [];
      parentComponent.properties =
        parentComponent.properties.concat(pyLockProperties);
    }
  }
  const listedPackages = getPyLockPackages(lockTomlObj);
  const packageEntries = listedPackages.filter(
    (apkg) => typeof apkg?.name === "string",
  );
  if (packageEntries.length !== listedPackages.length) {
    reportUnparseableFile(
      lockFile,
      "python",
      "Some package entries of the lock file have no name, so those packages are missing from the BOM.",
    );
  }
  const metadataFileEntriesByPackage = indexPythonLockMetadataFileEntries(
    lockTomlObj,
    packageEntries,
  );
  // Every package is indexed before the first dependency is resolved, since a
  // package can depend on one that is listed after it.
  const refByEntry = new Map();
  // The lock file entry of the project itself and of each workspace member.
  let rootEntry;
  const memberEntries = new Map();
  for (const apkg of packageEntries) {
    const ref = decodeURIComponent(pythonLockPurl(apkg));
    // The project is the parent component. This also avoids validation errors
    // with uv.lock.
    if (
      parentComponent &&
      ((parentComponent.name &&
        normalizePythonDependencyKey(parentComponent.name) ===
          normalizePythonDependencyKey(apkg.name)) ||
        parentComponent["bom-ref"] === ref)
    ) {
      rootEntry = apkg;
      continue;
    }
    refByEntry.set(apkg, ref);
    lockedPackages.add(apkg, ref);
    const memberRef = workspaceComponentMap[apkg.name]?.["bom-ref"];
    if (memberRef) {
      memberEntries.set(memberRef, apkg);
    }
  }
  const resolveLockedRefs = (apkg, dependencies) =>
    dependencies.flatMap((dep) => lockedPackages.resolve(dep, apkg));
  // The packages the project depends on. The lock file entry of the project,
  // when there is one, says which of several locked versions it means, and
  // lists the dependencies a manifest declares as dynamic.
  const rootDependencies = Map.groupBy(
    [rootEntry?.dependencies].flat().filter((dep) => dep?.name),
    (dep) => normalizePythonDependencyKey(dep.name),
  );
  const directRefs = new Set(
    [
      ...new Set([...Object.keys(directDepsKeys), ...rootDependencies.keys()]),
    ].flatMap((name) =>
      resolveLockedRefs(rootEntry, rootDependencies.get(name) || [{ name }]),
    ),
  );
  const extrasByRef = {};
  if (rootEntry?.["optional-dependencies"]) {
    for (const [extra, extraDeps] of Object.entries(
      rootEntry["optional-dependencies"],
    )) {
      for (const ref of resolveLockedRefs(
        rootEntry,
        [extraDeps].flat().filter((dep) => dep?.name),
      )) {
        recordPythonDependencyGroup(extrasByRef, ref, extra);
      }
    }
  } else {
    for (const [name, extras] of Object.entries(extraDepsKeys)) {
      for (const ref of lockedPackages.resolve({ name })) {
        for (const extra of extras) {
          recordPythonDependencyGroup(extrasByRef, ref, extra);
        }
      }
    }
  }
  // A member manifest names a package without the version it is locked at. The
  // lock file entry of the member settles which of several versions it means.
  const memberDependencyRefs = new Map();
  const isMemberDependency = (memberRef, name, ref) => {
    const memberEntry = memberEntries.get(memberRef);
    if (!memberEntry || !lockedPackages.hasSeveralVersions(name)) {
      return true;
    }
    if (!memberDependencyRefs.has(memberRef)) {
      memberDependencyRefs.set(
        memberRef,
        new Set(
          resolveLockedRefs(
            memberEntry,
            listPythonLockDependencies(memberEntry),
          ),
        ),
      );
    }
    return memberDependencyRefs.get(memberRef).has(ref);
  };
  // poetry.lock 2.1 and pdm.lock 4.5 name the groups that need each package,
  // the transitive ones included. The project's own dependencies are `main`
  // for poetry and `default` for pdm.
  const runtimeGroup = lockTomlObj?.metadata?.lock_version ? "default" : "main";
  // Packages the manifest lists in a dependency group or an extra. They are
  // optional unless a runtime dependency needs them as well.
  const listedAsOptional = new Set();
  for (const apkg of packageEntries) {
    if (!refByEntry.has(apkg)) {
      continue;
    }
    const pkg = {
      name: apkg.name,
      version: apkg.version,
      description: apkg.description || "",
      properties: [],
    };
    if (pyProjectFile || workspacePyProjMap[apkg.name]) {
      pkg.properties.push({
        name: "internal:SrcFile",
        value: workspacePyProjMap[apkg.name] || pyProjectFile,
      });
    }
    const manifestSource =
      dependencySourceMap[normalizePythonDependencyKey(apkg.name)] ||
      workspaceDependencySourceMap[normalizePythonDependencyKey(apkg.name)] ||
      collectPythonManifestSource(apkg);
    applyManifestSourceProperties(pkg, "cdx:pypi", manifestSource);
    if (apkg.optional) {
      pkg.scope = "optional";
    }
    // poetry/pdm/uv use "python-versions", while pylock (PEP 751) uses "requires-python".
    // Prefer the existing lock-family field when both are present.
    const requiresPython = apkg["python-versions"] || apkg["requires-python"];
    if (requiresPython) {
      pkg.properties.push({
        name: "cdx:pypi:requiresPython",
        value: requiresPython,
      });
    }
    if (apkg.index && !isDefaultPypiRegistry(apkg.index)) {
      pkg.properties.push({
        name: "cdx:pypi:registry",
        value: normalizePyLockRegistry(apkg.index),
      });
    }
    if (apkg?.source) {
      if (
        apkg.source.registry &&
        !apkg?.source?.registry?.startsWith("https://pypi.org/")
      ) {
        pkg.properties.push({
          name: "cdx:pypi:registry",
          value: normalizePyLockRegistry(apkg.source.registry),
        });
      }
      if (apkg?.source?.virtual) {
        pkg.properties.push({
          name: "internal:virtual_path",
          value: workspacePyProjMap[apkg.name] || apkg.source.virtual,
        });
      }
      if (apkg?.source?.editable) {
        pkg.properties.push({
          name: "internal:virtual_path",
          value: apkg.source.editable,
        });
      }
    }
    // poetry 1.x lists the files of a package in `[metadata.files]`
    const poetryFiles =
      apkg.files ||
      (Object.hasOwn(lockTomlObj.metadata?.files || {}, apkg.name)
        ? lockTomlObj.metadata.files[apkg.name]
        : undefined);
    mergeExternalReferences(
      pkg,
      collectPythonLockDistributionReferences(apkg, poetryFiles),
    );
    if (pyLockMode) {
      pkg.properties = pkg.properties.concat(
        collectPyLockPackageProperties(apkg),
      );
    }
    // Is this component a module?
    if (workspaceComponentMap[pkg.name]) {
      pkg.properties.push({
        name: "internal:is_workspace",
        value: "true",
      });
      pkg.type = "application";
    }
    pkg.purl = pythonLockPurl(apkg);
    pkg["bom-ref"] = refByEntry.get(apkg);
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
    const lockGroups = Array.isArray(apkg.groups) ? apkg.groups : undefined;
    const recorded = { groups: [] };
    const groupKey = normalizePythonDependencyKey(pkg.name);
    if (groupKey && Object.hasOwn(groupDepsKeys, groupKey)) {
      recorded.groups.push(...groupDepsKeys[groupKey]);
      if (!lockGroups) {
        listedAsOptional.add(pkg);
      }
    }
    for (const group of lockGroups || []) {
      if (group !== runtimeGroup) {
        recordPythonDependencyGroup(recorded, "groups", group);
      }
    }
    if (lockGroups?.length && !lockGroups.includes(runtimeGroup)) {
      pkg.scope = "optional";
    }
    for (const group of recorded.groups) {
      pkg.properties.push({ name: "cdx:pyproject:group", value: group });
    }
    if (extrasByRef[pkg["bom-ref"]]) {
      listedAsOptional.add(pkg);
      for (const extra of extrasByRef[pkg["bom-ref"]]) {
        pkg.properties.push({ name: "cdx:pyproject:extra", value: extra });
      }
    }
    // Track the workspace purls that had an explicit dependency on this package
    const memberRefs = [...(pkgParentMap[pkg.name] || [])].filter((memberRef) =>
      isMemberDependency(memberRef, pkg.name, pkg["bom-ref"]),
    );
    for (const workspaceRef of memberRefs) {
      pkg.properties.push({
        name: "internal:workspaceRef",
        value: workspaceRef,
      });
      if (workspaceRefPyProjMap[workspaceRef]) {
        pkg.properties.push({
          name: "internal:workspaceSrcFile",
          value: workspaceRefPyProjMap[workspaceRef],
        });
      }
    }
    // Each package takes its entries once, so a name and version that is
    // repeated does not get a second copy either.
    const metadataFilesKey = pythonLockMetadataFilesKey(pkg.name, pkg.version);
    const metadataFileEntries =
      metadataFileEntriesByPackage.get(metadataFilesKey) || [];
    metadataFileEntriesByPackage.delete(metadataFilesKey);
    mergeExternalReferences(
      pkg,
      collectPythonLockMetadataDistributionReferences(metadataFileEntries),
    );
    if (metadataFileEntries.length) {
      pkg.components = [];
      for (const afileObj of metadataFileEntries) {
        const fileName = derivePythonLockMetadataFileName(afileObj);
        // Skip entries we cannot name - nameless type:file components are
        // invalid per the CycloneDX schema and would fail validation.
        if (!fileName) {
          continue;
        }
        pkg.components.push({
          type: "file",
          name: fileName,
          hashes: collectLockFileHashes(afileObj),
          evidence: {
            identity: {
              field: "name",
              confidence: 1,
              methods: [
                {
                  technique: "manifest-analysis",
                  confidence: 1,
                  value: lockFile,
                },
              ],
            },
          },
          properties: [{ name: "internal:SrcFile", value: lockFile }],
        });
      }
      // All entries may have been skipped (e.g. none had a derivable name).
      if (!pkg.components.length) {
        delete pkg.components;
      }
    }
    if (pyLockMode) {
      const pylockFileComponents = collectPyLockFileComponents(apkg, lockFile);
      if (pylockFileComponents.length) {
        pkg.components = (pkg.components || []).concat(pylockFileComponents);
      }
    }
    if (
      directRefs.has(pkg["bom-ref"]) ||
      (hasWorkspaces && !Object.keys(workspaceComponentMap).length)
    ) {
      rootList.push(pkg);
    }
    pkgBomRefMap[pkg["bom-ref"]] = pkg;
    // Do not repeat workspace components again under components
    // This will reduce false positives, when a downstream tool attempts to analyze all components
    if (pkg.type !== "application") {
      pkgList.push(pkg);
    }
    if (!depsMap[pkg["bom-ref"]]) {
      depsMap[pkg["bom-ref"]] = new Set();
    }
    // Track the workspace tree
    for (const memberRef of memberRefs) {
      if (!depsMap[memberRef]) {
        depsMap[memberRef] = new Set();
      }
      depsMap[memberRef].add(pkg["bom-ref"]);
    }
    // The workspace properties are propagated once to a dependency, however
    // often the package lists it.
    const propagatedTo = new Set();
    for (const dependency of listPythonLockDependencies(apkg)) {
      for (const depPkgRef of lockedPackages.resolve(dependency, apkg)) {
        // The pdm entry of a package with extras depends on the package itself
        if (depPkgRef === pkg["bom-ref"]) {
          continue;
        }
        depsMap[pkg["bom-ref"]].add(depPkgRef);
        recordMarkerEdge(markerEdges, depPkgRef, dependency);
        // Propagate the workspace properties to the child components
        const dependentPkg = pkgBomRefMap[depPkgRef];
        if (!dependentPkg || propagatedTo.has(depPkgRef)) {
          continue;
        }
        propagatedTo.add(depPkgRef);
        dependentPkg.properties = dependentPkg.properties || [];
        const addedValue = {};
        // Is the parent a workspace
        if (workspaceComponentMap[pkg.name]) {
          dependentPkg.properties.push({
            name: "internal:workspaceRef",
            value: pkg["bom-ref"],
          });
          dependentPkg.properties.push({
            name: "internal:workspaceSrcFile",
            value: workspaceRefPyProjMap[pkg["bom-ref"]],
          });
          addedValue[pkg["bom-ref"]] = true;
        }
        for (const pprop of pkg.properties) {
          if (
            pprop.name.startsWith("internal:workspace") &&
            !addedValue[pprop.value]
          ) {
            dependentPkg.properties.push(pprop);
            addedValue[pprop.value] = true;
          }
        }
      }
    }
    // The extras and dependency groups of a pylock.toml entry
    const relationships = pyLockMode
      ? collectPyLockDependencyRelationships(apkg).filter(
          ({ scope }) => scope !== "required",
        )
      : [];
    for (const relationship of relationships) {
      for (const depPkgRef of lockedPackages.resolve(relationship, apkg)) {
        depsMap[pkg["bom-ref"]].add(depPkgRef);
      }
      if (!Array.isArray(apkg.dependencies)) {
        continue;
      }
      if (relationship.scope === "optional-extra") {
        pkg.scope = pkg.scope || "optional";
        pkg.properties.push({
          name: "cdx:pyproject:extra",
          value: relationship.name,
        });
      }
      if (relationship.scope === "dependency-group") {
        pkg.properties.push({
          name: "cdx:pyproject:dependencyGroupMember",
          value: relationship.name,
        });
      }
    }
  }
  // A package the manifest lists in a dependency group or an extra can also be
  // a runtime dependency, of the project, of a workspace member or of any
  // package these need.
  const memberRuntimeRefs = new Map(
    [...memberEntries.values()].map((memberEntry) => [
      refByEntry.get(memberEntry),
      resolveLockedRefs(
        memberEntry,
        listPythonLockDependencies({ dependencies: memberEntry.dependencies }),
      ),
    ]),
  );
  const requiredRefs = new Set([...directRefs, ...memberRuntimeRefs.keys()]);
  for (const ref of requiredRefs) {
    for (const depRef of memberRuntimeRefs.get(ref) || depsMap[ref] || []) {
      requiredRefs.add(depRef);
    }
  }
  for (const pkg of listedAsOptional) {
    if (!requiredRefs.has(pkg["bom-ref"])) {
      pkg.scope = "optional";
    }
  }
  // A package reached only through edges whose environment marker excludes
  // CPython (brotlicffi is `platform_python_implementation != 'CPython'`) is
  // not installed by a CPython environment built from this lock, so it is
  // optional rather than part of the CPython closure. A direct dependency of
  // the project is left alone: the manifest asked for it.
  for (const [depRef, edge] of markerEdges) {
    const dependentPkg = pkgBomRefMap[depRef];
    if (
      !dependentPkg ||
      !edge.total ||
      edge.cpythonExcluded !== edge.total ||
      directRefs.has(depRef)
    ) {
      continue;
    }
    dependentPkg.scope = "optional";
    dependentPkg.properties = dependentPkg.properties || [];
    dependentPkg.properties.push({
      name: "cdx:pip:markers",
      value: Array.from(edge.markers).sort().join(" or "),
    });
  }
  // Seed the parent component's first-level edges from the manifest: its
  // runtime dependencies and those of its extras, which are optional. The
  // packages of a dependency group stay out of the first level, since the
  // project does not publish them as dependencies. Only packages that are
  // locked resolve to a bom-ref, so a seeded edge never dangles.
  const rootRef = parentComponent?.["bom-ref"];
  const rootDeps = [...directRefs, ...Object.keys(extrasByRef)];
  if (rootRef && rootDeps.length) {
    depsMap[rootRef] = new Set([...(depsMap[rootRef] || []), ...rootDeps]);
  }
  for (const key of Object.keys(depsMap)) {
    const dependsOnList = new Set();
    const parentPkg = pkgBomRefMap[key];
    for (const depRef of depsMap[key]) {
      dependsOnList.add(depRef);
      // We need to propagate the workspace properties from the parent
      const dependentPkg = pkgBomRefMap[depRef];
      dependentPkg.properties = dependentPkg.properties || [];
      const addedValue = {};
      for (const p of dependentPkg.properties) {
        if (p.name.startsWith("internal:workspace")) {
          addedValue[p.value] = true;
        }
      }
      if (parentPkg?.properties?.length) {
        for (const pprop of parentPkg.properties) {
          if (
            pprop.name.startsWith("internal:workspace") &&
            !addedValue[pprop.value]
          ) {
            dependentPkg.properties.push(pprop);
            addedValue[pprop.value] = true;
          } else if (pprop.name === "internal:is_workspace") {
            dependentPkg.properties.push({
              name: "internal:workspaceRef",
              value: parentPkg["bom-ref"],
            });
            dependentPkg.properties.push({
              name: "internal:workspaceSrcFile",
              value: workspaceRefPyProjMap[parentPkg["bom-ref"]],
            });
            addedValue[parentPkg["bom-ref"]] = true;
            addedValue[workspaceRefPyProjMap[parentPkg["bom-ref"]]] = true;
            const childDeps = depsMap[dependentPkg["bom-ref"]];
            for (const childRef of childDeps) {
              const childPkg = pkgBomRefMap[childRef];
              if (childPkg) {
                childPkg.properties = childPkg.properties || [];
                childPkg.properties.push({
                  name: "internal:workspaceRef",
                  value: parentPkg["bom-ref"],
                });
                childPkg.properties.push({
                  name: "internal:workspaceSrcFile",
                  value: workspaceRefPyProjMap[parentPkg["bom-ref"]],
                });
              }
            }
          }
        }
      }
    }
    dependenciesList.push({
      ref: key,
      dependsOn: [...dependsOnList].sort(),
    });
  }
  // The installed distributions answer first, so PyPI is asked only about the
  // packages they do not cover.
  enrichFromInstalledMetadata(pkgList, options.installedMetadata);
  pkgList = await getPyMetadata(pkgList, false);
  return {
    parentComponent,
    pkgList,
    rootList,
    dependenciesList,
    pyLockProperties,
    workspaceWarningShown,
  };
}

/**
 * An exact PEP 440 version clause: `==` or `===` and a version with no
 * wildcard.
 *
 * Whitespace may separate the operator from the version, and a version may
 * carry a PEP 440 epoch (`1!2.0`) or a local version label (`2.1.0+cpu`).
 */
const PEP440_EXACT_CLAUSE = /^(===?)\s*([0-9A-Za-z._+!-]+)$/;

/**
 * Version a PEP 508 requirement pins: the version of its only exact clause.
 *
 * A requirement with no exact clause, a wildcard (`==1.2.*`) or more than one
 * exact clause pins no version, so a range such as `>=1.0,<2` gives null
 * rather than one of its bounds. Per-requirement options such as
 * `--config-settings` are not clauses.
 *
 * @param {String} versionSpecifiers Version specifiers of the requirement
 * @returns {String|null} The pinned version, or null
 */
export function pinnedRequirementVersion(versionSpecifiers) {
  const specifiers = versionSpecifiers || "";
  const optionsIndex = specifiers.indexOf(" --");
  const clausesSource =
    optionsIndex === -1 ? specifiers : specifiers.substring(0, optionsIndex);
  let trimmed = clausesSource.trim();
  if (trimmed.startsWith("(") && trimmed.endsWith(")")) {
    trimmed = trimmed.substring(1, trimmed.length - 1);
  }
  const exactClauses = trimmed
    .split(",")
    .map((clause) => clause.trim().match(PEP440_EXACT_CLAUSE))
    .filter(Boolean);
  return exactClauses.length === 1 ? exactClauses[0][2] : null;
}

/**
 * The specifier set to record for a requirement whose exact clause gave the
 * component its version. The clauses stay in the order they were written
 * (`!=3.0.0,==3.0.3`), with the parentheses of the set when it had them. The
 * pin is written without the white space between its operator and its
 * version, as the atom path writes it. A set that is only that clause
 * (`==1.0` or `(==1.0)`) leaves nothing to record, except `===1.0`, which
 * is kept.
 *
 * @param {string} specifierSet Specifier set of the requirement
 * @param {string|null|undefined} version The pinned version
 * @returns {string|undefined} The set to record, or undefined for none
 */
export function recordedSpecifierSet(specifierSet, version) {
  if (!specifierSet) {
    return undefined;
  }
  if (!version) {
    return specifierSet;
  }
  let text = specifierSet.trim();
  if (text.startsWith("(") && text.endsWith(")")) {
    text = text.slice(1, -1);
  }
  const clauses = text
    .split(",")
    .map((clause) => clause.trim())
    .filter(Boolean);
  const pinIndex = clauses.findIndex((clause) => {
    const match = clause.match(PEP440_EXACT_CLAUSE);
    return match !== null && match[2] === version;
  });
  if (pinIndex === -1) {
    return specifierSet;
  }
  const pin = clauses[pinIndex].match(PEP440_EXACT_CLAUSE);
  if (clauses.length === 1) {
    // `===` compares the text of the version, which `==` does not, so that
    // clause is worth recording on its own.
    return pin[1] === "===" ? `===${pin[2]}` : undefined;
  }
  clauses[pinIndex] = `${pin[1]}${pin[2]}`;
  const joined = clauses.join(",");
  return text === specifierSet.trim() ? joined : `(${joined})`;
}

/**
 * The warning for a requirement or module whose name is not ASCII, which no
 * PyPI package can have (PEP 508). Both the requirements reader and the atom
 * path write it.
 *
 * @param {string} name The name that was skipped
 */
export function warnNonAsciiPythonName(name) {
  console.warn(
    `Skipping the Python name ${JSON.stringify(String(name).slice(0, 100))}: a PyPI package name is ASCII.`,
  );
}

// A PEP 440 version specifier set, such as `>=2.0,<3`, `==1.4.*` or `(>=2.0)`.
const PEP440_SPECIFIER_SET =
  /^\(?\s*(?:===?|!=|~=|<=?|>=?)\s*[0-9A-Za-z._+!*-]+(?:\s*,\s*(?:===?|!=|~=|<=?|>=?)\s*[0-9A-Za-z._+!*-]+)*\s*\)?$/;

/**
 * The version specifier set of a requirement.
 *
 * What follows a package name on a requirement line is recorded only when it
 * is a specifier set. Anything else, such as the rest of a URL with its
 * credentials, stays out of the BOM.
 *
 * @param {string} versionSpecifiers Text after the name and extras
 * @returns {string|undefined} The specifier set, or undefined
 */
function requirementSpecifierSet(versionSpecifiers) {
  const clauses = versionSpecifiers.trim();
  return PEP440_SPECIFIER_SET.test(clauses) ? clauses : undefined;
}

/**
 * What the calls that read the requirements files of one scan share.
 *
 * @typedef {Object} RequirementsScan
 * @property {string} [scanRoot] Directory the included files must resolve
 *   inside, through links too. Defaults to the directory of the file.
 * @property {Set<string>} [seen] Real paths of the files already read. A file
 *   in it is not read again, whether it is named directly or included.
 * @property {(file: string) => boolean} [accepts] Whether an included file is
 *   part of the scan
 */

/**
 * Read the packages of a requirements file and of the local files it includes
 * with `-r`. This must be replaced with atom parsedeps.
 *
 * @param {String} reqFile Requirements.txt file
 * @param {Boolean} fetchDepsInfo Fetch dependencies info from pypi
 * @param {Object[]} [installedMetadata] Components parsed from the installed
 *   `*.dist-info/METADATA` files of this machine, which answer before PyPI
 *   is asked
 * @param {RequirementsScan} [scan] State shared with the other requirements
 *   files of the scan
 *
 * @returns {Promise<Array<Object>>} List of direct dependencies from the requirements file
 */
export async function parseReqFile(
  reqFile,
  fetchDepsInfo = false,
  installedMetadata = undefined,
  scan = {},
) {
  return await parseReqData(
    reqFile,
    null,
    fetchDepsInfo,
    installedMetadata,
    scan,
  );
}

const LICENSE_ID_COMMENTS_PATTERN =
  /^(Apache-2\.0|MIT|ISC|GPL-|LGPL-|BSD-[23]-Clause)/i;

function parseLicenseComment(comment) {
  if (!comment) {
    return undefined;
  }
  const licenses = comment
    .split("/")
    .map((value) => {
      const licenseId = value.trim();
      if (!licenseId.match(LICENSE_ID_COMMENTS_PATTERN)) {
        return undefined;
      }
      return { license: { id: licenseId } };
    })
    .filter((value) => value !== undefined);
  return licenses.length ? licenses : undefined;
}

// The largest requirements file read, how many files one file may include, in
// all, and how deep the includes may nest.
const MAX_REQUIREMENTS_FILE_BYTES = 16 * 1024 * 1024;
const MAX_REQUIREMENTS_INCLUDES = 100;
const MAX_REQUIREMENTS_INCLUDE_DEPTH = 10;

// pip option name of a hash algorithm, mapped to its CycloneDX name and the
// number of hex digits of a digest.
const REQUIREMENT_HASHES = new Map([
  ["md5", ["MD5", 32]],
  ["sha1", ["SHA-1", 40]],
  ["sha256", ["SHA-256", 64]],
  ["sha384", ["SHA-384", 96]],
  ["sha512", ["SHA-512", 128]],
]);

/**
 * Convert the values of the `--hash` options of a requirement.
 *
 * @param {string[]} values Values such as `sha256:<hex digest>`
 * @returns {{alg: string, content: string}[]} CycloneDX hashes, without the
 *   values that are no digest
 */
function requirementHashes(values) {
  const hashes = [];
  for (const value of values) {
    const colon = value.indexOf(":");
    const content = value.slice(colon + 1);
    const [alg, digits] =
      REQUIREMENT_HASHES.get(
        value.slice(0, Math.max(colon, 0)).toLowerCase(),
      ) || [];
    if (alg && content.length === digits && /^[a-fA-F0-9]+$/.test(content)) {
      hashes.push({ alg, content });
    }
  }
  return hashes;
}

// The words of an environment marker: the variables of PEP 508 and its
// dependency specifier successors, the older spellings pip still accepts, and
// the operators written as words.
const MARKER_WORDS = new Set([
  "and",
  "or",
  "in",
  "not",
  "extra",
  "extras",
  "dependency_groups",
  "implementation_name",
  "implementation_version",
  "os.name",
  "os_name",
  "platform.machine",
  "platform.python_implementation",
  "platform.version",
  "platform_machine",
  "platform_python_implementation",
  "platform_release",
  "platform_system",
  "platform_version",
  "python_full_version",
  "python_implementation",
  "python_version",
  "sys.platform",
  "sys_platform",
]);

/**
 * Whether a text holds nothing but the tokens of an environment marker, so
 * that whatever else follows the `;` of a requirement stays out of the BOM. A
 * version may stand without quotes, a common slip.
 *
 * @param {string} text Text after the `;`
 * @returns {boolean} true for a marker
 */
function isEnvironmentMarker(text) {
  const token = /\s*(?:[()]|[<>=!~]{1,3}|"[^"]*"|'[^']*'|([A-Za-z0-9_.*]+))/y;
  let position = 0;
  while (position < text.length) {
    token.lastIndex = position;
    const match = token.exec(text);
    if (!match) {
      return false;
    }
    const word = match[1];
    if (word && !/^\d/.test(word) && !MARKER_WORDS.has(word.toLowerCase())) {
      return false;
    }
    position = token.lastIndex;
  }
  return true;
}

/**
 * Split a requirement into the text before its environment marker and the
 * marker. A URL can hold a `;`, so there the separator stands beside white
 * space.
 *
 * @param {string} requirement Requirement without options
 * @returns {{body: string, marker: string}} Both parts, stripped
 */
export function splitRequirementMarker(requirement) {
  const index = URL_SCHEME_PATTERN.test(requirement)
    ? requirement.search(/;\s|\s;/)
    : requirement.indexOf(";");
  if (index < 0) {
    return { body: requirement.trim(), marker: "" };
  }
  return {
    body: requirement.slice(0, index).trim(),
    marker: requirement.slice(index).replace(/^\s?;/, "").trim(),
  };
}

/**
 * Build the component for one line of a requirements file.
 *
 * @param {Object} entry Entry of readRequirementLines
 * @param {string|undefined} reqFile File the line is in
 * @param {string|undefined} scope CycloneDX scope
 * @returns {Object|undefined} The component, or undefined for a line that
 *   names no package, such as a path or text that is not a requirement
 */
function requirementComponent(entry, reqFile, scope) {
  const { body, marker } = splitRequirementMarker(entry.requirement);
  const source = parsePythonRequirementManifestSource(body);
  // A requirement that is only a url, a vcs url or a path names no package
  // (`https://host/x.whl`, `git+https://host/repo.git`, `./libs/foo`), and
  // neither does the directory of an editable install. The `@` of
  // `git@host:repo.git` is part of an address.
  if (
    !source?.egg &&
    (classifyPythonManifestSourceValue(body) || (entry.editable && !source))
  ) {
    return undefined;
  }
  const declared = source?.egg ?? body;
  // A name on PyPI is ASCII (PEP 508). Taking the ASCII prefix of `café`
  // would name another package, so a line whose name has other characters
  // is left out.
  const nameToken = /^[^\s<>=!~;[(@,]+/.exec(declared)?.[0];
  if (nameToken && /\P{ASCII}/u.test(nameToken)) {
    warnNonAsciiPythonName(nameToken);
    return undefined;
  }
  const parsed = splitPythonRequirement(declared);
  if (!parsed || !PEP508_NAME.test(parsed.name)) {
    return undefined;
  }
  const { name, extras, rest } = parsed;
  // What follows a name is a specifier or a direct reference, or a version
  // alone, as `pip list` and `conda list` print it. Anything else is prose or
  // a path, and a bare archive name is a file.
  if (rest ? !/^[<>=!~(@\d]/.test(rest) : isArchiveFileName(declared)) {
    return undefined;
  }
  const hashes = requirementHashes(entry.hashes);
  if (
    !namesPythonDistribution(
      name,
      entry.requirement !== name || entry.hashes.length > 0,
    )
  ) {
    return undefined;
  }
  const version = pinnedRequirementVersion(rest);
  const component = { name, version, scope };
  if (reqFile) {
    // Every component gets evidence of its own, as later steps add to it.
    component.evidence = {
      identity: {
        field: "purl",
        confidence: 0.5,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.5,
            value: reqFile,
          },
        ],
      },
    };
    addComponentProperty(component, "internal:SrcFile", reqFile);
  }
  if (hashes.length) {
    component.hashes = hashes;
  }
  const licenses = parseLicenseComment(entry.comment);
  if (licenses) {
    component.licenses = licenses;
  }
  applyManifestSourceProperties(component, "cdx:pypi", source);
  addComponentProperty(component, "cdx:pypi:extras", extras.join(","));
  addComponentProperty(
    component,
    "cdx:pypi:versionSpecifiers",
    recordedSpecifierSet(requirementSpecifierSet(rest), version),
  );
  if (marker && isEnvironmentMarker(marker)) {
    addComponentProperty(component, "cdx:pip:markers", marker);
    addComponentProperty(
      component,
      "cdx:pip:structuredMarkers",
      JSON.stringify(parseReqEnvMarkers(marker)),
    );
  }
  if (entry.editable) {
    addComponentProperty(component, "cdx:pypi:editable", "true");
  }
  return component;
}

/**
 * Read a requirements file whose real path is known.
 *
 * @param {string} realFile Real path of the file
 * @returns {string|undefined} The text, or undefined when it is not a regular
 *   file within the size bound
 */
function readRequirementsText(realFile) {
  const content = readRegularFile(realFile, MAX_REQUIREMENTS_FILE_BYTES);
  return content && decodeRequirementsText(content);
}

/**
 * Collect the components of requirements text and of the local files it
 * includes, in the order pip reads them. A remote file, a file outside the
 * scanned directory and one that cannot be read are reported and passed over,
 * and a constraint file is never read, since it installs nothing.
 *
 * @param {string} text Requirements text
 * @param {string|undefined} reqFile File the text is from
 * @param {RequirementsScan} scan State of the scan, with `scanRoot` and `seen`
 * @returns {Object[]} Components
 */
function collectRequirements(text, reqFile, scan) {
  const components = [];
  // Files named so far. Each is looked up once, however often it is included.
  const named = new Set();
  const readInclude = (target, fromFile, depth) => {
    const file = isRemoteInclude(target)
      ? undefined
      : resolve(dirname(fromFile), target);
    if (named.has(file ?? target) || named.size > MAX_REQUIREMENTS_INCLUDES) {
      return;
    }
    named.add(file ?? target);
    const realFile =
      file &&
      depth <= MAX_REQUIREMENTS_INCLUDE_DEPTH &&
      named.size <= MAX_REQUIREMENTS_INCLUDES
        ? realPathWithin(file, scan.scanRoot)
        : undefined;
    if (
      realFile &&
      (scan.seen.has(realFile) || (scan.accepts && !scan.accepts(file)))
    ) {
      return;
    }
    const included = realFile && readRequirementsText(realFile);
    if (included === undefined) {
      const shown = sanitizeBomUrl(target).slice(0, 200);
      reportMessage(
        "CDX1113",
        { file: shown },
        { ecosystem: "py", subject: shown },
      );
      return;
    }
    scan.seen.add(realFile);
    visit(included, file, depth);
  };
  const visit = (content, file, depth) => {
    let scope;
    for (const entry of readRequirementLines(content)) {
      if (entry.line.includes("# Basic requirements")) {
        scope = "required";
      } else if (entry.line.includes("added by pip freeze")) {
        scope = undefined;
      }
      if (entry.requirement) {
        const component = requirementComponent(entry, file, scope);
        if (component) {
          components.push(component);
        }
      } else if (entry.include && file) {
        readInclude(entry.include, file, depth + 1);
      }
    }
  };
  visit(text, reqFile, 0);
  return components;
}

/**
 * Method to parse requirements.txt file. Must only be used internally.
 *
 * @param {String} reqFile Requirements.txt file
 * @param {Object} reqData Requirements.txt data for internal invocations from setup.py file etc.
 * @param {Boolean} fetchDepsInfo Fetch dependencies info from pypi
 * @param {Object[]} [installedMetadata] Components parsed from the installed
 *   `*.dist-info/METADATA` files of this machine, which answer before PyPI
 *   is asked
 * @param {RequirementsScan} [scan] State shared with the other requirements
 *   files of the scan
 * @returns {Promise<Array<Object>>} List of direct dependencies from the requirements file
 */
async function parseReqData(
  reqFile,
  reqData = null,
  fetchDepsInfo = false,
  installedMetadata = undefined,
  scan = {},
) {
  if (!reqFile && !reqData) {
    console.warn(
      "Either the requirements file or the data needs to be provided for parsing.",
    );
    return [];
  }
  const seen = scan.seen || new Set();
  if (!reqData) {
    // The path may be a link inside the scanned tree; its target must be a
    // regular file within the size bound.
    let realReqFile;
    try {
      realReqFile = realpathSync(reqFile);
    } catch (_err) {
      return [];
    }
    if (seen.has(realReqFile)) {
      return [];
    }
    seen.add(realReqFile);
    reqData = readRequirementsText(realReqFile);
    if (reqData === undefined) {
      return [];
    }
  }
  const pkgList = collectRequirements(reqData, reqFile, {
    ...scan,
    seen,
    scanRoot: scan.scanRoot || (reqFile && dirname(reqFile)),
  });
  // The installed distributions answer first, so PyPI is asked only about
  // the packages they do not cover.
  enrichFromInstalledMetadata(pkgList, installedMetadata);
  return await getPyMetadata(pkgList, fetchDepsInfo);
}

/**
 * Parse environment markers into structured format
 *
 * @param {String} markersStr Raw markers string
 * @returns {Array<Object>} Structured markers array
 */
export function parseReqEnvMarkers(markersStr) {
  if (!markersStr) return [];

  const markers = [];
  const tokens = markersStr
    .replace(/\s+/g, " ")
    .trim()
    .split(/\s+(and|or)\s+/gi)
    .filter((token) => token.trim());
  for (const token of tokens) {
    if (token.toLowerCase() === "and" || token.toLowerCase() === "or") {
      markers.push({
        operator: token.toLowerCase(),
      });
    } else {
      // The lookbehind lets a match start only at the beginning of a run of
      // letters: starting inside one cannot succeed where the beginning did
      // not, and trying every offset is quadratic on a long run.
      const match = token.match(
        /(?<![a-zA-Z_])([a-zA-Z_]+)\s*(==|!=|<=|>=|<|>)\s*["']?([^"']*)["']?/,
      );
      if (match) {
        markers.push({
          variable: match[1],
          operator: match[2],
          value: match[3],
        });
      } else {
        // Add as raw token if parsing fails
        markers.push({
          raw: token,
        });
      }
    }
  }
  return markers;
}

const PYTHON_ID_CONTINUE = /^\p{ID_Continue}$/u;

/**
 * Whether the character at `pos` can be part of a Python identifier or
 * number: an ASCII letter, digit or underscore, or any Unicode identifier
 * character.
 *
 * @param {string} text Python source
 * @param {number} pos Index to test
 * @returns {number} Length in UTF-16 units of the character when it is a word
 * character, else 0
 */
function pythonWordCharLength(text, pos) {
  const code = text.charCodeAt(pos);
  if (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95
  ) {
    return 1;
  }
  if (code < 128 || Number.isNaN(code)) {
    return 0;
  }
  const point = text.codePointAt(pos);
  return PYTHON_ID_CONTINUE.test(String.fromCodePoint(point))
    ? point > 0xffff
      ? 2
      : 1
    : 0;
}

/**
 * Index just after the run of word characters that starts at `pos`.
 *
 * @param {string} text Python source
 * @param {number} pos Index of the first word character
 * @returns {number} End index of the run
 */
function pythonWordEnd(text, pos) {
  let end = pos;
  let length = pythonWordCharLength(text, end);
  while (length > 0) {
    end += length;
    length = pythonWordCharLength(text, end);
  }
  return end;
}

/**
 * Index of the end of the comment that starts at `pos`: the first carriage
 * return or line feed, or the end of the text.
 *
 * @param {string} text Python source
 * @param {number} pos Index of the `#`
 * @returns {number} Index of the line break, or the text length
 */
function pythonCommentEnd(text, pos) {
  while (pos < text.length && text[pos] !== "\n" && text[pos] !== "\r") {
    pos++;
  }
  return pos;
}

/**
 * Read the Python string literal that starts at `pos` (a quote character).
 * Triple-quoted strings and backslash escapes are understood; an unterminated
 * string runs to the end of the text.
 *
 * @param {string} text Python source
 * @param {number} pos Index of the opening quote
 * @returns {{ value: string, end: number }} The text of the literal and the
 * index just after its closing quote
 */
function readPythonString(text, pos) {
  const quote = text[pos];
  const triple = text[pos + 1] === quote && text[pos + 2] === quote;
  let i = pos + (triple ? 3 : 1);
  let value = "";
  while (i < text.length) {
    const ch = text[i];
    if (ch === "\\") {
      i++;
      if (text[i] === "\r" && text[i + 1] === "\n") {
        // A backslash before a line break continues the string
        i += 2;
      } else if (text[i] === "\n" || text[i] === "\r") {
        i++;
      } else {
        if (i < text.length) {
          value += text[i];
        }
        i++;
      }
      continue;
    }
    if (ch === quote) {
      if (!triple) {
        return { value, end: i + 1 };
      }
      if (text[i + 1] === quote && text[i + 2] === quote) {
        return { value, end: i + 3 };
      }
    }
    value += ch;
    i++;
  }
  return { value, end: i };
}

/**
 * Read the entries of the list or tuple whose opening bracket was just
 * consumed, ending at `pos`. An entry is one or more string literals that are
 * separated only by whitespace or comments, which Python concatenates, and
 * parentheses used for grouping (black and ruff wrap long requirements this
 * way) are transparent. An entry that holds anything else, such as a name, an
 * operator, a conditional expression, `.format(...)` or an f-string, is
 * computed at run time and is dropped rather than guessed at.
 *
 * @param {string} text Python source
 * @param {number} pos Index just after the opening bracket
 * @returns {string[]} The literal requirement strings
 */
function readSetupPyList(text, pos) {
  const requirements = [];
  // "list" for the outermost bracket, "group" for a grouping parenthesis,
  // "opaque" for a call, a subscript, a nested list or a dict, whose content
  // is not read.
  const stack = ["list"];
  let opaque = 0;
  let current = null;
  let tainted = false;
  // Whether the previous token ends an operand, so that a "(" after it is a call
  let afterOperand = false;
  const flush = () => {
    if (current !== null && !tainted) {
      requirements.push(current);
    }
    current = null;
    tainted = false;
  };
  while (pos < text.length && stack.length > 0) {
    const ch = text[pos];
    if (
      ch === " " ||
      ch === "\t" ||
      ch === "\r" ||
      ch === "\n" ||
      ch === "\f" ||
      ch === "\v"
    ) {
      pos++;
      continue;
    }
    if (ch === "\\" && /[\r\n]/.test(text[pos + 1] ?? "")) {
      // A backslash before a line break continues the line
      pos += text[pos + 1] === "\r" && text[pos + 2] === "\n" ? 3 : 2;
      continue;
    }
    if (ch === "#") {
      pos = pythonCommentEnd(text, pos);
      continue;
    }
    if (pythonWordCharLength(text, pos) > 0) {
      const end = pythonWordEnd(text, pos);
      const word = text.slice(pos, end);
      const quote = text[end];
      if ((quote === '"' || quote === "'") && /^[rRbBuUfF]{1,2}$/.test(word)) {
        const literal = readPythonString(text, end);
        if (opaque === 0) {
          current = (current ?? "") + literal.value;
          if (/[fF]/.test(word)) {
            tainted = true;
          }
        }
        pos = literal.end;
        afterOperand = true;
        continue;
      }
      if (opaque === 0) {
        tainted = true;
      }
      pos = end;
      afterOperand = true;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const literal = readPythonString(text, pos);
      if (opaque === 0) {
        current = (current ?? "") + literal.value;
      }
      pos = literal.end;
      afterOperand = true;
      continue;
    }
    if (ch === "(" && !afterOperand) {
      stack.push("group");
      pos++;
      afterOperand = false;
      continue;
    }
    if (ch === "(" || ch === "[" || ch === "{") {
      if (opaque === 0) {
        // A nested list or a call is an operand that is not a literal
        tainted = true;
      }
      stack.push("opaque");
      opaque++;
      pos++;
      afterOperand = false;
      continue;
    }
    if (ch === ")" || ch === "]" || ch === "}") {
      const closed = stack.pop();
      if (closed === "opaque") {
        opaque--;
      }
      pos++;
      afterOperand = true;
      continue;
    }
    if (ch === "," && opaque === 0) {
      flush();
      pos++;
      afterOperand = false;
      continue;
    }
    if (opaque === 0 && ch !== ",") {
      // An operator or any other token that is not a literal
      tainted = true;
    }
    pos++;
    afterOperand = false;
  }
  flush();
  return { requirements, end: pos };
}

/**
 * Skip whitespace and backslash line continuations.
 *
 * @param {string} text Python source
 * @param {number} pos Index to start at
 * @returns {number} Index of the next character that is neither
 */
function skipPythonSpace(text, pos) {
  for (;;) {
    if (pos < text.length && /\s/.test(text[pos])) {
      pos++;
    } else if (
      text[pos] === "\\" &&
      (text[pos + 1] === "\n" || text[pos + 1] === "\r")
    ) {
      pos += text[pos + 1] === "\r" && text[pos + 2] === "\n" ? 3 : 2;
    } else {
      return pos;
    }
  }
}

/**
 * Skip the annotation of `name: annotation = value` and return the index of
 * the `=`, or -1 when the text is not an annotated assignment. Only a short
 * annotation on one line is accepted.
 *
 * @param {string} text Python source
 * @param {number} pos Index just after the colon
 * @returns {number} Index of the `=`, or -1
 */
function skipPythonAnnotation(text, pos) {
  const limit = Math.min(text.length, pos + 256);
  let depth = 0;
  while (pos < limit) {
    const ch = text[pos];
    if (ch === "[" || ch === "(") {
      depth++;
    } else if (ch === "]" || ch === ")") {
      depth--;
    } else if (ch === "=" && depth <= 0 && text[pos + 1] !== "=") {
      return pos;
    } else if (ch === "\n" || ch === "\r" || ch === "#") {
      return -1;
    } else if (ch === '"' || ch === "'") {
      pos = readPythonString(text, pos).end;
      continue;
    }
    pos++;
  }
  return -1;
}

/**
 * Collect the string literals of the list that follows `install_requires` in
 * a setup.py. A requirement string can hold commas (`urllib3>=1.26,<2`,
 * `pkg[a,b]>=1`) and brackets, so the list is read as Python tokens instead
 * of being split on commas. Only the keyword argument or variable named
 * exactly `install_requires` counts: a longer name such as
 * `tests_install_requires`, an attribute, a comment, or a string that
 * mentions it does not. The scan is a single pass.
 *
 * @param {string} setupPyData Contents of setup.py
 * @returns {string[]} One requirement string per list entry
 */
function extractSetupPyInstallRequires(setupPyData) {
  const text = setupPyData;
  const keyword = "install_requires";
  // The list given to the setup() call, the variable it names, the lists
  // assigned to names outside the call, and the first install_requires list
  // wherever it is.
  let callList = null;
  let callVariable = null;
  let callStart = -1;
  let callDepth = 0;
  let callDone = false;
  const assigned = [];
  let anywhere = null;
  let pos = 0;
  while (pos < text.length) {
    const ch = text[pos];
    if (ch === "#") {
      pos = pythonCommentEnd(text, pos);
      continue;
    }
    if (ch === '"' || ch === "'") {
      pos = readPythonString(text, pos).end;
      continue;
    }
    if (pythonWordCharLength(text, pos) === 0) {
      if (callDepth > 0) {
        if (ch === "(") {
          callDepth++;
        } else if (ch === ")") {
          callDepth--;
          callDone = callDepth === 0;
        }
      }
      pos++;
      continue;
    }
    const end = pythonWordEnd(text, pos);
    const word = text.slice(pos, end);
    const attribute = pos > 0 && text[pos - 1] === ".";
    const wordStart = pos;
    pos = end;
    if (word === "setup" && !callDone && callDepth === 0) {
      const open = skipPythonSpace(text, pos);
      if (text[open] === "(") {
        callDepth = 1;
        callStart = wordStart;
        pos = open + 1;
      }
      continue;
    }
    if (attribute || callDepth > 1) {
      continue;
    }
    let next = skipPythonSpace(text, pos);
    if (text[next] === ":" && callDepth === 0) {
      // An annotated assignment: install_requires: list[str] = [...]
      next = skipPythonAnnotation(text, next + 1);
      if (next === -1) {
        continue;
      }
    }
    if (text[next] !== "=" || text[next + 1] === "=") {
      continue;
    }
    next = skipPythonSpace(text, next + 1);
    if (text[next] !== "[" && text[next] !== "(") {
      if (callDepth === 1 && word === keyword) {
        // install_requires=name, with nothing else in the argument
        const nameEnd = pythonWordEnd(text, next);
        const after = skipPythonSpace(text, nameEnd);
        if (
          nameEnd > next &&
          (text[after] === "," || text[after] === ")") &&
          !callVariable &&
          !callList
        ) {
          callVariable = text.slice(next, nameEnd);
        }
      }
      continue;
    }
    if (callDepth === 1 && word !== keyword) {
      continue;
    }
    const list = readSetupPyList(text, next + 1);
    pos = list.end;
    if (!list.requirements.length) {
      // Resume after the list, so a list that never closes is read once
      continue;
    }
    if (callDepth === 1) {
      callList = callList || list.requirements;
    } else {
      assigned.push({
        name: word,
        start: wordStart,
        requirements: list.requirements,
      });
      if (word === keyword && !anywhere) {
        anywhere = list.requirements;
      }
    }
  }
  if (callList) {
    return callList;
  }
  if (callVariable) {
    const named = assigned.filter((entry) => entry.name === callVariable);
    const before = named.filter((entry) => entry.start < callStart);
    const chosen = before.length ? before[before.length - 1] : named.pop();
    if (chosen) {
      return chosen.requirements;
    }
  }
  return anywhere || [];
}

/**
 * Method to parse setup.py data
 *
 * @param {Object} setupPyData Contents of setup.py
 */
export async function parseSetupPyFile(setupPyData) {
  const lines = [];
  for (const requirement of extractSetupPyInstallRequires(setupPyData)) {
    const trimmed = requirement.replace(/[\r\n]+/g, " ").trim();
    if (trimmed.length) {
      lines.push(trimmed);
    }
  }
  if (!lines.length) {
    return [];
  }
  return await parseReqData(null, lines.join("\n"), false);
}

/**
 * Decode a percent-encoded path segment or filename, keeping the encoded form
 * when it is not valid encoding. Lock files and records are untrusted input,
 * and a stray percent sign must not abort the scan.
 *
 * @param {string} value Encoded value
 * @returns {string} The decoded value, or the input unchanged
 */
function safeDecodeURIComponent(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * Split a conda artifact filename into the name, version, build string and
 * package type it encodes.
 *
 * A conda filename is `<name>-<version>-<build>.<conda|tar.bz2>`, and both the
 * name and the build string can contain hyphens
 * (`python-flatbuffers-1.0-py312_0.conda`,
 * `python-3.12.7-h9e4cc4f_0_cpython.conda`). The version is the only part
 * that always starts with a digit, so the name ends at the first hyphen
 * followed by a digit, the version at the next hyphen, and whatever follows
 * is the build. rattler derives the same three fields this way when a pixi.lock
 * location has to stand in for the name, version and build fields a v6 or v7
 * lock no longer writes.
 *
 * @param {string} filename Artifact filename, e.g. `numpy-2.5.4-py315h39cfc7d_0.conda`
 * @returns {{name: string, version: string, build: string|undefined, type: string|undefined}|undefined}
 *   The parsed fields, or undefined when the filename is not a conda artifact
 */
export function parseCondaArtifactFilename(filename) {
  if (typeof filename !== "string" || !filename.trim()) {
    return undefined;
  }
  let stem = filename;
  let type;
  if (stem.toLowerCase().endsWith(".conda")) {
    type = "conda";
    stem = stem.slice(0, -6);
  } else if (stem.toLowerCase().endsWith(".tar.bz2")) {
    type = "tar.bz2";
    stem = stem.slice(0, -8);
  }
  // The name ends at the first hyphen whose next character is a digit, which
  // is where the version starts.
  let nameEnd = -1;
  for (let i = 0; i < stem.length - 1; i += 1) {
    if (stem[i] === "-" && stem[i + 1] >= "0" && stem[i + 1] <= "9") {
      nameEnd = i;
      break;
    }
  }
  if (nameEnd <= 0) {
    return undefined;
  }
  const name = stem.slice(0, nameEnd);
  const rest = stem.slice(nameEnd + 1);
  const buildStart = rest.indexOf("-");
  if (buildStart === -1) {
    return { name, version: rest, build: undefined, type };
  }
  return {
    name,
    version: rest.slice(0, buildStart),
    build: rest.slice(buildStart + 1),
    type,
  };
}

/**
 * The platform subdirs conda serves. A conda channel serves packages from its
 * subdir directory, so the segment before the filename is the subdir even
 * when its name is not on this list: the NVIDIA channel's `linux-cos7-64` is
 * as much a platform as `linux-64`. A segment with no digit at all (a
 * `downloads` folder on an arbitrary web server) is not a platform token and
 * belongs to the channel name instead, so the qualifier can only be missed
 * for a digit-free path, never invented for one.
 */
const CONDA_SUBDIR_RE =
  /^(?:noarch|any|(?:linux|osx|win|zos|emscripten|wasi|freebsd)-(?:64|32|arm64|aarch64|armv6l|armv7l|ppc64|ppc64le|s390x|riscv32|riscv64|loongarch32|loongarch64|wasm32|z))$/i;

/**
 * Derive the conda channel name and platform subdir a package location
 * carries. The location is a repository url in every lock and conda-meta
 * record cdxgen reads; pixi.lock v7 also allows file paths, which encode
 * neither field.
 *
 * The channel qualifier holds the canonical channel name (conda-forge, main),
 * never the host: `conda.anaconda.org/<channel>/...` keeps the channel in its
 * path, and `repo.anaconda.com/pkgs/<channel>/...` after the `pkgs` prefix.
 * The subdir is the path segment before the filename, `noarch` included.
 *
 * @param {string} location Package url from a lock file or conda-meta record
 * @returns {{channel: string|undefined, subdir: string|undefined}} The derived
 *   fields; both undefined when the location carries neither
 */
export function condaChannelAndSubdir(location) {
  if (typeof location !== "string" || !location.trim()) {
    return { channel: undefined, subdir: undefined };
  }
  let parsed;
  try {
    parsed = new URL(location);
  } catch {
    return { channel: undefined, subdir: undefined };
  }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    return { channel: undefined, subdir: undefined };
  }
  const segments = parsed.pathname
    .split("/")
    .filter(Boolean)
    .map((segment) => safeDecodeURIComponent(segment));
  // A private anaconda.org channel carries its access token in /t/<token>/.
  if (segments[0] === "t" && segments.length > 4) {
    segments.splice(0, 2);
  }
  segments.pop();
  if (!segments.length) {
    return { channel: undefined, subdir: undefined };
  }
  const parent = segments[segments.length - 1];
  const subdir = CONDA_SUBDIR_RE.test(parent)
    ? parent.toLowerCase()
    : /\d/.test(parent)
      ? parent.toLowerCase()
      : undefined;
  let channelSegments = subdir ? segments.slice(0, -1) : segments;
  if (parsed.host === "repo.anaconda.com" && channelSegments[0] === "pkgs") {
    channelSegments = channelSegments.slice(1);
  }
  return {
    channel: channelSegments.join("/") || undefined,
    subdir,
  };
}

/**
 * Canonicalise a channel value as conda records it. conda-meta records of a
 * defaults environment and older conda versions write the channel as a url
 * (`https://conda.anaconda.org/conda-forge/`) or as `pkgs/main`; the qualifier
 * holds the canonical name either way.
 *
 * @param {unknown} channel Channel field from a conda or pixi record
 * @returns {string|undefined} Canonical channel name
 */
function condaCanonicalChannel(channel) {
  if (typeof channel !== "string" || !channel.trim()) {
    return undefined;
  }
  const trimmed = stripTrailingSlashes(channel.trim());
  if (/^https?:\/\//i.test(trimmed)) {
    return condaChannelAndSubdir(trimmed).channel;
  }
  return trimmed.replace(/^pkgs\//, "");
}

/**
 * Build a canonical conda purl from the fields the purl-spec conda type
 * defines: a required name, an optional version, and the optional `build`,
 * `channel`, `subdir` and `type` qualifiers. The build string stays a
 * qualifier and out of the version, matching the canonical purl-spec example
 * (`pkg:conda/absl-py@0.4.1?build=py36h06a4308_0&channel=main&subdir=linux-64&type=tar.bz2`)
 * and ecosystem practice (conda's conda-sboms plugin, pixi-sbom). The conda
 * type defines no name normalisation of its own, so names are kept as written.
 *
 * @param {{name: string, version?: string, build?: string, channel?: string, subdir?: string, type?: string}} fields
 * @returns {string|null} Canonical purl, or null when the parts are invalid
 */
export function condaPurl(fields = {}) {
  const qualifiers = {};
  if (fields.build) {
    qualifiers.build = fields.build;
  }
  if (fields.channel) {
    qualifiers.channel = fields.channel;
  }
  if (fields.subdir) {
    qualifiers.subdir = fields.subdir;
  }
  if (fields.type) {
    qualifiers.type = fields.type;
  }
  return tryBuildPurl({
    type: "conda",
    name: fields.name,
    version: fields.version || undefined,
    qualifiers: Object.keys(qualifiers).length ? qualifiers : undefined,
  });
}

/**
 * Turn a conda license value into CycloneDX licence objects. Conda records
 * carry SPDX ids and expressions (`BSD-3-Clause`,
 * `Apache-2.0 WITH LLVM-exception`) but also names no SPDX list holds
 * (`blessing`, `TCL`); anything the SPDX parser accepts travels as an
 * expression and the rest as a license name, the same rule a dist-info
 * `License-Expression` follows.
 *
 * @param {unknown} license License field from a conda or pixi record
 * @returns {Array<Object>|undefined} CycloneDX licenses, or undefined
 */
function condaLicenseObjects(license) {
  if (typeof license !== "string" || !license.trim()) {
    return undefined;
  }
  const trimmed = license.trim();
  // A pixi.lock v5 record stringifies an absent license as the literal
  // "None", which is not a licence.
  if (/^none$/i.test(trimmed)) {
    return undefined;
  }
  if (parseSpdxExpression(trimmed).valid) {
    return [{ expression: trimmed }];
  }
  return [{ license: { name: trimmed } }];
}

/**
 * CycloneDX hashes for the checksums a conda artifact ships.
 *
 * @param {string} [sha256] SHA-256 as hex
 * @param {string} [md5] MD5 as hex
 * @returns {Array<Object>|undefined} Hashes, or undefined without any
 */
function condaHashes(sha256, md5) {
  const hashes = [];
  if (typeof sha256 === "string" && /^[a-fA-F0-9]{64}$/.test(sha256)) {
    hashes.push({ alg: "SHA-256", content: sha256.toLowerCase() });
  }
  if (typeof md5 === "string" && /^[a-fA-F0-9]{32}$/.test(md5)) {
    hashes.push({ alg: "MD5", content: md5.toLowerCase() });
  }
  return hashes.length ? hashes : undefined;
}

/**
 * The newest pixi.lock file format version this parser knows. Lock versions
 * 5, 6 and 7 are in the wild today, and the older flat record shape this
 * parser also accepts covers versions 1 to 5, so a lock is only rejected as
 * too new above this number.
 */
const PIXI_LOCK_MAX_VERSION = 7;

/**
 * Return the download url of a pixi.lock package, without credentials, query
 * or fragment. A private conda channel can carry its access token in a
 * `/t/<token>/` path segment, so such a url is left out.
 *
 * @param {unknown} url Package url from pixi.lock
 * @returns {string|undefined} Distribution url
 */
function pixiDistributionUrl(url) {
  if (typeof url !== "string" || !url.trim()) {
    return undefined;
  }
  const sanitized = sanitizeBomUrl(url);
  try {
    const parsed = new URL(sanitized);
    if (
      !["http:", "https:"].includes(parsed.protocol) ||
      parsed.pathname.split("/").includes("t")
    ) {
      return undefined;
    }
  } catch {
    return undefined;
  }
  return sanitized;
}

/**
 * Normalise one pixi.lock package record into the fields a component needs.
 *
 * A lock from format version 6 on keys every record by its origin (its `kind`
 * merged with the location: `- conda: <url>`, `- pypi: <url>`; rattler's
 * `file_format_version.rs`), and leaves name, version, build and subdir to be
 * derived from the location. Older locks write a flat record with `kind`,
 * `name`, `version` and `url` fields. Source records (`conda_source`,
 * `pypi_source`) are built from a local path rather than resolved from a
 * repository, so they carry no channel, subdir or checksums.
 *
 * A v6-plus lock also writes a `purls` field on conda packages that PyPI maps
 * (`pkg:pypi/numpy?source=compressed-mapping`). Those purls describe the
 * PyPI mapping, never the conda artifact, so the field is not read.
 *
 * @param {Object} entry A `packages` list entry of a pixi.lock file
 * @returns {{kind: string, location: string|undefined, name: string, version: string,
 *   build: string|undefined, buildNumber: string|number|undefined, subdir: string|undefined,
 *   channel: string|undefined, type: string|undefined, sha256: string|undefined,
 *   md5: string|undefined, license: string|undefined, depends: string[]}|undefined}
 *   The normalised record, or undefined when the entry identifies no package
 */
function normalizePixiPackage(entry) {
  if (!entry || typeof entry !== "object") {
    return undefined;
  }
  let kind;
  let location;
  for (const key of ["conda", "conda_source", "pypi", "pypi_source"]) {
    if (typeof entry[key] === "string") {
      kind = key.replace("_source", "");
      location = entry[key];
      break;
    }
  }
  if (!kind) {
    // The pre-v6 flat record carries the kind in a field and the location in
    // `url`. `pip` is the pre-v3 spelling of `pypi`.
    const entryKind =
      entry["kind"] === "pip" || entry["kind"] === "pypi"
        ? "pypi"
        : entry["kind"];
    if (entryKind !== "conda" && entryKind !== "pypi") {
      return undefined;
    }
    kind = entryKind;
    location = typeof entry["url"] === "string" ? entry["url"] : undefined;
  }

  let name = typeof entry["name"] === "string" ? entry["name"] : undefined;
  let version =
    typeof entry["version"] === "string" || typeof entry["version"] === "number"
      ? `${entry["version"]}`
      : undefined;
  let build =
    typeof entry["build"] === "string" || typeof entry["build"] === "number"
      ? `${entry["build"]}`
      : undefined;
  let subdir =
    typeof entry["subdir"] === "string" ? entry["subdir"] : undefined;
  let channel = condaCanonicalChannel(entry["channel"]);
  let type;

  if (kind === "conda") {
    // A v6 or v7 conda record names no name, version or build of its own:
    // they are derived from the artifact filename, and the channel and subdir
    // from the repository url.
    const filename = location
      ? location.split("?")[0].split("/").pop()
      : undefined;
    const artifact = filename
      ? parseCondaArtifactFilename(safeDecodeURIComponent(filename))
      : undefined;
    name = name || artifact?.name;
    version = version || artifact?.version;
    build = build || artifact?.build;
    type = artifact?.type;
    const fromLocation = condaChannelAndSubdir(location);
    channel = channel || fromLocation.channel;
    subdir = subdir || fromLocation.subdir;
  }
  if (!name || !version) {
    // A record without an identity (a source record the lock spells no
    // version for) describes nothing a component could be built from.
    return undefined;
  }
  return {
    kind,
    location,
    name,
    version,
    build,
    buildNumber: entry["build_number"],
    subdir,
    channel,
    type,
    sha256: typeof entry["sha256"] === "string" ? entry["sha256"] : undefined,
    md5: typeof entry["md5"] === "string" ? entry["md5"] : undefined,
    license:
      typeof entry["license"] === "string" ? entry["license"] : undefined,
    depends: Array.isArray(entry["depends"]) ? entry["depends"] : [],
  };
}

/**
 * Build the component of one normalised pixi.lock record.
 *
 * Conda entries become `pkg:conda` purls with the build, channel, subdir and
 * type qualifiers, and pypi entries stay `pkg:pypi`. The purl type follows
 * the artifact's repository, never the installer, which is the answer the
 * purl maintainers gave to the pkg:pypi versus pkg:conda collision question
 * (package-url/purl-spec discussion 473, opened from cdxgen issue 1809).
 *
 * @param {Object} pkg Normalised record from {@link normalizePixiPackage}
 * @param {string} evidenceValue Evidence method value for the lock's environment
 * @returns {Object} Component for `pkgList`
 */
function pixiComponent(pkg, evidenceValue) {
  const component = {
    name: pkg.kind === "pypi" ? pkg.name.toLowerCase() : pkg.name,
    version: pkg.version,
    type: "library",
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "instrumentation",
            confidence: 1,
            value: evidenceValue,
          },
        ],
      },
    },
  };
  const distributionUrl = pixiDistributionUrl(pkg.location);
  if (distributionUrl) {
    // The package download url becomes a distribution external reference.
    component.distribution = { url: distributionUrl };
  }
  const hashes = condaHashes(pkg.sha256, pkg.md5);
  if (hashes) {
    component.hashes = hashes;
  }
  const licenses = condaLicenseObjects(pkg.license);
  if (licenses) {
    component.licenses = licenses;
  }
  const properties = [];
  if (pkg.subdir) {
    properties.push({ name: "cdx:pixi:operating_system", value: pkg.subdir });
  }
  if (pkg.buildNumber !== undefined && pkg.buildNumber !== null) {
    properties.push({
      name: "cdx:pixi:build_number",
      value: `${pkg.buildNumber}`,
    });
  }
  if (pkg.build) {
    // The conda build string is not a supplier, so it stays a property.
    properties.push({ name: "cdx:pixi:build", value: pkg.build });
  }
  if (properties.length) {
    component.properties = properties;
  }
  const purl =
    pkg.kind === "conda"
      ? condaPurl({
          name: pkg.name,
          version: pkg.version,
          build: pkg.build,
          channel: pkg.channel,
          subdir: pkg.subdir,
          type: pkg.type,
        })
      : // The pypi type applies the PEP 503 name normalisation, so the purl
        // and the component name agree on the lowercased name.
        pypiPurl(component.name, pkg.version);
  return applyPurl(component, purl, `library:${pkg.name}:${pkg.version}`);
}

/**
 * Method to parse pixi.lock data.
 *
 * Lock format versions 5, 6 and 7 are accepted, and the flat package records
 * of versions up to 5 keep working. The packages of every environment in the
 * `environments` section are selected (any environment, any platform,
 * deduplicated by location); without that section the flat package list is
 * used. Conda entries become `pkg:conda` components and pypi entries
 * `pkg:pypi` components, with the conda dependency graph following each
 * entry's `depends` resolved by name.
 *
 * @param {String} pixiLockFileName  pixi.lock file name
 * @param {String} path File path
 */
export function parsePixiLockFile(pixiLockFileName, path) {
  const pixiFileData = readFileSync(pixiLockFileName, { encoding: "utf-8" });
  let pixiLockData;
  try {
    pixiLockData = _load(pixiFileData);
  } catch (err) {
    reportMessage(
      "CDX1412",
      { file: pixiLockFileName },
      { ecosystem: "py", subject: pixiLockFileName },
    );
    printErrorDetail(err);
    return {
      pkgList: [],
      formulationList: [],
      rootList: [],
      dependenciesList: [],
      frozen: false,
    };
  }
  if (!pixiLockData || typeof pixiLockData !== "object") {
    pixiLockData = {};
  }
  const evidenceBasePath = path ?? dirname(pixiLockFileName);
  const evidenceValue = `${evidenceBasePath}/.pixi/envs/default`;

  const pkgList = [];
  const formulationList = [];
  const rootList = [];
  const dependenciesList = [];
  // we do not set false because we have assumed that pixi lock is accurate
  const frozen = true;

  const lockVersion = Number(pixiLockData["version"]);
  if (lockVersion > PIXI_LOCK_MAX_VERSION) {
    // A newer pixi wrote this lock; its records are parsed on a best effort
    // rather than silently, but the shapes may have changed again.
    reportMessage(
      "CDX1307",
      { file: pixiLockFileName },
      { ecosystem: "py", subject: pixiLockFileName },
    );
  }

  const rawPackages = Array.isArray(pixiLockData["packages"])
    ? pixiLockData["packages"]
    : [];
  const packagesByLocation = new Map();
  const normalizedPackages = [];
  for (const entry of rawPackages) {
    const pkg = normalizePixiPackage(entry);
    if (!pkg) {
      continue;
    }
    normalizedPackages.push(pkg);
    if (pkg.location) {
      if (!packagesByLocation.has(pkg.location)) {
        packagesByLocation.set(pkg.location, pkg);
      }
    }
  }

  // The environments section holds the resolved per-platform package lists as
  // locations, which select the records the components are built from.
  const selected = new Set();
  const environments = pixiLockData["environments"];
  if (environments && typeof environments === "object") {
    for (const environment of Object.values(environments)) {
      const platformLists = environment?.packages;
      if (!platformLists || typeof platformLists !== "object") {
        continue;
      }
      for (const entries of Object.values(platformLists)) {
        if (!Array.isArray(entries)) {
          continue;
        }
        for (const selector of entries) {
          if (!selector || typeof selector !== "object") {
            continue;
          }
          for (const key of ["conda", "conda_source", "pypi", "pypi_source"]) {
            if (typeof selector[key] === "string") {
              selected.add(selector[key]);
            }
          }
        }
      }
    }
  }

  const chosen = selected.size
    ? [...selected]
        .map((location) => packagesByLocation.get(location))
        .filter(Boolean)
    : normalizedPackages;

  const condaRefsByName = new Map();
  const componentsOf = new Map();
  for (const pkg of chosen) {
    const component = pixiComponent(pkg, evidenceValue);
    pkgList.push(component);
    componentsOf.set(pkg, component);
    if (pkg.kind === "conda") {
      if (!condaRefsByName.has(pkg.name)) {
        condaRefsByName.set(pkg.name, new Set());
      }
      condaRefsByName.get(pkg.name).add(component["bom-ref"]);
    }
  }

  for (const pkg of chosen) {
    if (pkg.kind !== "conda" || !pkg.depends.length) {
      continue;
    }
    const dependsOn = new Set();
    for (const dependency of pkg.depends) {
      // A conda matchspec starts with the package name; virtual packages
      // (`__unix`, `__osx`) describe the platform, not a package in the lock.
      const dependencyName = `${dependency}`.trim().split(/\s+/)[0];
      if (!dependencyName || dependencyName.startsWith("__")) {
        continue;
      }
      for (const ref of condaRefsByName.get(dependencyName) || []) {
        dependsOn.add(ref);
      }
    }
    dependenciesList.push({
      ref: componentsOf.get(pkg)["bom-ref"],
      dependsOn: [...dependsOn].sort(),
    });
  }

  return {
    pkgList,
    formulationList,
    rootList,
    dependenciesList,
    frozen,
  };
}

/**
 * Read the `.dist-info/INSTALLER` file of an installed distribution.
 *
 * The file names the tool that installed the distribution (packaging
 * specification "Recording installed projects"): conda-build and
 * rattler-build write `conda` into it at package build time, pip writes
 * `pip`, pixi writes `uv-pixi`. conda itself never writes it at install time,
 * so an absent file says nothing.
 *
 * @param {string} distInfoDir The `*.dist-info` directory
 * @param {string} [scanRoot] Directory the file must resolve inside. Defaults
 *   to the `*.dist-info` directory
 * @returns {string|undefined} The installer name, or undefined without the file
 */
export function readDistInfoInstaller(distInfoDir, scanRoot) {
  const installerFile = join(distInfoDir, "INSTALLER");
  if (!isScanFile(installerFile, scanRoot)) {
    return undefined;
  }
  try {
    const installer = readFileSync(installerFile, {
      encoding: "utf-8",
    });
    const trimmed = installer.trim();
    return trimmed || undefined;
  } catch {
    return undefined;
  }
}

/**
 * The installed distributions their environment's conda-meta records already
 * describe, so they must not also be emitted as PyPI components.
 *
 * A distribution is attributed to a conda record when both live in the same
 * conda environment (the conda-meta directory's parent) and carry the same
 * PEP 503 normalised name and version, and its INSTALLER file either names
 * `conda` or is absent. Any other installer value (`pip`, `uv`, `uv-pixi`)
 * means a different tool installed or reinstalled the distribution, so it
 * stays a PyPI component even when a conda package of the same name exists.
 *
 * @param {string[]} metadataFiles The installed dist-info METADATA files,
 *   in the order their parse results are passed in `installedLists`
 * @param {Array<Object[]>} installedLists The parse results of `metadataFiles`
 *   as parseBdistMetadata returns them
 * @param {Map<string, Set<string>>} condaEnvKeys Environment prefix to the
 *   {@link installedMetadataKey} keys of its conda-meta records
 * @param {string} [scanRoot] Directory being scanned
 * @returns {Set<string>} The keys of the distributions attributed to a conda
 *   record
 */
export function condaAttributedKeys(
  metadataFiles,
  installedLists,
  condaEnvKeys,
  scanRoot,
) {
  const claimed = new Set();
  if (
    !Array.isArray(metadataFiles) ||
    !Array.isArray(installedLists) ||
    !condaEnvKeys?.size
  ) {
    return claimed;
  }
  // Longest prefix first, so nested environments resolve to their own records.
  const prefixes = [...condaEnvKeys.keys()].sort((a, b) => b.length - a.length);
  for (let i = 0; i < metadataFiles.length; i += 1) {
    const key = installedMetadataKey(installedLists[i]?.[0]);
    if (!key) {
      continue;
    }
    const prefix = prefixes.find((candidate) =>
      metadataFiles[i].startsWith(`${candidate}${sep}`),
    );
    if (!prefix || !condaEnvKeys.get(prefix)?.has(key)) {
      continue;
    }
    const installer = readDistInfoInstaller(
      dirname(metadataFiles[i]),
      scanRoot,
    );
    if (installer === undefined || installer.toLowerCase() === "conda") {
      claimed.add(key);
    }
  }
  return claimed;
}

/**
 * Build the component of one conda-meta record.
 *
 * A conda-meta `<name>-<version>-<build>.json` record is conda's PrefixRecord
 * for an installed conda package (conda's `conda/models/records.py`); a
 * pip-installed package never gets one. It carries the purl fields and the
 * sha256 checksum and license of the artifact the environment installed.
 *
 * @param {Object} record A parsed conda-meta record
 * @param {string} condaMetaFile The record's file path
 * @returns {Object|undefined} Component, or undefined without name or version
 */
function condaMetaRecordComponent(record, condaMetaFile) {
  if (!record?.name || !record?.version) {
    return undefined;
  }
  const location =
    typeof record["url"] === "string"
      ? record["url"]
      : typeof record["fn"] === "string"
        ? record["fn"]
        : undefined;
  const artifact = location
    ? parseCondaArtifactFilename(
        safeDecodeURIComponent(location.split("?")[0].split("/").pop()),
      )
    : undefined;
  const fromLocation = condaChannelAndSubdir(location);
  const component = {
    name: record["name"],
    version: `${record["version"]}`,
    type: "library",
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "instrumentation",
            confidence: 1,
            value: condaMetaFile,
          },
        ],
      },
    },
    properties: [{ name: "internal:SrcFile", value: condaMetaFile }],
  };
  // The sha256 checksum pins the artifact; records predating sha256 keep
  // their md5.
  const hashes = condaHashes(
    record["sha256"] || undefined,
    record["sha256"] ? undefined : record["md5"] || undefined,
  );
  if (hashes) {
    component.hashes = hashes;
  }
  const licenses = condaLicenseObjects(record["license"]);
  if (licenses) {
    component.licenses = licenses;
  }
  const purl = condaPurl({
    name: record["name"],
    version: `${record["version"]}`,
    build:
      typeof record["build"] === "string" ? record["build"] : artifact?.build,
    channel: condaCanonicalChannel(record["channel"]) || fromLocation.channel,
    subdir:
      typeof record["subdir"] === "string"
        ? record["subdir"]
        : fromLocation.subdir,
    type: artifact?.type,
  });
  return applyPurl(
    component,
    purl,
    `library:${record["name"]}:${record["version"]}`,
  );
}

/**
 * Parse the conda-meta records of installed conda environments.
 *
 * Every record becomes a `pkg:conda` component with its sha256 hash and
 * license, and its `depends` list feeds the dependency graph (virtual
 * packages excluded). The keys of each environment's records are also
 * returned, keyed by the environment prefix, so a caller that also collects
 * the site-packages distributions of the same tree can attribute the ones
 * conda installed (see {@link condaAttributedKeys}).
 *
 * @param {string[]} condaMetaFiles conda-meta record files
 * @returns {{pkgList: Object[], dependenciesList: Object[], envKeys: Map<string, Set<string>>}}
 */
export function parseCondaMetaRecords(condaMetaFiles) {
  const pkgList = [];
  const dependenciesList = [];
  const envKeys = new Map();
  const refsByName = new Map();
  const parsedRecords = [];
  for (const condaMetaFile of condaMetaFiles || []) {
    let record;
    try {
      record = JSON.parse(readFileSync(condaMetaFile, { encoding: "utf-8" }));
    } catch (err) {
      if (DEBUG_MODE) {
        console.log(
          `Error parsing the conda-meta record ${condaMetaFile}.`,
          err,
        );
      }
      continue;
    }
    const component = condaMetaRecordComponent(record, condaMetaFile);
    if (!component) {
      continue;
    }
    pkgList.push(component);
    parsedRecords.push({ component, depends: record["depends"] });
    // The environment prefix is the parent of its conda-meta directory.
    const envPrefix = dirname(dirname(condaMetaFile));
    if (!envKeys.has(envPrefix)) {
      envKeys.set(envPrefix, new Set());
    }
    const key = installedMetadataKey(component);
    if (key) {
      envKeys.get(envPrefix).add(key);
    }
    if (!refsByName.has(component.name)) {
      refsByName.set(component.name, new Set());
    }
    refsByName.get(component.name).add(component["bom-ref"]);
  }
  for (const { component, depends } of parsedRecords) {
    if (!Array.isArray(depends)) {
      continue;
    }
    const dependsOn = new Set();
    for (const dependency of depends) {
      const dependencyName = `${dependency}`.trim().split(/\s+/)[0];
      if (!dependencyName || dependencyName.startsWith("__")) {
        continue;
      }
      for (const ref of refsByName.get(dependencyName) || []) {
        dependsOn.add(ref);
      }
    }
    if (dependsOn.size) {
      dependenciesList.push({
        ref: component["bom-ref"],
        dependsOn: [...dependsOn].sort(),
      });
    }
  }
  return { pkgList, dependenciesList, envKeys };
}

/**
 * Drop the conda components an environment file declared when the installed
 * environment also records them.
 *
 * A scan root can hold both: the environment.yml the project declares and a
 * conda-meta record of the same package the environment installed. They are
 * one artifact seen twice, and the record is the better half of the pair,
 * because it carries the build, the hashes and the license, so the declared
 * component goes, pinned or not.
 *
 * @param {Object[]} pkgList Components collected so far
 * @param {Object[]} condaMetaPkgList Components built from conda-meta records
 * @param {string[]} envYmlFiles The environment files the scan read
 * @returns {Object[]} The component list without the shadowed declarations
 */
export function dropEnvYmlCondaDuplicates(
  pkgList,
  condaMetaPkgList,
  envYmlFiles,
) {
  if (!condaMetaPkgList?.length || !envYmlFiles?.length) {
    return pkgList;
  }
  const installedVersionsByName = new Map();
  for (const component of condaMetaPkgList) {
    if (!installedVersionsByName.has(component.name)) {
      installedVersionsByName.set(component.name, new Set());
    }
    installedVersionsByName.get(component.name).add(component.version);
  }
  const envYmlSrcFiles = new Set(envYmlFiles);
  return (pkgList || []).filter((component) => {
    if (!component?.purl?.startsWith("pkg:conda/")) {
      return true;
    }
    const srcFile = (component.properties || []).find(
      (property) => property?.name === "internal:SrcFile",
    )?.value;
    if (!envYmlSrcFiles.has(srcFile)) {
      return true;
    }
    const installedVersions = installedVersionsByName.get(component.name);
    return !(
      installedVersions &&
      (component.version === undefined ||
        installedVersions.has(component.version))
    );
  });
}

/**
 * Parse the name, pinned version and build of a conda matchspec from an
 * environment file dependency entry.
 *
 * A pinned entry (`python=3.12`, `python==3.12.7`, `python=3.12.7=h9e4cc4f_0_cpython`)
 * carries one concrete version and an optional build; anything else (a range,
 * a wildcard, a bare name) pins nothing. The `channel::` prefix is handled by
 * the caller, which needs it as the channel qualifier.
 *
 * @param {string} spec A dependency entry with any channel prefix removed
 * @returns {{name: string|undefined, version: string|undefined, build: string|undefined}}
 *   The name always, the version and build only when pinned
 */
function parseCondaMatchSpec(spec) {
  const nameMatch = /^([A-Za-z0-9_.\-]+)/.exec(spec.trim());
  if (!nameMatch) {
    return { name: undefined, version: undefined, build: undefined };
  }
  const name = nameMatch[1];
  const rest = spec.trim().slice(name.length).trim();
  // `=3.9`, `==1.4.4`, and version-with-build `=1.3.1=hcb275e0_0`; a range
  // or wildcard starts with another character and never matches.
  const versionMatch = /^(==?)\s*([^\s=]+)(?:=([^\s=]+))?$/.exec(rest);
  let version;
  let build;
  if (versionMatch) {
    version = versionMatch[2];
    build = versionMatch[3];
  }
  // A single concrete version starts with a digit and carries no specifier
  // characters; `1.21.*` is a wildcard and `>=1.0` never reaches here.
  if (version && !(/^\d/.test(version) && /^[A-Za-z0-9_.+]+$/.test(version))) {
    version = undefined;
    build = undefined;
  }
  return { name, version, build };
}

/**
 * A pip dependency entry cdxgen cannot name: a url (any scheme), a path, an
 * editable install or an option flag. The requirements parser would invent a
 * component name out of such an entry, so it is skipped instead. A path can
 * also arrive without any prefix (`dist/local-wheel-1.0-py3-none-any.whl`),
 * so any entry carrying a separator is one.
 */
const NON_SPEC_PIP_REQUIREMENT_RE =
  /^(?:[a-z][a-z0-9+.-]*:\/\/|.*[\\/]|-e\b|--editable\b|-[-a-z])/i;

/**
 * Method to parse conda environment files (`environment.yml`).
 *
 * Every `dependencies` entry that is not the nested pip mapping is a conda
 * dependency: a `channel::` prefix becomes the channel qualifier, and the
 * `channels` list feeds it for entries without their own when it holds
 * exactly one channel. A pinned version becomes the purl version; anything
 * else (a range, a wildcard, a bare name) omits the version, which the conda
 * purl type allows, and records the full spec in a `cdx:conda:spec` property.
 * The nested `pip:` list becomes `pkg:pypi` components through the
 * requirements parser, minus the entries that are urls, paths or editable
 * installs.
 *
 * @param {String} environmentYmlFile environment.yml file name
 * @returns {Promise<{pkgList: Object[]}>} The parsed components
 */
export async function parseEnvironmentYmlFile(environmentYmlFile) {
  const pkgList = [];
  let envData;
  try {
    envData = _load(readFileSync(environmentYmlFile, { encoding: "utf-8" }));
  } catch (err) {
    reportMessage(
      "CDX1112",
      { file: environmentYmlFile },
      { ecosystem: "py", subject: environmentYmlFile },
    );
    printErrorDetail(err);
    return { pkgList };
  }
  const dependencies = Array.isArray(envData?.dependencies)
    ? envData.dependencies
    : [];
  const channels = Array.isArray(envData?.channels)
    ? envData.channels.filter((channel) => typeof channel === "string")
    : [];
  // A dependency without its own channel inherits the file's only when the
  // file leaves no choice between several.
  const defaultChannel =
    channels.length === 1
      ? condaCanonicalChannel(channels[0]) || channels[0].trim()
      : undefined;

  const pipRequirements = [];
  for (const dependency of dependencies) {
    if (dependency && typeof dependency === "object") {
      // The nested pip mapping is the one object a dependencies list holds.
      if (Array.isArray(dependency["pip"])) {
        for (const requirement of dependency["pip"]) {
          if (
            typeof requirement === "string" &&
            !NON_SPEC_PIP_REQUIREMENT_RE.test(requirement.trim())
          ) {
            pipRequirements.push(requirement.trim());
          }
        }
      }
      continue;
    }
    if (typeof dependency !== "string" || !dependency.trim()) {
      continue;
    }
    let spec = dependency.trim();
    let channel;
    const channelSplit = spec.split("::");
    if (channelSplit.length > 1) {
      channel = condaCanonicalChannel(channelSplit[0]) || channelSplit[0];
      spec = channelSplit.slice(1).join("::").trim();
    }
    const { name, version, build } = parseCondaMatchSpec(spec);
    if (!name) {
      continue;
    }
    // `pip` as a conda dependency is the conda package pip and stays one.
    const component = {
      name,
      ...(version ? { version } : {}),
      type: "library",
      evidence: {
        identity: {
          field: "purl",
          confidence: 0.5,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: 0.5,
              value: environmentYmlFile,
            },
          ],
        },
      },
      properties: [{ name: "internal:SrcFile", value: environmentYmlFile }],
    };
    if (!version) {
      component.properties.push({
        name: "cdx:conda:spec",
        value: dependency.trim(),
      });
    }
    const purl = condaPurl({
      name,
      version,
      build,
      channel: channel || defaultChannel,
    });
    pkgList.push(
      applyPurl(component, purl, `library:${name}:${version || ""}`),
    );
  }

  if (pipRequirements.length) {
    // The pip list is a requirements list embedded in the environment file.
    const pipList = await parseReqData(
      environmentYmlFile,
      pipRequirements.join("\n"),
      false,
    );
    if (pipList?.length) {
      pkgList.push(...pipList);
    }
  }
  return { pkgList };
}

/**
 * Method to parse pixi.toml file
 *
 * @param {String} pixiToml
 */
export function parsePixiTomlFile(pixiToml) {
  const pixiTomlFile = readFileSync(pixiToml, { encoding: "utf-8" });
  let tomlData;
  try {
    tomlData = parseToml(pixiTomlFile);
  } catch (err) {
    reportMessage(
      "CDX1112",
      { file: pixiToml },
      { ecosystem: "py", subject: pixiToml },
    );
    printErrorDetail(err);
    return {};
  }
  const pkg = {};
  if (!tomlData) {
    return pkg;
  }
  const projectData = tomlData.workspace || tomlData.project || {};
  pkg.description = projectData.description;
  pkg.name = projectData.name;
  pkg.version = projectData.version;
  // pkg.authors = tomlData['project']['authors'];
  // The parent component only gets `cleanParentComponent`, which converts the
  // transient `{ url }` shape — raw strings would be dropped silently, so
  // emit external references directly instead.
  if (projectData.homepage) {
    pkg.externalReferences = pkg.externalReferences || [];
    pkg.externalReferences.push({
      type: "website",
      url: projectData.homepage,
    });
  }
  if (projectData.repository) {
    pkg.externalReferences = pkg.externalReferences || [];
    pkg.externalReferences.push({ type: "vcs", url: projectData.repository });
  }
  return pkg;
}

/**
 * Method to run cli command `pixi install` in the project directory. Secure
 * mode does not run it, since the install builds the project's own packages.
 *
 * @param {string} projectPath Directory containing pixi.toml
 * @returns {boolean} true when pixi install succeeded
 */
export function generatePixiLockFile(projectPath) {
  if (isSecureModeActive()) {
    reportMessage(
      "CDX1410",
      { tool: "pixi install" },
      { ecosystem: "py", subject: projectPath },
    );
    return false;
  }
  const result = safeSpawnSync("pixi", ["install"], { cwd: projectPath });

  if (result.status !== 0) {
    // Handle errors. The caller carries on without a lock file: exiting here
    // would also stop a long-running cdxgen server.
    const reason =
      result.error?.code === "ENOENT"
        ? "the pixi command was not found"
        : result.error?.message || `it exited with status ${result.status}`;
    reportMessage(
      "CDX1409",
      { reason },
      { ecosystem: "py", subject: projectPath },
    );
    printToolOutput(undefined, result.stdout, result.stderr, result.error);
    return false;
  }
  console.log("Dependencies installed successfully.");
  return true;
}

/**
 * Parse a Mojo `mojoproject.toml` manifest.
 *
 * Mojo projects are pixi-managed, so conda and PyPI dependencies pulled through
 * pixi.lock already keep their correct registered types via the pixi path.
 * Only Mojo's *own* packages — declared in `mojoproject.toml` — need special
 * handling: `mojo` is not a registered purl type, so each is emitted as
 * `pkg:generic/...` with a `cdx:purl:proposedType=mojo` property.
 *
 * The manifest is TOML. The `[project]` table carries the project's name and
 * version; `[dependencies]` maps dependency names to version specifiers. A
 * declared version range (e.g. `==0.1.0`, `>=0.2`) is normalised to its
 * concrete version when one is present, otherwise the version is omitted.
 *
 * @param {string} mojoProjectFile Path to `mojoproject.toml`
 * @returns {{ pkgList: object[], parentComponent: object }}
 */
export function parseMojoProject(mojoProjectFile) {
  let manifest;
  try {
    manifest = parseToml(readFileSync(mojoProjectFile, "utf-8"));
  } catch (error) {
    reportMessage(
      "CDX1112",
      { file: mojoProjectFile },
      { ecosystem: "py", subject: mojoProjectFile },
    );
    printErrorDetail(error);
    return { pkgList: [], parentComponent: {} };
  }

  const parentComponent = {};
  const project = manifest.project;
  if (project && typeof project === "object") {
    if (project.name) {
      parentComponent.name = `${project.name}`;
      parentComponent.type = "application";
      if (project.version) {
        parentComponent.version = `${project.version}`;
      }
      parentComponent.description =
        typeof project.description === "string"
          ? project.description
          : `Mojo project: ${project.name}`;
      parentComponent.properties = [
        { name: "internal:SrcFile", value: mojoProjectFile },
      ];
    }
  }

  const pkgList = [];
  const deps = manifest.dependencies;
  if (deps && typeof deps === "object") {
    for (const [name, specRaw] of Object.entries(deps)) {
      const spec =
        typeof specRaw === "string"
          ? specRaw
          : specRaw && typeof specRaw === "object"
            ? `${specRaw.version || ""}`
            : "";
      const version = normaliseMojoVersion(spec);
      pkgList.push(mojoPackage(name, version, mojoProjectFile));
    }
  }

  return { pkgList, parentComponent };
}

/**
 * Build a component record for a Mojo dependency. Mojo has no registered purl
 * type, so the package is identified as generic with a proposedType marker.
 *
 * @param {string} name Dependency name
 * @param {string|undefined} version Concrete version, if one was declared
 * @param {string} srcFile Source manifest path for evidence
 * @returns {object} Package record
 */
function mojoPackage(name, version, srcFile) {
  const purl = tryBuildPurl({
    type: "generic",
    name,
    version: version || undefined,
  });
  const pkg = {
    name,
    ...(version ? { version } : {}),
    type: "library",
    scope: "required",
    properties: [
      { name: "internal:SrcFile", value: srcFile },
      { name: "cdx:purl:proposedType", value: "mojo" },
      { name: "cdx:mojo:dependency", value: "direct" },
    ],
  };
  if (purl) {
    pkg.purl = purl;
    pkg["bom-ref"] = decodeURIComponent(purl);
  } else {
    pkg["bom-ref"] = `library:${name}:${version || ""}`;
  }
  return pkg;
}

/**
 * Normalise a Mojo/Python-style version specifier to a concrete version.
 *
 * Specifiers like `==0.1.0`, `>=0.2,<1`, or `~=1.2` are reduced to the first
 * concrete version token; bare version strings pass through. An unresolvable
 * range yields undefined so the purl omits the version rather than encoding a
 * meaningless operator.
 *
 * @param {string} spec Version specifier
 * @returns {string|undefined}
 */
function normaliseMojoVersion(spec) {
  if (!spec || typeof spec !== "string") return undefined;
  const trimmed = spec.trim();
  if (!trimmed) return undefined;
  // Strip common comparison operators and take the first concrete version.
  // A PEP 440 epoch (`1!2.0`) is part of the version, not a separator.
  const match = trimmed.match(/((?:\d+!)?\d+(?:\.\d+)*(?:[+-][A-Za-z0-9.]+)?)/);
  return match ? match[1] : undefined;
}
