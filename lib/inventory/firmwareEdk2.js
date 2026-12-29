/**
 * What the debug path and the release name of an EDK II module say about its
 * origin: the upstream tag, the package URL, the CPE and the build target.
 */

import { firmwareText } from "./firmwareModel.js";
import { tryBuildPurl } from "./purl.js";

const TAG_PREFIX = "edk2-stable";

/**
 * Stable tags of https://github.com/tianocore/edk2, without their prefix. A
 * release that is not listed gets no package URL, so a new tag has to be added
 * here.
 */
const EDK2_STABLE_RELEASES = new Set([
  "201808",
  "201811",
  "201903",
  "201905",
  "201908",
  "201911",
  "202002",
  "202005",
  "202008",
  "202011",
  "202102",
  "202105",
  "202108",
  "202111",
  "202202",
  "202205",
  "202208",
  "202211",
  "202302",
  "202305",
  "202308",
  "202311",
  "202402",
  "202405",
  "202408",
  "202408.01",
  "202411",
  "202502",
  "202505",
  "202508",
  "202508.01",
  "202511",
  "202602",
  "202605",
  "202608",
  "202611",
]);

/**
 * Packages of the tianocore/edk2 repository. A module of another package, such
 * as a vendor's own, is not in that repository even when it was built with a
 * known release.
 */
const EDK2_PACKAGES = new Set([
  "ArmPkg",
  "ArmPlatformPkg",
  "ArmVirtPkg",
  "CryptoPkg",
  "DynamicTablesPkg",
  "EmbeddedPkg",
  "EmulatorPkg",
  "FatPkg",
  "FmpDevicePkg",
  "IntelFsp2Pkg",
  "IntelFsp2WrapperPkg",
  "MdeModulePkg",
  "MdePkg",
  "NetworkPkg",
  "OvmfPkg",
  "PcAtChipsetPkg",
  "PrmPkg",
  "RedfishPkg",
  "SecurityPkg",
  "ShellPkg",
  "SignedCapsulePkg",
  "SourceLevelDebugPkg",
  "StandaloneMmPkg",
  "UefiCpuPkg",
  "UefiPayloadPkg",
  "UnitTestFrameworkPkg",
]);

const BUILD_TARGETS = ["DEBUG", "RELEASE", "NOOPT"];

/**
 * Find the upstream tag for the way an image or a distribution writes an EDK II
 * release, such as `edk2-2024.02`, `edk2-stable202402` or
 * `edk2-edk2-stable202402`.
 *
 * @param {string|undefined} release Release as the image states it
 * @returns {{tag: string, version: string}|undefined} Upstream tag and the
 *   number alone, or undefined when the release has no known tag
 */
export function edk2UpstreamRelease(release) {
  if (typeof release !== "string" || release.length > 64) {
    return undefined;
  }
  let rest = release.toLowerCase();
  if (!rest.startsWith("edk2-")) {
    return undefined;
  }
  while (rest.startsWith("edk2-")) {
    rest = rest.slice("edk2-".length);
  }
  if (rest.startsWith("stable")) {
    rest = rest.slice("stable".length);
  }
  // A package revision such as -1 or -2ubuntu0.1 is not part of the release.
  rest = rest.split("-", 1)[0];
  const dotted = /^(\d{4})\.(\d{2})(\.\d{2})?$/.exec(rest);
  const version = dotted ? `${dotted[1]}${dotted[2]}${dotted[3] || ""}` : rest;
  return EDK2_STABLE_RELEASES.has(version)
    ? { tag: `${TAG_PREFIX}${version}`, version }
    : undefined;
}

/**
 * The package URL and CPE of an EDK II module, which it has only when both its
 * release and its package are known upstream.
 *
 * @param {{name: string, packageName?: string, release?: string}} module
 *   Name, package and release of the module
 * @returns {{purl?: string, cpe?: string}} Identifiers, empty when unknown
 */
export function edk2ModuleIdentifiers({ name, packageName, release }) {
  const upstream = edk2UpstreamRelease(release);
  if (!upstream || !EDK2_PACKAGES.has(packageName)) {
    return {};
  }
  const purl = /^[A-Za-z0-9_.-]{1,128}$/.test(name || "")
    ? tryBuildPurl({
        type: "github",
        namespace: "tianocore",
        name: "edk2",
        version: upstream.tag,
        subpath: `${packageName}/${name}`,
      })
    : undefined;
  return {
    ...(purl ? { purl } : {}),
    cpe: `cpe:2.3:a:tianocore:edk2:${upstream.version}:*:*:*:*:*:*:*`,
  };
}

function buildTargetOf(segment) {
  const at = segment.indexOf("_");
  return at > 0 && BUILD_TARGETS.includes(segment.slice(0, at))
    ? segment.slice(0, at)
    : undefined;
}

/**
 * Read a debug path. EDK II writes
 * `<tree>/Build/<platform>/<target>_<toolchain>/<arch>/<package>/...`. The
 * directories before `Build` belong to the machine that built the image and
 * can name its user, so they are left out.
 *
 * @param {string|undefined} debugPath Path of the debug file
 * @returns {{path?: string, packagePath?: string, buildTarget?: string,
 *   release?: string}} The path without the build machine's directories, the
 *   path from the package on, the build target and the release that a
 *   directory of the path names
 */
export function readDebugPath(debugPath) {
  const segments = firmwareText(debugPath, 1024)
    .replaceAll("\\", "/")
    .split("/")
    .filter((segment) => segment && segment !== "." && segment !== "..");
  if (!segments.length) {
    return {};
  }
  const targetAt = segments.findIndex(buildTargetOf);
  const packageAt = segments.findIndex(
    (segment, index) => index > targetAt && /^[A-Za-z0-9]+Pkg$/.test(segment),
  );
  let start = segments.length - 1;
  if (targetAt >= 0) {
    start =
      segments[targetAt - 2]?.toLowerCase() === "build"
        ? targetAt - 2
        : targetAt;
  } else if (packageAt >= 0) {
    start = packageAt;
  }
  return {
    path: segments.slice(start).join("/"),
    packagePath:
      packageAt >= 0
        ? `.../${segments.slice(packageAt).join("/")}`
        : segments.at(-1),
    buildTarget: targetAt >= 0 ? buildTargetOf(segments[targetAt]) : undefined,
    release: segments
      .slice(0, Math.max(targetAt, 0))
      .find((segment) => edk2UpstreamRelease(segment)),
  };
}

const GUID = /^[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$/;

/**
 * Write a dependency expression the way it is read. The image stores it in
 * postfix order, so `PUSH A, PUSH B, AND, END` becomes `A AND B`.
 *
 * @param {string[]|undefined} operations Operations as romi lists them
 * @returns {string} The expression. Operations that do not form one are
 *   returned in their stored order.
 */
export function readableDepex(operations) {
  if (!Array.isArray(operations) || !operations.length) {
    return "";
  }
  const listed = operations
    .slice(0, 256)
    .map((entry) => firmwareText(entry, 80));
  const stack = [];
  const operand = (item, operator) =>
    item.operator && item.operator !== operator ? `(${item.text})` : item.text;
  for (const operation of listed) {
    const [name, guid] = operation.split(" ");
    if (name === "END") {
      break;
    }
    if (name === "PUSH" && GUID.test(guid || "")) {
      stack.push({ text: guid.toUpperCase() });
    } else if (name === "TRUE" || name === "FALSE") {
      stack.push({ text: name });
    } else if (name === "NOT" && stack.length) {
      stack.push({
        text: `NOT ${operand(stack.pop(), "NOT")}`,
        operator: "NOT",
      });
    } else if ((name === "AND" || name === "OR") && stack.length > 1) {
      const right = stack.pop();
      const left = stack.pop();
      stack.push({
        text: `${operand(left, name)} ${name} ${operand(right, name)}`,
        operator: name,
      });
    } else if (name === "BEFORE" || name === "AFTER") {
      stack.push({ text: operation });
    } else if (name !== "SOR") {
      return listed.join(", ");
    }
  }
  return stack.length === 1 ? stack[0].text : listed.join(", ");
}
