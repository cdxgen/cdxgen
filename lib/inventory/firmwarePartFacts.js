/**
 * Facts about the parts of a firmware image that become component properties:
 * module build details, microcode targets, capsule versions and signatures.
 */

import {
  edk2ModuleIdentifiers,
  edk2UpstreamRelease,
  readableDepex,
  readDebugPath,
} from "./firmwareEdk2.js";
import { addFirmwareProperty, firmwareText } from "./firmwareModel.js";
import { moduleExecutable } from "./firmwareReportIndex.js";

const MAX_CPU_SIGNATURES = 64;

/** SHA-256 of a node as a CycloneDX hash list. */
export function sha256Hash(node) {
  return node?.sha256 ? [{ alg: "SHA-256", content: node.sha256 }] : undefined;
}

/**
 * CPU family, model and stepping in the form of Intel's release notes, from a
 * CPUID signature such as `0x00a40f41`.
 *
 * @param {string|undefined} signature CPUID signature in hexadecimal
 * @returns {string|undefined} For example `19-44-01`
 */
export function cpuFamilyModelStepping(signature) {
  if (!/^0x[0-9a-f]{1,8}$/i.test(firmwareText(signature))) {
    return undefined;
  }
  const value = Number.parseInt(signature, 16);
  const baseFamily = (value >>> 8) & 0xf;
  const family =
    baseFamily === 0xf ? baseFamily + ((value >>> 20) & 0xff) : baseFamily;
  const extended = baseFamily === 0xf || baseFamily === 0x6;
  const model =
    ((value >>> 4) & 0xf) | (extended ? ((value >>> 16) & 0xf) << 4 : 0);
  return [family, model, value & 0xf]
    .map((part) => part.toString(16).padStart(2, "0"))
    .join("-");
}

/** Subject of the signing certificate, or its issuer. */
function signerOf(signature) {
  const signer = signature?.signers?.[0];
  if (!signer) {
    return undefined;
  }
  const certificate = (signature.certificates || []).find(
    (candidate) =>
      candidate?.serialNumber !== undefined &&
      candidate.serialNumber === signer.serialNumber &&
      candidate.issuer === signer.issuer,
  );
  return certificate?.subject || signer.issuer;
}

/** Signature state of a part. cdxgen does not verify signatures. */
export function addSignature(component, signatures, digestMatches) {
  const signed = Array.isArray(signatures) && signatures.length > 0;
  addFirmwareProperty(
    component,
    "signature:status",
    !signed
      ? "unsigned"
      : digestMatches === false
        ? "digest-mismatch"
        : "signed",
  );
  if (signed) {
    addFirmwareProperty(component, "signature:signer", signerOf(signatures[0]));
  }
}

function addModuleFacts(component, node, index) {
  const executable = moduleExecutable(node, index);
  const facts = executable?.attributes || {};
  const identity = component.identity;
  const debug = readDebugPath(facts.debugPath);
  const release = edk2UpstreamRelease(identity?.version)
    ? identity.version
    : debug.release;
  const packageName = /^[A-Za-z0-9]+Pkg$/.test(identity?.group || "")
    ? identity.group
    : undefined;
  Object.assign(
    component,
    edk2ModuleIdentifiers({ name: component.name, packageName, release }),
  );
  // Other tools hash the executable, not the file that wraps it.
  component.hashes = sha256Hash(executable) || component.hashes;
  addFirmwareProperty(component, "machine", facts.machine);
  addFirmwareProperty(component, "subsystem", facts.subsystem);
  addFirmwareProperty(component, "edk2:release", release);
  addFirmwareProperty(component, "edk2:package", packageName);
  addFirmwareProperty(component, "edk2:buildTarget", debug.buildTarget);
  addFirmwareProperty(component, "debugPath", debug.path);
  for (const section of index.children.get(node.id) || []) {
    if (`${section.attributes?.type}`.endsWith("-depex")) {
      addFirmwareProperty(
        component,
        "depex",
        readableDepex(section.attributes.expression),
      );
    }
  }
  if (executable?.format === "pe") {
    addSignature(component, facts.signatures, facts.digestMatches);
  }
}

function addMicrocodeFacts(component, attributes) {
  const signatures = [
    {
      processorSignature: attributes.processorSignature ?? attributes.cpuid,
      platformFlags: attributes.platformFlags,
      familyModelStepping: attributes.familyModelStepping,
    },
    ...(attributes.extendedSignatures || []),
    ...(attributes.equivalentCpuIds || []).map((processorSignature) => ({
      processorSignature,
    })),
  ];
  for (const signature of signatures.slice(0, MAX_CPU_SIGNATURES)) {
    addFirmwareProperty(
      component,
      "processorSignature",
      signature?.processorSignature,
    );
    addFirmwareProperty(component, "platformFlags", signature?.platformFlags);
    addFirmwareProperty(
      component,
      "cpu",
      signature?.familyModelStepping ??
        cpuFamilyModelStepping(signature?.processorSignature),
    );
  }
}

/** Facts of an update payload, which also describe an image with only one. */
export function addCapsuleFacts(component, payload) {
  const { attributes = {} } = payload;
  addFirmwareProperty(
    component,
    "esrtGuid",
    `${attributes.imageTypeId || ""}`.toUpperCase(),
  );
  if (/^0x[0-9a-f]{1,16}$/i.test(attributes.firmwareVersion || "")) {
    addFirmwareProperty(
      component,
      "esrtVersion",
      BigInt(attributes.firmwareVersion).toString(),
    );
  }
  addSignature(
    component,
    attributes.signature ? [attributes.signature] : undefined,
  );
}

/**
 * Record what is specific to a kind of component.
 *
 * @param {Object} component Component under construction, with its `identity`
 * @param {Object} part Answer of `describeFirmwarePart()`
 * @param {Object} node Node of the component
 * @param {Object} index Index of the report
 * @returns {void}
 */
export function addKindFacts(component, part, node, index) {
  const { attributes = {} } = node;
  const container = index.nodes.get(node.parent)?.format;
  if (node.format === "ffs-file") {
    addFirmwareProperty(component, "guid", attributes.guid?.toUpperCase?.());
    addFirmwareProperty(component, "fileType", attributes.type);
  } else if (node.format === "uefi-volume") {
    addFirmwareProperty(
      component,
      "guid",
      attributes.volumeName?.toUpperCase?.(),
    );
  }
  if (container === "cbfs") {
    addFirmwareProperty(component, "fileType", attributes.type);
  }
  switch (part.kind) {
    case "module":
      addModuleFacts(component, node, index);
      break;
    case "microcode":
      addMicrocodeFacts(component, attributes);
      break;
    case "option-rom":
      addFirmwareProperty(component, "pci:vendorId", attributes.vendorId);
      addFirmwareProperty(component, "pci:deviceId", attributes.deviceId);
      addFirmwareProperty(
        component,
        "codeType",
        attributes.codeTypeName ?? attributes.codeType,
      );
      break;
    case "filesystem":
      addFirmwareProperty(
        component,
        "fileCount",
        (index.children.get(node.id) || []).filter(
          (entry) =>
            entry.kind === "entry" && entry.attributes?.type === "file",
        ).length,
      );
      break;
    default:
      if (node.format === "fmp-payload") {
        addCapsuleFacts(component, node);
      }
  }
}
