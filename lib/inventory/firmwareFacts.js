/**
 * Facts about a whole firmware image that follow from the components in it.
 */

import { flattenComponents } from "./componentTree.js";
import { addFirmwareProperty, firmwarePropertyValue } from "./firmwareModel.js";
import { getPropertyValue } from "./inventoryStats.js";

/**
 * Modules that make up the network stack of EDK II (NetworkPkg). Rule FWS-001
 * in data/rules/firmware-security.yaml reads the same names.
 */
export const NETWORK_STACK_MODULES = Object.freeze([
  "ArpDxe",
  "Dhcp4Dxe",
  "Dhcp6Dxe",
  "DnsDxe",
  "DpcDxe",
  "HttpBootDxe",
  "HttpDxe",
  "HttpUtilitiesDxe",
  "IScsiDxe",
  "Ip4Dxe",
  "Ip6Dxe",
  "MnpDxe",
  "Mtftp4Dxe",
  "Mtftp6Dxe",
  "SnpDxe",
  "TcpDxe",
  "TlsAuthConfigDxe",
  "TlsDxe",
  "Udp4Dxe",
  "Udp6Dxe",
  "UefiPxeBcDxe",
  "VlanConfigDxe",
  "WifiConnectionManagerDxe",
]);

const NETWORK_NAMES = new Set(
  NETWORK_STACK_MODULES.map((name) => name.toLowerCase()),
);

// iPXE takes the place of the EDK II stack in some images. It can be a data
// file of a volume or of CBFS, as in `ipxe` or `genroms/pxe.rom`.
const IPXE_NAME = /(?:^|\/)i?pxe(?:\.[a-z]+)?$/i;

const CODE_KINDS = new Set(["module", "data", "bootloader", "option-rom"]);

// A part with one of these words in its name can be a vendor's copy of a
// network driver, so it is not evidence that the stack is absent.
const NETWORK_WORDS =
  /dhcp|dns|ftp|http|icmp|ip4|ip6|ipv4|ipv6|iscsi|net|pxe|tcp|tls|udp|vlan|wifi|wlan/i;

// Commands of the UEFI Shell that use the stack and hold no part of it.
const NETWORK_CLIENTS = /^(?:http|tftp)DynamicCommand$/i;

// Upstream packages whose modules only use the stack or drive a network card.
// MdeModulePkg is not here, because it held the stack until 2018.
const OTHER_PACKAGES = new Set(["ArmVirtPkg", "OvmfPkg", "ShellPkg"]);

const GUID = /^\{?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?$/i;

// These diagnostics say that the image contradicts itself, or that an entry of a
// filesystem was left out for safety. The part itself was read. Rule FWS-007 in
// data/rules/firmware-security.yaml has the same list.
const READ_DIAGNOSTICS = new Set([
  "digest-mismatch",
  "duplicate-entry",
  "identity-conflict",
  "special-file",
  "unsafe-link",
  "unsafe-path",
]);

/**
 * Whether a diagnostic says that a part of the image was not read.
 *
 * @param {string} diagnostic Value of `cdx:firmware:diagnostic`
 * @returns {boolean} false for a contradiction in data that was read
 */
export function isUnreadDiagnostic(diagnostic) {
  return !READ_DIAGNOSTICS.has(String(diagnostic).split(":", 1)[0].trim());
}

/**
 * The diagnostics of a component.
 *
 * @param {Object} component CycloneDX component
 * @returns {string[]} Every value of `cdx:firmware:diagnostic`
 */
export function firmwareDiagnostics(component) {
  return (Array.isArray(component?.properties) ? component.properties : [])
    .filter((property) => property?.name === "cdx:firmware:diagnostic")
    .map((property) => String(property.value ?? ""));
}

const nameOf = (component) => String(component.name ?? "").trim();

const isNetworkModule = (part) =>
  NETWORK_NAMES.has(nameOf(part).toLowerCase()) ||
  IPXE_NAME.test(nameOf(part)) ||
  getPropertyValue(part, "cdx:firmware:edk2:package") === "NetworkPkg";

// A volume can hold an executable in a file whose type says that it is data.
const isExecutablePart = (part) =>
  getPropertyValue(part, "cdx:firmware:kind") === "module" ||
  [part.evidence?.identity]
    .flat()
    .some((identity) =>
      [identity?.methods]
        .flat()
        .some((method) => String(method?.value ?? "").startsWith("pe-header:")),
    );

/**
 * Record on an image whether it holds the UEFI network stack, as
 * `cdx:firmware:networkStack` with the value `present` or `absent`. An
 * `absent` can support a VEX statement `not_affected` with the justification
 * `vulnerable_code_not_present` for an advisory on those modules. It is
 * therefore only recorded when the image has UEFI modules, every part of it
 * was read, every executable is identified, and no part has a name that points to
 * networking. In all other cases no property is set, which means
 * that the question is open.
 *
 * @param {Object} image Component of the image, changed in place
 * @param {Object[]} components Components of the image, nested or flat
 * @returns {"present"|"absent"|undefined} The recorded value
 */
export function recordFirmwareNetworkStack(image, components) {
  const parts = flattenComponents(components);
  const code = parts.filter((part) =>
    CODE_KINDS.has(getPropertyValue(part, "cdx:firmware:kind")),
  );
  if (
    !code.some(
      (part) => getPropertyValue(part, "cdx:firmware:kind") === "module",
    )
  ) {
    return undefined;
  }
  let state;
  if (code.some(isNetworkModule)) {
    state = "present";
  } else if (
    firmwarePropertyValue(image, "complete") !== "false" &&
    ![image, ...parts].some((part) =>
      firmwareDiagnostics(part).some(isUnreadDiagnostic),
    ) &&
    !code.some(
      (part) =>
        NETWORK_WORDS.test(nameOf(part)) &&
        !NETWORK_CLIENTS.test(nameOf(part)) &&
        !OTHER_PACKAGES.has(
          getPropertyValue(part, "cdx:firmware:edk2:package"),
        ),
    ) &&
    code.every(
      (part) =>
        !isExecutablePart(part) ||
        (part.evidence?.identity && nameOf(part) && !GUID.test(nameOf(part))),
    )
  ) {
    state = "absent";
  }
  if (state) {
    addFirmwareProperty(image, "networkStack", state);
  }
  return state;
}
