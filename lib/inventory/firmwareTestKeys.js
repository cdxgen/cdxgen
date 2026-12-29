/**
 * Recognition of Secure Boot certificates that must not be in a product: test
 * keys that were handed out as examples, and keys whose private half is
 * public. The names and fingerprints are in data/firmware-test-keys.json,
 * each with its source.
 */

import { readDataJson } from "../core/dataFiles.js";
import { FIRMWARE_PROPERTY_PREFIX } from "./firmwareModel.js";
import { getPropertyValue } from "./inventoryStats.js";

/**
 * Property that an audit adds to its own copy of a certificate component, so
 * that a rule can read the result. It is never written to a BOM.
 */
export const TEST_KEY_PROPERTY = "internal:firmwareTestKey";

let testKeys;

function loadTestKeys() {
  testKeys ??= readDataJson("firmware-test-keys.json", [
    "markers",
    "certificates",
  ]);
  return testKeys;
}

const compactHex = (value) =>
  String(value ?? "")
    .replace(/[^0-9a-f]/gi, "")
    .toLowerCase();

const upperWords = (value) =>
  String(value ?? "")
    .toUpperCase()
    .replace(/\s+/g, " ");

function sha256Fingerprints(component) {
  const stated = component.cryptoProperties?.certificateProperties?.fingerprint;
  return [
    stated?.alg === "SHA-256" ? stated.content : undefined,
    getPropertyValue(component, "cdx:crypto:fingerprint"),
    ...(Array.isArray(component.hashes) ? component.hashes : [])
      .filter((hash) => hash?.alg === "SHA-256")
      .map((hash) => hash.content),
  ]
    .map(compactHex)
    .filter((value) => value.length === 64);
}

/**
 * Say why a certificate is a known test key.
 *
 * @param {Object} component Certificate component
 * @returns {string|undefined} The reason, or undefined for any other certificate
 */
export function firmwareTestKeyReason(component) {
  if (!component) {
    return undefined;
  }
  const { certificates, markers } = loadTestKeys();
  for (const fingerprint of sha256Fingerprints(component)) {
    if (Object.hasOwn(certificates, fingerprint)) {
      return certificates[fingerprint].reason;
    }
  }
  const certificate = component.cryptoProperties?.certificateProperties;
  const names = [
    certificate?.subjectName,
    certificate?.issuerName,
    component.name,
  ].map(upperWords);
  const marker = Object.keys(markers).find((text) =>
    names.some((name) => name.includes(text.toUpperCase())),
  );
  return marker ? markers[marker].reason : undefined;
}

/**
 * Give an audit the reason why a Secure Boot certificate is a test key.
 *
 * @param {Object} component Any component
 * @returns {Object} A copy with the reason, or the same component when it is
 *   not a certificate of a Secure Boot variable or not a known test key
 */
export function withFirmwareTestKey(component) {
  if (!getPropertyValue(component, `${FIRMWARE_PROPERTY_PREFIX}variable`)) {
    return component;
  }
  const reason = firmwareTestKeyReason(component);
  return reason
    ? {
        ...component,
        properties: [
          ...component.properties.filter(
            (property) => property?.name !== TEST_KEY_PROPERTY,
          ),
          { name: TEST_KEY_PROPERTY, value: reason },
        ],
      }
    : component;
}
