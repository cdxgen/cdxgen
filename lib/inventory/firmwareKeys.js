// Describes the Secure Boot keys of a firmware image: the certificates in the
// signature databases of its UEFI variable stores, and how many hashes the
// databases hold.
//
// The report of romi has the facts of a certificate, not its bytes. They pass
// through the certificate model of certificates.js, so that a firmware key has
// the shape of any other certificate in a CBOM. Facts that need the bytes,
// such as the hash of the public key, are left out. So are the references to
// algorithm and key components, which a firmware BOM does not have; the
// `cdx:crypto:` properties state the algorithms instead.

import { boundUntrustedName } from "../core/untrustedText.js";
import {
  CertificateCollector,
  certRecordFromTrustInspector,
} from "./certificates.js";
import {
  addFirmwareProperty,
  firmwarePartRef,
  firmwareText,
} from "./firmwareModel.js";

// Certificates kept from one image. A store has a handful for each database.
const MAX_CERTIFICATES = 2000;
const MAX_SUBJECT_LENGTH = 2048;

const GLOBAL_GUID = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C";
const IMAGE_SECURITY_GUID = "D719B2CB-3D3A-4596-A3BC-DAD00E67656F";
// The vendor GUID of each variable (UEFI specification section 32.6.2). The
// defaults are all global variables. Another variable can have the same name.
const SIGNATURE_DATABASES = new Map([
  ["PK", GLOBAL_GUID],
  ["KEK", GLOBAL_GUID],
  ["db", IMAGE_SECURITY_GUID],
  ["dbx", IMAGE_SECURITY_GUID],
  ["PKDefault", GLOBAL_GUID],
  ["KEKDefault", GLOBAL_GUID],
  ["dbDefault", GLOBAL_GUID],
  ["dbxDefault", GLOBAL_GUID],
]);
// States of a variable that firmware reads. The second one marks a variable
// whose replacement was not completed.
const LIVE_STATES = ["added", "in-deleted-transition"];
// The signature types of a database that hold a hash: of an image, or of a
// certificate that is revoked.
const HASH_TYPE_PATTERN = /^(?:x509)?s(?:ha\d+|m3)$/i;

// romi writes the names that OpenSSL uses.
const SIGNATURE_OIDS = new Map([
  ["md5WithRSAEncryption", "1.2.840.113549.1.1.4"],
  ["sha1WithRSAEncryption", "1.2.840.113549.1.1.5"],
  ["rsassaPss", "1.2.840.113549.1.1.10"],
  ["sha256WithRSAEncryption", "1.2.840.113549.1.1.11"],
  ["sha384WithRSAEncryption", "1.2.840.113549.1.1.12"],
  ["sha512WithRSAEncryption", "1.2.840.113549.1.1.13"],
  ["ecdsa-with-SHA1", "1.2.840.10045.4.1"],
  ["ecdsa-with-SHA256", "1.2.840.10045.4.3.2"],
  ["ecdsa-with-SHA384", "1.2.840.10045.4.3.3"],
  ["ecdsa-with-SHA512", "1.2.840.10045.4.3.4"],
  ["dsa-with-SHA1", "1.2.840.10040.4.3"],
  ["Ed25519", "1.3.101.112"],
  ["Ed448", "1.3.101.113"],
  ["ML-DSA-44", "2.16.840.1.101.3.4.3.17"],
  ["ML-DSA-65", "2.16.840.1.101.3.4.3.18"],
  ["ML-DSA-87", "2.16.840.1.101.3.4.3.19"],
]);
const KEY_OIDS = new Map([
  ["RSA", "1.2.840.113549.1.1.1"],
  ["EC", "1.2.840.10045.2.1"],
  ["DSA", "1.2.840.10040.4.1"],
  ["Ed25519", "1.3.101.112"],
  ["Ed448", "1.3.101.113"],
  ["ML-DSA-44", "2.16.840.1.101.3.4.3.17"],
  ["ML-DSA-65", "2.16.840.1.101.3.4.3.18"],
  ["ML-DSA-87", "2.16.840.1.101.3.4.3.19"],
]);
const OID_PATTERN = /^\d+(?:\.\d+){2,30}$/;

const oidOf = (names, name) =>
  names.get(name) ?? (OID_PATTERN.test(name) ? name : undefined);

/**
 * Write a distinguished name as the other certificates of a BOM have it. romi
 * lists the parts in the order of the certificate, separated by a comma and a
 * space, and escapes `=` as well.
 *
 * @param {*} name Name from the report
 * @returns {string|undefined} The parts in reverse order, separated by commas
 */
function distinguishedName(name) {
  const text = firmwareText(name, MAX_SUBJECT_LENGTH);
  const parts = [];
  let part = "";
  for (let index = 0; index < text.length; index++) {
    if (text[index] === "\\" && index + 1 < text.length) {
      index += 1;
      part += text[index] === "=" ? "=" : `\\${text[index]}`;
    } else if (text[index] === ",") {
      parts.push(part.trim());
      part = "";
    } else {
      part += text[index];
    }
  }
  parts.push(part.trim());
  return parts.filter(Boolean).reverse().join(",") || undefined;
}

function certificateRole(isCa, selfIssued) {
  if (!isCa) {
    return "leaf";
  }
  return selfIssued ? "root" : "intermediate";
}

/**
 * Build the component of one certificate.
 *
 * @param {Object} node The `x509` node of the report
 * @returns {Object|undefined} Component, undefined without a fingerprint
 */
function certificateComponent(node) {
  const facts = node.attributes ?? {};
  const subject = distinguishedName(facts.subject);
  const issuer = distinguishedName(facts.issuer);
  const selfIssued = Boolean(subject) && facts.subject === facts.issuer;
  const isCA = typeof facts.isCa === "boolean" ? facts.isCa : undefined;
  const record = certRecordFromTrustInspector({
    kind: "certificate",
    certSha256: facts.sha256Fingerprint,
    subject,
    issuer,
    serialHex: facts.serialNumber,
    createdAt: facts.notBefore,
    expiresAt: facts.notAfter,
    isCA,
    pathLen: Number.isInteger(facts.pathLength) ? facts.pathLength : undefined,
    role: isCA === undefined ? undefined : certificateRole(isCA, selfIssued),
    // The names say so. romi does not verify signatures.
    selfSigned: selfIssued,
    selfSignedUnverified: selfIssued,
    algorithm: KEY_OIDS.has(facts.publicKeyAlgorithm)
      ? facts.publicKeyAlgorithm
      : undefined,
    keyAlgorithmOid: oidOf(KEY_OIDS, facts.publicKeyAlgorithm),
    keyStrength: Number.isInteger(facts.publicKeySize)
      ? facts.publicKeySize
      : undefined,
    signatureAlgorithmOid: oidOf(SIGNATURE_OIDS, facts.signatureAlgorithm),
  });
  if (!record) {
    return undefined;
  }
  record.name = boundUntrustedName(record.name) || undefined;
  const collector = new CertificateCollector();
  collector.addRecord(record);
  const component = collector
    .build()
    .components.find(
      ({ cryptoProperties }) => cryptoProperties.assetType === "certificate",
    );
  delete component.cryptoProperties.certificateProperties
    .relatedCryptographicAssets;
  return component;
}

/** The variable of each database that firmware reads from a store. */
function liveDatabases(variables) {
  const live = new Map();
  for (const variable of variables) {
    const { vendorGuid, state, signatureCount } = variable.attributes ?? {};
    const rank = LIVE_STATES.indexOf(state);
    if (
      rank === -1 ||
      signatureCount === undefined ||
      SIGNATURE_DATABASES.get(variable.name) !==
        String(vendorGuid).toUpperCase()
    ) {
      continue;
    }
    const known = live.get(variable.name);
    if (!known || rank <= LIVE_STATES.indexOf(known.attributes.state)) {
      live.set(variable.name, variable);
    }
  }
  return live;
}

function countEntries(variable, matches) {
  const types = Array.isArray(variable.attributes.signatureTypes)
    ? variable.attributes.signatureTypes
    : [];
  return types
    .filter(({ type }) => matches(String(type)))
    .reduce((sum, { count }) => sum + (Number.isInteger(count) ? count : 0), 0);
}

/**
 * Describe the Secure Boot keys of a firmware image.
 *
 * Deleted variables are left out, since firmware does not read them. Hashes
 * are counted and never listed. A certificate that is in several variables is
 * one component in each of them.
 *
 * @param {Object} report romi/1 report
 * @param {Object} options Options
 * @param {string} options.imageSha256 SHA-256 of the image in hexadecimal
 * @param {Map<string, Object>} options.byPath Component of each node of the
 *   report; the variable stores are changed in place
 * @returns {{certificateCount: number, dependencies: Object[]}} Number of
 *   certificate components. Containment is no dependency, so the list is empty
 */
export function importFirmwareKeys(report, { imageSha256, byPath }) {
  const children = new Map();
  for (const node of report?.nodes ?? []) {
    if (node.format === "uefi-variable" || node.format === "x509") {
      const siblings = children.get(node.parent) ?? [];
      siblings.push(node);
      children.set(node.parent, siblings);
    }
  }
  let certificateCount = 0;
  for (const node of report?.nodes ?? []) {
    const store = byPath.get(node.id);
    if (node.format !== "uefi-variables" || !store) {
      continue;
    }
    for (const [name, variable] of liveDatabases(children.get(node.id) ?? [])) {
      const prefix = `secureboot:${name}`;
      addFirmwareProperty(
        store,
        `${prefix}:certificateCount`,
        countEntries(variable, (type) => type === "x509"),
      );
      addFirmwareProperty(
        store,
        `${prefix}:hashCount`,
        countEntries(variable, (type) => HASH_TYPE_PATTERN.test(type)),
      );
      addFirmwareProperty(
        store,
        `${prefix}:sha256`,
        variable.attributes.dataSha256,
      );
      for (const child of children.get(variable.id) ?? []) {
        if (child.format !== "x509") {
          continue;
        }
        if (certificateCount >= MAX_CERTIFICATES) {
          addFirmwareProperty(
            store,
            "diagnostic",
            `item-limit: only ${MAX_CERTIFICATES} certificates are listed`,
          );
          break;
        }
        const certificate = certificateComponent(child);
        if (!certificate) {
          continue;
        }
        certificate["bom-ref"] = firmwarePartRef(imageSha256, child.id);
        certificate.evidence = {
          occurrences: [
            {
              location: child.id,
              ...(Number.isInteger(child.offset) && { offset: child.offset }),
            },
          ],
        };
        for (const [property, value] of [
          ["kind", "certificate"],
          ["format", child.format],
          ["path", child.id],
          ["container", store["bom-ref"]],
          ["offset", child.offset],
          ["size", child.size],
          ["variable", name],
        ]) {
          addFirmwareProperty(certificate, property, value);
        }
        store.components ??= [];
        store.components.push(certificate);
        certificateCount += 1;
      }
    }
  }
  return { certificateCount, dependencies: [] };
}
