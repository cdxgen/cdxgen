/**
 * The cdx:crypto: certificate facts a BOM written by another tool states
 * only in CycloneDX fields (cdxgen/cdxgen#5058). The certificate rules and
 * the post-quantum views read `cdx:crypto:certRole`,
 * `cdx:crypto:publicKeyAlgorithmOid`, `cdx:crypto:signatureAlgorithmOid` and
 * `cdx:crypto:signatureAlgorithm`, which cdxgen writes itself. A CBOM
 * that carries the same facts as
 * `certificateProperties.relatedCryptographicAssets` (and the deprecated
 * `signatureAlgorithmRef`/`subjectPublicKeyRef` in 1.6 documents) plus the
 * `basicConstraints` extension says nothing to those readers until the
 * facts are derived. This module derives them from the CycloneDX fields;
 * a property the component already carries always wins. The one
 * exception is spelling: a stated OID property whose value is a padded
 * dotted OID is rewritten in normalized form, because the audit rules
 * read the property directly and the algorithm tables list the
 * normalized spelling.
 */

import { signatureAlgorithmName } from "./cryptoIdentity.js";

const OID_PATTERN = /^[0-9]+(\.[0-9]+)+$/;
const OID_IN_REF_PATTERN = /@([0-9]+(?:\.[0-9]+)+)(?:-[^/@]*)?$/;

const PROPERTY_BY_FACT = {
  certRole: "cdx:crypto:certRole",
  publicKeyAlgorithmOid: "cdx:crypto:publicKeyAlgorithmOid",
  signatureAlgorithmOid: "cdx:crypto:signatureAlgorithmOid",
  signatureAlgorithm: "cdx:crypto:signatureAlgorithm",
};

function isNonBlankValue(value) {
  return value !== undefined && value !== null && String(value).trim() !== "";
}

// The first non-blank entry of a repeated property wins, so a blank
// placeholder written by one producer does not hide a later stated value.
function propertyValue(component, name) {
  const properties = Array.isArray(component?.properties)
    ? component.properties
    : [];
  const property = properties.find(
    (entry) => entry?.name === name && isNonBlankValue(entry.value),
  );
  return property?.value;
}

// A dotted-numeric OID with padding, such as 02.16.840..., normalizes to
// the OID the tables list by removing leading zeros from each arc while
// keeping a single zero. Values that are not dotted numbers stay as they
// are stated, because the stated value is trusted as written.
function normalizeOidValue(value) {
  if (typeof value !== "string") {
    return value;
  }
  const trimmed = value.trim();
  if (!OID_PATTERN.test(trimmed)) {
    return value;
  }
  return trimmed
    .split(".")
    .map((arc) => arc.replace(/^0+/, "") || "0")
    .join(".");
}

const OID_PROPERTY_NAMES = new Set([
  PROPERTY_BY_FACT.publicKeyAlgorithmOid,
  PROPERTY_BY_FACT.signatureAlgorithmOid,
]);

function hasPropertyValue(component, name) {
  const value = propertyValue(component, name);
  return value !== undefined && value !== null && String(value).trim() !== "";
}

function flattenComponents(components, into = []) {
  for (const component of Array.isArray(components) ? components : []) {
    if (component && typeof component === "object") {
      into.push(component);
      flattenComponents(component.components, into);
    }
  }
  return into;
}

function dottedOid(value) {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  return OID_PATTERN.test(trimmed) ? normalizeOidValue(trimmed) : undefined;
}

// The OID a reference names: the oid of the component it resolves to, or
// the OID in a `crypto/algorithm/<name>@<oid>` ref whose component the BOM
// does not carry. When the target component carries no OID of its own, one
// further hop follows its algorithmRef to that component's OID. The hop
// happens only when the target OID is absent, so a public key that states
// its own key OID keeps it (an EC public key OID is 1.2.840.10045.2.1, not
// the 1.2.840.10045.4.3.3 signature OID its algorithmRef names). The
// fallback yields the algorithm family OID: for a classical ECDSA key that
// OID is classical, and for an ML-DSA key whose algorithmRef names the
// ML-DSA signature algorithm it is post-quantum, which is the
// classification the certificate rules need from the public key OID. No
// OID is invented from a name, and the hop is taken once only.
//
// The signature side is narrower: a signature OID may only be supplied by
// an algorithm component. A target that states a different asset type --
// related crypto material, a key -- supplies no signature OID at all, not
// directly and not through its algorithmRef hop, because that hop borrows
// the key's algorithm and could dress a classical signature in a
// post-quantum OID borrowed from an unrelated key. A target with no
// stated asset type keeps the reading above, as minimal foreign documents
// omit it. The public-key side keeps the hop: it is the key's own
// algorithm the hop names there.
function oidFromRef(ref, byRef, { forSignature = false } = {}) {
  if (typeof ref !== "string" || !ref) {
    return undefined;
  }
  const target = byRef?.get(ref);
  if (forSignature && target) {
    const assetType = normalizedAssetType(target.cryptoProperties?.assetType);
    if (assetType && assetType !== "algorithm") {
      return undefined;
    }
  }
  const oid = dottedOid(target?.cryptoProperties?.oid);
  if (oid) {
    return oid;
  }
  const algorithmRef =
    target?.cryptoProperties?.relatedCryptoMaterialProperties?.algorithmRef;
  if (
    typeof algorithmRef === "string" &&
    algorithmRef &&
    algorithmRef !== ref
  ) {
    const algorithmOid = dottedOid(
      byRef?.get(algorithmRef)?.cryptoProperties?.oid,
    );
    if (algorithmOid) {
      return algorithmOid;
    }
    const algorithmRefOid = OID_IN_REF_PATTERN.exec(algorithmRef)?.[1];
    if (algorithmRefOid) {
      return normalizeOidValue(algorithmRefOid);
    }
  }
  const refOid = OID_IN_REF_PATTERN.exec(ref)?.[1];
  return refOid ? normalizeOidValue(refOid) : undefined;
}

function normalizedAssetType(value) {
  return typeof value === "string"
    ? value.toLowerCase().replace(/[-_]/g, "")
    : "";
}

function relatedAssetRef(certificateProperties, wantedType) {
  const related = certificateProperties?.relatedCryptographicAssets;
  if (!Array.isArray(related)) {
    return undefined;
  }
  const entry = related.find(
    (asset) =>
      normalizedAssetType(asset?.type) === wantedType &&
      typeof asset?.ref === "string" &&
      asset.ref,
  );
  return entry?.ref;
}

function trimmed(value) {
  return typeof value === "string" ? value.trim() : "";
}

// Split a distinguished name on commas that are not escaped, so a value
// such as `CN=Smith\, John` stays in one relative distinguished name.
function splitDnRdns(value) {
  const rdns = [];
  let current = "";
  for (let index = 0; index < value.length; index++) {
    const char = value[index];
    if (char === "\\" && index + 1 < value.length) {
      current += char + value[index + 1];
      index++;
    } else if (char === ",") {
      rdns.push(current);
      current = "";
    } else {
      current += char;
    }
  }
  rdns.push(current);
  return rdns;
}

// Normalize a DN for the self-issued comparison: trim, case-fold, remove
// the spaces around `=` and around the comma separators, and sort the
// relative distinguished names. Sorting is a deliberate subset of DN
// equality: two spellings of one name whose RDNs are written in a
// different order compare equal here, which is enough to recognize a
// self-issued certificate whose subject and issuer spellings differ only
// in case, spacing or RDN order.
function normalizedDn(value) {
  const dn = trimmed(value);
  if (!dn) {
    return "";
  }
  return splitDnRdns(dn)
    .map((rdn) =>
      rdn
        .trim()
        .replace(/\s*=\s*/g, "=")
        .toLowerCase(),
    )
    .filter(Boolean)
    .sort()
    .join(",");
}

function isSelfIssued(certificateProperties) {
  const subject = normalizedDn(certificateProperties?.subjectName);
  const issuer = normalizedDn(certificateProperties?.issuerName);
  return Boolean(subject && issuer && subject === issuer);
}

function isBasicConstraintsExtension(extension) {
  return [extension?.commonExtensionName, extension?.customExtensionName].some(
    (name) => {
      if (typeof name !== "string") {
        return false;
      }
      const normalized = name.trim().toLowerCase();
      // The OID of the basicConstraints extension (RFC 5280 section
      // 4.2.1.9) names the same extension a custom spelling does.
      return normalized === "basicconstraints" || normalized === "2.5.29.19";
    },
  );
}

// The role the basicConstraints extension states, mirroring the role the
// certificate producers assign (lib/inventory/certificates.js): a CA
// certificate whose issuer is itself is a root, a CA certificate issued by
// another is an intermediate, and a CA:FALSE certificate is a leaf.
function derivedCertRole(certificate, certificateProperties) {
  const extensions = certificateProperties?.certificateExtensions;
  const basicConstraints = Array.isArray(extensions)
    ? extensions.find(isBasicConstraintsExtension)
    : undefined;
  if (basicConstraints) {
    const value =
      basicConstraints.commonExtensionValue ||
      basicConstraints.customExtensionValue ||
      "";
    const tokens = String(value)
      .split(/[,;]/)
      .map((token) => token.trim().toUpperCase());
    const selfIssued = isSelfIssued(certificateProperties);
    if (tokens.some((token) => /^CA\s*:\s*TRUE$/.test(token))) {
      return selfIssued ? "root" : "intermediate";
    }
    if (tokens.some((token) => /^CA\s*:\s*FALSE$/.test(token))) {
      return "leaf";
    }
    // The extension was present but stated no CA token the reader can
    // parse, so the isCA fallback below decides the role.
  }
  // Documents below 1.7 carry no certificateExtensions (the field is
  // 1.7-only and the compatibility pass drops it), so the isCA property
  // cdxgen writes beside certRole is the only CA statement left there. The
  // same fallback covers an extension whose value stated no CA token.
  const isCA = propertyValue(certificate, "cdx:crypto:isCA");
  const isCANormalized =
    typeof isCA === "string" ? isCA.trim().toLowerCase() : isCA;
  if (isCA === true || isCANormalized === "true") {
    return isSelfIssued(certificateProperties) ? "root" : "intermediate";
  }
  if (isCA === false || isCANormalized === "false") {
    return "leaf";
  }
  return undefined;
}

// The name of the algorithm asset a certificate names as its signature
// algorithm, the way the OID the same reference resolves to is read. The
// reference must resolve to an algorithm asset, or to nothing, for the same
// reason the signature OID refuses other asset types.
function referencedSignatureAlgorithmName(certificateProperties, byRef) {
  const ref =
    relatedAssetRef(certificateProperties, "algorithm") ||
    certificateProperties.signatureAlgorithmRef;
  if (typeof ref !== "string" || !ref) {
    return undefined;
  }
  const target = byRef?.get(ref);
  const assetName = trimmed(target?.name);
  if (!assetName) {
    return undefined;
  }
  const assetType = normalizedAssetType(target?.cryptoProperties?.assetType);
  if (assetType && assetType !== "algorithm") {
    return undefined;
  }
  return assetName;
}

/**
 * The certRole, publicKeyAlgorithmOid, signatureAlgorithmOid and
 * signatureAlgorithm a certificate component states in CycloneDX fields,
 * each undefined when the document does not say. The signature OID comes
 * from the `algorithm` related asset (falling back to the deprecated
 * `signatureAlgorithmRef`); the public key OID from the `publicKey`
 * related asset (falling back to `subjectPublicKeyRef`); the role from
 * the `basicConstraints` extension and the issuer and subject names. The
 * signature name is the algorithm asset's own name, falling back to the
 * algorithm tables for the OID, which names a scheme the tables do not
 * know by its dotted OID.
 *
 * @param {Object} certificate A certificate component
 * @param {Map} [byRef] bom-ref to component map used to resolve references
 * @returns {{certRole: (string|undefined), publicKeyAlgorithmOid: (string|undefined), signatureAlgorithmOid: (string|undefined), signatureAlgorithm: (string|undefined)}}
 *   the derived facts
 */
export function derivedCertificateFacts(certificate, byRef) {
  const certificateProperties =
    certificate?.cryptoProperties?.certificateProperties;
  if (!certificate?.cryptoProperties || !certificateProperties) {
    return {
      certRole: undefined,
      publicKeyAlgorithmOid: undefined,
      signatureAlgorithmOid: undefined,
      signatureAlgorithm: undefined,
    };
  }
  const signatureAlgorithmRef =
    relatedAssetRef(certificateProperties, "algorithm") ||
    certificateProperties.signatureAlgorithmRef;
  const signatureOid = oidFromRef(signatureAlgorithmRef, byRef, {
    forSignature: true,
  });
  const publicKeyOid =
    oidFromRef(relatedAssetRef(certificateProperties, "publickey"), byRef) ||
    oidFromRef(certificateProperties.subjectPublicKeyRef, byRef);
  return {
    certRole: derivedCertRole(certificate, certificateProperties),
    publicKeyAlgorithmOid: publicKeyOid,
    signatureAlgorithmOid: signatureOid,
    signatureAlgorithm:
      referencedSignatureAlgorithmName(certificateProperties, byRef) ||
      signatureAlgorithmName({ oid: signatureOid }),
  };
}

/**
 * The value of a `cdx:crypto:` certificate property, derived from the
 * CycloneDX fields when the component does not carry the property itself.
 * A property already present always wins.
 *
 * @param {Object} certificate A certificate component
 * @param {string} name Property name, such as `cdx:crypto:certRole`
 * @param {Map} [byRef] bom-ref to component map used to resolve references
 * @returns {(string|undefined)} The property value, or undefined
 */
export function effectiveCertificateProperty(certificate, name, byRef) {
  if (hasPropertyValue(certificate, name)) {
    const value = propertyValue(certificate, name);
    // The first non-blank stated value wins. For the two OID properties a
    // dotted-numeric value is normalized so the algorithm tables match
    // it; a stated value that is not a dotted OID stays verbatim.
    return OID_PROPERTY_NAMES.has(name) ? normalizeOidValue(value) : value;
  }
  const facts = derivedCertificateFacts(certificate, byRef);
  for (const [fact, propertyName] of Object.entries(PROPERTY_BY_FACT)) {
    if (propertyName === name) {
      return facts[fact];
    }
  }
  return undefined;
}

/**
 * Write the derived certificate facts onto every certificate component
 * that does not already carry them, so the audit rules read the same
 * facts on a foreign CBOM as on one cdxgen wrote. Properties already
 * present keep their values, except that a padded stated OID is
 * rewritten in normalized form as described at the top of this module;
 * the same rewrite applies to the OID properties of algorithm assets,
 * which receive no derived certificate facts.
 *
 * @param {Object} bomJson The BOM model to complete (mutated in place)
 * @returns {number} Count of properties added
 */
export function applyDerivedCertificateProperties(bomJson) {
  const components = flattenComponents(bomJson?.components);
  if (!components.length) {
    return 0;
  }
  const byRef = new Map();
  for (const component of components) {
    const ref = component["bom-ref"];
    if (typeof ref === "string" && ref && !byRef.has(ref)) {
      byRef.set(ref, component);
    }
  }
  // A bom-ref claimed by more than one certificate asset cannot be
  // stamped safely: reference resolution keeps the first component per
  // ref, so anything derived through that ref may belong to the other
  // certificate sharing it. Those certificates are left unstamped below
  // rather than stamped with the first one's facts.
  const certificateRefCounts = new Map();
  for (const component of components) {
    if (component.cryptoProperties?.assetType !== "certificate") {
      continue;
    }
    const ref = component["bom-ref"];
    if (typeof ref === "string" && ref) {
      certificateRefCounts.set(ref, (certificateRefCounts.get(ref) || 0) + 1);
    }
  }
  let added = 0;
  for (const component of components) {
    const assetType = component.cryptoProperties?.assetType;
    if (assetType !== "certificate" && assetType !== "algorithm") {
      continue;
    }
    // Normalize a stated padded OID in place (on the audit copy) so the
    // rules that read the property directly see the listed spelling.
    // Only the first non-blank entry per OID property is effective, and
    // only that entry is rewritten. Algorithm assets get the same rewrite
    // for the same fields: their OID properties are read normalized at
    // derivation time, so leaving the stated spelling padded would let
    // raw-property readers see a different value. Derived certificate
    // facts are still stamped only on certificates, below.
    for (const propertyName of OID_PROPERTY_NAMES) {
      const entry = (component.properties || []).find(
        (property) =>
          property?.name === propertyName && isNonBlankValue(property.value),
      );
      if (entry && typeof entry.value === "string") {
        entry.value = normalizeOidValue(entry.value);
      }
    }
    if (assetType !== "certificate") {
      continue;
    }
    const ref = component["bom-ref"];
    if (
      typeof ref === "string" &&
      ref &&
      (certificateRefCounts.get(ref) || 0) > 1
    ) {
      continue;
    }
    const facts = derivedCertificateFacts(component, byRef);
    for (const [fact, propertyName] of Object.entries(PROPERTY_BY_FACT)) {
      const value = facts[fact];
      if (value && !hasPropertyValue(component, propertyName)) {
        component.properties = [
          ...(component.properties || []),
          { name: propertyName, value: String(value) },
        ];
        added += 1;
      }
    }
  }
  return added;
}
