/**
 * The cdx:crypto: certificate facts a BOM written by another tool states
 * only in CycloneDX fields (cdxgen/cdxgen#5058). The certificate rules and
 * the post-quantum views read `cdx:crypto:certRole`,
 * `cdx:crypto:publicKeyAlgorithmOid` and
 * `cdx:crypto:signatureAlgorithmOid`, which cdxgen writes itself. A CBOM
 * that carries the same facts as
 * `certificateProperties.relatedCryptographicAssets` (and the deprecated
 * `signatureAlgorithmRef`/`subjectPublicKeyRef` in 1.6 documents) plus the
 * `basicConstraints` extension says nothing to those readers until the
 * facts are derived. This module derives them from the CycloneDX fields;
 * a property the component already carries always wins and is never
 * overwritten.
 */

const OID_PATTERN = /^[0-9]+(\.[0-9]+)+$/;
const OID_IN_REF_PATTERN = /@([0-9]+(?:\.[0-9]+)+)(?:-[^/@]*)?$/;

const PROPERTY_BY_FACT = {
  certRole: "cdx:crypto:certRole",
  publicKeyAlgorithmOid: "cdx:crypto:publicKeyAlgorithmOid",
  signatureAlgorithmOid: "cdx:crypto:signatureAlgorithmOid",
};

function propertyValue(component, name) {
  return component?.properties?.find((property) => property?.name === name)
    ?.value;
}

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
  return OID_PATTERN.test(trimmed) ? trimmed : undefined;
}

// The OID a reference names: the oid of the component it resolves to, or
// the OID in a `crypto/algorithm/<name>@<oid>` ref whose component the BOM
// does not carry.
function oidFromRef(ref, byRef) {
  if (typeof ref !== "string" || !ref) {
    return undefined;
  }
  const target = byRef?.get(ref);
  const oid = dottedOid(target?.cryptoProperties?.oid);
  if (oid) {
    return oid;
  }
  return OID_IN_REF_PATTERN.exec(ref)?.[1];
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

// The role the basicConstraints extension states, mirroring the role the
// certificate producers assign (lib/inventory/certificates.js): a CA
// certificate whose issuer is itself is a root, a CA certificate issued by
// another is an intermediate, and a CA:FALSE certificate is a leaf.
function derivedCertRole(certificate, certificateProperties) {
  const extensions = certificateProperties?.certificateExtensions;
  const basicConstraints = Array.isArray(extensions)
    ? extensions.find((extension) => {
        const name =
          extension?.commonExtensionName || extension?.customExtensionName;
        return (
          typeof name === "string" &&
          name.trim().toLowerCase() === "basicconstraints"
        );
      })
    : undefined;
  if (basicConstraints) {
    const value =
      basicConstraints.commonExtensionValue ||
      basicConstraints.customExtensionValue ||
      "";
    const tokens = String(value)
      .split(",")
      .map((token) => token.trim().toUpperCase());
    const subject = trimmed(certificateProperties.subjectName);
    const issuer = trimmed(certificateProperties.issuerName);
    const selfIssued = Boolean(subject && issuer && subject === issuer);
    if (tokens.includes("CA:TRUE")) {
      return selfIssued ? "root" : "intermediate";
    }
    if (tokens.includes("CA:FALSE")) {
      return "leaf";
    }
    return undefined;
  }
  // Documents below 1.7 carry no certificateExtensions (the field is
  // 1.7-only and the compatibility pass drops it), so the isCA property
  // cdxgen writes beside certRole is the only CA statement left there.
  const isCA = propertyValue(certificate, "cdx:crypto:isCA");
  if (isCA === true || String(isCA).toLowerCase() === "true") {
    const subject = trimmed(certificateProperties?.subjectName);
    const issuer = trimmed(certificateProperties?.issuerName);
    return subject && issuer && subject === issuer ? "root" : "intermediate";
  }
  if (isCA === false || String(isCA).toLowerCase() === "false") {
    return "leaf";
  }
  return undefined;
}

/**
 * The certRole, publicKeyAlgorithmOid and signatureAlgorithmOid a
 * certificate component states in CycloneDX fields, each undefined when
 * the document does not say. The signature OID comes from the
 * `algorithm` related asset (falling back to the deprecated
 * `signatureAlgorithmRef`); the public key OID from the `publicKey`
 * related asset (falling back to `subjectPublicKeyRef`); the role from
 * the `basicConstraints` extension and the issuer and subject names.
 *
 * @param {Object} certificate A certificate component
 * @param {Map} [byRef] bom-ref to component map used to resolve references
 * @returns {{certRole: (string|undefined), publicKeyAlgorithmOid: (string|undefined), signatureAlgorithmOid: (string|undefined)}}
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
    };
  }
  const signatureOid =
    oidFromRef(relatedAssetRef(certificateProperties, "algorithm"), byRef) ||
    oidFromRef(certificateProperties.signatureAlgorithmRef, byRef);
  const publicKeyOid =
    oidFromRef(relatedAssetRef(certificateProperties, "publickey"), byRef) ||
    oidFromRef(certificateProperties.subjectPublicKeyRef, byRef);
  return {
    certRole: derivedCertRole(certificate, certificateProperties),
    publicKeyAlgorithmOid: publicKeyOid,
    signatureAlgorithmOid: signatureOid,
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
    return propertyValue(certificate, name);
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
 * present are kept as they are.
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
  let added = 0;
  for (const component of components) {
    if (component.cryptoProperties?.assetType !== "certificate") {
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
