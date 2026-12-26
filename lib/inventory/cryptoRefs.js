// The one reading of which bom-refs a cryptographic asset names. The merge
// (lib/inventory/cryptoMerge.js) rewrites these references, and the CBOM
// invariants (lib/validator/cbomInvariants.js) and the deep validation
// (lib/validator/bomValidator.js) check that they resolve, so a reference one
// of them knows about is never missed by the others.

// The fields inside cryptoProperties that name another component's bom-ref,
// by the object that holds them.
const REF_FIELDS_BY_PARENT = {
  relatedCryptoMaterialProperties: [
    "algorithmRef",
    "signatureAlgorithmRef",
    "subjectPublicKeyRef",
    "publicKeyRef",
    "privateKeyRef",
  ],
  certificateProperties: [
    "algorithmRef",
    "signatureAlgorithmRef",
    "subjectPublicKeyRef",
  ],
  keyExchangeProperties: ["algorithmRef"],
};
const RELATED_ASSET_HOLDERS = [
  "relatedCryptoMaterialProperties",
  "certificateProperties",
  "protocolProperties",
];

const listOf = (value) => (Array.isArray(value) ? value : []);

/**
 * Every bom-ref a component names in its cryptoProperties: the reference
 * fields, the `securedBy` algorithm of a key, the relatedCryptographicAssets
 * lists, and the cipher suites, IKEv2 transforms and cryptoRefArray of a
 * protocol. `holder[key]` is the place of the reference, so a caller can
 * rewrite it, and `path` names that place below the component.
 *
 * @param {object} component Component
 * @returns {{holder: object, key: string|number, path: string, ref: string}[]} references
 */
export function cryptoRefsOfComponent(component) {
  const references = [];
  const cryptoProperties = component?.cryptoProperties;
  if (!cryptoProperties || typeof cryptoProperties !== "object") {
    return references;
  }
  const add = (holder, key, base) => {
    if (typeof holder?.[key] === "string") {
      references.push({
        holder,
        key,
        path: `cryptoProperties.${base}${typeof key === "number" ? `[${key}]` : `.${key}`}`,
        ref: holder[key],
      });
    }
  };
  for (const [parentName, fields] of Object.entries(REF_FIELDS_BY_PARENT)) {
    for (const field of fields) {
      add(cryptoProperties[parentName], field, parentName);
    }
  }
  add(
    cryptoProperties.relatedCryptoMaterialProperties?.securedBy,
    "algorithmRef",
    "relatedCryptoMaterialProperties.securedBy",
  );
  for (const holderName of RELATED_ASSET_HOLDERS) {
    const assets = listOf(
      cryptoProperties[holderName]?.relatedCryptographicAssets,
    );
    for (const [index, asset] of assets.entries()) {
      add(asset, "ref", `${holderName}.relatedCryptographicAssets[${index}]`);
    }
  }
  const protocol = cryptoProperties.protocolProperties;
  for (const [suiteIndex, suite] of listOf(protocol?.cipherSuites).entries()) {
    const algorithms = listOf(suite?.algorithms);
    for (const index of algorithms.keys()) {
      add(
        algorithms,
        index,
        `protocolProperties.cipherSuites[${suiteIndex}].algorithms`,
      );
    }
  }
  // A transform is the bare reference in CycloneDX 1.6, and an object that
  // names it as `algorithm` from 1.7 on.
  for (const [kind, list] of Object.entries(
    protocol?.ikev2TransformTypes || {},
  )) {
    const base = `protocolProperties.ikev2TransformTypes.${kind}`;
    for (const [index, transform] of listOf(list).entries()) {
      if (typeof transform === "string") {
        add(list, index, base);
      } else {
        add(transform, "algorithm", `${base}[${index}]`);
      }
    }
  }
  const refArray = listOf(protocol?.cryptoRefArray);
  for (const index of refArray.keys()) {
    add(refArray, index, "protocolProperties.cryptoRefArray");
  }
  return references;
}
