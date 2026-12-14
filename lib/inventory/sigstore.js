/**
 * Sigstore bundle signature inventory (#4965). A `*.sigstore.json`
 * bundle (the format cosign, npm and PyPI attestations, and GitHub
 * artifacts use) becomes the signing certificate with its public key and
 * its issuer's signature algorithm (built by the shared certificate
 * collector), plus the artifact signature algorithm, which the leaf key and
 * the bundle's message digest decide. The artifact signature is linked by
 * `cdx:crypto:signs` to the bundle's subject digest, or to the bundle file
 * when the bundle names none, and the certificate carries the
 * transparency-log facts. Bundles without a parseable certificate
 * (including bare DSSE envelopes and public-key bundles) yield nothing
 * here; no algorithm is guessed.
 *
 * Extraction is deliberately lenient about bundle versions (v0.1 to v0.3
 * spell the certificate and message signature in different places) and
 * strict about what it emits: malformed base64 or an unparseable
 * certificate yields nothing for that bundle rather than a guessed fact.
 * Signature bytes, payloads and key material values are never copied.
 */

import { CertificateCollector, certRecordFromDer } from "./certificates.js";
import { applyAlgorithmProperties } from "./cryptoAlgorithmFamily.js";
import { canonicalAlgorithm } from "./cryptoIdentity.js";
import { appendUniqueProperty } from "./depsUtils.js";
import { createOccurrenceEvidence } from "./evidenceUtils.js";

function decodeBase64(value) {
  if (typeof value !== "string" || !value) {
    return undefined;
  }
  try {
    const buffer = Buffer.from(value, "base64");
    return buffer.length ? buffer : undefined;
  } catch {
    return undefined;
  }
}

function bundleCertificateDer(bundle) {
  const candidates = [
    bundle?.verificationMaterial?.certificate?.rawBytes,
    bundle?.verificationMaterial?.certificateChain?.certificates?.[0]?.rawBytes,
    bundle?.verificationMaterial?.certificateChain?.certificate?.rawBytes,
    // v0.1 and v0.2 bundles (npm provenance among them) carry the chain
    // leaf first.
    bundle?.verificationMaterial?.x509CertificateChain?.certificates?.[0]
      ?.rawBytes,
    bundle?.certificate?.rawBytes,
  ];
  for (const candidate of candidates) {
    const der = decodeBase64(candidate);
    if (der) {
      return der;
    }
  }
  return undefined;
}

function bundleSubjectDigest(bundle) {
  // The bundle's own subject reference: its message digest when stated,
  // else its transparency-log index. In-toto subjects live inside the DSSE
  // payload, which is not decoded here; the caller records the bundle file
  // itself when neither is stated.
  const digest =
    bundle?.messageSignature?.messageDigest?.digest ||
    bundle?.verificationMaterial?.tlogEntries?.[0]?.logIndex;
  return digest !== undefined ? String(digest) : undefined;
}

function tlogFacts(bundle) {
  const entries = bundle?.verificationMaterial?.tlogEntries || [];
  const facts = [];
  for (const entry of entries.slice(0, 4)) {
    if (entry?.logIndex !== undefined) {
      facts.push(`logIndex=${entry.logIndex}`);
    }
    if (entry?.integratedTime) {
      // int64 seconds arrive as a number or a numeric string in protobuf
      // JSON, and newer bundles carry an RFC 3339 timestamp instead. All
      // three are kept as written or normalized; never throw (review H8).
      const numeric = Number(entry.integratedTime);
      if (Number.isFinite(numeric) && numeric > 0) {
        const date = new Date(numeric * 1000);
        if (!Number.isNaN(date.getTime())) {
          facts.push(`integratedTime=${date.toISOString()}`);
        }
      } else if (
        typeof entry.integratedTime === "string" &&
        !Number.isNaN(Date.parse(entry.integratedTime))
      ) {
        facts.push(`integratedTime=${entry.integratedTime}`);
      }
    }
  }
  return facts;
}

// The Sigstore algorithm registry binds each ECDSA curve to one digest
// (ecdsa-sha2-256-nistp256, ecdsa-sha2-384-nistp384,
// ecdsa-sha2-512-nistp521); a bundle that names no message digest (a DSSE
// bundle) signs with that digest.
const EC_CURVE_DIGEST = {
  "1.2.840.10045.3.1.7": "SHA2_256",
  "1.3.132.0.34": "SHA2_384",
  "1.3.132.0.35": "SHA2_512",
};

const ECDSA_SIGNATURE_OID_BY_DIGEST = {
  SHA2_256: "1.2.840.10045.4.3.2",
  SHA2_384: "1.2.840.10045.4.3.3",
  SHA2_512: "1.2.840.10045.4.3.4",
};

const EC_PUBLIC_KEY_OID = "1.2.840.10045.2.1";
const ED25519_OID = "1.3.101.112";

/**
 * The signature algorithm OID the bundle's artifact signature uses: the
 * leaf certificate's key decides the scheme and the bundle's message digest
 * (or the digest the registry binds to the curve) decides the hash. The
 * certificate's own signatureAlgorithmOid is the issuing CA's algorithm and
 * says nothing about the artifact signature. RSA keys are left out: the
 * bundle does not say whether PKCS#1 v1.5 or PSS padding was used.
 *
 * @param {Object} record Certificate record of the signing certificate
 * @param {Object} bundle Parsed bundle
 * @returns {string|undefined} Signature algorithm OID
 */
function artifactSignatureOid(record, bundle) {
  if (record.keyAlgorithmOid === ED25519_OID) {
    return ED25519_OID;
  }
  if (record.keyAlgorithmOid !== EC_PUBLIC_KEY_OID) {
    return undefined;
  }
  const stated = bundle?.messageSignature?.messageDigest?.algorithm;
  const digest =
    typeof stated === "string" && ECDSA_SIGNATURE_OID_BY_DIGEST[stated]
      ? stated
      : EC_CURVE_DIGEST[record.keyCurveOid];
  return digest ? ECDSA_SIGNATURE_OID_BY_DIGEST[digest] : undefined;
}

/**
 * Reads one Sigstore bundle JSON text into signature inventory components.
 *
 * @param {string} text Bundle file content
 * @param {string} location Bundle file path as the BOM reports it
 * @returns {Object[]} Certificate, public key and algorithm components
 */
export function sigstoreBundleComponents(text, location) {
  let bundle;
  try {
    bundle = JSON.parse(String(text || ""));
  } catch {
    return [];
  }
  if (!bundle || typeof bundle !== "object") {
    return [];
  }
  const der = bundleCertificateDer(bundle);
  if (!der) {
    return [];
  }
  const record = certRecordFromDer(der, {
    location,
    sourceType: "sigstore-bundle",
  });
  if (record.readable === false || !record.certSha256) {
    return [];
  }
  // The shared collector builds the certificate, its public key and the
  // issuing CA's signature algorithm in the shape every other certificate
  // reader produces, so the certificate passes the BOM validity filter and
  // merges with the same certificate read elsewhere.
  const collector = new CertificateCollector();
  collector.addRecord(record);
  const { components } = collector.build();
  const certificate = components.find(
    (component) => component.cryptoProperties?.assetType === "certificate",
  );
  if (!certificate) {
    return [];
  }
  // The reader in configSource and the bundle file in sourceLocation, the
  // same split every configuration reader uses.
  const configSource = "sigstore-bundle";
  appendUniqueProperty(
    certificate.properties,
    "cdx:crypto:tls:configSource",
    configSource,
  );
  appendUniqueProperty(
    certificate.properties,
    "cdx:crypto:sourceLocation",
    location,
  );
  for (const fact of tlogFacts(bundle)) {
    const separator = fact.indexOf("=");
    appendUniqueProperty(
      certificate.properties,
      `cdx:sigstore:tlog:${fact.slice(0, separator)}`,
      fact.slice(separator + 1),
    );
  }
  const signatureOid = artifactSignatureOid(record, bundle);
  const identity = signatureOid
    ? canonicalAlgorithm({ oid: signatureOid, role: "signature" })
    : undefined;
  if (!identity) {
    return components;
  }
  // The artifact signature and the CA's certificate signature can be the
  // same algorithm, in which case the collector already built it.
  let signatureComponent = components.find(
    (component) => component["bom-ref"] === identity.bomRef,
  );
  if (!signatureComponent) {
    signatureComponent = {
      type: "cryptographic-asset",
      name: identity.name,
      "bom-ref": identity.bomRef,
      cryptoProperties: {
        assetType: "algorithm",
        oid: identity.oid || signatureOid,
        algorithmProperties: {},
      },
      properties: [],
    };
    applyAlgorithmProperties(signatureComponent, { name: identity.name });
    signatureComponent.cryptoProperties.algorithmProperties.cryptoFunctions = [
      "sign",
      "verify",
    ];
    components.push(signatureComponent);
  }
  signatureComponent.properties ||= [];
  appendUniqueProperty(
    signatureComponent.properties,
    "cdx:crypto:tls:configSource",
    configSource,
  );
  appendUniqueProperty(
    signatureComponent.properties,
    "cdx:crypto:sourceLocation",
    location,
  );
  appendUniqueProperty(
    signatureComponent.properties,
    "cdx:crypto:signs",
    bundleSubjectDigest(bundle) || location,
  );
  appendUniqueProperty(
    signatureComponent.properties,
    "cdx:sigstore:signingCertificate",
    certificate["bom-ref"],
  );
  const occurrence = createOccurrenceEvidence(location, {});
  if (occurrence) {
    signatureComponent.evidence ||= {};
    signatureComponent.evidence.occurrences ||= [];
    if (
      !signatureComponent.evidence.occurrences.some(
        (existing) => existing.location === occurrence.location,
      )
    ) {
      signatureComponent.evidence.occurrences.push(occurrence);
    }
  }
  return components;
}

/**
 * Links npm/PyPI provenance facts a library component already carries
 * (`cdx:npm:provenanceUrl`) to the signature algorithm every registry
 * provenance attestation uses (Sigstore Fulcio ECDSA P-256): one shared
 * signature component, and `cdx:crypto:signs` naming each covered package
 * purl on it. Runs once per BOM from postProcess.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM
 */
export function applyProvenanceSignatureFacts(bomJson) {
  const components = Array.isArray(bomJson?.components)
    ? bomJson.components
    : [];
  const provenanceProps = ["cdx:npm:provenanceUrl", "cdx:pypi:provenanceUrl"];
  const covered = components.filter((component) =>
    (component.properties || []).some(
      (property) => provenanceProps.includes(property.name) && property.value,
    ),
  );
  if (!covered.length) {
    return bomJson;
  }
  const identity = canonicalAlgorithm({ oid: "1.2.840.10045.4.3.2" });
  if (!identity) {
    return bomJson;
  }
  let signature = components.find(
    (component) => component["bom-ref"] === identity.bomRef,
  );
  if (!signature) {
    signature = {
      type: "cryptographic-asset",
      name: identity.name,
      "bom-ref": identity.bomRef,
      cryptoProperties: {
        assetType: "algorithm",
        oid: identity.oid || "1.2.840.10045.4.3.2",
        algorithmProperties: {},
      },
      properties: [],
    };
    applyAlgorithmProperties(signature, { name: identity.name });
    signature.cryptoProperties.algorithmProperties.cryptoFunctions = ["sign"];
    bomJson.components.push(signature);
  }
  for (const component of covered) {
    const target = component.purl || component["bom-ref"] || component.name;
    if (target) {
      appendUniqueProperty(
        signature.properties,
        "cdx:crypto:signs",
        String(target),
      );
    }
  }
  return bomJson;
}
