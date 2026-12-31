/**
 * The post-quantum migration view over a CBOM (#4969): the NSA advisory's
 * six actions as groups over the same facts the rules read, a group for the
 * certificates the algorithm tables cannot assess, a diff of two
 * CBOMs by asset identity, and the flat CSV inventory shape a federal
 * inventory memo asks for. Pure functions over a parsed BOM; the REPL and
 * the audit reporters render them.
 */

import { parseCertificateEndMillis } from "../core/certificateTime.js";
import {
  applyDerivedCertificateProperties,
  effectiveCertificateProperty,
} from "./certificateDerivedProps.js";
import { applyCnsaStatusProperties } from "./cnsa.js";
import { flattenComponents } from "./componentTree.js";
import { resolveEllipticCurve } from "./cryptoAlgorithmFamily.js";
import {
  curveShortName,
  isClassicalKeyAlgorithmOid,
  isClassicalSignatureAlgorithmOid,
  isNoSignatureAlgorithmOid,
  isPostQuantumAlgorithmOid,
} from "./cryptoIdentity.js";
import { getPropertyValue as prop } from "./inventoryStats.js";
import { OS_PACKAGE_PURL_TYPES } from "./osPackagePurl.js";
import {
  applyPqcComponentProperties,
  applyPqcReplacementProperties,
  classifyPqcCryptoAsset,
  createTransitionIndex,
  cryptoAssetComponents as cryptoAssets,
  cryptoReferences,
  isDisallowedCutoff,
  transitionValidityCutoff,
} from "./pqcMigration.js";
import { pqLibraryUpgradeTarget } from "./pqLibraryVersions.js";
import {
  algorithmGroupKeys,
  classicalStatedGroups,
  statedTlsGroups,
  tlsGroupKey,
} from "./statedTlsGroups.js";

// The classes of an algorithm that establishes keys.
const KEY_ESTABLISHMENT_CLASSES = new Set([
  "quantum-vulnerable-key-establishment",
  "key-transport-not-approved",
]);
// The migration classes of a classically asymmetric algorithm: the ones whose
// keys and certificates must be re-issued under a post-quantum scheme.
const CLASSICAL_ASYMMETRIC_CLASSES = new Set([
  "quantum-vulnerable-public-key",
  "quantum-vulnerable-signature",
  ...KEY_ESTABLISHMENT_CLASSES,
  "below-minimum-strength",
]);
const KEY_PAIR_TYPES = new Set(["public-key", "private-key"]);
const TLS_PROTOCOL_TYPES = new Set(["tls", "dtls", "quic"]);
const isTlsProtocol = (asset) =>
  TLS_PROTOCOL_TYPES.has(asset?.cryptoProperties?.protocolProperties?.type);

/**
 * A copy of a BOM classified the way postProcess classifies a generated
 * one: the migration class, hybrid-constituent marks, replacement and CNSA
 * status of every asset, computed again rather than trusted. A BOM another
 * tool wrote carries none of these, so the migration view and the diff
 * read this copy; the BOM passed in is not changed.
 *
 * @param {Object} bomJson Parsed BOM
 * @returns {Object} The classified copy
 */
export function classifyBomForPqcView(bomJson) {
  const classified = structuredClone(bomJson || {});
  // A foreign CBOM states the certificate facts in CycloneDX fields; the
  // copy carries the derived cdx:crypto:* properties beside the computed
  // classification, so the views read one shape (#5058). The BOM passed in
  // is not changed.
  applyDerivedCertificateProperties(classified);
  return applyCnsaStatusProperties(
    applyPqcReplacementProperties(applyPqcComponentProperties(classified)),
  );
}

function assetLabel(component) {
  return component?.["bom-ref"] || component?.name || "<unknown>";
}

// The package a step names: the last path segment of its purl without the
// version, or the component's own name when there is no purl. A Go module is
// named by its module path, and the SSH implementation inside golang.org/x/
// crypto by the package that holds it, golang.org/x/crypto/ssh.
function stepPackageName(component) {
  const purl = String(component?.purl || "");
  const match = /^pkg:([^/]+)\/(.+)$/.exec(purl);
  if (match) {
    const rest = match[2].split("?")[0].split("#")[0];
    const at = rest.lastIndexOf("@");
    const path = at > 0 ? rest.slice(0, at) : rest;
    if (match[1].toLowerCase() === "golang") {
      const modulePath = decodeURIComponent(path);
      return modulePath === "golang.org/x/crypto"
        ? "golang.org/x/crypto/ssh"
        : modulePath;
    }
    return path.split("/").pop();
  }
  return component?.name;
}

// Whether the component is a distribution package, whose TLS or SSH default
// comes from the system library: the move is to a base image that ships the
// version, not to bump the package. A Homebrew, MacPorts, snap or flatpak
// package has no distribution image to move.
const BASE_IMAGE_PURL_TYPES = new Set(["deb", "rpm", "apk", "alpm"]);

function isOsPackageComponent(component) {
  const match = /^pkg:([^/]+)\//.exec(String(component?.purl || ""));
  const type = match?.[1].toLowerCase();
  return Boolean(
    type && OS_PACKAGE_PURL_TYPES.has(type) && BASE_IMAGE_PURL_TYPES.has(type),
  );
}

// The release notes a hybrid-from version cites, as the step's source; the
// row id the fact also carries names a table row, not a place to read.
function cited(component, protocol) {
  const url = prop(component, `cdx:crypto:${protocol}:hybridPqSourceUrl`);
  return url ? ` (${url})` : "";
}

function stepFor(component, context) {
  const replacement = prop(component, "cdx:crypto:pqc:replacement");
  if (replacement) {
    return replacement;
  }
  // An operating-system package inside a container moves the base image,
  // not the package, and the step names the library the version belongs to.
  const baseImage = context?.image;
  const osPackage = isOsPackageComponent(component);
  const tlsHybridFrom = prop(component, "cdx:crypto:tls:hybridPqFrom");
  if (tlsHybridFrom && tlsHybridFrom !== "never") {
    if (baseImage && osPackage) {
      const library =
        (prop(component, "cdx:crypto:tls:hybridPqSource") || "").split(
          "@",
        )[0] ||
        prop(component, "cdx:crypto:tls:defaultInherited") ||
        "";
      if (library) {
        return `move the base image ${baseImage} to one that ships ${library} ${tlsHybridFrom} or later${cited(component, "tls")}`;
      }
    }
    return `upgrade to ${tlsHybridFrom} or later${cited(component, "tls")}`;
  }
  const sshHybridFrom = prop(component, "cdx:crypto:ssh:hybridPqFrom");
  if (sshHybridFrom && sshHybridFrom !== "never") {
    const packageName = stepPackageName(component);
    const requires = prop(component, "cdx:crypto:ssh:hybridPqRequires");
    const detail = `${requires ? `, which also needs ${requires}` : ""}${cited(component, "ssh")}`;
    if (baseImage && osPackage && packageName) {
      return `move the base image ${baseImage} to one that ships ${packageName} ${sshHybridFrom} or later${detail}`;
    }
    if (packageName) {
      return `move to ${packageName} ${sshHybridFrom} or later${detail}`;
    }
  }
  return (
    (prop(component, "cdx:crypto:pqc:libraryReadyFrom")
      ? `move to ${prop(component, "cdx:crypto:pqc:libraryReadyFrom")} or later`
      : undefined) || "see the component's migration properties"
  );
}

/**
 * The six actions of the NSA advisory of 2 December 2026, in its order.
 * `id` is the name `cdxi .pqc <action>` takes.
 */
export const PQC_MIGRATION_ACTIONS = Object.freeze([
  {
    id: "inventory",
    title: "1. Inventory",
    detail: "what cryptography is used, where, and what was not assessed",
  },
  {
    id: "tls",
    title: "2. TLS 1.3 with hybrid key establishment",
    detail: "TLS stacks and configurations whose key exchange is classical",
  },
  {
    id: "ca",
    title: "3. Post-quantum CAs",
    detail: "certificates signed or keyed with quantum-vulnerable algorithms",
  },
  {
    id: "resign",
    title: "4. Re-issue certificates and re-sign software",
    detail:
      "signing keys and certificates to renew before their NIST transition date",
  },
  {
    id: "update",
    title: "5. Update software, remove classical defaults",
    detail: "libraries below their first post-quantum version",
  },
  {
    id: "triage",
    title: "6. Triage what cannot be upgraded",
    detail: "remaining quantum-vulnerable key establishment outside TLS",
  },
  {
    id: "unassessed",
    title: "7. Certificates the algorithm tables cannot assess",
    detail:
      "certificates whose signature algorithm no table classifies, or that state no signature at all",
  },
]);

/**
 * The advisory action each cbom-pqc rule's finding belongs to, so a report
 * can group findings the way the `.pqc` view groups assets: the TLS rules
 * under the TLS action, the certificate and signing rules under the CA and
 * re-issue actions, the SSH and CNSA rules under updating software and
 * triage, and the Go toolchain rules (checksum-database signatures and
 * tlsauth=pq) and the rules on short curves, deprecated hashes and disallowed
 * algorithms under updating software.
 */
export const PQC_RULE_ACTIONS = Object.freeze({
  "PQC-001": "tls",
  "PQC-002": "tls",
  "PQC-003": "tls",
  "PQC-004": "tls",
  "PQC-005": "tls",
  "PQC-006": "ca",
  "PQC-007": "resign",
  "PQC-008": "resign",
  "PQC-009": "update",
  "PQC-010": "triage",
  "PQC-011": "update",
  "PQC-012": "update",
  "PQC-013": "update",
  "PQC-014": "update",
  "PQC-015": "update",
});

// The algorithm a key names (algorithmRef, or an algorithm entry of its
// relatedCryptographicAssets): the component when the BOM holds it, else a
// stand-in read from a `crypto/algorithm/<name>@<oid>` ref.
function keyAlgorithm(key, byRef) {
  const material = key.cryptoProperties?.relatedCryptoMaterialProperties;
  const refs = keyAlgorithmRefs(material);
  for (const ref of refs) {
    if (byRef.has(ref)) {
      return byRef.get(ref);
    }
  }
  const ref = refs[0];
  const match = ref
    ? /^crypto\/algorithm\/([^@]+)(?:@([0-9.]+))?/.exec(ref)
    : null;
  const name = match ? decodeURIComponent(match[1]) : key.name;
  return {
    name,
    cryptoProperties: {
      assetType: "algorithm",
      ...(match?.[2] ? { oid: match[2] } : {}),
    },
  };
}

// Whether a key pair's algorithm is classically asymmetric, the keys whose
// signing trust must move to a post-quantum scheme. A post-quantum,
// symmetric or unknown algorithm is not.
function isClassicalAsymmetricKey(key, byRef) {
  const material = key.cryptoProperties?.relatedCryptoMaterialProperties;
  if (!KEY_PAIR_TYPES.has(material?.type)) {
    return false;
  }
  const algorithm = keyAlgorithm(key, byRef);
  if (isPostQuantumAlgorithmOid(algorithm.cryptoProperties?.oid || "")) {
    return false;
  }
  const className =
    prop(algorithm, "cdx:crypto:pqc:class") ||
    classifyPqcCryptoAsset(algorithm)?.className ||
    prop(key, "cdx:crypto:pqc:class");
  return CLASSICAL_ASYMMETRIC_CLASSES.has(className);
}

// Every bom-ref a TLS, DTLS or QUIC protocol reaches: its cipher-suite
// algorithms and related assets, its dependsOn entries, the components of the
// classical groups its tlsGroups state, and what those reach in turn
// (the halves of a hybrid combiner the protocol depends on). A provides
// entry is not followed: CycloneDX 1.7 states that a component which
// implements another component does not imply that the implementation is
// in use, so a library that provides an algorithm, or provides the
// combiner, is not by that edge alone part of the TLS stack (#5057).
function tlsReachableRefs(bomJson, assets, byRef) {
  const edges = new Map();
  for (const dependency of Array.isArray(bomJson?.dependencies)
    ? bomJson.dependencies
    : []) {
    if (typeof dependency?.ref !== "string") {
      continue;
    }
    // A foreign 1.7 document may spell a dependsOn entry as a {ref} object
    // rather than a bare string; normalize it the way the sibling reader
    // in pqcMigration.js does, or the edge reads as not reached from TLS.
    edges.set(dependency.ref, [
      ...(edges.get(dependency.ref) || []),
      ...(Array.isArray(dependency.dependsOn) ? dependency.dependsOn : [])
        .map((entry) => (typeof entry === "string" ? entry : entry?.ref))
        .filter((ref) => typeof ref === "string" && ref),
    ]);
  }
  const reached = new Set();
  const protocols = assets.filter(isTlsProtocol);
  const stated = new Set(
    protocols.flatMap(classicalStatedGroups).map(tlsGroupKey),
  );
  const pending = [
    ...protocols,
    ...assets.filter((asset) =>
      algorithmGroupKeys(asset).some((key) => stated.has(key)),
    ),
  ]
    .map((asset) => asset["bom-ref"])
    .filter(Boolean);
  while (pending.length) {
    const ref = pending.pop();
    if (reached.has(ref)) {
      continue;
    }
    reached.add(ref);
    pending.push(
      ...(edges.get(ref) || []),
      ...cryptoReferences(byRef.get(ref)),
    );
  }
  return reached;
}

// The components the migration groups walk: the components of the BOM with
// their nested ones, plus the subject the document records its facts on. A
// Go main module carries its TLS default on metadata.component, and the
// document may list the same identity again as a component, which is merged
// into the subject's copy rather than dropped (#5083). Other components that
// share a bom-ref are each walked, as before.
function componentsWithSubject(bomJson) {
  const subject = bomJson?.metadata?.component;
  const all = [];
  let merged;
  if (subject && typeof subject === "object") {
    merged = { ...subject, properties: [...(subject.properties || [])] };
    all.push(merged);
  }
  const subjectRef = merged?.["bom-ref"];
  for (const component of flattenComponents(bomJson?.components)) {
    if (!component || typeof component !== "object") {
      continue;
    }
    if (subjectRef && component["bom-ref"] === subjectRef) {
      // The listed copy may carry facts the subject copy lacks: the view
      // reads both as one component, and the subject's own value wins for a
      // property both carry.
      const known = new Set(merged.properties.map((property) => property.name));
      for (const property of component.properties || []) {
        if (!known.has(property.name)) {
          merged.properties.push(property);
        }
      }
      continue;
    }
    all.push(component);
  }
  return all;
}

// The image a container scan covers, as the reference the scan recorded
// (`oci:image:RepoTag`) or else the name of the container subject.
function imageName(bomJson) {
  const subject = bomJson?.metadata?.component;
  if (subject?.type !== "container") {
    return undefined;
  }
  const repoTag = bomJson.metadata.properties?.find(
    (property) => property?.name === "oci:image:RepoTag",
  )?.value;
  return (typeof repoTag === "string" && repoTag) || subject.name;
}

// Why a certificate's signature cannot be assessed: the BOM names no
// signature algorithm, the certificate states that it carries no signature,
// or its signature OID is in neither algorithm table.
function unassessedCertificateNote(sigOid) {
  if (!sigOid) {
    return "the BOM names no signature algorithm for this certificate";
  }
  if (isNoSignatureAlgorithmOid(sigOid)) {
    return "certificate that states it carries no signature";
  }
  return "signature algorithm the algorithm tables cannot classify";
}

// Why a classical certificate is due for renewal, or undefined when it expires
// before its NIST status changes. An end date that is missing or cannot be
// read says nothing about the expiry, so the certificate is listed.
function renewalNote(certificate, transitionIndex) {
  const cutoff = transitionValidityCutoff(certificate, transitionIndex);
  const notAfter = parseCertificateEndMillis(
    certificate.cryptoProperties?.certificateProperties?.notValidAfter,
  );
  if (notAfter < parseCertificateEndMillis(cutoff)) {
    return undefined;
  }
  if (isDisallowedCutoff(cutoff)) {
    return "key or issuer key to replace: NIST disallows it for new protection";
  }
  return `validity to renew: the NIST status changes on ${cutoff.slice(0, 10)}`;
}

/**
 * Groups a CBOM's migration items under the advisory actions.
 *
 * @param {Object} bomJson Parsed BOM
 * @returns {Array<{id: string, title: string, detail: string, items: Object[]}>}
 */
export function pqcMigrationGroups(bomJson) {
  const assets = cryptoAssets(bomJson);
  const allComponents = componentsWithSubject(bomJson);
  const byRef = new Map(
    allComponents
      .filter((component) => typeof component["bom-ref"] === "string")
      .map((component) => [component["bom-ref"], component]),
  );
  // The container an image scan records as the subject: the base image an
  // operating-system package's upgrade step names (#5083).
  const context = { image: imageName(bomJson) };
  const transitionIndex = createTransitionIndex(bomJson);
  const item = (component, note) => ({
    ref: assetLabel(component),
    name: component.name || "",
    note,
    step: stepFor(component, context),
  });
  const groups = new Map(
    PQC_MIGRATION_ACTIONS.map((action) => [
      action.id,
      { ...action, items: [] },
    ]),
  );
  const add = (groupId, component, note) =>
    groups.get(groupId).items.push(item(component, note));

  // 1. Inventory: counts, plus an explicit not-assessed line when the
  // document states no coverage.
  const coverageProps = [
    ...(bomJson?.metadata?.properties || []),
    ...(bomJson?.metadata?.component?.properties || []),
  ].filter((p) => String(p?.name || "").startsWith("cdx:crypto:coverage"));
  for (const asset of assets) {
    add(
      "inventory",
      asset,
      asset.cryptoProperties?.assetType || asset.type || "",
    );
  }
  if (!coverageProps.length) {
    groups.get("inventory").notAssessed =
      "no cdx:crypto:coverage:* facts in this BOM: languages/areas with no producer read as assessed-empty here, which they are not";
  }
  // 2. TLS hybrid.
  for (const asset of assets) {
    if (prop(asset, "cdx:crypto:tls:statedHybridPq") === "false") {
      groups.get("tls").items.push({
        ...item(asset, "stated TLS groups offer no post-quantum key exchange"),
        step: "offer X25519MLKEM768 in the key-exchange groups",
      });
      continue;
    }
    if (!isTlsProtocol(asset)) {
      continue;
    }
    const configured = prop(asset, "cdx:crypto:tls:configuredHybridPq");
    const effective = prop(asset, "cdx:crypto:tls:effectiveKeyExchange");
    if (configured === "false" || effective === "classical") {
      add(
        "tls",
        asset,
        configured === "false"
          ? "configured groups leave out post-quantum key exchange"
          : "effective key exchange is classical",
      );
    }
  }
  for (const component of allComponents) {
    if (prop(component, "cdx:crypto:tls:defaultKeyExchange") === "classical") {
      add("tls", component, "TLS library default is classical");
    }
  }
  // 3/4/7. Certificates and signing.
  for (const asset of assets) {
    const type = asset.cryptoProperties?.assetType;
    if (type === "certificate") {
      // Only classical-signed certificates are migration work; a PQ-signed
      // certificate is not told to re-issue itself (review M10). A foreign
      // CBOM names the signing algorithm by reference, so the OID is read
      // through the derivation when the property is absent (#5058). An OID
      // no table classifies, and the absence of a signature (an unsigned
      // certificate, RFC 9925), leaves the certificate unassessed rather
      // than classical (#5089).
      const sigOid = effectiveCertificateProperty(
        asset,
        "cdx:crypto:signatureAlgorithmOid",
        byRef,
      );
      if (sigOid && isClassicalSignatureAlgorithmOid(sigOid)) {
        add("ca", asset, "certificate to re-issue under a PQ/composite signer");
        const note = renewalNote(asset, transitionIndex);
        if (note) {
          add("resign", asset, note);
        }
      } else if (sigOid && isPostQuantumAlgorithmOid(sigOid)) {
        // A post-quantum signature over a classical public key needs no
        // re-issue, but the key it certifies is still one to move.
        const keyOid = effectiveCertificateProperty(
          asset,
          "cdx:crypto:publicKeyAlgorithmOid",
          byRef,
        );
        if (keyOid && isClassicalKeyAlgorithmOid(keyOid)) {
          add("ca", asset, "certificate to re-key with a post-quantum key");
        }
      } else {
        add("unassessed", asset, unassessedCertificateNote(sigOid));
      }
    } else if (
      type === "related-crypto-material" &&
      isClassicalAsymmetricKey(asset, byRef)
    ) {
      add("resign", asset, "key material whose signing trust must be renewed");
    }
  }
  for (const asset of assets) {
    if (
      prop(asset, "cdx:crypto:pqc:class") === "quantum-vulnerable-signature" &&
      !prop(asset, "cdx:crypto:pqc:hybridConstituent")
    ) {
      add("resign", asset, "quantum-vulnerable signature scheme");
    }
  }
  // 5. Library readiness.
  for (const component of allComponents) {
    if (prop(component, "cdx:crypto:pqc:libraryHasPqApi") === "false") {
      const target = pqLibraryUpgradeTarget(component);
      groups.get("update").items.push({
        ...item(
          component,
          `first post-quantum version is ${prop(component, "cdx:crypto:pqc:libraryReadyFrom")}`,
        ),
        ...(target
          ? { step: `move to ${target.name} ${target.version} or later` }
          : {}),
      });
    }
    // An SSH implementation whose built-in key exchange is classical is the
    // update action's "remove classical defaults": it moves to the version
    // whose default is the hybrid (#5083).
    if (
      prop(component, "cdx:crypto:ssh:defaultKeyExchange") &&
      prop(component, "cdx:crypto:ssh:hybridPqFrom")
    ) {
      add(
        "update",
        component,
        "SSH implementation default key exchange is classical",
      );
    }
  }
  // 6. Remaining key establishment: what no TLS protocol reaches.
  const reachedFromTls = tlsReachableRefs(bomJson, assets, byRef);
  for (const asset of assets) {
    if (
      !KEY_ESTABLISHMENT_CLASSES.has(prop(asset, "cdx:crypto:pqc:class")) ||
      prop(asset, "cdx:crypto:pqc:hybridConstituent") ||
      reachedFromTls.has(asset["bom-ref"])
    ) {
      continue;
    }
    add("triage", asset, "classical key establishment outside a TLS stack");
  }
  return PQC_MIGRATION_ACTIONS.map((action) => groups.get(action.id));
}

// The algorithms a key names, from the deprecated `algorithmRef` and from
// relatedCryptographicAssets, so that the same key reads alike in a 1.x
// document and in the 2.0 form of it.
function keyAlgorithmRefs(material) {
  const related = Array.isArray(material?.relatedCryptographicAssets)
    ? material.relatedCryptographicAssets
        .filter((asset) => asset?.type === "algorithm")
        .map((asset) => asset.ref)
    : [];
  return [material?.algorithmRef, ...related].filter(
    (ref) => typeof ref === "string" && ref.length,
  );
}

// The signature algorithm a certificate names, in either form.
function certificateSignatureRef(certificate) {
  return (
    certificate?.signatureAlgorithmRef ||
    (Array.isArray(certificate?.relatedCryptographicAssets)
      ? certificate.relatedCryptographicAssets.find(
          (asset) => asset?.type === "algorithm",
        )?.ref
      : undefined)
  );
}

// The distinct strings one member of the cipher suites holds, sorted.
function suiteValues(asset, read) {
  const suites = asset.cryptoProperties?.protocolProperties?.cipherSuites;
  const values = (Array.isArray(suites) ? suites : [])
    .flatMap((suite) => read(suite))
    .filter((value) => typeof value === "string" && value);
  return [...new Set(values)].sort().join(",");
}

// The key-exchange group numbers of an IKEv2 protocol.
function ikev2Groups(asset) {
  const ke =
    asset.cryptoProperties?.protocolProperties?.ikev2TransformTypes?.ke;
  const groups = (Array.isArray(ke) ? ke : [])
    .map((entry) => entry?.group)
    .filter((group) => Number.isInteger(group));
  return [...new Set(groups)].sort((a, b) => a - b).join(",");
}

// The facts diffCboms compares for an asset it matched in both BOMs, by
// the name it reports a change under.
const DIFF_FACTS = Object.freeze([
  ["pqcClass", (asset) => prop(asset, "cdx:crypto:pqc:class")],
  [
    "hybridConstituent",
    (asset) => prop(asset, "cdx:crypto:pqc:hybridConstituent"),
  ],
  [
    "configuredHybridPq",
    (asset) => prop(asset, "cdx:crypto:tls:configuredHybridPq"),
  ],
  [
    "configuredGroups",
    (asset) => prop(asset, "cdx:crypto:tls:configuredGroups"),
  ],
  [
    "effectiveKeyExchange",
    (asset) => prop(asset, "cdx:crypto:tls:effectiveKeyExchange"),
  ],
  ["statedGroups", (asset) => statedTlsGroups(asset).join(",")],
  [
    "signatureSchemes",
    (asset) =>
      suiteValues(asset, (suite) =>
        Array.isArray(suite?.tlsSignatureSchemes)
          ? suite.tlsSignatureSchemes
          : [],
      ),
  ],
  ["cipherSuites", (asset) => suiteValues(asset, (suite) => [suite?.name])],
  ["ikev2Groups", ikev2Groups],
  ["cnsaStatus", (asset) => prop(asset, "cdx:crypto:cnsa:status")],
  [
    "signatureAlgorithm",
    // A foreign BOM states the signing algorithm only as a related
    // cryptographic asset, so the derived OID is read through the
    // certificate derivation for the BOM the asset came from, with the
    // stated property and the deprecated ref as fallbacks.
    (asset, byRef) =>
      effectiveCertificateProperty(
        asset,
        "cdx:crypto:signatureAlgorithmOid",
        byRef,
      ) ||
      prop(asset, "cdx:crypto:signatureAlgorithmOid") ||
      certificateSignatureRef(asset.cryptoProperties?.certificateProperties),
  ],
  ["locations", (asset) => occurrenceLocations(asset).join(",")],
]);

function occurrenceLocations(asset) {
  return [
    ...new Set(
      (asset?.evidence?.occurrences || [])
        .map((occurrence) => occurrence?.location)
        .filter((location) => typeof location === "string" && location),
    ),
  ].sort();
}

// One name per curve: CycloneDX 1.6 states it as free text in `curve`, later
// versions as `ellipticCurve`, and a NIST curve has three names
// (nist/P-256, secg/secp256r1 and x962/prime256v1).
function curveIdentity(algorithmProperties) {
  const stated = algorithmProperties.ellipticCurve || algorithmProperties.curve;
  const name = `${resolveEllipticCurve(stated).ellipticCurve || stated || ""}`;
  return (
    curveShortName(undefined, name.slice(name.lastIndexOf("/") + 1)) || ""
  ).toLowerCase();
}

function identityKey(component) {
  const cp = component?.cryptoProperties || {};
  const ap = cp.algorithmProperties || {};
  const assetType = cp.assetType || "";
  // Certificates carry no OID of their own: fingerprint/serial is the
  // identity, so two distinct certificates of one name never collide.
  const certId =
    cp.certificateProperties?.fingerprint?.content ||
    cp.certificateProperties?.serialNumber ||
    "";
  const parts = [
    assetType,
    cp.oid || "",
    ap.parameterSetIdentifier || "",
    curveIdentity(ap),
    ap.mode || "",
    certId,
  ];
  if (assetType === "protocol") {
    // A protocol is one per version and per place: the files it was read
    // from, or the bom-ref of a configuration protocol with no evidence.
    const locations = occurrenceLocations(component);
    parts.push(
      cp.protocolProperties?.type || "",
      cp.protocolProperties?.version || component.version || "",
      locations.length ? locations.join(",") : component["bom-ref"] || "",
    );
  } else if (assetType === "related-crypto-material") {
    const material = cp.relatedCryptoMaterialProperties || {};
    parts.push(
      material.type || "",
      [...new Set(keyAlgorithmRefs(material))].sort().join(","),
      material.size ?? "",
      occurrenceLocations(component).join(","),
    );
  }
  // A foreign BOM with no OID still matches by name as a last resort.
  parts.push(
    cp.oid || certId ? "" : String(component?.name || "").toLowerCase(),
  );
  return parts.join("|");
}

/**
 * Diffs two CBOMs by asset identity, so two producers' documents compare
 * meaningfully whatever their bom-refs. An algorithm is matched by OID,
 * parameter set, curve and mode; a protocol also by its version and the
 * places it was read from (or the bom-ref of a configuration protocol); a
 * key also by its type, algorithm, size and locations; a certificate by its
 * fingerprint or serial number. A matched asset whose migration facts
 * differ is listed under `changed` with each fact that moved.
 *
 * @param {Object} oldBom Earlier BOM
 * @param {Object} newBom Later BOM
 * @returns {{added: Object[], removed: Object[], changed: Array<{ref: string, name: string, changes: Array<{fact: string, before: (string|undefined), after: (string|undefined)}>}>}}
 */
export function diffCboms(oldBom, newBom) {
  const index = (bom) => {
    const map = new Map();
    for (const asset of cryptoAssets(bom)) {
      const key = identityKey(asset);
      if (!map.has(key)) {
        map.set(key, []);
      }
      map.get(key).push(asset);
    }
    return map;
  };
  const byRefFor = (bom) => {
    const byRef = new Map();
    for (const component of flattenComponents(bom?.components)) {
      const ref = component?.["bom-ref"];
      if (typeof ref === "string" && ref && !byRef.has(ref)) {
        byRef.set(ref, component);
      }
    }
    return byRef;
  };
  const beforeByRef = byRefFor(oldBom);
  const afterByRef = byRefFor(newBom);
  const before = index(oldBom);
  const after = index(newBom);
  const added = [];
  const removed = [];
  const changed = [];
  for (const [key, assets] of after.entries()) {
    const previous = before.get(key) || [];
    // Assets of one identity pair up in document order; the surplus on
    // either side is added or removed.
    assets.forEach((asset, position) => {
      const earlier = previous[position];
      if (!earlier) {
        added.push(asset);
        return;
      }
      const changes = [];
      for (const [fact, read] of DIFF_FACTS) {
        const beforeValue = read(earlier, beforeByRef) || undefined;
        const afterValue = read(asset, afterByRef) || undefined;
        if (beforeValue !== afterValue) {
          changes.push({ fact, before: beforeValue, after: afterValue });
        }
      }
      if (changes.length) {
        changed.push({
          ref: assetLabel(asset),
          name: asset.name || "",
          changes,
        });
      }
    });
    removed.push(...previous.slice(assets.length));
  }
  for (const [key, assets] of before.entries()) {
    if (!after.has(key)) {
      removed.push(...assets);
    }
  }
  const byRef = (a, b) =>
    String(a["bom-ref"] || a.name).localeCompare(
      String(b["bom-ref"] || b.name),
    );
  return {
    added: added.sort(byRef),
    removed: removed.sort(byRef),
    changed: changed.sort((a, b) => a.ref.localeCompare(b.ref)),
  };
}

function csvCell(value) {
  let text = String(value ?? "");
  // Spreadsheet formula injection: a foreign BOM's names are untrusted.
  // Leading spaces do not stop a spreadsheet from reading a formula.
  if (/^\s*[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  return /[",\n\r\t]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

// The algorithm an asset stands for, as the inventory's algorithm column
// names it: an algorithm's family (its name when it has none), the
// algorithm a key or certificate refers to, or a protocol's type and version.
function algorithmColumn(asset, byRef) {
  const cp = asset.cryptoProperties || {};
  if (cp.assetType === "algorithm") {
    return cp.algorithmProperties?.algorithmFamily || asset.name || "";
  }
  if (cp.assetType === "protocol") {
    return [cp.protocolProperties?.type, cp.protocolProperties?.version]
      .filter(Boolean)
      .join(" ");
  }
  const ref =
    keyAlgorithmRefs(cp.relatedCryptoMaterialProperties)[0] ||
    certificateSignatureRef(cp.certificateProperties);
  if (ref) {
    const algorithm = byRef.get(ref);
    return algorithm?.name || ref;
  }
  return "";
}

// The software component that holds an asset: the first non-crypto
// component whose dependency row depends on or provides it. This is
// ownership attribution for display, not a count of uses: a provides
// edge still names the component that implements the asset (#5057).
function owningComponents(bomJson, byRef) {
  const owners = new Map();
  for (const dependency of Array.isArray(bomJson?.dependencies)
    ? bomJson.dependencies
    : []) {
    const owner = byRef.get(dependency?.ref);
    if (!owner || owner.type === "cryptographic-asset") {
      continue;
    }
    for (const ref of [
      ...(Array.isArray(dependency.dependsOn) ? dependency.dependsOn : []),
      ...(Array.isArray(dependency.provides) ? dependency.provides : []),
    ]) {
      if (!owners.has(ref)) {
        owners.set(ref, owner);
      }
    }
  }
  return owners;
}

// The operations of one call site, from the `cryptoFunction=` part of its
// additionalContext; undefined when the occurrence does not say.
function occurrenceFunctions(occurrence) {
  for (const part of String(occurrence?.additionalContext || "").split(";")) {
    const [key, value] = part.split("=").map((text) => text.trim());
    if (key === "cryptoFunction" && value) {
      return value
        .split(/[,|]/)
        .map((fn) => fn.trim())
        .filter(Boolean)
        .join(";");
    }
  }
  return undefined;
}

/**
 * One CSV row per algorithm use (occurrence), the flat inventory shape:
 * the component that holds the asset and its version (the asset itself
 * when no component owns it), the algorithm, OID, the function of that use
 * (the call site's own operation when the occurrence records one), key
 * size, location and exposure.
 *
 * @param {Object} bomJson Parsed BOM
 * @returns {string} CSV text with header
 */
export function cbomCsv(bomJson) {
  const rows = [
    [
      "component",
      "version",
      "algorithm",
      "oid",
      "function",
      "keySize",
      "location",
      "exposure",
    ],
  ];
  const byRef = new Map(
    flattenComponents(bomJson?.components)
      .filter((component) => typeof component["bom-ref"] === "string")
      .map((component) => [component["bom-ref"], component]),
  );
  const owners = owningComponents(bomJson, byRef);
  for (const asset of cryptoAssets(bomJson)) {
    const cp = asset.cryptoProperties || {};
    const ap = cp.algorithmProperties || {};
    const owner = owners.get(asset["bom-ref"]);
    const occurrences = asset.evidence?.occurrences || [];
    const assetFunctions = (ap.cryptoFunctions || []).join(";");
    const base = [
      owner?.name || asset.name || "",
      owner ? owner.version || "" : asset.version || "",
      algorithmColumn(asset, byRef),
      cp.oid || "",
      assetFunctions,
      ap.parameterSetIdentifier ||
        cp.relatedCryptoMaterialProperties?.size ||
        "",
      "",
      prop(asset, "cdx:crypto:exposedBy") || "",
    ];
    if (!occurrences.length) {
      rows.push(base);
      continue;
    }
    for (const occurrence of occurrences) {
      const row = [...base];
      row[4] = occurrenceFunctions(occurrence) || assetFunctions;
      const location =
        typeof occurrence?.location === "string" ? occurrence.location : "";
      row[6] =
        location +
        (location && occurrence.line ? `:${occurrence.line}` : "") +
        (occurrence?.symbol ? ` (${occurrence.symbol})` : "");
      rows.push(row);
    }
  }
  return `${rows.map((row) => row.map(csvCell).join(",")).join("\n")}\n`;
}
