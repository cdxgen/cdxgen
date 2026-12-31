/**
 * Turns a CycloneDX cryptography BOM into findings the matcher can compare. A
 * finding is one asset at one place. The reading follows the CycloneDX model
 * (cryptoProperties, evidence and the references between assets); the only
 * cdxgen specific input is the `cdx:` properties that the BOM documents.
 */

import { canonicalCurve, canonicalName, canonicalSetting } from "./names.js";

const list = (value) => (Array.isArray(value) ? value : []);

const propertyValues = (component, name) =>
  list(component.properties)
    .filter((property) => property.name === name)
    .map((property) => String(property.value));

const firstProperty = (component, name) =>
  propertyValues(component, name)[0] ?? undefined;

// Settings a protocol component lists, by the property that carries each.
const SETTING_PROPERTIES = [
  ["cdx:crypto:tls:configuredGroups", "group"],
  ["cdx:crypto:tls:configuredVersions", "version"],
  ["cdx:crypto:tls:configuredCipherSuites", "cipher-suite"],
  ["cdx:crypto:ssh:kexAlgorithms", "kex"],
  ["cdx:crypto:ssh:ciphers", "cipher"],
  ["cdx:crypto:ssh:macs", "mac"],
  ["cdx:crypto:ssh:hostKeyAlgorithms", "hostkey"],
  ["cdx:crypto:ipsec:ikeProposals", "ike-proposal"],
  ["cdx:crypto:ipsec:espProposals", "esp-proposal"],
];

/**
 * A BOM location without a leading `./` or `/`. A `../` stays: it points
 * outside the scanned directory, so it is a wrong location and must not match.
 *
 * @returns {string}
 */
const cleanPath = (location) =>
  String(location ?? "").replace(/^(?:\.?\/)+/u, "");

/** Reads `path:line[:column]` without a pattern that could backtrack. */
function parseSourceLocation(value) {
  const parts = String(value).split(":");
  if (parts.length < 2) {
    return { file: cleanPath(value) };
  }
  let line;
  while (parts.length > 1 && /^\d+$/u.test(parts.at(-1))) {
    line = Number(parts.pop());
  }
  return { file: cleanPath(parts.join(":")), line };
}

/** The analyzers that the marks on a component name. */
function producersOf(component) {
  const producers = new Set();
  for (const sourceType of propertyValues(component, "cdx:crypto:sourceType")) {
    if (sourceType.startsWith("js-ast:") || sourceType === "jwk-file") {
      producers.add("js");
    } else if (sourceType.startsWith("atom:")) {
      producers.add("atom");
    } else if (sourceType.startsWith("dosai:")) {
      producers.add("dosai");
    } else if (sourceType === "swift-semantics") {
      producers.add("swift");
    } else {
      producers.add("certificate");
    }
  }
  for (const property of list(component.properties)) {
    for (const tool of ["golem", "rusi", "kosi"]) {
      if (property.name.startsWith(`cdx:${tool}:`)) {
        producers.add(tool);
      }
    }
    if (property.name === "cdx:crypto:tls:configSource") {
      // `js-ast` marks a setting the JavaScript analyzer read from code, and
      // `atom` one read from the records atom writes for other languages.
      const reader = { "js-ast": "js", atom: "atom" }[property.value];
      producers.add(reader ?? "config");
    }
  }
  return producers;
}

// How an algorithm was chosen, by the `nameSource` of an occurrence.
const SOURCE_BY_NAME_SOURCE = new Map([
  ["literal", "literal"],
  ["runtime-rejected", "literal"],
  ["constant", "constant"],
  ["configuration", "configuration"],
  ["parameter", "parameter"],
  ["conditional", "conditional"],
  ["computed-member", "conditional"],
]);

/**
 * @param {string[]} parts fields of an occurrence's additionalContext
 * @returns {string|undefined} how the algorithm of the occurrence was chosen
 */
function sourceOf(parts) {
  const field = (name) =>
    parts.find((part) => part.startsWith(`${name}=`))?.slice(name.length + 1);
  const nameSource = field("nameSource");
  // A default is read from configuration only when the chain is named.
  if (nameSource === "default") {
    return field("nameSourceDetail") ? "configuration" : undefined;
  }
  return SOURCE_BY_NAME_SOURCE.get(nameSource);
}

/** The frames of a component's call stack, with the function and file of each. */
function framesOf(component) {
  return list(component.evidence?.callstack?.frames).map((frame) => ({
    function: frame.function ? String(frame.function) : undefined,
    file: cleanPath(frame.fullFilename) || undefined,
  }));
}

/**
 * The places a component is recorded at. An occurrence without a line takes
 * the line of a `cdx:crypto:sourceLocation` for the same file.
 */
function placesOf(component) {
  const known = propertyValues(component, "cdx:crypto:sourceLocation").map(
    parseSourceLocation,
  );
  const places = list(component.evidence?.occurrences).map((occurrence) => {
    const file = cleanPath(occurrence.location);
    const line =
      occurrence.line ?? known.find((entry) => entry.file === file)?.line;
    const context = String(occurrence.additionalContext ?? "");
    const parts = context.split(";").map((part) => part.trim());
    const source = sourceOf(parts);
    const functions = parts
      .filter((part) => part.startsWith("cryptoFunction="))
      .map((part) => part.slice("cryptoFunction=".length));
    const symbol = String(occurrence.symbol ?? "");
    return {
      file: file || undefined,
      line,
      functions,
      sources: source ? [source] : [],
      // A plain identifier is the enclosing function; API names have dots,
      // colons or slashes.
      enclosing: /^[A-Za-z_]\w*$/u.test(symbol) ? symbol : undefined,
    };
  });
  return places.length ? places : [{}];
}

/** One entry per file and line, keeping every function stated for it. */
function uniquePlaces(places) {
  const byKey = new Map();
  for (const place of places) {
    const key = `${place.file ?? ""}\u0000${place.line ?? ""}`;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, {
        ...place,
        functions: [...(place.functions ?? [])],
        sources: [...(place.sources ?? [])],
      });
      continue;
    }
    existing.functions = [
      ...new Set([...existing.functions, ...(place.functions ?? [])]),
    ];
    existing.sources = [
      ...new Set([...existing.sources, ...(place.sources ?? [])]),
    ].sort();
    existing.enclosing ??= place.enclosing;
  }
  return [...byKey.values()];
}

/**
 * What the BOM states about a quantum computer breaking an algorithm. A NIST
 * level of 0 only says that no category is met, which is also true of MD5, so
 * it means nothing for a hash, a MAC or a cipher.
 */
function quantumVulnerableOf(component) {
  const algorithm = component.cryptoProperties?.algorithmProperties ?? {};
  const verdict = firstProperty(component, "cdx:crypto:pqc:class");
  if (
    verdict?.startsWith("quantum-vulnerable") ||
    verdict === "key-transport-not-approved"
  ) {
    return true;
  }
  if (algorithm.nistQuantumSecurityLevel > 0) {
    return false;
  }
  const asymmetric = ["signature", "key-agree", "kem", "pke"];
  return algorithm.nistQuantumSecurityLevel === 0 &&
    asymmetric.includes(algorithm.primitive)
    ? true
    : undefined;
}

/** The NIST status an algorithm states, with the years it changes after. */
function transitionOf(component) {
  const transition = {};
  for (const field of ["status", "deprecatedAfter", "disallowedAfter"]) {
    const value = firstProperty(component, `cdx:crypto:pqc:${field}`);
    if (value !== undefined) {
      transition[field] = value;
    }
  }
  return Object.keys(transition).length ? transition : undefined;
}

const KEY_TYPES = new Map([
  ["private-key", "private"],
  ["public-key", "public"],
  ["secret-key", "secret"],
  ["shared-secret", "shared-secret"],
]);

const subjectCommonName = (subject) => {
  for (const part of String(subject ?? "").split(",")) {
    const [key, ...rest] = part.split("=");
    if (key.trim() === "CN") {
      return rest.join("=").trim();
    }
  }
  return undefined;
};

/**
 * @param {Object} bom CycloneDX BOM
 * @param {Object} [options]
 * @param {string} [options.certificateProducer] name credited with the
 *   certificate and key files the run read
 * @param {string} [options.defaultProducer] name credited with an asset that
 *   carries no mark of its analyzer
 * @returns {Object[]} findings
 */
export function normalizeBom(bom, options = {}) {
  const components = list(bom?.components).filter(
    (component) => component?.type === "cryptographic-asset",
  );
  const byRef = new Map(
    components.map((component) => [component["bom-ref"], component]),
  );
  const nameOfRef = (ref) => byRef.get(ref)?.name;
  const protocolPlaces = new Map();
  // Algorithms that a configured protocol names take its place when they have
  // none of their own.
  for (const component of components) {
    const properties = component.cryptoProperties;
    if (properties?.assetType !== "protocol") {
      continue;
    }
    const refs = new Set(
      list(properties.protocolProperties?.relatedCryptographicAssets).map(
        (entry) => entry.ref,
      ),
    );
    for (const suite of list(properties.protocolProperties?.cipherSuites)) {
      for (const ref of list(suite.algorithms)) {
        refs.add(ref);
      }
    }
    for (const ref of refs) {
      const places = protocolPlaces.get(ref) ?? [];
      places.push(
        ...placesOf(component).map((place) => ({ file: place.file })),
      );
      protocolPlaces.set(ref, places);
    }
  }
  // A protocol names a hybrid key exchange by its combiner, whose dependencies
  // are the halves, so the halves take the places of the combiner.
  for (const { ref, dependsOn } of list(bom?.dependencies)) {
    const places = protocolPlaces.get(ref);
    if (
      !places ||
      byRef.get(ref)?.cryptoProperties?.algorithmProperties?.primitive !==
        "combiner"
    ) {
      continue;
    }
    for (const half of list(dependsOn)) {
      protocolPlaces.set(half, [
        ...(protocolPlaces.get(half) ?? []),
        ...places,
      ]);
    }
  }
  const producerNames = (component, extra) => {
    const producers = producersOf(component);
    if (producers.delete("certificate")) {
      producers.add(options.certificateProducer ?? "certificate-reader");
    }
    for (const name of extra ?? []) {
      producers.add(name);
    }
    if (!producers.size) {
      producers.add(options.defaultProducer ?? "unattributed");
    }
    return [...producers].sort();
  };
  const findings = [];
  const add = (component, place, fields, extraProducers) => {
    findings.push({
      ...fields,
      ref: component["bom-ref"],
      component: component.name,
      file: place.file,
      line: place.line,
      enclosing: place.enclosing,
      sources: place.sources ?? [],
      callstack: framesOf(component),
      producers: producerNames(component, extraProducers),
    });
  };
  for (const component of components) {
    const properties = component.cryptoProperties ?? {};
    const algorithm = properties.algorithmProperties ?? {};
    let places = placesOf(component);
    if (properties.assetType === "algorithm") {
      let extra;
      if (places.every((place) => !place.file)) {
        const referred = protocolPlaces.get(component["bom-ref"]);
        if (referred?.length) {
          places = referred;
          extra = ["config"];
        }
      }
      for (const place of uniquePlaces(places)) {
        add(
          component,
          place,
          {
            kind: "algorithm",
            name: component.name,
            canonical: canonicalName(component.name),
            oid: properties.oid,
            parameterSet: algorithm.parameterSetIdentifier,
            curve: canonicalCurve(algorithm.ellipticCurve ?? algorithm.curve),
            functions: place.functions?.length
              ? place.functions
              : list(algorithm.cryptoFunctions),
            quantumVulnerable: quantumVulnerableOf(component),
            transition: transitionOf(component),
          },
          extra,
        );
      }
      continue;
    }
    if (properties.assetType === "related-crypto-material") {
      const material = properties.relatedCryptoMaterialProperties ?? {};
      const keyType = KEY_TYPES.get(material.type);
      const algorithmRef =
        material.algorithmRef ??
        list(material.relatedCryptographicAssets).find(
          (entry) => entry.type === "algorithm",
        )?.ref;
      const algorithmName = nameOfRef(algorithmRef);
      const referenced =
        byRef.get(algorithmRef)?.cryptoProperties?.algorithmProperties ?? {};
      const kind =
        !keyType &&
        /pkcs12|jks|jceks|bks|keystore/iu.test(material.format ?? "")
          ? "keystore"
          : "key";
      for (const place of uniquePlaces(places)) {
        add(component, place, {
          kind,
          keyType,
          name: algorithmName,
          canonical: algorithmName ? canonicalName(algorithmName) : undefined,
          oid: undefined,
          size: material.size,
          curve: canonicalCurve(referenced.ellipticCurve ?? referenced.curve),
          functions: [],
        });
      }
      continue;
    }
    if (properties.assetType === "certificate") {
      const certificate = properties.certificateProperties ?? {};
      const related = list(certificate.relatedCryptographicAssets);
      const keyRef = related.find((entry) => entry.type === "publicKey")?.ref;
      const keyComponent = byRef.get(keyRef);
      const keyAlgorithm =
        nameOfRef(
          keyComponent?.cryptoProperties?.relatedCryptoMaterialProperties
            ?.algorithmRef,
        ) ?? keyComponent?.name;
      const signatureRef =
        related.find((entry) => entry.type === "algorithm")?.ref ??
        certificate.signatureAlgorithmRef;
      const name = subjectCommonName(certificate.subjectName) ?? component.name;
      for (const place of uniquePlaces(places)) {
        add(component, place, {
          kind: "certificate",
          name,
          canonical: name,
          subjectKey: keyAlgorithm ? canonicalName(keyAlgorithm) : undefined,
          signature: nameOfRef(signatureRef)
            ? canonicalName(nameOfRef(signatureRef))
            : undefined,
          functions: [],
        });
      }
      continue;
    }
    if (properties.assetType === "protocol") {
      const protocol = properties.protocolProperties ?? {};
      const seen = new Set();
      const settings = [];
      const push = (setting, value) => {
        const canonical = canonicalSetting(setting, value);
        const key = `${setting}:${canonical}`;
        if (canonical && !seen.has(key)) {
          seen.add(key);
          settings.push({ setting, value, canonical });
        }
      };
      for (const [property, setting] of SETTING_PROPERTIES) {
        for (const joined of propertyValues(component, property)) {
          for (const value of joined.split(",")) {
            push(setting, value.trim());
          }
        }
      }
      for (const suite of list(protocol.cipherSuites)) {
        push("cipher-suite", suite.name);
      }
      if (
        protocol.version &&
        !firstProperty(component, "cdx:crypto:tls:configuredVersions")
      ) {
        push("version", protocol.version);
      }
      // A protocol component states its settings once for a file, however
      // many directives it records as occurrences: the first one locates them.
      const perFile = new Map();
      for (const place of uniquePlaces(places)) {
        const first = perFile.get(place.file);
        if (
          !first ||
          (place.line ?? Number.POSITIVE_INFINITY) <
            (first.line ?? Number.POSITIVE_INFINITY)
        ) {
          perFile.set(place.file, place);
        }
      }
      for (const place of perFile.values()) {
        for (const { setting, value, canonical } of settings) {
          add(
            component,
            place,
            {
              kind: "protocol-setting",
              protocol: protocol.type,
              setting,
              name: value,
              canonical,
              functions: [],
            },
            ["config"].filter(
              () =>
                !producersOf(component).has("js") &&
                !producersOf(component).has("atom"),
            ),
          );
        }
      }
    }
  }
  return findings;
}
