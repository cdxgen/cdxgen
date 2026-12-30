/**
 * The Python algorithms that only atom's usages slice shows.
 *
 * A reachables slice has the calls that take part in a data flow. A digest
 * that is a class attribute, a cipher kept on `self` or a class that first gets
 * another name (`Algorithm = SHA256`) is in none, while the usages slice ties
 * each of these calls to the library's own name. It states no argument, so
 * an algorithm found here has a name and a line, and no key size.
 */
import {
  algorithmUsagesFromFlowNode,
  applyFlowAlgorithmProperties,
  attachAlgorithmFlowUsage,
  FLOW_CIPHER_MODES,
} from "./cbomutils.js";
import { ecPublicKeyFamily } from "./cryptoIdentity.js";
import { addCryptoComponents, CRYPTO_FUNCTIONS_ORDER } from "./cryptoMerge.js";
import {
  classAndMethod,
  LIBRARY_ROOTS,
  namedAlgorithm,
  operationsForPrimitive,
  pythonCryptoNode,
  pythonFlowContext,
  pythonOperationHints,
} from "./pythonCrypto.js";

const SOURCE_TYPE = "atom:crypto-usage";
const EC_KEY_OID = "1.2.840.10045.2.1";
const EC_KEY_REF = /^crypto\/algorithm\/EC-.+@1\.2\.840\.10045\.2\.1-/;
const EC_CURVE =
  /\.asymmetric\.ec\.(?:SEC[PT]\d+[KR]\d|Brainpool\w+)\.__init__$/;

// The parts of the libraries where a name is an algorithm. `modes.CTR` and
// `serialization.BestAvailableEncryption` are outside of them.
const ALGORITHM_MODULES = [
  "Crypto.Cipher.",
  "Crypto.Hash.",
  "Crypto.Protocol.KDF.",
  "Crypto.PublicKey.",
  "Cryptodome.Cipher.",
  "Cryptodome.Hash.",
  "Cryptodome.Protocol.KDF.",
  "Cryptodome.PublicKey.",
  "cryptography.hazmat.decrepit.ciphers.algorithms.",
  "cryptography.hazmat.primitives.asymmetric.",
  "cryptography.hazmat.primitives.ciphers.algorithms.",
  "cryptography.hazmat.primitives.hashes.",
  "cryptography.hazmat.primitives.kdf.",
  "hashlib.",
];
// The registry knows 3DES by mode only, and its reading of the bare name is CBC.
const TRIPLE_DES = /\.(?:TripleDES\.__init__|DES3\.new)$/;
// The methods of a module-like class (`SHA256.new()`, `RSA.generate()`) that
// name the algorithm the way a constructor does.
const CREATING_METHODS = new Set([
  "construct",
  "generate",
  "importKey",
  "import_key",
  "new",
]);

const isLibraryName = (name) =>
  typeof name === "string" &&
  name.includes(".") &&
  LIBRARY_ROOTS.has(name.slice(0, name.indexOf(".")));

const pushTo = (map, key, value) => {
  if (!map.has(key)) {
    map.set(key, []);
  }
  map.get(key).push(value);
};

const isClassName = (name) => /^[A-Z]/.test(name);

/**
 * The library's own name of what a call record calls, in the form of a flow
 * node's fullName, or undefined when the record does not tie it to a library.
 */
function calledName(usage, call) {
  if (isLibraryName(call.resolvedMethod)) {
    return call.resolvedMethod;
  }
  const target = usage.targetObj || {};
  let type = target.typeFullName;
  // An object a caller hands over (`self.hashlib`) gets the module's type too.
  const isModule =
    (type === "hashlib" || type === "hmac") &&
    usage.definedBy?.name === "import";
  if (!isLibraryName(type) && !isModule) {
    // `H = hashlib.sha512`: the variable has no type, its value has a name.
    type = call.position === -1 ? usage.definedBy?.name : undefined;
    if (!isLibraryName(type)) {
      return undefined;
    }
  }
  type = type.endsWith(".__init__") ? type.slice(0, -".__init__".length) : type;
  const last = type.slice(type.lastIndexOf(".") + 1);
  if (call.position === -1) {
    return isClassName(last) ? `${type}.__init__` : type;
  }
  if (call.position !== 0 || !call.callName) {
    return undefined;
  }
  // `library.SHA256()` calls a class of a module, `key.sign()` a method.
  return isClassName(call.callName) && !isClassName(last)
    ? `${type}.${call.callName}.__init__`
    : `${type}.${call.callName}`;
}

/**
 * The calls into a crypto library, as flow nodes grouped by function.
 *
 * @param {Object} usageSlice Usages slice of atom
 * @returns {Object[][]} One list of nodes per function
 */
function libraryCalls(usageSlice) {
  const nodes = new Map();
  // `def run(SHA256): SHA256()` calls its parameter, and atom resolves the
  // name to the import all the same.
  const parameterCalls = new Set();
  // The function around each call. A call through another name for a class is
  // tied to the library only in the records of the module.
  const functionAt = new Map();
  const siteOf = (slice, call) =>
    `${slice.fileName}:${call.lineNumber}:${call.columnNumber}`;
  for (const slice of usageSlice?.objectSlices || []) {
    if (!String(slice?.fileName || "").endsWith(".py")) {
      continue;
    }
    for (const usage of slice.usages || []) {
      const target = usage?.targetObj || {};
      const invoked = new Set(usage?.invokedCalls || []);
      for (const call of new Set([...(usage?.argToCalls || []), ...invoked])) {
        if (!call?.lineNumber) {
          continue;
        }
        const site = siteOf(slice, call);
        if (invoked.has(call)) {
          functionAt.set(site, slice.fullName);
        }
        if (
          target.label === "PARAM" &&
          call.position === -1 &&
          target.name === call.callName &&
          !isLibraryName(target.typeFullName)
        ) {
          parameterCalls.add(site);
          continue;
        }
        const fullName = calledName(usage, call);
        if (!fullName) {
          continue;
        }
        // `Cipher(key).encryptor()` is two calls at one place.
        const key = `${site}:${fullName}`;
        if (!nodes.has(key)) {
          nodes.set(key, {
            site,
            parentFileName: slice.fileName,
            lineNumber: call.lineNumber,
            columnNumber: call.columnNumber,
            fullName,
            code: callText(fullName),
          });
        }
      }
    }
  }
  const functions = new Map();
  for (const node of nodes.values()) {
    if (parameterCalls.has(node.site)) {
      continue;
    }
    const scope = functionAt.get(node.site);
    node.parentMethodName = scope?.split(".").at(-1);
    const key = `${node.parentFileName}|${scope}`;
    pushTo(functions, key, node);
  }
  return [...functions.values()];
}

// The call as the library names it. `**args` stands for the arguments, which
// the slice does not state.
function callText(fullName) {
  const { cls, method } = classAndMethod(fullName);
  const parts = fullName.split(".");
  return cls && !method
    ? `${cls}(**args)`
    : `${parts.at(-2)}.${parts.at(-1)}(**args)`;
}

/**
 * The cipher context of a function. Which cipher a mode on another line
 * belongs to is known only when the function has a single cipher.
 */
function functionContext(nodes) {
  const context = pythonFlowContext(nodes);
  const ciphers = nodes.filter(({ fullName }) =>
    /\.ciphers\.algorithms\.\w+\.__init__$/.test(fullName),
  );
  return {
    ...context,
    flowMode: ciphers.length === 1 ? context.flowMode : undefined,
    singleCipher: ciphers.length === 1,
  };
}

function algorithmsOf(node, context) {
  if (
    node.fullName.endsWith(".ciphers.Cipher.__init__") &&
    !context.singleCipher
  ) {
    return { usages: [] };
  }
  const stated = pythonCryptoNode(node, context);
  const { cls, method } = classAndMethod(node.fullName);
  if (
    stated.exclusive ||
    (cls && method && !CREATING_METHODS.has(method)) ||
    !ALGORITHM_MODULES.some((module) => node.fullName.startsWith(module))
  ) {
    return stated;
  }
  const mode =
    context.lineModes.get(`${node.parentFileName}:${node.lineNumber}`) ??
    context.flowMode;
  const read =
    TRIPLE_DES.test(node.fullName) && mode !== "CBC" && mode !== "ECB"
      ? [
          namedAlgorithm(mode ? `3DES-${mode}` : "3DES", "block-cipher", {
            mode: FLOW_CIPHER_MODES.has(mode?.toLowerCase())
              ? mode.toLowerCase()
              : undefined,
          }),
        ]
      : algorithmUsagesFromFlowNode(node.code, { mode: mode?.toLowerCase() });
  return {
    ...stated,
    usages: [
      ...stated.usages,
      ...read.filter(
        (usage) => !stated.usages.some((other) => other.ref === usage.ref),
      ),
    ],
  };
}

// A key made here is named by its curve, or by the ECDH call of its function.
const isPlainEcKey = (node) =>
  /\.asymmetric\.ec\.\w+_private_key$/.test(node.fullName);

const plainName = (name) => name.toLowerCase().replace(/[^a-z0-9]/g, "");

/**
 * Whether a flow already states the algorithm at this line, by the same name
 * or a fuller one (`RSA-3072` for `RSA`). AES is left out, because
 * foldUnsizedFlowAlgorithms compares its names.
 */
function statedByFlow(flowNames, usage, primitive) {
  return (flowNames || []).some(({ ref, name, curve }) => {
    if (ref === usage.ref) {
      return true;
    }
    if (usage.name === "ECDSA" || usage.name === "ECDH") {
      return curve && name.startsWith(`${usage.name}-`);
    }
    if (usage.name.startsWith("3DES")) {
      return /^(?:3DES|des-EDE)/i.test(name);
    }
    return (
      primitive !== "hash" &&
      !usage.name.startsWith("AES") &&
      !name.includes("Poly1305") &&
      plainName(name).startsWith(plainName(usage.name))
    );
  });
}

// What one function does with its elliptic curve keys.
function ecOperationsIn(nodes) {
  const operations = new Set();
  for (const { fullName } of nodes) {
    if (/\.asymmetric\.ec\.(?:ECDH\.__init__|\w+\.exchange)$/.test(fullName)) {
      operations.add("keyderive");
    } else if (/\.asymmetric\.ec\.\w+\.verify$/.test(fullName)) {
      operations.add("verify");
    } else if (
      /\.asymmetric\.ec\.(?:ECDSA\.__init__|\w+\.sign)$/.test(fullName)
    ) {
      operations.add("sign");
    }
  }
  return operations;
}

/**
 * What the functions of a project do with the keys of each elliptic curve, by
 * the line that names the curve. A key that leaves its function can be used
 * for anything (`builder.sign(key)` of a certificate), so the rest of the file
 * says nothing about it.
 */
function ecOperations(functions) {
  const byLine = new Map();
  for (const nodes of functions) {
    const curves = nodes.filter(({ fullName }) => EC_CURVE.test(fullName));
    const operations = curves.length ? ecOperationsIn(nodes) : new Set();
    for (const curve of curves) {
      byLine.set(`${curve.parentFileName}:${curve.lineNumber}`, operations);
    }
  }
  return byLine;
}

function addOperations(properties, operations) {
  const all = new Set([...(properties.cryptoFunctions || []), ...operations]);
  if (all.size) {
    properties.cryptoFunctions = CRYPTO_FUNCTIONS_ORDER.filter((operation) =>
      all.has(operation),
    );
  }
}

/**
 * Name an elliptic curve key by what the code does with it. One key identity
 * serves ECDSA and ECDH, and a flow that ends at the key does not show which.
 */
function applyEcUse(components, byLine) {
  for (const component of components) {
    if (!EC_KEY_REF.test(component["bom-ref"] || "")) {
      continue;
    }
    const properties = component.cryptoProperties?.algorithmProperties;
    if (!properties) {
      continue;
    }
    const operations = new Set(properties.cryptoFunctions);
    for (const { location, line } of component.evidence?.occurrences || []) {
      for (const operation of byLine.get(`${location}:${line}`) || []) {
        operations.add(operation);
      }
    }
    if (ecPublicKeyFamily(EC_KEY_OID, [...operations]) !== "ECDH") {
      continue;
    }
    component.name = component.name.replace(/^ECDSA(?=-)/, "ECDH");
    properties.algorithmFamily = "ECDH";
    properties.primitive = "key-agree";
    addOperations(properties, operations);
  }
}

/**
 * A flow that shows `key.encrypt()` and not where the key is made lists the
 * algorithm at the call. Drop that line once the usages slice has the place
 * where the same file makes the key.
 */
function dropRepeatedSightings(components, repeated, sightings) {
  const byRef = new Map(
    components.map((component) => [component["bom-ref"], component]),
  );
  const lineKey = ({ parentFileName, lineNumber }, ref) =>
    `${parentFileName}:${lineNumber}|${ref}`;
  const made = new Set(
    sightings
      .filter(({ viaMethod }) => !viaMethod)
      .flatMap(({ node, usages }) =>
        usages.map(({ ref }) => lineKey(node, ref)),
      ),
  );
  for (const { node, usages } of repeated) {
    for (const { ref } of usages) {
      const component = byRef.get(ref);
      const occurrences = component?.evidence?.occurrences || [];
      const isRepeat = ({ location, line }) =>
        location === node.parentFileName && line === node.lineNumber;
      if (
        made.has(lineKey(node, ref)) ||
        !occurrences.some(isRepeat) ||
        !occurrences.some(
          (occurrence) =>
            occurrence.location === node.parentFileName &&
            !isRepeat(occurrence),
        )
      ) {
        continue;
      }
      component.evidence.occurrences = occurrences.filter(
        (occurrence) => !isRepeat(occurrence),
      );
      const place = `${node.parentFileName}:${node.lineNumber}`;
      component.properties = component.properties?.filter(
        ({ name, value }) =>
          name !== "cdx:crypto:sourceLocation" ||
          (value !== place && !value.startsWith(`${place}:`)),
      );
    }
  }
}

function newComponent(usage) {
  return {
    type: "cryptographic-asset",
    name: usage.name,
    "bom-ref": usage.ref,
    cryptoProperties: {
      assetType: "algorithm",
      ...(usage.oid ? { oid: usage.oid } : {}),
    },
  };
}

/**
 * Add the algorithms of the usages slice that no flow states, and name each
 * elliptic curve key by its use.
 *
 * @param {Object} usageSlice Usages slice of atom
 * @param {Object[]} cryptoComponents Components read from the flows, changed
 *   in place
 * @param {Object} cryptoGeneratePurls Algorithm bom-refs by the purl that
 *   provides them, changed in place
 * @param {Object} purlImportsMap Import names by purl
 */
export function addPythonUsageCrypto(
  usageSlice,
  cryptoComponents,
  cryptoGeneratePurls = {},
  purlImportsMap = {},
) {
  const functions = libraryCalls(usageSlice);
  if (!functions.length) {
    return;
  }
  const flowsAt = new Map();
  const flowRefsIn = new Set();
  for (const component of cryptoComponents) {
    for (const { location, line } of component.evidence?.occurrences || []) {
      const key = `${location}:${line}`;
      pushTo(flowsAt, key, {
        ref: component["bom-ref"],
        name: component.name,
        curve: EC_KEY_REF.test(component["bom-ref"]),
      });
      flowRefsIn.add(`${location}|${component["bom-ref"]}`);
    }
  }
  const sightings = [];
  const ownerOperations = new Map();
  const constructed = new Set();
  for (const nodes of functions) {
    const context = functionContext(nodes);
    const namesEcKey =
      nodes.some(({ fullName }) => EC_CURVE.test(fullName)) ||
      ecPublicKeyFamily(EC_KEY_OID, [...ecOperationsIn(nodes)]) === "ECDH";
    for (const node of nodes) {
      if (namesEcKey && isPlainEcKey(node)) {
        continue;
      }
      const { usages, viaMethod, owner } = algorithmsOf(node, context);
      const operations = pythonOperationHints(node, owner);
      const ownerKey = owner && `${node.parentFileName}|${owner}`;
      if (ownerKey) {
        const known = ownerOperations.get(ownerKey) || new Set();
        for (const operation of operations) {
          known.add(operation);
        }
        ownerOperations.set(ownerKey, known);
        if (usages.length && !viaMethod) {
          constructed.add(ownerKey);
        }
      }
      sightings.push({ node, usages, viaMethod, ownerKey, operations });
    }
  }
  const found = new Map();
  const repeated = [];
  for (const sighting of sightings) {
    const { node, viaMethod, ownerKey } = sighting;
    // A call on an object repeats the algorithm its constructor names.
    if (viaMethod && constructed.has(ownerKey)) {
      repeated.push(sighting);
      continue;
    }
    for (const usage of sighting.usages) {
      if (viaMethod && flowRefsIn.has(`${node.parentFileName}|${usage.ref}`)) {
        continue;
      }
      let record = found.get(usage.ref);
      if (!record) {
        const component = newComponent(usage);
        record = {
          component,
          properties: applyFlowAlgorithmProperties(component, usage),
          operations: new Set(),
        };
      }
      const { component, properties } = record;
      if (
        statedByFlow(
          flowsAt.get(`${node.parentFileName}:${node.lineNumber}`),
          usage,
          properties.primitive,
        )
      ) {
        continue;
      }
      found.set(usage.ref, record);
      const operations = operationsForPrimitive(
        ownerOperations.get(ownerKey) ?? sighting.operations,
        properties.primitive,
      );
      for (const operation of operations) {
        record.operations.add(operation);
      }
      attachAlgorithmFlowUsage(component, {
        fileName: node.parentFileName,
        lineNumber: node.lineNumber,
        columnNumber: node.columnNumber,
        symbol: node.parentMethodName,
        sourceType: SOURCE_TYPE,
        primitive: usage.primitiveHint,
        operation: CRYPTO_FUNCTIONS_ORDER.find((fn) => operations.has(fn)),
      });
      const root = node.fullName.slice(0, node.fullName.indexOf("."));
      for (const [purl, imports] of Object.entries(purlImportsMap)) {
        if (
          purl.startsWith("pkg:pypi/") &&
          imports.some((name) => name.split(".")[0] === root)
        ) {
          cryptoGeneratePurls[purl] ??= new Set();
          cryptoGeneratePurls[purl].add(usage.ref);
        }
      }
    }
  }
  const flowComponents = new Map(
    cryptoComponents.map((component) => [component["bom-ref"], component]),
  );
  for (const [ref, { properties, operations }] of found) {
    // addCryptoComponents joins the places of two components, not their
    // operations.
    const target =
      flowComponents.get(ref)?.cryptoProperties?.algorithmProperties ??
      properties;
    addOperations(target, operations);
  }
  addCryptoComponents(
    cryptoComponents,
    [...found.values()].map(({ component }) => component),
  );
  dropRepeatedSightings(cryptoComponents, repeated, sightings);
  applyEcUse(cryptoComponents, ecOperations(functions));
}
