/**
 * CryptoKit and CommonCrypto algorithm components from a Swift semantics
 * slice (#4954). Atom has no Swift frontend, so no crypto flow ever reaches
 * the evinser for Swift; the semantics slice the evinser already builds
 * (via sourcekitten) carries every referenced symbol's compiler-resolved
 * USR and the lines it is used on. This module reads that slice: Swift
 * USRs decode to their module path (`s:9CryptoKit8InsecureO3MD5V` is
 * CryptoKit.Insecure.MD5), and CommonCrypto C symbols (`c:@F@CCCrypt`,
 * `c:@Ea@kCCAlgorithmDES`) resolve against the enum cases passed to the
 * same call (`CCCrypt` is meaningless without its algorithm and options).
 *
 * Only sized registry identities are emitted: a generic AES.GCM with no
 * key size anywhere in the slice yields nothing rather than a guessed
 * parameter set. Occurrences carry the slice's file and line, relativized
 * against the project path.
 */

import { readFileSync, realpathSync } from "node:fs";
import { basename, isAbsolute, join, relative, resolve, sep } from "node:path";

import { dirNameStr } from "../core/paths.js";
import { applyAlgorithmProperties } from "./cryptoAlgorithmFamily.js";
import {
  applyEcPublicKeyFamily,
  buildAlgorithmBomRef,
  canonicalAlgorithm,
} from "./cryptoIdentity.js";
import { registryNameOfOidName } from "./cryptoRegistryNames.js";
import { appendUniqueProperty } from "./depsUtils.js";
import { createOccurrenceEvidence } from "./evidenceUtils.js";

const cryptoOids = JSON.parse(
  readFileSync(join(dirNameStr, "data", "crypto-oid.json"), "utf-8"),
);

/**
 * The length-prefixed segments of a Swift USR (`9CryptoKit`, `8Insecure`,
 * `3MD5`): each segment is read by its declared length, and the kind
 * letters between segments are skipped by scanning to the next length.
 *
 * @param {string} usr Symbol USR
 * @returns {string[]} Decoded name segments in order
 */
export function swiftUsrSegments(usr) {
  const segments = [];
  let index = 2; // skip "s:"
  while (index < usr.length) {
    if (usr[index] < "0" || usr[index] > "9") {
      index++;
      continue;
    }
    let length = 0;
    while (index < usr.length && usr[index] >= "0" && usr[index] <= "9") {
      length = length * 10 + Number(usr[index]);
      index++;
    }
    if (length === 0 || index + length > usr.length) {
      break;
    }
    segments.push(usr.slice(index, index + length));
    index += length;
  }
  return segments;
}

// Whether a USR names something written in Swift. A C declaration that Swift
// imports has a `c:` USR, or an `s:So` one for a type the importer renamed.
function isSwiftDeclaration(usr) {
  return (
    typeof usr === "string" && usr.startsWith("s:") && !usr.startsWith("s:So")
  );
}

function occurrenceFile(file, projectDirs) {
  if (!isAbsolute(file)) {
    return file;
  }
  for (const projectDir of projectDirs) {
    const rel = relative(projectDir, file);
    if (
      rel &&
      rel !== ".." &&
      !rel.startsWith(`..${sep}`) &&
      !isAbsolute(rel)
    ) {
      return rel;
    }
  }
  return basename(file);
}

function projectDirsOf(projectPath) {
  const dirs = [];
  if (projectPath) {
    const resolved = resolve(projectPath);
    dirs.push(resolved);
    try {
      dirs.push(realpathSync(resolved));
    } catch {
      // another host's path
    }
  }
  return dirs;
}

function algorithmComponent(spec, location, line, source) {
  const oid = spec.oid || cryptoOids[spec.tableName]?.oid;
  if (!oid) {
    return undefined;
  }
  const identity = canonicalAlgorithm({
    oid,
    curve: spec.curve,
    parameterSet: spec.parameterSetIdentifier,
    keyBits:
      typeof spec.parameterSetIdentifier === "string" &&
      /^\d+$/.test(spec.parameterSetIdentifier)
        ? Number(spec.parameterSetIdentifier)
        : undefined,
  });
  if (!identity) {
    return undefined;
  }
  const component = {
    type: "cryptographic-asset",
    name: identity.name,
    "bom-ref":
      identity.bomRef ||
      buildAlgorithmBomRef(identity.name, oid, spec.parameterSetIdentifier),
    cryptoProperties: {
      assetType: "algorithm",
      oid,
    },
    evidence: {
      occurrences: [
        createOccurrenceEvidence(location, {
          line,
          symbol: source,
        }),
      ],
    },
    properties: [],
  };
  applyAlgorithmProperties(component, {
    name: identity.name,
    primitive: spec.primitive,
    curve: spec.curve,
  });
  if (spec.curve && spec.operations) {
    applyEcPublicKeyFamily(component, spec.operations);
  }
  const algoProps = component.cryptoProperties.algorithmProperties;
  if (spec.mode) {
    algoProps.mode = spec.mode;
  }
  if (spec.padding) {
    algoProps.padding = spec.padding;
  }
  if (spec.parameterSetIdentifier) {
    algoProps.parameterSetIdentifier = spec.parameterSetIdentifier;
  }
  if (spec.cryptoFunctions?.length) {
    algoProps.cryptoFunctions = spec.cryptoFunctions;
  }
  appendUniqueProperty(
    component.properties,
    "cdx:crypto:sourceLocation",
    `${location}:${line}`,
  );
  appendUniqueProperty(
    component.properties,
    "cdx:crypto:sourceType",
    "swift-semantics",
  );
  if (spec.padding) {
    appendUniqueProperty(
      component.properties,
      "cdx:crypto:padding",
      spec.padding,
    );
  }
  return component;
}

function swiftModuleSpecs(segments) {
  const [moduleName, second, third] = segments;
  if (moduleName !== "CryptoKit") {
    return [];
  }
  if (second === "Insecure" && third === "MD5") {
    return [{ tableName: "md5", cryptoFunctions: ["digest"] }];
  }
  if (second === "Insecure" && third === "SHA1") {
    return [{ tableName: "sha-1", cryptoFunctions: ["digest"] }];
  }
  if (/^SHA(256|384|512)$/.test(second || "")) {
    return [
      {
        tableName: `sha-${second.slice(3)}`,
        cryptoFunctions: ["digest"],
      },
    ];
  }
  if (second === "ChaChaPoly") {
    return [
      {
        tableName: "chaCha20Poly1305",
        cryptoFunctions: ["encrypt", "decrypt"],
      },
    ];
  }
  if (second === "Curve25519" && third === "KeyAgreement") {
    return [
      {
        oid: "1.3.101.110",
        cryptoFunctions: ["keygen", "keyderive"],
      },
    ];
  }
  if (second === "Curve25519" && third === "Signing") {
    return [{ oid: "1.3.101.112", cryptoFunctions: ["keygen", "sign"] }];
  }
  const curveMatch = /^(P256|P384|P521)$/.exec(second || "");
  if (curveMatch && third === "KeyAgreement") {
    return [
      {
        oid: "1.2.840.10045.2.1",
        curve: `P-${curveMatch[1].slice(1)}`,
        operations: ["keyderive"],
        cryptoFunctions: ["keygen", "keyderive"],
      },
    ];
  }
  if (curveMatch) {
    return [
      {
        oid: "1.2.840.10045.2.1",
        curve: `P-${curveMatch[1].slice(1)}`,
        cryptoFunctions: ["keygen"],
      },
    ];
  }
  // AES.GCM and HKDF name their parameter set in generic
  // arguments the segment decode cannot state honestly; no sized identity
  // is guessed for them.
  return [];
}

// The CryptoKit hash types and the digest and HMAC entries they select.
const CRYPTOKIT_HASHES = new Map([
  ["Insecure.MD5", { digest: "md5", hmac: "hmacMD5" }],
  ["Insecure.SHA1", { digest: "sha-1", hmac: "hmacWithSHA1" }],
  ["SHA256", { digest: "sha-256", hmac: "hmacWithSHA256" }],
  ["SHA384", { digest: "sha-384", hmac: "hmacWithSHA384" }],
  ["SHA512", { digest: "sha-512", hmac: "hmacWithSHA512" }],
]);

function cryptoKitHashKey(segments) {
  const [moduleName, second, third] = segments;
  if (moduleName !== "CryptoKit") {
    return undefined;
  }
  const key = second === "Insecure" ? `Insecure.${third}` : second;
  return CRYPTOKIT_HASHES.has(key) ? key : undefined;
}

// The CommonCrypto cipher algorithm enums. kCCAlgorithmAES128 is the AES
// block size, not a key size: it is the same constant as kCCAlgorithmAES,
// and the key size comes from the kCCKeySizeAES* argument.
const CC_CIPHER_ALGORITHMS = new Map([
  ["kCCAlgorithmAES", "aes"],
  ["kCCAlgorithmAES128", "aes"],
  ["kCCAlgorithmDES", "des"],
  ["kCCAlgorithm3DES", "3des"],
  ["kCCAlgorithmCAST", "cast5"],
  ["kCCAlgorithmRC4", "rc4"],
  ["kCCAlgorithmRC2", "rc2"],
  ["kCCAlgorithmBlowfish", "bfish"],
]);

const CC_AES_KEY_SIZES = new Map([
  ["kCCKeySizeAES128", 128],
  ["kCCKeySizeAES192", 192],
  ["kCCKeySizeAES256", 256],
]);

// The kCCMode enums of CCCryptorCreateWithMode. kCCModeCFB is CFB with a
// full-block segment; kCCModeCFB8 has no registry entry of its own.
const CC_MODES = new Map([
  ["kCCModeECB", "ecb"],
  ["kCCModeCBC", "cbc"],
  ["kCCModeCFB", "cfb"],
  ["kCCModeCFB8", "cfb8"],
  ["kCCModeCTR", "ctr"],
  ["kCCModeOFB", "ofb"],
  ["kCCModeXTS", "xts"],
]);

const CC_HMAC_TABLES = new Map([
  ["kCCHmacAlgMD5", "hmacMD5"],
  ["kCCHmacAlgSHA1", "hmacWithSHA1"],
  ["kCCHmacAlgSHA224", "hmacWithSHA224"],
  ["kCCHmacAlgSHA256", "hmacWithSHA256"],
  ["kCCHmacAlgSHA384", "hmacWithSHA384"],
  ["kCCHmacAlgSHA512", "hmacWithSHA512"],
]);

// `kCCPRFHmacAlgSHA256`, the pseudorandom function of CCKeyDerivationPBKDF.
const CC_PRF_PREFIX = "kCCPRFHmacAlg";

const CC_DIGEST_TABLES = new Map([
  ["MD5", "md5"],
  ["SHA1", "sha-1"],
  ["SHA224", "sha-224"],
  ["SHA256", "sha-256"],
  ["SHA384", "sha-384"],
  ["SHA512", "sha-512"],
]);

// The one-shot digest functions and their streaming forms: CC_SHA256,
// CC_SHA256_Init, CC_SHA256_Update and CC_SHA256_Final all digest with
// SHA-256.
function ccDigestTable(name) {
  if (!name.startsWith("CC_")) {
    return undefined;
  }
  const parts = name.slice(3).split("_");
  if (
    parts.length > 2 ||
    (parts.length === 2 && !["Init", "Update", "Final"].includes(parts[1]))
  ) {
    return undefined;
  }
  return CC_DIGEST_TABLES.get(parts[0]);
}

// The calls whose arguments name the algorithm. CCCrypt, CCCryptorCreate
// and CCCryptorCreateFromData run CBC unless kCCOptionECBMode is given;
// CCCryptorCreateWithMode states its mode as a kCCMode argument.
const CC_OPTION_MODE_CALLS = new Set([
  "CCCrypt",
  "CCCryptorCreate",
  "CCCryptorCreateFromData",
]);
const CC_CALLS = new Set([
  ...CC_OPTION_MODE_CALLS,
  "CCCryptorCreateWithMode",
  "CCHmac",
  "CCHmacInit",
  "CCKeyDerivationPBKDF",
]);

// Lines a call's arguments may span: a call written one argument per line
// is common in Swift, and the next call ends the span sooner.
const MAX_CALL_LINES = 16;

function commonCryptoCipherSpecs(callName, argumentSymbols) {
  const specs = [];
  let mode;
  let padding;
  if (callName === "CCCryptorCreateWithMode") {
    const modeToken = argumentSymbols.find((name) => CC_MODES.has(name));
    mode = modeToken ? CC_MODES.get(modeToken) : undefined;
    if (argumentSymbols.includes("ccPKCS7Padding")) {
      padding = "pkcs7";
    } else if (argumentSymbols.includes("ccNoPadding")) {
      padding = "raw";
    }
  } else {
    mode = argumentSymbols.includes("kCCOptionECBMode") ? "ecb" : "cbc";
    if (argumentSymbols.includes("kCCOptionPKCS7Padding")) {
      padding = "pkcs7";
    }
  }
  const keySizeToken = argumentSymbols.find((name) =>
    CC_AES_KEY_SIZES.has(name),
  );
  const aesKeyBits = keySizeToken
    ? CC_AES_KEY_SIZES.get(keySizeToken)
    : undefined;
  const families = new Set(
    argumentSymbols
      .map((name) => CC_CIPHER_ALGORITHMS.get(name))
      .filter(Boolean),
  );
  const cryptoFunctions = ["encrypt", "decrypt"];
  for (const family of families) {
    if (family === "aes") {
      // The key size argument sizes the cipher; without it, or with a mode
      // the registry has no entry for, no sized identity can be named.
      if (aesKeyBits && mode) {
        specs.push({
          tableName: `aes${aesKeyBits}-${mode.toUpperCase()}`,
          mode,
          padding,
          cryptoFunctions,
        });
      }
    } else if (family === "3des") {
      if (mode === "ecb") {
        specs.push({
          tableName: "des-EDE",
          mode,
          padding,
          cryptoFunctions,
        });
      } else if (mode === "cbc" || !mode) {
        specs.push({
          tableName: "des-EDE3-CBC",
          mode,
          padding,
          cryptoFunctions,
        });
      }
    } else if (family === "rc4") {
      specs.push({ tableName: family, cryptoFunctions });
    } else {
      specs.push({
        tableName: family,
        mode: mode === "cfb8" ? undefined : mode,
        padding,
        cryptoFunctions,
      });
    }
  }
  return specs;
}

function commonCryptoCallSpecs(callName, argumentSymbols) {
  if (
    CC_OPTION_MODE_CALLS.has(callName) ||
    callName === "CCCryptorCreateWithMode"
  ) {
    return commonCryptoCipherSpecs(callName, argumentSymbols);
  }
  if (callName === "CCHmac" || callName === "CCHmacInit") {
    const algName = argumentSymbols.find((name) => CC_HMAC_TABLES.has(name));
    return algName
      ? [{ tableName: CC_HMAC_TABLES.get(algName), cryptoFunctions: ["tag"] }]
      : [];
  }
  if (callName === "CCKeyDerivationPBKDF") {
    // The pseudorandom function argument names the digest, which is the
    // parameter set of PBKDF2.
    const digests = argumentSymbols
      .filter((name) => name.startsWith(CC_PRF_PREFIX))
      .map((name) => CC_DIGEST_TABLES.get(name.slice(CC_PRF_PREFIX.length)))
      .filter(Boolean)
      .map((digest) => registryNameOfOidName(digest));
    return (digests.length ? digests : [undefined]).map(
      (parameterSetIdentifier) => ({
        tableName: "PBKDF2",
        parameterSetIdentifier,
        cryptoFunctions: ["keyderive"],
      }),
    );
  }
  return [];
}

/**
 * The CryptoKit and CommonCrypto algorithm components of a Swift semantics
 * slice (#4954), one per distinct algorithm identity, with an occurrence
 * per use line.
 *
 * @param {Object} semanticsSlice Parsed semantics slice
 * @param {string} [projectPath] Scan root the slice was taken from
 * @returns {Object[]} Algorithm cryptographic-asset components
 */
export function collectSwiftCryptoComponents(semanticsSlice, projectPath) {
  const fileIndexes = semanticsSlice?.fileIndexes || {};
  const projectDirs = projectDirsOf(semanticsSlice?.projectPath || projectPath);
  const byRef = new Map();
  const addSpecs = (specs, location, line, source) => {
    for (const spec of specs) {
      const component = algorithmComponent(spec, location, line, source);
      if (!component) {
        continue;
      }
      const ref = component["bom-ref"];
      const existing = byRef.get(ref);
      if (!existing) {
        byRef.set(ref, component);
        continue;
      }
      // The same identity sighted through a narrower symbol (the P256 type
      // itself, then its KeyAgreement nested type) merges into one
      // component: the narrower sighting's operations and functions win.
      if (spec.operations) {
        applyEcPublicKeyFamily(existing, spec.operations);
      }
      const existingProps = existing.cryptoProperties.algorithmProperties;
      if (spec.cryptoFunctions?.length) {
        existingProps.cryptoFunctions = [
          ...new Set([
            ...(existingProps.cryptoFunctions || []),
            ...spec.cryptoFunctions,
          ]),
        ];
      }
      const seenLines = new Set(
        (existing.evidence?.occurrences || []).map(
          (o) => `${o.location}:${o.line}`,
        ),
      );
      for (const occurrence of component.evidence?.occurrences || []) {
        if (!seenLines.has(`${occurrence.location}:${occurrence.line}`)) {
          existing.evidence.occurrences.push(occurrence);
        }
      }
    }
  };
  for (const [sliceFile, fileIndex] of Object.entries(fileIndexes)) {
    if (!fileIndex || typeof fileIndex !== "object") {
      continue;
    }
    const location = occurrenceFile(sliceFile, projectDirs);
    const obfuscated = fileIndex.obfuscatedSymbols || {};
    const symbolLocations = fileIndex.symbolLocations || {};
    const symbolsByLine = new Map();
    const addSymbolLine = (line, name) => {
      if (typeof line !== "number") {
        return;
      }
      if (!symbolsByLine.has(line)) {
        symbolsByLine.set(line, new Set());
      }
      symbolsByLine.get(line).add(name);
    };
    // Names a Swift module declares. CommonCrypto is a C library, so a Swift
    // function called CC_SHA1 is not its CC_SHA1.
    const swiftNames = new Set();
    // The CryptoKit types used on each line, by display name and decoded
    // module path.
    const cryptoKitByLine = new Map();
    for (const [displayName, usr] of Object.entries(obfuscated)) {
      const lines = symbolLocations[displayName] || symbolLocations[usr];
      if (!Array.isArray(lines)) {
        continue;
      }
      if (isSwiftDeclaration(usr)) {
        swiftNames.add(displayName).add(usr);
      } else {
        for (const line of lines) {
          addSymbolLine(line, displayName.split("(")[0]);
        }
      }
      if (typeof usr === "string" && usr.startsWith("s:")) {
        const segments = swiftUsrSegments(usr);
        for (const line of lines) {
          if (!cryptoKitByLine.has(line)) {
            cryptoKitByLine.set(line, []);
          }
          cryptoKitByLine.get(line).push({ displayName, segments });
        }
      }
    }
    for (const [displayName, lines] of Object.entries(symbolLocations)) {
      if (!Array.isArray(lines) || swiftNames.has(displayName)) {
        continue;
      }
      const shortName = (
        displayName.includes("@") ? displayName.split("@").pop() : displayName
      ).split("(")[0];
      for (const line of lines) {
        addSymbolLine(line, shortName);
      }
    }
    // CryptoKit: `HMAC<SHA256>` names one HMAC, not a SHA-256 digest beside
    // it, so a hash type on a line that uses HMAC selects the HMAC entry.
    for (const [line, uses] of cryptoKitByLine) {
      const usesHmac = uses.some(
        ({ segments }) => segments[0] === "CryptoKit" && segments[1] === "HMAC",
      );
      for (const { displayName, segments } of uses) {
        const hashKey = cryptoKitHashKey(segments);
        if (hashKey && usesHmac) {
          addSpecs(
            [
              {
                tableName: CRYPTOKIT_HASHES.get(hashKey).hmac,
                cryptoFunctions: ["tag"],
              },
            ],
            location,
            line,
            "HMAC",
          );
          continue;
        }
        const specs = swiftModuleSpecs(segments);
        if (specs.length) {
          addSpecs(specs, location, line, displayName);
        }
      }
    }
    // CommonCrypto: a call means what its argument enums say. The
    // arguments of a call written over several lines are the symbols from
    // the call's line up to the next call, bounded.
    const lines = [...symbolsByLine.keys()].sort((a, b) => a - b);
    const callLines = lines.filter((line) =>
      [...symbolsByLine.get(line)].some((name) => CC_CALLS.has(name)),
    );
    callLines.forEach((callLine, callIndex) => {
      const nextCallLine = callLines[callIndex + 1] ?? Number.POSITIVE_INFINITY;
      const lastLine = Math.min(nextCallLine - 1, callLine + MAX_CALL_LINES);
      const argumentSymbols = [];
      for (const line of lines) {
        if (line >= callLine && line <= lastLine) {
          argumentSymbols.push(...symbolsByLine.get(line));
        }
      }
      for (const callName of symbolsByLine.get(callLine)) {
        if (!CC_CALLS.has(callName)) {
          continue;
        }
        addSpecs(
          commonCryptoCallSpecs(callName, argumentSymbols),
          location,
          callLine,
          callName,
        );
      }
    });
    for (const line of lines) {
      for (const name of symbolsByLine.get(line)) {
        const digestTable = ccDigestTable(name);
        if (digestTable) {
          addSpecs(
            [{ tableName: digestTable, cryptoFunctions: ["digest"] }],
            location,
            line,
            name,
          );
        }
      }
    }
  }
  return [...byRef.values()].sort((a, b) =>
    a["bom-ref"] < b["bom-ref"] ? -1 : a["bom-ref"] > b["bom-ref"] ? 1 : 0,
  );
}
