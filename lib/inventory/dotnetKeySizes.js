// The key sizes and curves dosai states for C#, Visual Basic and F# source.
//
// dosai has no field for either (https://github.com/owasp-dep-scan/dosai/issues/204
// asks for one). An operation carries the text of its call
// (`RSA.Create(1024)`), and a DOSAI-CRYPTO-WEAK-KEY-SIZE finding states a
// number in its summary. The size of a good key is only in the call.

import { resolveEllipticCurve } from "./cryptoAlgorithmFamily.js";
import { curveInfo } from "./ecCurves.js";

const CRYPTOGRAPHY_NAMESPACE = "System.Security.Cryptography.";

// The types that create a key, by what sizes their keys.
const KEY_TYPES = new Map([
  ["RSA", "rsa"],
  ["RSACng", "rsa"],
  ["RSACryptoServiceProvider", "rsa"],
  ["RSAOpenSsl", "rsa"],
  ["DSA", "dsa"],
  ["DSACng", "dsa"],
  ["DSACryptoServiceProvider", "dsa"],
  ["DSAOpenSsl", "dsa"],
  ["ECDsa", "ec"],
  ["ECDsaCng", "ec"],
  ["ECDsaOpenSsl", "ec"],
  ["ECDiffieHellman", "ec"],
  ["ECDiffieHellmanCng", "ec"],
  ["ECDiffieHellmanOpenSsl", "ec"],
]);
// The abstract types have a Create factory and no public constructor.
const FACTORY_TYPES = new Set(["RSA", "DSA", "ECDsa", "ECDiffieHellman"]);

const FAMILY_BY_OID = new Map([
  ["1.2.840.113549.1.1.1", "rsa"],
  ["2.5.8.1.1", "rsa"],
  ["1.2.840.10040.4.1", "dsa"],
  ["1.2.840.10045.2.1", "ec"],
  ["1.3.132.1.12", "ec"],
]);

// The size parameter of the constructors and factories above.
const SIZE_PARAMETERS = new Set(["keysizeinbits", "dwkeysize", "keysize"]);
const INTEGER_TYPES = new Set(["int", "Integer", "System.Int32"]);

// ECDsaCng and ECDiffieHellmanCng take these three sizes and use the NIST
// curve of that size (CngAlgorithm.ECDsaP256 and its siblings).
const CNG_CURVES = new Map([
  [256, "P-256"],
  [384, "P-384"],
  [521, "P-521"],
]);

// .NET rejects a shorter RSA or DSA key, and 0 asks RSACryptoServiceProvider
// for its default size.
const MIN_MODULUS_BITS = 384;
const MAX_MODULUS_BITS = 16384;

const KEY_SIZE_RULE = "DOSAI-CRYPTO-WEAK-KEY-SIZE";
const KEY_SIZE_SUMMARY = /^(\w+) key size (\d{1,6}) bits is below \d+/;
const CURVE_SUMMARY = /^An elliptic curve below \d+ bits/;
// Below this size an elliptic-curve key is weak (SP 800-57 Part 1, Table 2).
const MIN_CURVE_BITS = 224;

/**
 * The kind of key an algorithm OID names.
 *
 * @param {string} oid Algorithm OID
 * @returns {"rsa"|"dsa"|"ec"|undefined} The kind, or undefined for any other algorithm
 */
export function dotnetKeyFamily(oid) {
  return FAMILY_BY_OID.get(oid);
}

const pathOf = (location) => String(location?.Path || "").replaceAll("\\", "/");

function modulusBits(value) {
  return value >= MIN_MODULUS_BITS && value <= MAX_MODULUS_BITS
    ? value
    : undefined;
}

// The code with the content of its strings and comments blanked, so that the
// offsets stay the same. dosai joins the lines of a call, which hides where a
// line comment ends, so everything after one is dropped.
function blankTextAndComments(code, isVisualBasic) {
  let out = "";
  let i = 0;
  while (i < code.length) {
    if (code.startsWith(isVisualBasic ? "'" : "//", i)) {
      break;
    }
    const blockEnd = code.startsWith("/*", i)
      ? "*/"
      : code.startsWith("(*", i)
        ? "*)"
        : undefined;
    if (blockEnd) {
      const end = code.indexOf(blockEnd, i + 2);
      if (end === -1) {
        break;
      }
      out += " ".repeat(end + 2 - i);
      i = end + 2;
      continue;
    }
    if (code[i] !== '"') {
      out += code[i++];
      continue;
    }
    // Visual Basic, raw and verbatim strings have no backslash escapes. A
    // doubled quote in one reads as two strings side by side.
    const raw = !isVisualBasic && code.startsWith('"""', i);
    const verbatim =
      isVisualBasic || raw || code[i - 1] === "@" || code[i - 2] === "@";
    const quote = raw ? '"""' : '"';
    let end = i + quote.length;
    while (end < code.length && !code.startsWith(quote, end)) {
      end += !verbatim && code[end] === "\\" ? 2 : 1;
    }
    if (end >= code.length) {
      break;
    }
    out += `"${" ".repeat(end + quote.length - i - 2)}"`;
    i = end + quote.length;
  }
  return out;
}

// The arguments of the call whose bracket opens at `open`, and the text after
// it. Undefined when the call is cut off.
function callArguments(code, blanked, open) {
  const args = [];
  let depth = 0;
  let start = open + 1;
  for (let i = open; i < blanked.length; i++) {
    const ch = blanked[i];
    if ("([{".includes(ch)) {
      depth++;
    } else if (")]}".includes(ch)) {
      depth--;
    }
    if (depth === 0 || (depth === 1 && ch === ",")) {
      const text = blanked.slice(start, i);
      if (text.trim()) {
        // The separator of a named argument is `:` in C#, `:=` in Visual
        // Basic and `=` in F#.
        const name = /^\s*(\w+)\s*(?::=|:(?!:)|=)/.exec(text);
        const from = start + (name ? name[0].length : 0);
        args.push({
          name: name?.[1].toLowerCase(),
          text: blanked.slice(from, i).trim(),
          source: code.slice(from, i).trim(),
        });
      }
      start = i + 1;
      if (depth === 0) {
        return { args, rest: blanked.slice(i + 1) };
      }
    }
  }
  return undefined;
}

// The value of an argument that is one decimal number and nothing else.
// `1024 * 4` or `strong ? 4096 : 1024` states no size that can be read.
function decimalLiteral(text) {
  return /^\d[\d_]{0,8}$/.test(text)
    ? Number(text.replaceAll("_", ""))
    : undefined;
}

// The size an object initializer sets (`new RSACng(1024) { KeySize = 4096 }`)
// replaces the one of the constructor.
function initializerSize(rest) {
  if (!/^\s*(?:\{|With\b)/i.test(rest) || !/\bKeySize\s*=/.test(rest)) {
    return undefined;
  }
  const value = /\bKeySize\s*=\s*(\d[\d_]{0,8})\s*[,}]/.exec(rest);
  return { size: value ? decimalLiteral(value[1]) : undefined };
}

const CURVE_BY_NAME = /^(?:[\w.:]+\.)?NamedCurves\.(\w+)$/;
const CURVE_BY_FACTORY =
  /^(?:[\w.:]+\.)?CreateFrom(?:FriendlyName|Value|Oid)\s*\(\s*(?:(?:new\s+)?[\w.:]+\s*\(\s*)?"([\w.-]+)"\s*(?:,[^()]*)?[\s)]+$/i;

/**
 * The curve an argument of the .NET type ECCurve names, in the context of
 * canonicalAlgorithm.
 *
 * @param {string} text Source of the argument
 * @returns {{curve?: string, curveOid?: string}|undefined} The curve, or undefined when the text names no known one
 */
export function dotnetCurve(text) {
  const name = (CURVE_BY_NAME.exec(text) || CURVE_BY_FACTORY.exec(text))?.[1];
  if (!name) {
    return undefined;
  }
  if (/^\d+(?:\.\d+)+$/.test(name)) {
    return curveInfo(name) ? { curveOid: name } : undefined;
  }
  // Windows also names the NIST curves by their CNG algorithm.
  const cng = /^ECD(?:SA|H)_P(\d{3})$/i.exec(name);
  const known = resolveEllipticCurve(cng ? `P-${cng[1]}` : name).ellipticCurve;
  return known ? { curve: known.slice(known.indexOf("/") + 1) } : undefined;
}

// What one creating call states. `integerFirst` is whether the first
// parameter is an integer, or undefined when the overload is not known.
function readCreatingCall(type, code, blanked, open, integerFirst) {
  const family = KEY_TYPES.get(type);
  const call =
    open === -1
      ? { args: [], rest: blanked.slice(Math.max(0, blanked.indexOf("{"))) }
      : callArguments(code, blanked, open);
  if (!call) {
    return undefined;
  }
  const initializer = initializerSize(call.rest);
  const sized = call.args.find((arg) => SIZE_PARAMETERS.has(arg.name));
  const first = call.args[0]?.name ? undefined : call.args[0];
  let size =
    integerFirst === false
      ? undefined
      : decimalLiteral((sized || first)?.text || "");
  if (initializer) {
    size = initializer.size;
  }
  if (family !== "ec") {
    const keyBits = modulusBits(size);
    return keyBits ? { keyBits } : undefined;
  }
  if (initializer) {
    return undefined;
  }
  if (size !== undefined) {
    const curve = type.endsWith("Cng") ? CNG_CURVES.get(size) : undefined;
    return curve ? { curve } : undefined;
  }
  // A curve can only be the first argument; a second one is the key of
  // another party or a hash.
  const curveArg =
    call.args.find((arg) => arg.name === "curve") || call.args[0];
  return curveArg ? dotnetCurve(curveArg.source) : undefined;
}

// The type and first parameter of `System.Security.Cryptography.RSA.Create(int)`
// or `System.Security.Cryptography.RSACng..ctor(int)`.
function creatingSymbol(symbol) {
  const text = String(symbol || "");
  const open = text.indexOf("(");
  if (open === -1 || !text.startsWith(CRYPTOGRAPHY_NAMESPACE)) {
    return undefined;
  }
  const member = text.slice(CRYPTOGRAPHY_NAMESPACE.length, open);
  const dot = member.indexOf(".");
  const type = member.slice(0, dot);
  const creates = FACTORY_TYPES.has(type)
    ? member.slice(dot) === ".Create"
    : member.slice(dot) === "..ctor";
  if (!KEY_TYPES.has(type) || !creates) {
    return undefined;
  }
  const first = text
    .slice(open + 1)
    .split(/[,)]/)[0]
    .trim();
  return { type, integerFirst: INTEGER_TYPES.has(first) };
}

// The creating calls written out in a text. With `receiverOnly` a call counts
// only at the start, as in `RSA.Create(1024).SignData(data)`: one inside the
// arguments makes another key.
function writtenCreatingCalls(code, blanked, receiverOnly) {
  const calls = [];
  for (const match of blanked.matchAll(/[A-Za-z_]\w*/g)) {
    const type = match[0];
    if (!KEY_TYPES.has(type)) {
      continue;
    }
    const before = blanked.slice(0, match.index);
    const qualifier = /[\w.:]*$/.exec(before)[0].replace(/^global::/, "");
    if (qualifier && qualifier !== CRYPTOGRAPHY_NAMESPACE) {
      continue;
    }
    if (receiverOnly && !/^[\s(]*(?:new\s+)?[\w.:]*$/i.test(before)) {
      continue;
    }
    const after = blanked.slice(match.index + type.length);
    const opening = (
      FACTORY_TYPES.has(type) ? /^\s*\.\s*Create\s*\(/ : /^\s*\(/
    ).exec(after);
    if (opening) {
      calls.push({
        type,
        open: match.index + type.length + opening[0].length - 1,
      });
    }
  }
  return calls.map(({ type, open }) => ({
    family: KEY_TYPES.get(type),
    stated: readCreatingCall(type, code, blanked, open),
  }));
}

/**
 * The key size or curve the call of a dosai operation states.
 *
 * Only the size argument of a constructor or factory that creates a key is
 * read, and only when it is a plain number. A call whose size is a variable,
 * an expression or cut off states nothing.
 *
 * @param {Object} operation dosai CryptoOperation
 * @param {"rsa"|"dsa"|"ec"} family The kind of key the operation uses
 * @returns {{keyBits?: number, curve?: string, curveOid?: string}|undefined} Context for canonicalAlgorithm
 */
export function statedDotnetKey(operation, family) {
  const code = String(operation?.Code || "");
  if (!code || !family) {
    return undefined;
  }
  const path = pathOf(operation.Location);
  const blanked = blankTextAndComments(code, /\.vb$/i.test(path));
  const creating = creatingSymbol(operation.Symbol);
  if (creating) {
    // The symbol names the call that the whole text is, so an alias, a
    // `using static` and a target-typed `new(1024)` read the same.
    const brace = blanked.indexOf("{");
    const open = blanked.indexOf("(");
    return KEY_TYPES.get(creating.type) === family
      ? readCreatingCall(
          creating.type,
          code,
          blanked,
          brace !== -1 && brace < open ? -1 : open,
          creating.integerFirst,
        )
      : undefined;
  }
  // dosai resolves the calls of C# and Visual Basic, so one it does not
  // resolve is not to a .NET type: a class of the project can also be named
  // RSA. It resolves none of F#, where the text is a whole line.
  const resolved = String(operation.Symbol || "").startsWith(
    CRYPTOGRAPHY_NAMESPACE,
  );
  if (!resolved && !/\.fsx?$/i.test(path)) {
    return undefined;
  }
  const calls = writtenCreatingCalls(code, blanked, resolved).filter(
    (call) => call.family === family,
  );
  const stated = new Set(calls.map((call) => JSON.stringify(call.stated)));
  return stated.size === 1 ? calls[0].stated : undefined;
}

/**
 * What a weak-key-size finding of dosai says about the key.
 *
 * dosai compares `ecdsa.KeySize = 256` with the 2048 bits an RSA key needs
 * (https://github.com/owasp-dep-scan/dosai/issues/206), so the finding for an
 * elliptic-curve key of 224 bits or more is `wrong`.
 *
 * @param {Object} finding dosai CryptoFinding
 * @returns {{family?: string, keyBits?: number, wrong?: boolean}|undefined} The key, or undefined for another finding
 */
export function weakKeyFinding(finding) {
  if (finding?.RuleId !== KEY_SIZE_RULE) {
    return undefined;
  }
  const summary = String(finding.Summary || "");
  if (CURVE_SUMMARY.test(summary)) {
    return { family: "ec" };
  }
  const match = KEY_SIZE_SUMMARY.exec(summary);
  if (!match) {
    return {};
  }
  const family = KEY_TYPES.get(match[1]);
  const keyBits = Number(match[2]);
  return family === "ec" && keyBits >= MIN_CURVE_BITS
    ? { family, keyBits, wrong: true }
    : { family, keyBits };
}

const siteOf = (record) =>
  `${pathOf(record.Location)}:${record.Location?.LineNumber}`;

// The operations a finding about an RSA or DSA key is about: the ones it
// names, else the one on its line, else the only one that creates such a key
// before that line in the same method (`rsa.KeySize = 1024` stands after
// `RSA.Create()`). With two keys in the method it could be either.
function operationsOfFinding(finding, family, uses) {
  const named = new Set([
    ...(finding.OperationIds || []),
    ...(finding.SinkOperationIds || []),
  ]);
  const candidates = uses.filter((use) => use.family === family);
  if (named.size) {
    return candidates.filter((use) => named.has(use.operation.Id));
  }
  const site = siteOf(finding);
  const sameLine = candidates.filter((use) => use.site === site);
  if (sameLine.length || !finding.MethodId) {
    return sameLine;
  }
  const created = candidates.filter(
    ({ operation }) =>
      operation.MethodId === finding.MethodId &&
      pathOf(operation.Location) === pathOf(finding.Location) &&
      creatingSymbol(operation.Symbol),
  );
  return created.length === 1 &&
    created[0].operation.Location?.LineNumber <= finding.Location?.LineNumber
    ? created
    : [];
}

/**
 * The key size or curve of each dosai asset and operation that has one, and
 * the operations each weak-key-size finding belongs to.
 *
 * A size in the code of a call wins over the number in a finding, because
 * dosai keeps one operation and one finding for each line, whichever of its
 * calls they came from. An asset has no code, so it takes what the operations
 * of its algorithm on the same line agree on.
 *
 * @param {Object} report dosai crypto report
 * @param {(name: string) => string|undefined} familyOf Kind of key an algorithm name of dosai stands for
 * @returns {{keys: Map<string, {keyBits?: number, curve?: string, curveOid?: string}>, findingOperations: Map<Object, string[]>}} Keys by dosai Id, and operation Ids by finding
 */
export function dotnetKeys(report, familyOf) {
  const uses = [];
  for (const operation of report?.Operations || []) {
    const family = familyOf(operation.Algorithm);
    if (family) {
      uses.push({
        operation,
        family,
        site: siteOf(operation),
        stated: statedDotnetKey(operation, family),
        found: new Set(),
      });
    }
  }
  const findingOperations = new Map();
  for (const finding of report?.Findings || []) {
    const weakKey = weakKeyFinding(finding);
    if (
      !weakKey?.family ||
      weakKey.family === "ec" ||
      !modulusBits(weakKey.keyBits)
    ) {
      continue;
    }
    const matched = operationsOfFinding(finding, weakKey.family, uses);
    for (const use of matched) {
      use.found.add(weakKey.keyBits);
    }
    if (matched.length) {
      findingOperations.set(
        finding,
        matched.map((use) => use.operation.Id),
      );
    }
  }
  const keys = new Map();
  const statedAt = new Map();
  for (const { operation, site, stated, found } of uses) {
    const key =
      stated ?? (found.size === 1 ? { keyBits: [...found][0] } : undefined);
    const place = `${operation.Algorithm}:${site}`;
    if (!statedAt.has(place)) {
      statedAt.set(place, new Map());
    }
    statedAt.get(place).set(JSON.stringify(key), key);
    if (key && operation.Id) {
      keys.set(operation.Id, key);
    }
  }
  for (const asset of report?.Assets || []) {
    const agreed = statedAt.get(`${asset.Name}:${siteOf(asset)}`);
    const [key] = agreed?.values() || [];
    if (agreed?.size === 1 && key && asset.Id) {
      keys.set(asset.Id, key);
    }
  }
  return { keys, findingOperations };
}
