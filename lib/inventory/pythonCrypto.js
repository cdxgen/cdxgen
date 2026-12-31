/**
 * What one node of an atom Python data flow states about cryptography.
 *
 * The text of a Python call hides the class it uses behind an import alias
 * (`X25519PrivateKey as K`) or a desugared receiver (`tmp65.generate()`), and
 * the node's `fullName` does not, so the class is read from there. A key size
 * or a mode is taken only from the expression that states it. An algorithm
 * whose size or mode is unknown, or that has no registered OID (AES-CTR,
 * XSalsa20-Poly1305), keeps its name and no OID is made up for it.
 */
import { resolveFlowAlgorithmName } from "./cbomutils.js";
import {
  buildAlgorithmBomRef,
  buildNamedAlgorithmBomRef,
  canonicalAlgorithm,
  pqAlgorithmOidByName,
} from "./cryptoIdentity.js";

export const LIBRARY_ROOTS = new Set([
  "Crypto",
  "Cryptodome",
  "OpenSSL",
  "argon2",
  "bcrypt",
  "cryptography",
  "hashlib",
  "hmac",
  "jwt",
  "nacl",
  "passlib",
]);

const AEAD_MODES = new Map([
  ["AESGCM", "GCM"],
  ["AESCCM", "CCM"],
  ["AESSIV", "SIV"],
  ["AESOCB3", "OCB3"],
  ["AESGCMSIV", "GCM-SIV"],
]);
const AE_MODES = new Set([
  "CCM",
  "EAX",
  "GCM",
  "GCM-SIV",
  "OCB",
  "OCB3",
  "SIV",
]);
// The CycloneDX mode enum has no name for the others.
const SCHEMA_MODES = new Set(["cbc", "ccm", "cfb", "ctr", "ecb", "gcm", "ofb"]);
// The modes a registered AES OID names, by key size.
const AES_OID_MODES = new Set(["CBC", "CCM", "CFB", "ECB", "GCM", "OFB"]);

const NAMED_KEY_CLASS =
  /\b(X25519|X448|Ed25519|Ed448|MLKEM\d{3,4}|MLDSA\d{2})(?:Private|Public)Key\./g;
const CLASS_SUFFIX =
  /(?:(?:Private|Public)(?:Key|Numbers)|ParameterNumbers|Parameters)$/;

// The classes that are one algorithm (or one key type) on their own, so a
// method call on one of them says nothing about another algorithm.
const KDF_CLASSES = new Set([
  "Argon2id",
  "ConcatKDFHMAC",
  "ConcatKDFHash",
  "HKDF",
  "HKDFExpand",
  "PBKDF2HMAC",
  "PasswordHasher",
  "Scrypt",
  "X963KDF",
]);
const CONSTRUCTED_ONLY = new Set([
  "ARC4",
  "Argon2id",
  "BLAKE2b",
  "BLAKE2s",
  "Blowfish",
  "CAST5",
  "CMAC",
  "ChaCha20",
  "ConcatKDFHMAC",
  "ConcatKDFHash",
  "ECDH",
  "ECDSA",
  "HKDF",
  "HKDFExpand",
  "HMAC",
  "PKCS1_OAEP",
  "PBKDF2HMAC",
  "Poly1305",
  "Salsa20",
  "Scrypt",
  "X963KDF",
]);
const NACL_CLASSES = new Set([
  "Aead",
  "Box",
  "PrivateKey",
  "PublicKey",
  "SealedBox",
  "SecretBox",
  "SigningKey",
  "VerifyKey",
]);

// Ciphers and digests the registry has no OID for under the class name.
const CLASS_NAMES = new Map([
  ["ARC4", ["RC4", "stream-cipher"]],
  ["Blowfish", ["Blowfish", "block-cipher"]],
  ["CAST5", ["CAST5", "block-cipher"]],
  ["Poly1305", ["Poly1305", "mac"]],
  ["RC2", ["RC2", "block-cipher"]],
  ["SEED", ["SEED", "block-cipher"]],
]);

const isPythonFile = (file) => String(file || "").endsWith(".py");

/**
 * Whether a flow node belongs to a Python file.
 *
 * @param {Object} fnode Flow node
 * @returns {boolean} True for a node of a `.py` file
 */
export function isPythonFlowNode(fnode) {
  return isPythonFile(fnode?.parentFileName);
}

/**
 * The top-level arguments of the first call in `code` that starts at `from`.
 */
function callArguments(code, from = 0) {
  const open = code.indexOf("(", from);
  if (open === -1) {
    return [];
  }
  const args = [];
  let depth = 0;
  let quote;
  let current = "";
  for (let i = open + 1; i < code.length; i++) {
    const ch = code[i];
    if (quote) {
      current += ch;
      if (ch === "\\") {
        current += code[++i] ?? "";
      } else if (ch === quote) {
        quote = undefined;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === "(" || ch === "[" || ch === "{") {
      depth++;
    } else if (ch === ")" || ch === "]" || ch === "}") {
      if (!depth) {
        break;
      }
      depth--;
    } else if (ch === "," && !depth) {
      args.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim()) {
    args.push(current.trim());
  }
  return args;
}

const stripKeyword = (arg, keyword) => {
  const eq = arg.indexOf("=");
  return eq !== -1 && arg.slice(0, eq).trim() === keyword
    ? arg.slice(eq + 1).trim()
    : arg;
};

/**
 * The number of bytes a key expression states, when the expression itself
 * states one: `os.urandom(32)`, `secrets.token_bytes(32)`, `bytes(16)` or a
 * bytes literal. A name, or `size // 8`, states nothing.
 */
function statedKeyBytes(expression) {
  if (!expression) {
    return undefined;
  }
  const random =
    /^(?:[A-Za-z_]\w*\.)?(?:urandom|token_bytes|get_random_bytes|bytes)\((\d{1,3})\)$/.exec(
      expression,
    );
  if (random) {
    return Number(random[1]);
  }
  const literal = /^b(?:"([^"\\]*)"|'([^'\\]*)')$/.exec(expression);
  return literal ? (literal[1] ?? literal[2]).length : undefined;
}

// `bit_length = 256` of an AEAD class's own generate_key().
function generatedKeyBits(expression) {
  const generated =
    /\.generate_key\((?:\s*bit_length\s*=)?\s*(\d{3})\s*\)$/.exec(
      expression || "",
    );
  return generated ? Number(generated[1]) : undefined;
}

function aesKeyBits(expression, mode) {
  const bytes = statedKeyBytes(expression);
  let bits = bytes === undefined ? generatedKeyBits(expression) : bytes * 8;
  // XTS and SIV take two keys in one.
  if (bits && (mode === "XTS" || mode === "SIV")) {
    bits /= 2;
  }
  return [128, 192, 256].includes(bits) ? bits : undefined;
}

function registered(name, hints) {
  const parsed = resolveFlowAlgorithmName(name, hints);
  return parsed ? { ...parsed } : undefined;
}

// An algorithm no OID names: it keeps its name, and the ref is built from it.
export function namedAlgorithm(name, primitive, extra = {}) {
  return {
    name,
    ref: buildNamedAlgorithmBomRef(name),
    primitiveHint: primitive,
    ...extra,
  };
}

function aesUsage(bits, mode) {
  const lower = mode?.toLowerCase();
  if (bits && mode === "SIV") {
    return registered(`aesSIV-CMAC-${bits * 2}`);
  }
  if (bits && mode && (AES_OID_MODES.has(mode) || mode === "XTS")) {
    const parsed = registered(`aes-${bits}-${lower}`);
    if (parsed) {
      return {
        ...parsed,
        mode: SCHEMA_MODES.has(lower) ? lower : "other",
      };
    }
  }
  const schemaMode = mode === "CFB8" ? "cfb" : lower;
  return namedAlgorithm(
    ["AES", bits, mode].filter(Boolean).join("-"),
    AE_MODES.has(mode) ? "ae" : "block-cipher",
    {
      mode: mode
        ? SCHEMA_MODES.has(schemaMode)
          ? schemaMode
          : "other"
        : undefined,
      parameterSetIdentifier: bits ? String(bits) : undefined,
    },
  );
}

/**
 * The class a fullName names and the method called on it. `__init__` calls
 * the class itself.
 */
export function classAndMethod(fullName) {
  const parts = fullName.split(".");
  if (parts.at(-1) === "__init__") {
    return { cls: parts.at(-2), method: undefined };
  }
  const last = parts.at(-1);
  const previous = parts.at(-2) || "";
  // `ciphers.aead.AESGCM.encrypt` is a method; `hashlib.sha256` and
  // `rsa.generate_private_key` are functions of a module.
  return /^[A-Z]/.test(previous)
    ? { cls: previous, method: last }
    : { cls: undefined, method: last };
}

/**
 * The text of a call with the library's own name for what it calls. A program
 * can import `SHA256 as Algorithm`, and then only the fullName says what
 * `Algorithm()` is. A call on an object keeps its text.
 */
function codeWithLibraryName(code, fullName) {
  const { cls, method } = classAndMethod(fullName);
  const name = cls && !method ? cls : cls ? undefined : method;
  const callee = /^[A-Za-z_][\w.]*(?=\()/.exec(code)?.[0];
  return name && callee && callee.split(".").at(-1) !== name
    ? `${name}${code.slice(callee.length)}`
    : code;
}

const lineOf = (fnode) => `${fnode.parentFileName}:${fnode.lineNumber}`;

/**
 * The `cryptography`, PyNaCl or PyCryptodome modes and digests a flow names,
 * by the file and line of the node that names each.
 *
 * @param {Object[]} flowNodes Nodes of one flow
 * @returns {Object} Context for pythonCryptoNode
 */
export function pythonFlowContext(flowNodes) {
  const lineModes = new Map();
  const cipherLines = new Set();
  const flowModes = new Set();
  const aesNodes = [];
  const lineDigests = new Map();
  for (const fnode of flowNodes) {
    if (!isPythonFlowNode(fnode)) {
      continue;
    }
    const fullName = fnode.fullName || "";
    const line = lineOf(fnode);
    const digest = /\.primitives\.hashes\.(\w+)\.__init__$/.exec(fullName)?.[1];
    if (digest && digest !== "Hash") {
      lineDigests.set(line, (lineDigests.get(line) || new Set()).add(digest));
    }
    const mode = /\.ciphers\.modes\.([A-Z0-9]+)\.__init__$/.exec(fullName);
    if (mode) {
      lineModes.set(line, mode[1]);
      flowModes.add(mode[1]);
    }
    if (/\.ciphers\.Cipher\.__init__$/.test(fullName)) {
      cipherLines.add(line);
      const inline = /\b(CBC|CTR|GCM|OFB|CFB8|CFB|ECB|XTS)\(/.exec(
        fnode.code || "",
      );
      if (inline) {
        lineModes.set(line, inline[1]);
      }
    }
    if (/\.ciphers\.algorithms\.AES(?:128|256)?\.__init__$/.test(fullName)) {
      aesNodes.push(fnode);
    }
  }
  return {
    lineModes,
    cipherLines,
    flowMode: flowModes.size === 1 ? [...flowModes][0] : undefined,
    aesNodes,
    lineDigests,
  };
}

// The digest a call is given: the one its text names, or else the only one
// constructed on its line, which an alias hides from the text.
function digestOf(fnode, context) {
  const written = /\b((?:SHA|MD5|SM3|BLAKE2)\w*)\(/.exec(fnode.code)?.[1];
  if (written) {
    return written;
  }
  const digests = context.lineDigests.get(lineOf(fnode));
  return digests?.size === 1 ? [...digests][0] : undefined;
}

function blockCipherAes(fnode, cls, context) {
  const line = lineOf(fnode);
  // The mode on the node's own line; an AES object built on a line with no
  // Cipher takes the one mode its flow names.
  const mode =
    context.lineModes.get(line) ??
    (context.cipherLines.has(line) ? undefined : context.flowMode);
  const fixed = /^AES(128|256)$/.exec(cls)?.[1];
  const key = stripKeyword(callArguments(fnode.code)[0] || "", "key");
  return aesUsage(fixed ? Number(fixed) : aesKeyBits(key, mode), mode);
}

function cipherConstructorAes(fnode, context) {
  const code = fnode.code;
  const mode = context.lineModes.get(lineOf(fnode));
  const inline = /\bAES(128|256)?\(/.exec(code);
  if (inline) {
    const key = stripKeyword(callArguments(code, inline.index)[0] || "", "key");
    const bits = inline[1] ? Number(inline[1]) : aesKeyBits(key, mode);
    return aesUsage(bits, mode);
  }
  // `Cipher(aes, modes.CTR(iv))`: the flow's one AES object is the algorithm.
  if (
    mode &&
    context.aesNodes.length === 1 &&
    !/\b(?:algorithms\.\w+|TripleDES|Camellia|ChaCha20|SM4)\(/.test(code)
  ) {
    const [aes] = context.aesNodes;
    const cls = classAndMethod(aes.fullName).cls;
    const fixed = /^AES(128|256)$/.exec(cls)?.[1];
    const key = stripKeyword(callArguments(aes.code)[0] || "", "key");
    return aesUsage(fixed ? Number(fixed) : aesKeyBits(key, mode), mode);
  }
  return undefined;
}

// A key class of `cryptography`, by the stem of its name.
function keyClassUsage(stem) {
  if (/^(?:X25519|X448|Ed25519|Ed448)$/.test(stem)) {
    return registered(stem);
  }
  const pq = /^(MLKEM|MLDSA)(\d+)$/.exec(stem);
  if (pq) {
    const name = `${pq[1] === "MLKEM" ? "ML-KEM" : "ML-DSA"}-${pq[2]}`;
    const oid = pqAlgorithmOidByName(name);
    return oid
      ? {
          name,
          oid,
          ref: buildAlgorithmBomRef(name, oid),
          primitiveHint: pq[1] === "MLKEM" ? "kem" : "signature",
        }
      : undefined;
  }
  return stem === "RSA" || stem === "DSA" || stem === "DH"
    ? finiteFieldKey(stem)
    : undefined;
}

function finiteFieldKey(type, bits) {
  if (type === "DSA") {
    const identity = canonicalAlgorithm({
      oid: "1.2.840.10040.4.1",
      keyBits: bits,
    });
    return {
      name: identity.name,
      oid: identity.oid,
      ref: identity.bomRef,
      parameterSetIdentifier: identity.parameterSetIdentifier,
      primitiveHint: "signature",
    };
  }
  return registered(type === "RSA" ? "RSA" : "dh", {
    asymmetricKeySize: bits,
  });
}

// `key_size = 2048`, as atom prints a keyword argument.
function keywordSize(code, keyword) {
  const match = new RegExp(`\\b${keyword}\\s*=\\s*(\\d{3,5})\\b`).exec(code);
  return match ? Number(match[1]) : undefined;
}

// The digest argument of `hmac.new()` and of PyCryptodome's `HMAC.new()`.
function hmacUsage(code, keyword) {
  const args = callArguments(code);
  const digest = stripKeyword(
    args.find((arg) => /^digest(?:mod)?\s*=/.test(arg)) || args[2] || "",
    keyword,
  ).replace(/^["']|["']$/g, "");
  return (
    (digest &&
      registered(`Hmac${digest.slice(digest.lastIndexOf(".") + 1)}`)) ||
    namedAlgorithm("HMAC", "mac")
  );
}

const PBKDF2_CALL = /\b(pbkdf2_hmac|PBKDF2HMAC)(?=\()/g;

// The digest a PBKDF2 call names in its own argument: `"sha1"` as `hash_name`
// of hashlib, `hashes.SHA1()` as `algorithm` of `cryptography`.
function pbkdf2Digest(callee, args) {
  const keyword = callee === "PBKDF2HMAC" ? "algorithm" : "hash_name";
  const named = args.find((arg) => stripKeyword(arg, keyword) !== arg);
  const value = stripKeyword(named || args[0] || "", keyword);
  return callee === "PBKDF2HMAC"
    ? /^(?:\w+\.)*(\w+)\(\)$/.exec(value)?.[1]
    : /^["'](\w+)["']$/.exec(value)?.[1];
}

// PBKDF2 with a digest, or plain PBKDF2 when the digest is not known.
const pbkdf2Usage = (digest) =>
  registered(digest ? `PBKDF2WithHmac${digest}` : "PBKDF2");

/**
 * The text of a node with each PBKDF2 call under a name that states its
 * digest, `PBKDF2WithHmacsha1(`. A node that is an argument of the call
 * repeats the text of the call and has no fullName, so its text is all that
 * tells the digest from another hash in the arguments.
 */
function codeWithPbkdf2Digest(code) {
  return code.replace(PBKDF2_CALL, (callee, _name, offset) => {
    const digest = pbkdf2Digest(callee, callArguments(code, offset));
    return digest ? `PBKDF2WithHmac${digest}` : callee;
  });
}

const naclUsages = (cls) => {
  if (cls === "SecretBox") {
    return [namedAlgorithm("XSalsa20-Poly1305", "ae")];
  }
  if (cls === "Aead") {
    return [namedAlgorithm("XChaCha20-Poly1305", "ae")];
  }
  if (cls === "Box" || cls === "SealedBox") {
    return [registered("x25519"), namedAlgorithm("XSalsa20-Poly1305", "ae")];
  }
  if (cls === "SigningKey" || cls === "VerifyKey") {
    return [registered("Ed25519")];
  }
  return [registered("x25519")];
};

/**
 * The usages of a class of a known library, or undefined when the class is
 * not one this reads.
 */
function classUsages(fnode, root, cls, method, context) {
  const code = fnode.code;
  // A call on one of these says nothing its constructor does not, and its
  // text no longer shows the digest or cipher the constructor was given.
  if (method && method !== "new" && CONSTRUCTED_ONLY.has(cls)) {
    return undefined;
  }
  if (root === "nacl") {
    return NACL_CLASSES.has(cls) ? naclUsages(cls) : undefined;
  }
  // `key.generate_key(crypto.TYPE_RSA, 2048)` of pyOpenSSL.
  if (root === "OpenSSL" && cls === "PKey" && method === "generate_key") {
    const [type, bits] = callArguments(code);
    const family = /TYPE_(RSA|DSA)$/.exec(type || "")?.[1];
    return family
      ? [finiteFieldKey(family, Number(bits) || undefined)]
      : undefined;
  }
  const aeadMode = AEAD_MODES.get(cls);
  if (aeadMode) {
    let key;
    if (method === "generate_key") {
      key = code;
    } else if (!method) {
      key = stripKeyword(callArguments(code)[0] || "", "key");
    }
    return [aesUsage(aesKeyBits(key, aeadMode), aeadMode)];
  }
  if (/^AES(?:128|256)?$/.test(cls)) {
    if (root === "cryptography") {
      return [blockCipherAes(fnode, cls, context)];
    }
    if (method === "new") {
      const mode = /\.MODE_([A-Z0-9]+)/.exec(code)?.[1];
      const key = stripKeyword(callArguments(code)[0] || "", "key");
      return [aesUsage(aesKeyBits(key, mode), mode)];
    }
    return [aesUsage()];
  }
  if (cls === "ChaCha20Poly1305" || cls === "ChaCha20_Poly1305") {
    return [registered("chacha20-poly1305")];
  }
  if (cls === "ChaCha20" || cls === "Salsa20") {
    return [namedAlgorithm(cls, "stream-cipher")];
  }
  if (cls === "Fernet" || cls === "MultiFernet") {
    return [registered("aes-128-cbc"), registered("hmacWithSHA256")];
  }
  if (root === "Crypto" || root === "Cryptodome") {
    if (cls === "ARC4") {
      return [registered("rc4")];
    }
    if (cls === "Blowfish") {
      const mode = /\.MODE_([A-Z0-9]+)/.exec(code)?.[1];
      return [
        (mode && registered(`blowfish${mode}`)) ||
          namedAlgorithm("Blowfish", "block-cipher"),
      ];
    }
    if (cls === "HMAC") {
      return [hmacUsage(code, "digestmod")];
    }
    if (cls === "PKCS1_OAEP") {
      return [registered("id-RSAES-OAEP")];
    }
    if (cls === "BLAKE2b" || cls === "BLAKE2s") {
      return [namedAlgorithm(cls, "hash")];
    }
    if (cls === "CMAC") {
      return [
        namedAlgorithm(/\bAES\b/.test(code) ? "AES-CMAC" : "CMAC", "mac"),
      ];
    }
    return undefined;
  }
  if (root !== "cryptography") {
    return undefined;
  }
  if (cls === "BLAKE2b" || cls === "BLAKE2s") {
    return [namedAlgorithm(cls, "hash")];
  }
  if (cls === "CMAC") {
    const aes =
      /\bAES\w*\(/.test(code) ||
      context.aesNodes.some((node) => lineOf(node) === lineOf(fnode));
    return [namedAlgorithm(aes ? "AES-CMAC" : "CMAC", "mac")];
  }
  if (cls === "HMAC") {
    const digest = digestOf(fnode, context);
    return [
      (digest && registered(`Hmac${digest}`)) || namedAlgorithm("HMAC", "mac"),
    ];
  }
  if ((cls === "Camellia" || cls === "SM4") && !method) {
    const mode = context.lineModes.get(lineOf(fnode));
    const name = [cls, mode].filter(Boolean).join("-");
    return [
      (cls === "SM4" && mode && registered(name.toLowerCase())) ||
        namedAlgorithm(name, "block-cipher", {
          mode: SCHEMA_MODES.has(mode?.toLowerCase())
            ? mode.toLowerCase()
            : undefined,
        }),
    ];
  }
  // Read whole: the module name `ec` in the text is not a second algorithm.
  if (cls === "ECDH" || cls === "ECDSA") {
    return [registered(cls)];
  }
  if (cls === "HKDF" || cls === "HKDFExpand") {
    const digest = /^SHA(256|384|512)$/.exec(digestOf(fnode, context))?.[1];
    return [
      (digest && registered(`hkdfWithSha${digest}`)) ||
        namedAlgorithm("HKDF", "kdf"),
    ];
  }
  if (cls === "PBKDF2HMAC") {
    const stated = pbkdf2Usage(pbkdf2Digest(cls, callArguments(code)));
    // An alias hides the digest from the text, so the digest object
    // constructed on the line names it.
    const digests = context.lineDigests.get(lineOf(fnode));
    return [
      stated.parameterSetIdentifier || digests?.size !== 1
        ? stated
        : pbkdf2Usage([...digests][0]),
    ];
  }
  if (cls === "Argon2id") {
    return [namedAlgorithm("Argon2id", "kdf")];
  }
  if (cls === "X963KDF") {
    return [namedAlgorithm("X963KDF", "kdf")];
  }
  if (cls === "ConcatKDFHash" || cls === "ConcatKDFHMAC") {
    return [namedAlgorithm("ConcatKDF", "kdf")];
  }
  const plain = CLASS_NAMES.get(cls);
  if (plain) {
    return [namedAlgorithm(...plain)];
  }
  const stem = cls.replace(CLASS_SUFFIX, "");
  if (stem !== cls) {
    const usage = keyClassUsage(stem);
    return usage ? [usage] : undefined;
  }
  return undefined;
}

/**
 * The usages of a call to a function of a module, or undefined.
 */
function functionUsages(fnode, fullName, root, method) {
  const code = fnode.code;
  if (root === "hashlib") {
    if (method === "pbkdf2_hmac") {
      return [pbkdf2Usage(pbkdf2Digest(method, callArguments(code)))];
    }
    if (method === "new") {
      const digest = /^["'](\w+)["']$/.exec(callArguments(code)[0] || "")?.[1];
      const usage = digest && registered(digest);
      return usage ? [usage] : undefined;
    }
    if (method === "blake2b" || method === "blake2s") {
      return [namedAlgorithm(method.replace("blake", "BLAKE"), "hash")];
    }
    return undefined;
  }
  if (root === "hmac" && (method === "new" || method === "digest")) {
    return [hmacUsage(code, method === "new" ? "digestmod" : "digest")];
  }
  if (root === "nacl") {
    const hasher = /\.pwhash\.(argon2id|argon2i|scrypt)\./.exec(fullName)?.[1];
    if (hasher === "scrypt") {
      return [registered("scrypt")];
    }
    if (hasher) {
      return [namedAlgorithm(hasher.replace("argon", "Argon"), "kdf")];
    }
    return method === "blake2b"
      ? [namedAlgorithm("BLAKE2b", "hash")]
      : undefined;
  }
  if (root === "bcrypt") {
    return [namedAlgorithm("bcrypt", "kdf")];
  }
  if (method === "generate_private_key" || method === "generate_parameters") {
    const type = /\.(rsa|dsa|dh)\.generate_/.exec(fullName)?.[1];
    return type
      ? [finiteFieldKey(type.toUpperCase(), keywordSize(code, "key_size"))]
      : undefined;
  }
  if (method === "aes_key_wrap" || method === "aes_key_unwrap") {
    return [namedAlgorithm("AES-KW", "block-cipher")];
  }
  if (method === "aes_key_wrap_with_padding") {
    return [namedAlgorithm("AES-KWP", "block-cipher")];
  }
  return undefined;
}

// What a padding or one-time-password node names beside the digest that the
// generic reading of its text already finds.
function additionalUsages(fnode, fullName, context) {
  const code = fnode.code;
  // The JOSE name leaves the curve open, so no OID fits.
  if (/^jwt\./.test(fullName) && /["']EdDSA["']/.test(code)) {
    return [namedAlgorithm("EdDSA", "signature")];
  }
  if (/\.asymmetric\.padding\.OAEP\.__init__$/.test(fullName)) {
    return [registered("id-RSAES-OAEP")];
  }
  if (/\.asymmetric\.padding\.PSS\.__init__$/.test(fullName)) {
    return [
      {
        name: "RSASSA-PSS",
        oid: "1.2.840.113549.1.1.10",
        ref: buildAlgorithmBomRef("RSASSA-PSS", "1.2.840.113549.1.1.10"),
        primitiveHint: "signature",
      },
    ];
  }
  if (/\.twofactor\.(?:hotp\.HOTP|totp\.TOTP)\.__init__$/.test(fullName)) {
    const digest = digestOf(fnode, context);
    return [
      (digest && registered(`Hmac${digest}`)) || namedAlgorithm("HMAC", "mac"),
    ];
  }
  return undefined;
}

/**
 * What one Python flow node says about the algorithms it uses.
 *
 * @param {Object} fnode Flow node with `code` and `fullName`
 * @param {Object} context pythonFlowContext of the node's flow
 * @returns {{usages: Object[], exclusive: boolean, viaMethod: boolean,
 *   owner: string|undefined, code: string|undefined}} `usages` in the shape of
 *   algorithmUsagesFromFlowNode. With `exclusive` they are all the node says,
 *   so its text is not parsed again. `viaMethod` marks a call on an object,
 *   which repeats the algorithm its constructor names. `owner` names the class
 *   the node's call belongs to. `code` is the node's text with the library's
 *   own name in place of an alias, for reading what `usages` does not cover.
 */
export function pythonCryptoNode(fnode, context) {
  const none = { usages: [], exclusive: false, viaMethod: false };
  if (!isPythonFlowNode(fnode) || typeof fnode.code !== "string") {
    return none;
  }
  const fullName = fnode.fullName || "";
  const root = fullName.split(".")[0];
  const known = LIBRARY_ROOTS.has(root);
  // Key classes written inside another call's arguments.
  const inText =
    known || !fullName.includes(".")
      ? [...fnode.code.matchAll(NAMED_KEY_CLASS)].map((m) =>
          keyClassUsage(m[1]),
        )
      : [];
  if (!known) {
    return inText.length
      ? { usages: inText.filter(Boolean), exclusive: true, viaMethod: false }
      : { ...none, code: codeWithPbkdf2Digest(fnode.code) };
  }
  const code = codeWithLibraryName(fnode.code, fullName);
  if (code !== fnode.code) {
    fnode = { ...fnode, code };
  }
  const { cls, method } = classAndMethod(fullName);
  const owner = ownerOf(fullName, root, cls);
  let usages;
  let viaMethod = false;
  if (/\.ciphers\.Cipher\.__init__$/.test(fullName)) {
    const aes = cipherConstructorAes(fnode, context);
    usages = aes ? [aes] : undefined;
  } else if (cls) {
    usages = classUsages(fnode, root, cls, method, context);
    viaMethod = Boolean(
      usages && method && !["new", "generate", "generate_key"].includes(method),
    );
  } else {
    usages = functionUsages(fnode, fullName, root, method);
  }
  if (root === "argon2" && cls === "PasswordHasher") {
    // A `type=` or unpacked parameters can pick another variant.
    const variant =
      !method && !/\*\*|\btype\s*=/.test(fnode.code) ? "Argon2id" : "Argon2";
    usages = [namedAlgorithm(variant, "kdf")];
    viaMethod = Boolean(method);
  }
  const extra = additionalUsages(fnode, fullName, context);
  // A method call's arguments can name a digest or a scheme of their own.
  const exclusive = usages !== undefined && !viaMethod;
  const all = [...(usages || []), ...(extra || []), ...inText].filter(Boolean);
  const seen = new Set();
  return {
    usages: all.filter((usage) => !seen.has(usage.ref) && seen.add(usage.ref)),
    exclusive,
    viaMethod,
    owner,
    code: codeWithPbkdf2Digest(code),
  };
}

function ownerOf(fullName, root, cls) {
  if (!cls) {
    const module = /\.asymmetric\.(rsa|dsa|dh|ec)\.generate_/.exec(fullName);
    return module
      ? { rsa: "RSA", dsa: "DSA", dh: "DH", ec: "EllipticCurve" }[module[1]]
      : undefined;
  }
  if (/\.ciphers\.algorithms\./.test(fullName)) {
    return undefined;
  }
  if (
    AEAD_MODES.has(cls) ||
    KDF_CLASSES.has(cls) ||
    (root === "nacl" && NACL_CLASSES.has(cls)) ||
    /^(?:ChaCha20Poly1305|Fernet|MultiFernet)$/.test(cls) ||
    /\.Cipher\.(?!Cipher\.)\w+\.\w+$/.test(
      root === "Crypto" || root === "Cryptodome" ? fullName : "",
    )
  ) {
    return cls === "MultiFernet" ? "Fernet" : cls;
  }
  const stem = cls.replace(CLASS_SUFFIX, "");
  return stem === cls ? undefined : stem;
}

const KEY_GENERATORS = new Set([
  "generate",
  "generate_key",
  "generate_parameters",
  "generate_private_key",
]);

/**
 * The operations one Python node's call performs, read from the method its
 * fullName names and from the calls its text writes.
 *
 * @param {Object} fnode Flow node
 * @param {string|undefined} owner Owner from pythonCryptoNode
 * @returns {Set<string>} Operation names (a subset of cryptoFunctions)
 */
export function pythonOperationHints(fnode, owner) {
  const operations = new Set();
  const code = fnode.code || "";
  const fullName = fnode.fullName || "";
  const { cls, method } = fullName
    ? classAndMethod(fullName)
    : { cls: undefined, method: undefined };
  const isMac = cls === "HMAC" || cls === "CMAC" || cls === "Poly1305";
  if (
    (KEY_GENERATORS.has(method) && (owner || /\.PublicKey\./.test(fullName))) ||
    /\.generate_(?:key|private_key|parameters)\(/.test(code) ||
    /\b(?:RSA|DSA|ECC)\.generate\(/.test(code)
  ) {
    operations.add("keygen");
  }
  if (
    method === "exchange" ||
    method === "derive" ||
    (fullName.startsWith("hashlib.") &&
      (method === "pbkdf2_hmac" || method === "scrypt"))
  ) {
    operations.add("keyderive");
  }
  if (method === "encryptor" || method === "encrypt") {
    operations.add("encrypt");
  }
  if (method === "decryptor" || method === "decrypt") {
    operations.add("decrypt");
  }
  if (method === "sign") {
    operations.add("sign");
  }
  if (method === "verify") {
    operations.add("verify");
  }
  if (method === "encapsulate" || method === "decapsulate") {
    operations.add(method);
  }
  if (
    method === "digest" ||
    method === "hexdigest" ||
    (method === "finalize" && (cls === "Hash" || isMac))
  ) {
    operations.add(isMac ? "tag" : "digest");
  }
  return operations;
}

/**
 * The operations an algorithm can perform among those its flow shows: a MAC
 * authenticates what the cipher beside it encrypts, and a digest never
 * encrypts.
 *
 * @param {Set<string>} operations Operations of the flow
 * @param {string|undefined} primitive Primitive of the algorithm
 * @returns {Set<string>} The operations that fit
 */
export function operationsForPrimitive(operations, primitive) {
  const fitting = new Set();
  for (const operation of operations) {
    if (primitive === "mac") {
      fitting.add(
        { encrypt: "tag", decrypt: "verify", digest: "tag" }[operation] ??
          operation,
      );
    } else if (
      primitive !== "hash" ||
      !["encrypt", "decrypt", "keygen", "keyderive"].includes(operation)
    ) {
      fitting.add(operation);
    }
  }
  return fitting;
}
