/**
 * Cryptography set in infrastructure code (#4966): Terraform key and TLS
 * resources, Kubernetes ingress annotations and cert-manager Certificates,
 * Envoy `tls_params`, Istio DestinationRule/MeshConfig TLS settings,
 * HAProxy bind defaults, OpenVPN directives and WireGuard peers. For most
 * services these files, not application code, decide the versions, suites
 * and key exchanges in production.
 *
 * Parsers are line/token based (HCL and config text) or a bounded YAML
 * walk; no all-in-one regular expression parses a file. Named cloud TLS
 * policies expand through data/infra-tls-policies.json, whose every row
 * cites the provider page it was taken from; a policy with no row expands
 * to its name only. Key material values are never copied: a WireGuard
 * private key or a Terraform attribute value leaves only its algorithm
 * facts behind.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";
import { parse as parseYaml } from "../core/yaml.js";
import { applyAlgorithmProperties } from "./cryptoAlgorithmFamily.js";
import { buildAlgorithmBomRef, canonicalAlgorithm } from "./cryptoIdentity.js";
import { appendUniqueProperty } from "./depsUtils.js";
import { createOccurrenceEvidence } from "./evidenceUtils.js";
import {
  cipherListEntries,
  newestTlsVersion,
  normalizeGroupName,
  normalizeTlsVersion,
  protocolConfigAlgorithmComponents,
  readRootfsTreeFiles,
  tlsGroupAlgorithmComponents,
  tlsGroupConfigComponent,
} from "./tlsGroupConfig.js";

const infraPolicies = JSON.parse(
  readFileSync(join(dirNameStr, "data", "infra-tls-policies.json"), "utf-8"),
);
const POLICY_BY_ID = new Map(
  (infraPolicies.policies || []).map((policy) => [policy.id, policy]),
);
const MAX_YAML_NODES = 4096;
const MAX_TF_BLOCK_LINES = 200;

function unquoteTf(value) {
  const text = String(value || "").trim();
  if (
    text.length >= 2 &&
    (text[0] === '"' || text[0] === "'") &&
    text.at(-1) === text[0]
  ) {
    return text.slice(1, -1);
  }
  return text;
}

function tfStringValue(raw) {
  const text = unquoteTf(raw).trim();
  return text && !text.startsWith("$") && !text.includes("${")
    ? text
    : undefined;
}

/**
 * Splits an Envoy cipher list entry into its suites. Envoy writes an
 * equal-preference group as `[A|B]` (BoringSSL syntax).
 *
 * @param {string} entry One configured cipher entry
 * @returns {string[]} Suite names
 */
function envoyCipherEntries(entry) {
  const text = String(entry || "").trim();
  if (text.startsWith("[") && text.endsWith("]")) {
    return text
      .slice(1, -1)
      .split("|")
      .map((suite) => suite.trim())
      .filter(Boolean);
  }
  return text ? [text] : [];
}

/**
 * The expansion of a named cloud TLS policy, or undefined when the table
 * has no row for it. A `-PQ-` policy name states the hybrid group even
 * without a row.
 *
 * @param {string} policyName Policy as configured
 * @returns {Object|undefined} {versions, cipherSuites, groups}
 */
export function expandInfraTlsPolicy(policyName) {
  const row = POLICY_BY_ID.get(String(policyName || "").trim());
  if (row) {
    return {
      versions: row.versions || [],
      cipherSuites: row.cipherSuites || [],
      groups: row.groups || [],
    };
  }
  if (/-PQ(-\d{4}-\d{2})?$/.test(String(policyName || ""))) {
    return { versions: [], cipherSuites: [], groups: ["X25519MLKEM768"] };
  }
  return undefined;
}

function keySpecsForTfResource(resourceType, attrs) {
  const specs = [];
  const add = (spec) => specs.push(spec);
  if (resourceType === "tls_private_key") {
    const algorithm = (attrs.algorithm || "").toUpperCase();
    if (algorithm === "RSA") {
      const bits = Number(attrs.rsa_bits) || 0;
      add({
        tableName: "rsaEncryption",
        parameterSetIdentifier: bits ? String(bits) : undefined,
        cryptoFunctions: ["keygen"],
      });
    } else if (algorithm === "ECDSA") {
      const curve = (attrs.ecdsa_curve || "").toUpperCase();
      const curveName = curve.startsWith("P-")
        ? curve
        : curve === "P256"
          ? "P-256"
          : curve === "P384"
            ? "P-384"
            : curve === "P521"
              ? "P-521"
              : undefined;
      if (curveName) {
        add({
          oid: "1.2.840.10045.2.1",
          curve: curveName,
          cryptoFunctions: ["keygen"],
        });
      }
    } else if (algorithm === "ED25519") {
      add({ tableName: "Ed25519", cryptoFunctions: ["keygen"] });
    }
    return specs;
  }
  if (
    resourceType === "aws_kms_key" ||
    resourceType === "aws_kms_external_key"
  ) {
    const specName = (
      attrs.customer_master_key_spec ||
      attrs.key_spec ||
      ""
    ).toUpperCase();
    return kmsSpecsForName(specName);
  }
  if (resourceType === "google_kms_crypto_key") {
    return kmsSpecsForName(
      attrs["version_template.algorithm"] || attrs.algorithm || "",
    );
  }
  if (resourceType === "azurerm_key_vault_key") {
    const keyType = (attrs.key_type || "").toUpperCase();
    if (keyType.startsWith("RSA")) {
      const bits = Number(attrs.key_size) || 0;
      add({
        tableName: "rsaEncryption",
        parameterSetIdentifier: bits ? String(bits) : undefined,
        cryptoFunctions: ["keygen"],
      });
    } else if (keyType.startsWith("EC")) {
      const curve = String(attrs.curve || "").toUpperCase();
      // Azure spells secp256k1 as P-256K.
      const curveName = curve.endsWith("256K")
        ? "secp256k1"
        : curve.includes("384")
          ? "P-384"
          : curve.includes("521")
            ? "P-521"
            : curve.includes("256")
              ? "P-256"
              : undefined;
      if (curveName) {
        add({
          oid: "1.2.840.10045.2.1",
          curve: curveName,
          cryptoFunctions: ["keygen"],
        });
      }
    }
    return specs;
  }
  if (resourceType === "aws_acm_certificate") {
    const alg = (attrs.key_algorithm || "").toUpperCase();
    if (alg) {
      return kmsSpecsForName(alg);
    }
  }
  return specs;
}

const EC_SPEC_CURVES = [
  // AWS KMS, Google Cloud KMS and ACM spellings of the same curves.
  [/ECC[_-]?SECG[_-]?P256K1|SECP256K1|P-?256K/, "secp256k1"],
  [
    /ECC[_-]?NIST[_-]?P(256|384|521)|EC_SIGN_P(256|384|521)|ECDSA[_-]?P(256|384|521)/,
    undefined,
  ],
  [/^EC_PRIME256V1$/, "P-256"],
  [/^EC_SECP384R1$/, "P-384"],
  [/^EC_SECP521R1$/, "P-521"],
];

/**
 * Algorithm specs for a cloud key-spec name: AWS KMS (`RSA_2048`,
 * `ECC_NIST_P384`, `ECC_SECG_P256K1`, `ML_DSA_65`), ACM (`RSA_2048`,
 * `EC_prime256v1`, `EC_secp384r1`) and Google Cloud KMS
 * (`RSA_SIGN_PSS_3072_SHA256`, `EC_SIGN_P256_SHA256`, `EC_SIGN_ED25519`,
 * `PQ_SIGN_ML_DSA_65`).
 *
 * @param {string} specName Key spec as configured, any case
 * @returns {Object[]} Algorithm specs
 */
function kmsSpecsForName(specName) {
  const name = String(specName || "").toUpperCase();
  const rsa = /^RSA_(?:(?:SIGN|DECRYPT)_[A-Z0-9_]*?)?(\d{4})(?:_|$)/.exec(name);
  if (rsa) {
    return [
      {
        tableName: "rsaEncryption",
        parameterSetIdentifier: rsa[1],
        cryptoFunctions: ["keygen"],
      },
    ];
  }
  if (/ED25519/.test(name)) {
    return [{ tableName: "Ed25519", cryptoFunctions: ["keygen", "sign"] }];
  }
  for (const [pattern, fixedCurve] of EC_SPEC_CURVES) {
    const match = pattern.exec(name);
    if (match) {
      const bits = match.slice(1).find(Boolean);
      const curve = fixedCurve || `P-${bits}`;
      return [
        {
          oid: "1.2.840.10045.2.1",
          curve,
          cryptoFunctions: ["keygen", "sign"],
        },
      ];
    }
  }
  const mldsa = /ML[_-]?DSA[_-]?(\d{2})/.exec(name);
  if (mldsa) {
    return [
      {
        tableName: `ml-dsa-${mldsa[1]}`,
        cryptoFunctions: ["keygen", "sign"],
      },
    ];
  }
  return [];
}

function stripTfComment(line) {
  // Cuts a trailing `#` or `//` comment outside quoted strings.
  let quoted = false;
  for (let at = 0; at < line.length; at++) {
    const char = line[at];
    if (char === "\\" && quoted) {
      at++;
    } else if (char === '"') {
      quoted = !quoted;
    } else if (
      !quoted &&
      (char === "#" || (char === "/" && line[at + 1] === "/"))
    ) {
      return line.slice(0, at);
    }
  }
  return line;
}

function tfLiteral(raw) {
  // Only literals are facts: a quoted string without interpolation, a
  // number or a boolean. References such as `var.x` or `local.y` are not
  // values this reader can know.
  const text = String(raw || "").trim();
  if (/^\d+$/.test(text)) {
    return Number(text);
  }
  if (text === "true" || text === "false") {
    return text;
  }
  if (text.length >= 2 && text[0] === '"' && text.at(-1) === '"') {
    return tfStringValue(text);
  }
  return undefined;
}

function tfListLiteral(body) {
  // Every element must be a literal; a list holding any reference is
  // left unknown rather than read partially.
  const items = [];
  for (const match of String(body).matchAll(/"(?:\\.|[^"\\])*"|[^,\s][^,]*/g)) {
    const value = tfLiteral(match[0]);
    if (value === undefined) {
      return undefined;
    }
    items.push(String(value));
  }
  return items;
}

function parseTerraform(text) {
  const lines = String(text).split(/\r?\n/);
  const findings = [];
  let current = null;
  let heredocEnd;
  let inBlockComment = false;
  let pendingList;
  // Brace counting runs on a sanitized line: quoted strings blanked first
  // (so braces or comment markers inside them cannot skew depth), then the
  // trailing comment cut. Heredoc bodies are skipped entirely (review M4).
  const sanitized = (line) => {
    const withoutStrings = line.replace(/"(?:\\.|[^"\\])*"/g, '""');
    const hashAt = withoutStrings.indexOf("#");
    const slashAt = withoutStrings.indexOf("//");
    const cuts = [hashAt, slashAt].filter((at) => at >= 0);
    return cuts.length
      ? withoutStrings.slice(0, Math.min(...cuts))
      : withoutStrings;
  };
  const braceNet = (line) => {
    const clean = sanitized(line).replace(/\[[^\]]*\]/g, "");
    return (
      (clean.match(/\{/g) || []).length - (clean.match(/\}/g) || []).length
    );
  };
  // Attributes are keyed by their nested block path, so
  // `viewer_certificate { minimum_protocol_version = ... }` is read as
  // `viewer_certificate.minimum_protocol_version`.
  const captureAttrs = (segment, attrs, prefix) => {
    const clean = stripTfComment(segment);
    for (const match of clean.matchAll(
      /([A-Za-z0-9_]+)\s*=\s*("(?:\\.|[^"\\])*"|\[[^\]]*\]|\[[^\]]*$|[^\s,}]+)/g,
    )) {
      const key = `${prefix}${match[1]}`;
      const raw = match[2];
      if (raw.startsWith("[")) {
        if (raw.endsWith("]")) {
          const list = tfListLiteral(raw.slice(1, -1));
          if (list) {
            attrs[key] = list;
          }
        } else {
          pendingList = { key, body: raw.slice(1) };
        }
        continue;
      }
      const value = tfLiteral(raw);
      if (value !== undefined) {
        attrs[key] = value;
      }
    }
  };
  for (let index = 0; index < lines.length; index++) {
    let trimmed = lines[index].trim();
    if (heredocEnd) {
      if (trimmed === heredocEnd) {
        heredocEnd = undefined;
      }
      continue;
    }
    if (inBlockComment) {
      const endAt = trimmed.indexOf("*/");
      if (endAt < 0) {
        continue;
      }
      inBlockComment = false;
      trimmed = trimmed.slice(endAt + 2).trim();
    }
    if (trimmed.startsWith("/*")) {
      const endAt = trimmed.indexOf("*/", 2);
      if (endAt < 0) {
        inBlockComment = true;
        continue;
      }
      trimmed = trimmed.slice(endAt + 2).trim();
    }
    const heredocMatch = /<<-?\s*["']?([A-Za-z][A-Za-z0-9_]*)["']?/.exec(
      sanitized(trimmed),
    );
    if (!current) {
      const resourceMatch = /^resource\s+"([^"]+)"\s+"([^"]+)"/.exec(trimmed);
      if (resourceMatch) {
        current = {
          type: resourceMatch[1],
          name: resourceMatch[2],
          depth: braceNet(trimmed),
          path: [],
          attrs: {},
          line: index + 1,
        };
        // Attributes may share the opening line (`{ algorithm = "RSA" }`).
        const openAt = trimmed.indexOf("{");
        if (openAt >= 0) {
          captureAttrs(trimmed.slice(openAt + 1), current.attrs, "");
          if (heredocMatch) {
            heredocEnd = heredocMatch[1];
          }
        }
        if (current.depth <= 0) {
          findings.push(current);
          current = null;
        }
      }
      continue;
    }
    if (trimmed.startsWith("#") || trimmed.startsWith("//")) {
      continue;
    }
    if (pendingList) {
      const closeAt = stripTfComment(trimmed).indexOf("]");
      if (closeAt < 0) {
        pendingList.body += `,${stripTfComment(trimmed)}`;
        continue;
      }
      const list = tfListLiteral(
        `${pendingList.body},${trimmed.slice(0, closeAt)}`.replace(
          /^,+|,+$/g,
          "",
        ),
      );
      if (list) {
        current.attrs[pendingList.key] = list;
      }
      pendingList = undefined;
      trimmed = trimmed.slice(closeAt + 1).trim();
    }
    // The depth at the line's start decides the attribute's block path,
    // so the closing brace of a block ends it after its own line.
    const prefix = current.path
      .slice(0, current.depth - 1)
      .map((name) => `${name}.`)
      .join("");
    const blockHeader = /^([A-Za-z0-9_]+)\s*(?:=\s*)?(?:"[^"]*"\s*)*\{/.exec(
      trimmed,
    );
    if (!blockHeader) {
      captureAttrs(trimmed, current.attrs, prefix);
    } else {
      const openAt = trimmed.indexOf("{");
      captureAttrs(
        trimmed.slice(openAt + 1),
        current.attrs,
        `${prefix}${blockHeader[1]}.`,
      );
    }
    if (heredocMatch) {
      heredocEnd = heredocMatch[1];
    }
    const before = current.depth;
    current.depth += braceNet(trimmed);
    if (current.depth > before) {
      current.path[before - 1] = blockHeader?.[1] || "_";
    }
    current.path.length = Math.max(
      0,
      Math.min(current.path.length, current.depth - 1),
    );
    if (current.depth <= 0) {
      findings.push(current);
      current = null;
      continue;
    }
    if (index - current.line > MAX_TF_BLOCK_LINES) {
      findings.push(current);
      current = null;
    }
  }
  if (current) {
    findings.push(current);
  }
  return findings;
}

function yamlFindings(node, source, budget, out) {
  if (!node || typeof node !== "object" || budget.left-- <= 0) {
    return;
  }
  if (Array.isArray(node)) {
    for (const entry of node) {
      yamlFindings(entry, source, budget, out);
    }
    return;
  }
  // ingress-nginx reads the same settings from annotations on an Ingress
  // and from unprefixed keys in its controller ConfigMap's `data`.
  const settings = [];
  for (const [key, value] of Object.entries(node)) {
    const lowerKey = key.toLowerCase();
    if (lowerKey.startsWith("nginx.ingress.kubernetes.io/")) {
      settings.push([
        lowerKey.slice("nginx.ingress.kubernetes.io/".length),
        value,
      ]);
    }
  }
  if (
    String(node.kind || "") === "ConfigMap" &&
    node.data &&
    typeof node.data === "object" &&
    !Array.isArray(node.data)
  ) {
    for (const [key, value] of Object.entries(node.data)) {
      settings.push([key.toLowerCase(), value]);
    }
  }
  for (const [setting, value] of settings) {
    if (typeof value !== "string") {
      continue;
    }
    if (setting === "ssl-protocols") {
      out.push({
        kind: "tls-versions",
        versions: value
          .split(/[\s;|]+/)
          .map(normalizeTlsVersion)
          .filter(Boolean),
        complete: true,
      });
    } else if (setting === "ssl-ciphers") {
      out.push({
        kind: "tls-ciphers",
        cipherSuites: cipherListEntries(value),
      });
    } else if (setting === "ssl-ecdh-curve") {
      out.push({
        kind: "tls-groups",
        groups: value
          .split(":")
          .map((s) => s.trim())
          .filter(Boolean),
      });
    }
  }
  for (const [key, value] of Object.entries(node)) {
    const lowerKey = key.toLowerCase();
    // Envoy tls_params / Istio TLS settings, by leaf key anywhere.
    if (
      (lowerKey === "tls_minimum_protocol_version" ||
        lowerKey === "minimumprotocolversion" ||
        lowerKey === "minprotocolversion") &&
      typeof value === "string"
    ) {
      const version = normalizeTlsVersion(value);
      if (version) out.push({ kind: "tls-versions", versions: [version] });
    } else if (
      (lowerKey === "tls_maximum_protocol_version" ||
        lowerKey === "maximumprotocolversion" ||
        lowerKey === "maxprotocolversion") &&
      typeof value === "string"
    ) {
      out.push({ kind: "tls-newest", version: normalizeTlsVersion(value) });
    } else if (
      (lowerKey === "common_tls_context" &&
        !value?.tls_params?.tls_maximum_protocol_version) ||
      (lowerKey === "tls" && value?.mode && !value.maxProtocolVersion)
    ) {
      // An Envoy or Istio TLS context that leaves its newest version open.
      out.push({ kind: "tls-newest" });
    } else if (
      (lowerKey === "cipher_suites" || lowerKey === "ciphersuites") &&
      Array.isArray(value)
    ) {
      out.push({
        kind: "tls-ciphers",
        cipherSuites: value.flatMap((entry) => envoyCipherEntries(entry)),
      });
    } else if (
      (lowerKey === "ecdh_curves" || lowerKey === "ecdhcurves") &&
      Array.isArray(value)
    ) {
      out.push({
        kind: "tls-groups",
        groups: value.map(String).filter(Boolean),
      });
    }
    // cert-manager Certificate privateKey
    if (lowerKey === "privatekey" && value && typeof value === "object") {
      out.push({ kind: "cert-manager-key", value });
    }
    yamlFindings(value, source, budget, out);
  }
}

function lineOfKey(text, leaf) {
  const lines = String(text).split(/\r?\n/);
  const at = lines.findIndex((line) => line.includes(leaf));
  return at >= 0 ? at + 1 : 1;
}

const cryptoOids = JSON.parse(
  readFileSync(join(dirNameStr, "data", "crypto-oid.json"), "utf-8"),
);

// `format` is the reader (terraform, yaml, wireguard) and goes into
// configSource as on every protocol component; `source` names the resource
// or object the key came from and goes into the occurrence symbol.
function infraComponent(spec, location, line, source, format) {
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
    cryptoProperties: { assetType: "algorithm", oid },
    evidence: {
      occurrences: [
        createOccurrenceEvidence(location, { line, symbol: source }),
      ],
    },
    properties: [],
  };
  applyAlgorithmProperties(component, {
    name: identity.name,
    curve: spec.curve,
  });
  if (spec.parameterSetIdentifier) {
    component.cryptoProperties.algorithmProperties.parameterSetIdentifier =
      spec.parameterSetIdentifier;
  }
  if (spec.cryptoFunctions?.length) {
    component.cryptoProperties.algorithmProperties.cryptoFunctions =
      spec.cryptoFunctions;
  }
  appendUniqueProperty(
    component.properties,
    "cdx:crypto:sourceLocation",
    `${location}:${line}`,
  );
  appendUniqueProperty(
    component.properties,
    "cdx:crypto:tls:configSource",
    `infra:${format}`,
  );
  return component;
}

// The protocol component of one infrastructure TLS setting: the same
// shape a server configuration file builds, keyed by file and line, plus
// the cloud policy name and OpenVPN auth digest when stated.
function tlsProtocolComponent(source, location, line, fields) {
  const component = tlsGroupConfigComponent(`infra:${source}`, location, {
    versions: fields.versions,
    maxVersion: fields.maxVersion,
    cipherSuites: fields.cipherSuites,
    groups: fields.groups,
    hybridPq: fields.groups?.some((group) => /MLKEM|KYBER/i.test(group)),
    line,
  });
  component["bom-ref"] =
    `crypto/protocol/tls-config/infra:${encodeURIComponent(location)}:${line}`;
  component.evidence = { occurrences: [{ location, line }] };
  if (fields.policyName) {
    component.properties.push({
      name: "cdx:crypto:tls:cloudPolicy",
      value: fields.policyName,
    });
  }
  if (fields.authDigest) {
    component.properties.push({
      name: "cdx:crypto:openvpn:authDigest",
      value: fields.authDigest,
    });
  }
  return component;
}

// `source` is the occurrence symbol (a Terraform resource, or the reader
// itself); configSource names the reader, as on the protocol component.
function constituentsFor(
  location,
  line,
  source,
  cipherSuites,
  format = source.split(":")[0],
) {
  return protocolConfigAlgorithmComponents(`infra:${format}`, location, {
    protocolType: "tls",
    cipherSuites,
    line,
  }).map((component) => {
    component.evidence = {
      occurrences: [
        createOccurrenceEvidence(location, { line, symbol: source }),
      ],
    };
    return component;
  });
}

const HAPROXY_VERSIONS = ["ssl3", "1.0", "1.1", "1.2", "1.3"];

// The words of an HAProxy line, without quotes and without a comment.
function haproxyWords(line) {
  const words = [];
  let word;
  let quote = "";
  for (let at = 0; at < line.length; at++) {
    const ch = line[at];
    if (ch === "\\" && quote !== "'" && at + 1 < line.length) {
      word = `${word ?? ""}${line[++at]}`;
    } else if (quote) {
      if (ch === quote) {
        quote = "";
      } else {
        word += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      word = word ?? "";
    } else if (ch === "#") {
      break;
    } else if (/\s/.test(ch)) {
      if (word !== undefined) {
        words.push(word);
        word = undefined;
      }
    } else {
      word = `${word ?? ""}${ch}`;
    }
  }
  if (word !== undefined) {
    words.push(word);
  }
  return words;
}

// Reads the TLS options of a `bind`, `server` or `default-server` line, or of
// an ssl-default-*-options line, into the fields of its scope.
function readHaproxyOptions(words, fields) {
  for (let index = 0; index < words.length; index++) {
    const option = words[index].toLowerCase();
    const value = words[index + 1];
    const version = () =>
      /^sslv3$/i.test(value || "") ? "ssl3" : normalizeTlsVersion(value);
    let match;
    if (option === "ssl-min-ver" && version()) {
      fields.min = version();
    } else if (option === "ssl-max-ver" && version()) {
      fields.max = version();
    } else if (option === "no-sslv3") {
      fields.disabled.add("ssl3");
    } else if ((match = /^no-tlsv1([0-3])$/.exec(option))) {
      fields.disabled.add(`1.${match[1]}`);
    } else if (option === "force-sslv3") {
      fields.forced = "ssl3";
    } else if ((match = /^force-tlsv1([0-3])$/.exec(option))) {
      fields.forced = `1.${match[1]}`;
    }
  }
}

// The settings of each scope of an HAProxy file: the bind and the server
// defaults, and every bind, server or default-server line with TLS settings
// of its own. A line inherits the versions of the defaults of its side.
function haproxyScopes(text) {
  const scopes = new Map();
  const scopeFor = (name, line) => {
    if (!scopes.has(name)) {
      scopes.set(name, {
        scope: name.split("@")[0],
        line,
        disabled: new Set(),
        groups: [],
      });
    }
    return scopes.get(name);
  };
  const list = (value) =>
    String(value || "")
      .split(":")
      .filter(Boolean);
  const groupsOf = (value) => list(value).map(normalizeGroupName);
  String(text)
    .split(/\r?\n/)
    .forEach((raw, index) => {
      const words = haproxyWords(raw);
      const key = (words[0] || "").toLowerCase();
      const line = index + 1;
      const defaults =
        /^ssl-default-(bind|server)-(ciphers|ciphersuites|curves|sigalgs|options)$/.exec(
          key,
        );
      if (defaults) {
        // A later directive replaces an earlier one, and the component
        // points at the line that set the last fact.
        const [, side, kind] = defaults;
        const fields = scopeFor(`${side}-defaults`, line);
        fields.line = line;
        if (kind === "options") {
          readHaproxyOptions(words.slice(1), fields);
        } else if (kind === "curves") {
          fields.groups = groupsOf(words[1]);
        } else if (kind === "sigalgs") {
          fields.sigalgs = list(words[1]);
        } else {
          fields[kind] = cipherListEntries(words[1]);
        }
        return;
      }
      if (!["bind", "server", "default-server"].includes(key)) {
        return;
      }
      const lower = words.map((word) => word.toLowerCase());
      const optionValue = (name) => {
        const at = lower.indexOf(name);
        return at >= 0 ? words[at + 1] : undefined;
      };
      const stated =
        /^(ssl-(min|max)-ver|no-sslv3|no-tlsv1[0-3]|force-(sslv3|tlsv1[0-3])|ciphers|ciphersuites|curves|ecdhe|sigalgs)$/;
      if (!lower.slice(1).some((word) => stated.test(word))) {
        return;
      }
      const side = key === "bind" ? "bind" : "server";
      const inherited = scopes.get(`${side}-defaults`);
      const fields = scopeFor(`${side}@${line}`, line);
      fields.min = inherited?.min;
      fields.max = inherited?.max;
      fields.forced = inherited?.forced;
      fields.disabled = new Set(inherited?.disabled);
      readHaproxyOptions(words.slice(1), fields);
      const ciphers = optionValue("ciphers");
      const ciphersuites = optionValue("ciphersuites");
      const curves = optionValue("curves");
      const sigalgs = optionValue("sigalgs");
      if (ciphers) fields.ciphers = cipherListEntries(ciphers);
      if (ciphersuites) {
        fields.ciphersuites = cipherListEntries(ciphersuites);
      }
      if (sigalgs) fields.sigalgs = list(sigalgs);
      // `ecdhe` names the one curve of a bind line that sets no list.
      const curve = side === "bind" ? optionValue("ecdhe") : undefined;
      if (curves) {
        fields.groups = groupsOf(curves);
      } else if (curve && !inherited?.groups.length) {
        fields.groups = groupsOf(curve);
      }
    });
  return scopes.values();
}

// The versions the options of a scope leave, as far as they state any.
// HAProxy ignores the no-* switches of a scope that sets ssl-min-ver or
// ssl-max-ver, and starts at TLS 1.2 unless told otherwise.
function haproxyVersions({ min, max, forced, disabled }) {
  if (forced) {
    return [forced];
  }
  const range = (from, to) =>
    HAPROXY_VERSIONS.slice(
      HAPROXY_VERSIONS.indexOf(from),
      HAPROXY_VERSIONS.indexOf(to) + 1,
    );
  if (min && max) {
    return range(min, max);
  }
  if (min || max) {
    return [min ?? max];
  }
  return [...disabled].some((version) => version !== "ssl3")
    ? range("1.2", "1.3").filter((version) => !disabled.has(version))
    : [];
}

// The newest version of a scope, when its options state one: ssl-min-ver
// alone leaves the newest version to the library.
function haproxyNewestVersion({ min, max, forced }, versions) {
  return forced ?? max ?? (min ? undefined : newestTlsVersion(versions));
}

/**
 * The HAProxy settings of an unpacked root file system, from /etc/haproxy.
 *
 * @param {string} rootDir Directory holding the root file system
 * @returns {Object[]} Cryptographic-asset components
 */
export function collectRootfsHaproxyComponents(rootDir) {
  return readRootfsTreeFiles(rootDir, "etc/haproxy")
    .filter(({ location }) => location.endsWith(".cfg"))
    .flatMap(({ location, text }) =>
      infraCryptoComponents("haproxy", location, text),
    );
}

/**
 * Reads infrastructure cryptography from one file's text. Format is
 * `terraform`, `yaml`, `haproxy`, `openvpn` or `wireguard`.
 *
 * @param {string} format File format
 * @param {string} location File path as the BOM reports it
 * @param {string} text File content
 * @returns {Object[]} Cryptographic-asset components
 */
export function infraCryptoComponents(format, location, text) {
  const components = [];
  const seenRefs = new Map();
  // The groups a protocol component lists have their algorithms beside it.
  const pushGroupAlgorithms = (component) => {
    const groups = component.properties?.find(
      (property) => property.name === "cdx:crypto:tls:configuredGroups",
    )?.value;
    const [occurrence] = component.evidence?.occurrences || [];
    for (const algorithm of tlsGroupAlgorithmComponents(
      `infra:${format}`,
      location,
      groups?.split(","),
      occurrence?.line,
    )) {
      push(algorithm);
    }
  };
  const push = (component) => {
    if (!component) {
      return;
    }
    const ref = component["bom-ref"];
    if (!ref) {
      return;
    }
    const existing = seenRefs.get(ref);
    if (!existing) {
      seenRefs.set(ref, component);
      components.push(component);
      pushGroupAlgorithms(component);
      return;
    }
    // The same algorithm set in two places keeps both occurrences.
    const occurrences = existing.evidence?.occurrences;
    for (const occurrence of component.evidence?.occurrences || []) {
      if (
        occurrences &&
        !occurrences.some(
          (o) =>
            o.location === occurrence.location && o.line === occurrence.line,
        )
      ) {
        occurrences.push(occurrence);
      }
    }
    for (const property of component.properties || []) {
      if (property.name === "cdx:crypto:sourceLocation") {
        appendUniqueProperty(
          existing.properties,
          property.name,
          property.value,
        );
      }
    }
  };
  if (format === "terraform") {
    for (const block of parseTerraform(text)) {
      const attrs = block.attrs || {};
      const source = `${block.type}.${block.name}`;
      for (const spec of keySpecsForTfResource(block.type, attrs)) {
        push(infraComponent(spec, location, block.line, source, "terraform"));
      }
      if (
        block.type === "aws_lb_listener" ||
        block.type === "aws_alb_listener"
      ) {
        const policyName = attrs.ssl_policy;
        if (policyName) {
          const expanded = expandInfraTlsPolicy(policyName);
          const fields = {
            policyName,
            versions: expanded?.versions,
            maxVersion: newestTlsVersion(expanded?.versions),
            cipherSuites: expanded?.cipherSuites,
            groups: expanded?.groups,
          };
          push(tlsProtocolComponent("terraform", location, block.line, fields));
          if (fields.cipherSuites?.length) {
            for (const c of constituentsFor(
              location,
              block.line,
              source,
              fields.cipherSuites,
              "terraform",
            )) {
              push(c);
            }
          }
        }
      } else if (block.type === "aws_cloudfront_distribution") {
        // `TLSv1.2_2021` names the minimum version and the policy year.
        const versionRaw =
          attrs["viewer_certificate.minimum_protocol_version"] ||
          attrs.minimum_protocol_version;
        const version =
          typeof versionRaw === "string"
            ? normalizeTlsVersion(versionRaw.replace(/_\d{4}$/, ""))
            : undefined;
        if (version) {
          push(
            tlsProtocolComponent("terraform", location, block.line, {
              versions: [version],
            }),
          );
        }
      } else if (block.type === "google_compute_ssl_policy") {
        const fields = {};
        const minVersion = normalizeTlsVersion(attrs.min_tls_version);
        if (minVersion) fields.versions = [minVersion];
        if (
          Array.isArray(attrs.custom_features) &&
          attrs.custom_features.length
        ) {
          fields.cipherSuites = attrs.custom_features;
        }
        if (fields.versions || fields.cipherSuites) {
          push(tlsProtocolComponent("terraform", location, block.line, fields));
          if (fields.cipherSuites) {
            for (const c of constituentsFor(
              location,
              block.line,
              source,
              fields.cipherSuites,
              "terraform",
            )) {
              push(c);
            }
          }
        }
      }
    }
    return components;
  }
  if (format === "yaml") {
    // Kubernetes files are multi-document; parse each document on its own.
    const documents = String(text)
      .split(/^---(\s.*)?$/m)
      .map((doc) => doc.trim())
      .filter(Boolean);
    const found = [];
    for (const docText of documents.length ? documents : [text]) {
      let parsed;
      try {
        parsed = parseYaml(docText);
      } catch {
        continue;
      }
      yamlFindings(parsed, format, { left: MAX_YAML_NODES }, found);
    }
    const merged = {};
    // The newest version of each TLS context that is read; one that states
    // none leaves the newest version of the document open.
    const newest = [];
    for (const finding of found) {
      if (finding.kind === "tls-versions") {
        merged.versions = [
          ...new Set([...(merged.versions || []), ...finding.versions]),
        ];
        if (finding.complete) {
          newest.push(newestTlsVersion(finding.versions));
        }
      } else if (finding.kind === "tls-newest") {
        newest.push(finding.version);
      } else if (finding.kind === "tls-ciphers") {
        merged.cipherSuites = [
          ...new Set([...(merged.cipherSuites || []), ...finding.cipherSuites]),
        ];
      } else if (finding.kind === "tls-groups") {
        merged.groups = [
          ...new Set([...(merged.groups || []), ...finding.groups]),
        ];
      } else if (finding.kind === "cert-manager-key") {
        const v = finding.value;
        const algorithm = String(v.algorithm || "").toUpperCase();
        const size = Number(v.size) || 0;
        const spec =
          algorithm === "RSA"
            ? {
                // cert-manager defaults an RSA key without a size to 2048.
                tableName: "rsaEncryption",
                parameterSetIdentifier: String(size || 2048),
                cryptoFunctions: ["keygen"],
              }
            : algorithm === "ECDSA" && [0, 256, 384, 521].includes(size)
              ? {
                  // cert-manager defaults an ECDSA key without a size to
                  // P-256.
                  oid: "1.2.840.10045.2.1",
                  curve: `P-${size || 256}`,
                  cryptoFunctions: ["keygen"],
                }
              : algorithm === "ED25519"
                ? { tableName: "Ed25519", cryptoFunctions: ["keygen"] }
                : undefined;
        if (spec) {
          push(
            infraComponent(
              spec,
              location,
              lineOfKey(text, "privateKey"),
              "cert-manager:Certificate",
              "yaml",
            ),
          );
        }
      }
    }
    if (newest.length && newest.every(Boolean)) {
      merged.maxVersion = newestTlsVersion(newest);
      merged.versions = merged.versions ?? [merged.maxVersion];
    }
    if (merged.versions || merged.cipherSuites || merged.groups) {
      const line = lineOfKey(text, "ssl");
      push(tlsProtocolComponent("yaml", location, line, merged));
      if (merged.cipherSuites) {
        for (const c of constituentsFor(
          location,
          line,
          "yaml",
          merged.cipherSuites,
        )) {
          push(c);
        }
      }
    }
    return components;
  }
  if (format === "haproxy") {
    for (const fields of haproxyScopes(text)) {
      const cipherSuites = [
        ...(fields.ciphers || []),
        ...(fields.ciphersuites || []),
      ];
      const versions = haproxyVersions(fields);
      if (
        !versions.length &&
        !fields.groups.length &&
        !cipherSuites.length &&
        !fields.sigalgs &&
        !fields.disabled.size
      ) {
        continue;
      }
      const component = tlsProtocolComponent("haproxy", location, fields.line, {
        versions: versions.length ? versions : undefined,
        maxVersion: haproxyNewestVersion(fields, versions),
        cipherSuites: cipherSuites.length ? cipherSuites : undefined,
        groups: fields.groups.length ? fields.groups : undefined,
      });
      component.properties.push({
        name: "cdx:crypto:haproxy:scope",
        value: fields.scope,
      });
      // A forced version overrides the switches of the defaults.
      const disabled = fields.forced
        ? []
        : HAPROXY_VERSIONS.filter((version) => fields.disabled.has(version));
      if (disabled.length) {
        component.properties.push({
          name: "cdx:crypto:tls:disabledVersions",
          value: disabled.join(","),
        });
      }
      if (fields.sigalgs) {
        component.properties.push({
          name: "cdx:crypto:tls:configuredSignatureAlgorithms",
          value: fields.sigalgs.join(","),
        });
      }
      push(component);
      if (cipherSuites.length) {
        for (const c of constituentsFor(
          location,
          fields.line,
          "haproxy",
          cipherSuites,
        )) {
          push(c);
        }
      }
    }
    return components;
  }
  if (format === "openvpn") {
    // The TLS control channel (tls-version-min, tls-cipher,
    // tls-ciphersuites, tls-groups/ecdh-curve) and the data channel
    // (cipher, data-ciphers, data-ciphers-fallback) are separate: data
    // ciphers are recorded as algorithms beside the protocol, never as
    // TLS suites, so they do not decide forward secrecy.
    const fields = {};
    const dataCiphers = [];
    let dataLine;
    let inlineBlock;
    const listOf = (tokens) =>
      tokens
        .slice(1)
        .join(":")
        .split(":")
        .map((s) => s.trim())
        .filter(Boolean);
    const lines = String(text).split(/\r?\n/);
    lines.forEach((raw, index) => {
      const trimmed = raw.trim();
      // Inline <ca>, <key>, <tls-crypt> blocks hold key material: skip them.
      if (inlineBlock) {
        if (trimmed.toLowerCase() === `</${inlineBlock}>`) {
          inlineBlock = undefined;
        }
        return;
      }
      const blockOpen = /^<([A-Za-z0-9-]+)>$/.exec(trimmed);
      if (blockOpen) {
        inlineBlock = blockOpen[1].toLowerCase();
        return;
      }
      if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith(";")) {
        return;
      }
      const tokens = trimmed.split(/\s+/);
      const key = (tokens[0] || "").toLowerCase();
      if (key === "tls-version-min") {
        const version = normalizeTlsVersion(tokens[1]);
        if (version) {
          fields.versions = [version];
          fields.line = index + 1;
        }
      } else if (key === "tls-version-max") {
        const version = normalizeTlsVersion(tokens[1]);
        if (version) {
          fields.maxVersion = version;
          fields.line = fields.line || index + 1;
        }
      } else if (key === "tls-cipher" || key === "tls-ciphersuites") {
        // OpenVPN spells IANA names with dashes (TLS-ECDHE-RSA-WITH-...).
        const suites = cipherListEntries(listOf(tokens).join(":")).map(
          (suite) => (/^TLS-/i.test(suite) ? suite.replace(/-/g, "_") : suite),
        );
        fields.cipherSuites = [
          ...new Set([...(fields.cipherSuites || []), ...suites]),
        ];
        fields.line = fields.line || index + 1;
      } else if (
        key === "cipher" ||
        key === "data-ciphers" ||
        key === "ncp-ciphers" ||
        key === "data-ciphers-fallback"
      ) {
        for (const cipher of listOf(tokens)) {
          if (!dataCiphers.includes(cipher)) {
            dataCiphers.push(cipher);
          }
        }
        dataLine = dataLine || index + 1;
      } else if (key === "tls-groups" || key === "ecdh-curve") {
        fields.groups = [...(fields.groups || []), ...listOf(tokens)];
        fields.line = fields.line || index + 1;
      } else if (key === "auth") {
        // The auth digest is the data channel's HMAC, kept beside the
        // suite list.
        if (tokens[1]) {
          fields.authDigest = tokens[1];
        }
      }
    });
    if (
      fields.versions ||
      fields.maxVersion ||
      fields.cipherSuites ||
      fields.groups ||
      dataCiphers.length
    ) {
      const line = fields.line || dataLine || 1;
      fields.versions =
        fields.versions ?? (fields.maxVersion && [fields.maxVersion]);
      const component = tlsProtocolComponent("openvpn", location, line, fields);
      if (dataCiphers.length) {
        component.properties.push({
          name: "cdx:crypto:openvpn:dataCiphers",
          value: dataCiphers.join(","),
        });
      }
      push(component);
      if (fields.cipherSuites) {
        for (const c of constituentsFor(
          location,
          line,
          "openvpn",
          fields.cipherSuites,
        )) {
          push(c);
        }
      }
      if (dataCiphers.length) {
        for (const c of constituentsFor(
          location,
          dataLine,
          "openvpn:data-channel",
          dataCiphers,
        )) {
          push(c);
        }
      }
    }
    return components;
  }
  if (format === "wireguard") {
    // wg-quick keys are case-insensitive. Each [Peer] section counts on
    // its own: the key exchange is post-quantum hardened only for peers
    // that set a PresharedKey.
    const lines = String(text).split(/\r?\n/);
    let hasPrivateKey = false;
    let keyLine = 1;
    let section = "";
    let peers = 0;
    let presharedPeers = 0;
    let peerHasPsk = false;
    const closePeer = () => {
      if (section === "peer" && peerHasPsk) {
        presharedPeers++;
      }
    };
    lines.forEach((raw, index) => {
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith("#")) {
        return;
      }
      const header = /^\[([A-Za-z]+)\]$/.exec(trimmed);
      if (header) {
        closePeer();
        section = header[1].toLowerCase();
        peerHasPsk = false;
        if (section === "peer") {
          peers++;
        }
        return;
      }
      const key = trimmed.split("=")[0].trim().toLowerCase();
      if (key === "privatekey" && (section === "interface" || !section)) {
        hasPrivateKey = true;
        keyLine = index + 1;
      } else if (key === "presharedkey" && section === "peer") {
        peerHasPsk = true;
      }
    });
    closePeer();
    if (hasPrivateKey) {
      // WireGuard is X25519 + ChaCha20-Poly1305 + BLAKE2s by design.
      // Only facts are recorded, never key values.
      const component = infraComponent(
        { oid: "1.3.101.110", cryptoFunctions: ["keygen", "keyderive"] },
        location,
        keyLine,
        "wireguard:PrivateKey",
        "wireguard",
      );
      if (component) {
        appendUniqueProperty(
          component.properties,
          "cdx:crypto:wireguard:presharedKey",
          String(peers > 0 && presharedPeers === peers),
        );
        appendUniqueProperty(
          component.properties,
          "cdx:crypto:wireguard:peers",
          String(peers),
        );
        appendUniqueProperty(
          component.properties,
          "cdx:crypto:wireguard:presharedKeyPeers",
          String(presharedPeers),
        );
        push(component);
      }
    }
    return components;
  }
  return components;
}
