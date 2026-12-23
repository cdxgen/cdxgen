// TLS settings written in Java, Python, C, C++, PHP and Ruby code. atom writes
// them as records beside the reachables slices (`<slices>.crypto.json`), one
// per call or assignment; this module puts the records of one object together
// and hands them to the builder of the JavaScript settings.

import { compareCodeUnits } from "../core/compare.js";
import { cryptoRecordsFile, readSlicesFile } from "./atomUtils.js";
import { buildTlsGroupComponents } from "./cbomutils.js";
import { cipherListEntries, normalizeTlsVersion } from "./tlsGroupConfig.js";
import { groupList } from "./tlsSourceSettings.js";

const VERSION_ORDER = ["ssl2", "ssl3", "1.0", "1.1", "1.2", "1.3"];

const WIRE_VERSIONS = new Map([
  [0x0300, "ssl3"],
  [0x0301, "1.0"],
  [0x0302, "1.1"],
  [0x0303, "1.2"],
  [0x0304, "1.3"],
]);

const LANGUAGES = new Map([
  ["JAVA", "java"],
  ["JAVASRC", "java"],
  ["JAR", "java"],
  ["JIMPLE", "java"],
  ["ANDROID", "java"],
  ["APK", "java"],
  ["DEX", "java"],
  ["PYTHON", "python"],
  ["PYTHONSRC", "python"],
  ["C", "c"],
  ["NEWC", "c"],
  ["PHP", "php"],
  ["RUBY", "ruby"],
  ["RUBYSRC", "ruby"],
]);

// `ssl.TLSVersion.TLSv1`, `OpenSSL::SSL::TLS1_VERSION` and `:TLSv1` name the
// constant in their last part; the dot of `TLSv1.1` is not a qualifier.
const bareName = (value) =>
  value
    .split("::")
    .at(-1)
    .replace(/^:/u, "")
    .split(/\.(?=[A-Za-z_])/u)
    .at(-1);

/**
 * The version a value of a minimum or maximum setting names. Constants that
 * leave the choice to the library, such as `MINIMUM_SUPPORTED` or 0, name none.
 */
const versionOf = (value) => {
  const wire = WIRE_VERSIONS.get(Number(value));
  return (
    wire ??
    normalizeTlsVersion(bareName(value).replace(/_(?:VERSION|METHOD)$/u, ""))
  );
};

/**
 * What one value of a protocol setting allows. libcurl constants state a
 * lower or upper bound; `SSLContext.getInstance("TLSv1.1")` limits the default
 * protocols of a client context to at most that version, while "TLS" and "SSL"
 * set no limit; every other spelling that names a version allows exactly it.
 */
const protocolBounds = (value, language, call) => {
  const name = bareName(value);
  if (name.startsWith("CURL_SSLVERSION_")) {
    const rest = name.slice("CURL_SSLVERSION_".length);
    const max = rest.startsWith("MAX_");
    const version = normalizeTlsVersion(max ? rest.slice(4) : rest);
    return version ? { [max ? "maxVersion" : "minVersion"]: version } : {};
  }
  const version = normalizeTlsVersion(
    name
      .replace(/^(?:PROTOCOL_|STREAM_CRYPTO_METHOD_)/u, "")
      .replace(/_(?:CLIENT|SERVER)$/u, ""),
  );
  if (!version) {
    return {};
  }
  return language === "java" && call.endsWith(".getInstance")
    ? { maxVersion: version }
    : { versions: [version] };
};

const listOf = (value, language) =>
  language === "java"
    ? value
        .split(",")
        .map((entry) => entry.trim())
        .filter(Boolean)
    : [value];

const pick = (versions, strongest) =>
  [...versions].sort(
    (left, right) =>
      (VERSION_ORDER.indexOf(left) - VERSION_ORDER.indexOf(right)) *
      (strongest ? -1 : 1),
  )[0];

const appendNew = (target, values) => {
  for (const value of values) {
    if (value && !target.includes(value)) {
      target.push(value);
    }
  }
};

/**
 * Adds what one record states to the setting of its object. A value the source
 * does not fix adds nothing.
 */
const addRecord = (site, record, language) => {
  const size = () =>
    site.listed.length +
    site.minimums.length +
    site.maximums.length +
    site.ciphers.length +
    site.groups.length;
  const before = size();
  const ciphersBefore = site.ciphers.length;
  const groupsBefore = site.groups.length;
  const values = (record.values || [])
    .filter((entry) => entry.kind === "literal" || entry.kind === "constant")
    .map((entry) => String(entry.value));
  switch (record.setting) {
    case "protocol":
      for (const value of values) {
        const bounds = protocolBounds(value, language, record.call);
        appendNew(site.listed, bounds.versions || []);
        appendNew(site.minimums, [bounds.minVersion]);
        appendNew(site.maximums, [bounds.maxVersion]);
      }
      break;
    case "protocols":
      for (const value of values) {
        appendNew(
          site.listed,
          listOf(value, language).map((entry) => versionOf(entry)),
        );
      }
      break;
    case "min-version":
      appendNew(site.minimums, values.map(versionOf));
      break;
    case "max-version":
      appendNew(site.maximums, values.map(versionOf));
      break;
    case "cipher-suites":
    case "cipher-suites-tls13":
      for (const value of values) {
        appendNew(
          site.ciphers,
          language === "java"
            ? listOf(bareName(value), language)
            : cipherListEntries(value),
        );
      }
      break;
    case "groups":
      for (const value of values) {
        for (const entry of listOf(value, language)) {
          appendNew(
            site.groups,
            groupList(bareName(entry).replace(/^NID_(?:X9_62_)?/u, "")),
          );
        }
      }
      break;
    default:
      // Options, context creation and settings a later atom adds state no
      // version, suite or group.
      return;
  }
  if (site.ciphers.length > ciphersBefore) {
    site.ciphersLine ??= record.line;
  }
  if (site.groups.length > groupsBefore) {
    site.groupsLine ??= record.line;
  }
  // A record that adds nothing, such as PROTOCOL_TLS_CLIENT, is no setting.
  if (size() > before) {
    site.calls.add(record.call);
    if (!site.lines.has(record.line)) {
      site.lines.set(record.line, record.call);
    }
  }
};

/**
 * The TLS settings of atom's records, one per object and method, in the shape
 * the JavaScript analyzer gives buildTlsGroupComponents.
 *
 * @param {Object} data Content of a crypto records file
 * @returns {Object[]} Settings, ordered by file and line
 */
export function tlsSettingsFromRecords(data) {
  if (data?.version !== 1 || !Array.isArray(data.records)) {
    return [];
  }
  const records = data.records
    .filter(
      (record) =>
        record?.type === "tls-setting" &&
        LANGUAGES.has(record.language) &&
        typeof record.file === "string" &&
        typeof record.call === "string",
    )
    .sort(
      (left, right) =>
        compareCodeUnits(left.file, right.file) ||
        (left.line ?? 0) - (right.line ?? 0) ||
        (left.column ?? 0) - (right.column ?? 0),
    );
  const sites = new Map();
  for (const record of records) {
    const key = JSON.stringify([
      record.file,
      record.objectId || `${record.line}:${record.column}`,
      record.parentMethod,
    ]);
    let site = sites.get(key);
    if (!site) {
      site = {
        language: LANGUAGES.get(record.language),
        fileName: record.file,
        calls: new Set(),
        lines: new Map(),
        listed: [],
        minimums: [],
        maximums: [],
        ciphers: [],
        groups: [],
      };
      sites.set(key, site);
    }
    // The first record that states something locates the component.
    const stated = site.calls.size;
    addRecord(site, record, site.language);
    if (!stated && site.calls.size) {
      site.line = record.line;
      site.column = record.column;
    }
  }
  const settings = [];
  for (const site of sites.values()) {
    const minVersion = pick(site.minimums, false);
    const maxVersion = pick(site.maximums, true);
    const from = VERSION_ORDER.indexOf(minVersion);
    const to = VERSION_ORDER.indexOf(maxVersion);
    const bounded =
      from >= 0 && to >= from
        ? VERSION_ORDER.slice(from, to + 1)
        : [minVersion, maxVersion].filter(Boolean);
    const versions = [...new Set([...site.listed, ...bounded])].sort(
      (left, right) =>
        VERSION_ORDER.indexOf(left) - VERSION_ORDER.indexOf(right),
    );
    if (!versions.length && !site.ciphers.length && !site.groups.length) {
      continue;
    }
    settings.push({
      fileName: site.fileName,
      line: site.line,
      column: site.column,
      configSource: "atom",
      refScheme: site.language,
      source: [...site.calls].sort(compareCodeUnits).join(","),
      occurrences: [...site.lines].map(([line, call]) => ({
        location: site.fileName,
        ...(line ? { line } : {}),
        symbol: call,
      })),
      minVersion,
      maxVersion,
      versions,
      ciphers: site.ciphers,
      ciphersLine: site.ciphersLine,
      groups: site.groups,
      groupsLine: site.groupsLine,
    });
  }
  return settings;
}

/**
 * The protocol components, and the algorithms of their suites and groups, for
 * the records atom wrote beside a reachables slices file. An atom that writes
 * no records leaves no file and adds nothing.
 *
 * @param {string} slicesFile Path of the reachables slices file
 * @param {string} src Scanned directory
 * @returns {Object[]} Cryptographic asset components
 */
export function collectAtomTlsComponents(slicesFile, src) {
  const file = cryptoRecordsFile(slicesFile);
  if (!file) {
    return [];
  }
  return buildTlsGroupComponents(
    tlsSettingsFromRecords(readSlicesFile(file, "crypto records")),
    src,
  );
}
