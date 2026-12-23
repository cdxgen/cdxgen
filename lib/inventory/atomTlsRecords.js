// TLS settings written in Java, Python, C, C++, PHP and Ruby code. atom writes
// them as records beside the reachables slices (`<slices>.crypto.json`), one
// per call or assignment; this module puts the records of one object together
// and hands them to the builder of the JavaScript settings.
//
// A version range is stated only as far as the code fixes it: a setting inside
// a branch, or with a value the source does not fix, still lists the versions
// it names but sets no bound.

import { compareCodeUnits } from "../core/compare.js";
import { cryptoRecordsFile, readSlicesFile } from "./atomUtils.js";
import { buildTlsGroupComponents, tlsSettingRef } from "./cbomutils.js";
import {
  cipherListEntries,
  newestTlsVersion,
  normalizeTlsVersion,
  weakestTlsVersion,
} from "./tlsGroupConfig.js";
import { groupList, remainingTlsVersions } from "./tlsSourceSettings.js";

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
 * What one value of a protocol setting states. libcurl constants state a lower
 * or upper bound; every other spelling that names a version allows exactly it.
 */
const protocolBounds = (value) => {
  const name = bareName(value);
  if (name.startsWith("CURL_SSLVERSION_")) {
    const rest = name.slice("CURL_SSLVERSION_".length);
    const max = rest.startsWith("MAX_");
    const version = normalizeTlsVersion(max ? rest.slice(4) : rest);
    return version ? { [max ? "max" : "min"]: version } : {};
  }
  const version = normalizeTlsVersion(
    name
      .replace(/^(?:PROTOCOL_|STREAM_CRYPTO_METHOD_)/u, "")
      .replace(/_(?:CLIENT|SERVER)$/u, ""),
  );
  return version ? { exact: version } : {};
};

const listOf = (value, language) =>
  language === "java"
    ? value
        .split(",")
        .map((entry) => entry.trim())
        .filter(Boolean)
    : [value];

// The version an SSL_OP_NO_* constant switches off.
const disabledBy = (value) => {
  const name = bareName(value);
  const at = name.indexOf("OP_NO_");
  return at === 0 || at === 4
    ? normalizeTlsVersion(name.slice(at + "OP_NO_".length))
    : undefined;
};

const appendNew = (target, values) => {
  for (const value of values) {
    if (value && !target.includes(value)) {
      target.push(value);
    }
  }
};

const emptySite = () => ({
  calls: new Set(),
  lines: new Map(),
  // Versions some statement names, whether or not it takes effect everywhere.
  named: [],
  // The last minimum and maximum set; `null` when a later statement leaves it
  // open.
  min: undefined,
  max: undefined,
  // Versions of the lists and pins; a list that is not complete, or that runs
  // only on some paths, leaves the newest version open.
  exact: [],
  exactOpen: false,
  disabled: new Set(),
  ciphers: [],
  groups: [],
});

// A minimum or maximum as the last statement leaves it.
const setBound = (site, bound, version, certain) => {
  appendNew(site.named, [version]);
  site[bound] = certain && version ? version : null;
};

const addExact = (site, versions, complete) => {
  appendNew(site.named, versions);
  appendNew(site.exact, versions);
  site.exactOpen ||= !complete;
};

const isStated = (entry) =>
  entry.kind === "literal" || entry.kind === "constant";

/**
 * Adds what one record states to the setting of its object. A value the source
 * does not fix adds nothing, and leaves open what it would have bounded.
 */
const addRecord = (site, record, language) => {
  const entries = record.values || [];
  const values = entries.filter(isStated).map((entry) => String(entry.value));
  const resolved = values.length === entries.length;
  const always = !record.conditional;
  const size = () =>
    site.named.length +
    site.disabled.size +
    site.ciphers.length +
    site.groups.length;
  const before = size();
  const ciphersBefore = site.ciphers.length;
  const groupsBefore = site.groups.length;
  switch (record.setting) {
    case "protocol": {
      // The name of a Java context bounds the protocols of its clients only:
      // nothing for a server, and unknown when the use is not in sight.
      if (language === "java" && record.call.endsWith(".getInstance")) {
        if (record.use === "server") {
          break;
        }
        for (const value of values) {
          const version = protocolBounds(value).exact;
          if (version && record.use === "client") {
            setBound(site, "max", version, always);
          } else if (version) {
            appendNew(site.named, [version]);
          }
        }
        break;
      }
      const bounds = values.map(protocolBounds);
      for (const bound of bounds) {
        if (bound.min) {
          setBound(site, "min", bound.min, always);
        }
        if (bound.max) {
          setBound(site, "max", bound.max, always);
        }
      }
      const exact = bounds.map((bound) => bound.exact).filter(Boolean);
      // A name such as PROTOCOL_TLS_CLIENT alone selects no version and
      // bounds nothing.
      if (exact.length || !resolved) {
        addExact(
          site,
          exact,
          always && resolved && exact.length === values.length,
        );
      }
      break;
    }
    case "protocols": {
      const listed = values.flatMap((value) => listOf(value, language));
      const versions = listed.map(versionOf);
      const complete =
        resolved &&
        listed.every(
          (entry, index) => versions[index] || entry === "SSLv2Hello",
        );
      addExact(site, versions.filter(Boolean), always && complete);
      break;
    }
    case "min-version":
    case "max-version": {
      const bound = record.setting === "min-version" ? "min" : "max";
      const version = resolved ? versionOf(values[0] ?? "") : undefined;
      // A constant such as MAXIMUM_SUPPORTED lifts the bound.
      setBound(site, bound, version, always);
      break;
    }
    case "options":
      if (always) {
        for (const version of values.map(disabledBy)) {
          if (version) {
            site.disabled.add(version);
          }
        }
      }
      break;
    case "options-cleared":
      // An unresolved value may switch any version back on.
      if (!resolved) {
        site.disabled.clear();
      }
      for (const version of values.map(disabledBy)) {
        site.disabled.delete(version);
      }
      break;
    case "options-replaced": {
      const flags = resolved ? values.map(disabledBy).filter(Boolean) : [];
      if (always) {
        site.disabled = new Set(flags);
      } else {
        for (const version of site.disabled) {
          if (!flags.includes(version)) {
            site.disabled.delete(version);
          }
        }
      }
      break;
    }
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
      // Context creation and settings a later atom adds state no version,
      // suite or group.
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
    if (!site.calls.size) {
      site.line = record.line;
      site.column = record.column;
    }
    site.calls.add(record.call);
    if (!site.lines.has(record.line)) {
      site.lines.set(record.line, record.call);
    }
  }
};

const byVersion = (left, right) =>
  VERSION_ORDER.indexOf(left) - VERSION_ORDER.indexOf(right);

/** The version range and list a site states, after its options. */
const versionsOf = (site) => {
  const disabled = [...site.disabled].sort(byVersion);
  const newestListed = site.exactOpen
    ? undefined
    : newestTlsVersion(site.exact);
  const bounds = [site.max, newestListed].filter(Boolean);
  let maxVersion = bounds.length ? weakestTlsVersion(bounds) : undefined;
  let minVersion = site.min || undefined;
  let versions = [
    ...new Set([...site.named, ...[minVersion, maxVersion].filter(Boolean)]),
  ]
    .filter(
      (version) =>
        !(maxVersion && byVersion(version, maxVersion) > 0) &&
        !(minVersion && byVersion(version, minVersion) < 0),
    )
    .sort(byVersion);
  const range =
    minVersion && maxVersion && !site.exact.length
      ? remainingTlsVersions(minVersion, maxVersion, disabled, false)
      : undefined;
  versions = range ?? versions.filter((version) => !disabled.includes(version));
  if (disabled.length) {
    const left = remainingTlsVersions(
      minVersion ?? "1.0",
      maxVersion ?? "1.3",
      disabled,
      false,
    );
    // TLS 1.3 switched off fixes the newest version, and TLS 1.0 and 1.1
    // switched off the oldest, whatever the library's defaults are.
    if (maxVersion || disabled.includes("1.3")) {
      maxVersion = left.at(-1);
    }
    if (minVersion || (disabled.includes("1.0") && disabled.includes("1.1"))) {
      minVersion = left[0];
    }
  }
  return { minVersion, maxVersion, versions, disabled };
};

const siteSetting = (site, language, fileName) => {
  const { minVersion, maxVersion, versions, disabled } = versionsOf(site);
  if (
    !versions.length &&
    !maxVersion &&
    !disabled.length &&
    !site.ciphers.length &&
    !site.groups.length
  ) {
    return undefined;
  }
  return {
    fileName,
    line: site.line,
    column: site.column,
    configSource: "atom",
    refScheme: language,
    source: [...site.calls].sort(compareCodeUnits).join(","),
    occurrences: [...site.lines].map(([line, call]) => ({
      location: fileName,
      ...(line ? { line } : {}),
      symbol: call,
    })),
    minVersion,
    maxVersion,
    versions,
    ...(disabled.length ? { disabledVersions: disabled } : {}),
    ciphers: site.ciphers,
    ciphersLine: site.ciphersLine,
    groups: site.groups,
    groupsLine: site.groupsLine,
  };
};

/**
 * The TLS settings of atom's records, one per object and method, in the shape
 * the JavaScript analyzer gives buildTlsGroupComponents. Where the callers of a
 * helper pass different values (`via`), there is one setting per value.
 *
 * @param {Object} data Content of a crypto records file
 * @returns {Object[]} Settings with the purls of their records, ordered by file
 *   and line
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
  const objects = new Map();
  for (const record of records) {
    const key = JSON.stringify([
      record.file,
      record.objectId || `${record.line}:${record.column}`,
      record.parentMethod,
    ]);
    if (!objects.has(key)) {
      objects.set(key, []);
    }
    objects.get(key).push(record);
  }
  const settings = [];
  for (const own of objects.values()) {
    const language = LANGUAGES.get(own[0].language);
    const callers = [...new Set(own.map((record) => record.via))]
      .filter(Boolean)
      .sort(compareCodeUnits);
    const seen = new Map();
    for (const caller of callers.length ? callers : [undefined]) {
      const site = emptySite();
      for (const record of own) {
        if (!record.via || record.via === caller) {
          addRecord(site, record, language);
        }
      }
      const setting = siteSetting(site, language, own[0].file);
      if (setting) {
        seen.set(JSON.stringify(setting), {
          ...setting,
          purls: [...new Set(own.flatMap((record) => record.purls || []))],
        });
      }
    }
    [...seen.values()].forEach((setting, index) => {
      settings.push(
        seen.size > 1 ? { ...setting, variant: `v${index + 1}` } : setting,
      );
    });
  }
  return settings;
}

/**
 * The protocol components, and the algorithms of their suites and groups, for
 * the records atom wrote beside a reachables slices file, with the components
 * each library provides. An atom that writes no records leaves no file and adds
 * nothing.
 *
 * @param {string} slicesFile Path of the reachables slices file
 * @param {string} src Scanned directory
 * @returns {{components: Object[], providesByPurl: Object<string, Set<string>>}}
 */
export function collectAtomTlsCrypto(slicesFile, src) {
  const file = cryptoRecordsFile(slicesFile);
  const settings = file
    ? tlsSettingsFromRecords(readSlicesFile(file, "crypto records"))
    : [];
  const providesByPurl = Object.create(null);
  for (const setting of settings) {
    for (const purl of setting.purls) {
      providesByPurl[purl] ??= new Set();
      providesByPurl[purl].add(tlsSettingRef(setting));
    }
  }
  return {
    components: buildTlsGroupComponents(settings, src),
    providesByPurl,
  };
}
