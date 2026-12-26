/**
 * The key exchange of a TLS configuration component (cdxgen/cdxgen#5231). A
 * server that uses the system's OpenSSL takes the first of these that is
 * set: a TLS version ceiling below 1.3, its own group list, a list it
 * inherits from another file of the same server, the list of the image's
 * openssl.cnf, and the default of the library. Where the BOM does not show
 * which of them applies, nothing is claimed.
 */

import {
  OPENSSL_GROUP_RELEASES,
  opensslGroupListOutcome,
} from "./opensslGroupNames.js";
import { isBelowTls13, PQ_GROUPS } from "./tlsGroupConfig.js";

// The configuration sources a local server reads, each using the system TLS
// library and its openssl.cnf.
const SYSTEM_TLS_SERVER_SOURCES = new Set([
  "nginx",
  "apache",
  "infra:haproxy",
  "infra:openvpn",
]);

// Where a distribution or a source build keeps the openssl.cnf its library
// loads. A file elsewhere (a test fixture, an application's own) decides
// nothing for a server.
const SYSTEM_OPENSSL_CONF_DIRS = [
  "/etc/ssl/",
  "/etc/pki/tls/",
  "/usr/lib/ssl/",
  "/usr/local/ssl/",
];

// Directory names that end the path of a server's configuration tree.
const SERVER_ROOT_DIRS = new Set(["nginx", "apache2", "httpd"]);
// Directories nginx includes inside its http block by convention.
const NGINX_HTTP_INCLUDE_DIRS = new Set(["conf.d", "http.d", "sites-enabled"]);

const OS_PURL_PREFIXES = ["pkg:deb/", "pkg:rpm/", "pkg:apk/", "pkg:alpm/"];

function propertyValue(component, name) {
  return component.properties?.find((property) => property.name === name)
    ?.value;
}

const TLS_CONFIG_REF = "crypto/protocol/tls-config/";

// The path of the file a configuration component was read from: its
// occurrence or, in a BOM without evidence, the path its bom-ref encodes.
function componentLocation(component) {
  const location = component.evidence?.occurrences?.[0]?.location;
  const ref = String(component["bom-ref"] ?? "");
  if (location || !ref.startsWith(TLS_CONFIG_REF)) {
    return String(location ?? "");
  }
  let path = ref.slice(TLS_CONFIG_REF.length);
  if (path.startsWith("infra:")) {
    path = path.slice("infra:".length, path.lastIndexOf(":"));
  }
  try {
    return decodeURIComponent(path);
  } catch {
    return path;
  }
}

const classOf = (hybridPq) => (hybridPq ? "hybrid-pq" : "classical");

// The single value of a set, undefined when it holds none or several.
const only = (values) => (values.size === 1 ? [...values][0] : undefined);

/**
 * Whether the BOM inventories more than one image, so that a file of one must
 * not decide for a server of another: several operating systems, OS packages
 * of several distributions, or several container images as components.
 *
 * @param {Object[]} components Flattened BOM components
 * @returns {boolean}
 */
function hasSeveralImages(components) {
  const systems = new Set();
  const distros = new Set();
  const images = new Set();
  for (const component of components) {
    const purl = String(component.purl ?? "");
    if (component.type === "operating-system") {
      systems.add(
        `${String(component.name).toLowerCase()}@${component.version}`,
      );
    } else if (purl.startsWith("pkg:oci/")) {
      images.add(purl);
    } else if (OS_PURL_PREFIXES.some((prefix) => purl.startsWith(prefix))) {
      const qualifiers = purl.slice(purl.indexOf("?") + 1).split("&");
      const distro = qualifiers.find((entry) => entry.startsWith("distro="));
      if (purl.includes("?") && distro) {
        distros.add(distro);
      }
    }
  }
  return systems.size > 1 || distros.size > 1 || images.size > 1;
}

// The configuration tree a server file belongs to: the path up to its nginx,
// apache2 or httpd directory, else its directory without a conf.d or
// sites-enabled part.
function serverTreeOf(location) {
  const directories = location.split("/").slice(0, -1);
  const root = directories.findLastIndex((part) => SERVER_ROOT_DIRS.has(part));
  if (root >= 0) {
    return directories.slice(0, root + 1).join("/");
  }
  while (
    NGINX_HTTP_INCLUDE_DIRS.has(directories.at(-1)) ||
    directories.at(-1) === "sites-available"
  ) {
    directories.pop();
  }
  return directories.join("/");
}

/**
 * Whether the server surely inherits a file's server-wide list: not a file of
 * an *-available directory that no link enables, and for a top-level nginx
 * directive only a file in a directory included in the http block.
 *
 * @param {Object} component Component with cdx:crypto:tls:serverWideGroups
 * @param {string} source nginx or apache
 * @returns {boolean}
 */
function isSurelyIncluded(component, source) {
  const location = componentLocation(component);
  const used = propertyValue(component, "cdx:crypto:tls:enabledBy") ?? location;
  const directories = used.split("/").slice(0, -1);
  if (directories.some((part) => part.endsWith("-available"))) {
    return false;
  }
  return (
    source !== "nginx" ||
    propertyValue(component, "cdx:crypto:tls:serverWideScope") === "http" ||
    NGINX_HTTP_INCLUDE_DIRS.has(directories.at(-1))
  );
}

// The HAProxy defaults a scope takes what it does not set from.
function haproxyDefaultsScope(scope) {
  return scope?.startsWith("bind") ? "bind-defaults" : "server-defaults";
}

// The group lists other configuration components can inherit.
function inheritableLists(components) {
  const lists = [];
  for (const component of components) {
    const source = propertyValue(component, "cdx:crypto:tls:configSource");
    const location = componentLocation(component);
    if (source === "nginx" || source === "apache") {
      const groups = propertyValue(
        component,
        "cdx:crypto:tls:serverWideGroups",
      );
      if (groups) {
        lists.push({
          key: `${source} ${serverTreeOf(location)}`,
          location,
          klass: classOf(groups.split(",").some((g) => PQ_GROUPS.has(g))),
          sure: isSurelyIncluded(component, source),
        });
      }
    } else if (source === "infra:haproxy") {
      const scope = propertyValue(component, "cdx:crypto:haproxy:scope");
      const hybrid = propertyValue(
        component,
        "cdx:crypto:tls:configuredHybridPq",
      );
      if (scope?.endsWith("-defaults") && hybrid !== undefined) {
        lists.push({
          key: `${scope} ${serverTreeOf(location)}`,
          location,
          klass: classOf(hybrid === "true"),
          sure: true,
        });
      }
    }
  }
  return lists;
}

function isSystemOpensslConf(component) {
  const location = componentLocation(component);
  return (
    propertyValue(component, "cdx:crypto:tls:configSource") === "openssl-cnf" &&
    SYSTEM_OPENSSL_CONF_DIRS.some((dir) => location.startsWith(dir))
  );
}

/**
 * What the OpenSSL releases of the BOM make of the group list of an
 * openssl.cnf component. Without a release in the BOM, every release that
 * differs in what it accepts is tried.
 *
 * @param {Object} component openssl.cnf protocol component
 * @param {Object} context Result of createTlsResolutionContext
 * @returns {{ignored: boolean, accepted: boolean, klass: string|undefined}|undefined}
 *   ignored when every release drops the list, accepted when every release
 *   takes it, and the key-exchange class that results, undefined when the
 *   releases disagree; undefined for a component without a list
 */
function opensslConfOutcome(component, context) {
  const list = propertyValue(component, "cdx:crypto:tls:configuredGroupList");
  if (list === undefined) {
    const hybrid = propertyValue(
      component,
      "cdx:crypto:tls:configuredHybridPq",
    );
    return hybrid === undefined
      ? undefined
      : { ignored: false, accepted: true, klass: classOf(hybrid === "true") };
  }
  const releases = context.opensslVersions.length
    ? context.opensslVersions
    : OPENSSL_GROUP_RELEASES;
  const outcomes = releases.map((version) => {
    const outcome = opensslGroupListOutcome(list, version);
    return (
      outcome && {
        accepted: outcome.accepted,
        klass: outcome.accepted
          ? classOf(outcome.hybridPq)
          : context.opensslDefaultClass(version),
      }
    );
  });
  if (outcomes.some((outcome) => !outcome)) {
    return { ignored: false, accepted: false, klass: undefined };
  }
  return {
    ignored: outcomes.every((outcome) => !outcome.accepted),
    accepted: outcomes.every((outcome) => outcome.accepted),
    klass: only(new Set(outcomes.map((outcome) => outcome.klass))),
  };
}

// Records on an openssl.cnf component what OpenSSL makes of its list: a list
// it drops is marked and says nothing about post-quantum support.
function recordOpensslConfOutcome(component, outcome) {
  if (
    propertyValue(component, "cdx:crypto:tls:configuredGroupList") === undefined
  ) {
    return;
  }
  const replaced = ["cdx:crypto:tls:configuredGroupsIgnored"];
  const added = [];
  if (outcome.ignored) {
    replaced.push("cdx:crypto:tls:configuredHybridPq");
    added.push({
      name: "cdx:crypto:tls:configuredGroupsIgnored",
      value: "true",
    });
  } else if (outcome.accepted && outcome.klass) {
    replaced.push("cdx:crypto:tls:configuredHybridPq");
    added.push({
      name: "cdx:crypto:tls:configuredHybridPq",
      value: String(outcome.klass === "hybrid-pq"),
    });
  }
  component.properties = [
    ...component.properties.filter(({ name }) => !replaced.includes(name)),
    ...added,
  ];
}

/**
 * Collects the facts of a BOM that resolving its TLS configuration
 * components needs, once, before any of them is changed.
 *
 * @param {Object[]} components Flattened BOM components
 * @param {Object} libraries
 * @param {Set<string>} libraries.all Default classes of every component
 * @param {Set<string>} libraries.systemTls Default classes of the system
 *   OpenSSL and LibreSSL packages
 * @param {Set<string>} libraries.jdk Default classes of the JDKs
 * @param {number[][]} libraries.opensslVersions Releases of the system OpenSSL
 * @param {Function} libraries.opensslDefaultClass Default class of a release
 * @returns {Object}
 */
export function createTlsResolutionContext(components, libraries) {
  const context = {
    ...libraries,
    severalImages: hasSeveralImages(components),
    lists: inheritableLists(components),
  };
  context.opensslConfs = components
    .filter(isSystemOpensslConf)
    .map((component) => ({
      location: componentLocation(component),
      outcome: opensslConfOutcome(component, context),
      cappedBelowTls13: isBelowTls13(component),
    }));
  return context;
}

// The default of the library that serves a source: the system TLS library for
// the servers that use it, the JDK for java.security, and for any other source
// the one default the whole BOM agrees on.
function stackDefault(source, context) {
  if (SYSTEM_TLS_SERVER_SOURCES.has(source) || source === "openssl-cnf") {
    return only(context.systemTls);
  }
  return only(source === "java-security" ? context.jdk : context.all);
}

// What the other files of the same server say for a file without a list:
// {klass, from} when they decide, {unsure} with the classes they may set
// otherwise, and undefined when they disagree.
function inheritedFromServer(component, source, context) {
  const location = componentLocation(component);
  const scope =
    source === "infra:haproxy"
      ? haproxyDefaultsScope(
          propertyValue(component, "cdx:crypto:haproxy:scope"),
        )
      : source;
  const key = `${scope} ${serverTreeOf(location)}`;
  const lists = context.lists.filter(
    (list) =>
      list.key === key &&
      (!context.severalImages || list.location === location),
  );
  const sure = lists.filter((list) => list.sure);
  const unsure = new Set(
    context.lists
      .filter((list) => list.key === key && !sure.includes(list))
      .map((list) => list.klass),
  );
  if (!sure.length) {
    return { unsure };
  }
  const klass = only(new Set(sure.map((list) => list.klass)));
  if (!klass || [...unsure].some((other) => other !== klass)) {
    return undefined;
  }
  return { klass, from: sure[0].location };
}

// What openssl.cnf says for a server: {klass, from} when it decides, {} when
// it has no list OpenSSL keeps, and undefined when the answer is unknown.
function inheritedFromOpensslConf(context) {
  const lists = context.opensslConfs.filter(({ outcome }) => outcome);
  const kept = lists.filter(({ outcome }) => !outcome.ignored);
  if (!kept.length) {
    return {};
  }
  if (context.severalImages || kept.some(({ outcome }) => !outcome.klass)) {
    return undefined;
  }
  const klass = only(
    new Set(lists.map(({ outcome }) => outcome.klass).filter(Boolean)),
  );
  return klass && { klass, from: kept[0].location };
}

// The answer for a server file that states no group list of its own.
function inheritedKeyExchange(component, source, context) {
  const server = inheritedFromServer(component, source, context);
  if (!server) {
    return undefined;
  }
  if (server.klass) {
    return { klass: server.klass, source: "configured", from: server.from };
  }
  const conf = inheritedFromOpensslConf(context);
  if (!conf) {
    return undefined;
  }
  const fallback = stackDefault(source, context);
  const answer = conf.klass
    ? { klass: conf.klass, source: "configured", from: conf.from }
    : fallback && { klass: fallback, source: "default" };
  // A list the server may or may not include must not contradict the answer.
  return answer && [...server.unsure].every((klass) => klass === answer.klass)
    ? answer
    : undefined;
}

// The answer before the openssl.cnf version ceiling is considered.
function keyExchangeOf(component, source, servedLocally, context) {
  // Hybrid groups exist in TLS 1.3 only.
  if (isBelowTls13(component)) {
    return { klass: "classical", source: "configured" };
  }
  if (source === "openssl-cnf") {
    const outcome = opensslConfOutcome(component, context);
    if (outcome) {
      return (
        outcome.klass && {
          klass: outcome.klass,
          source: outcome.ignored ? "default" : "configured",
        }
      );
    }
  }
  const configured = new Set(
    (component.properties || [])
      .filter(({ name }) => name === "cdx:crypto:tls:configuredHybridPq")
      .map(({ value }) => value),
  );
  if (configured.size) {
    // Files of different images merged into one component disagree.
    return configured.size === 1
      ? { klass: classOf(configured.has("true")), source: "configured" }
      : undefined;
  }
  if (!servedLocally) {
    return undefined;
  }
  if (SYSTEM_TLS_SERVER_SOURCES.has(source)) {
    return inheritedKeyExchange(component, source, context);
  }
  const fallback = stackDefault(source, context);
  return fallback && { klass: fallback, source: "default" };
}

/**
 * The effective key exchange of one TLS protocol component, and on an
 * openssl.cnf component the record of a list OpenSSL drops.
 *
 * @param {Object} component TLS protocol component
 * @param {boolean} servedLocally Whether a stack of this BOM serves it
 * @param {Object} context Result of createTlsResolutionContext
 * @returns {{klass: string, source: string, from: (string|undefined), stackDefault: (string|undefined)}|undefined}
 *   undefined when the BOM does not show which key exchange applies
 */
export function resolveTlsKeyExchange(component, servedLocally, context) {
  const source = String(
    propertyValue(component, "cdx:crypto:tls:configSource") || "",
  );
  if (source === "openssl-cnf") {
    const outcome = opensslConfOutcome(component, context);
    if (outcome) {
      recordOpensslConfOutcome(component, outcome);
    }
  }
  const answer = keyExchangeOf(component, source, servedLocally, context);
  if (!answer) {
    return undefined;
  }
  // openssl.cnf may cap the version for a server that states none.
  if (
    answer.klass === "hybrid-pq" &&
    SYSTEM_TLS_SERVER_SOURCES.has(source) &&
    propertyValue(component, "cdx:crypto:tls:configuredVersions") ===
      undefined &&
    context.opensslConfs.some(({ cappedBelowTls13 }) => cappedBelowTls13)
  ) {
    return undefined;
  }
  return { ...answer, stackDefault: stackDefault(source, context) };
}
