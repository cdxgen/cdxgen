/**
 * Read the package names out of the URLs of public registries, one small
 * decoder per host family. The HTTP guard and the fetch layer use this to
 * catch a request that names an internal package.
 *
 * A decoder returns the identifiers a URL names, an empty list for a URL that
 * names no package (a service index, a checksum database tile), or undefined
 * for a shape it does not know. Where a path is ambiguous, every reading is
 * returned: asking about one name too many only suppresses a request.
 */

import { thoughtLog } from "./logger.js";
import { findPublicRegistry } from "./packagePolicy.js";

/** Build an identifier from a full name such as `acme/billing`. */
function named(type, fullName, extra) {
  const parts = fullName.split("/").filter(Boolean);
  if (!parts.length) {
    return undefined;
  }
  return {
    type,
    namespace: parts.slice(0, -1).join("/"),
    name: parts.at(-1),
    ...extra,
  };
}

function list(...identifiers) {
  return identifiers.flat().filter(Boolean);
}

/** An npm package name, also under its DefinitelyTyped origin. */
function npmNames(fullName) {
  const identifiers = list(named("npm", fullName));
  const typed = fullName.startsWith("@types/")
    ? fullName.slice("@types/".length)
    : "";
  const separator = typed.indexOf("__");
  if (separator > 0) {
    identifiers.push(
      named(
        "npm",
        `@${typed.slice(0, separator)}/${typed.slice(separator + 2)}`,
      ),
    );
  }
  return identifiers;
}

/** The name in `@scope/name/...` or `name/...`. */
function leadingNpmName(segments) {
  const parts = segments.flatMap((segment) => segment.split("/"));
  if (!parts.length) {
    return undefined;
  }
  return parts[0].startsWith("@") ? parts.slice(0, 2).join("/") : parts[0];
}

/** Every `name` that a file name `name-version...` could stand for. */
function fileNames(type, file) {
  const identifiers = [];
  for (let i = 1; i < file.length - 1; i++) {
    const next = file[i + 1];
    if (file[i] === "-" && ((next >= "0" && next <= "9") || next === "v")) {
      identifiers.push(named(type, file.slice(0, i)));
    }
  }
  return identifiers.length ? identifiers : undefined;
}

function withoutSuffix(text, suffix) {
  return text.endsWith(suffix) ? text.slice(0, -suffix.length) : text;
}

function npm({ segments, url }) {
  if (!segments.length) {
    return [];
  }
  if (segments[0] === "-") {
    const text = url.searchParams.get("text");
    if (segments[1] === "package") {
      return npmNames(leadingNpmName(segments.slice(2)) || "");
    }
    if (segments[1] === "v1" && segments[2] === "search") {
      return text ? npmNames(text) : [];
    }
    return segments[1] === "ping" ? [] : undefined;
  }
  // api.npmjs.org/downloads/point/last-week/<name>
  if (segments[0] === "downloads" && segments.length > 3) {
    return npmNames(leadingNpmName(segments.slice(3)));
  }
  // www.npmjs.com/package/<name>
  if (segments[0] === "package" && segments.length > 1) {
    return npmNames(leadingNpmName(segments.slice(1)));
  }
  return npmNames(leadingNpmName(segments));
}

function npmCdn({ segments }) {
  const parts = segments[0] === "npm" ? segments.slice(1) : segments;
  const name = leadingNpmName(parts);
  if (!name) {
    return [];
  }
  const version = name.indexOf("@", 1);
  return npmNames(version > 0 ? name.slice(0, version) : name);
}

function jsrScoped(scope, name) {
  const bare = scope.startsWith("@") ? scope.slice(1) : scope;
  return list(
    named("jsr", `@${bare}/${name}`),
    named("npm", `@${bare}/${name}`),
    named("generic", `${bare}/${name}`),
  );
}

function jsr({ segments, url }) {
  if (!segments.length) {
    return [];
  }
  if (segments[0].startsWith("@")) {
    const [scope, name] = segments;
    return name ? jsrScoped(scope, name) : list(named("jsr", scope));
  }
  if (segments[0] === "scopes" && segments[1]) {
    return segments[2] === "packages" && segments[3]
      ? jsrScoped(segments[1], segments[3])
      : list(named("jsr", `@${segments[1]}/`));
  }
  if (segments[0] === "packages") {
    const query = url.searchParams.get("query");
    return query ? list(named("jsr", query)) : [];
  }
  return undefined;
}

/** `@jsr/scope__name` is how npm.jsr.io spells `@scope/name`. */
function jsrNpm({ segments }) {
  const name = leadingNpmName(segments);
  if (!name) {
    return [];
  }
  const bare = name.startsWith("@jsr/") ? name.slice("@jsr/".length) : "";
  const separator = bare.indexOf("__");
  return list(
    npmNames(name),
    separator > 0
      ? jsrScoped(bare.slice(0, separator), bare.slice(separator + 2))
      : [],
  );
}

function pypi({ segments }) {
  if (!segments.length) {
    return [];
  }
  const [first, second, third] = segments;
  if (["pypi", "simple", "project", "integrity"].includes(first)) {
    return second ? list(named("pypi", second)) : [];
  }
  if (first === "packages") {
    // /packages/<hash>/<hash>/<hash>/<file> and /packages/source/n/name/<file>
    return fileNames("pypi", segments.at(-1));
  }
  if (first === "search") {
    return third ? undefined : [];
  }
  return undefined;
}

const MAVEN_PREFIXES = [
  ["dl", "android", "maven2"],
  ["maven2"],
  ["m2"],
  ["repo"],
];

function mavenCoordinates(groupSegments, name) {
  return name
    ? { type: "maven", namespace: groupSegments.join("."), name }
    : undefined;
}

function maven({ segments, url }) {
  const prefix = MAVEN_PREFIXES.find((candidate) =>
    candidate.every((part, i) => segments[i] === part),
  );
  let path = prefix ? segments.slice(prefix.length) : segments;
  // oss.sonatype.org and repository.apache.org nest it under the repository.
  if (path[0] === "content" || path[0] === "service") {
    path = path.slice(3);
  }
  if (path.length < 2) {
    return [];
  }
  const directory = url.pathname.endsWith("/");
  const file = directory ? "" : path.at(-1);
  const parts = directory ? path : path.slice(0, -1);
  const artifact = (cut) =>
    parts.length > cut
      ? mavenCoordinates(parts.slice(0, -cut), parts.at(-cut))
      : undefined;
  if (directory || file.startsWith("maven-metadata.xml")) {
    // Either group/artifact or group/artifact/version.
    return list(artifact(1), artifact(2));
  }
  return list(artifact(2));
}

// cdxgen asks deps.dev about checksums only. Any other URL there can hold names
// of several ecosystems and is not understood.
function depsDev({ segments, url }) {
  const isHashQuery =
    segments.join("/") === "v3/query" &&
    [...url.searchParams.keys()].every((key) => key.startsWith("hash."));
  return !segments.length || isHashQuery ? [] : undefined;
}

function mavenSearch({ segments, url }) {
  const query = url.searchParams.get("q");
  if (segments[0] === "artifact" && segments.length > 2) {
    return list(mavenCoordinates([segments[1]], segments[2]));
  }
  if (!query) {
    return segments.length ? undefined : [];
  }
  const values = { g: "", a: "", fc: "", c: "" };
  let understood = false;
  for (const term of query.split(/\s+/)) {
    if (term === "AND") {
      continue;
    }
    const separator = term.indexOf(":");
    const field = term.slice(0, separator);
    const value = term.slice(separator + 1).replaceAll('"', "");
    if (field === "1") {
      understood = true;
    } else if (field in values) {
      values[field] = value;
      understood = true;
    }
  }
  if (!understood) {
    return undefined;
  }
  const className = values.fc || values.c;
  return list(
    values.g || values.a
      ? { type: "maven", namespace: values.g, name: values.a || "-" }
      : undefined,
    className
      ? mavenCoordinates(
          className.split(".").slice(0, -1),
          className.split(".").at(-1),
        )
      : undefined,
  );
}

/** Undo the Go proxy's `!x` spelling of an uppercase letter. */
function unescapeGoPath(path) {
  return path.replace(/!([a-z])/g, (_, letter) => letter.toUpperCase());
}

function goModule(path) {
  return list(named("golang", unescapeGoPath(path)));
}

function goproxy({ segments }) {
  if (!segments.length) {
    return [];
  }
  if (segments[0] === "sumdb") {
    return gosum({ segments: segments.slice(2) });
  }
  const marker = segments.findIndex(
    (segment) => segment === "@v" || segment === "@latest",
  );
  return marker > 0 ? goModule(segments.slice(0, marker).join("/")) : undefined;
}

function gosum({ segments }) {
  if (segments[0] === "lookup") {
    const path = segments.slice(1).join("/");
    const version = path.lastIndexOf("@");
    return goModule(version > 0 ? path.slice(0, version) : path);
  }
  return ["latest", "tile", "supported", undefined].includes(segments[0])
    ? []
    : undefined;
}

function pkggodev({ segments, url }) {
  let parts = segments;
  if (parts[0] === "search") {
    const query = url.searchParams.get("q");
    return query ? goModule(query) : [];
  }
  if (parts[0] === "badge" || parts[0] === "mod") {
    parts = parts.slice(1);
  }
  const path = parts.join("/");
  if (!path) {
    return [];
  }
  const version = path.indexOf("@");
  if (version < 0) {
    return goModule(path);
  }
  // module@version/package
  const rest = path.indexOf("/", version);
  const module = path.slice(0, version);
  return goModule(rest < 0 ? module : `${module}${path.slice(rest)}`);
}

function cargo({ host, segments, url }) {
  if (host === "index.crates.io") {
    const name = segments.at(-1);
    return !name || name === "config.json" ? [] : list(named("cargo", name));
  }
  if (segments[0] === "api" && segments[1] === "v1") {
    if (segments[2] !== "crates") {
      return undefined;
    }
    const name = segments[3] || url.searchParams.get("q");
    return name ? list(named("cargo", name)) : [];
  }
  if (segments[0] === "crates" && segments[1]) {
    return list(named("cargo", segments[1]));
  }
  return segments.length ? undefined : [];
}

function nuget({ segments, url }) {
  if (!segments.length) {
    return [];
  }
  const nugetName = (name) => (name ? [{ type: "nuget", name }] : []);
  const [first, second, third] = segments;
  if (first === "packages") {
    return nugetName(second);
  }
  if (first === "query" || first === "autocomplete") {
    return nugetName(url.searchParams.get("q"));
  }
  if (first === "api" && second === "v2" && third === "package") {
    return nugetName(segments[3]);
  }
  if (first === "v3-flatcontainer") {
    return nugetName(second);
  }
  if (first === "v3" && second?.startsWith("registration")) {
    return nugetName(third);
  }
  if (first === "v3") {
    if (second === "index.json" || second === "vulnerabilities") {
      return [];
    }
    return second === "flatcontainer" ? nugetName(third) : undefined;
  }
  return undefined;
}

function gemName(name) {
  return name ? list(named("gem", name)) : [];
}

function rubygems({ segments, url }) {
  if (!segments.length) {
    return [];
  }
  const [first, second, third] = segments;
  if (first === "gems" || first === "downloads" || first === "quick") {
    const file = segments.at(-1);
    if (/\.(gem|gemspec\.rz)$/.test(file)) {
      return fileNames("gem", file);
    }
    return first === "gems" ? gemName(second) : undefined;
  }
  if (first === "info") {
    return gemName(second);
  }
  if (first === "api" && (second === "v1" || second === "v2")) {
    if (third === "dependencies") {
      const gems = url.searchParams.get("gems") || "";
      return gems.split(",").flatMap(gemName);
    }
    if (third === "search.json") {
      return gemName(url.searchParams.get("query"));
    }
    return ["gems", "versions", "rubygems", "owners"].includes(third)
      ? gemName(withoutSuffix(segments[3] || "", ".json"))
      : undefined;
  }
  return ["versions", "names", "specs.4.8.gz"].includes(first) ? [] : undefined;
}

function pub({ segments }) {
  if (!segments.length) {
    return [];
  }
  const parts = segments[0] === "api" ? segments.slice(1) : segments;
  if (parts[0] === "packages" || parts[0] === "documentation") {
    return parts[1] ? list(named("pub", parts[1])) : [];
  }
  if (parts[0] === "archives" && parts[1]) {
    return fileNames("pub", parts[1]);
  }
  return undefined;
}

function packagist({ segments }) {
  if (!segments.length || segments.at(-1) === "packages.json") {
    return [];
  }
  if ((segments[0] === "p2" || segments[0] === "packages") && segments[2]) {
    const file = withoutSuffix(withoutSuffix(segments[2], ".json"), "~dev");
    return list(named("composer", `${segments[1]}/${file}`));
  }
  return undefined;
}

function elm({ segments }) {
  if (segments[0] === "packages" && segments[2]) {
    return list(named("elm", `${segments[1]}/${segments[2]}`));
  }
  return !segments.length ||
    ["search.json", "all-packages"].includes(segments[0])
    ? []
    : undefined;
}

function terraformNames(namespace, name, provider) {
  return list(
    named("terraform", `${namespace}/${name}`),
    provider ? named("terraform", `${namespace}/${name}/${provider}`) : [],
  );
}

function terraform({ segments }) {
  if (!segments.length || segments[0] === ".well-known") {
    return [];
  }
  const [version, kind, namespace, name, provider] = segments;
  if ((version === "v1" || version === "v2") && name) {
    if (kind === "providers") {
      return terraformNames(namespace, name);
    }
    if (kind === "modules") {
      return terraformNames(namespace, name, provider);
    }
  }
  return undefined;
}

function opentofuDocs({ segments }) {
  const [registry, docs, kind, namespace, name, provider] = segments;
  if (registry !== "registry" || docs !== "docs" || !name) {
    return segments.length > 3 ? undefined : [];
  }
  return terraformNames(
    namespace,
    name,
    kind === "modules" ? provider : undefined,
  );
}

function podName(name) {
  return name ? list(named("cocoapods", name)) : [];
}

/** The pod of `Specs/<a>/<b>/<c>/<name>/...`, the layout of the Specs repo. */
function podspecName(segments) {
  const specs = segments.lastIndexOf("Specs");
  return specs >= 0 ? podName(segments[specs + 4]) : [];
}

function cocoapods({ segments }) {
  if (!segments.length || segments[0].startsWith("all_pods")) {
    return [];
  }
  if (segments[0] === "Specs") {
    return podspecName(segments);
  }
  if (segments[0] === "pods") {
    return podName(segments[1]);
  }
  if (segments[0] === "api" && segments[2] === "pods") {
    return podName(segments[3]);
  }
  return segments[0] === "CocoaPods-version.yml" ? [] : undefined;
}

/** A forge repository is also how Go and SwiftPM name a package. */
function repository(forge, type, owner, repo) {
  if (!owner) {
    return [];
  }
  const path = repo ? `${owner}/${withoutSuffix(repo, ".git")}` : `${owner}/`;
  return list(
    named(type, path),
    named("golang", `${forge}/${path}`),
    named("swift", `${forge}/${path}`),
  );
}

function githubApi({ segments, url }) {
  const [first, owner, repo] = segments;
  if (first === "repos") {
    return list(
      repository("github.com", "github", owner, repo),
      owner === "CocoaPods" ? podspecName(segments) : [],
    );
  }
  if (first === "users" || first === "orgs") {
    return repository("github.com", "github", owner);
  }
  if (first === "search") {
    const query = url.searchParams.get("q");
    return query ? list(named("github", query)) : [];
  }
  return [undefined, "rate_limit", "graphql", "meta", "licenses"].includes(
    first,
  )
    ? []
    : undefined;
}

function github({ segments }) {
  const [owner, repo] = segments;
  return list(
    repository("github.com", "github", owner, repo),
    owner === "CocoaPods" ? podspecName(segments) : [],
  );
}

function gitlab({ segments }) {
  if (segments[0] === "api") {
    // /api/v4/projects/<url-encoded path>/...
    return segments[2] === "projects" && segments[3]
      ? gitlabProject(segments[3].split("/"))
      : undefined;
  }
  const marker = segments.indexOf("-");
  return gitlabProject(marker < 0 ? segments : segments.slice(0, marker));
}

function gitlabProject(parts) {
  if (!parts.length) {
    return [];
  }
  const path = withoutSuffix(parts.join("/"), ".git");
  return list(
    named("gitlab", path),
    named("golang", `gitlab.com/${path}`),
    named("swift", `gitlab.com/${path}`),
  );
}

function bitbucket({ host, segments }) {
  const parts =
    host === "api.bitbucket.org" && segments[1] === "repositories"
      ? segments.slice(2)
      : segments;
  return repository("bitbucket.org", "bitbucket", parts[0], parts[1]);
}

function huggingface({ segments, url }) {
  let parts = segments;
  if (parts[0] === "api") {
    if (!["models", "datasets", "spaces"].includes(parts[1])) {
      return undefined;
    }
    parts = parts.slice(2);
    if (!parts.length) {
      const search = url.searchParams.get("search");
      return search ? list(named("huggingface", search)) : [];
    }
  } else if (parts[0] === "datasets" || parts[0] === "spaces") {
    parts = parts.slice(1);
  }
  const marker = parts.findIndex((part) =>
    ["resolve", "tree", "blob", "raw", "revision"].includes(part),
  );
  const repo = (marker < 0 ? parts : parts.slice(0, marker)).slice(0, 2);
  return list(
    repo.length ? named("huggingface", repo.join("/")) : undefined,
    // `/namespace/name` and a canonical model with a sub-path look alike.
    marker < 0 && parts.length > 2 ? named("huggingface", parts[0]) : undefined,
  );
}

function imageNames(host, repositoryName) {
  if (!repositoryName) {
    return [];
  }
  return list(
    named("docker", repositoryName, { registry: host }),
    named("oci", repositoryName, { registry: host }),
  );
}

/** `/v2/<name>/{manifests,blobs,tags,referrers}/...` */
function distributionRepository(segments) {
  const marker = segments.findLastIndex((segment) =>
    ["manifests", "blobs", "tags", "referrers"].includes(segment),
  );
  return marker > 1 ? segments.slice(1, marker).join("/") : undefined;
}

/** A token request names the repository in its scope. */
function tokenScopes(host, url) {
  return url.searchParams
    .getAll("scope")
    .flatMap((scope) => scope.split(" "))
    .flatMap((scope) => {
      const [kind, name] = scope.split(":");
      return kind === "repository" ? imageNames(host, name) : [];
    });
}

function oci({ host, segments, url }) {
  if (segments.includes("token") || segments.at(-1) === "auth") {
    return tokenScopes(host, url);
  }
  if (segments[0] === "v2") {
    if (segments.length === 1 || segments[1] === "_catalog") {
      return [];
    }
    const name = distributionRepository(segments);
    return name ? imageNames(host, name) : undefined;
  }
  if (host === "quay.io" && segments[2] === "repository") {
    return imageNames(host, segments.slice(3, 5).join("/"));
  }
  return segments.length ? undefined : [];
}

function dockerHub(context) {
  const { segments, url } = context;
  const host = "docker.io";
  if (segments[0] === "v2" && segments[1] === "repositories") {
    return imageNames(host, segments.slice(2, 4).join("/"));
  }
  if (segments[0] === "v2" && segments[1] === "namespaces" && segments[4]) {
    return imageNames(host, `${segments[2]}/${segments[4]}`);
  }
  if (segments[0] === "r") {
    return imageNames(host, segments.slice(1, 3).join("/"));
  }
  if (segments[0] === "_") {
    return imageNames(host, segments[1]);
  }
  if (segments[0] === "v1") {
    const query = url.searchParams.get("q");
    return query ? imageNames(host, query) : [];
  }
  return oci({ ...context, host });
}

function conda({ host, segments }) {
  if (host === "api.anaconda.org" && segments.length) {
    return segments[0] === "package" && segments[2]
      ? list(named("conda", segments[2]))
      : undefined;
  }
  const file = segments.at(-1) || "";
  if (/\.(conda|tar\.bz2)$/.test(file)) {
    return fileNames("conda", file);
  }
  return /(repodata|channeldata)/.test(file) || !file ? [] : undefined;
}

function conan({ segments }) {
  const marker = segments.indexOf("conans");
  if (
    marker >= 0 &&
    segments[marker + 1] &&
    segments[marker + 1] !== "search"
  ) {
    return list(named("conan", segments[marker + 1]));
  }
  return !segments.length || segments.at(-1) === "ping" ? [] : undefined;
}

function hex({ segments }) {
  const marker = segments.findIndex(
    (segment) => segment === "packages" || segment === "tarballs",
  );
  const name = segments[marker + 1];
  if (marker < 0 || !name) {
    return segments.length ? undefined : [];
  }
  return segments[marker] === "tarballs"
    ? fileNames("hex", name)
    : list(named("hex", name));
}

function bazel({ segments }) {
  if (segments[0] === "modules" && segments[1]) {
    return list(named("generic", segments[1]));
  }
  return segments.at(-1) === "bazel_registry.json" || !segments.length
    ? []
    : undefined;
}

const DECODERS = {
  bazel,
  bitbucket,
  cargo,
  cocoapods,
  conan,
  conda,
  dockerHub,
  elm,
  github,
  githubApi,
  gitlab,
  goproxy,
  gosum,
  hex,
  huggingface,
  jsr,
  jsrNpm,
  maven,
  mavenSearch,
  npm,
  npmCdn,
  nuget,
  oci,
  opentofuDocs,
  packagist,
  pkggodev,
  pub,
  pypi,
  rubygems,
  terraform,
  depsDev,
};

/** Percent-decode one path segment; an invalid escape is left as written. */
function decodePathSegment(segment) {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

/**
 * Read a URL of a public registry.
 *
 * @param {string|URL} url Request URL
 * @returns {{known: boolean, ecosystem: string|undefined, identifiers: Object[], parsed: boolean}}
 *   `known` for a public registry host. `parsed` is false when the shape of
 *   the URL is not understood.
 */
export function decodeRegistryUrl(url) {
  const result = {
    known: false,
    ecosystem: undefined,
    identifiers: [],
    parsed: false,
  };
  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch {
    return result;
  }
  const registry = findPublicRegistry(parsedUrl.hostname);
  if (!registry) {
    return result;
  }
  result.known = true;
  result.ecosystem = registry.ecosystem;
  try {
    const identifiers = DECODERS[registry.decoder]({
      host: registry.host,
      segments: parsedUrl.pathname
        .split("/")
        .filter(Boolean)
        .map(decodePathSegment),
      url: parsedUrl,
    });
    if (identifiers) {
      result.identifiers = identifiers;
      result.parsed = true;
    }
  } catch {
    // Left unparsed.
  }
  return result;
}

/**
 * Decide whether a request would tell an untrusted host an internal name.
 *
 * @param {Object} policy The run's package policy
 * @param {string|URL} url Request URL
 * @param {Object} [identifier] What the caller says the request is about
 * @returns {{host: string, ecosystem: string}|undefined} Set when the request
 *   must not be made
 */
export function findInternalRequest(policy, url, identifier) {
  if (!policy.active && !identifier) {
    return undefined;
  }
  if (policy.isTrustedHost(url)) {
    return undefined;
  }
  let host = "an unreadable URL";
  try {
    host = new URL(url).hostname;
  } catch {
    // Judged by the identifier alone.
  }
  const hit = (ecosystem) => ({ host, ecosystem: ecosystem || "unknown" });
  if (
    identifier &&
    policy.isInternal(identifier) &&
    !policy.isScanTarget(url, identifier)
  ) {
    return hit(identifier.type);
  }
  if (!policy.active) {
    return undefined;
  }
  const decoded = decodeRegistryUrl(url);
  if (!decoded.known) {
    let holdsText;
    try {
      holdsText = policy.holdsInternalText(url);
    } catch {
      // Not a URL, so nothing can be sent.
    }
    return holdsText ? hit() : undefined;
  }
  // A forge repository is read under several names; the first is its own.
  if (
    decoded.identifiers.some((each) => policy.isInternal(each)) &&
    !policy.isScanTarget(url, decoded.identifiers[0])
  ) {
    return hit(decoded.ecosystem);
  }
  if (!decoded.parsed) {
    if (policy.level === "strict") {
      return hit(decoded.ecosystem);
    }
    thoughtLog(`Unable to read the package name in a request to ${host}.`);
  }
  return undefined;
}
