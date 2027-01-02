/**
 * The groupId of a jar that carries no Maven descriptor.
 *
 * A jar without a descriptor states its package names and often a module name,
 * and neither is its groupId: `com.sun.jna` is the module of
 * `net.java.dev.jna:jna`. So the groupId comes from a list of published
 * artifacts, and what the jar states has to agree with it. Where the two do not
 * meet there is no answer, only candidates that a repository can confirm.
 */
import { vendorAliases } from "../core/state.js";
import { splitArtifactFileName } from "../inventory/jvmLocalRepos.js";

/** Places where many publish, each below a name of their own. */
const SHARED_NAMESPACE =
  /^(?:(?:com|io|org)\.(?:github|gitlab|bitbucket)|(?:com|org|io)\.(?:google|apache|eclipse|oracle|sun|microsoft|codehaus|objectweb|zipkin)|(?:com|net)\.(?:googlecode|sourceforge|sf|java)|[^.]*)$/;
/** Labels that say nothing about who published an artifact. */
const COMMON_LABEL =
  /^(?:com|org|net|io|java|javax|jakarta|sun|oracle|github|google|googlecode|sourceforge|code|core|common|commons|api|tools|client|server|util|utils|impl|plugin|plugins|extensions?|internal|test)$/;
const MAX_CANDIDATES = 4;

const plain = (text) => text.toLowerCase().replace(/[-_]/g, "");
const wordsOf = (text) => text.toLowerCase().split(/[-_.]/).filter(Boolean);

/**
 * What a jar states about its origin.
 *
 * @param {Object} manifest Main attributes of the manifest
 * @param {Iterable<string>} packages Java packages of its classes, with their
 *   parents
 * @returns {{names: string[], packages: Set<string>, labels: Set<string>, prose: Set<string>}}
 */
function readEvidence(manifest, packages) {
  const names = [
    manifest["Automatic-Module-Name"],
    manifest["Bundle-SymbolicName"]?.split(";")[0].trim(),
    manifest["Implementation-Vendor-Id"],
    manifest["Implementation-Title"],
    manifest["Extension-Name"],
  ].filter((name) => /^[\w-]+(?:\.[\w-]+)+$/.test(name || ""));
  const all = new Set(packages);
  const labels = new Set();
  for (const name of [...names, ...all]) {
    for (const label of name.split(".")) {
      labels.add(plain(label));
    }
  }
  const prose = new Set(
    [
      manifest["Implementation-Vendor"],
      manifest["Bundle-Vendor"],
      manifest["Implementation-Title"],
      manifest["Bundle-Name"],
    ].flatMap((text) => (text || "").toLowerCase().match(/[a-z0-9]+/g) || []),
  );
  return { names, packages: all, labels, prose };
}

/**
 * How well a groupId fits what a jar states.
 *
 * @param {string} group
 * @param {Object} evidence Result of readEvidence
 * @returns {number} Number of leading labels they share, 1 when only a label in
 *   another place or the vendor fits, 0 when nothing does
 */
function agreement(group, evidence) {
  const labels = group.split(".");
  let shared = 0;
  for (let n = labels.length; n >= 2 && !shared; n--) {
    const start = labels.slice(0, n).join(".");
    if (
      evidence.packages.has(start) ||
      evidence.names.some((name) => `${name}.`.startsWith(`${start}.`))
    ) {
      shared = n;
    }
  }
  if (shared) {
    return shared;
  }
  const own = labels.map(plain).filter((label) => !COMMON_LABEL.test(label));
  const fits = own.some(
    (label) =>
      evidence.prose.has(label) ||
      (label.length > 2 &&
        [...evidence.labels].some(
          (other) =>
            other === label ||
            (other.length > 4 &&
              (label.startsWith(other) || label.endsWith(other))) ||
            (label.length > 4 &&
              (other.startsWith(label) || other.endsWith(label))),
        )),
  );
  return fits ? 1 : 0;
}

/**
 * The groups that publish an artifact of this name.
 *
 * @param {string} name artifactId
 * @returns {string[]}
 */
export function publishersOf(name) {
  return Object.hasOwn(vendorAliases, name) ? [vendorAliases[name]].flat() : [];
}

let publishedGroups;
const isPublishedGroup = (group) => {
  publishedGroups ??= new Set(Object.values(vendorAliases).flat());
  return publishedGroups.has(group);
};

/**
 * The group that a jar states as it is, as `Implementation-Title:
 * org.apache.solr` does. The group has to be a published one that holds classes
 * of the jar, and the name of the artifact has to start with its last label.
 *
 * @param {string} name artifactId
 * @param {Object} evidence Result of readEvidence
 * @returns {string|undefined}
 */
function statedGroup(name, evidence) {
  return evidence.names.find(
    (group) =>
      isPublishedGroup(group) &&
      evidence.packages.has(group) &&
      name.startsWith(`${group.slice(group.lastIndexOf(".") + 1)}-`),
  );
}

const MAX_GROUP_LABELS = 10;

/**
 * The Maven coordinates of a jar in a directory with the layout of a Maven
 * repository, `<group>/<artifact>/<version>/<artifact>-<version>.jar`, such as
 * the jar-dependencies of a JRuby gem. The path does not show where the group
 * begins, unless the repository is in a directory named `jar-dependencies`.
 * Elsewhere it has to be one that publishes the artifact, or its first two
 * labels have to be those of a package or a name that the jar states, or it has
 * to be a published group of two labels or more.
 *
 * @param {string} jarFile Path of the jar
 * @param {Object} manifest Main attributes of the manifest
 * @param {Iterable<string>} packages Java packages of its classes, with their
 *   parents
 * @returns {{group: string, name: string, version: string, classifier: string, technique: string}|undefined}
 */
export function jarCoordinatesFromLayout(jarFile, manifest, packages) {
  const labels = jarFile.split(/[\\/]/);
  const [name, version, file] = labels.splice(-3);
  const split = file && splitArtifactFileName(file, name, version);
  if (split?.extension !== "jar" || !/\d/.test(version)) {
    return undefined;
  }
  const evidence = readEvidence(manifest, packages);
  const groups = [];
  const root = labels.lastIndexOf("jar-dependencies") + 1;
  for (let n = Math.min(labels.length, MAX_GROUP_LABELS); n > 0; n--) {
    const own = labels.slice(-n);
    if (own.every((label) => /^[a-z_][\w-]*$/i.test(label))) {
      groups.push(own);
    }
  }
  const publishers = publishersOf(name);
  const isStated = ([first, second]) =>
    second !== undefined &&
    (evidence.packages.has(`${first}.${second}`) ||
      evidence.names.some((stated) =>
        `${stated}.`.startsWith(`${first}.${second}.`),
      ));
  const group =
    groups.find((own) => root && own.length === labels.length - root) ??
    groups.find((own) => publishers.includes(own.join("."))) ??
    groups.find(isStated) ??
    groups.find((own) => own.length > 1 && isPublishedGroup(own.join(".")));
  return (
    group && {
      group: group.join("."),
      name,
      version,
      classifier: split.classifier,
      technique: "filename",
    }
  );
}

let families;
/**
 * The group that publishes everything whose name starts like this one, such as
 * all of `tomcat-i18n-*`. At least three artifacts have to show it.
 *
 * @param {string} name artifactId
 * @returns {string[]}
 */
function publisherOfFamily(name) {
  if (!families) {
    families = new Map();
    for (const [artifact, value] of Object.entries(vendorAliases)) {
      for (const start of familiesOf(artifact)) {
        const family = families.get(start);
        if (!family) {
          families.set(start, { group: value, size: 1 });
        } else if (family.group === value) {
          family.size++;
        } else {
          family.group = undefined;
        }
      }
    }
  }
  for (const start of familiesOf(name)) {
    const family = families.get(start);
    if (family) {
      return family.size > 2 && typeof family.group === "string"
        ? [family.group]
        : [];
    }
  }
  return [];
}

// The starts of a name that hold two parts or more, the longest first.
function familiesOf(name) {
  const starts = [];
  const parts = name.split("-");
  for (let n = parts.length - 1; n >= 2; n--) {
    starts.push(parts.slice(0, n).join("-"));
  }
  return starts;
}

/**
 * Take the artifact off the end of a module or package name.
 *
 * @param {string} name Dotted name
 * @param {string} artifact artifactId
 * @returns {string[]} Possible groups, the most likely first
 */
function groupsWithin(name, artifact) {
  const labels = name.split(".");
  const words = wordsOf(artifact);
  const whole = [];
  const part = [];
  for (let n = labels.length; n >= 2; n--) {
    const group = labels.slice(0, n).join(".");
    const rest = wordsOf(labels.slice(n).join("."));
    const start = words.slice(0, words.length - rest.length);
    if (
      SHARED_NAMESPACE.test(group) ||
      group.includes("_") ||
      rest.length > words.length ||
      rest.join(".") !== words.slice(start.length).join(".")
    ) {
      continue;
    }
    if (!start.length) {
      whole.push(group);
    } else if (start.every((word) => wordsOf(group).includes(word))) {
      part.push(group);
    }
  }
  return [...whole, ...part];
}

/**
 * Work out the groupId of a jar.
 *
 * @param {string} name artifactId, from the file name or the manifest
 * @param {Object} manifest Main attributes of the manifest
 * @param {Iterable<string>} [packages] Java packages of its classes
 * @returns {{group: string|undefined, listed: string[], stated: string[]}} The
 *   group when the evidence is enough, the groups known to publish this name,
 *   and those that only the jar itself suggests
 */
export function inferJarGroup(name, manifest, packages = []) {
  const evidence = readEvidence(manifest, packages);
  const isSilent = !evidence.names.length && !evidence.packages.size;
  const rank = (groups) =>
    groups
      .map((group) => ({ group, fit: agreement(group, evidence) }))
      .sort((a, b) => b.fit - a.fit);
  const publishers = publishersOf(name);
  const listed = rank(publishers.length ? publishers : publisherOfFamily(name));
  const [best, next] = listed;
  // Bundles are often named <groupId>.<artifactId>. Others have the name of a
  // Java package there, so the group has to be one that publishes something.
  const bundle = manifest["Bundle-SymbolicName"]?.split(";")[0].trim() || "";
  const bundleGroup =
    name.includes("-") && bundle.endsWith(`.${name}`)
      ? bundle.slice(0, -name.length - 1)
      : "";
  let group;
  if (
    isPublishedGroup(bundleGroup) &&
    !SHARED_NAMESPACE.test(bundleGroup) &&
    !(best?.fit > 1)
  ) {
    group = bundleGroup;
  } else if (best && best.fit !== next?.fit) {
    // A jar that states nothing is known by its name alone, when that has two
    // words or more and one publisher.
    const isNameEnough =
      isSilent && !next && publishers.length && wordsOf(name).length > 1;
    group = best.fit || isNameEnough ? best.group : undefined;
  }
  if (!listed.length) {
    group ??= statedGroup(name, evidence);
  }
  const spaces = [
    ...evidence.names,
    ...[...evidence.packages].filter((each) => each.split(".").length < 6),
  ];
  const unique = (groups) =>
    [...new Set(groups)].filter(Boolean).slice(0, MAX_CANDIDATES);
  return {
    group,
    listed: unique(listed.map((each) => each.group)),
    stated: unique([
      bundleGroup,
      ...spaces.flatMap((each) => groupsWithin(each, name)),
      ...spaces.filter((each) => each.split(".").length === 2),
    ]).filter((each) => !SHARED_NAMESPACE.test(each)),
  };
}
