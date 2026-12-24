/**
 * Marks the internal components of a finished BOM, counts what the run kept
 * in, and records the local facts the `internal-packages` audit rules read.
 *
 * Nothing here contacts a host, and nothing written holds a pattern or a
 * trusted host. A BOM is left as it is when the run has no pattern and none of
 * its components is already marked.
 */

import { realpathSync, statSync } from "node:fs";
import { resolve, sep } from "node:path";

import { Purl } from "@cdxgen/cdx-purl";

import { safeReadFileSync } from "../../core/fs.js";
import {
  currentPackagePolicy,
  findPublicRegistry,
} from "../../core/packagePolicy.js";
import { suggestsUncheckedResolve } from "../../core/packageTools.js";
import { decodeRegistryUrl } from "../../core/registryUrlDecoders.js";
import { terraformIdentifiers } from "../../ecosystems/terraformRegistry.js";
import { publishedArtifactId } from "../../inventory/scalaCoords.js";

export const INTERNAL_PROPERTY = "cdx:pkg:internal";
export const INTERNAL_SOURCE_PROPERTY = "cdx:pkg:internalSource";
export const PUBLIC_REGISTRY_PROPERTY = "cdx:pkg:resolvedPublicRegistry";
export const PUBLIC_EXTRA_INDEX_PROPERTY = "cdx:pkg:publicExtraIndex";
export const LOOKALIKE_PROPERTY = "cdx:pkg:lookalikeOfInternal";

export const METADATA_PROPERTIES = Object.freeze({
  level: "cdx:pkg:internalPackagePolicy",
  internal: "cdx:pkg:internalCount",
  suppressed: "cdx:pkg:suppressedLookupCount",
  suppressedByEcosystem: "cdx:pkg:suppressedLookupEcosystems",
  skippedTools: "cdx:pkg:skippedToolCount",
  refused: "cdx:pkg:refusedRequestCount",
});

const COMPONENT_PROPERTIES = new Set([
  INTERNAL_PROPERTY,
  INTERNAL_SOURCE_PROPERTY,
  PUBLIC_REGISTRY_PROPERTY,
  PUBLIC_EXTRA_INDEX_PROPERTY,
  LOOKALIKE_PROPERTY,
]);

/** Forges, where a link names a repository rather than a registry page. */
const FORGE_ECOSYSTEMS = new Set(["github", "gitlab", "bitbucket"]);

/** Component types that can be a package although they have no purl. */
const PACKAGE_COMPONENT_TYPES = new Set([
  "application",
  "container",
  "framework",
  "library",
  "platform",
]);

/** Fields a registry document can fill. */
const REGISTRY_FIELDS = [
  "author",
  "authors",
  "copyright",
  "description",
  "hashes",
  "licenses",
  "manufacturer",
  "publisher",
  "supplier",
  "tags",
];

/** Properties that only a registry lookup, or a licence it supplied, writes. */
const REGISTRY_PROPERTY_PATTERN =
  /^cdx:(?:license:|(?:npm|pypi|cargo|gem|nuget|pub):.*(?:publish|maintainer|uploader|owner|provenance|artifact|release|prior|latest|overlap|yanked|versionCount|versionMissing|versionUnpublished|packageCreated|lastModified|crateSize|compressedCadence))/i;

/** Lock files that record a checksum, and no registry when it is the public one. */
const DEFAULT_REGISTRY_LOCKS = {
  cargo: {
    file: "Cargo.lock",
    host: "crates.io",
    elsewhere: [
      "cdx:cargo:sourceKind",
      "cdx:cargo:sourceUrl",
      "cdx:cargo:alternateRegistry",
    ],
  },
  pub: {
    file: "pubspec.lock",
    host: "pub.dev",
    elsewhere: ["cdx:pub:registry"],
  },
};

const RESOLVED_PROPERTIES = [
  "internal:ResolvedUrl",
  "cdx:cargo:sourceUrl",
  "cdx:gem:remote",
  "cdx:pub:registry",
  "cdx:pypi:registry",
];

/** Characters often read as another one, and the one they are read as. */
const CONFUSABLES = {
  0: "o",
  1: "l",
  5: "s",
  а: "a",
  ԁ: "d",
  е: "e",
  һ: "h",
  і: "i",
  ј: "j",
  ӏ: "l",
  о: "o",
  р: "p",
  ԛ: "q",
  с: "c",
  ѕ: "s",
  у: "y",
  ԝ: "w",
  х: "x",
  α: "a",
  ε: "e",
  ι: "i",
  κ: "k",
  ν: "v",
  ο: "o",
  ρ: "p",
};

/** Shortest skeleton of a pattern that a look-alike is compared with. */
const MIN_LOOKALIKE_LENGTH = 4;

const MAX_REQUIREMENTS_BYTES = 4 * 1024 * 1024;

function propertyValues(component, name) {
  return (component.properties || [])
    .filter((property) => property?.name === name)
    .map((property) => String(property.value ?? ""));
}

function isMarked(component) {
  return propertyValues(component, INTERNAL_PROPERTY).includes("true");
}

function purlOf(component) {
  if (typeof component.purl !== "string") {
    return undefined;
  }
  try {
    return Purl.parse(component.purl);
  } catch {
    return undefined;
  }
}

/**
 * Every component of a BOM that can be a package, wherever it is held. The
 * tools and annotators that wrote the BOM are not among them.
 *
 * @param {Object} bomJson CycloneDX BOM
 * @returns {{component: Object, isRoot: boolean}[]}
 */
function subjectsOf(bomJson) {
  const subjects = [];
  const seen = new Set();
  const root = bomJson.metadata?.component;
  const pending = [
    ...(root ? [root] : []),
    ...(bomJson.components || []),
    ...(bomJson.formulation || []).flatMap((entry) => entry?.components || []),
    ...(bomJson.declarations?.targets?.components || []),
  ];
  for (let i = 0; i < pending.length; i++) {
    const component = pending[i];
    if (!component || typeof component !== "object" || seen.has(component)) {
      continue;
    }
    seen.add(component);
    subjects.push({ component, isRoot: component === root });
    for (const held of [
      component.components,
      component.pedigree?.ancestors,
      component.pedigree?.descendants,
      component.pedigree?.variants,
    ]) {
      if (Array.isArray(held)) {
        for (const child of held) {
          pending.push(child);
        }
      }
    }
  }
  return subjects;
}

/**
 * The names the lookups ask about a component by, where those differ from the
 * ones its purl and fields spell.
 */
function lookupIdentifiers(component) {
  const purl = purlOf(component);
  const group = component.group || "";
  const { name } = component;
  switch (purl?.type) {
    case "npm":
      // `@jsr/scope__name` is `@scope/name` on jsr.
      return purl.namespace === "@jsr"
        ? decodeRegistryUrl(`https://npm.jsr.io/@jsr/${purl.name}`).identifiers
        : [];
    case "jsr":
      return [{ type: "npm", namespace: purl.namespace, name: purl.name }];
    case "maven":
      return [
        {
          type: "maven",
          namespace: group,
          name: publishedArtifactId(component),
        },
      ];
    case "docker":
    case "oci": {
      // The repository path, which an oci purl keeps in a qualifier, after the
      // registry host.
      const url = purl.qualifiers?.repository_url;
      const repo = url
        ? url.replace(/^(?:[^/]*[.:][^/]*|localhost)\//, "")
        : [group || purl.namespace, purl.name].filter(Boolean).join("/");
      const slash = repo.lastIndexOf("/");
      return ["docker", "oci"].map((type) => ({
        type,
        namespace: repo.slice(0, Math.max(slash, 0)),
        name: repo.slice(slash + 1),
      }));
    }
    case "generic": {
      const path = [purl.namespace, purl.name].filter(Boolean).join("/");
      const address =
        propertyValues(component, "cdx:tf:address")[0] ||
        (/^registry\.(?:terraform\.io|opentofu\.org)\//.test(path)
          ? path
          : undefined);
      return address
        ? terraformIdentifiers({
            group,
            name,
            properties: [{ name: "cdx:tf:address", value: address }],
          })
        : [];
    }
    default:
      return [];
  }
}

/** A component under its own name, its lookup names and its aliases. */
function identifiersOf(component) {
  const { properties: _properties, ...own } = component;
  const identifiers = [own, ...lookupIdentifiers(component)];
  for (const value of propertyValues(component, "cdx:pnpm:alias")) {
    for (const alias of value.split(",")) {
      const slash = alias.startsWith("@") ? alias.indexOf("/") : -1;
      identifiers.push({
        type: "npm",
        namespace: slash > 0 ? alias.slice(0, slash) : "",
        name: alias.slice(slash + 1),
      });
    }
  }
  return identifiers;
}

/**
 * The source kind that makes a component internal. A mark the component came
 * with counts as `bom-input`, so it can only make a component more private.
 */
function internalKind(policy, component) {
  if (
    !component.purl &&
    !PACKAGE_COMPONENT_TYPES.has(component.type) &&
    !isMarked(component)
  ) {
    return undefined;
  }
  for (const identifier of identifiersOf(component)) {
    const kind = policy.isInternal(identifier);
    if (kind) {
      return kind;
    }
  }
  return isMarked(component) ? "bom-input" : undefined;
}

function publicHostOf(policy, value, ecosystem) {
  let url;
  try {
    url = new URL(String(value).replace(/^(?:sparse|registry)\+/, ""));
  } catch {
    return undefined;
  }
  const registry = findPublicRegistry(url.hostname);
  return registry?.ecosystem === ecosystem && !policy.isTrustedHost(url)
    ? registry.host
    : undefined;
}

/**
 * The public registry a component's lock file or manifest says it came from.
 *
 * @returns {string|undefined} Host name of the public registry
 */
function resolvedPublicRegistry(policy, component) {
  const type = purlOf(component)?.type;
  if (!type) {
    return undefined;
  }
  const locations = [
    ...RESOLVED_PROPERTIES.flatMap((name) => propertyValues(component, name)),
    ...(component.externalReferences || [])
      .filter(
        (reference) =>
          reference?.type === "distribution" && !isDerivedLink(reference.url),
      )
      .map((reference) => reference.url),
  ];
  for (const location of locations) {
    const host = publicHostOf(policy, location, type);
    if (host) {
      return host;
    }
  }
  const lock = DEFAULT_REGISTRY_LOCKS[type];
  if (
    lock &&
    (component.hashes?.length || component._integrity) &&
    propertyValues(component, "internal:SrcFile").some((file) =>
      file.endsWith(lock.file),
    ) &&
    !lock.elsewhere.some((name) => propertyValues(component, name).length)
  ) {
    return lock.host;
  }
  return undefined;
}

function publicRegistryOf(url) {
  try {
    return findPublicRegistry(new URL(String(url)).hostname);
  } catch {
    return undefined;
  }
}

/**
 * Whether a link is built from the name alone. No lock file records a
 * Hugging Face download, so such a link says nothing about where the
 * component came from.
 */
function isDerivedLink(url) {
  return publicRegistryOf(url)?.ecosystem === "huggingface";
}

/**
 * Drop the links that would send the name of an internal component to a
 * public registry when a reader opens them: its page there, and a link built
 * from the name alone. A download address a lock file recorded stays, since it
 * says where the build got the component.
 */
function removePublicPageLinks(policy, component) {
  if (!component.externalReferences) {
    return;
  }
  component.externalReferences = component.externalReferences.filter(
    (reference) => {
      const registry = publicRegistryOf(reference?.url);
      return (
        !registry ||
        FORGE_ECOSYSTEMS.has(registry.ecosystem) ||
        policy.isTrustedHost(reference.url) ||
        (reference.type !== "website" && !isDerivedLink(reference.url))
      );
    },
  );
  if (!component.externalReferences.length) {
    delete component.externalReferences;
  }
}

/** The index options of a requirements file inside the scanned directory. */
function readIndexOptions(file, root) {
  const found = { index: undefined, extra: [] };
  try {
    const realFile = realpathSync(resolve(root, file));
    const realRoot = realpathSync(resolve(root));
    if (!realFile.startsWith(`${realRoot}${sep}`)) {
      return found;
    }
    const stats = statSync(realFile);
    if (!stats.isFile() || stats.size > MAX_REQUIREMENTS_BYTES) {
      return found;
    }
    for (const line of String(safeReadFileSync(realFile, "utf-8")).split(
      "\n",
    )) {
      const option =
        /^\s*(--extra-index-url|--index-url|-i)(?:\s*=\s*|\s+)(\S+)/.exec(line);
      if (option?.[1] === "--extra-index-url") {
        found.extra.push(option[2]);
      } else if (option) {
        found.index = option[2];
      }
    }
  } catch {
    // A file that cannot be read says nothing.
  }
  return found;
}

/**
 * Whether a requirements file that lists the component lets pip ask both a
 * public index and another one, and take whichever has the higher version.
 */
function hasPublicExtraIndex(policy, component, root, cache) {
  if (!root || purlOf(component)?.type !== "pypi") {
    return false;
  }
  return propertyValues(component, "internal:SrcFile").some((file) => {
    if (!/\.(?:txt|in|pip)$/i.test(file)) {
      return false;
    }
    let result = cache.get(file);
    if (result === undefined) {
      const { index, extra } = readIndexOptions(file, root);
      const indexes = [index || "https://pypi.org/simple", ...extra];
      const isPublic = indexes.map((url) =>
        Boolean(publicHostOf(policy, url, "pypi")),
      );
      result =
        extra.length > 0 && isPublic.includes(true) && isPublic.includes(false);
      cache.set(file, result);
    }
    return result;
  });
}

/** A name with what is easily mistaken for something else made equal. */
function skeleton(text) {
  return Array.from(
    String(text).toLowerCase().normalize("NFKD"),
    (character) => CONFUSABLES[character] ?? character,
  )
    .join("")
    .replace(/\p{M}/gu, "")
    .replaceAll("rn", "m")
    .replaceAll("vv", "w")
    .replace(/[-_.]+/g, "-");
}

/** A skeleton without the npm scope syntax, so `a-b` compares with `@a/b`. */
function flatSkeleton(text) {
  return skeleton(text).replace(/^@/, "").replaceAll("/", "-");
}

function fullNameOf(purl) {
  return purl.namespace ? `${purl.namespace}/${purl.name}` : purl.name;
}

/**
 * Whether a component that is not internal has a name that could be read as an
 * internal one: an internal name of the BOM with other separators or look-alike
 * characters, or a name that starts like an internal pattern once those are
 * made equal.
 */
function isLookalike(policy, component, internalNames, cache) {
  const purl = purlOf(component);
  if (!purl?.type) {
    return false;
  }
  const name = fullNameOf(purl);
  if (internalNames.has(`${purl.type}/${flatSkeleton(name)}`)) {
    return true;
  }
  let prefixes = cache.get(purl.type);
  if (!prefixes) {
    prefixes = policy
      .internalPatternsFor(purl.type)
      // A Go glob ends at a path element, so what only starts like it is
      // somebody else's module.
      .filter((descriptor) => descriptor.kind !== "goprivate")
      .map((descriptor) => skeleton(descriptor.literalPrefix))
      .filter((prefix) => prefix.length >= MIN_LOOKALIKE_LENGTH);
    cache.set(purl.type, prefixes);
  }
  const candidate = skeleton(name);
  return prefixes.some((prefix) => candidate.startsWith(prefix));
}

/**
 * Remove what a registry may have written from a component that an earlier BOM
 * did not know to be internal. What stays is the identity, the properties the
 * lock files and manifests gave, and the references to trusted hosts.
 */
function removeRegistryData(policy, component) {
  for (const field of REGISTRY_FIELDS) {
    delete component[field];
  }
  if (component.evidence) {
    delete component.evidence.licenses;
    delete component.evidence.copyright;
  }
  if (component.externalReferences) {
    component.externalReferences = component.externalReferences.filter(
      (reference) => policy.isTrustedHost(reference?.url),
    );
    if (!component.externalReferences.length) {
      delete component.externalReferences;
    }
  }
  if (component.properties) {
    component.properties = component.properties.filter(
      (property) => !REGISTRY_PROPERTY_PATTERN.test(property?.name || ""),
    );
  }
}

/** Replace the properties of this module on a component. */
function setProperties(component, values) {
  const properties = (component.properties || []).filter(
    (property) => !COMPONENT_PROPERTIES.has(property?.name),
  );
  for (const [name, value] of values) {
    properties.push({ name, value });
  }
  if (properties.length || component.properties) {
    component.properties = properties;
  }
}

function setMetadataCounts(bomJson, policy, internalCount) {
  if (!bomJson.metadata) {
    return;
  }
  const summary = policy.summary();
  // Under metadata-only an unsafe tool runs. One that cannot be confined
  // never does.
  const skippedVerdicts =
    summary.level === "metadata-only"
      ? ["unconfinable"]
      : ["unsafe", "unconfinable"];
  const skipped = summary.tools
    .filter((tool) => skippedVerdicts.includes(tool.verdict))
    .reduce((total, tool) => total + tool.count, 0);
  const ecosystems = Object.entries(summary.suppressed.byEcosystem)
    .map(([ecosystem, count]) => `${ecosystem}=${count}`)
    .sort()
    .join(",");
  const names = new Set(Object.values(METADATA_PROPERTIES));
  bomJson.metadata.properties = [
    ...(bomJson.metadata.properties || []).filter(
      (property) => !names.has(property?.name),
    ),
    ...[
      [METADATA_PROPERTIES.level, summary.level],
      [METADATA_PROPERTIES.internal, String(internalCount)],
      [METADATA_PROPERTIES.suppressed, String(summary.suppressed.total)],
      [METADATA_PROPERTIES.suppressedByEcosystem, ecosystems],
      [METADATA_PROPERTIES.skippedTools, String(skipped)],
      [METADATA_PROPERTIES.refused, String(summary.refused.total)],
    ]
      .filter(([_name, value]) => value !== "")
      .map(([name, value]) => ({ name, value })),
  ];
}

/**
 * Whether a command the build introspection suggests for a BOM could send an
 * internal name to a public registry, going by the run's patterns and by the
 * components the BOM marks internal.
 *
 * @param {Object} bomJson CycloneDX BOM
 * @returns {(command: string) => boolean}
 */
export function internalNameExposureCheck(bomJson) {
  const markedTypes = new Set(
    subjectsOf(bomJson || {})
      .filter(({ component }) => isMarked(component))
      .map(({ component }) => purlOf(component)?.type)
      .filter(Boolean),
  );
  return (command) => suggestsUncheckedResolve(command, markedTypes);
}

/**
 * Mark the internal components of a BOM.
 *
 * @param {Object} bomJson CycloneDX BOM in the 1.x shape, changed in place
 * @param {Object} [context]
 * @param {string} [context.projectPath] Scanned directory, for the files that
 *   say which indexes a component is asked of
 * @param {boolean} [context.imported] The BOM was read from a file, so data on
 *   a component it did not mark may have come from a public registry
 * @param {boolean} [context.counts] Write the counts to the metadata
 * @returns {Object} The same BOM
 */
export function applyInternalPackageProperties(
  bomJson,
  { projectPath, imported = false, counts = true } = {},
) {
  if (!bomJson) {
    return bomJson;
  }
  const policy = currentPackagePolicy();
  const subjects = subjectsOf(bomJson);
  if (
    !policy.active &&
    !subjects.some(({ component }) => isMarked(component))
  ) {
    return bomJson;
  }
  const internalNames = new Set();
  const others = [];
  const indexCache = new Map();
  let internalCount = 0;
  for (const { component, isRoot } of subjects) {
    const kind = internalKind(policy, component);
    if (!kind) {
      others.push(component);
      continue;
    }
    internalCount++;
    const purl = purlOf(component);
    if (purl?.type) {
      internalNames.add(`${purl.type}/${flatSkeleton(fullNameOf(purl))}`);
    }
    // Read before anything is removed. An earlier run's answer stands when the
    // evidence for it is no longer on the component.
    const registry =
      resolvedPublicRegistry(policy, component) ||
      propertyValues(component, PUBLIC_REGISTRY_PROPERTY).find((host) =>
        findPublicRegistry(host),
      );
    const extraIndex =
      propertyValues(component, PUBLIC_EXTRA_INDEX_PROPERTY).includes("true") ||
      hasPublicExtraIndex(policy, component, projectPath, indexCache);
    if (imported && !isRoot && !isMarked(component)) {
      removeRegistryData(policy, component);
    }
    removePublicPageLinks(policy, component);
    setProperties(component, [
      [INTERNAL_PROPERTY, "true"],
      [INTERNAL_SOURCE_PROPERTY, kind],
      ...(registry ? [[PUBLIC_REGISTRY_PROPERTY, registry]] : []),
      ...(extraIndex ? [[PUBLIC_EXTRA_INDEX_PROPERTY, "true"]] : []),
    ]);
  }
  if (policy.active) {
    const prefixCache = new Map();
    for (const component of others) {
      const lookalike = isLookalike(
        policy,
        component,
        internalNames,
        prefixCache,
      );
      if (
        lookalike ||
        component.properties?.some(
          (property) =>
            property?.name !== INTERNAL_PROPERTY &&
            COMPONENT_PROPERTIES.has(property?.name),
        )
      ) {
        setProperties(component, [
          ...propertyValues(component, INTERNAL_PROPERTY).map((value) => [
            INTERNAL_PROPERTY,
            value,
          ]),
          ...(lookalike ? [[LOOKALIKE_PROPERTY, "true"]] : []),
        ]);
      }
    }
  }
  if (counts) {
    setMetadataCounts(bomJson, policy, internalCount);
  }
  return bomJson;
}
