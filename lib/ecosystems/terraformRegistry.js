import { DEBUG_MODE, readEnvironmentVariable } from "../core/activity.js";
import { currentPackagePolicy } from "../core/packagePolicy.js";
import { stripTrailingSlashes } from "../core/paths.js";
import { sanitizeBomUrl } from "../core/propertySanitizer.js";
import {
  gatedGet,
  prefetchEnabled,
  prefetchedResponse,
  prefetchJson,
} from "../inventory/fetchBatch.js";
import { findRefusedLookup } from "../inventory/lookupGate.js";
import { isSpdxLicenseIdLike } from "../inventory/spdx.js";
import {
  getRepoLicense,
  prefetchRepoLicenses,
  toGitHubApiUrl,
} from "./ecosystems.js";

/**
 * Opt-in remote enrichment for Terraform / OpenTofu components: licenses,
 * repository URLs and registry flags.
 *
 * Callers gate this on `shouldFetchPackageMetadata()` (the same rule as the
 * Elm collector), so an ordinary scan makes no requests at all. When it does
 * run, only the two public registries are contacted — `registry.terraform.io`
 * and `registry.opentofu.org` — never a private registry host, whose name
 * alone can be confidential.
 *
 * The OpenTofu docs API is queried for both public hosts because it fronts
 * the same namespace with per-version SPDX ids and a confidence score; the
 * Terraform registry only contributes repository URLs, verification flags
 * and tiers. GitHub's license API is the last resort and reports the default
 * branch's license, not necessarily the license at the pinned tag.
 */

const PUBLIC_REGISTRY_HOSTS = new Set([
  "registry.terraform.io",
  "registry.opentofu.org",
]);
const MIN_LICENSE_CONFIDENCE = 0.8;
// Components whose registry documents are fetched, and held, together. A
// document describes a whole module or provider version, so its size is its
// publisher's choice, and a small configuration can name any number of
// versions. Only the few fields read from a document are kept past its round.
const REGISTRY_ROUND_SIZE = 50;
// A registry document is shared by every component of one module or provider
// version, so a URL copied from it is bounded first.
const MAX_REPOSITORY_URL_LENGTH = 2048;
const MAX_DESCRIPTION_LENGTH = 1024;
const GITHUB_TREE_URL = /^https:\/\/github\.com\/([^/]+)\/([^/]+)\/tree\/.+$/;
const GITHUB_REPO_URL = /^https:\/\/github\.com\/[^/]+\/[^/]+$/;

const property = (pkg, name) =>
  (pkg.properties || []).find((prop) => prop.name === name)?.value;

const setProperty = (pkg, name, value) => {
  (pkg.properties = pkg.properties || []).push({ name, value });
};

/**
 * Registry address of a component, split into its parts.
 *
 * @param {object} pkg Component
 * @returns {undefined|{ host: string, parts: string[] }} Address descriptor
 */
function registryAddress(pkg) {
  const address = property(pkg, "cdx:tf:address");
  if (!address) {
    return undefined;
  }
  const parts = address.split("/");
  if (parts.length < 3 || parts.length > 4) {
    return undefined;
  }
  return { host: parts[0], parts };
}

/**
 * The names a component goes by: its own, and the registry address as
 * `namespace/name`, with the target system for a module.
 *
 * @param {object} pkg Component
 * @returns {object[]}
 */
export function terraformIdentifiers(pkg) {
  const own = {
    type: "terraform",
    namespace: pkg.group,
    name: pkg.name,
    purl: pkg.purl,
    properties: pkg.properties,
  };
  const address = registryAddress(pkg);
  if (!address) {
    return [own];
  }
  const [, namespace, name, system] = address.parts;
  return [
    own,
    { type: "terraform", namespace, name },
    ...(system
      ? [{ type: "terraform", namespace: `${namespace}/${name}`, name: system }]
      : []),
  ];
}

/**
 * Enrich Terraform components in place. Never throws; a failed lookup leaves
 * the component exactly as the offline pass produced it.
 *
 * @param {object[]} pkgList Components to enrich
 * @returns {Promise<object[]>} The same package list
 */
export async function getTerraformRegistryMetadata(pkgList) {
  const components = pkgList || [];
  // Only public-registry components with an exact version take part in the
  // registry steps; the GitHub fallback below runs for the whole list.
  const targets = components.filter(
    (pkg) =>
      pkg.version &&
      PUBLIC_REGISTRY_HOSTS.has(registryAddress(pkg)?.host || ""),
  );
  const docsBase = stripTrailingSlashes(
    readEnvironmentVariable("CDXGEN_TOFU_DOCS_URL") ||
      "https://api.opentofu.org",
  );
  const tfBase = stripTrailingSlashes(
    readEnvironmentVariable("CDXGEN_TF_REGISTRY_URL") ||
      "https://registry.terraform.io",
  );

  const docsUrl = (pkg) => {
    const { parts } = registryAddress(pkg);
    const encoded = parts.map((segment) => encodeURIComponent(segment));
    const version = encodeURIComponent(pkg.version);
    if (property(pkg, "cdx:tf:kind") === "provider") {
      // parts: host, namespace, type
      return `${docsBase}/registry/docs/providers/${encoded[1]}/${encoded[2]}/v${version}/index.json`;
    }
    // parts: host, namespace, name, system
    return `${docsBase}/registry/docs/modules/${encoded[1]}/${encoded[2]}/${encoded[3]}/v${version}/index.json`;
  };
  const registryUrl = (pkg) => {
    const { parts } = registryAddress(pkg);
    const encoded = parts.map((segment) => encodeURIComponent(segment));
    const version = encodeURIComponent(pkg.version);
    if (property(pkg, "cdx:tf:kind") === "provider") {
      return `${tfBase}/v1/providers/${encoded[1]}/${encoded[2]}/${version}`;
    }
    return `${tfBase}/v1/modules/${encoded[1]}/${encoded[2]}/${encoded[3]}/${version}`;
  };

  // The OpenTofu docs API fronts both public registries; the Terraform
  // registry API is asked only about its own components, so scanning an
  // OpenTofu project never sends its module list to registry.terraform.io.
  const onTerraformRegistry = (pkg) =>
    registryAddress(pkg)?.host === "registry.terraform.io";
  // What each registry document says, by URL: a document is read once however
  // many components (subdirectory calls of one module version) share it.
  const docsFacts = new Map();
  const registryFacts = new Map();
  // A component is counted once however many of its lookups are skipped.
  const suppressed = new Set();
  const identifierByUrl = new Map();
  const mayAsk = (pkg, url) => {
    const identifiers = terraformIdentifiers(pkg);
    const refused = findRefusedLookup([url], identifiers);
    if (!refused) {
      identifierByUrl.set(url, identifiers.at(-1));
      return true;
    }
    if (!suppressed.has(pkg)) {
      suppressed.add(pkg);
      currentPackagePolicy().recordSuppressed(
        refused.ecosystem,
        "internal-name",
      );
    }
    return false;
  };
  const factsOf = async (cache, url, prefetched, reduce) => {
    if (!cache.has(url)) {
      const document = await fetchJson(
        url,
        prefetched,
        identifierByUrl.get(url),
      );
      cache.set(
        url,
        document && typeof document === "object" ? reduce(document) : undefined,
      );
    }
    return cache.get(url);
  };

  for (let start = 0; start < targets.length; start += REGISTRY_ROUND_SIZE) {
    const round = targets.slice(start, start + REGISTRY_ROUND_SIZE);
    const askDocs = new Set(round.filter((pkg) => mayAsk(pkg, docsUrl(pkg))));
    const askRegistry = new Set(
      round.filter(
        (pkg) => onTerraformRegistry(pkg) && mayAsk(pkg, registryUrl(pkg)),
      ),
    );
    const urls = [
      ...new Set(
        round.flatMap((pkg) => {
          const wanted = [];
          if (askDocs.has(pkg) && !docsFacts.has(docsUrl(pkg))) {
            wanted.push(docsUrl(pkg));
          }
          if (askRegistry.has(pkg) && !registryFacts.has(registryUrl(pkg))) {
            wanted.push(registryUrl(pkg));
          }
          return wanted;
        }),
      ),
    ];
    const prefetched = await prefetchJson(
      prefetchEnabled()
        ? urls.map((url) => ({ url, identifier: identifierByUrl.get(url) }))
        : [],
    );
    for (const pkg of round) {
      // 1. OpenTofu docs API: per-version SPDX ids with confidence.
      const docs = askDocs.has(pkg)
        ? await factsOf(docsFacts, docsUrl(pkg), prefetched, reduceDocsDocument)
        : undefined;
      if (docs) {
        if (docs.spdx && !pkg.license) {
          pkg.license = docs.spdx;
          setProperty(pkg, "cdx:tf:licenseSource", "opentofu-registry");
        }
        if (
          docs.repositoryUrl &&
          !pkg.repository &&
          registryAddress(pkg).host === "registry.opentofu.org"
        ) {
          pkg.repository = { url: docs.repositoryUrl };
        }
      }
      // 2. Terraform registry: repository, verification, tier, deprecation.
      if (!askRegistry.has(pkg)) {
        continue;
      }
      const meta = await factsOf(
        registryFacts,
        registryUrl(pkg),
        prefetched,
        reduceRegistryDocument,
      );
      if (meta) {
        applyRegistryMetadata(pkg, meta);
      }
    }
  }

  // 3. GitHub fallback for anything still without a license.
  const githubTargets = components.filter((pkg) => {
    const url = !pkg.license && githubRepositoryUrl(pkg);
    const apiUrl = url && toGitHubApiUrl(url);
    return apiUrl && mayAsk(pkg, apiUrl);
  });
  const githubUrls = [
    ...new Set(githubTargets.map((pkg) => githubRepositoryUrl(pkg))),
  ];
  if (githubUrls.length) {
    await prefetchRepoLicenses(githubUrls);
    for (const pkg of githubTargets) {
      const url = githubRepositoryUrl(pkg);
      if (!url) {
        continue;
      }
      try {
        const license = await getRepoLicense(url, undefined);
        if (license?.id) {
          pkg.license = license.id;
          setProperty(pkg, "cdx:tf:licenseSource", "github");
        }
      } catch (err) {
        if (DEBUG_MODE) {
          console.log(
            `Unable to read the GitHub license of ${url}: ${err.message}`,
          );
        }
      }
    }
  }
  return pkgList;
}

/**
 * The GitHub repository URL of a component, if it has one.
 *
 * @param {object} pkg Component
 * @returns {string|undefined}
 */
function githubRepositoryUrl(pkg) {
  const repository =
    typeof pkg.repository?.url === "string" ? pkg.repository.url : undefined;
  if (repository && GITHUB_REPO_URL.test(repository)) {
    return repository;
  }
  // A git module's sanitized VCS URL, kept in its display source.
  const source = property(pkg, "cdx:tf:module:source") || "";
  if (source.startsWith("git::https://github.com/")) {
    const url = source.slice("git::".length).replace(/\.git$/u, "");
    if (GITHUB_REPO_URL.test(url)) {
      return url;
    }
  }
  return undefined;
}

/**
 * The license and the GitHub repository an OpenTofu docs document names.
 *
 * @param {object} docs Docs document
 * @returns {{ spdx?: string, repositoryUrl?: string }}
 */
function reduceDocsDocument(docs) {
  const entries = Array.isArray(docs.licenses)
    ? docs.licenses
    : Array.isArray(docs.license)
      ? docs.license
      : [];
  // The first of the most confident entries that hold an SPDX id.
  let best;
  for (const entry of entries) {
    if (
      entry &&
      isSpdxLicenseIdLike(entry.spdx) &&
      typeof entry.confidence === "number" &&
      entry.confidence >= MIN_LICENSE_CONFIDENCE &&
      (!best || entry.confidence > best.confidence)
    ) {
      best = entry;
    }
  }
  const link =
    typeof docs.link === "string" &&
    docs.link.length <= MAX_REPOSITORY_URL_LENGTH
      ? docs.link
      : "";
  const tree = link.match(GITHUB_TREE_URL);
  return {
    spdx: best?.spdx,
    repositoryUrl: tree
      ? `https://github.com/${tree[1]}/${tree[2]}`
      : undefined,
  };
}

/**
 * The fields of a Terraform registry document that are copied onto components.
 *
 * @param {object} meta Registry document
 * @returns {object} Reduced document
 */
function reduceRegistryDocument(meta) {
  const source =
    typeof meta.source === "string" &&
    meta.source.length <= MAX_REPOSITORY_URL_LENGTH &&
    (meta.source.startsWith("http://") || meta.source.startsWith("https://"))
      ? // A repository URL names no ref, so any query is left out.
        sanitizeBomUrl(meta.source).split("?")[0]
      : undefined;
  return {
    source,
    verified: typeof meta.verified === "boolean" ? meta.verified : undefined,
    deprecated: meta.deprecation !== null && meta.deprecation !== undefined,
    description:
      typeof meta.description === "string"
        ? meta.description.slice(0, MAX_DESCRIPTION_LENGTH)
        : undefined,
    tier: ["official", "partner", "community"].includes(meta.tier)
      ? meta.tier
      : undefined,
  };
}

/**
 * Apply one reduced Terraform registry document to a component.
 *
 * @param {object} pkg Component
 * @param {object} meta Reduced registry document
 */
function applyRegistryMetadata(pkg, meta) {
  if (meta.source && !pkg.repository) {
    pkg.repository = { url: meta.source };
  }
  if (property(pkg, "cdx:tf:kind") === "module") {
    if (typeof meta.verified === "boolean") {
      setProperty(
        pkg,
        "cdx:tf:registry:verified",
        meta.verified ? "true" : "false",
      );
    }
    if (meta.deprecated) {
      setProperty(pkg, "cdx:tf:deprecated", "true");
    }
    if (meta.description && !pkg.description) {
      pkg.description = meta.description;
    }
  } else if (meta.tier) {
    setProperty(pkg, "cdx:tf:registry:tier", meta.tier);
  }
}

/**
 * Read one registry document, preferring the batched prefetch. A document the
 * batch did not answer is fetched through the host's gate, so a rate limited
 * registry is not asked again and a definite miss is remembered for the scan.
 *
 * @param {string} url Document URL
 * @param {Map} prefetched Batched results
 * @param {object} [identifier] Package the document is about
 * @returns {Promise<object|undefined>} Parsed document
 */
async function fetchJson(url, prefetched, identifier) {
  try {
    const res =
      prefetchedResponse(prefetched, url) ||
      (await gatedGet(url, { responseType: "json", identifier }));
    return res?.body;
  } catch (err) {
    if (DEBUG_MODE) {
      console.log(`Unable to fetch ${url}: ${err.message}`);
    }
    return undefined;
  }
}
