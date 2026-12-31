/**
 * The most versions of one library that share a piece of evidence when the
 * analyzer does not tell which of them is meant. The places and the versions
 * both come from the scanned project, and crediting each place to each version
 * multiplies them. Past this many, the evidence says nothing about any one
 * version, and none is credited.
 */
export const MAX_UNDECIDED_VERSIONS = 32;

const KOTLIN_JVM_SUFFIX = "-jvm";

function withoutQualifiers(purl) {
  return purl.split("?")[0].split("#")[0];
}

/**
 * The purl of a library whatever its version. A Kotlin Multiplatform library
 * has a root module, such as `ktor-client-core`, and publishes its JVM classes
 * as `ktor-client-core-jvm`. A resolved Gradle graph holds both, so the two
 * names give the same key.
 */
function libraryKey(purl) {
  const versionless = withoutQualifiers(purl).split("@")[0];
  return versionless.startsWith("pkg:maven/") &&
    versionless.endsWith(KOTLIN_JVM_SUFFIX)
    ? versionless.slice(0, -KOTLIN_JVM_SUFFIX.length)
    : versionless;
}

function addPurl(index, key, purl) {
  if (!index.has(key)) {
    index.set(key, new Set());
  }
  index.get(key).add(purl);
}

/**
 * Create the function that finds the BOM components an analyzer means by a
 * purl.
 *
 * The BOM decides which versions there are. A purl without a version, or with
 * one the BOM does not hold, stands for every version of the library in the
 * BOM, up to `MAX_UNDECIDED_VERSIONS`.
 *
 * @param {Object[]} components Components from the BOM
 * @param {Object} [options={}] Options
 * @param {boolean} [options.trustVersion=false] Whether a version that the BOM
 *   holds names that version alone. True when the analyzer reads versions from
 *   a lock file, false when it reads them from build files, because Gradle or
 *   Maven can choose another version than the one written there.
 * @returns {(purl: string|undefined, candidates?: Set<string>) => string[]}
 *   Component purls of a reported purl, empty when the BOM has none. When the
 *   version is not decided, `candidates` replaces the versions in the BOM.
 */
export function createLibraryPurlResolver(
  components = [],
  { trustVersion = false } = {},
) {
  const byVersion = new Map();
  const byLibrary = new Map();
  for (const component of components) {
    if (component?.purl) {
      addPurl(byVersion, withoutQualifiers(component.purl), component.purl);
      addPurl(byLibrary, libraryKey(component.purl), component.purl);
    }
  }
  return (purl, candidates) => {
    if (!purl) {
      return [];
    }
    const exact = trustVersion && byVersion.get(withoutQualifiers(purl));
    if (exact) {
      return [...exact];
    }
    const purls = candidates || byLibrary.get(libraryKey(purl));
    return purls && purls.size <= MAX_UNDECIDED_VERSIONS ? [...purls] : [];
  };
}
