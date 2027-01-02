import process from "node:process";

/**
 * The platforms of container images: reading the one a user asked for, listing
 * the ones an image store holds, and choosing between them. Everything here is
 * plain data handling, without a daemon, a command or a file.
 *
 * @module imagePlatform
 */

/**
 * @typedef {Object} ImagePlatform
 * @property {string} os Operating system, such as `linux`
 * @property {string} architecture CPU architecture, such as `amd64`
 * @property {string} [variant] Variant of the architecture, such as `v7`
 */

// The parts of a platform end up in URLs, command arguments and messages, and
// an image can claim anything for them.
const PLATFORM_PART_RE = /^[a-z0-9][a-z0-9_.-]{0,31}$/;

const OS_ALIASES = { macos: "darwin" };

const KNOWN_OS = new Set(["darwin", "freebsd", "linux", "windows"]);

const ARCHITECTURE_ALIASES = {
  aarch64: { architecture: "arm64" },
  armel: { architecture: "arm", variant: "v6" },
  armhf: { architecture: "arm", variant: "v7" },
  i386: { architecture: "386" },
  "x86-64": { architecture: "amd64" },
  x86_64: { architecture: "amd64" },
};

// The variant that an architecture without one stands for.
const DEFAULT_VARIANTS = { amd64: "v1", arm: "v7", arm64: "v8" };

// Names of the container engines for the values of process.arch that differ.
const NODE_ARCHITECTURES = {
  ia32: "386",
  ppc64: "ppc64le",
  x64: "amd64",
};

// An index of an untrusted image can list any number of manifests.
const MAX_LISTED_MANIFESTS = 1000;

/** Platforms tried one by one with a command that cannot list them. */
const COMMON_PLATFORMS = [
  "linux/386",
  "linux/amd64",
  "linux/arm/v5",
  "linux/arm/v6",
  "linux/arm/v7",
  "linux/arm64",
  "linux/ppc64le",
  "linux/riscv64",
  "linux/s390x",
];

/**
 * The container engine's name for the CPU architecture of this host, which
 * is what `docker pull --platform` expects.
 *
 * @returns {string} Architecture, such as `amd64`
 */
export function hostImageArchitecture() {
  return NODE_ARCHITECTURES[process.arch] || process.arch;
}

const normalizePart = (value) => {
  const part = typeof value === "string" ? value.trim().toLowerCase() : "";
  return PLATFORM_PART_RE.test(part) ? part : undefined;
};

/**
 * Read a platform from the fields of an image config, of inspect data or of an
 * OCI descriptor.
 *
 * @param {string} [os] Operating system
 * @param {string} [architecture] CPU architecture
 * @param {string} [variant] Variant of the architecture
 * @returns {ImagePlatform|undefined} The platform, or undefined when a field is
 *   missing, malformed or `unknown`, as it is for build attestations
 */
export function toImagePlatform(os, architecture, variant) {
  const platformOs = normalizePart(os);
  const platformArch = normalizePart(architecture);
  if (
    !platformOs ||
    !platformArch ||
    platformOs === "unknown" ||
    platformArch === "unknown"
  ) {
    return undefined;
  }
  const platform = { os: platformOs, architecture: platformArch };
  const platformVariant = normalizePart(variant);
  if (platformVariant) {
    platform.variant = platformVariant;
  }
  return platform;
}

/**
 * Read a platform the user asked for, in the form `docker pull --platform`
 * takes: `os/architecture`, `os/architecture/variant`, or one of the two alone.
 * The operating system defaults to linux and the architecture to this host's.
 *
 * @param {string} value Text such as `linux/amd64`
 * @returns {ImagePlatform|undefined} The platform, or undefined when the text
 *   is not one
 */
export function parseImagePlatform(value) {
  if (typeof value !== "string") {
    return undefined;
  }
  const parts = value.trim().split("/").map(normalizePart);
  if (!parts.length || parts.length > 3 || parts.includes(undefined)) {
    return undefined;
  }
  if (parts.length === 1) {
    const os = OS_ALIASES[parts[0]] || parts[0];
    if (KNOWN_OS.has(os)) {
      parts.push(hostImageArchitecture());
    } else {
      parts.unshift("linux");
    }
  }
  const [os, architecture, variant] = parts;
  const alias = Object.hasOwn(ARCHITECTURE_ALIASES, architecture)
    ? ARCHITECTURE_ALIASES[architecture]
    : { architecture };
  return toImagePlatform(
    OS_ALIASES[os] || os,
    alias.architecture,
    variant || alias.variant,
  );
}

/**
 * The text form of a platform, such as `linux/arm/v7`.
 *
 * @param {ImagePlatform} platform Platform
 * @returns {string} Text that `--platform` options accept
 */
export function formatImagePlatform({ os, architecture, variant }) {
  return [os, architecture, variant].filter(Boolean).join("/");
}

/**
 * The query parameter that selects a platform in an image export. The Docker
 * Engine API takes an OCI platform object in JSON there.
 *
 * @param {ImagePlatform} platform Platform
 * @returns {string} Encoded `platform=...` parameter
 */
export function imagePlatformQuery({ os, architecture, variant }) {
  const platform = { os, architecture, ...(variant ? { variant } : {}) };
  return `platform=${encodeURIComponent(JSON.stringify(platform))}`;
}

const effectiveVariant = ({ architecture, variant }) =>
  variant ||
  (Object.hasOwn(DEFAULT_VARIANTS, architecture)
    ? DEFAULT_VARIANTS[architecture]
    : "");

/**
 * Whether an image for one platform is what a user who asked for another one
 * wants. A request without a variant accepts every variant.
 *
 * @param {ImagePlatform|undefined} platform Platform of the image
 * @param {ImagePlatform} requested Platform asked for
 * @returns {boolean} true when the image fits the request
 */
export function isRequestedPlatform(platform, requested) {
  return (
    !!platform &&
    platform.os === requested.os &&
    platform.architecture === requested.architecture &&
    (!requested.variant ||
      effectiveVariant(platform) === effectiveVariant(requested))
  );
}

/**
 * Order platforms by preference: linux, then the architecture of this host,
 * amd64 and arm64, then the rest by name. Of several variants the usual one
 * comes first, then the newest. An unknown platform comes last.
 *
 * @param {ImagePlatform|undefined} left Platform
 * @param {ImagePlatform|undefined} right Platform
 * @returns {number} Negative when `left` is preferred
 */
export function compareImagePlatforms(left, right) {
  if (!left || !right) {
    return Number(!left) - Number(!right);
  }
  const preferred = [hostImageArchitecture(), "amd64", "arm64"];
  const architectureRank = ({ architecture }) => {
    const rank = preferred.indexOf(architecture);
    return rank === -1 ? preferred.length : rank;
  };
  const usualVariant = (platform) =>
    effectiveVariant(platform) ===
    effectiveVariant({ architecture: platform.architecture });
  const byName = (a, b) => Number(a > b) - Number(a < b);
  return (
    Number(left.os !== "linux") - Number(right.os !== "linux") ||
    byName(left.os, right.os) ||
    architectureRank(left) - architectureRank(right) ||
    byName(left.architecture, right.architecture) ||
    Number(!usualVariant(left)) - Number(!usualVariant(right)) ||
    byName(effectiveVariant(right), effectiveVariant(left))
  );
}

/**
 * Choose one platform. The choice does not depend on the order of the list.
 *
 * @param {ImagePlatform[]} platforms Platforms to choose from
 * @param {ImagePlatform} [requested] Platform the user asked for
 * @returns {ImagePlatform|undefined} The preferred platform, or undefined when
 *   none fits
 */
export function pickImagePlatform(platforms, requested) {
  return platforms
    .filter(
      (platform) => !requested || isRequestedPlatform(platform, requested),
    )
    .sort(compareImagePlatforms)[0];
}

/**
 * The platforms to try with a command that cannot tell which ones it has.
 *
 * @returns {ImagePlatform[]} Platforms, the preferred ones first
 */
export function commonImagePlatforms() {
  return COMMON_PLATFORMS.map(parseImagePlatform).sort(compareImagePlatforms);
}

/**
 * List the platforms in the answer to an image inspect request with
 * `manifests=true`. Build attestations and entries without a usable platform
 * are left out.
 *
 * @param {Object} [inspectData] Image inspect data
 * @returns {{available: ImagePlatform[], known: ImagePlatform[]}|undefined} The
 *   platforms whose content is in the local store, and all the image names. It
 *   is undefined when the daemon lists none, as one before API version 1.48, one
 *   with another image store and Podman do
 */
export function listImagePlatforms(inspectData) {
  if (!Array.isArray(inspectData?.Manifests)) {
    return undefined;
  }
  const available = [];
  const known = [];
  for (const manifest of inspectData.Manifests.slice(0, MAX_LISTED_MANIFESTS)) {
    if (manifest?.Kind && manifest.Kind !== "image") {
      continue;
    }
    const platform = [
      manifest?.ImageData?.Platform,
      manifest?.Descriptor?.platform,
    ]
      .map((fields) =>
        toImagePlatform(fields?.os, fields?.architecture, fields?.variant),
      )
      .find(Boolean);
    if (!platform) {
      continue;
    }
    known.push(platform);
    if (manifest.Available === true) {
      available.push(platform);
    }
  }
  return known.length ? { available, known } : undefined;
}
