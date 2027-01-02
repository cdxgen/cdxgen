import "../core/directoryOrder.js";

import {
  closeSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
  realpathSync,
} from "node:fs";
import { basename, join, relative, sep } from "node:path";

import {
  androidNetworkSecurityConfigPins,
  CertificateCollector,
  certificateRefsByLocation,
  classifyCryptoFile,
  createVerifyBudget,
  isKubernetesManifestFile,
  keystoreProperties,
  keystoreReadability,
  kubernetesTlsSecretRecordsFromBytes,
  linkFallbackIssuers,
  mergeCryptoComponentInto,
  openPgpKeyComponents,
  privateKeyContainerProperties,
  privateKeyFileIdentity,
  privateKeyFormatName,
  privateKeyMaterialSize,
  publicKeyRecordsFromEntries,
  recordsFromEntries,
} from "./certificates.js";
import {
  KEY_MATERIAL_HEAD_BYTES,
  looksLikeKeyMaterial,
  readKeyMaterialHead,
} from "./keyMaterial.js";
import { isKnownHostsFileName } from "./publicKeys.js";
import {
  configuredRevokedKeyPaths,
  isRevokedKeyFile,
} from "./sshRevokedKeys.js";

// The size, file and entry bounds and maxDepth mirror trustinspector's rootfs
// mode: 16 MiB per file, 20,000 files read and 500,000 entries visited per
// walk, depth 12 below a candidate directory. The sweep of the whole tree
// starts at the root and has its own, deeper limit.
export const ROOTFS_CERT_LIMITS = Object.freeze({
  maxFileBytes: 16 * 1024 * 1024,
  maxFiles: 20000,
  maxEntries: 500000,
  maxDepth: 12,
  maxSweepDepth: 64,
});

const MAX_WARNINGS = 100;

// Coverage table: the same locations and sourceTypes as trustinspector's
// rootfs mode (thirdparty/trustinspector/rootfs.go candidateDirs).
// The p11-kit trust sources of the Fedora family, SUSE and Arch. Each has an
// anchors directory, which is trusted, and a blocklist (older releases:
// blacklist), which is distrusted.
const TRUST_SOURCE_DIRS = [
  "etc/pki/ca-trust/source",
  "usr/share/pki/ca-trust-source",
  "etc/pki/trust",
  "usr/share/pki/trust",
  "etc/ca-certificates/trust-source",
  "usr/share/ca-certificates/trust-source",
];
const CA_ANCHOR_DIRS = TRUST_SOURCE_DIRS.map((dir) => `${dir}/anchors`);
const CA_STORE_DIRS = [
  "etc/ssl/certs",
  "usr/local/share/ca-certificates",
  "usr/share/ca-certificates",
  "etc/pki/tls/certs",
  "etc/pki/ca-trust/extracted",
  "etc/ca-certificates/extracted",
  "var/lib/ca-certificates",
  ...CA_ANCHOR_DIRS,
];
const CA_STORE_FILES = ["etc/ssl/cert.pem"];
const CA_BLOCKLIST_DIRS = TRUST_SOURCE_DIRS.flatMap((dir) => [
  `${dir}/blocklist`,
  `${dir}/blacklist`,
]);

/**
 * Where the package managers keep the keys they trust, by trust domain: the
 * repository-keyring rows of the same coverage table. `fileLevel` marks the
 * directories where a file the Node reader cannot decode is still listed, as
 * one component for the file. `inline` marks a directory whose files carry
 * keys inside other text, which the repository readers take out themselves.
 */
export const PACKAGE_KEY_LOCATIONS = Object.freeze([
  {
    domain: "apt",
    dirs: ["etc/apt/trusted.gpg.d", "usr/share/keyrings"],
    files: ["etc/apt/trusted.gpg"],
    fileLevel: true,
  },
  { domain: "apt", dirs: ["etc/apt/keyrings"] },
  { domain: "apt", dirs: ["etc/apt/sources.list.d"], inline: true },
  {
    domain: "rpm",
    dirs: ["etc/pki/rpm-gpg", "usr/share/distribution-gpg-keys"],
    fileLevel: true,
  },
  {
    domain: "rpm",
    dirs: [
      "usr/share/pki/rpm-gpg",
      "usr/lib/rpm/gnupg/keys",
      "usr/lib/rpm/pqkeys",
      "usr/lib/alt-gpgkeys",
    ],
  },
  { domain: "apk", dirs: ["etc/apk/keys"], fileLevel: true },
  { domain: "apk", dirs: ["usr/share/apk/keys", "usr/lib/apk/keys"] },
  { domain: "pacman", dirs: ["usr/share/pacman/keyrings"], fileLevel: true },
  { domain: "pacman", files: ["etc/pacman.d/gnupg/pubring.gpg"] },
  { domain: "xbps", dirs: ["var/db/xbps/keys"] },
  { domain: "portage", files: ["usr/share/openpgp-keys/gentoo-release.asc"] },
]);
// Every trust domain a path can confirm, the blocklists first, so that no
// path inside one reads as trusted, then ca-store, so that a path that names
// rows of two tables answers for the CA store.
const TRUST_DOMAIN_LOCATIONS = [
  { domain: "ca-distrusted", dirs: CA_BLOCKLIST_DIRS },
  { domain: "ca-store", dirs: CA_STORE_DIRS, files: CA_STORE_FILES },
  ...PACKAGE_KEY_LOCATIONS,
];

// The rule a directory row matches by: the entry sits at the start of the
// path or after a `/`, and at the end or before a `/`. The path is
// normalised already.
const wholeDirectoryMatch = (normalized, entry) => {
  let start = normalized.indexOf(entry);
  while (start !== -1) {
    const beforeOk = start === 0 || normalized[start - 1] === "/";
    const after = start + entry.length;
    const afterOk = after === normalized.length || normalized[after] === "/";
    if (beforeOk && afterOk) {
      return true;
    }
    start = normalized.indexOf(entry, start + 1);
  }
  return false;
};

// The rule a file row matches by: the entry ends the path, with the start
// of the path or a `/` before it. A directory that holds the file's name
// (`etc/ssl/cert.pem/x.pem`) is not the trust store file.
const wholeFileMatch = (normalized, entry) => {
  if (!normalized.endsWith(entry)) {
    return false;
  }
  const start = normalized.length - entry.length;
  return start === 0 || normalized[start - 1] === "/";
};

/**
 * True when the path contains the given name as a whole directory: with
 * separators normalised to `/`, at the start of the path or after a `/`,
 * and at the end or before a `/`. `certifi` matches
 * `site-packages/certifi/cacert.pem` but not the certifi inside
 * `ca-certificates` or `certifi-bundle`.
 *
 * @param {string} filePath path to check
 * @param {string} entry directory name to look for
 * @returns {boolean} whether the path holds the name as a whole directory
 */
export function pathHasWholeDirectory(filePath, entry) {
  if (!filePath || !entry) {
    return false;
  }
  return wholeDirectoryMatch(
    String(filePath).replace(/\\/g, "/"),
    String(entry),
  );
}

/**
 * Whether a path lies directly in a p11-kit trust source, where a certificate
 * is trusted only when its file says so. A plain certificate file cannot say
 * it, so p11-kit lists the certificate without trusting it. The `*.p11-kit`
 * files state the trust themselves and are left out.
 *
 * @param {string} normalized path with `/` separators
 * @returns {boolean} whether the file is listed there without being trusted
 */
function isUntrustedSourceFile(normalized) {
  return (
    !normalized.endsWith(".p11-kit") &&
    TRUST_SOURCE_DIRS.some((entry) => wholeDirectoryMatch(normalized, entry)) &&
    ![...CA_ANCHOR_DIRS, ...CA_BLOCKLIST_DIRS].some((entry) =>
      wholeDirectoryMatch(normalized, entry),
    )
  );
}

/**
 * The trust domain whose system location the path lies in: `ca-distrusted`
 * for the blocklists of a CA store, `ca-store` for the CA store rows of the
 * coverage table, the package manager (`apt`, `rpm`, `apk`, `pacman`, `xbps`
 * or `portage`) for the repository-keyring rows, and undefined for a path
 * outside them or for a plain certificate file directly in a p11-kit trust
 * source, which is listed there and not trusted. A
 * directory row matches as a whole directory and a file row only when the
 * path names the file, with separators normalised to `/`, so an absolute
 * host path, a path inside an extracted image, an in-image path without a
 * leading slash and a Windows path all match, while a project's own
 * `deploy/keyrings` directory never does.
 *
 * @param {string} filePath path to check
 * @returns {string|undefined} the trust domain, or undefined
 */
export function systemTrustDomainForPath(filePath) {
  if (!filePath) {
    return undefined;
  }
  const normalized = String(filePath).replace(/\\/g, "/");
  if (isUntrustedSourceFile(normalized)) {
    return undefined;
  }
  if (
    normalized.endsWith(".p11-kit") &&
    TRUST_SOURCE_DIRS.some((entry) => wholeDirectoryMatch(normalized, entry)) &&
    !CA_BLOCKLIST_DIRS.some((entry) => wholeDirectoryMatch(normalized, entry))
  ) {
    return "ca-store";
  }
  for (const { domain, dirs = [], files = [] } of TRUST_DOMAIN_LOCATIONS) {
    if (
      dirs.some((entry) => wholeDirectoryMatch(normalized, entry)) ||
      files.some((entry) => wholeFileMatch(normalized, entry))
    ) {
      return domain;
    }
  }
  return undefined;
}

/**
 * True when a path lies in a system CA store location: one of the coverage
 * table's directories (CA_STORE_DIRS) as a whole directory, or the single
 * trust-store file (CA_STORE_FILES) when the path names the file itself,
 * the `ca-store` rows systemTrustDomainForPath reads. Separators are
 * normalised to `/`, so Windows paths match too. A directory entry counts
 * as a whole directory only with a `/` or the start of the path before it
 * and a `/` or the end of the path after it, and the file entry must end
 * the path, so a project's own `deploy/ca-certificates` directory, a
 * `ca-certificates.crt` file, a `ca-certificates-extra` directory and a
 * directory that holds the file's name (`etc/ssl/cert.pem/x.pem`) never
 * match, while an absolute host path, a path inside an extracted image and
 * an in-image path without a leading slash all do.
 *
 * @param {string} filePath path to check
 * @returns {boolean} whether the path is a system CA store location
 */
export function isSystemCaStorePath(filePath) {
  return systemTrustDomainForPath(filePath) === "ca-store";
}

// The system locations of servers and containers, shared with the coverage
// tables above.
const SERVER_CONFIG_PATH =
  /(?:^|\/)etc\/(nginx|apache2|httpd|haproxy|letsencrypt|kubernetes|docker|containerd)\//;

/**
 * The sourceType a crypto file found at a path carries: `ca-store` for the
 * system CA store rows, `ca-blocklist` for their blocklists, `ca-deselected`
 * for a certificate a p11-kit trust source lists without trusting it,
 * `language-bundle` for the certifi and botocore
 * bundles, `server-config` and `java-truststore` for the server and JDK
 * locations, and `generic` for everything else. Both producers that walk a
 * tree name their files with this function, so a file found in a source
 * scan and in an image carries one label.
 *
 * @param {string} filePath path of the file
 * @returns {string} the sourceType
 */
export function deriveCryptoSourceType(filePath) {
  const normalized = String(filePath).replace(/\\/g, "/");
  const trustDomain = systemTrustDomainForPath(normalized);
  if (trustDomain === "ca-store") {
    return "ca-store";
  }
  if (trustDomain === "ca-distrusted") {
    return "ca-blocklist";
  }
  if (isUntrustedSourceFile(normalized)) {
    return "ca-deselected";
  }
  // certifi and botocore match as whole directory names, so the certifi
  // inside ca-certificates and a project's own certifi-bundle directory are
  // not language bundles.
  if (
    pathHasWholeDirectory(normalized, "certifi") ||
    pathHasWholeDirectory(normalized, "botocore")
  ) {
    return "language-bundle";
  }
  if (SERVER_CONFIG_PATH.test(normalized)) {
    return "server-config";
  }
  if (
    normalized.includes("cacerts") ||
    /\.(jks|jceks|p12|pfx|truststore)$/i.test(normalized)
  ) {
    return "java-truststore";
  }
  return "generic";
}

const SERVER_CONFIG_DIRS = [
  "etc/nginx",
  "etc/apache2",
  "etc/httpd",
  "etc/haproxy",
  "etc/letsencrypt/live",
  "etc/letsencrypt/archive",
  "etc/kubernetes/pki",
  "var/lib/kubelet/pki",
  "etc/docker/certs.d",
  "etc/containerd/certs.d",
  "etc/envoy",
  "etc/traefik",
];
const JAVA_DIRS = [
  "usr/lib/jvm",
  "opt",
  "etc/ssl/certs/java",
  "etc/pki/java",
  "usr/share/elasticsearch",
];
const LANGUAGE_BUNDLE_DIRS = ["usr/lib", "usr/local/lib", "opt"];

// The Android network security configuration files of a source scan
// (`**/res/xml/*.xml`), tested against a path with a leading slash.
const ANDROID_XML_PATH = /\/res\/xml\/[^/]+\.xml$/i;

// The kernel's own file systems at the root. They hold no certificates, and on
// a live root their entries alone can use up the entry limit of a walk.
const KERNEL_DIRS = new Set(["proc", "sys"]);

// The configuration files under /etc/ssh that can name a revoked-key file.
const SSH_CONFIG_NAME = /\/(?:sshd?_config|sshd?_config\.d\/[^/]+\.conf)$/;

// Where sshd and ssh keep public keys: the host's own keys and the
// authorized_keys files of root and of every user under /home.
const SSH_DIRS = ["etc/ssh", "root/.ssh"];

function isSshKeyFileName(base) {
  return (
    base === "authorized_keys" ||
    base === "authorized_keys2" ||
    base === "revoked_keys" ||
    isKnownHostsFileName(base) ||
    base.endsWith(".pub")
  );
}

const CERT_SUFFIXES = [
  ".pem",
  ".crt",
  ".cer",
  ".cert",
  ".der",
  ".p7b",
  ".p7c",
  ".p12",
  ".pfx",
  ".jks",
  ".jceks",
  ".truststore",
  ".key",
];

function isJavaKeystoreName(base) {
  if (base === "cacerts" || base === "jssecacerts") {
    return true;
  }
  return [".jks", ".jceks", ".truststore", ".p12", ".pfx"].some((suffix) =>
    base.endsWith(suffix),
  );
}

// Mirrors looksLikeTrustMaterialPath in trustinspector: private-key
// directories are never read.
function looksLikeTrustMaterialPath(rel, sourceType) {
  const lower = rel.toLowerCase();
  if (
    lower.startsWith("etc/ssl/private/") ||
    lower.startsWith("etc/pki/tls/private/")
  ) {
    return false;
  }
  const base = basename(lower);
  if (sourceType === "ssh") {
    return isSshKeyFileName(base);
  }
  if (sourceType === "language-bundle") {
    return base === "cacert.pem";
  }
  if (sourceType === "java-truststore") {
    return isJavaKeystoreName(base);
  }
  if (isJavaKeystoreName(base)) {
    return true;
  }
  return (
    CERT_SUFFIXES.some((suffix) => lower.endsWith(suffix)) ||
    lower.includes("/certs/")
  );
}

// Whether the sweep reads a file in full whatever its first bytes are: its
// name says it holds certificates or keys, and these can follow a preamble
// (`openssl x509 -text`, "Bag Attributes"). Takes a lower case base name.
function isNamedCertificateFile(base) {
  return (
    base === "revoked_keys" ||
    isJavaKeystoreName(base) ||
    CERT_SUFFIXES.some((suffix) => base.endsWith(suffix))
  );
}

// A line that is one PEM BEGIN marker and nothing else.
function isPemBeginLine(line) {
  const text = line.trim();
  return (
    text.startsWith("-----BEGIN ") &&
    text.indexOf("-----", "-----BEGIN ".length) === text.length - 5
  );
}

// Whether a file only talks about PEM blocks, as documentation does: it does
// not start like key material, no certificate in it can be read and no BEGIN
// marker stands on a line of its own.
function onlyMentionsPem(bytes, classification) {
  if (
    classification.entries?.some((entry) => entry.der) ||
    looksLikeKeyMaterial(bytes.subarray(0, KEY_MATERIAL_HEAD_BYTES))
  ) {
    return false;
  }
  const text = bytes.toString("latin1");
  return (
    text.includes("-----BEGIN ") && !text.split(/\r\n?|\n/).some(isPemBeginLine)
  );
}

/**
 * Read at most `maxBytes` of a regular file. The cap applies to the read
 * itself, so a file that grows after the size check cannot exceed it. Files
 * that are not regular (FIFOs, devices, sockets) are never opened.
 */
function readCapped(absolute, maxBytes) {
  const before = lstatSync(absolute);
  if (!before.isFile() || before.size > maxBytes) {
    return undefined;
  }
  const fd = openSync(absolute, "r");
  try {
    const buffer = Buffer.alloc(Math.min(before.size, maxBytes) + 1);
    let total = 0;
    while (total < buffer.length) {
      const n = readSync(fd, buffer, total, buffer.length - total, null);
      if (n === 0) {
        break;
      }
      total += n;
    }
    if (total > maxBytes) {
      return undefined;
    }
    return buffer.subarray(0, total);
  } finally {
    closeSync(fd);
  }
}

/**
 * Pure-JS inventory of the certificate locations trustinspector's rootfs
 * mode covers, of the certificates and keys found anywhere else in the tree,
 * and of the Kubernetes TLS secrets and Android pins. Produces components
 * through the shared CertificateCollector, so bom-refs, names and
 * deduplication match the other producers; locations are root-relative
 * ("/etc/ssl/certs/x.crt").
 *
 * Every access stays inside the root: symlinks (files or directories) are
 * skipped, only regular files are opened, and the walk is bounded by entry,
 * file, size and depth limits.
 *
 * Each warning is returned once and at most 100 are returned, the last of
 * them saying that further ones were left out. Warnings hold paths taken from
 * the tree, so a caller that prints them must escape them.
 *
 * @param {string} rootDir extracted root filesystem
 * @param {object} [limits] overrides for ROOTFS_CERT_LIMITS (tests)
 * @returns {{components: object[], dependencies: object[], warnings: string[]}}
 */
export function collectRootfsCertificates(rootDir, limits = {}) {
  const bounds = { ...ROOTFS_CERT_LIMITS, ...limits };
  const warnings = new Set();
  let warningsLeftOut = false;
  const warn = (message) => {
    if (warnings.size < MAX_WARNINGS) {
      warnings.add(message);
    } else if (!warnings.has(message)) {
      warningsLeftOut = true;
    }
  };
  let realRoot;
  try {
    realRoot = realpathSync(rootDir);
  } catch {
    return { components: [], dependencies: [], warnings: [] };
  }
  const collector = new CertificateCollector();
  const openPgpByRef = new Map();
  const records = [];
  const verifyBudget = createVerifyBudget();
  const components = [];
  const keystores = [];
  const seenFiles = new Set();
  // Files read whole. The sweep draws on what the candidate and ssh locations
  // left of their budget. The YAML and Android XML files have a budget of
  // their own, so neither kind of file can use up the reads of the other.
  const candidateReads = { count: 0, limit: bounds.maxFiles };

  // Resolve a root-relative directory to an absolute path that is proven to
  // stay inside the root; undefined when it does not exist, is not a
  // directory, or any symlink on the way leaves the root.
  const resolveInside = (rel) => {
    const absolute = join(realRoot, rel);
    let real;
    try {
      real = realpathSync(absolute);
    } catch {
      return undefined;
    }
    const inside = relative(realRoot, real);
    if (inside.startsWith("..") || inside.split(sep).includes("..")) {
      return undefined;
    }
    return real;
  };

  const walk = (relBase, visit, maxDepth = bounds.maxDepth) => {
    const start = resolveInside(relBase);
    if (!start) {
      return;
    }
    let startStat;
    try {
      startStat = lstatSync(start);
    } catch {
      return;
    }
    if (!startStat.isDirectory()) {
      return;
    }
    let entries = 0;
    const stack = [{ abs: start, rel: relBase, depth: 0 }];
    while (stack.length) {
      const { abs, rel, depth } = stack.pop();
      let dirents;
      try {
        dirents = readdirSync(abs, { withFileTypes: true });
      } catch {
        continue;
      }
      dirents.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      for (const dirent of dirents) {
        entries += 1;
        if (entries > bounds.maxEntries) {
          warn(`entry limit (${bounds.maxEntries}) reached in /${relBase}`);
          return;
        }
        // Symlinks and special files are skipped outright.
        if (dirent.isSymbolicLink()) {
          continue;
        }
        // relBase "" (the sweep of the whole tree) keeps child paths without a
        // leading slash, the form the other walks and seenFiles use.
        const childRel = rel ? `${rel}/${dirent.name}` : dirent.name;
        if (dirent.isDirectory()) {
          if (KERNEL_DIRS.has(childRel)) {
            continue;
          }
          if (depth + 1 >= maxDepth) {
            // The sweep reads what lies deeper in a candidate directory, so
            // only its own limit leaves files out.
            if (!relBase) {
              warn(`depth limit (${maxDepth}) exceeded in /`);
            }
            continue;
          }
          stack.push({
            abs: join(abs, dirent.name),
            rel: childRel,
            depth: depth + 1,
          });
        } else if (dirent.isFile()) {
          if (visit(childRel, join(abs, dirent.name)) === false) {
            return;
          }
        }
      }
    }
  };

  const readRel = (rel, abs, counter = candidateReads) => {
    if (counter.count >= counter.limit) {
      warn(`file count limit (${bounds.maxFiles}) reached`);
      return undefined;
    }
    counter.count += 1;
    try {
      const bytes = readCapped(abs, bounds.maxFileBytes);
      if (!bytes) {
        warn(`file over ${bounds.maxFileBytes} bytes skipped: /${rel}`);
      }
      return bytes;
    } catch {
      return undefined;
    }
  };

  const consumeMaterial = (
    rel,
    abs,
    sourceType,
    { byContent = false, counter = candidateReads } = {},
  ) => {
    if (seenFiles.has(rel)) {
      return;
    }
    if (!byContent && !looksLikeTrustMaterialPath(rel, sourceType)) {
      return;
    }
    const bytes = readRel(rel, abs, counter);
    if (!bytes?.length) {
      return;
    }
    seenFiles.add(rel);
    const location = `/${rel}`;
    const classification = classifyCryptoFile(bytes);
    // A file read for its content is dropped when it holds nothing the
    // reader knows; a file a candidate row named keeps the unread warning.
    if (
      byContent &&
      (classification.kind === "unknown" ||
        onlyMentionsPem(bytes, classification))
    ) {
      return;
    }
    if (classification.entries?.length) {
      const dot = basename(rel).lastIndexOf(".");
      // A malformed CERTIFICATE block beside a readable private key is
      // noise here too (#4964): skip its unreadable record instead of
      // merging it by content hash across files.
      const entryRecords = recordsFromEntries(classification.entries, {
        verifyBudget,
        location,
        sourceType,
        fileBase: basename(rel),
        fileExtension: dot > 0 ? basename(rel).slice(dot + 1) : undefined,
      }).filter(
        (record) => !(record.readable === false && classification.privateKey),
      );
      records.push(...entryRecords);
    }
    for (const keyRecord of publicKeyRecordsFromEntries(
      classification.publicKeys,
      {
        location,
        sourceType,
        revoked: isRevokedKeyFile(location, revokedKeyPaths),
      },
    )) {
      collector.addPublicKey(keyRecord);
    }
    if (classification.kind === "gpg") {
      // An OpenPGP key: one component per key id, whatever file it was
      // read from. The trusted-key locations of
      // lib/managers/binary.js produce the same component for the same
      // key, and the assembly merges them by bom-ref. The algorithm the
      // key names joins the shared algorithm components, so the key's
      // algorithmRef resolves however few keys the tree holds.
      for (const { component, identity } of openPgpKeyComponents(bytes, {
        location,
        sourceType,
        trustDomain: systemTrustDomainForPath(rel),
      })) {
        if (identity) {
          collector.addAlgorithmIdentity(identity, location);
        }
        const existing = openPgpByRef.get(component["bom-ref"]);
        if (existing) {
          mergeCryptoComponentInto(existing, component);
        } else {
          openPgpByRef.set(component["bom-ref"], component);
          components.push(component);
        }
      }
      return;
    }
    const privateKeyClass =
      classification.kind === "private-key"
        ? classification
        : classification.privateKey;
    if (privateKeyClass) {
      // The key names its algorithm; the identity joins the shared
      // algorithm components like a certificate's key does. A cert+key
      // bundle reaches here through classification.privateKey (#4964).
      // A PEM bundle may hold several keys; each one is its own component,
      // the second and later ones told apart by their position in the file.
      const keys = classification.privateKeys?.length
        ? classification.privateKeys
        : [privateKeyClass];
      keys.forEach((keyFacts, index) => {
        const identity = privateKeyFileIdentity(keyFacts);
        if (identity) {
          collector.addPrivateKeyIdentity(identity, location);
        }
        const component = rootfsMaterialComponent("private-key", location, {
          format: keyFacts.format,
          sourceType,
          identity,
          privateKeyMaterial: keyFacts,
        });
        if (index > 0) {
          component["bom-ref"] = `${component["bom-ref"]}#${index + 1}`;
        }
        components.push(component);
      });
    } else if (classification.kind === "keystore") {
      const { state, privateKeyEntries } = keystoreReadability(classification);
      const component = rootfsMaterialComponent("keystore", location, {
        format: classification.format,
        sourceType,
        state,
        privateKeyEntries,
        secretKeyEntries: classification.secretKeyEntries,
        keyPairings: classification.keyPairings,
      });
      components.push(component);
      keystores.push({ component, location });
    }
  };

  // Most specific location first, so a file under two candidates takes the
  // sourceType of the narrower one (same rule as the plugin).
  const candidates = [
    ...CA_STORE_DIRS.map((rel) => ({ rel, sourceType: "ca-store" })),
    ...CA_BLOCKLIST_DIRS.map((rel) => ({ rel, sourceType: "ca-blocklist" })),
    ...SERVER_CONFIG_DIRS.map((rel) => ({ rel, sourceType: "server-config" })),
    ...JAVA_DIRS.map((rel) => ({ rel, sourceType: "java-truststore" })),
    ...LANGUAGE_BUNDLE_DIRS.map((rel) => ({
      rel,
      sourceType: "language-bundle",
    })),
  ].sort((a, b) => b.rel.split("/").length - a.rel.split("/").length);
  // The files the SSH configurations name as revoked-key files, read before
  // any key file so that every key of one is marked.
  const revokedKeyPaths = new Set();
  const readRevokedKeyPaths = (rel, abs) => {
    const bytes = readRel(rel, abs, { count: 0, limit: 1 });
    for (const path of configuredRevokedKeyPaths(bytes?.toString("utf-8"))) {
      revokedKeyPaths.add(path);
    }
  };
  walk("etc/ssh", (childRel, abs) => {
    if (SSH_CONFIG_NAME.test(childRel)) {
      readRevokedKeyPaths(childRel, abs);
    }
  });
  for (const file of CA_STORE_FILES) {
    const abs = resolveInside(file);
    if (abs && lstatSync(abs).isFile()) {
      consumeMaterial(file, abs, "ca-store");
    }
  }
  for (const { rel, sourceType } of candidates) {
    walk(rel, (childRel, abs) => {
      consumeMaterial(
        childRel,
        abs,
        sourceType === "ca-store"
          ? deriveCryptoSourceType(childRel)
          : sourceType,
      );
    });
  }
  // Public keys of ssh: the host keys, root's, and each user's .ssh.
  const sshDirs = [...SSH_DIRS];
  const homeDir = resolveInside("home");
  if (homeDir) {
    try {
      for (const user of readdirSync(homeDir, { withFileTypes: true })) {
        if (user.isDirectory() && !user.isSymbolicLink()) {
          sshDirs.push(`home/${user.name}/.ssh`);
        }
      }
    } catch {
      // No readable /home.
    }
  }
  for (const rel of sshDirs) {
    const config = `${rel}/config`;
    const abs = rel.endsWith(".ssh") ? resolveInside(config) : undefined;
    if (abs && lstatSync(abs).isFile()) {
      readRevokedKeyPaths(config, abs);
    }
  }
  // A configured file may lie outside the directories swept below.
  for (const path of revokedKeyPaths) {
    const abs = resolveInside(path);
    if (abs && lstatSync(abs).isFile()) {
      consumeMaterial(path, abs, "ssh", { byContent: true });
    }
  }
  for (const rel of sshDirs) {
    walk(rel, (childRel, abs) => {
      // Every file of an ssh directory is read and classified by content:
      // the private host keys and user keys carry no extension and no name
      // row matches them.
      consumeMaterial(childRel, abs, "ssh", { byContent: true });
    });
  }
  // The sweep: one walk of the whole tree, dot directories included.
  // A file with a certificate or keystore name is read in full, any other
  // only when its first bytes name key material, so a private key without an
  // extension and a key in an unlisted format are found wherever they live,
  // the private-key directories of the system included. YAML, Kubernetes JSON
  // and Android XML files are also read for TLS secrets and pins.
  const sweepReads = {
    count: 0,
    limit: Math.max(0, bounds.maxFiles - candidateReads.count),
  };
  const textReads = { count: 0, limit: bounds.maxFiles };
  // Added after the walk, so a certificate that is also a file of the tree
  // keeps the facts read from the file.
  const secretRecords = [];
  const pins = [];
  const readSecretsAndPins = (rel, abs) => {
    if (ANDROID_XML_PATH.test(`/${rel}`)) {
      const bytes = readRel(rel, abs, textReads);
      // Cheap pre-filter before the parser, as in the source scan.
      if (bytes?.includes("<network-security-config")) {
        for (const pin of androidNetworkSecurityConfigPins(
          bytes.toString("utf-8"),
          { file: `/${rel}` },
        )) {
          pins.push(pin);
        }
      }
      return;
    }
    // Checked before the read, so other JSON files use none of the budget.
    if (!isKubernetesManifestFile(abs, { knownRegular: true })) {
      return;
    }
    const bytes = readRel(rel, abs, textReads);
    if (!bytes) {
      return;
    }
    for (const record of kubernetesTlsSecretRecordsFromBytes(bytes, {
      file: `/${rel}`,
    })) {
      secretRecords.push(record);
    }
  };
  walk(
    "",
    (childRel, abs) => {
      const lower = childRel.toLowerCase();
      try {
        readSecretsAndPins(childRel, abs);
      } catch {
        // A file the parser cannot take is skipped.
      }
      if (seenFiles.has(childRel)) {
        return;
      }
      if (
        !isNamedCertificateFile(basename(lower)) &&
        !isKnownHostsFileName(basename(childRel)) &&
        !looksLikeKeyMaterial(
          readKeyMaterialHead(abs, KEY_MATERIAL_HEAD_BYTES, {
            knownRegular: true,
          }),
        )
      ) {
        return;
      }
      try {
        consumeMaterial(childRel, abs, deriveCryptoSourceType(childRel), {
          byContent: true,
          counter: sweepReads,
        });
      } catch {
        // A file that cannot be read or classified is skipped.
      }
    },
    bounds.maxSweepDepth,
  );
  for (const record of secretRecords) {
    records.push(record);
  }
  for (const pin of pins) {
    collector.addPin(pin);
  }

  if (records.length) {
    linkFallbackIssuers(records, verifyBudget);
    collector.addRecords(records);
  }
  const built = collector.build();
  // A keystore depends on the certificates read from its file.
  const dependencies = [...built.dependencies];
  if (keystores.length) {
    const refsByLocation = certificateRefsByLocation(built.components);
    for (const { component, location } of keystores) {
      const held = refsByLocation.get(location) || [];
      if (held.length) {
        dependencies.push({ ref: component["bom-ref"], dependsOn: held });
      }
    }
  }
  const reported = [...warnings];
  if (warningsLeftOut) {
    reported.splice(MAX_WARNINGS - 1, 1, "further warnings were left out");
  }
  return {
    components: [...built.components, ...components],
    dependencies,
    warnings: reported,
  };
}

// Same shape as the keystore and private-key components the other producers
// emit (managedBom sourceKeystoreComponent / sourcePrivateKeyComponent).
function rootfsMaterialComponent(
  kind,
  location,
  {
    format,
    sourceType,
    state,
    privateKeyEntries,
    secretKeyEntries,
    keyPairings,
    identity,
    privateKeyMaterial,
  },
) {
  return {
    name: basename(location),
    type: "cryptographic-asset",
    "bom-ref": `crypto/related-crypto-material/${kind}/${encodeURIComponent(location)}`,
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: kind === "keystore" ? "other" : "private-key",
        ...(privateKeyFormatName(format)
          ? { format: privateKeyFormatName(format) }
          : {}),
        ...(kind === "private-key" &&
        Number.isInteger(privateKeyMaterialSize(privateKeyMaterial))
          ? { size: privateKeyMaterialSize(privateKeyMaterial) }
          : {}),
        ...(kind === "private-key" && identity?.bomRef
          ? { algorithmRef: identity.bomRef }
          : {}),
      },
    },
    evidence: { occurrences: [{ location }] },
    properties: [
      { name: "internal:SrcFile", value: location },
      ...(kind === "keystore"
        ? keystoreProperties({
            sourceType,
            state,
            privateKeyEntries,
            secretKeyEntries,
            keyPairings,
          })
        : [
            ...(sourceType
              ? [{ name: "cdx:crypto:sourceType", value: sourceType }]
              : []),
            ...(identity
              ? [
                  {
                    name: "cdx:crypto:keyAlgorithmOid",
                    value: identity.oid,
                  },
                ]
              : []),
            ...privateKeyContainerProperties(privateKeyMaterial),
          ]),
    ],
  };
}
