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
  keystoreProperties,
  keystoreReadability,
  kubernetesTlsSecretRecords,
  linkFallbackIssuers,
  privateKeyFileIdentity,
  publicKeyRecordsFromEntries,
  recordsFromEntries,
} from "./certificates.js";

// Bounds mirror trustinspector's rootfs mode (PLAN section 4.1): 16 MiB per
// file, 20,000 files read and 500,000 entries visited per tree, depth 12.
export const ROOTFS_CERT_LIMITS = Object.freeze({
  maxFileBytes: 16 * 1024 * 1024,
  maxFiles: 20000,
  maxEntries: 500000,
  maxDepth: 12,
});

// Coverage table: the same locations and sourceTypes as trustinspector's
// rootfs mode (thirdparty/trustinspector/rootfs.go candidateDirs).
const CA_STORE_DIRS = [
  "etc/ssl/certs",
  "usr/local/share/ca-certificates",
  "usr/share/ca-certificates",
  "etc/pki/tls/certs",
  "etc/pki/ca-trust/source/anchors",
  "etc/pki/ca-trust/extracted",
  "var/lib/ca-certificates",
  "usr/share/pki/ca-trust-source/anchors",
];
const CA_STORE_FILES = ["etc/ssl/cert.pem"];
const CA_BLOCKLIST_DIRS = [
  "etc/pki/ca-trust/source/blocklist",
  "etc/pki/ca-trust/source/blacklist",
  "usr/share/pki/ca-trust-source/blocklist",
  "usr/share/pki/ca-trust-source/blacklist",
];
// The repository-keyring rows of the same coverage table
// (thirdparty/trustinspector/rootfs.go candidateDirs, sourceType
// "repository-keyring"), each with the trust domain the plugin's
// deriveTrustDomain (thirdparty/trustinspector/main.go) gives the row's
// files. The rootfs walk does not read these: a keyring is inventoried by
// the plugin and the source parsers, the table only says where the
// domains live so a path label can be confirmed.
const KEYRING_DOMAIN_DIRS = [
  { domain: "apt", dirs: ["etc/apt/trusted.gpg.d", "usr/share/keyrings"] },
  {
    domain: "rpm",
    dirs: ["etc/pki/rpm-gpg", "usr/share/distribution-gpg-keys"],
  },
  { domain: "apk", dirs: ["etc/apk/keys"] },
];
// Every trust domain a path can confirm, ca-store first so a path that
// names rows of two tables answers for the CA store, as
// isSystemCaStorePath always has.
const TRUST_DOMAIN_LOCATIONS = [
  { domain: "ca-store", dirs: CA_STORE_DIRS, files: CA_STORE_FILES },
  ...KEYRING_DOMAIN_DIRS,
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
 * The trust domain whose system location the path lies in: `ca-store` for
 * the CA store rows of the coverage table, `apt`, `rpm` or `apk` for the
 * repository-keyring rows, and undefined for a path outside them. A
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
  for (const { domain, dirs, files = [] } of TRUST_DOMAIN_LOCATIONS) {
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
// Kubernetes secrets and Android configs are cdxgen-side producers: the
// plugin has no YAML or Android parser.
const SECRET_YAML_DIRS = [
  "etc/kubernetes",
  "var/run/secrets",
  "run/secrets",
  "var/lib/kubelet",
  "srv",
  "app",
  "opt",
  "home",
  "root",
];
const ANDROID_DIRS = ["app", "opt", "srv", "data", "home", "root"];

// Where sshd and ssh keep public keys: the host's own keys and the
// authorized_keys files of root and of every user under /home.
const SSH_DIRS = ["etc/ssh", "root/.ssh"];

function isSshKeyFileName(base) {
  return (
    base === "authorized_keys" ||
    base === "authorized_keys2" ||
    base.endsWith(".pub")
  );
}

const CERT_SUFFIXES = [
  ".pem",
  ".crt",
  ".cer",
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
 * mode covers, plus Kubernetes TLS secrets and Android pins. Used when the
 * plugin is not available. Produces components through the shared
 * CertificateCollector, so bom-refs, names and deduplication match the other
 * producers; locations are root-relative ("/etc/ssl/certs/x.crt").
 *
 * Every access stays inside the root: symlinks (files or directories) are
 * skipped, only regular files are opened, and the walk is bounded by entry,
 * file, size and depth limits.
 *
 * @param {string} rootDir extracted root filesystem
 * @param {object} [limits] overrides for ROOTFS_CERT_LIMITS (tests);
 *   `publicKeysOnly: true` reads only the ssh public key locations, for a
 *   caller whose other producer already lists the certificates
 * @returns {{components: object[], dependencies: object[], warnings: string[]}}
 */
export function collectRootfsCertificates(rootDir, limits = {}) {
  const bounds = { ...ROOTFS_CERT_LIMITS, ...limits };
  const warnings = [];
  let realRoot;
  try {
    realRoot = realpathSync(rootDir);
  } catch {
    return { components: [], dependencies: [], warnings };
  }
  const collector = new CertificateCollector();
  const records = [];
  const verifyBudget = createVerifyBudget();
  const components = [];
  const keystores = [];
  const seenFiles = new Set();
  let filesRead = 0;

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

  const walk = (relBase, visit) => {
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
          warnings.push(
            `entry limit (${bounds.maxEntries}) reached in /${relBase}`,
          );
          return;
        }
        // Symlinks and special files are skipped outright.
        if (dirent.isSymbolicLink()) {
          continue;
        }
        const childRel = `${rel}/${dirent.name}`;
        if (dirent.isDirectory()) {
          if (depth + 1 >= bounds.maxDepth) {
            warnings.push(
              `depth limit (${bounds.maxDepth}) exceeded in /${relBase}`,
            );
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

  const readRel = (rel, abs) => {
    if (filesRead >= bounds.maxFiles) {
      warnings.push(`file count limit (${bounds.maxFiles}) reached`);
      return undefined;
    }
    filesRead += 1;
    try {
      const bytes = readCapped(abs, bounds.maxFileBytes);
      if (!bytes) {
        warnings.push(
          `file over ${bounds.maxFileBytes} bytes skipped: /${rel}`,
        );
      }
      return bytes;
    } catch {
      return undefined;
    }
  };

  const consumeMaterial = (rel, abs, sourceType) => {
    if (seenFiles.has(rel) || !looksLikeTrustMaterialPath(rel, sourceType)) {
      return;
    }
    const bytes = readRel(rel, abs);
    if (!bytes?.length) {
      return;
    }
    seenFiles.add(rel);
    const location = `/${rel}`;
    const classification = classifyCryptoFile(bytes);
    if (classification.entries?.length) {
      const dot = basename(rel).lastIndexOf(".");
      records.push(
        ...recordsFromEntries(classification.entries, {
          verifyBudget,
          location,
          sourceType,
          fileBase: basename(rel),
          fileExtension: dot > 0 ? basename(rel).slice(dot + 1) : undefined,
        }),
      );
    }
    for (const keyRecord of publicKeyRecordsFromEntries(
      classification.publicKeys,
      { location },
    )) {
      collector.addPublicKey(keyRecord);
    }
    if (classification.kind === "private-key") {
      // The key names its algorithm; the identity joins the shared
      // algorithm components like a certificate's key does (issue 5015).
      const identity = privateKeyFileIdentity(classification);
      if (identity) {
        collector.addPrivateKeyIdentity(identity, location);
      }
      components.push(
        rootfsMaterialComponent("private-key", location, {
          format: classification.format,
          sourceType,
          identity,
        }),
      );
    } else if (classification.kind === "keystore") {
      const { state, privateKeyEntries } = keystoreReadability(classification);
      const component = rootfsMaterialComponent("keystore", location, {
        format: classification.format,
        sourceType,
        state,
        privateKeyEntries,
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
  for (const file of bounds.publicKeysOnly ? [] : CA_STORE_FILES) {
    const abs = resolveInside(file);
    if (abs && lstatSync(abs).isFile()) {
      consumeMaterial(file, abs, "ca-store");
    }
  }
  for (const { rel, sourceType } of bounds.publicKeysOnly ? [] : candidates) {
    walk(rel, (childRel, abs) => {
      consumeMaterial(childRel, abs, sourceType);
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
    walk(rel, (childRel, abs) => {
      consumeMaterial(childRel, abs, "ssh");
    });
  }

  const secretFiles = new Set();
  for (const dir of bounds.publicKeysOnly ? [] : SECRET_YAML_DIRS) {
    walk(dir, (childRel, abs) => {
      if (/\.ya?ml$/i.test(childRel) && !secretFiles.has(childRel)) {
        secretFiles.add(childRel);
        const bytes = readRel(childRel, abs);
        const text = bytes?.toString("utf-8");
        // Cheap pre-filter, as in the source scan.
        if (text?.includes("kubernetes.io/tls")) {
          records.push(
            ...kubernetesTlsSecretRecords(text, { file: `/${childRel}` }),
          );
        }
      }
    });
  }
  const androidFiles = new Set();
  for (const dir of bounds.publicKeysOnly ? [] : ANDROID_DIRS) {
    walk(dir, (childRel, abs) => {
      if (
        /\/res\/xml\/[^/]+\.xml$/i.test(childRel) &&
        !androidFiles.has(childRel)
      ) {
        androidFiles.add(childRel);
        const text = readRel(childRel, abs)?.toString("utf-8");
        if (text?.includes("<network-security-config")) {
          for (const pin of androidNetworkSecurityConfigPins(text, {
            file: `/${childRel}`,
          })) {
            collector.addPin(pin);
          }
        }
      }
    });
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
  return {
    components: [...built.components, ...components],
    dependencies,
    warnings,
  };
}

// Same shape as the keystore and private-key components the other producers
// emit (managedBom sourceKeystoreComponent / sourcePrivateKeyComponent).
function rootfsMaterialComponent(
  kind,
  location,
  { format, sourceType, state, privateKeyEntries, identity },
) {
  return {
    name: basename(location),
    type: "cryptographic-asset",
    "bom-ref": `crypto/related-crypto-material/${kind}/${encodeURIComponent(location)}`,
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: kind === "keystore" ? "other" : "private-key",
        ...(format ? { format } : {}),
        ...(kind === "private-key" && identity?.bomRef
          ? { algorithmRef: identity.bomRef }
          : {}),
      },
    },
    evidence: { occurrences: [{ location }] },
    properties: [
      { name: "internal:SrcFile", value: location },
      ...(kind === "keystore"
        ? keystoreProperties({ sourceType, state, privateKeyEntries })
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
          ]),
    ],
  };
}
