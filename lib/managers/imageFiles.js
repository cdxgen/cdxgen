// The regular files of an image or a root filesystem that the file lists of
// its packages and the extraction of its layers do not give by themselves:
// files that are hashed in the layers without being extracted, the files that
// dpkg keeps about a package, and files of the system that no package owns.
//
// Names and contents come from the scanned image. Every count, length and
// depth has a limit, and no link is followed out of the root.

import "../core/directoryOrder.js";

import { createHash } from "node:crypto";
import { lstatSync, readdirSync } from "node:fs";
import { extname, join } from "node:path";

import { readRegularTextFile } from "../core/boundedFile.js";
import { rootfsReadPath } from "../core/rootfsLinks.js";

/**
 * @typedef {{md5: string, sha1: string, sha256: string, mode: number}} LayerFile
 *   Digests and permission bits of a file that is in no directory of the host
 */

const MEDIA_EXTENSIONS = new Set([
  ".jpg",
  ".jpeg",
  ".png",
  ".gif",
  ".bmp",
  ".tiff",
  ".ico",
  ".svg",
  ".mp3",
  ".wav",
  ".mp4",
  ".avi",
  ".mov",
  ".ttf",
  ".woff",
  ".woff2",
  ".eot",
]);

/**
 * Whether a file is an image, a font, a sound or a film by its name.
 *
 * @param {string} name File name
 * @returns {boolean} true for a media file
 */
export const isMediaFile = (name) =>
  MEDIA_EXTENSIONS.has(extname(name).toLowerCase());

// Files with password hashes or the identity of the machine. Their backups end
// in `-`, `~` or an extension.
const ACCOUNT_FILES = new Set(["shadow", "gshadow", "passwd", "machine-id"]);
const SECRET_DIRS = new Set([
  ".aws",
  ".azure",
  ".docker",
  ".gnupg",
  ".kube",
  ".ssh",
  "auth.conf.d",
  "private",
  "secrets",
]);
const SECRET_NAMES = new Set([
  ".git-credentials",
  ".htpasswd",
  ".my.cnf",
  ".netrc",
  ".npmrc",
  ".pgpass",
  ".pypirc",
  "auth.conf",
  "debian.cnf",
  "id_dsa",
  "id_ecdsa",
  "id_ed25519",
  "id_rsa",
  "secring.gpg",
]);
const SECRET_EXTENSIONS = new Set([
  ".jks",
  ".kdbx",
  ".key",
  ".keystore",
  ".keytab",
  ".p12",
  ".p8",
  ".pfx",
  ".pk8",
  ".ppk",
]);
// Where a machine or an administrator puts files, also under a path that a
// package reserves.
const LOCAL_DIRS = new Set(["etc", "home", "root", "var"]);

/**
 * Whether a file can hold a secret, judged by its path. Such a file is never
 * hashed: a digest lets anyone test guesses of a short secret.
 *
 * @param {string} path Path below the root, with forward slashes
 * @param {boolean} [packaged] Whether a package ships the file. What a package
 *   ships below `/usr` or `/opt` is public, such as the test keys of Python
 * @returns {boolean} true when the file must stay out of the SBOM
 */
export const isSecretImageFile = (path, packaged = false) => {
  const parts = path.replace(/^\/+/, "").split("/");
  const name = parts.at(-1);
  if (
    name.startsWith("opasswd") ||
    (parts.at(-2) === "etc" && ACCOUNT_FILES.has(name.split(/[~.]|-$/, 1)[0]))
  ) {
    return true;
  }
  if (packaged && !LOCAL_DIRS.has(parts[0])) {
    return false;
  }
  return (
    SECRET_NAMES.has(name) ||
    SECRET_EXTENSIONS.has(extname(name).toLowerCase()) ||
    name.endsWith("-secrets") ||
    (name.startsWith("ssh_host_") && name.endsWith("_key")) ||
    parts.slice(0, -1).some((part) => SECRET_DIRS.has(part))
  );
};

// The names of the files of an image take up to this many path segments in
// memory, which is enough for more than 100,000 files.
const MAX_LAYER_FILE_SEGMENTS = 1_000_000;
const MAX_LAYER_FILE_PATH_LENGTH = 1024;

/**
 * The files of an image that are not extracted, with their digests, as they
 * stand after each layer. Directories are maps, so that a whiteout of a
 * directory costs the same whatever the directory holds.
 */
export class LayerFiles {
  #root = new Map();
  #room = MAX_LAYER_FILE_SEGMENTS;
  // What the current layer adds. Its whiteouts do not concern these files.
  #added = new Map();
  #links = new Map();

  #directoryOf(parts) {
    let directory = this.#root;
    for (const part of parts.slice(0, -1)) {
      directory = directory.get(part);
      if (!(directory instanceof Map)) {
        return undefined;
      }
    }
    return directory;
  }

  #get(parts) {
    const found = this.#directoryOf(parts)?.get(parts.at(-1));
    return found instanceof Map ? undefined : found;
  }

  /**
   * Forget what earlier layers have at a path, when the layer being read
   * removes it or puts something else there.
   *
   * @param {string[]} parts Path segments
   */
  remove(parts) {
    this.#directoryOf(parts)?.delete(parts.at(-1));
  }

  /**
   * Forget what earlier layers have below a directory.
   *
   * @param {string[]} parts Path segments of the directory
   */
  empty(parts) {
    if (parts.length) {
      this.remove(parts);
    } else {
      this.#root.clear();
    }
  }

  /**
   * Note an entry of the layer being read that is not a whiteout.
   *
   * @param {string[]} parts Path segments of the entry
   * @param {boolean} isDirectory Whether the entry is a directory
   */
  replace(parts, isDirectory) {
    if (isDirectory) {
      if (this.#get(parts)) {
        this.remove(parts);
      }
      return;
    }
    this.remove(parts);
    const path = parts.join("/");
    this.#added.delete(path);
    this.#links.delete(path);
  }

  #takes(path, parts) {
    this.#room -= parts.length;
    return this.#room >= 0 && path.length <= MAX_LAYER_FILE_PATH_LENGTH;
  }

  /**
   * Hash the content of an entry of the layer being read.
   *
   * @param {string[]} parts Path segments of the entry
   * @param {Object} entry ReadEntry object from node-tar
   */
  async add(parts, entry) {
    const path = parts.join("/");
    if (!this.#takes(path, parts)) {
      return;
    }
    const digests = await digestEntry(entry);
    if (digests) {
      this.#added.set(path, { ...digests, mode: entry.mode ?? 0 });
    }
  }

  /**
   * Note a hard link of the layer being read.
   *
   * @param {string[]} parts Path segments of the link
   * @param {string[]} target Path segments of the file it names
   */
  link(parts, target) {
    const path = parts.join("/");
    if (this.#takes(path, parts)) {
      this.#links.set(path, target);
    }
  }

  /**
   * Add the files of the layer being read, once the layer is extracted.
   *
   * @param {(parts: string[]) => Promise<LayerFile|undefined>} readExtracted
   *   Gives the digests of a file that was extracted
   */
  async finishLayer(readExtracted) {
    for (const [path, target] of this.#links) {
      const file =
        this.#added.get(target.join("/")) ??
        this.#get(target) ??
        (await readExtracted(target));
      if (file) {
        this.#added.set(path, file);
      }
    }
    for (const [path, file] of this.#added) {
      const parts = path.split("/");
      let directory = this.#root;
      for (const part of parts.slice(0, -1)) {
        let next = directory.get(part);
        if (!(next instanceof Map)) {
          next = new Map();
          directory.set(part, next);
        }
        directory = next;
      }
      directory.set(parts.at(-1), file);
    }
    this.#added.clear();
    this.#links.clear();
  }

  /**
   * @returns {Map<string, LayerFile>} The files by in-image path, such as
   *   `/usr/share/zoneinfo/UTC`
   */
  toMap() {
    const files = new Map();
    const pending = [["", this.#root]];
    while (pending.length) {
      const [path, directory] = pending.pop();
      for (const [name, value] of directory) {
        if (value instanceof Map) {
          pending.push([`${path}/${name}`, value]);
        } else {
          files.set(`${path}/${name}`, value);
        }
      }
    }
    return files;
  }
}

/**
 * Compute the digests of a tar entry from its content.
 *
 * @param {Object} entry ReadEntry object from node-tar
 * @returns {Promise<{md5: string, sha1: string, sha256: string}|undefined>}
 *   undefined when the content is cut short
 */
export const digestEntry = async (entry) => {
  const hashes = ["md5", "sha1", "sha256"].map((alg) => createHash(alg));
  let size = 0;
  for await (const chunk of entry.body) {
    size += chunk.length;
    for (const hash of hashes) {
      hash.update(chunk);
    }
  }
  if (size !== entry.size) {
    return undefined;
  }
  const [md5, sha1, sha256] = hashes.map((hash) => hash.digest("hex"));
  return { md5, sha1, sha256 };
};

/**
 * The form in which a disk that ignores case compares two paths.
 *
 * @param {string} path Path
 * @returns {string} Key that is the same for paths that name one file there
 */
export const foldFileName = (path) => path.normalize("NFD").toLowerCase();

const DPKG_INFO_DIR = "var/lib/dpkg/info";
const DPKG_STATUS_DIR = "var/lib/dpkg/status.d";
const MAX_DPKG_INFO_FILES = 200_000;
const MAX_DPKG_LIST_BYTES = 128 * 1024 * 1024;

const readDirectory = (rootDir, dir) => {
  try {
    return readdirSync(rootfsReadPath(rootDir, dir), { withFileTypes: true });
  } catch (_err) {
    return [];
  }
};

/**
 * Create a reader of what dpkg says about the files of a package. The digests
 * that dpkg keeps, from which trivy takes the files, leave out every
 * configuration file. The complete list is in `<package>.list`.
 *
 * @param {string} rootDir Root filesystem
 * @returns {(name: string, arch?: string) => {databaseFiles: string[],
 *   listedPaths: string[]}} Takes a package and returns the files that dpkg
 *   keeps about it, and the paths of its list, which has directories and links
 *   too
 */
export function createDpkgFileReader(rootDir) {
  const filesByPackage = new Map();
  const addFile = (packageName, path) => {
    const files = filesByPackage.get(packageName);
    if (files) {
      files.push(path);
    } else {
      filesByPackage.set(packageName, [path]);
    }
  };
  // <package>[:<architecture>].<kind>, where the package name can have dots
  for (const { name } of readDirectory(rootDir, DPKG_INFO_DIR).slice(
    0,
    MAX_DPKG_INFO_FILES,
  )) {
    addFile(name.slice(0, name.lastIndexOf(".")), `/${DPKG_INFO_DIR}/${name}`);
  }
  // Images without dpkg have one file for each package instead
  for (const { name } of readDirectory(rootDir, DPKG_STATUS_DIR).slice(
    0,
    MAX_DPKG_INFO_FILES,
  )) {
    addFile(
      name.endsWith(".md5sums") ? name.slice(0, -8) : name,
      `/${DPKG_STATUS_DIR}/${name}`,
    );
  }
  let readableBytes = MAX_DPKG_LIST_BYTES;
  return (name, arch) => {
    const databaseFiles = [name, `${name}:${arch}`].flatMap((key) => {
      const files = filesByPackage.get(key) ?? [];
      // A status file can name one package any number of times
      filesByPackage.delete(key);
      return files;
    });
    const list = databaseFiles.find((path) => path.endsWith(".list"));
    const text =
      list &&
      readRegularTextFile(
        rootfsReadPath(rootDir, list),
        readableBytes,
        rootDir,
      );
    readableBytes -= text?.length ?? 0;
    return { databaseFiles, listedPaths: text ? text.split("\n") : [] };
  };
}

// Directories whose files are listed without an owner, in the order in which
// they use up the limit. Applications are elsewhere: in /usr/local, /opt, /srv,
// /home or a directory of their own. Hardened images of Docker keep the SBOM
// and the definition of the image in /opt/docker.
const SYSTEM_DIRS = [
  "etc",
  "opt/docker",
  "lib/apk",
  "var/lib/apk",
  "var/lib/dpkg",
  "var/lib/pacman",
  "var/lib/rpm",
  "var/lib/xbps",
  "lib",
  "lib32",
  "lib64",
  "usr",
];
const NOT_SYSTEM_DIRS = new Set(["usr/local", "usr/share/doc", "usr/src"]);
// Directories that hold installed packages of a language, which are components
// of their own.
const LANGUAGE_PACKAGE_DIRS = new Set([
  "dist-packages",
  "gems",
  "node_modules",
  "site-packages",
]);
const isSkippedDir = (path, name) =>
  LANGUAGE_PACKAGE_DIRS.has(name) || NOT_SYSTEM_DIRS.has(path);

const isSystemFile = (path) => {
  if (!SYSTEM_DIRS.some((dir) => path.startsWith(`${dir}/`))) {
    return false;
  }
  let end = path.indexOf("/");
  while (end !== -1) {
    const dir = path.slice(0, end);
    if (isSkippedDir(dir, dir.slice(dir.lastIndexOf("/") + 1))) {
      return false;
    }
    end = path.indexOf("/", end + 1);
  }
  return true;
};

const MAX_SYSTEM_DIR_DEPTH = 64;

/**
 * List the regular files in the system directories of a root filesystem that
 * are not known already. Links are not followed.
 *
 * @param {string} rootDir Root filesystem
 * @param {{layerFiles?: Map<string, LayerFile>,
 *   pathsByFoldedName?: Map<string, string>}} facts Files of the image that are
 *   not in the root filesystem, and the paths that the image has for those on a
 *   disk that ignores case, where a directory can have the name of another one
 * @param {(path: string) => boolean} isKnown Whether a path, such as
 *   `/etc/issue`, is listed already
 * @param {number} limit Largest number of files to return
 * @returns {{files: string[], complete: boolean}} In-image paths, and whether
 *   these are all
 */
export function listUnpackagedSystemFiles(rootDir, facts, isKnown, limit) {
  const { layerFiles, pathsByFoldedName } = facts;
  const files = new Set();
  const isWanted = (path) =>
    !files.has(`/${path}`) && !isKnown(`/${path}`) && !isSecretImageFile(path);
  for (const systemDir of SYSTEM_DIRS) {
    const pending = [systemDir];
    while (pending.length) {
      const dir = pending.pop();
      if (!isPlainDirectory(rootDir, dir)) {
        continue;
      }
      const subdirs = [];
      for (const entry of readDirectory(rootDir, dir)) {
        const path = `${dir}/${entry.name}`;
        if (entry.isDirectory()) {
          if (
            !isSkippedDir(path, entry.name) &&
            path.split("/").length <= MAX_SYSTEM_DIR_DEPTH
          ) {
            subdirs.push(path);
          }
        } else if (entry.isFile()) {
          const imagePath = pathsByFoldedName?.get(foldFileName(path)) ?? path;
          if (!isWanted(imagePath)) {
            continue;
          }
          if (files.size >= limit) {
            return { files: [...files], complete: false };
          }
          files.add(`/${imagePath}`);
        }
      }
      pending.push(...subdirs.reverse());
    }
  }
  for (const path of [...(layerFiles?.keys() ?? [])].sort()) {
    const relativePath = path.slice(1);
    if (isSystemFile(relativePath) && isWanted(relativePath)) {
      if (files.size >= limit) {
        return { files: [...files], complete: false };
      }
      files.add(path);
    }
  }
  return { files: [...files], complete: true };
}

// A root such as /lib is often a link to /usr/lib, which is listed by itself.
const isPlainDirectory = (rootDir, dir) => {
  let path = rootDir;
  try {
    return dir.split("/").every((part) => {
      path = join(path, part);
      return lstatSync(path).isDirectory();
    });
  } catch (_err) {
    return false;
  }
};

const MAX_KEY_FILE_BYTES = 1024 * 1024;

/**
 * Whether a file holds a private key in the text form of OpenSSL, OpenSSH or
 * GnuPG.
 *
 * @param {string} rootDir Root filesystem
 * @param {string} path In-image path of a regular file
 * @returns {boolean} true when there is a private key
 */
export function holdsPrivateKey(rootDir, path) {
  const text = readRegularTextFile(
    rootfsReadPath(rootDir, path),
    MAX_KEY_FILE_BYTES,
    rootDir,
  );
  let start = text?.indexOf("-----BEGIN ") ?? -1;
  while (start !== -1) {
    const line = text.slice(start + 11, start + 75);
    if (line.includes("PRIVATE KEY")) {
      return true;
    }
    start = text.indexOf("-----BEGIN ", start + 11);
  }
  return false;
}
