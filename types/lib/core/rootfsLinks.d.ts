/**
 * The most symbolic links one lookup follows, as the Linux kernel allows.
 */
export declare const MAX_ROOTFS_LINK_HOPS = 40;
/**
 * Resolve a path of an unpacked root file system the way the image would see
 * it. An absolute link target starts at the root of the root file system, a
 * relative one at the directory that holds the link, and `..` stops at the
 * root, as in a chroot. The host file system outside the root is never read.
 *
 * @param {string} rootDir Directory holding the root file system
 * @param {string} relativePath Path below the root, with or without a leading separator
 * @param {number} [maxHops] Links followed before the lookup gives up
 * @returns {string|undefined} Host path of the target, below rootDir as it was
 *   given. undefined when the path does not exist, or the links loop or
 *   exceed maxHops.
 */
export declare function resolveInRootfs(rootDir: string, relativePath: string, maxHops?: number): string | undefined;
/**
 * The host path to read for a path of an unpacked root file system, for
 * callers that pass the result to a function that reads a file. A path that
 * cannot be resolved inside the root gives a path that does not exist.
 *
 * @param {string} rootDir Directory holding the root file system
 * @param {string} relativePath Path below the root, with or without a leading separator
 * @returns {string} Host path of the target below rootDir
 */
export declare function rootfsReadPath(rootDir: string, relativePath: string): string;
/**
 * The host path of an entry of an unpacked root file system itself, with the
 * links in its directory resolved and a link at the end kept. Use it to ask
 * whether the entry is a link, as lstat does.
 *
 * @param {string} rootDir Directory holding the root file system
 * @param {string} relativePath Path below the root, with or without a leading separator
 * @returns {string} Host path of the entry below rootDir
 */
export declare function rootfsEntryPath(rootDir: string, relativePath: string): string;
/**
 * Check whether an unpacked root file system has an entry at a path, whatever
 * it is. A link counts even when its target is missing.
 *
 * @param {string} rootDir Directory holding the root file system
 * @param {string} relativePath Path below the root, with or without a leading separator
 * @returns {boolean} false as well when the entry cannot be read
 */
export declare function hasRootfsEntry(rootDir: string, relativePath: string): boolean;
/**
 * Name the files of an unpacked root file system by the directory they are in.
 * One directory can have several names, such as /bin and /usr/bin where /usr is
 * merged, and two lists of files can use different ones. The links in the
 * directory of a path are resolved, and a link at its end is kept. Each
 * directory is resolved once, however many of its files are named.
 *
 * @param {string} rootDir Directory holding the root file system
 * @returns {(filePath: string) => string|undefined} Takes a path below the root
 *   and returns it below the real directory, with forward slashes and without a
 *   leading one. undefined when the directory does not exist inside the root, or
 *   its links loop
 */
export declare function createRootfsPathResolver(rootDir: string): (filePath: string) => string | undefined;
/**
 * Look up many files of an unpacked root file system. The links in a directory
 * are resolved once, so each further file in it costs one lstat.
 *
 * @param {string} rootDir Directory holding the root file system, which must not
 *   change while the function is in use
 * @returns {(relativePath: string) => {path: (string|undefined), entryPath: (string|undefined), isLink: boolean}}
 *   Takes a path below the root. `path` is what resolveInRootfs() gives for it,
 *   and `entryPath` the entry itself, as rootfsEntryPath() names it
 */
export declare function createRootfsFileLookup(rootDir: string): (relativePath: string) => {
    path: (string | undefined);
    entryPath: (string | undefined);
    isLink: boolean;
};
/**
 * Check that a path below an unpacked root file system leads to the same
 * place for the image and for this host, so that a read by the host path
 * reads what the image would.
 *
 * @param {string} rootDir Directory holding the root file system
 * @param {string} hostPath Path below rootDir, as joined to it
 * @returns {boolean} false for a path that goes through a link the image
 *   resolves elsewhere, and for one that does not exist
 */
export declare function isSameInRootfs(rootDir: string, hostPath: string): boolean;
//# sourceMappingURL=rootfsLinks.d.ts.map