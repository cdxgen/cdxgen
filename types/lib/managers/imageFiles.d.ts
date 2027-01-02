import "../core/directoryOrder.js";
export type LayerFile = {
    md5: string;
    sha1: string;
    sha256: string;
    mode: number;
};
/**
 * Whether a file is an image, a font, a sound or a film by its name.
 *
 * @param {string} name File name
 * @returns {boolean} true for a media file
 */
export declare const isMediaFile: (name: string) => boolean;
/**
 * Whether a file can hold a secret, judged by its path. Such a file is never
 * hashed: a digest lets anyone test guesses of a short secret.
 *
 * @param {string} path Path below the root, with forward slashes
 * @param {boolean} [packaged] Whether a package ships the file. What a package
 *   ships below `/usr` or `/opt` is public, such as the test keys of Python
 * @returns {boolean} true when the file must stay out of the SBOM
 */
export declare const isSecretImageFile: (path: string, packaged?: boolean) => boolean;
/**
 * The files of an image that are not extracted, with their digests, as they
 * stand after each layer. Directories are maps, so that a whiteout of a
 * directory costs the same whatever the directory holds.
 */
export declare class LayerFiles {
    #private;
    /**
     * Forget what earlier layers have at a path, when the layer being read
     * removes it or puts something else there.
     *
     * @param {string[]} parts Path segments
     */
    remove(parts: string[]): void;
    /**
     * Forget what earlier layers have below a directory.
     *
     * @param {string[]} parts Path segments of the directory
     */
    empty(parts: string[]): void;
    /**
     * Note an entry of the layer being read that is not a whiteout.
     *
     * @param {string[]} parts Path segments of the entry
     * @param {boolean} isDirectory Whether the entry is a directory
     */
    replace(parts: string[], isDirectory: boolean): void;
    /**
     * Hash the content of an entry of the layer being read.
     *
     * @param {string[]} parts Path segments of the entry
     * @param {Object} entry ReadEntry object from node-tar
     */
    add(parts: string[], entry: Object): Promise<void>;
    /**
     * Note a hard link of the layer being read.
     *
     * @param {string[]} parts Path segments of the link
     * @param {string[]} target Path segments of the file it names
     */
    link(parts: string[], target: string[]): void;
    /**
     * Add the files of the layer being read, once the layer is extracted.
     *
     * @param {(parts: string[]) => Promise<LayerFile|undefined>} readExtracted
     *   Gives the digests of a file that was extracted
     */
    finishLayer(readExtracted: (parts: string[]) => Promise<LayerFile | undefined>): Promise<void>;
    /**
     * @returns {Map<string, LayerFile>} The files by in-image path, such as
     *   `/usr/share/zoneinfo/UTC`
     */
    toMap(): Map<string, LayerFile>;
}
/**
 * Compute the digests of a tar entry from its content.
 *
 * @param {Object} entry ReadEntry object from node-tar
 * @returns {Promise<{md5: string, sha1: string, sha256: string}|undefined>}
 *   undefined when the content is cut short
 */
export declare const digestEntry: (entry: Object) => Promise<{
    md5: string;
    sha1: string;
    sha256: string;
} | undefined>;
/**
 * The form in which a disk that ignores case compares two paths.
 *
 * @param {string} path Path
 * @returns {string} Key that is the same for paths that name one file there
 */
export declare const foldFileName: (path: string) => string;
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
export declare function createDpkgFileReader(rootDir: string): (name: string, arch?: string) => {
    databaseFiles: string[];
    listedPaths: string[];
};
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
export declare function listUnpackagedSystemFiles(rootDir: string, facts: {
    layerFiles?: Map<string, LayerFile>;
    pathsByFoldedName?: Map<string, string>;
}, isKnown: (path: string) => boolean, limit: number): {
    files: string[];
    complete: boolean;
};
/**
 * Whether a file holds a private key in the text form of OpenSSL, OpenSSH or
 * GnuPG.
 *
 * @param {string} rootDir Root filesystem
 * @param {string} path In-image path of a regular file
 * @returns {boolean} true when there is a private key
 */
export declare function holdsPrivateKey(rootDir: string, path: string): boolean;
//# sourceMappingURL=imageFiles.d.ts.map