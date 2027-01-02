export type ImagePlatform = {
    /**
     * Operating system, such as `linux`
     */
    os: string;
    /**
     * CPU architecture, such as `amd64`
     */
    architecture: string;
    /**
     * Variant of the architecture, such as `v7`
     */
    variant?: string;
};
/**
 * The container engine's name for the CPU architecture of this host, which
 * is what `docker pull --platform` expects.
 *
 * @returns {string} Architecture, such as `amd64`
 */
export declare function hostImageArchitecture(): string;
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
export declare function toImagePlatform(os?: string, architecture?: string, variant?: string): ImagePlatform | undefined;
/**
 * Read a platform the user asked for, in the form `docker pull --platform`
 * takes: `os/architecture`, `os/architecture/variant`, or one of the two alone.
 * The operating system defaults to linux and the architecture to this host's.
 *
 * @param {string} value Text such as `linux/amd64`
 * @returns {ImagePlatform|undefined} The platform, or undefined when the text
 *   is not one
 */
export declare function parseImagePlatform(value: string): ImagePlatform | undefined;
/**
 * The text form of a platform, such as `linux/arm/v7`.
 *
 * @param {ImagePlatform} platform Platform
 * @returns {string} Text that `--platform` options accept
 */
export declare function formatImagePlatform({ os, architecture, variant }: ImagePlatform): string;
/**
 * The query parameter that selects a platform in an image export. The Docker
 * Engine API takes an OCI platform object in JSON there.
 *
 * @param {ImagePlatform} platform Platform
 * @returns {string} Encoded `platform=...` parameter
 */
export declare function imagePlatformQuery({ os, architecture, variant }: ImagePlatform): string;
/**
 * Whether an image for one platform is what a user who asked for another one
 * wants. A request without a variant accepts every variant.
 *
 * @param {ImagePlatform|undefined} platform Platform of the image
 * @param {ImagePlatform} requested Platform asked for
 * @returns {boolean} true when the image fits the request
 */
export declare function isRequestedPlatform(platform: ImagePlatform | undefined, requested: ImagePlatform): boolean;
/**
 * Order platforms by preference: linux, then the architecture of this host,
 * amd64 and arm64, then the rest by name. Of several variants the usual one
 * comes first, then the newest. An unknown platform comes last.
 *
 * @param {ImagePlatform|undefined} left Platform
 * @param {ImagePlatform|undefined} right Platform
 * @returns {number} Negative when `left` is preferred
 */
export declare function compareImagePlatforms(left: ImagePlatform | undefined, right: ImagePlatform | undefined): number;
/**
 * Choose one platform. The choice does not depend on the order of the list.
 *
 * @param {ImagePlatform[]} platforms Platforms to choose from
 * @param {ImagePlatform} [requested] Platform the user asked for
 * @returns {ImagePlatform|undefined} The preferred platform, or undefined when
 *   none fits
 */
export declare function pickImagePlatform(platforms: ImagePlatform[], requested?: ImagePlatform): ImagePlatform | undefined;
/**
 * The platforms to try with a command that cannot tell which ones it has.
 *
 * @returns {ImagePlatform[]} Platforms, the preferred ones first
 */
export declare function commonImagePlatforms(): ImagePlatform[];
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
export declare function listImagePlatforms(inspectData?: Object): {
    available: ImagePlatform[];
    known: ImagePlatform[];
} | undefined;
//# sourceMappingURL=imagePlatform.d.ts.map