/**
 * Links the firmware of a host to the BOMs of firmware images.
 *
 * An HBOM states which firmware a host runs by its ESRT class GUID and
 * version. The BOM of an update capsule states the same pair for the image.
 * When the GUIDs are equal, the firmware component of the HBOM gets a BOM-Link
 * to the image, with a comment that says how the two versions compare.
 *
 * The BOMs are files that anybody can have written. Whatever goes from them
 * into the HBOM is checked or bounded here.
 */
/** Largest firmware image BOM that is read, in bytes. */
export declare const MAX_IMAGE_BOM_BYTES: number;
/** Largest number of firmware image BOMs that are read for one HBOM. */
export declare const MAX_IMAGE_BOMS = 200;
/**
 * How every comment of a link starts. Rules HBS-007 and HBS-008 in
 * data/rules/hbom-security.yaml find the links by it.
 */
export declare const FIRMWARE_LINK_COMMENT = "Firmware image ";
/**
 * Build the BOM-Link of one component of a BOM.
 *
 * @param {Object} bom CycloneDX BOM that holds the component
 * @param {string} bomRef `bom-ref` of the component
 * @returns {string|undefined} `urn:cdx:<serial>/<version>#<bom-ref>`, or
 *   undefined when the BOM or the reference cannot be named that way
 */
export declare function bomLinkOf(bom: Object, bomRef: string): string | undefined;
/**
 * Compare two firmware versions.
 *
 * @param {string|undefined} hostVersion Decimal version of the host
 * @param {string|undefined} imageVersion Decimal version of the image
 * @returns {"same"|"host-older"|"host-newer"|"unknown"} The result, which is
 *   `unknown` when one of the two is missing or not a decimal number
 */
export declare function compareFirmwareVersions(hostVersion: string | undefined, imageVersion: string | undefined): "same" | "host-older" | "host-newer" | "unknown";
/**
 * What a firmware image BOM says about its images, as far as a link needs it.
 *
 * @param {Object} bomJson BOM written by `cdxgen -t firmware`, at any version
 * @returns {{images: Object[], problems: string[]}} The images that can be
 *   linked, each with `name`, `url`, `versions` (a Map from a lower-case GUID
 *   to its decimal versions), `networkModules`, `moreNetworkModules` and
 *   `networkStack`, and the reasons why an image cannot be linked
 */
export declare function describeFirmwareImages(bomJson: Object): {
    images: Object[];
    problems: string[];
};
/**
 * Link the firmware components of an HBOM to the firmware images with the same
 * ESRT GUID. Neither the HBOM nor the image BOMs are changed.
 *
 * An empty `hosts` means that the HBOM states no ESRT GUID, so nothing is
 * known. A host without links has a GUID that none of the images has.
 *
 * @param {Object} hbom HBOM in the shape of CycloneDX 1.x
 * @param {Object[]} imageBoms Firmware image BOMs, at any version
 * @returns {{bomJson: Object, hosts: Object[], problems: string[]}} The HBOM
 *   with its links; for each firmware component its `name`, `guid`, `version`
 *   and `links`, each with `url`, `imageName`, `hostVersion`, `imageVersion`,
 *   `comparison`, `networkModules` and `comment`; and what is wrong with the
 *   image BOMs
 */
export declare function linkFirmwareImages(hbom: Object, imageBoms: Object[]): {
    bomJson: Object;
    hosts: Object[];
    problems: string[];
};
/**
 * Like {@link linkFirmwareImages}, for image BOMs in files. The files are read
 * one after the other, so that only one of them is in memory at a time.
 *
 * @param {Object} hbom HBOM in the shape of CycloneDX 1.x
 * @param {string[]} files Paths of firmware image BOMs in JSON
 * @returns {{bomJson: Object, hosts: Object[], problems: string[]}} As for
 *   {@link linkFirmwareImages}
 */
export declare function linkFirmwareImageFiles(hbom: Object, files: string[]): {
    bomJson: Object;
    hosts: Object[];
    problems: string[];
};
/**
 * Say in sentences why firmware of a host has no link to an image.
 *
 * @param {{hosts: Object[]}} result Answer of {@link linkFirmwareImages}
 * @returns {string[]} One line for each firmware without a link
 */
export declare function missingFirmwareLinks({ hosts }: {
    hosts: Object[];
}): string[];
//# sourceMappingURL=firmwareHostLink.d.ts.map