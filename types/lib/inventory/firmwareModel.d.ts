/**
 * The names and references that every part of a firmware BOM shares. They are
 * described in docs/FIRMWARE.md.
 */
export declare const FIRMWARE_PROPERTY_PREFIX = "cdx:firmware:";
/**
 * Turn a value that came out of an image into text that is safe to store.
 * Control characters, bidirectional overrides and zero-width characters are
 * replaced with a space, and the length is bounded.
 *
 * @param {*} value Value from a report or an image
 * @param {number} [maxLength] Longest text to keep
 * @returns {string} Printable text, possibly empty
 */
export declare function firmwareText(value: any, maxLength?: number): string;
/**
 * The bom-ref of a firmware image.
 *
 * @param {string} sha256 SHA-256 of the image in hexadecimal
 * @returns {string} bom-ref
 */
export declare function firmwareImageRef(sha256: string): string;
/**
 * The bom-ref of a part of a firmware image.
 *
 * @param {string} sha256 SHA-256 of the image in hexadecimal
 * @param {string} path Place of the part in the image, such as `0.1.18`
 * @returns {string} bom-ref
 */
export declare function firmwarePartRef(sha256: string, path: string): string;
/**
 * Build one firmware property.
 *
 * @param {string} name Name without the `cdx:firmware:` prefix
 * @param {*} value Value, which is stored as text
 * @returns {{name: string, value: string}} CycloneDX property
 */
export declare function firmwareProperty(name: string, value: any): {
    name: string;
    value: string;
};
/**
 * Add a firmware property to a component. Nothing is added when the value is
 * missing or empty, or when the component already has the same name and value.
 *
 * @param {Object} component CycloneDX component, changed in place
 * @param {string} name Name without the `cdx:firmware:` prefix
 * @param {*} value Value, which is stored as text
 * @returns {void}
 */
export declare function addFirmwareProperty(component: Object, name: string, value: any): void;
/**
 * Read the first value of a firmware property.
 *
 * @param {Object} component CycloneDX component
 * @param {string} name Name without the `cdx:firmware:` prefix
 * @returns {string|undefined} The value, or undefined when it is not set
 */
export declare function firmwarePropertyValue(component: Object, name: string): string | undefined;
//# sourceMappingURL=firmwareModel.d.ts.map