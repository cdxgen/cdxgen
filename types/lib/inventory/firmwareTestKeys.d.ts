/**
 * Recognition of Secure Boot certificates that must not be in a product: test
 * keys that were handed out as examples, and keys whose private half is
 * public. The names and fingerprints are in data/firmware-test-keys.json,
 * each with its source.
 */
/**
 * Property that an audit adds to its own copy of a certificate component, so
 * that a rule can read the result. It is never written to a BOM.
 */
export declare const TEST_KEY_PROPERTY = "internal:firmwareTestKey";
/**
 * Say why a certificate is a known test key.
 *
 * @param {Object} component Certificate component
 * @returns {string|undefined} The reason, or undefined for any other certificate
 */
export declare function firmwareTestKeyReason(component: Object): string | undefined;
/**
 * Give an audit the reason why a Secure Boot certificate is a test key.
 *
 * @param {Object} component Any component
 * @returns {Object} A copy with the reason, or the same component when it is
 *   not a certificate of a Secure Boot variable or not a known test key
 */
export declare function withFirmwareTestKey(component: Object): Object;
//# sourceMappingURL=firmwareTestKeys.d.ts.map