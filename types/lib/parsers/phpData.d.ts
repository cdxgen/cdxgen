/**
 * Read what PHP's serialize() wrote: arrays, strings, numbers, booleans and
 * null. Objects are refused.
 *
 * @param {Buffer} data Serialized value
 * @returns {*} The value, with an array as an object without a prototype, or
 *   undefined when the data cannot be read
 */
export declare function parseSerializedPhp(data: Buffer): any;
/**
 * Read a PHP file that returns an array literal, as Composer writes its
 * `installed.php`. A value that is an expression, such as `__DIR__ . '/..'`, is
 * read as null.
 *
 * @param {string} text Content of the file
 * @returns {Object|undefined} The array as an object without a prototype, or
 *   undefined when the file holds anything else
 */
export declare function parsePhpArrayFile(text: string): Object | undefined;
//# sourceMappingURL=phpData.d.ts.map