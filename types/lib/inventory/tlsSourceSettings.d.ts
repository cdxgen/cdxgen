/**
 * TLS settings written in JavaScript and TypeScript code (#4962): the options
 * the Node.js tls, https and http2 APIs, https.Agent and the undici dispatchers
 * take, and the tls.DEFAULT_* assignments.
 *
 * Only a value the source fixes is reported. A name is followed through its
 * declaration, spreads, Object.assign, object literals, class fields, a
 * function that returns one object and a module of the scanned tree, and the
 * writes to an options object are applied in the order they run in. Options a
 * function receives as a parameter are read from the calls of the function in
 * the file. Anything the walk cannot decide is left out.
 */
export declare const groupList: (value: any) => any;
/**
 * The versions of a range that SSL_OP_NO_* options leave switched on. A server
 * accepts every one of them, a hole included, while a client offers the lowest
 * unbroken run, which is what OpenSSL sends in its ClientHello.
 *
 * @param {string} lowest Lowest version of the range
 * @param {string} highest Highest version of the range
 * @param {string[]} disabled Versions the options switch off
 * @param {boolean} isClient Whether the options configure a client
 * @returns {string[]} Versions, weakest first
 */
export declare function remainingTlsVersions(lowest: string, highest: string, disabled: string[], isClient: boolean): string[];
/**
 * Reads the TLS settings a parsed JavaScript or TypeScript file states.
 *
 * @param {Object} ast Babel AST of the file
 * @param {string} source The file's text
 * @param {Object} context contextDir (the file's directory), rootDir (the
 *   scanned tree the module reads stay inside), parserOptions, and, for the
 *   callers of exported functions, filePath and projectImports
 * @returns {Object[]} One setting per call or assignment, in source order:
 *   source, line, column, groups, and when stated minVersion, maxVersion,
 *   secureProtocol, versions, disabledVersions, honorCipherOrder, ciphers
 *   (the selecting entries of the string), sigalgs, runtimeConfigurable,
 *   unknownReason and variant
 */
export declare function analyzeTlsSourceSettings(ast: Object, source: string, context: Object): Object[];
//# sourceMappingURL=tlsSourceSettings.d.ts.map