/**
 * A lookup of the installed composer packages that hold a class file. Composer
 * tries the longest PSR-4 (then PSR-0) prefix of the class first and falls
 * back to shorter ones while the file does not exist.
 *
 * @param {string} projectDir directory of the composer project
 * @returns {(typeName: string) => string[]} lower-case `vendor/name` of the
 *   packages holding the class of a type; empty when there is no vendor
 *   metadata or no package holds the file
 */
export declare function createComposerClassResolver(projectDir: string): (typeName: string) => string[];
//# sourceMappingURL=composerAutoload.d.ts.map