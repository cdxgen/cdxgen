/**
 * The packages a mix.lock file locks.
 *
 * @param {string} mixData Contents of a mix.lock file
 * @returns {Object[]} Components
 */
export declare function mixLockComponents(mixData: string): Object[];
/**
 * The dependencies between the packages of a mix.lock file. A dependency that
 * is not locked, such as an optional one the project does not use, is left out.
 *
 * @param {string} mixData Contents of a mix.lock file
 * @returns {Object[]} Dependency entries with `ref` and `dependsOn`
 */
export declare function mixLockDependencies(mixData: string): Object[];
//# sourceMappingURL=mixLock.d.ts.map