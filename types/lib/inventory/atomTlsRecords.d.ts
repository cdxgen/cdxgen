/**
 * The TLS settings of atom's records, one per object and method, in the shape
 * the JavaScript analyzer gives buildTlsGroupComponents. Where the callers of a
 * helper pass different values (`via`), there is one setting per value.
 *
 * @param {Object} data Content of a crypto records file
 * @returns {Object[]} Settings with the purls of their records, ordered by file
 *   and line
 */
export declare function tlsSettingsFromRecords(data: Object): Object[];
/**
 * The protocol components, and the algorithms of their suites and groups, for
 * the records atom wrote beside a reachables slices file, with the components
 * each library provides. An atom that writes no records leaves no file and adds
 * nothing.
 *
 * @param {string} slicesFile Path of the reachables slices file
 * @param {string} src Scanned directory
 * @returns {{components: Object[], providesByPurl: Object<string, Set<string>>}}
 */
export declare function collectAtomTlsCrypto(slicesFile: string, src: string): {
    components: Object[];
    providesByPurl: Record<string, Set<string>>;
};
//# sourceMappingURL=atomTlsRecords.d.ts.map