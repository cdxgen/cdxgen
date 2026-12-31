/**
 * The TLS key-exchange groups a protocol asset states in
 * `protocolProperties.cipherSuites[].tlsGroups` (CycloneDX 1.7 and later).
 * A BOM another tool wrote may name its key exchange only there, with no
 * algorithm component for the group, so the migration rules and views read
 * the list through this module. cdxgen's own BOMs do not state it.
 *
 * The list is untrusted input: anything that is not a string is skipped, a
 * string may hold several groups, and a group no table recognises is kept as
 * "unassessed" rather than guessed to be classical or post-quantum.
 */
export declare const STATED_GROUPS_PROPERTY = "cdx:crypto:tls:statedGroups";
export declare const STATED_HYBRID_PQ_PROPERTY = "cdx:crypto:tls:statedHybridPq";
export declare const UNASSESSED_GROUPS_PROPERTY = "cdx:crypto:tls:unassessedGroups";
export declare const VULNERABLE_GROUPS_PROPERTY = "cdx:crypto:pqc:vulnerableGroups";
/**
 * The distinct groups a protocol asset states over all its cipher suites, in
 * document order, normalised to their IANA names where a table knows them.
 *
 * @param {Object} component A component
 * @returns {string[]} Group names; empty when the asset states none
 */
export declare function statedTlsGroups(component: Object): string[];
/**
 * Whether a normalised group name is post-quantum, classical or neither as
 * far as the tables say.
 *
 * @param {string} group A name statedTlsGroups returned
 * @returns {"post-quantum"|"classical"|"unassessed"} The kind
 */
export declare function classifyTlsGroup(group: string): "post-quantum" | "classical" | "unassessed";
/**
 * The stated groups a table recognises as classical.
 *
 * @param {Object} component A component
 * @returns {string[]} Group names
 */
export declare function classicalStatedGroups(component: Object): string[];
/**
 * The form in which a group name and an algorithm component are compared:
 * the normalised name in lower case without separators, with the TLS 1.3
 * code point variants of the brainpool curves read as their curve.
 *
 * @param {string} name Group, curve, parameter set or component name
 * @returns {string} The key, empty for no name
 */
export declare function tlsGroupKey(name: string): string;
/**
 * The keys of the groups an algorithm component can stand for: from its
 * name, its curve without the namespace, and its parameter set.
 *
 * @param {Object} component A component
 * @returns {string[]} The keys; empty for anything but an algorithm
 */
export declare function algorithmGroupKeys(component: Object): string[];
/**
 * Write what each protocol asset states in its tlsGroups. Every property is
 * removed first and computed again, on every component, so a BOM cannot
 * hand-write its own result. Runs after the migration classes and the
 * hybrid-constituent marks are on the algorithm components: a classical group
 * an algorithm component already reports is left out of vulnerableGroups, so
 * one use is not reported twice.
 *
 * @param {Object[]} components Every component of a BOM, nested ones included
 * @returns {void}
 */
export declare function applyStatedGroupProperties(components: Object[]): void;
//# sourceMappingURL=statedTlsGroups.d.ts.map