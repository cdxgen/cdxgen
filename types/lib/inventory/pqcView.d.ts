/**
 * The post-quantum migration view over a CBOM (#4969): the NSA advisory's
 * six actions as groups over the same facts the rules read, a group for the
 * certificates the algorithm tables cannot assess, a diff of two
 * CBOMs by asset identity, and the flat CSV inventory shape a federal
 * inventory memo asks for. Pure functions over a parsed BOM; the REPL and
 * the audit reporters render them.
 */
/**
 * A copy of a BOM classified the way postProcess classifies a generated
 * one: the migration class, hybrid-constituent marks, replacement and CNSA
 * status of every asset, computed again rather than trusted. A BOM another
 * tool wrote carries none of these, so the migration view and the diff
 * read this copy; the BOM passed in is not changed.
 *
 * @param {Object} bomJson Parsed BOM
 * @returns {Object} The classified copy
 */
export declare function classifyBomForPqcView(bomJson: Object): Object;
/**
 * The six actions of the NSA advisory of 2 December 2026, in its order.
 * `id` is the name `cdxi .pqc <action>` takes.
 */
export declare const PQC_MIGRATION_ACTIONS: readonly {
    id: string;
    title: string;
    detail: string;
}[];
/**
 * The advisory action each cbom-pqc rule's finding belongs to, so a report
 * can group findings the way the `.pqc` view groups assets: the TLS rules
 * under the TLS action, the certificate and signing rules under the CA and
 * re-issue actions, the SSH and CNSA rules under updating software and
 * triage, and the Go toolchain rules (checksum-database signatures and
 * tlsauth=pq) and the rules on short curves, deprecated hashes and disallowed
 * algorithms under updating software.
 */
export declare const PQC_RULE_ACTIONS: Readonly<{
    "PQC-001": "tls";
    "PQC-002": "tls";
    "PQC-003": "tls";
    "PQC-004": "tls";
    "PQC-005": "tls";
    "PQC-006": "ca";
    "PQC-007": "resign";
    "PQC-008": "resign";
    "PQC-009": "update";
    "PQC-010": "triage";
    "PQC-011": "update";
    "PQC-012": "update";
    "PQC-013": "update";
    "PQC-014": "update";
    "PQC-015": "update";
}>;
/**
 * Groups a CBOM's migration items under the advisory actions.
 *
 * @param {Object} bomJson Parsed BOM
 * @returns {Array<{id: string, title: string, detail: string, items: Object[]}>}
 */
export declare function pqcMigrationGroups(bomJson: Object): Array<{
    id: string;
    title: string;
    detail: string;
    items: Object[];
}>;
/**
 * Diffs two CBOMs by asset identity, so two producers' documents compare
 * meaningfully whatever their bom-refs. An algorithm is matched by OID,
 * parameter set, curve and mode; a protocol also by its version and the
 * places it was read from (or the bom-ref of a configuration protocol); a
 * key also by its type, algorithm, size and locations; a certificate by its
 * fingerprint or serial number. A matched asset whose migration facts
 * differ is listed under `changed` with each fact that moved.
 *
 * @param {Object} oldBom Earlier BOM
 * @param {Object} newBom Later BOM
 * @returns {{added: Object[], removed: Object[], changed: Array<{ref: string, name: string, changes: Array<{fact: string, before: (string|undefined), after: (string|undefined)}>}>}}
 */
export declare function diffCboms(oldBom: Object, newBom: Object): {
    added: Object[];
    removed: Object[];
    changed: Array<{
        ref: string;
        name: string;
        changes: Array<{
            fact: string;
            before: (string | undefined);
            after: (string | undefined);
        }>;
    }>;
};
/**
 * One CSV row per algorithm use (occurrence), the flat inventory shape:
 * the component that holds the asset and its version (the asset itself
 * when no component owns it), the algorithm, OID, the function of that use
 * (the call site's own operation when the occurrence records one), key
 * size, location and exposure.
 *
 * @param {Object} bomJson Parsed BOM
 * @returns {string} CSV text with header
 */
export declare function cbomCsv(bomJson: Object): string;
//# sourceMappingURL=pqcView.d.ts.map