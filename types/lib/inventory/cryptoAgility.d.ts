/**
 * Crypto-agility facts per algorithm use (cdxgen/cdxgen#4968): how the
 * algorithm is chosen, how many call sites reach it, and whether the
 * runtime's provider can be swapped without code changes.
 *
 * How the algorithm is chosen comes from the name provenance on each
 * occurrence (`nameSource=` and `nameSourceDetail=` in the occurrence's
 * additionalContext). The JavaScript analyser writes it itself (issue
 * 4930); the golem, rusi and kosi evidence writes it from the
 * `algorithmArgumentKind` and `algorithmArgumentKey` fields of a report
 * record, through recordAlgorithmArgument. A `literal` or a
 * `runtime-rejected` literal is a hard-coded literal, a `constant` the
 * resolver followed is a constant, a `configuration` read, or a `default`
 * whose detail names an environment chain (such as
 * `process.env.KEM_ALGORITHM`), is a value read from configuration, with
 * the key recorded, and a `parameter` is a name the caller passes in. A
 * composed value the analyser marks `conditional`, or a `computed-member`
 * picked from a constant list at run time, is conditional. A use no
 * producer could settle gains no property at all, so unknown stays unknown
 * instead of being labelled. A helper that does not write the fields, and
 * the atom and dosai flows (atom#431 proposes it for Java and Python),
 * leave their uses unassessed in the summary.
 *
 * applyCryptoAgilityProperties runs from postProcess and may run again over
 * an enriched BOM. On each algorithm component whose analyser-recorded
 * occurrences carry name provenance it writes cdx:crypto:agility:*
 * properties, counting only those occurrences as call sites, and on the
 * metadata component a summary of the uses: the call sites by kind, the
 * unassessed uses (occurrences without name provenance) and their total.
 */
export declare const AGILITY_KINDS: readonly string[];
/**
 * Record on an algorithm occurrence how the report record of that use says
 * the algorithm was chosen. A record without a known
 * `algorithmArgumentKind` states nothing. Records that share one occurrence
 * and disagree leave it without a kind, or without a key.
 *
 * @param {Object} component Component that holds the occurrence
 * @param {Object|undefined} occurrence The occurrence of the use
 * @param {Object} record golem, rusi or kosi record of that use
 * @returns {void}
 */
export declare function recordAlgorithmArgument(component: Object, occurrence: Object | undefined, record: Object): void;
/**
 * Write the agility facts on every algorithm component whose occurrences
 * carry name provenance, and the summary on the metadata component. The
 * facts are recomputed from the evidence on every run, replacing what an
 * earlier run wrote, so running the pass again after evinse has added
 * components or occurrences gives the same result as one run over the final
 * BOM.
 *
 * The summary counts uses, one per occurrence of an algorithm component:
 * `callSites` the uses whose occurrence carries name provenance, one
 * `<kind>Count` per agility kind over those call sites, `unassessedUses`
 * the uses whose occurrence carries none, and `usesTotal` all uses, the
 * call sites plus the unassessed uses. An algorithm component without
 * occurrences (a certificate's signature algorithm) has no use.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with the agility properties added
 */
export declare function applyCryptoAgilityProperties(bomJson: Object): Object;
//# sourceMappingURL=cryptoAgility.d.ts.map