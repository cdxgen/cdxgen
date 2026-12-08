/**
 * Crypto-agility facts per algorithm use (cdxgen/cdxgen#4968): how the
 * algorithm is chosen, how many call sites reach it, and whether the
 * runtime's provider can be swapped without code changes.
 *
 * How the algorithm is chosen comes from the name provenance the JavaScript
 * analyser already records on each occurrence (`nameSource=` in the
 * occurrence's additionalContext, issue 4930): a `literal` or a
 * `runtime-rejected` literal is a hard-coded literal, a `constant` the
 * resolver followed is a constant, and a `default` whose detail names an
 * environment chain (such as `process.env.KEM_ALGORITHM`) is a value read
 * from configuration, with the key recorded. A composed value the analyser
 * marks `conditional` is its own kind, and a use the analyser could not
 * settle gains no property at all, so unknown stays unknown instead of
 * being labelled. The atom, golem, kosi, rusi and dosai flows carry no
 * name-provenance fact yet (atom#431 proposes it for Java and Python), so
 * their uses count as unassessed in the summary rather than as a kind.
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