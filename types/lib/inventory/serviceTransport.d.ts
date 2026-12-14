/**
 * Service transport facts (#5003): every service states how its traffic is
 * protected (`cdx:service:transport` = `tls`, `mtls`, `opportunistic`,
 * `cleartext` or `unknown`, from its endpoint scheme or a producer's own
 * fact) and, when the BOM inventories exactly one TLS stack, links to it
 * (`cdx:service:tlsStackRef`) with the stack's default key-exchange class
 * copied beside it. Harvest-now-decrypt-later risk is a property of the
 * channel, so a classical-default stack behind an https service is the
 * finding a migration plan acts on, whatever the application code calls.
 *
 * Runs once per BOM from postProcess, after the TLS defaults have been
 * applied to the stack components. A producer's stated transport always
 * wins over the scheme derivation.
 */
/**
 * Adds the transport fact and TLS-stack link to every service.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with service transport facts added
 */
export declare function applyServiceTransportFacts(bomJson: Object): Object;
//# sourceMappingURL=serviceTransport.d.ts.map