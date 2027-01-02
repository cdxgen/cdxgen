/**
 * JSONata-powered rule engine for audits
 * Loads YAML rules and evaluates them against CycloneDX BOMs
 */
import "../../core/directoryOrder.js";
import { parseCertificateEndMillis } from "../../core/certificateTime.js";
export { parseCertificateEndMillis };
/**
 * What the trust stores of the scanned system say about a certificate.
 * Distrust in one place wins over trust in any other, as it does on the
 * system: a blocklist, a file that marks the certificate as distrusted, or an
 * OpenSSL reject list that leaves no purpose of a CA store. A certificate that
 * a store only lists is `deselected`.
 *
 * @param {object} component Certificate component
 * @returns {string} `distrusted`, `trusted`, `deselected`, or `none` for a
 *   certificate that is in no trust store
 */
export declare function certificateTrust(component: object): string;
/**
 * Whether a certificate component is an OpenSSH certificate and not an X.509
 * one. A `cdx:crypto:ssh:*` property or the stated format settles it. A
 * `cdx:crypto:sourceType` of `ssh` counts only when neither a format nor a
 * subject or issuer is stated, because an X.509 file found in an ssh
 * directory has that sourceType too. Everything else, including a component
 * of another tool that states no format, is taken as X.509.
 *
 * @param {object} component Certificate component
 * @returns {boolean} true for an OpenSSH certificate
 */
export declare function isOpenSshCertificate(component: object): boolean;
/**
 * The words that name a certificate at the start of a finding. An X.509
 * certificate is named by its subject, else by its subjectAlternativeName,
 * else by the component name. An OpenSSH certificate is named by its kind,
 * its key ID (its type when it has none), its principals and the file it was
 * found in. Every value except the X.509 subject goes through the limits of
 * boundUntrustedName, whichever tool wrote the BOM.
 *
 * @param {object} component Certificate component
 * @returns {string} text such as `Certificate for Subject 'CN=example.org'`
 */
export declare function certificateLabel(component: object): string;
/**
 * Turn the approved agent marketplace sources into a clean list: an array or
 * a comma-separated string, trimmed, lowercased and without empty entries.
 * When the caller passes nothing, CDXGEN_ALLOWED_AGENT_MARKETPLACES is read,
 * so library, server and cdx-audit callers get the same allowlist as the
 * command line.
 *
 * @param {string[]|string|undefined} value Allowlist as the caller gave it
 * @returns {string[]} Normalised allowlist, empty when none is in force
 */
export declare function normalizeAllowedAgentMarketplaces(value: string[] | string | undefined): string[];
/**
 * Convert a property value to a number, or give no value when it is not
 * numeric. JSONata `$number` throws on an empty string, which an absent
 * property read through `$nullSafeProp` produces, and one such component
 * would stop its rule from firing on every other component.
 *
 * @param {*} value Property value
 * @returns {number | undefined} The number, or undefined when the value
 *   is empty or not numeric
 */
export declare function parseSafeNumber(value: any): number | undefined;
/**
 * Epoch milliseconds of an ISO 8601 date or date-time, or undefined when the
 * value is not one. A date and time without a zone is read as UTC.
 *
 * @param {unknown} value timestamp
 * @returns {number | undefined} epoch milliseconds
 */
export declare function parseTimeMillis(value: unknown): number | undefined;
/**
 * Load and validate rules from a directory of YAML files
 *
 * @param {string} rulesDir - Path to directory containing .yaml rule files
 * @param {Object} [options]
 * @param {boolean} [options.builtin] The directory is the one cdxgen ships, so
 *   its absence is an error
 * @returns {Promise<Array>} Array of parsed rule objects
 */
export declare function loadRules(rulesDir: string, { builtin }?: {
    builtin?: boolean;
}): Promise<any[]>;
/**
 * Evaluate a single rule against the BOM using JSONata
 * @param {Object} rule - Parsed rule object
 * @param {Object} bomJson - Full CycloneDX BOM object
 * @param {Object} [baseOptions] - Helpers for the rules, such as `getBomWithOras`
 * @returns {Promise<Array>} Array of matched findings
 */
export declare function evaluateRule(rule: Object, bomJson: Object, baseOptions?: Object): Promise<any[]>;
/**
 * Order findings by severity, then by rule id.
 *
 * @param {Object[]} findings Findings to sort in place
 * @returns {Object[]} The sorted findings
 */
export declare function sortFindings(findings: Object[]): Object[];
/**
 * Evaluate all rules against a BOM
 */
export declare function evaluateRules(rules: any, bomJson: any, options?: {}): Promise<Object[]>;
//# sourceMappingURL=ruleEngine.d.ts.map