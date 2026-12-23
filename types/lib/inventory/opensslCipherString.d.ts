/**
 * The rules OpenSSL applies to a cipher string, for the suites the string
 * names (#4962). A keyword such as HIGH names no suite, so the answer is
 * never expanded from one; a keyword only decides what happens to the named
 * suites it covers. Which suites a keyword covers, and the security level a
 * suite stays selected at, come from data/tls-cipher-suites.json, which holds
 * the output of `openssl ciphers -V`. TLS 1.3 suites are configured apart
 * from the string and no rule applies to them.
 */
/** Suite name to [IANA code point, strength bits, highest @SECLEVEL]. */
export declare const TLS_CIPHER_SUITES: any;
/**
 * The name in TLS_CIPHER_SUITES of each standard suite name, such as
 * `TLS_RSA_WITH_AES_128_CBC_SHA`, the spelling Java configures.
 */
export declare const TLS_STANDARD_SUITE_NAMES: any;
/**
 * Applies a cipher string to the suites it names.
 *
 * @param {string} value Cipher string as configured
 * @returns {{named: string[], selected: string[]}} The suites the string
 *   names below TLS 1.3, and those of them that stay selected, in the order
 *   of preference the string gives them
 */
export declare function applyCipherString(value: string): {
    named: string[];
    selected: string[];
};
//# sourceMappingURL=opensslCipherString.d.ts.map