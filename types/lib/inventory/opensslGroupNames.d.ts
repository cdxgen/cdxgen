/**
 * Which TLS group lists an OpenSSL release accepts from openssl.cnf. A list
 * with one name the release does not take is discarded as a whole and the
 * library default stands: ssl_do_config (ssl/ssl_mcnf.c) applies every other
 * command of the section regardless. The facts, from github.com/openssl/openssl:
 *
 * - 1.1.1 (ssl/t1_lib.c at OpenSSL_1_1_1w, nid_cb): NIST curve names and the
 *   object names of the curves, matched case-sensitively; no ffdhe groups.
 * - 3.0 to 3.4 (tls1_group_name2id in ssl/t1_lib.c, TLS_GROUP_ENTRY in
 *   providers/common/capabilities.c at openssl-3.0.17 and openssl-3.4.0):
 *   the provider's TLS and real names, matched with strcmp. The
 *   brainpoolP*r1tls13 names exist from 3.2.
 * - 3.3 (CHANGES.md at openssl-3.3.0): a name prefixed with `?` is skipped
 *   when unknown, and a repeated group no longer rejects the list.
 * - 3.5 (CHANGES.md and gid_cb in ssl/t1_lib.c at openssl-3.5.0): names are
 *   case-insensitive; the ML-KEM groups, `*`, `-`, `/` and DEFAULT exist.
 *
 * Names an external provider adds (oqsprovider) are not known here.
 */
export declare const OPENSSL_GROUP_RELEASES: number[][];
/**
 * What one OpenSSL release makes of a group list read from openssl.cnf.
 *
 * @param {string} list The list as written
 * @param {number[]} version Release as version segments
 * @returns {{accepted: boolean, hybridPq: boolean}|undefined} Whether the
 *   release takes the list and whether it then offers an ML-KEM group;
 *   undefined when the list holds a variable and so cannot be judged
 */
export declare function opensslGroupListOutcome(list: string, version: number[]): {
    accepted: boolean;
    hybridPq: boolean;
} | undefined;
//# sourceMappingURL=opensslGroupNames.d.ts.map