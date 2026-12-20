/**
 * Reduce the query string of a URL to the parameters that name what the URL
 * points at, such as NuGet's `api-version`, a git `ref` or Go's `go-get`.
 * Credentials never pass: a parameter that is not on the list of safe names
 * is dropped, a value that is not plain text or that holds a token shape is
 * dropped, and a query with a signing or secret parameter (`sig`,
 * `X-Amz-Signature`, `token`, an SAS `sv`, ...) is removed whole. Parameters
 * that stay keep their order and spelling.
 *
 * @param {unknown} query Query string, without the leading `?`
 * @returns {string} The safe parameters joined with `&`, empty when none stay
 */
export declare function sanitizeUrlQuery(query: unknown): string;
/**
 * Remove the parts of every URL in a text that can carry a credential: the
 * userinfo before `@`, the query string and the fragment. Any scheme is
 * handled, such as `sparse+https://`, `ssh://` or `jdbc:postgresql://`.
 *
 * A network-path reference (RFC 3986 section 4.2) has no scheme, as in
 * `--registry=//user:password@host/npm/`. Two slashes are read as one when
 * they start the text or follow white space, `=`, a quote, `(`, `,` or `<`,
 * and the userinfo before `@` holds a `:`. A comment such as `// see
 * user@example.com` or a bare `//name@host` is left as written.
 *
 * A userinfo or query may hold `;`, `,`, quotes and other characters that
 * also separate the items of a list, so none of them ends a URL early. The
 * authority and path of a URL end at white space, `?`, `#` or the scheme of
 * the next URL. A query or fragment ends at white space or at the scheme of a
 * next URL that follows a list separator. The separators, quotes, periods and
 * closing brackets at its end are kept, except a bracket that closes one
 * opened inside the query, as in `?token={t}`. A password that holds white
 * space, `/`, `?` or `#` cannot be told apart from the text around it and is
 * not recognised.
 *
 * The text is scanned once, so the work stays linear in its length.
 *
 * @param {unknown} value Text that may contain URLs
 * @returns {string} The text with URL userinfo, queries and fragments removed
 */
export declare function stripUrlCredentials(value: unknown): string;
/**
 * Recursively sanitize structured values before embedding them in a BOM.
 *
 * @param {unknown} value structured value
 * @returns {unknown} sanitized value
 */
export declare function sanitizeStructuredValueForBom(value: unknown): unknown;
/**
 * Sanitize free text, such as a name or a command line copied from a scanned
 * file, before it is embedded in a BOM: URL userinfo, queries and fragments
 * are removed and known token shapes are redacted.
 *
 * @param {unknown} value Text to sanitize
 * @returns {string} sanitized text
 */
export declare function sanitizeBomText(value: unknown): string;
/**
 * Sanitize a URL value for safe BOM emission.
 *
 * @param {string} value URL value
 * @returns {string} sanitized URL
 */
export declare function sanitizeBomUrl(value: string): string;
/**
 * Sanitize a service endpoint URL, such as an MCP server URL, for safe BOM
 * emission. Besides what {@link sanitizeBomUrl} removes, `;name=value` path
 * parameters such as `;jsessionid=` and `;token=` are dropped and the path
 * ends before the first segment holding a token shape the BOM sanitizer
 * recognises, because endpoints that authenticate by their path carry the
 * credential there. No `[redacted]` marker is spliced in, as
 * `services[].endpoints[]` must stay an iri-reference. A value that is not
 * a URL with a path is returned as {@link sanitizeBomUrl} returns it.
 *
 * @param {string} value URL value
 * @returns {string} sanitized URL
 */
export declare function sanitizeBomEndpointUrl(value: string): string;
/**
 * Percent-encode what an RFC 3986 URI reference cannot hold as it is, so a
 * route template or URL can be emitted where CycloneDX expects an
 * iri-reference, such as `services[].endpoints[]`. The braces of a route
 * template, spaces, `<>`, `[]` outside an IPv6 host, `|`, `^`, non-ASCII
 * characters and a `%` that starts no escape are encoded:
 * `/users/{id}` becomes `/users/%7Bid%7D`. The scheme and authority of an
 * absolute URL are kept as written, the query and fragment stay a query and
 * fragment, and existing escapes are kept, so encoding twice changes
 * nothing. Nothing is removed; strip credentials with {@link sanitizeBomUrl}
 * first.
 *
 * @param {unknown} value Route template, path or URL
 * @returns {string} The encoded reference
 */
export declare function encodeUriReference(value: unknown): string;
/**
 * Whether a value carries a token shape the BOM sanitizer redacts: cloud
 * access keys, bearer tokens, GitHub, Slack and npm tokens, JWTs and the
 * like. Callers that cannot splice a `[redacted]` marker into the value, such
 * as a URL path segment, use it to drop the value instead.
 *
 * @param {unknown} value Value to check
 * @returns {boolean} true when the value holds an inline credential
 */
export declare function hasInlineCredential(value: unknown): boolean;
/**
 * Sanitize a property value before serializing it into BOM properties.
 *
 * @param {string} name property name
 * @param {unknown} value property value
 * @returns {string|unknown} sanitized property value
 */
export declare function sanitizeBomPropertyValue(name: string, value: unknown): string | unknown;
/**
 * Redact credential values passed as literal arguments in a command line
 * copied from a CI file or a build script: the value after flags such as
 * `--password`, `--token` or `--api-key` (spaced or with `=`), curl's
 * `-u user:password`, `login -p` of container registry clients, a password
 * attached to the `-p` of the MySQL clients, credential-bearing header
 * values such as `Authorization:`, and `NAME=value` assignments whose name
 * marks a credential. The executable and the other arguments are kept, and
 * a value that is a variable reference such as `$TOKEN` or
 * `${{ secrets.TOKEN }}` is kept because it holds no secret.
 *
 * The line is scanned once, so the work stays linear in its length.
 *
 * @param {unknown} value Command line
 * @returns {string} The command line with credential values redacted
 */
export declare function redactCommandCredentials(value: unknown): string;
/**
 * Remove what can carry a credential from a reference URL copied from a
 * scanned manifest, such as a homepage, repository, issue tracker or
 * download URL: the userinfo (except the `git@` of an SSH URL), the query
 * string, and a fragment that holds `=` or a token shape. A fragment naming
 * a git ref, as in `git+https://host/repo.git#v1.2.0`, is kept. The URL is
 * not otherwise rewritten, so a value without credentials comes back as it
 * was. A network-path reference such as `//user:password@host/path` is
 * handled like a URL with a scheme. Any other value without `://` is
 * returned unchanged, except that an scp-like `user:password@host:path`
 * loses its userinfo.
 *
 * @param {unknown} value URL text
 * @returns {string} The URL without credentials
 */
export declare function sanitizeBomReferenceUrl(value: unknown): string;
/**
 * Whether a name is a query parameter that Nix documents for a flake
 * reference, without regard to case.
 *
 * @param {string} name Parameter or attribute name, such as `narHash`
 * @returns {boolean} true for a documented parameter
 */
export declare function isNixFlakeParameterName(name: string): boolean;
/**
 * The patterns of the access tokens that hasTokenShape finds, for tests that
 * run them on hostile input.
 *
 * @returns {RegExp[]} The patterns
 */
export declare function tokenShapePatterns(): RegExp[];
/**
 * Whether a text holds the shape of an access token that a host issues,
 * anywhere in it: a token that has a prefix or a file suffix
 * (`x-ghp_<36 characters>.tar.gz`, `AKIA<16 characters>.zip`) is found too,
 * while a descriptive name that only starts like one is not, and neither is
 * a word that ends like a prefix (`pnpm_<36 characters>`).
 *
 * @param {unknown} text Text to check, such as a path segment or a value
 * @returns {boolean} true when a token shape is found
 */
export declare function hasTokenShape(text: unknown): boolean;
/**
 * Whether a text is a usable git ref, by the rules of `git check-ref-format`
 * with the characters that would end or change a flake reference left out:
 * no `?`, `&`, space, `~`, `^`, `:`, `[`, `\`, `*`, control characters,
 * `..`, `@{`, empty or `.`-leading components, a trailing `/`, `.` or
 * `.lock`, and no shape of an access token.
 *
 * @param {unknown} ref Decoded ref
 * @returns {boolean} true when the ref is valid
 */
export declare function isValidNixRef(ref: unknown): boolean;
/**
 * Whether a `dir` is a relative path inside the repository that holds no
 * query text: no `?`, `&`, backslash, control character, absolute or
 * drive-letter start, `..` or empty segment, and no token shape.
 *
 * @param {unknown} dir Decoded dir
 * @returns {boolean} true when the dir is usable
 */
export declare function isValidNixDir(dir: unknown): boolean;
/**
 * Whether a text is the owner or the name of a repository on a forge: letters,
 * digits and `._~-`, with percent escapes (GitLab writes a subgroup as
 * `group%2Fsub`), and no shape of an access token.
 *
 * @param {unknown} name Owner or repository name
 * @returns {boolean} true when it can name an owner or a repository
 */
export declare function isValidNixRepositoryName(name: unknown): boolean;
/**
 * Whether a text is a host name by RFC 1123 (labels of letters, digits and
 * hyphens, and the underscore that some internal names use), an IPv4 address,
 * or a bracketed IPv6 address, with an optional port.
 *
 * @param {unknown} host Host as written in a `host` parameter
 * @returns {boolean} true when it is a host name or address
 */
export declare function isValidNixHost(host: unknown): boolean;
/**
 * A flake reference parameter value written as text, the way Nix writes it:
 * every character except letters, digits and `-._~` is percent-encoded, so a
 * `+` is `%2B`, a `/` is `%2F` and a standard query parser reads the value
 * back as it was.
 *
 * @param {string} value Decoded parameter value
 * @returns {string} Escaped value
 */
export declare function encodeNixQueryValue(value: string): string;
/**
 * Whether the value of a documented flake reference parameter is what the
 * parameter means. A value that is not is dropped, since text of another kind
 * in a ref, a host or a name can be a credential, or can continue the
 * reference.
 *
 * @param {string} name Lower-case parameter name
 * @param {string} value Decoded value
 * @returns {boolean} true when the value is valid for the parameter
 */
export declare function isValidNixParameter(name: string, value: string): boolean;
/**
 * Reduce a flake input reference, as written in flake.nix, to what names its
 * source. The fragment and the userinfo of a URL are removed (the `git@` of
 * an ssh URL stays), a path segment that has the shape of an access token is
 * replaced by `REDACTED`, and only the query parameters that Nix documents
 * for a flake reference are kept, each as it was written, so
 * `ref=pkg@1.0.0` stays whole. A kept parameter must also hold what its name
 * means (a git ref, a commit, a host name, a relative directory, a hash); a
 * value of another kind is dropped.
 *
 * @param {unknown} text Reference text, such as `github:o/r?dir=sub`
 * @returns {string} The reference without credentials
 */
export declare function sanitizeNixInputUrl(text: unknown): string;
/**
 * The names of the documented parameters of a flake reference that
 * {@link sanitizeNixInputUrl} leaves out because their value is not what the
 * parameter means. Never the values, which can be credentials.
 *
 * @param {unknown} text Reference text
 * @returns {string[]} Lower-case parameter names
 */
export declare function droppedNixParameters(text: unknown): string[];
/**
 * Remove credentials from the URL values of component properties that a
 * parser copied from a scanned manifest or lock file, such as
 * `cdx:gem:remote`, `cdx:cargo:sourceUrl` or `cdx:pypi:manifestSource`.
 *
 * A value that is a URL, or a comma or space separated list of them, goes
 * through `sanitizeBomReferenceUrl`. Structured (JSON) values and values
 * without `://` come back as they were.
 *
 * @param {Array<{name: string, value: unknown}>} properties Component properties
 * @returns {Array<{name: string, value: unknown}>} The properties, copied only where a value changes
 */
export declare function sanitizeUrlProperties(properties: Array<{
    name: string;
    value: unknown;
}>): Array<{
    name: string;
    value: unknown;
}>;
//# sourceMappingURL=propertySanitizer.d.ts.map