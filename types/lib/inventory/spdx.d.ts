/**
 * Parsed list of SPDX license identifiers loaded from `data/spdx-licenses.json`.
 *
 * @type {string[]}
 */
export declare const spdxLicenses: string[];
/**
 * Method to determine if a license is a valid SPDX license expression
 *
 * @param {string} license License string
 * @returns {boolean} true if the license is a valid SPDX license expression
 * @see https://spdx.dev/learn/handling-license-info/
 **/
export declare function isSpdxLicenseExpression(license: string): boolean;
/**
 * Whether a value has the form of a single SPDX license id such as `MIT` or
 * `GPL-2.0+`. The id does not have to be in the bundled list, which can be
 * older than the source of the value. Meant for fields in which a registry or
 * an API reports one id: an expression, a license name and a license text
 * are all refused, and so is anything longer than an id gets.
 *
 * @param {unknown} value Value to check
 * @returns {boolean} true if the value looks like an SPDX license id
 */
export declare function isSpdxLicenseIdLike(value: unknown): boolean;
/**
 * Return the SPDX OR expression that a manifest's list of license values
 * stands for, or the values unchanged when the list cannot be read as one.
 * Call it only for a manifest format whose documentation defines a list of
 * licenses as a choice between them: the Maven model reference
 * (https://maven.apache.org/ref/3.9.9/maven-model/maven.html) says of a
 * `<licenses>` list that "the user can select any of them, not that they must
 * accept all", Composer (https://getcomposer.org/doc/04-schema.md#license)
 * calls an array a "disjunctive license", and npm gives `(MIT OR Apache-2.0)`
 * as the replacement for the deprecated `licenses` array. The RubyGems
 * specification reference, by contrast, leaves open how the licenses of a
 * gem combine, so gemspec lists are never passed here.
 *
 * The list becomes an expression only when it names at least two distinct ids
 * on the SPDX License List and nothing else. A joined operand is always a
 * plain id, so the expression needs no parentheses. A list with free text, a
 * URL or an unknown id keeps one entry per license, because the id of every
 * entry is not known.
 *
 * @param {*} values License values a manifest lists
 * @returns {*} "A OR B" or the values unchanged
 */
export declare function toLicenseChoice(values: any): any;
/**
 * Convert the array of licenses to a CycloneDX 1.5 compliant license array.
 * This should return an array containing:
 * - one or more SPDX license if no expression is present
 * - the license of the expression if one expression is present
 * - a unified conditional 'OR' license expression if more than one expression is present
 *
 * @param {Array} licenses Array of licenses
 * @returns {Array} CycloneDX 1.5 compliant license array
 */
export declare function adjustLicenseInformation(licenses: any[]): any[];
/**
 * Performs a lookup + validation of the license specified in the
 * package. If the license is a valid SPDX license ID, set the 'id'
 * and url of the license object, otherwise, set the 'name' of the license
 * object. Several values stay one entry each; a parser that knows its
 * manifest defines a list as a choice folds it first with toLicenseChoice.
 *
 * @param {Object} pkg Package
 * @returns {Array|undefined} CycloneDX licenses
 */
export declare function getLicenses(pkg: Object): any[] | undefined;
/**
 * Method to retrieve known license by known-licenses.json
 *
 * @param {String} licenseUrl Repository url
 * @param {String} pkg Bom ref
 * @return {Object} Objetct with SPDX license id or license name
 */
export declare function getKnownLicense(licenseUrl: string, pkg: string): Object;
/**
 * Tries to find a file containing the license text based on commonly
 * used naming and content types. If a candidate file is found, add
 * the text to the license text object and stop.
 */
export declare function addLicenseText(pkg: any, l: any, licenseContent: any): void;
/**
 * Read the file from the given path to the license text object and includes
 * content-type attribute, if not default. Returns the license text object.
 * Only a regular file of at most MAX_LICENSE_TEXT_BYTES is read, since the
 * text is stored on every component that names the license.
 */
export declare function readLicenseText(licenseFilepath: any, licenseContentType: any): {
    content: string;
} | null;
/**
 * Method to find the spdx license id from name
 *
 * @param {string} name License full name
 */
export declare function findLicenseId(name: string): any;
/**
 * Identify a license from the title and opening of its full text. A license
 * text quotes other licenses (the GNU GPL's text names the GNU Lesser GPL),
 * so the substring scan of `guessLicenseId` alone can name the wrong one.
 *
 * @param {string} content License file contents
 * @returns {string|undefined} SPDX license id or expression
 */
export declare function licenseIdFromText(content: string): string | undefined;
/**
 * Identify every license a notice grants, in the order the notice grants
 * them. A notice can grant several: one LICENSE file holding an MIT grant and
 * an Apache-2.0 grant (gopkg.in/yaml.v3), or a choice of licenses followed by
 * each full text (github.com/spdx/tools-golang). A license text quotes others
 * (the GNU GPL names the GNU Lesser GPL, the MPL names the GNU licenses), so
 * only phrases that a grant carries count: a GNU license is found by its title
 * standing on a line of its own, the others by a sentence of their grant.
 * A notice none of these phrases match falls back to {@link guessLicenseId}.
 *
 * @param {string} content License file contents
 * @returns {string[]} SPDX license ids or expressions; empty when none is
 *   recognized
 */
export declare function guessLicenseIds(content: string): string[];
/**
 * Method to guess the spdx license id from license contents
 *
 * @param {string} content License file contents
 */
export declare function guessLicenseId(content: string): any;
//# sourceMappingURL=spdx.d.ts.map