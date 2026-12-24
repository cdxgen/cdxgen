/**
 * The names a Composer package declares, for packages whose PSR prefixes do
 * not describe their code: `classmap`, `files`, an empty PSR prefix or no
 * autoload at all. The names are read from the installed PHP files, which are
 * never executed, or guessed from the autoload file names when the package is
 * not installed. The tree is untrusted: nothing outside the scan root is
 * read, no link inside a package is followed, and every read is capped.
 */
import "../core/directoryOrder.js";
/**
 * What one scan reads at most. `files` and `entries` are the PHP files and
 * directory entries of one package, `fileBytes` one PHP file, `lockBytes` and
 * `lockEntries` all the PHP read and entries listed for one lock, and `names`
 * the names one package gets.
 *
 * @type {{files: number, entries: number, fileBytes: number, lockBytes: number, lockEntries: number, names: number}}
 */
export declare const COMPOSER_NAME_LIMITS: {
    files: number;
    entries: number;
    fileBytes: number;
    lockBytes: number;
    lockEntries: number;
    names: number;
};
/**
 * The classes, interfaces, traits, enums and functions a PHP file declares, as
 * fully qualified names in the spelling of the file. Methods, closures,
 * anonymous classes and functions declared inside another function are left
 * out. The second argument of a `class_alias` call with literal arguments is a
 * class. The file is read in one pass, so the time is linear in its length.
 *
 * @param {string} source PHP source
 * @returns {{classes: string[], functions: string[]}} Declared names
 */
export declare function scanPhpDeclarations(source: string): {
    classes: string[];
    functions: string[];
};
/**
 * The names each package of a lock or installed.json declares that its PSR
 * prefixes do not describe. A class is written as its name, a function with
 * `()`, and a namespace that no other package of the list declares classes in
 * or claims as the namespace with a trailing backslash. A package whose name
 * contains `polyfill` gets no names, and nor do the class names PHP declares.
 *
 * Packages that are installed are read from their files. For the others the
 * class names are guessed from the package name and the autoload file names.
 * A limit or an unreadable file that cuts the names of an installed package
 * short gives `installed-files-partial` and is recorded as a degradation.
 *
 * @param {Object[]} packages Package entries of one lock or installed.json
 * @param {Object} options Where the packages are installed
 * @param {string} options.vendorDir Vendor directory
 * @param {string} options.scanRoot Directory nothing is read outside of
 * @param {string} [options.srcFile] File the entries came from
 * @param {Object} [options.limits] Overrides of COMPOSER_NAME_LIMITS
 * @returns {Map<Object, {namesFrom: string, names: string[]}>} Result by
 *   package entry. An entry whose PSR prefixes describe it whole, or with
 *   nothing to report, is absent.
 */
export declare function composerDeclaredNames(packages: Object[], options: {
    vendorDir: string;
    scanRoot: string;
    srcFile?: string;
    limits?: Object;
}): Map<Object, {
    namesFrom: string;
    names: string[];
}>;
//# sourceMappingURL=composerNames.d.ts.map