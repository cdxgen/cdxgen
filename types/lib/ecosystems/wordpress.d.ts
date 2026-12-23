/**
 * Plugin and theme directories read per site. Single-file plugins have the same
 * limit of their own.
 */
export declare const MAX_WORDPRESS_DIRECTORIES = 5000;
/**
 * Read one header of a plugin or theme file the way WordPress does in
 * get_file_data(): the header may follow spaces, tabs, `/`, `*`, `#`, `@` or
 * an opening PHP tag on its line, its name is matched without regard to case,
 * a trailing comment or PHP closing tag is not part of the value, and the
 * first line naming the header decides.
 *
 * @param {string} text Start of the file
 * @param {string} name Header name, such as `Version`
 * @returns {string} The value, or an empty string
 */
export declare function readWordPressHeader(text: string, name: string): string;
/**
 * Read the version a `wp-includes/version.php` assigns to `$wp_version`,
 * without running any PHP.
 *
 * @param {string} text File content
 * @returns {string|undefined} The version, when it looks like one
 */
export declare function readWordPressCoreVersion(text: string): string | undefined;
/**
 * The directories of a scanned path, up to two levels below it, that look like
 * the home of a WordPress site: the one holding `wp-includes`, the one holding
 * `wp-content`, and for a Bedrock core, in `wp` beside `app`, the directory
 * above it instead. A copy of core kept inside a plugin or a theme is not a
 * site.
 *
 * @param {string} scanPath Scanned path of an image or root filesystem
 * @param {object} options CLI options
 * @returns {string[]} Absolute directories
 */
export declare function findWordPressDirectories(scanPath: string, options: object): string[];
/**
 * Detect the WordPress site whose home is `directory`, from the files on disk:
 * the classic layout, Bedrock (core in `web/wp`, content in `web/app`), a
 * `wp-content` without core, and a `wp-content` directory scanned by itself.
 * No PHP is run and wp-config.php is never opened.
 *
 * Core is the component in the group `wordpress`; plugins are in
 * `wordpress/plugin` and themes in `wordpress/theme`. Core without a readable
 * version is left out; a plugin or theme without one is listed without a
 * version. `rootComponent` is set only when core was found.
 *
 * @param {string} directory Absolute directory
 * @param {string} rootDir Root of the scan
 * @param {object} [options] CLI options
 * @returns {object|undefined} A `DetectedApplication` of phpApplications.js
 */
export declare function detectWordPressApplication(directory: string, rootDir: string, options?: object): object | undefined;
//# sourceMappingURL=wordpress.d.ts.map