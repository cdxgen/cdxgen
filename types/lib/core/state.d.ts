/** Loaded vendor alias mapping from data/vendor-alias.json.gz. */
declare const vendorAliases: any;
/** Loaded Meson WrapDB releases from data/wrapdb-releases.json. */
declare const mesonWrapDB: any;
/** Loaded list of known frameworks from data/frameworks-list.json. */
export declare const frameworksList: any;
/** Loaded set of C/C++ standard library modules from data/glibc-stdlib.json. */
declare const CPP_STD_MODULES: any;
/** Installed cdxgen version, read from package.json. */
export declare const CDXGEN_VERSION: any;
/**
 * The --author default of bin/cdxgen.js: the tool's maintainer. It names no
 * one who created a particular BOM, which the compliance rules and the SPDX
 * export take into account.
 */
export declare const CDXGEN_DEFAULT_AUTHOR = "OWASP Foundation";
/** cdxgen npm scope group (e.g. "@cdxgen"), or empty string when unscoped. */
export declare const CDXGEN_TOOL_GROUP: any;
/** cdxgen bare tool name (the final path segment of the package name). */
export declare const CDXGEN_TOOL_NAME: any;
/** Loaded set of Python standard library modules from data/python-stdlib.json. */
declare const PYTHON_STD_MODULES: any;
/** Loaded mapping between Python module names and PyPI package names from data/pypi-pkg-aliases.json. */
declare const PYPI_MODULE_PACKAGE_MAPPING: any;
export { CPP_STD_MODULES, mesonWrapDB, PYPI_MODULE_PACKAGE_MAPPING, PYTHON_STD_MODULES, vendorAliases, };
//# sourceMappingURL=state.d.ts.map