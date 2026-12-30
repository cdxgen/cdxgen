import { Buffer } from "node:buffer";
/**
 * Whether pip reads a word on a requirements line as an archive file in the
 * current directory instead of a package name.
 *
 * @param {string} name Requirement without extras
 * @returns {boolean} true for the file name of a source archive or a wheel
 */
export declare function isArchiveFileName(name: string): boolean;
/**
 * Decode a requirements file the way pip does, to read the packages it names:
 * a byte order mark decides, then a coding comment in the first two lines, and
 * otherwise the file is UTF-8. PowerShell writes UTF-16 with a byte order mark
 * for `pip freeze > requirements.txt`. Bytes that are not valid in the
 * encoding become replacement characters.
 *
 * @param {Buffer} buffer File content
 * @returns {string} Text without the byte order mark
 */
export declare function decodeRequirementsText(buffer: Buffer): string;
export type RequirementLine = {
    /**
     * The line with its comment
     */
    line: string;
    /**
     * Text of the comment
     */
    comment: string;
    /**
     * Requirement without options, or the argument
     * of `--editable` when there is no other
     */
    requirement: string;
    /**
     * Whether the requirement is that argument
     */
    editable: boolean;
    /**
     * Values of `--hash`
     */
    hashes: string[];
    /**
     * File that `--requirement` names on a
     * line without a requirement. A constraint file is not listed.
     */
    include: string | undefined;
};
/**
 * One logical line of a requirements file.
 *
 * @typedef {Object} RequirementLine
 * @property {string} line The line with its comment
 * @property {string} comment Text of the comment
 * @property {string} requirement Requirement without options, or the argument
 *   of `--editable` when there is no other
 * @property {boolean} editable Whether the requirement is that argument
 * @property {string[]} hashes Values of `--hash`
 * @property {string|undefined} include File that `--requirement` names on a
 *   line without a requirement. A constraint file is not listed.
 */
/**
 * Read the lines of a requirements file for the packages they name. Lines are
 * split, joined and stripped of comments as pip does it. `${NAME}` references
 * are left as written, since the value of a variable of this machine does not
 * belong in a BOM. A tab before an option separates it too, which pip refuses.
 *
 * @param {string} text Requirements text
 * @returns {Generator<RequirementLine>} One entry per logical line
 */
export declare function readRequirementLines(text: string): Generator<RequirementLine>;
/**
 * Whether an included file is not a local path: a URL, or a network share of
 * Windows, which a look at the path alone would already contact.
 *
 * @param {string} target Value of `--requirement` or `--constraint`
 * @returns {boolean} true when the file is not to be looked up
 */
export declare function isRemoteInclude(target: string): boolean;
/**
 * Find what in a requirements file would make pip build code of the scanned
 * project: an editable install, a local directory or archive, a source
 * archive or version control URL, any URL or path that is not a wheel, or an
 * option that turns off `--only-binary`. pip applies `--only-binary` to
 * requirements it looks up in an index, but it builds a directory or a source
 * archive it is given directly.
 *
 * The file is read in the order pip reads it: lines are split at the line
 * boundaries of Python, continuations are joined without a separator,
 * comments are removed, `${NAME}` references are expanded, and the options are
 * split like a shell would and matched to pip's option table, including unique
 * prefixes and joined short options. A line, an option or an included file
 * the check cannot read or classify counts as a finding, as does an include
 * that is not a local file or that resolves, through links too, outside every
 * directory in `baseDirs`.
 *
 * @param {string} requirementsFile Requirements file
 * @param {string[]} baseDirs Directories a bare archive name is looked up in,
 *   and that every included file must stay inside
 * @returns {string|undefined} What was found, with the line number, or
 *   undefined when pip would install wheels from an index only
 */
export declare function findPipBuildTarget(requirementsFile: string, baseDirs: string[]): string | undefined;
//# sourceMappingURL=pipRequirements.d.ts.map