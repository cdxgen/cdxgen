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