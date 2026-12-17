/**
 * Verification of the skills a harness installs from its own binary.
 *
 * Codex compiles its `.system` skills into the executable and writes them to
 * `$CODEX_HOME/skills/.system/<name>/`. The check here compares every file of
 * those folders with the installed binary: a file the binary does not carry
 * was changed, added or planted after the install. Nothing is executed, the
 * PATH is never read, and no file list is kept in this repository, so the
 * answer is always about the harness that is installed on the scanned host.
 *
 * The binary embeds the skills with a macro in the style of `include_dir`.
 * Each file is stored as a table entry of four 64-bit words (path pointer,
 * path length, contents pointer, contents length) with the contents bytes
 * beside the path string. The check therefore looks for the file's bytes and,
 * when the binary uses that table, for an entry whose path length and
 * contents length equal the installed file's. The length entry is what makes
 * a file that was cut short at the end fail: a plain substring match accepts
 * it, because a prefix of the embedded text is still a substring. The table
 * layout was confirmed on the 64-bit macOS build of Codex 0.137.0 (all 49
 * files of the five bundled skills). The check is applied only when at least
 * one file of the installed folders has such an entry, so a build with a
 * different layout falls back to the substring match alone and a truncated
 * file is not detected there.
 */
/** Largest binary that is read. */
export declare const MAX_HARNESS_BINARY_BYTES: number;
/** Largest single skill file compared. */
export declare const MAX_SKILL_FILE_BYTES: number;
/** Most files compared for one skill folder. */
export declare const MAX_FILES_PER_SKILL = 256;
/**
 * The version in the name of a standalone release folder such as
 * `0.137.0-aarch64-apple-darwin`: the part before the target triple.
 *
 * @param {string} name Folder name
 * @returns {string|undefined} The version, or undefined for another shape
 */
export declare function versionFromReleaseDirName(name: string): string | undefined;
/**
 * Locate the Codex binary a Codex home belongs to, without reading PATH or
 * running anything. Three install layouts are looked up, the first that
 * holds a regular file wins:
 *
 * 1. The standalone installer: `<codexDir>/packages/standalone/current/bin/codex`
 *    (`codex.exe` on Windows), where `current` links to a release folder named
 *    `<version>-<target triple>`.
 * 2. The npm package `@openai/codex`:
 *    `node_modules/@openai/codex/vendor/<target triple>/codex/codex`, under the
 *    npm library folders in `options.npmRoots`.
 * 3. The Homebrew cask: `<prefix>/Caskroom/codex/<version>/bin/codex`, the
 *    `binary "bin/codex"` stanza of the cask definition, under
 *    `options.caskRoots`.
 *
 * The npm and Homebrew folders belong to the machine, not to one home, so the
 * caller passes them only for the scanning user's own home. A link that leaves
 * the layout's folder is refused, and so is a binary over 512 MiB.
 *
 * @param {string} codexDir Codex home, as the scanned system names it
 * @param {Object} [options] Lookup options
 * @param {string} [options.imageRoot] Folder an image was extracted to; the
 *   Codex home is then a path inside the image
 * @param {string[]} [options.npmRoots] npm library folders to look in
 * @param {string[]} [options.caskRoots] Homebrew Caskroom folders to look in
 * @param {number} [options.maxBinaryBytes] Largest binary accepted
 * @returns {{ path: string, size: number, mtimeMs: number, version?: string, layout: string }|undefined}
 *   The binary, or undefined when none is installed
 */
export declare function findCodexBinary(codexDir: string, options?: {
    imageRoot?: string;
    npmRoots?: string[];
    caskRoots?: string[];
    maxBinaryBytes?: number;
}): {
    path: string;
    size: number;
    mtimeMs: number;
    version?: string;
    layout: string;
} | undefined;
/**
 * Compare every file of every skill folder under a Codex `.system` folder
 * with the installed binary, in one streaming pass over the binary. The
 * binary is read in chunks that overlap by the longest needle, and the pass
 * stops once every file has been found. The answers are kept per binary
 * (path, size and modification time) for the life of the process.
 *
 * A skill is verified when every file in its folder is found in the binary
 * and, when the binary carries the path and length table described at the top
 * of this file, has an entry of the same length. A link, a file over 1 MiB,
 * or more than 256 files in one skill folder cannot be genuine and fail the
 * skill.
 *
 * @param {string} systemDir Host path of the `.system` folder
 * @param {{ path: string, size: number, mtimeMs: number }} binary The binary
 * @param {Object} [options] Options
 * @param {number} [options.chunkBytes] Bytes read from the binary per step
 * @returns {Map<string, boolean>|undefined} Skill folder name to whether it
 *   is verified, or undefined when the binary holds none of the skills'
 *   SKILL.md paths and so does not embed them
 */
export declare function verifyCodexSystemSkills(systemDir: string, binary: {
    path: string;
    size: number;
    mtimeMs: number;
}, options?: {
    chunkBytes?: number;
}): Map<string, boolean> | undefined;
//# sourceMappingURL=agentHarnessVerify.d.ts.map