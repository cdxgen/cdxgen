/**
 * The path, on this machine, of the project file a project.assets.json belongs to.
 *
 * Restore records the project file and the directory it wrote the assets file
 * to (`outputPath`) as absolute paths on the machine that ran it, which can be
 * a CI agent, a container, another operating system, or this tree reached
 * through another path. Where the project file sits relative to that
 * directory does not change when the tree moves, so the project file is that
 * offset applied to the directory the assets file is in. An assets file that
 * records no output path is taken to be in its project's `obj/`. The recorded
 * path itself is used only when no offset can be worked out, as when restore
 * wrote to another drive than the project's.
 *
 * Nothing is read from disk: the name is spelled as restore recorded it, which
 * can differ in case from the file a case-insensitive file system holds.
 *
 * @param {string} assetsFile project.assets.json path
 * @param {string} [projectPath] Project file restore recorded
 * @param {string} [outputPath] Directory restore recorded writing the assets file to
 * @returns {string|undefined} Project file path, or undefined when none can be named
 */
export declare function dotnetRestoredProjectFile(assetsFile: string, projectPath?: string, outputPath?: string): string | undefined;
//# sourceMappingURL=dotnetRestore.d.ts.map