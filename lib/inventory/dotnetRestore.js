import {
  basename,
  dirname,
  isAbsolute,
  posix,
  resolve,
  win32,
} from "node:path";

// macOS reaches these directories under two names, and .NET can record the
// project under one and the output directory under the other
const withoutPrivate = (path) =>
  path.replace(/^\/private(?=\/(?:etc|tmp|var)\/)/, "");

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
export function dotnetRestoredProjectFile(assetsFile, projectPath, outputPath) {
  if (!assetsFile || typeof projectPath !== "string" || !projectPath.trim()) {
    return undefined;
  }
  // Read the recorded paths the way the machine that wrote them would
  const recorded =
    win32.isAbsolute(projectPath) && !posix.isAbsolute(projectPath)
      ? win32
      : posix;
  const assetsDir = dirname(resolve(assetsFile));
  let offset;
  if (typeof outputPath === "string" && outputPath.trim()) {
    const relativePath = recorded.relative(
      withoutPrivate(outputPath),
      withoutPrivate(projectPath),
    );
    // Across two drives there is no relative path, only the recorded one
    if (!recorded.isAbsolute(relativePath)) {
      offset = relativePath.split(recorded.sep);
    }
  } else if (basename(assetsDir) === "obj") {
    offset = ["..", recorded.basename(projectPath)];
  }
  // The offset must end at a file, not at the output directory or a parent
  const fileName = offset?.at(-1);
  if (fileName && fileName !== "." && fileName !== "..") {
    return resolve(assetsDir, ...offset);
  }
  return isAbsolute(projectPath) ? resolve(projectPath) : undefined;
}
