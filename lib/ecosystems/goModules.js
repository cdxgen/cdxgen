import { relative } from "node:path";

import { compareCodeUnits } from "../core/compare.js";

// Directories whose go.mod files describe no module of the project. The go
// command skips `testdata`, `vendor` and names starting with `_` when it
// expands `./...`; `test-fixtures` and `build` hold fixtures and generated
// trees by convention.
const NON_PROJECT_DIR_NAMES = new Set([
  "build",
  "test-fixtures",
  "testdata",
  "vendor",
]);

/**
 * The directories between the scanned directory and a file, outermost first.
 *
 * @param {string} scanDir Directory the scan started from
 * @param {string} file Path of a file below it
 * @returns {string[]} Directory names, without the file's own name
 */
function dirNamesBelow(scanDir, file) {
  return relative(scanDir, file).split(/[\\/]/).slice(0, -1);
}

/**
 * Order the go.mod files of a scan and leave out the ones that belong to no
 * module of the project, so every reader of a Go tree works on the same list.
 *
 * Only the directories below the scanned one are looked at: a project checked
 * out under `/home/ci/build/` is a project, not a build output. When every
 * go.mod sits in such a directory, the scan was pointed at them and all are
 * kept. The order is by depth and then by path, so the module that becomes
 * the root component does not depend on how the file system lists entries.
 *
 * @param {string} scanDir Directory the scan started from
 * @param {string[]} goModFiles Paths of the go.mod files found below it
 * @param {Object} [options] Options
 * @param {boolean} [options.keepAll] Only order the files. Container root
 *   file systems keep projects in directories such as `/build`.
 * @returns {string[]} The go.mod files to read, the shallowest first
 */
export function selectGoModFiles(scanDir, goModFiles, options = {}) {
  const candidates = (goModFiles || [])
    .map((file) => ({ file, dirs: dirNamesBelow(scanDir, file) }))
    .sort(
      (a, b) =>
        a.dirs.length - b.dirs.length ||
        compareCodeUnits(a.dirs.join("/"), b.dirs.join("/")),
    );
  const projectFiles = candidates.filter(
    ({ dirs }) =>
      !dirs.some(
        (name) => NON_PROJECT_DIR_NAMES.has(name) || name.startsWith("_"),
      ),
  );
  return (
    options.keepAll || !projectFiles.length ? candidates : projectFiles
  ).map(({ file }) => file);
}
