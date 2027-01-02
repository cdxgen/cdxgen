// Tell the files of an installed third-party package from those of a project by
// the directories package managers install to. An installed package can bring
// the build files of its own development, which say nothing about the system it
// is installed on.

import { join, relative } from "node:path";

import { hasAnyProjectType } from "../core/env.js";
import { getAllFiles, safeExistsSync } from "../core/fs.js";
import { isInsideInstalledGem } from "./rubyBuildInfo.js";

// Directories that hold nothing but installed packages, whatever is above them:
// those of npm and Bower, Python, and the caches of Go, Cargo and NuGet.
const PACKAGE_DIRECTORIES = [
  ["node_modules"],
  ["bower_components"],
  ["site-packages"],
  ["dist-packages"],
  ["pkg", "mod"],
  ["cargo", "registry"],
  [".cargo", "registry"],
  [".nuget", "packages"],
];
const LIBRARY_DIRECTORIES = new Set(["lib", "lib64", "share"]);

/**
 * Whether a file of an image or a root filesystem belongs to an installed
 * package. CMake's own modules, and the package files that libraries install
 * for it under `lib/cmake`, `share/cmake-3.25` or `lib/<triplet>/cmake`, count
 * as well.
 *
 * @param {string} file Absolute path, or one relative to the working directory
 * @param {string} rootDir Root filesystem. Directories above it do not count
 * @returns {boolean} true for a file of an installed package
 */
export function isInsideInstalledPackage(file, rootDir) {
  const parts = relative(rootDir || "/", file)
    .replaceAll("\\", "/")
    .split("/");
  const directories = parts.slice(0, -1);
  return (
    directories.some((directory, index) => {
      if (
        PACKAGE_DIRECTORIES.some((names) =>
          names.every((name, offset) => directories[index + offset] === name),
        )
      ) {
        return true;
      }
      if (LIBRARY_DIRECTORIES.has(directory)) {
        return directories
          .slice(index + 1, index + 3)
          .some((name) => name === "cmake" || name.startsWith("cmake-"));
      }
      // Composer records what it installed beside the packages.
      return (
        directory === "vendor" &&
        safeExistsSync(
          join(
            rootDir || "/",
            ...directories.slice(0, index + 1),
            "composer",
            "installed.json",
          ),
        )
      );
    }) || isInsideInstalledGem(file, safeExistsSync, rootDir)
  );
}

/**
 * Find the manifests and lockfiles of projects. In the scan of an image or an
 * operating system those of installed packages are left out, since they name
 * what a package was developed or built with, and nothing that is installed.
 *
 * @param {string} path Scanned directory
 * @param {string} pattern Glob pattern
 * @param {Object} options CLI options
 * @returns {string[]} Files, as getAllFiles() returns them
 */
export function findProjectFiles(path, pattern, options) {
  const files = getAllFiles(path, pattern, options);
  return hasAnyProjectType(["docker", "oci", "container", "os"], options, false)
    ? files.filter(
        (file) =>
          !isInsideInstalledPackage(file, options.allLayersExplodedDir ?? path),
      )
    : files;
}
