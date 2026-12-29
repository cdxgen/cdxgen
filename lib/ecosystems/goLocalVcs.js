import "../core/directoryOrder.js";

import { realpathSync } from "node:fs";
import {
  dirname,
  isAbsolute,
  join,
  posix,
  relative,
  resolve,
  sep,
} from "node:path";

import { readEnvironmentVariable } from "../core/activity.js";
import { readScanFileText } from "../core/boundedFile.js";
import { safeExistsSync } from "../core/fs.js";
import { execGitCommand, getOriginUrl } from "../inventory/envcontext.js";
import {
  findGoWorkFile,
  GO_WORK_FILE_MAX_BYTES,
} from "../inventory/goToolchain.js";
import { gitRemoteRepositoryUrl } from "../parsers/gitmodules.js";
import { parseGoModuleDirs } from "./parsers-go.js";

const MAX_GO_MOD_BYTES = 4 * 1024 * 1024;
// Keeps a command line within the 32K characters Windows allows.
const MAX_PATH_CHARS_PER_COMMAND = 8000;

function realDir(dir) {
  try {
    return realpathSync.native(dir);
  } catch {
    return undefined;
  }
}

// One spelling for a replacement directory, so that `./a` in a file and `a/`
// in a BOM property compare as equal.
function normalizeTarget(target) {
  return posix.normalize(target.replaceAll("\\", "/")).replace(/(?<=.)\/$/, "");
}

/**
 * The git checkout a directory belongs to, when it has a commit and a remote
 * whose address can be published.
 *
 * @param {string} dir Real path of a directory
 * @returns {{top: string, url: string, commit: string}|undefined}
 */
function goCheckout(dir) {
  // The first line keeps the answer apart from a failure at the top of the
  // work tree, where the path back to the top is empty.
  const [inside, cdup = ""] = (
    execGitCommand(dir, [
      "rev-parse",
      "--is-inside-work-tree",
      "--show-cdup",
    ]) || ""
  ).split(/\r?\n/);
  if (inside !== "true") {
    return undefined;
  }
  const top = realDir(resolve(dir, cdup));
  const url = top && gitRemoteRepositoryUrl(getOriginUrl(top));
  const commit =
    url && execGitCommand(top, ["rev-parse", "--verify", "HEAD^{commit}"]);
  return /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(commit || "")
    ? { top, url, commit }
    : undefined;
}

/**
 * The path, from the top of the work tree, of the go.mod of a module directory.
 *
 * @param {string} top Real path of the work tree
 * @param {string} dir Module directory
 * @returns {string|undefined} The path with `/` separators, or undefined when
 *   the directory leads out of the work tree or into another repository
 */
function goModTreePath(top, dir) {
  const real = realDir(dir);
  if (!real) {
    return undefined;
  }
  const rel = relative(top, real);
  if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    return undefined;
  }
  // A submodule or a nested clone has a `.git` of its own, while the outer
  // commit can still list files under the same path.
  for (let current = real; relative(top, current); current = dirname(current)) {
    if (safeExistsSync(join(current, ".git"))) {
      return undefined;
    }
  }
  return [...rel.split(sep).filter(Boolean), "go.mod"].join("/");
}

/**
 * Which of some paths the commit holds as regular files, asking git once, or
 * once per batch of a long list.
 *
 * @param {{top: string, commit: string}} checkout Result of goCheckout
 * @param {string[]} paths Paths from the top of the work tree
 * @returns {Set<string>} The paths found
 */
function committedFiles({ top, commit }, paths) {
  const found = new Set();
  let batch = [];
  let length = 0;
  const flush = () => {
    if (!batch.length) {
      return;
    }
    const output = execGitCommand(top, [
      "--literal-pathspecs",
      "ls-tree",
      "-z",
      commit,
      "--",
      ...batch,
    ]);
    for (const record of (output || "").split("\0")) {
      const tab = record.indexOf("\t");
      // Regular files only: a go.mod that is a symbolic link leads elsewhere.
      if (/^100(?:644|755) blob /.test(record) && tab !== -1) {
        found.add(record.slice(tab + 1));
      }
    }
    batch = [];
    length = 0;
  };
  for (const path of paths) {
    if (length + path.length > MAX_PATH_CHARS_PER_COMMAND) {
      flush();
    }
    batch.push(path);
    length += path.length + 1;
  }
  flush();
  return found;
}

/**
 * The go.work file that applies to a module, searched up to the top of the
 * checkout.
 *
 * @param {string} moduleDir Real path of the module directory
 * @param {string} top Real path of the work tree
 * @returns {string|undefined}
 */
function applicableGoWork(moduleDir, top) {
  const goWork = readEnvironmentVariable("GOWORK");
  if (goWork === "off") {
    return undefined;
  }
  return goWork && isAbsolute(goWork) ? goWork : findGoWorkFile(moduleDir, top);
}

/**
 * Where the source of each local module of a scan is: the scanned modules and
 * go.work members by module path, and the directory replacements by module
 * path and directory.
 *
 * @param {Object[]} modules Modules of the scan, the root module first
 * @param {string} top Real path of the work tree
 * @returns {{moduleDirs: Map<string, string>,
 *   replacementDirs: Map<string, {work: Set<string>, mod: Set<string>}>}}
 */
function goLocalModuleDirs(modules, top) {
  const read = (file, maxBytes) =>
    parseGoModuleDirs(readScanFileText(file, maxBytes, top));
  const moduleDirs = new Map();
  const replacementDirs = new Map();
  const setModuleDir = (name, dir) => {
    if (name && !moduleDirs.has(name)) {
      moduleDirs.set(name, dir);
    }
  };
  const addReplacement = (path, target, dir, origin) => {
    const key = `${path}\0${normalizeTarget(target)}`;
    if (!replacementDirs.has(key)) {
      replacementDirs.set(key, { work: new Set(), mod: new Set() });
    }
    replacementDirs.get(key)[origin].add(dir);
  };
  const [rootModule] = modules;
  const rootDir = dirname(resolve(rootModule.goModFile));
  setModuleDir(rootModule.component.name, rootDir);
  const goModFiles = new Set(modules.map((m) => resolve(m.goModFile)));
  const realRootDir = realDir(rootDir);
  const goWorkFile = realRootDir && applicableGoWork(realRootDir, top);
  const workDir = goWorkFile && dirname(goWorkFile);
  if (goWorkFile) {
    const work = read(goWorkFile, GO_WORK_FILE_MAX_BYTES);
    for (const { path, dir } of work.replacements) {
      addReplacement(path, dir, resolve(workDir, dir), "work");
    }
    for (const use of work.uses) {
      const goModFile = join(resolve(workDir, use), "go.mod");
      goModFiles.add(goModFile);
      setModuleDir(
        read(goModFile, MAX_GO_MOD_BYTES).modulePath,
        dirname(goModFile),
      );
    }
  }
  for (const { component, goModFile } of modules) {
    setModuleDir(component.name, dirname(resolve(goModFile)));
  }
  for (const goModFile of goModFiles) {
    for (const { path, dir } of read(goModFile, MAX_GO_MOD_BYTES)
      .replacements) {
      const target = resolve(dirname(goModFile), dir);
      addReplacement(path, dir, target, "mod");
      // In a workspace go list prints the directory relative to go.work.
      if (workDir && !isAbsolute(dir)) {
        const moduleDir = dirname(goModFile);
        const fromWork = relative(
          realDir(workDir) || workDir,
          resolve(realDir(moduleDir) || moduleDir, dir),
        );
        addReplacement(path, fromWork || ".", target, "mod");
      }
    }
  }
  return { moduleDirs, replacementDirs };
}

/**
 * Give the local modules of a scan (the root module, other scanned modules,
 * go.work members and directory replacements) a `vcs` external reference from
 * their git checkout: the address of the origin remote, and the HEAD commit as
 * `Commit: <full commit id>` in the comment. A module qualifies only when the
 * commit holds its go.mod, in the repository of the root module. Versions stay
 * unset, and work tree files are never compared with the commit.
 *
 * @param {Object[]} components Components of the BOM, which are updated
 * @param {{component: Object, goModFile: string}[]} modules Modules read from
 *   go.mod files, the root module first
 */
export function addGoLocalVcsReferences(components, modules) {
  if (!modules?.length) {
    return;
  }
  const rootDir = realDir(dirname(resolve(modules[0].goModFile)));
  const checkout = rootDir && goCheckout(rootDir);
  if (!checkout) {
    return;
  }
  const { moduleDirs, replacementDirs } = goLocalModuleDirs(
    modules,
    checkout.top,
  );
  const candidates = [];
  for (const component of components) {
    // A versioned component is a released module, not the code of the checkout.
    if (
      component.version ||
      component.externalReferences?.some((r) => r.type === "vcs")
    ) {
      continue;
    }
    const targets = (component.properties || [])
      .filter((p) => p.name === "cdx:go:local_dir")
      .map((p) => `${component.name}\0${normalizeTarget(p.value)}`);
    let dirs;
    if (targets.length) {
      // go.work replacements override those of a go.mod.
      dirs = targets.flatMap((key) => {
        const found = replacementDirs.get(key);
        if (!found) {
          return [undefined];
        }
        return [...(found.work.size ? found.work : found.mod)];
      });
    } else {
      dirs = [moduleDirs.get(component.name)];
    }
    // Where declarations disagree about the directory, all of them have to
    // qualify.
    const paths = dirs.map((dir) => dir && goModTreePath(checkout.top, dir));
    if (paths.every(Boolean)) {
      candidates.push({ component, paths });
    }
  }
  const committed = committedFiles(checkout, [
    ...new Set(candidates.flatMap((c) => c.paths)),
  ]);
  for (const { component, paths } of candidates) {
    if (!paths.every((path) => committed.has(path))) {
      continue;
    }
    component.externalReferences = [
      ...(component.externalReferences || []),
      {
        type: "vcs",
        url: checkout.url,
        comment: `Commit: ${checkout.commit}`,
      },
    ];
  }
}
