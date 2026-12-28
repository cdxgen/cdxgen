import "../core/directoryOrder.js";

import {
  accessSync,
  constants,
  cpSync,
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  symlinkSync,
} from "node:fs";
import { arch, homedir } from "node:os";
import {
  basename,
  delimiter,
  dirname,
  isAbsolute,
  join,
  resolve,
} from "node:path";
import process from "node:process";

import { compareLoose } from "semver";

import {
  DEBUG_MODE,
  isSecureMode,
  readEnvironmentVariable,
} from "../core/activity.js";
import {
  commandOutputText,
  isLedgerEnabled,
  LEDGER_EVENT_IMPACTS,
  LEDGER_EVENT_KINDS,
  recordDegradation,
  recordLedgerEvent,
} from "../core/buildLedger.js";
import {
  BUNDLE_CMD,
  CARGO_CMD,
  COMPOSER_CMD,
  DOTNET_CMD,
  GCC_CMD,
  GEM_CMD,
  GO_CMD,
  getJavaCommand,
  getPythonCommand,
  isBun,
  isDeno,
  isNode,
  NPM_CMD,
  PHP_CMD,
  RUBY_CMD,
  RUSTC_CMD,
  SWIFT_CMD,
} from "../core/env.js";
import {
  getTmpDir,
  MAX_BUFFER,
  safeExistsSync,
  safeMkdirSync,
  safeSpawnSync,
} from "../core/fs.js";
import { diagnosticStream } from "../core/logger.js";
import { redactPackageManagerOutput } from "../core/outputRedaction.js";
import { dirNameStr, isMac, isWin } from "../core/paths.js";
import { isProjectToolingAllowed } from "../core/projectTooling.js";
import { registerRunReset } from "../core/runState.js";
import { readRuntimeReport } from "../core/runtimeReport.js";
import { recordToolVersion } from "../core/toolRegistry.js";
import { brotliDecoderProperties, readBrotliDecoder } from "./brotliDecoder.js";
import { isInsideDir } from "./cmakeBuildDirs.js";
import {
  createHostDotnetRuntimeComponent,
  parseDotnetListRuntimes,
} from "./dotnetRuntime.js";
import {
  createGoToolchainComponent,
  parseGoVersionOutput,
} from "./goToolchain.js";
import { warnIfJava4ShellExposed } from "./java4shell.js";
import {
  createJdkComponent,
  parseJavaVersionOutput,
  readJdkIdentity,
} from "./jdkIdentity.js";
import { isValidSdkmanVersion } from "./jvmToolEnv.js";
import { createNodeRuntimeComponent } from "./nodeBuildInfo.js";
import {
  createPhpRuntimeComponent,
  packageStoreOf,
  parsePhpReportedVersion,
} from "./phpBuildInfo.js";
import { applyPurl, tryBuildPurl } from "./purl.js";
import {
  createRubyRuntimeComponent,
  parseRubyDescription,
} from "./rubyBuildInfo.js";
import {
  classifySpawnRestriction,
  describeSpawnRestriction,
} from "./toolRequirements.js";

/**
 * Git executable name used for all git invocations, overridable via GIT_CMD.
 *
 * @type {string}
 */
export const GIT_COMMAND = readEnvironmentVariable("GIT_CMD") || "git";

/**
 * Config overrides applied (via `-c`) to every git invocation to neutralize
 * repository-controlled code-execution vectors. A cloned/untrusted repo can set
 * these in its local `.git/config`, so we force-disable them:
 *  - `core.fsmonitor=false`     — a repo-set fsmonitor value is a command git runs.
 *  - `core.hooksPath=/dev/null` — prevents any hook script from executing.
 *  - `safe.bareRepository=explicit` — avoids operating on an embedded bare repo.
 *  - `core.multiPackIndex=false` — a multi-pack-index names its packs by path,
 *    so a crafted one would read objects from a pack of another repository.
 *  - `gpg.program`, `gpg.ssh.program` — `%G?` in a log format verifies
 *    signatures by running these, so pin them to the tools on PATH instead of
 *    a program named by the repo.
 *  - `gpg.x509.program=/dev/null` — X.509 signatures are not verified. gpgsm
 *    imports the certificates a signature carries into the user's keyring and
 *    has dirmngr fetch the revocation list from the URL the signer's own
 *    certificate names, and git cannot tell it to stay offline. Such commits
 *    report `N`.
 *  - `log.showSignature=false` — a repo-set value makes every `git log`
 *    verify signatures and print the verifier's messages, whatever its format.
 * `-c` overrides take precedence over the repo-local config. Diff-producing
 * commands (`git show`/`git diff`) additionally pass `--no-ext-diff`/
 * `--no-textconv` to block `.gitattributes`-driven external diff and textconv
 * drivers, which are executed as shell commands, and `--submodule=short` so
 * `diff.submodule=diff` cannot start a nested diff without those options.
 * A repo-named `filter.<name>.clean` cannot be overridden here, so only
 * commands that never compare work-tree files with the index may run through
 * `execGitCommand` (not `git status`, `git diff` without revisions,
 * `git describe --dirty` or `git submodule status`).
 */
const GIT_HARDENING_CONFIG_ARGS = Object.freeze([
  "-c",
  "core.fsmonitor=false",
  "-c",
  "core.hooksPath=/dev/null",
  "-c",
  "safe.bareRepository=explicit",
  "-c",
  "core.multiPackIndex=false",
  "-c",
  "gpg.program=gpg",
  "-c",
  "gpg.ssh.program=ssh-keygen",
  "-c",
  "gpg.x509.program=/dev/null",
  "-c",
  "log.showSignature=false",
]);

/**
 * Environment applied to every git invocation. Disables interactive prompts and,
 * in secure mode, ignores system/global git config so only the hardened `-c`
 * overrides and the (untrusted) repo config remain, mirroring hardenedGitCommand.
 *
 * @returns {Object} environment for spawning git
 */
function hardenedGitEnv() {
  // These commands only read the local repository. A partial clone would
  // otherwise fetch missing objects through the repo's own remote and
  // core.sshCommand settings, so turn lazy fetching and every transport off.
  const env = {
    ...process.env,
    GIT_TERMINAL_PROMPT: "0",
    GIT_NO_LAZY_FETCH: "1",
    GIT_ALLOW_PROTOCOL: "cdxgen-no-network",
  };
  if (isSecureMode) {
    env.GIT_CONFIG_NOSYSTEM = "1";
    env.GIT_CONFIG_GLOBAL = "/dev/null";
  }
  return env;
}

/**
 * sdkman tool aliases mapping java version identifiers to candidate ids.
 *
 * Each alias can be overridden via the matching `JAVA*_TOOL` environment
 * variable and otherwise defaults to a Temurin candidate version.
 *
 * @type {Object<string, string>}
 */
export const SDKMAN_JAVA_TOOL_ALIASES = {
  // Identifiers must be downloadable from the sdkman broker: the `sdk list`
  // output advertises ids the broker refuses, so every default below was
  // checked against the broker before being pinned. The 8, 11, 17, 21, 25, 26
  // and 27 defaults are the current broker-downloadable builds of their lines
  // (11.0.33.1+1-tem and 17.0.21.*-tem still 404 on linuxarm64, so 11 and 17
  // pin the .1+1 patch builds).
  java8: readEnvironmentVariable("JAVA8_TOOL") || "8.514.1.1-amzn",
  java11: readEnvironmentVariable("JAVA11_TOOL") || "11.0.32.1+1-tem",
  java17: readEnvironmentVariable("JAVA17_TOOL") || "17.0.20.1+1-tem",
  java21: readEnvironmentVariable("JAVA21_TOOL") || "21.0.13.1+2-tem",
  java22: readEnvironmentVariable("JAVA22_TOOL") || "22.0.2-tem",
  java23: readEnvironmentVariable("JAVA23_TOOL") || "23.0.2-tem",
  java24: readEnvironmentVariable("JAVA24_TOOL") || "24.0.2-tem",
  java25: readEnvironmentVariable("JAVA25_TOOL") || "25.0.5.1+2-tem",
  java26: readEnvironmentVariable("JAVA26_TOOL") || "26.0.2.1+1-tem",
  java27: readEnvironmentVariable("JAVA27_TOOL") || "27.0.1.1+4-tem",
};

/**
 * Retrieves a git config item
 * @param {string} configKey Git config key
 * @param {string} dir repo directory
 *
 * @returns Output from git config or undefined
 */
export function getGitConfig(configKey, dir) {
  // A repo-set include.path would answer from the config of another repository.
  return execGitCommand(dir, ["config", "--no-includes", "--get", configKey]);
}

/**
 * Retrieves the git origin url
 * @param {string} dir repo directory
 *
 * @returns Output from git config or undefined
 */
export function getOriginUrl(dir) {
  return getGitConfig("remote.origin.url", dir);
}

/**
 * Retrieves the git branch name
 * @param {string} configKey Git config key
 * @param {string} dir repo directory
 *
 * @returns {string|undefined} The branch name, or undefined when git fails,
 * for example when the directory is not a git working tree or has no commit
 */
export function getBranch(_configKey, dir) {
  return execGitCommand(dir, ["rev-parse", "--abbrev-ref", "HEAD"]);
}

// Most standard output a git command may produce. The output of a crafted
// repository can be a thousand times the size of its objects, so readers stop
// here rather than at the general spawn buffer.
const MAX_GIT_OUTPUT_BYTES = 16 * 1024 * 1024;
// The `tree` and `parent` lines open a commit object; the message that
// follows them is as long as its author likes, so only this much is read.
const MAX_COMMIT_HEADER_BYTES = 64 * 1024;
// Most of the `git ls-tree` listing that listFiles reads, about 300,000 files.
const MAX_GIT_FILE_LIST_BYTES = 32 * 1024 * 1024;

/**
 * Retrieves the tree and parent hash for a git repo
 * @param {string} dir repo directory
 *
 * @returns Output from git cat-file or undefined
 */
export function gitTreeHashes(dir) {
  const treeHashes = {};
  const output = execGitCommand(dir, ["cat-file", "commit", "HEAD"], {
    maxBuffer: MAX_COMMIT_HEADER_BYTES,
    onTruncated: () => {
      // The header comes first, so a cut message loses nothing needed here.
    },
  });
  if (output) {
    // The header ends at the first empty line; the message follows it.
    const headerEnd = output.indexOf("\n\n");
    const header = headerEnd === -1 ? output : output.slice(0, headerEnd);
    header.split("\n").forEach((l) => {
      l = l.replaceAll("\r", "");
      if (l === "\n" || l.startsWith("#")) {
        return;
      }
      if (l.startsWith("tree") || l.startsWith("parent")) {
        const tmpA = l.split(" ");
        if (tmpA && tmpA.length === 2) {
          treeHashes[tmpA[0]] = tmpA[1];
        }
      }
    });
  }
  return treeHashes;
}

/**
 * Retrieves the files git tracks under a directory at HEAD. Only the
 * directory's own subtree is listed, with names relative to it, so a scan of
 * one directory of a larger repository does not record the rest of that
 * repository.
 *
 * @param {string} dir directory inside a git working tree
 *
 * @returns {Object[]} files with their blob hash, name, OmniBOR id and SWHID;
 * empty when git fails, for example when the directory is not a git working
 * tree or has no commit. A listing longer than MAX_GIT_FILE_LIST_BYTES is
 * cut there.
 */
export function listFiles(dir) {
  const filesList = [];
  let truncated = false;
  const output = execGitCommand(dir, ["ls-tree", "-l", "-r", "HEAD"], {
    maxBuffer: MAX_GIT_FILE_LIST_BYTES,
    onTruncated: () => {
      truncated = true;
    },
  });
  if (output) {
    const lines = output.split("\n");
    if (truncated) {
      // The last line was cut in the middle.
      lines.pop();
      console.warn(
        `The git file list is longer than ${MAX_GIT_FILE_LIST_BYTES} bytes; the formulation section records only the first ${lines.length} files.`,
      );
    }
    lines.forEach((l) => {
      l = l.replaceAll("\r", "");
      if (l === "\n" || l.startsWith("#")) {
        return;
      }
      const tmpA = l.split(" ");
      if (tmpA && tmpA.length >= 5) {
        const lastParts = tmpA[tmpA.length - 1].split("\t");
        filesList.push({
          hash: tmpA[2],
          name: lastParts[lastParts.length - 1],
          omniborId: `gitoid:blob:sha1:${tmpA[2]}`,
          swhid: `swh:1:rev:${tmpA[2]}`,
        });
      }
    });
  }
  return filesList;
}

/**
 * Spawn git with the hardening `-c` overrides and environment.
 *
 * @param {string} dir Repo directory
 * @param {Array} args arguments to git command
 * @param {Object} [options] output limits
 * @param {number} [options.maxBuffer] most bytes of standard output to read,
 * MAX_GIT_OUTPUT_BYTES unless given
 * @param {Function} [options.onTruncated] called when the output reached
 * maxBuffer; with it, the output read so far is returned instead of undefined
 *
 * @returns {string|undefined} git's standard output, or undefined when git
 * could not run, exited with a non-zero status or printed more than maxBuffer
 * without onTruncated. Text git writes to standard error, including warnings
 * of a successful command, is never part of the result.
 */
function runGitCommand(dir, args, options = {}) {
  // Prepend hardening `-c` overrides before the subcommand and run git with a
  // hardened environment so a scanned/untrusted repo cannot execute hooks,
  // fsmonitor commands, or config-driven scripts.
  // git is a real executable, so Windows can spawn it without a shell. Doing
  // so keeps the pretty-format arguments intact: `%H`, `%n` and `%x00` are
  // cmd.exe variable-expansion syntax, which the shell-execution guard rightly
  // refuses to pass through a shell.
  return getCommandOutput(
    GIT_COMMAND,
    dir,
    [...GIT_HARDENING_CONFIG_ARGS, ...args],
    {
      maxBuffer: options.maxBuffer || MAX_GIT_OUTPUT_BYTES,
      onTruncated: options.onTruncated,
      env: hardenedGitEnv(),
      shell: false,
      requireSuccess: true,
      includeStderr: false,
    },
  );
}

/**
 * A `.git` file or a list of reftable tables larger than this is not read. git
 * itself reads no more than this much of a `.git` file.
 */
const MAX_GIT_POINTER_BYTES = 1024 * 1024;

/**
 * Marks a byte sequence that is not valid UTF-8 in a decoded path. Such a path
 * does not lead back to the file it was read from.
 */
const UNDECODABLE = "\uFFFD";

/**
 * Resolve a path to its canonical form, following symbolic links.
 *
 * @param {string} path Path that exists
 *
 * @returns {string} Real path
 */
function realPathOf(path) {
  return realpathSync.native ? realpathSync.native(path) : realpathSync(path);
}

/**
 * Read the path a git pointer file names: the `gitdir: <path>` line of a
 * `.git` file, or the `gitdir` file in the git directory of a linked worktree.
 *
 * @param {string} pointerFile File to read
 * @param {string} [prefix] Text the path follows
 *
 * @returns {string|undefined} Real path the file names, or undefined when it
 * is not such a file
 */
function readGitPointer(pointerFile, prefix = "") {
  const stats = lstatSync(pointerFile);
  if (!stats.isFile() || stats.size > MAX_GIT_POINTER_BYTES) {
    return undefined;
  }
  const text = readFileSync(pointerFile, "utf-8");
  if (!text.startsWith(prefix)) {
    return undefined;
  }
  return realPathOf(
    resolve(dirname(pointerFile), text.slice(prefix.length).trim()),
  );
}

/**
 * Whether the git directory that the `.git` file of a working tree names says
 * in turn that it belongs to that working tree. The `.git` file alone proves
 * nothing: the tree under analysis wrote it and can name any repository of
 * the host.
 *
 * @param {string} gitDir Real path of the git directory
 * @param {string} commonDir Real path of its common directory
 * @param {string} workTree Real path of the working tree git uses with it
 *
 * @returns {boolean} true for the git directory of a linked worktree or of a
 * submodule that is checked out at the working tree
 */
function isGitDirOfWorkTree(gitDir, commonDir, workTree) {
  const dotGit = join(workTree, ".git");
  if (readGitPointer(dotGit, "gitdir: ") !== gitDir) {
    return false;
  }
  if (gitDir !== commonDir) {
    // Linked worktree: <repo>/.git/worktrees/<id>/gitdir names <workTree>/.git
    return (
      dirname(gitDir) === join(commonDir, "worktrees") &&
      readGitPointer(join(gitDir, "gitdir")) === dotGit
    );
  }
  // Submodule: core.worktree of <superproject>/.git/modules/<name>/config
  // names the working tree.
  const coreWorktree = runGitCommand(workTree, [
    "config",
    "--no-includes",
    "--get",
    "core.worktree",
  ]);
  return (
    !!coreWorktree && realPathOf(resolve(gitDir, coreWorktree)) === workTree
  );
}

/**
 * Whether the table list of a reftable ref store names a file outside the
 * store. git opens whatever path a line of `tables.list` spells.
 *
 * @param {string} tablesList Real path of a `tables.list` file
 *
 * @returns {boolean} true when a line is more than a file name
 */
function listsForeignTables(tablesList) {
  const stats = statSync(tablesList);
  if (!stats.isFile() || stats.size > MAX_GIT_POINTER_BYTES) {
    return true;
  }
  const text = readFileSync(tablesList, "utf-8");
  return text.includes("/") || text.includes("\\");
}

/**
 * Whether everything git reads from a git directory is stored in it or in its
 * working tree: no objects are borrowed through `objects/info/alternates`, no
 * entry is a symbolic link that leads anywhere else, and no reftable list
 * names a table elsewhere. Every entry is checked, because a ref can name any
 * file of the git directory: `ref: ORIG_HEAD` reads one at its top, and
 * `ref: hooks/HEAD` one in a hooks directory that is a link to another
 * repository. A link into the working tree, which is where hooks are often
 * kept, leads to files of the tree under analysis and is followed.
 *
 * @param {string} gitDir Real path of the git directory
 * @param {string} commonDir Real path of its common directory
 * @param {string} workTree Real path of the working tree
 *
 * @returns {boolean} true when the repository refers to nothing outside itself
 */
function isSelfContainedGitDir(gitDir, commonDir, workTree) {
  if (safeExistsSync(join(commonDir, "objects", "info", "alternates"))) {
    return false;
  }
  const pendingDirs = [...new Set([gitDir, commonDir])];
  const walkedDirs = new Set(pendingDirs);
  while (pendingDirs.length) {
    const currentDir = pendingDirs.pop();
    for (const entry of readdirSync(currentDir, { withFileTypes: true })) {
      let isDirectory = entry.isDirectory();
      const isLink = entry.isSymbolicLink();
      const isTablesList = entry.name.toLowerCase() === "tables.list";
      // Most entries are loose objects: plain files that need no further look.
      if (!isDirectory && !isLink && !isTablesList) {
        continue;
      }
      // The entry cannot be opened by a name that does not decode.
      if (entry.name.includes(UNDECODABLE)) {
        return false;
      }
      let entryPath = join(currentDir, entry.name);
      if (isLink) {
        try {
          entryPath = realPathOf(entryPath);
        } catch (err) {
          if (err.code === "ENOENT") {
            // git cannot read through a link to nothing either
            continue;
          }
          throw err;
        }
        if (
          !isInsideDir(entryPath, commonDir) &&
          !isInsideDir(entryPath, workTree)
        ) {
          return false;
        }
        isDirectory = statSync(entryPath).isDirectory();
      }
      if (isDirectory) {
        if (!walkedDirs.has(entryPath)) {
          walkedDirs.add(entryPath);
          pendingDirs.push(entryPath);
        }
      } else if (isTablesList && listsForeignTables(entryPath)) {
        return false;
      }
    }
  }
  return true;
}

/** @type {Set<string>} Directories the warning below was printed for */
const skippedGitDirs = new Set();
registerRunReset("envcontext:skipped-git-dirs", () => skippedGitDirs.clear());

/**
 * Whether git finds a repository from a directory that is the directory's own.
 *
 * Which repository git reads is decided by files of the tree under analysis,
 * which is untrusted: a `.git` file or symbolic link, `commondir`,
 * `core.worktree`, `objects/info/alternates` and symbolic links below `.git`
 * can each name a path anywhere on the host, and the metadata of whatever
 * repository lives there would end up in the BOM. A repository is therefore
 * read only when it is the `.git` directory of the working tree around the
 * directory, or the git directory of a linked worktree or submodule that names
 * that working tree in return, and when it refers to nothing outside itself.
 *
 * Reference and shared clones, a separate git directory and links that leave
 * `.git` are legitimate layouts that fail this test. The operator, who knows
 * where the tree came from, accepts them with
 * CDXGEN_GIT_ALLOW_EXTERNAL_GITDIR=true. A project config file cannot.
 *
 * The answer is not remembered: a caller may scan the same path again after
 * its content has changed.
 *
 * @param {string} dir Directory git is about to run in
 * @param {boolean} [topLevelOnly] Also require the directory to be the top of
 * the working tree, which is where git opens the repository of a submodule
 *
 * @returns {boolean} false when git finds no repository from the directory, or
 * one that is not the directory's own
 */
export function isOwnGitRepository(dir, topLevelOnly = false) {
  if (
    ["true", "1"].includes(
      readEnvironmentVariable("CDXGEN_GIT_ALLOW_EXTERNAL_GITDIR"),
    )
  ) {
    return true;
  }
  // --show-cdup prints a line of its own, an empty one at the top level, so
  // inside a working tree the answer is always these four lines.
  const output = runGitCommand(dir, [
    "rev-parse",
    "--absolute-git-dir",
    "--git-common-dir",
    "--show-cdup",
    "--is-inside-work-tree",
  ]);
  // No answer does not mean that no git command can read a repository from
  // here: `git config` is content with less than rev-parse, and git enters a
  // submodule without the checks it makes on the way into a repository.
  if (!output) {
    return false;
  }
  let isOwn = false;
  try {
    // A carriage return is part of a file name everywhere but on Windows.
    const lines = output.split(isWin ? /\r?\n/ : "\n");
    if (
      lines.length === 4 &&
      lines[3] === "true" &&
      !output.includes(UNDECODABLE) &&
      !(topLevelOnly && lines[2])
    ) {
      const realDir = realPathOf(resolve(dir || "."));
      const gitDir = realPathOf(lines[0]);
      const commonDir = realPathOf(resolve(realDir, lines[1]));
      const workTree = resolve(realDir, lines[2]);
      const dotGit = join(workTree, ".git");
      isOwn =
        (lstatSync(dotGit).isDirectory()
          ? gitDir === dotGit && commonDir === dotGit
          : isGitDirOfWorkTree(gitDir, commonDir, workTree)) &&
        isSelfContainedGitDir(gitDir, commonDir, workTree);
    }
  } catch (_err) {
    // a path that does not resolve cannot be vouched for
  }
  const absDir = resolve(dir || ".");
  if (!isOwn && !skippedGitDirs.has(absDir)) {
    skippedGitDirs.add(absDir);
    console.warn(
      `Git metadata of ${absDir} is left out: its repository is not kept in the working tree's own .git directory, or borrows objects or files from outside it. Set CDXGEN_GIT_ALLOW_EXTERNAL_GITDIR=true if you trust this tree and expect such a layout (separate git directory, alternates, symbolic links below .git).`,
    );
  }
  return isOwn;
}

/**
 * Execute a git command
 *
 * @param {string} dir Repo directory
 * @param {Array} args arguments to git command
 * @param {{maxBuffer?: number, onTruncated?: Function}} [options] Output limit and truncation callback
 *
 * @returns {string|undefined} git's standard output, or undefined when git
 * could not run, exited with a non-zero status, or has no repository to read
 * that is the directory's own (see isOwnGitRepository). Text git writes to
 * standard error, including warnings of a successful command, is never part
 * of the result.
 */
export function execGitCommand(dir, args, options = {}) {
  if (!isOwnGitRepository(dir)) {
    return undefined;
  }
  return runGitCommand(dir, args, options);
}

/**
 * Retrieves the author names and emails from the git commit log
 *
 * @param {string} dir Repo directory
 * @param {number} maxCount Maximum number of commits to retrieve
 *
 * @returns {Array<{name: string, email: string}>} Array of authors
 */
export function gitLogAuthors(dir, maxCount = 20) {
  const count = safeGitLogCount(maxCount);
  const output = execGitCommand(dir, [
    "log",
    "-n",
    `${count}`,
    "--format=%an|%ae",
  ]);
  if (!output) {
    return [];
  }
  const authors = [];
  const lines = output.split("\n");
  const seen = new Set();
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) {
      continue;
    }
    if (seen.has(trimmed)) {
      continue;
    }
    seen.add(trimmed);
    const parts = trimmed.split("|");
    const name = parts[0]?.trim() || "";
    const email = parts[1]?.trim() || "";
    authors.push({ name, email });
  }
  return authors;
}

/**
 * Whether a string is a full git object id, SHA-1 or SHA-256. The record
 * parsers below accept nothing else as the `%H` of a commit, so text that is
 * not a commit git printed can never be taken for one.
 *
 * @param {string} hash String read where git prints `%H`
 * @returns {boolean} True for 40 or 64 lowercase hexadecimal digits
 */
function isObjectId(hash) {
  return /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(hash || "");
}

/**
 * Retrieves the commit logs for a git repo, returning hashes and messages
 *
 * @param {string} dir Repo directory
 * @param {number} maxCount Maximum number of commits to retrieve
 *
 * @returns {Array<{hash: string, message: string}>} Array of commit objects
 */
export function gitLogTrailers(dir, maxCount = 20) {
  const count = safeGitLogCount(maxCount);
  // %x00 (NUL) is the one byte git never prints from a commit message or a
  // note, so it is a safe boundary between commits. Every other control
  // character, the record separator 0x1e included, can be part of a message.
  // --encoding pins the output to UTF-8: a repo-set i18n.logOutputEncoding such
  // as UTF-16 would otherwise turn characters of a message into NUL bytes.
  const output = execGitCommand(dir, [
    "log",
    "-n",
    `${count}`,
    "--encoding=UTF-8",
    "--format=%H%n%B%x00",
  ]);
  if (!output) {
    return [];
  }
  const commits = [];
  const parts = output.split("\0");
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) {
      continue;
    }
    // Only the hash is split off; the message stays one string.
    const newlineIdx = trimmed.indexOf("\n");
    const hash = (
      newlineIdx === -1 ? trimmed : trimmed.substring(0, newlineIdx)
    ).trim();
    const message =
      newlineIdx === -1 ? "" : trimmed.substring(newlineIdx + 1).trim();
    if (isObjectId(hash)) {
      commits.push({ hash, message });
    }
  }
  return commits;
}

/**
 * Record a successful version probe with the version the tool reported.
 *
 * @param {string} tool Tool name
 * @param {string} ecosystem Ecosystem the tool belongs to
 * @param {string} found Version string reported by the tool
 */
function recordToolProbeResolved(tool, ecosystem, found) {
  recordLedgerEvent(LEDGER_EVENT_KINDS.TOOL_RESOLVED, {
    ecosystem,
    tool,
    found,
    source: "PATH",
  });
}

/**
 * Record a failed version probe. A probe the environment did not let run is
 * degraded evidence — the tool may well be present — while only a probe that
 * ran and found nothing counts as a missing tool.
 *
 * @param {string} tool Tool name
 * @param {string} ecosystem Ecosystem the tool belongs to
 * @param {string} command Probe command that failed
 * @param {string} [detail] What to say when the command is not restricted,
 *   instead of the default that no command answered
 */
function recordToolProbeFailure(tool, ecosystem, command, detail) {
  if (!isLedgerEnabled()) {
    return;
  }
  const restriction = describeSpawnRestriction(command);
  if (restriction) {
    // A dry-run block is the user's own request, so it costs nothing; any
    // other policy restriction hides a version the tool may well have.
    const isDryRunBlock = classifySpawnRestriction(command) === "dry-run";
    recordLedgerEvent(LEDGER_EVENT_KINDS.EVIDENCE_DEGRADED, {
      ecosystem,
      tool,
      source: "PATH",
      remediationId: isDryRunBlock ? "policy.dry-run" : "policy.secure-mode",
      impact: isDryRunBlock
        ? LEDGER_EVENT_IMPACTS.NONE
        : LEDGER_EVENT_IMPACTS.VERSIONS,
      detail: `The ${tool} version probe could not run: ${restriction}.`,
    });
  } else {
    recordLedgerEvent(LEDGER_EVENT_KINDS.TOOL_MISSING, {
      ecosystem,
      tool,
      source: "PATH",
      detail: detail || `No ${tool} command answered the version probe.`,
    });
  }
}

/**
 * Collapse command output to one line. The `\r` of a Windows line ending goes
 * with the break it belongs to, and the empty lines of trailing output are
 * dropped.
 *
 * @param {string} output command output
 * @param {string} separator what to join the lines with
 * @returns {string} the non-empty lines joined into one line
 */
function collapseOutputLines(output, separator) {
  return `${output || ""}`
    .split(/\r?\n/)
    .filter((line) => line !== "")
    .join(separator);
}

/**
 * Drop the lines in which the JVM echoes the option variables it read:
 * `Picked up JAVA_TOOL_OPTIONS: ...` and `Picked up _JAVA_OPTIONS: ...` from
 * HotSpot, `NOTE: Picked up JDK_JAVA_OPTIONS: ...` from the launcher. These
 * values can carry proxy, truststore or repository passwords. The JVM writes
 * them to standard error, which the java probes do not read; the filter
 * covers a JVM told to send its messages to standard output.
 *
 * @param {string|undefined} output Output of a java probe
 * @returns {string|undefined} The output without those lines, or undefined
 */
function withoutJvmOptionEchoes(output) {
  return (
    `${output || ""}`
      .split(/\r?\n/)
      .filter((line) => !/^(?:NOTE: )?Picked up [A-Z_]+:/.test(line.trim()))
      .join("\n")
      .trim() || undefined
  );
}

/**
 * Run a java probe and keep only its standard output. Java 9 and later print
 * the answer to `--version` and `--list-modules` there; standard error holds
 * the echo of JAVA_TOOL_OPTIONS and similar variables.
 *
 * @param {string} dir Working directory
 * @param {string[]} args Arguments
 * @returns {string|undefined} The probe's standard output, or undefined
 */
function probeJavaOutput(dir, args) {
  return withoutJvmOptionEchoes(
    probeCommandOutput(getJavaCommand(), dir, args, { includeStderr: false }),
  );
}

/**
 * The home of the JDK a java command runs: the directory above the bin
 * directory of the launcher, which is where the `release` file lives. A Java 8
 * JRE inside a JDK keeps its own launcher in `<home>/jre/bin`.
 *
 * @param {string} javaCmd command name or path from getJavaCommand()
 * @returns {string|undefined} real path of the home, or undefined when the
 *   command cannot be found or does not sit in a bin directory
 */
function resolveJavaHome(javaCmd) {
  const executable = resolveExecutable(javaCmd);
  if (!executable || basename(dirname(executable)) !== "bin") {
    return undefined;
  }
  const home = dirname(dirname(executable));
  return basename(home) === "jre" ? dirname(home) : home;
}

/**
 * Identify the JDK the java command runs. The `release` file of its home is
 * read first. Where the launcher is a stub or a shim without a home (macOS
 * /usr/bin/java, version managers' shims, a Java 8 whose release file lacks
 * the version), the output of `java -version` is parsed instead; Java 8 has no
 * `--version` option, and the output goes to standard error. The probe never
 * asks the JVM for its system properties, which can carry the passwords of a
 * JAVA_TOOL_OPTIONS.
 *
 * @param {string} dir Working directory
 * @returns {Object|undefined} identity from jdkIdentity.js
 */
function resolveJavaIdentity(dir) {
  const home = resolveJavaHome(getJavaCommand());
  const fromRelease = home ? readJdkIdentity(home, home) : undefined;
  if (fromRelease) {
    return fromRelease;
  }
  const fromOutput = parseJavaVersionOutput(
    withoutJvmOptionEchoes(
      probeCommandOutput(getJavaCommand(), dir, ["-version"], {
        includeStderr: true,
      }),
    ),
  );
  // A launcher that is a shim or a stub (/usr/bin/java, ~/.asdf/shims/java)
  // has no JDK home, and its directory is not one.
  return fromOutput;
}

/**
 * Collect Java version and installed modules
 *
 * The component names the JDK that runs: its clean version, the vendor, the
 * build and the home in `cdx:java:*` properties, a
 * `pkg:generic` identity (see jdkIdentity.js).
 *
 * @param {string} dir Working directory
 * @returns Object containing the java details
 */
export function collectJavaInfo(dir) {
  const identity = resolveJavaIdentity(dir);
  if (identity) {
    warnIfJava4ShellExposed(identity);
    const versionDesc = probeJavaOutput(dir, ["--version"]);
    const moduleDesc = probeJavaOutput(dir, ["--list-modules"]) || "";
    const info = formulationToolchain(createJdkComponent(identity));
    if (versionDesc) {
      info.description = versionDesc;
    }
    info.properties.push({
      name: "java:modules",
      value: collapseOutputLines(moduleDesc, ", "),
    });
    recordToolProbeResolved("java", "java", info.version);
    return info;
  }
  recordToolProbeFailure("java", "java", getJavaCommand());
  return undefined;
}

/**
 * Collect dotnet version
 *
 * `version` is the version `dotnet --version` prints, which is the SDK's. .NET
 * advisories name runtime versions, so the component itself carries no purl
 * and no CPE. Each shared framework `dotnet --list-runtimes` reports is a
 * nested component built by createHostDotnetRuntimeComponent, without a
 * bom-ref like the other toolchains.
 *
 * @param {string} dir Working directory
 * @returns Object containing dotnet details
 */
export function collectDotnetInfo(dir) {
  const versionDesc = probeCommandOutput(DOTNET_CMD, dir, ["--version"]);
  const moduleDesc =
    probeCommandOutput(DOTNET_CMD, dir, ["--list-runtimes"]) || "";
  if (versionDesc) {
    const info = {
      type: "platform",
      name: "dotnet",
      version: versionDesc.trim(),
      description: collapseOutputLines(moduleDesc, "\\n"),
    };
    const components = [];
    const seen = new Set();
    for (const entry of parseDotnetListRuntimes(moduleDesc)) {
      const key = `${entry.framework} ${entry.version}`;
      if (seen.has(key)) {
        continue;
      }
      seen.add(key);
      components.push(
        formulationToolchain(createHostDotnetRuntimeComponent(entry)),
      );
    }
    if (components.length) {
      info.components = components;
    }
    recordToolProbeResolved("dotnet", "csharp", info.version);
    return info;
  }
  recordToolProbeFailure("dotnet", "csharp", DOTNET_CMD);
  return undefined;
}

/**
 * Collect python version
 *
 * @param {string} dir Working directory
 * @returns Object containing python details
 */
export function collectPythonInfo(dir) {
  const pythonCmd = getPythonCommand();
  const versionDesc = probeCommandOutput(pythonCmd, dir, ["-S", "--version"]);
  const moduleDesc =
    probeCommandOutput(pythonCmd, dir, ["-I", "-m", "pip", "--version"]) || "";
  if (versionDesc) {
    const info = {
      type: "platform",
      name: "python",
      version: versionDesc.replace("Python ", ""),
      description: collapseOutputLines(moduleDesc, "\\n"),
    };
    recordToolProbeResolved("python", "python", info.version);
    return info;
  }
  recordToolProbeFailure("python", "python", pythonCmd);
  return undefined;
}

/**
 * Collect node runtime version
 *
 * @param {string} dir Working directory
 * @returns {Object} Object containing node details
 */
export function collectNodeInfo(dir) {
  const runtimeInfo = getRuntimeInformation();
  const nodeInfo = {
    type: "platform",
    name: runtimeInfo.runtime,
    version: runtimeInfo.version,
    components: runtimeInfo.components,
  };
  if (runtimeInfo.runtime === "Node.js" && runtimeInfo.version) {
    // The same identity a scanned image's Node.js gets, without a bom-ref, as
    // for the other toolchains.
    const runtime = formulationToolchain(
      createNodeRuntimeComponent(runtimeInfo.version),
    );
    nodeInfo.purl = runtime.purl;
    nodeInfo.cpe = runtime.cpe;
    annotateNodeBrotli(nodeInfo.components);
  }
  const moduleDesc = probeCommandOutput(NPM_CMD, dir, ["--version"]);
  if (moduleDesc) {
    nodeInfo.description = `npm: ${moduleDesc}`;
    recordToolProbeResolved("npm", "npm", moduleDesc);
  } else {
    recordToolProbeFailure("npm", "npm", NPM_CMD);
  }
  return nodeInfo;
}

/**
 * Record whether the Brotli decoder the running Node.js uses carries the
 * CVE-2026-111497 fix. process.versions.brotli cannot say: Node.js backports
 * the fix without changing it. The decoder is read where it lives, in the node
 * binary or in the shared libbrotlidec a `--shared-brotli` build loads.
 *
 * @param {Object[]|undefined} components bundled components of the runtime
 */
function annotateNodeBrotli(components) {
  const brotli = (components || []).find(
    (component) => component.name === "brotli",
  );
  if (!brotli) {
    return;
  }
  let decoderFile = globalThis.process?.execPath;
  if (nodeComponentLinkage("brotli") === "shared") {
    decoderFile = (readRuntimeReport()?.sharedObjects || []).find((path) =>
      basename(path).startsWith("libbrotlidec"),
    );
  }
  const decoder = decoderFile ? readBrotliDecoder(decoderFile) : undefined;
  if (decoder) {
    brotli.properties = [
      ...(brotli.properties || []),
      ...brotliDecoderProperties(decoder),
    ];
  }
}

/**
 * Collect gcc version
 *
 * @param {string} dir Working directory
 * @returns Object containing gcc details
 */
export function collectGccInfo(dir) {
  const versionDesc = probeCommandOutput(GCC_CMD, dir, ["--version"]);
  const moduleDesc = probeCommandOutput(GCC_CMD, dir, ["-print-search-dirs"]);
  if (versionDesc) {
    const info = {
      type: "platform",
      name: "gcc",
      version: versionDesc.split("\n")[0],
      description: collapseOutputLines(moduleDesc, "\\n"),
    };
    recordToolProbeResolved("gcc", "c", info.version);
    return info;
  }
  recordToolProbeFailure("gcc", "c", GCC_CMD);
  return undefined;
}

/**
 * Collect rust version
 *
 * @param {string} dir Working directory
 * @returns Object containing rust details
 */
export function collectRustInfo(dir) {
  const versionDesc = probeCommandOutput(RUSTC_CMD, dir, ["--version"]);
  const moduleDesc = probeCommandOutput(CARGO_CMD, dir, ["--version"]);
  if (versionDesc) {
    const info = {
      type: "platform",
      name: "rustc",
      version: versionDesc.trim(),
      description: (moduleDesc || "").trim(),
    };
    recordToolProbeResolved("rustc", "rust", info.version);
    return info;
  }
  recordToolProbeFailure("rustc", "rust", RUSTC_CMD);
  return undefined;
}

/**
 * Collect the Go toolchain on the PATH.
 *
 * `go version` prints one line, `go version go1.27.4 darwin/arm64`, sometimes
 * with a marker such as `X:boringcrypto` after the version. The parsed
 * version names the toolchain in the formulation, with the NVD CPE
 * `cpe:2.3:a:golang:go` and the identity `pkg:generic/go`; the raw banner is
 * kept as the description. A probe that ran without printing a parsable
 * banner, such as the output of a development build, records a probe failure.
 *
 * @param {string} dir Working directory
 * @returns Object containing go details
 */
export function collectGoInfo(dir) {
  const versionDesc = probeCommandOutput(GO_CMD, dir, ["version"]);
  const banner = firstOutputLine(versionDesc);
  const version = parseGoVersionOutput(banner);
  if (version) {
    recordToolProbeResolved("go", "go", version);
    // The registry fills the `go` entry of metadata.tools with this version
    // when the run went on to execute go.
    recordToolVersion("go", version);
    const info = formulationToolchain(createGoToolchainComponent(version));
    info.description = banner;
    return info;
  }
  recordToolProbeFailure(
    "go",
    "go",
    GO_CMD,
    versionDesc
      ? "The go version probe did not print a Go version banner."
      : undefined,
  );
  return undefined;
}

/**
 * Collect swift version
 *
 * @param {string} dir Working directory
 * @returns Object containing swift details
 */
export function collectSwiftInfo(dir) {
  const versionDesc = probeCommandOutput(SWIFT_CMD, dir, ["--version"]);
  if (versionDesc) {
    const info = {
      type: "platform",
      name: "swift",
      version: versionDesc.trim(),
    };
    recordToolProbeResolved("swift", "swift", info.version);
    return info;
  }
  recordToolProbeFailure("swift", "swift", SWIFT_CMD);
  return undefined;
}

/**
 * The real path of the executable a command name runs, looked up on PATH as
 * the shell would, or undefined when it cannot be found.
 *
 * @param {string} command command name or path
 * @param {Object} [options] Lookup options
 * @param {boolean} [options.wholeName] Take the command as one file name,
 *   for a path that may hold spaces, instead of its first word
 * @param {boolean} [options.executable] Skip, like the shell does, a file
 *   the current user may not execute (POSIX only)
 * @returns {string|undefined}
 */
export function resolveExecutable(command, options = {}) {
  const trimmed = `${command || ""}`.trim();
  const name = options.wholeName ? trimmed : trimmed.split(" ")[0];
  if (!name) {
    return undefined;
  }
  const extensions = isWin
    ? ["", ...`${process.env.PATHEXT || ".EXE;.CMD;.BAT"}`.split(";")]
    : [""];
  const directories = isAbsolute(name)
    ? [dirname(name)]
    : `${process.env.PATH || ""}`.split(delimiter).filter(Boolean);
  const base = isAbsolute(name) ? basename(name) : name;
  for (const directory of directories) {
    for (const extension of extensions) {
      const candidate = join(directory, `${base}${extension}`);
      try {
        if (statSync(candidate).isFile()) {
          if (options.executable && !isWin) {
            accessSync(candidate, constants.X_OK);
          }
          return realpathSync(candidate);
        }
      } catch {
        // not here
      }
    }
  }
  return undefined;
}

/**
 * Whether a Ruby executable is one the operating system or a package manager
 * that patches it owns. Distros backport fixes under the old upstream version,
 * so its version must not be matched against upstream advisories by CPE.
 *
 * @param {string|undefined} realPath real path of the executable
 * @returns {boolean}
 */
export function isPackagedRubyPath(realPath) {
  if (!realPath || isWin) {
    return false;
  }
  // Homebrew builds the upstream release, so it keeps the CPE, as it does in
  // an OBOM; Nix and Guix patch theirs.
  const store = packageStoreOf(realPath);
  if (store) {
    return store !== "homebrew";
  }
  return ["/usr/bin/", "/bin/", "/usr/lib/", "/usr/libexec/", "/System/"].some(
    (prefix) => realPath.startsWith(prefix),
  );
}

// The shims of rbenv, asdf and mise run whichever Ruby is selected, which can
// be the distro's (`rbenv global system`).
function isVersionManagerShim(realPath) {
  return `${realPath}`.split(/[\\/]/).includes("shims");
}

// Whether the Ruby `ruby --version` described may carry its release's CPE.
// A shim is followed to the interpreter it runs; one that cannot be followed
// keeps no CPE, since it may be the distro's.
function rubyKeepsCpe(dir) {
  let executable = resolveExecutable(RUBY_CMD);
  if (executable && isVersionManagerShim(executable)) {
    const target = isWin
      ? ""
      : firstOutputLine(
          probeCommandOutput(RUBY_CMD, dir, ["-e", "print RbConfig.ruby"]),
        );
    if (!isAbsolute(target)) {
      return false;
    }
    try {
      executable = realpathSync(target);
    } catch {
      executable = target;
    }
  }
  return !isPackagedRubyPath(executable);
}

/**
 * Collect the Ruby on the PATH.
 *
 * `ruby --version` prints the interpreter's description, such as
 * `ruby 3.3.6 (2024-11-05 revision 75015d4c1f) [x86_64-linux]`, which is kept
 * as the component description. The identity is `pkg:generic/ruby@3.3.6`
 * (or jruby, truffleruby), with the CPE of the release unless a package
 * manager owns the executable: a distro backports fixes under the old upstream
 * version.
 *
 * @param {string} dir Working directory
 * @returns Object containing Ruby details
 */
export function collectRubyInfo(dir) {
  const versionDesc = probeCommandOutput(RUBY_CMD, dir, ["--version"]);
  const banner = firstOutputLine(versionDesc);
  const parsed = parseRubyDescription(banner);
  if (parsed) {
    const info = formulationToolchain(
      createRubyRuntimeComponent(parsed.version, {
        engine: parsed.engine,
        withCpe: rubyKeepsCpe(dir),
      }),
    );
    info.description = banner;
    const properties = [];
    if (parsed.patchlevel !== undefined) {
      properties.push({
        name: "cdx:ruby:patchlevel",
        value: parsed.patchlevel,
      });
    }
    if (parsed.rubyVersion) {
      properties.push({
        name: "cdx:ruby:languageVersion",
        value: parsed.rubyVersion,
      });
    }
    if (parsed.platform) {
      properties.push({ name: "cdx:ruby:platform", value: parsed.platform });
    }
    if (properties.length) {
      info.properties = properties;
    }
    recordToolProbeResolved("ruby", "ruby", banner);
    return info;
  }
  recordToolProbeFailure(
    "ruby",
    "ruby",
    RUBY_CMD,
    versionDesc
      ? "The ruby version probe did not print a Ruby version banner."
      : undefined,
  );
  return undefined;
}

/**
 * Whether the Ruby collectRubyInfo found is the MRI release a project needs.
 *
 * @param {Object|undefined} info result of collectRubyInfo
 * @param {string} version wanted MRI version
 * @returns {boolean}
 */
export function isRubyVersionActive(info, version) {
  return Boolean(info && info.name === "ruby" && info.version === version);
}

/**
 * Collect the RubyGems version. `gem --version` prints the bare version.
 *
 * @param {string} dir Working directory
 * @returns {Object|undefined} the RubyGems component
 */
export function collectRubyGemsInfo(dir) {
  const token = firstOutputLine(
    probeCommandOutput(GEM_CMD, dir, ["--version"]),
  );
  if (/^\d+\.\d+\.\d+$/.test(token)) {
    recordToolProbeResolved("gem", "ruby", token);
    return formulationToolchain(
      applyPurl(
        {
          type: "platform",
          name: "rubygems",
          version: token,
          cpe: `cpe:2.3:a:rubygems:rubygems:${token}:*:*:*:*:*:*:*`,
        },
        tryBuildPurl({ type: "generic", name: "rubygems", version: token }),
      ),
    );
  }
  recordToolProbeFailure("gem", "ruby", GEM_CMD);
  return undefined;
}

/**
 * Collect the Bundler version. `bundle --version` prints `Bundler version
 * 2.5.22`, or the bare version from Bundler 2.6 on.
 *
 * @param {string} dir Working directory
 * @returns {Object|undefined} the Bundler component
 */
export function collectBundlerInfo(dir) {
  const line = firstOutputLine(
    probeCommandOutput(BUNDLE_CMD, dir, ["--version"]),
  );
  const token = line.startsWith("Bundler version ")
    ? line.slice("Bundler version ".length).trim()
    : line;
  if (/^\d+\.\d+\.\d+$/.test(token)) {
    recordToolProbeResolved("bundler", "ruby", token);
    return formulationToolchain(
      applyPurl(
        {
          type: "platform",
          name: "bundler",
          version: token,
          cpe: `cpe:2.3:a:bundler:bundler:${token}:*:*:*:*:*:*:*`,
        },
        tryBuildPurl({ type: "gem", name: "bundler", version: token }),
      ),
    );
  }
  recordToolProbeFailure("bundler", "ruby", BUNDLE_CMD);
  return undefined;
}

/**
 * The first line of a command's output, without its line end.
 *
 * @param {string|undefined} output Output of getCommandOutput
 * @returns {string} First line, or an empty string
 */
function firstOutputLine(output) {
  return `${output || ""}`.split(/\r?\n/, 1)[0].trim();
}

/**
 * A toolchain component for the formulation section. Formulation shares the
 * document's bom-ref namespace with the inventory, which can hold the very same
 * `pkg:generic/php@<version>` runtime (an image scanned with
 * --include-formulation), so like the other toolchains it carries no bom-ref.
 *
 * @param {Object} component component built with applyPurl
 * @returns {Object} the component without its bom-ref
 */
function formulationToolchain(component) {
  delete component["bom-ref"];
  return component;
}

/**
 * Collect the PHP version of the PHP found on the PATH.
 *
 * `-n` stops PHP loading any php.ini, so a PHPRC or an auto_prepend_file cannot
 * run code, and `-v` is used rather than `-r 'echo PHP_VERSION;'` because the
 * shell on Windows does not quote arguments. The first line is
 * `PHP 8.5.11 (cli) (built: Sep 22 2026 13:32:06) (NTS)`.
 *
 * The identity is `pkg:generic/php`: a probe of the PATH cannot tell which
 * package manager, if any, installed this PHP. A banner with a distro revision,
 * such as Ubuntu 22.04's `PHP 8.1.2-1ubuntu2.14`, is recorded as reported but
 * without a CPE: the distro backports fixes under the old upstream number.
 *
 * @param {string} dir Working directory
 * @returns Object containing the PHP details
 */
export function collectPhpInfo(dir) {
  const output = probeCommandOutput(PHP_CMD, dir, ["-n", "-v"]);
  const banner = firstOutputLine(output);
  const reported = banner.startsWith("PHP ")
    ? parsePhpReportedVersion(banner.slice("PHP ".length))
    : undefined;
  if (reported) {
    recordToolProbeResolved("php", "php", reported.version);
    return formulationToolchain(
      createPhpRuntimeComponent(reported.version, {
        withCpe: !reported.distroRevision,
      }),
    );
  }
  recordToolProbeFailure(
    "php",
    "php",
    PHP_CMD,
    output
      ? "The php version probe did not print a PHP version banner."
      : undefined,
  );
  return undefined;
}

/**
 * Collect the Composer version.
 *
 * `--no-plugins` and `--no-scripts` keep the plugins and scripts of the
 * project in the working directory from running, which `composer --version`
 * would otherwise let a plugin do. It needs no network. The banner is
 * `Composer version 2.10.3 2026-08-27 13:34:23`, but an older Composer on a
 * newer PHP prints deprecation notices above it, so the first line that starts
 * with it is read; the line after it names the PHP Composer runs on, with its
 * path, and is never read. The banner must start its line: an indented echo of
 * the project's composer.json in an error block does not count. Only a stable
 * release is recorded: a pre-release or a snapshot has no version a CPE can
 * name.
 *
 * @param {string} dir Working directory
 * @returns Object containing the Composer details
 */
export function collectComposerInfo(dir) {
  const output = probeCommandOutput(COMPOSER_CMD, dir, [
    "--version",
    "--no-plugins",
    "--no-scripts",
    "--no-interaction",
  ]);
  const token =
    /^Composer version (\S+)/m.exec(
      `${output || ""}`.slice(0, 64 * 1024),
    )?.[1] || "";
  if (/^\d+\.\d+\.\d+$/.test(token)) {
    recordToolProbeResolved("composer", "php", token);
    return formulationToolchain(
      applyPurl(
        {
          type: "platform",
          name: "composer",
          version: token,
          cpe: `cpe:2.3:a:getcomposer:composer:${token}:*:*:*:*:*:*:*`,
        },
        tryBuildPurl({ type: "generic", name: "composer", version: token }),
      ),
    );
  }
  recordToolProbeFailure(
    "composer",
    "php",
    COMPOSER_CMD,
    output
      ? "The composer version probe did not print a stable Composer version."
      : undefined,
  );
  return undefined;
}

/**
 * Method to run a swift command
 *
 * @param {String} dir Working directory
 * @param {Array} args Command arguments
 * @returns Object containing swift details
 */
export function runSwiftCommand(dir, args) {
  return getCommandOutput(SWIFT_CMD, dir, args);
}

/**
 * Collect toolchain information components for the current environment.
 *
 * Probes the working directory for java, dotnet, python, node, gcc, rust, go,
 * ruby, php and composer toolchains and returns one component per detected
 * tool.
 *
 * @param {string} dir Working directory to inspect
 * @param {Object} [options] CLI options, which decide whether the project's
 *   own toolchain files may choose the tools that run
 * @returns {Object[]} Array of toolchain component objects; empty when nothing is detected
 */
export function collectEnvInfo(dir, options = undefined) {
  // Version managers pick the toolchain from files in the working directory.
  // rust-toolchain.toml can name an absolute toolchain path and global.json
  // can name SDK paths, so unless the project's tooling may run, the probes
  // run outside the scanned project and report the toolchains installed on
  // the host.
  if (!isProjectToolingAllowed(options)) {
    dir = getTmpDir();
  }
  const infoComponents = [];
  let cmp = collectJavaInfo(dir);
  if (cmp) {
    infoComponents.push(cmp);
  }
  cmp = collectDotnetInfo(dir);
  if (cmp) {
    infoComponents.push(cmp);
  }
  cmp = collectPythonInfo(dir);
  if (cmp) {
    infoComponents.push(cmp);
  }
  cmp = collectNodeInfo(dir);
  if (cmp) {
    infoComponents.push(cmp);
  }
  cmp = collectGccInfo(dir);
  if (cmp) {
    infoComponents.push(cmp);
  }
  cmp = collectRustInfo(dir);
  if (cmp) {
    infoComponents.push(cmp);
  }
  cmp = collectGoInfo(dir);
  if (cmp) {
    infoComponents.push(cmp);
  }
  cmp = collectRubyInfo(dir);
  if (cmp) {
    infoComponents.push(cmp);
    cmp = collectRubyGemsInfo(dir);
    if (cmp) {
      infoComponents.push(cmp);
    }
    cmp = collectBundlerInfo(dir);
    if (cmp) {
      infoComponents.push(cmp);
    }
  }
  cmp = collectPhpInfo(dir);
  if (cmp) {
    infoComponents.push(cmp);
  }
  cmp = collectComposerInfo(dir);
  if (cmp) {
    infoComponents.push(cmp);
  }
  return infoComponents;
}

/**
 * Longest a toolchain version probe may run. A `--version` call answers in
 * well under a second; a tool that sets itself up on first use, such as
 * dotnet or gem in a fresh home directory, or one that waits on a prompt,
 * must not hold up a scan for the general spawn timeout.
 */
export const VERSION_PROBE_TIMEOUT_MS = 60000;

/**
 * Run a toolchain version probe with VERSION_PROBE_TIMEOUT_MS as its limit.
 *
 * A probe that fails gives no output. Its text is then an error message, not
 * a version: `dotnet --version` under a global.json that pins an SDK the host
 * lacks exits with an error and lists every installed SDK, which would
 * otherwise become the version of the dotnet component in the formulation.
 *
 * Only the standard output is read unless the caller asks for more, because
 * that is where the probed tools print their answer. Standard error carries a
 * tool's log, which a successful probe can write too and which the scanned
 * project and the environment shape: npm reads the project's .npmrc, where
 * `heading=${NPM_TOKEN}` puts the value of that variable in front of every
 * log line.
 *
 * @param {string} cmd Command to execute
 * @param {string} dir Working directory
 * @param {string[]} args Arguments
 * @param {Object} [options] extra getCommandOutput options, such as
 * `includeStderr` for a tool that answers on standard error
 * @returns {string|undefined} Output of the command, or undefined when it
 * could not run or exited with a non-zero status
 */
const probeCommandOutput = (cmd, dir, args, options = {}) =>
  getCommandOutput(cmd, dir, args, {
    includeStderr: false,
    ...options,
    requireSuccess: true,
    timeout: VERSION_PROBE_TIMEOUT_MS,
  });

/**
 * Execute any command to retrieve the output
 *
 * @param {*} cmd Command to execute
 * @param {*} dir working directory
 * @param {*} args arguments
 * @param {Object} [options] extra options merged into spawnSync (e.g. env),
 * plus `requireSuccess`, which gives undefined for a command that exits with
 * a non-zero status, and `includeStderr`, which joins the command's standard
 * error into the result (the default). With `includeStderr` false only the
 * standard output is returned, so text a command writes to standard error
 * cannot reach a parser of its output. `onTruncated`, a function, is called
 * when the output reached `maxBuffer`, and the output read until then is
 * returned.
 * @returns {string|undefined} Output of the command, or undefined when it
 * could not run or printed nothing
 */
const getCommandOutput = (cmd, dir, args, options = {}) => {
  const {
    requireSuccess = false,
    includeStderr = true,
    onTruncated,
    ...spawnOverrides
  } = options;
  let commandToUse = cmd;
  // If the command includes space, automatically move it to the front of the args.
  if (cmd?.trim().includes(" ")) {
    const tmpA = cmd.split(" ");
    commandToUse = tmpA.shift();
    if (args?.length && tmpA.length) {
      args = tmpA.concat(args);
    }
  }
  if (DEBUG_MODE) {
    if (dir) {
      if (safeExistsSync(join(dir, commandToUse))) {
        console.warn(
          `SECURE MODE: Found ${commandToUse} inside ${dir}. This command will not be executed.`,
        );
        return undefined;
      }
      console.log(`Executing ${commandToUse} in ${dir}`);
    } else {
      console.log(`Executing ${commandToUse}`);
    }
  }
  const result = safeSpawnSync(commandToUse, args, {
    cwd: dir,
    shell: isWin,
    maxBuffer: MAX_BUFFER * 2,
    ...spawnOverrides,
  });
  // Output longer than maxBuffer ends the command with ENOBUFS. A caller that
  // asked for it gets the output read so far.
  const truncated =
    typeof onTruncated === "function" && result.error?.code === "ENOBUFS";
  if (truncated) {
    onTruncated();
  }
  if (requireSuccess && !truncated && (result.error || result.status !== 0)) {
    return undefined;
  }
  const stdout = result.stdout ? result.stdout.toString() : "";
  if (!includeStderr) {
    return stdout.trim() || undefined;
  }
  const stderr = result.stderr ? result.stderr.toString() : "";
  return `${stdout}\n${stderr}`.trim() || undefined;
};

/**
 * Method to check if sdkman is available.
 */
export function isSdkmanAvailable() {
  let isSdkmanSetup =
    ["SDKMAN_DIR", "SDKMAN_CANDIDATES_DIR"].filter(
      (v) =>
        readEnvironmentVariable(v) &&
        safeExistsSync(readEnvironmentVariable(v)),
    ).length >= 1;
  if (!isSdkmanSetup && safeExistsSync(join(homedir(), ".sdkman", "bin"))) {
    process.env.SDKMAN_DIR = join(homedir(), ".sdkman");
    process.env.SDKMAN_CANDIDATES_DIR = join(
      homedir(),
      ".sdkman",
      "candidates",
    );
    isSdkmanSetup = true;
  }
  return isSdkmanSetup;
}

/**
 * Method to check if nvm is available.
 */
export function isNvmAvailable() {
  const result = safeSpawnSync(readEnvironmentVariable("SHELL") || "bash", [
    "-i",
    "-c",
    readEnvironmentVariable("NVM_CMD") || "nvm",
  ]);
  return result.status === 0;
}

/**
 * Method to check if a given sdkman tool is installed and available.
 *
 * @param {String} toolType Tool type such as java, gradle, maven etc.
 * @param {String} toolName Tool name with version. Eg: 22.0.2-tem
 *
 * @returns {Boolean} true if the tool is available. false otherwise.
 */
export function isSdkmanToolAvailable(toolType, toolName) {
  toolName = getSdkmanToolFullname(toolName);
  let isToolAvailable =
    readEnvironmentVariable("SDKMAN_CANDIDATES_DIR") &&
    safeExistsSync(
      join(
        readEnvironmentVariable("SDKMAN_CANDIDATES_DIR"),
        toolType,
        toolName,
        "bin",
      ),
    );
  if (
    !isToolAvailable &&
    safeExistsSync(
      join(homedir(), ".sdkman", "candidates", toolType, toolName, "bin"),
    )
  ) {
    process.env.SDKMAN_CANDIDATES_DIR = join(
      homedir(),
      ".sdkman",
      "candidates",
    );
    isToolAvailable = true;
  }
  return isToolAvailable;
}

/**
 * The last lines of what a failed `sdk install` printed, with credentials
 * redacted, so the reason reaches the user: sdkman prints `curl: Failed to
 * open /opt/.sdkman/tmp/...` when its directory is not writable and
 * `Stop! java 17.0.20-tem is not available` for an unknown version.
 *
 * @param {Object} result spawn result
 * @returns {string} up to a dozen lines, or an empty string
 */
function sdkmanFailureOutput(result) {
  const lines = [result?.error?.message, result?.stderr, result?.stdout]
    .filter(Boolean)
    .flatMap((text) => redactPackageManagerOutput(`${text}`).split(/\r?\n/))
    // sdkman's progress bars and ANSI color codes carry no reason
    .map((line) =>
      line
        // biome-ignore lint/suspicious/noControlCharactersInRegex: strips ANSI colors
        .replace(/\u001b\[[0-9;]*[A-Za-z]/g, "")
        .trim(),
    )
    .filter(
      (line) =>
        line &&
        !/^[#=\-\s%]+$/.test(line) &&
        // The interactive shell's own notices about a missing terminal
        !/^bash: (?:cannot set terminal process group|no job control)/.test(
          line,
        ),
    );
  return lines.slice(-12).join("\n").slice(-1500);
}

/**
 * Say why a sdkman install failed, and which tool the scan will use instead.
 * For a JDK the active java is identified, and the requested-versus-used
 * mismatch goes to the tool ledger.
 *
 * @param {string} toolType sdkman candidate, such as java
 * @param {string} toolName requested version identifier
 * @param {Object} result spawn result of the install
 * @param {string} [dir] working directory for the probe of the active java
 */
function reportSdkmanInstallFailure(toolType, toolName, result, dir) {
  console.log("Unable to install", toolType, toolName, "due to below errors.");
  const output = sdkmanFailureOutput(result);
  if (output) {
    console.log(output);
  }
  const candidates =
    readEnvironmentVariable("SDKMAN_CANDIDATES_DIR") ||
    join(homedir(), ".sdkman", "candidates");
  let writable = true;
  try {
    accessSync(candidates, constants.W_OK);
  } catch {
    writable = false;
  }
  if (!writable) {
    console.log(
      `The sdkman candidates directory ${candidates} is not writable by the current user, so sdkman cannot install ${toolType} ${toolName}. Run cdxgen as a user that owns it, or make the directory writable.`,
    );
  }
  let usedDescription = "";
  let used;
  if (toolType === "java") {
    used = resolveJavaIdentity(dir || getTmpDir());
    if (used) {
      usedDescription = `${used.vendor.label} ${used.version}${used.build ? `+${used.build}` : ""}${used.home ? ` at ${used.home}` : ""}`;
      console.log(
        `The scan continues with the active ${usedDescription} instead of ${toolName}.`,
      );
    }
  }
  recordLedgerEvent(LEDGER_EVENT_KINDS.TOOL_MISMATCH, {
    ecosystem: toolType === "java" ? "java" : toolType,
    tool: toolType,
    wanted: toolName,
    ...(used ? { found: used.version } : {}),
    source: "sdkman",
    detail: `sdkman could not install ${toolType} ${toolName}${writable ? "" : ` because ${candidates} is not writable`}${usedDescription ? `; the scan used ${usedDescription}` : ""}.`,
  });
}

// The parts of an sdkman installation that sdk only reads. A per-user overlay
// links them and keeps its own writable copies of the rest.
const SDKMAN_READ_ONLY_PARTS = ["bin", "src", "ext", "etc"];

/**
 * Whether a directory exists and the current user can write to it.
 *
 * @param {string} directory Directory path
 * @returns {boolean}
 */
function isWritableDirectory(directory) {
  try {
    accessSync(directory, constants.W_OK);
    return statSync(directory).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Prepare a per-user sdkman overlay, for a sdkman installation the current
 * user cannot write to, such as the read-only /opt/.sdkman of the cdxgen
 * image. The overlay links sdkman's own bin, src, ext and etc directories,
 * copies its small `var` directory, and holds its own candidates, tmp and
 * archives, so `sdk install` writes only there and the installed candidates
 * under the original stay read-only.
 *
 * @param {string} sdkmanDir The sdkman installation, with bin/sdkman-init.sh
 * @param {string[]} locations Directories to try for the overlay, in order
 * @returns {string|undefined} The overlay directory, or undefined when
 *   sdkman is missing or no location can be written
 */
export function prepareSdkmanOverlay(sdkmanDir, locations) {
  if (!sdkmanDir || !safeExistsSync(join(sdkmanDir, "bin", "sdkman-init.sh"))) {
    return undefined;
  }
  for (const location of locations) {
    try {
      safeMkdirSync(location, { recursive: true });
      if (!isWritableDirectory(location)) {
        continue;
      }
      for (const part of ["candidates", "tmp", "archives"]) {
        safeMkdirSync(join(location, part), { recursive: true });
      }
      for (const part of SDKMAN_READ_ONLY_PARTS) {
        const target = join(location, part);
        if (!safeExistsSync(target) && safeExistsSync(join(sdkmanDir, part))) {
          symlinkSync(join(sdkmanDir, part), target);
        }
      }
      if (
        !safeExistsSync(join(location, "var")) &&
        safeExistsSync(join(sdkmanDir, "var"))
      ) {
        cpSync(join(sdkmanDir, "var"), join(location, "var"), {
          recursive: true,
          dereference: false,
        });
      }
      safeMkdirSync(join(location, "var"), { recursive: true });
      return location;
    } catch {
      // try the next location
    }
  }
  return undefined;
}

/**
 * Install a sdkman candidate into the per-user overlay and activate it: the
 * home of the tool is set to the overlay's copy and its bin directory goes
 * first on the PATH. SDKMAN_CANDIDATES_DIR keeps naming the original, so the
 * candidates installed there stay in use. Where the overlay cannot be made or
 * the install fails, the reason is printed and false returned.
 *
 * @param {string} toolType sdkman candidate, such as java
 * @param {string} toolName exact version identifier
 * @param {string} [dir] working directory for the probe of the active java
 * @returns {boolean} true when the tool is installed and active
 */
function installIntoSdkmanOverlay(toolType, toolName, dir) {
  const sdkmanDir =
    readEnvironmentVariable("SDKMAN_DIR") || join(homedir(), ".sdkman");
  const overlay = prepareSdkmanOverlay(
    sdkmanDir,
    [
      readEnvironmentVariable("CDXGEN_SDKMAN_OVERLAY_DIR"),
      join(homedir(), ".cdxgen", "sdkman"),
      join(getTmpDir(), "cdxgen-sdkman-overlay"),
    ].filter(Boolean),
  );
  if (!overlay) {
    reportSdkmanInstallFailure(
      toolType,
      toolName,
      {
        stderr: `No writable place for a per-user sdkman overlay was found, and ${sdkmanDir} is read-only.`,
      },
      dir,
    );
    return false;
  }
  const toolHome = join(overlay, "candidates", toolType, toolName);
  if (!safeExistsSync(join(toolHome, "bin"))) {
    console.log(
      "About to install",
      toolType,
      toolName,
      "into the per-user sdkman overlay",
      overlay,
    );
    // The interactive shell reads startup files that may set SDKMAN_DIR, so
    // the overlay is exported again after them, and sdkman is initialised
    // from it. The paths travel in the environment, never in the command.
    const result = safeSpawnSync(
      readEnvironmentVariable("SHELL") || "bash",
      [
        "-i",
        "-c",
        `export SDKMAN_DIR="$CDXGEN_SDKMAN_OVERLAY" SDKMAN_CANDIDATES_DIR="$CDXGEN_SDKMAN_OVERLAY/candidates" && source "$SDKMAN_DIR/bin/sdkman-init.sh" && echo -e "no" | sdk install ${toolType} ${toolName}`,
      ],
      {
        cwd: getTmpDir(),
        env: { ...process.env, CDXGEN_SDKMAN_OVERLAY: overlay },
      },
    );
    if (
      result.status === 1 ||
      result.error ||
      !safeExistsSync(join(toolHome, "bin"))
    ) {
      reportSdkmanInstallFailure(toolType, toolName, result, dir);
      return false;
    }
  }
  process.env[`${toolType.toUpperCase()}_HOME`] = toolHome;
  console.log(`${toolType.toUpperCase()}_HOME`, "set to", toolHome);
  const binDir = join(toolHome, "bin");
  if (!readEnvironmentVariable("PATH")?.includes(binDir)) {
    process.env.PATH = `${binDir}${delimiter}${process.env.PATH}`;
  }
  return true;
}

/**
 * Method to install and use a given sdkman tool.
 *
 * @param {String} toolType Tool type such as java, gradle, maven etc.
 * @param {String} toolName Tool name with version. Eg: 22.0.2-tem
 * @param {String} [dir] Working directory the active java is probed in when
 *   the install fails
 *
 * @returns {Boolean} true if the tool is available. false otherwise.
 */
export function installSdkmanTool(toolType, toolName, dir) {
  if (isWin) {
    return false;
  }
  toolName = getSdkmanToolFullname(toolName);
  // The version is interpolated into an interactive shell command, so reject
  // any identifier that is not a single safe token before spawning.
  if (
    !/^[a-z][a-z0-9-]*$/.test(`${toolType}`) ||
    !isValidSdkmanVersion(toolName)
  ) {
    console.log(
      `Unable to install ${toolType} with an invalid version identifier '${toolName}'. Use exact sdkman version identifiers such as '3.9.9' or '21.0.7-tem'.`,
    );
    return false;
  }
  let result;
  if (!isSdkmanToolAvailable(toolType, toolName)) {
    const candidatesDir =
      readEnvironmentVariable("SDKMAN_CANDIDATES_DIR") ||
      join(homedir(), ".sdkman", "candidates");
    if (!isWritableDirectory(candidatesDir)) {
      return installIntoSdkmanOverlay(toolType, toolName, dir);
    }
    let installDir = "";
    if (readEnvironmentVariable("SDKMAN_CANDIDATES_DIR")) {
      installDir = join(
        readEnvironmentVariable("SDKMAN_CANDIDATES_DIR"),
        toolType,
      );
    }
    console.log("About to install", toolType, toolName, installDir);
    // sdkman unpacks the archive into the working directory, which for a scan
    // is the project, so the install runs from the temporary directory.
    result = safeSpawnSync(
      readEnvironmentVariable("SHELL") || "bash",
      [
        "-i",
        "-c",
        `echo -e "no" | sdk install ${toolType} ${toolName} ${installDir}`.trim(),
      ],
      { cwd: getTmpDir() },
    );
    if (DEBUG_MODE) {
      if (result.stdout) {
        console.log(redactPackageManagerOutput(result.stdout));
      }
      if (result.stderr) {
        console.log(redactPackageManagerOutput(result.stderr));
      }
    }
    // `sdk install` can fail without a non-zero status, so the candidate
    // directory is the final word.
    if (
      result.status === 1 ||
      result.error ||
      !isSdkmanToolAvailable(toolType, toolName)
    ) {
      reportSdkmanInstallFailure(toolType, toolName, result, dir);
      return false;
    }
  }
  const toolUpper = toolType.toUpperCase();
  // Set process env variables
  if (readEnvironmentVariable(`${toolUpper}_HOME`)?.includes("current")) {
    process.env[`${toolUpper}_HOME`] = process.env[`${toolUpper}_HOME`].replace(
      "current",
      toolName,
    );
    console.log(
      `${toolUpper}_HOME`,
      "set to",
      readEnvironmentVariable(`${toolUpper}_HOME`),
    );
  } else if (
    readEnvironmentVariable("SDKMAN_CANDIDATES_DIR") &&
    safeExistsSync(
      join(
        readEnvironmentVariable("SDKMAN_CANDIDATES_DIR"),
        toolType,
        toolName,
      ),
    )
  ) {
    process.env[`${toolUpper}_HOME`] = join(
      readEnvironmentVariable("SDKMAN_CANDIDATES_DIR"),
      toolType,
      toolName,
    );
    console.log(
      `${toolUpper}_HOME`,
      "set to",
      readEnvironmentVariable(`${toolUpper}_HOME`),
    );
  } else {
    console.log(
      "Directory",
      join(
        readEnvironmentVariable("SDKMAN_CANDIDATES_DIR"),
        toolType,
        toolName,
      ),
      "is not found",
    );
  }
  const toolCurrentBin = join(toolType, "current", "bin");
  if (readEnvironmentVariable("PATH").includes(toolCurrentBin)) {
    process.env.PATH = process.env.PATH.replace(
      toolCurrentBin,
      join(toolType, toolName, "bin"),
    );
  } else if (readEnvironmentVariable("SDKMAN_CANDIDATES_DIR")) {
    const fullToolBinDir = join(
      readEnvironmentVariable("SDKMAN_CANDIDATES_DIR"),
      toolType,
      toolName,
      "bin",
    );
    if (!readEnvironmentVariable("PATH")?.includes(fullToolBinDir)) {
      process.env.PATH = `${fullToolBinDir}${delimiter}${process.env.PATH}`;
    }
  }
  return true;
}

/**
 * Method to check if a given nvm tool is installed and available.
 *
 * @param {String} toolName Tool name with version. Eg: 22.0.2-tem
 *
 * @returns {String} path of nvm if present, otherwise false
 */
export function getNvmToolDirectory(toolName) {
  const resultWhichNode = safeSpawnSync(
    readEnvironmentVariable("SHELL") || "bash",
    ["-i", "-c", `nvm which ${toolName}`],
  );
  if (DEBUG_MODE) {
    if (resultWhichNode.stdout) {
      console.log(redactPackageManagerOutput(resultWhichNode.stdout));
    }
    if (resultWhichNode.stderr) {
      console.log(redactPackageManagerOutput(resultWhichNode.stderr));
    }
  }
  if (resultWhichNode.status !== 0) {
    return;
  }
  // An interactive shell without a controlling terminal writes job control
  // notices to stderr, so only stdout can tell us whether nvm resolved the
  // version. Startup files may also print banners, hence the last path line.
  const nodePath = (resultWhichNode.stdout || "")
    .toString()
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.startsWith("/"))
    .pop();
  if (!nodePath) {
    return;
  }

  return dirname(nodePath);
}

/**
 * Method to return nvm tool path
 *
 * @param {String} toolVersion Tool name with version. Eg: 22.0.2-tem
 *
 * @returns {String} path of the tool if not found installs and then returns paths. false if encounters an error.
 */
export function getOrInstallNvmTool(toolVersion) {
  const nvmNodePath = getNvmToolDirectory(toolVersion);
  if (!nvmNodePath) {
    // nvm couldn't directly use toolName so maybe needs to be installed
    const resultInstall = safeSpawnSync(
      readEnvironmentVariable("SHELL") || "bash",
      ["-i", "-c", `nvm install ${toolVersion}`],
    );

    if (DEBUG_MODE) {
      if (resultInstall.stdout) {
        console.log(redactPackageManagerOutput(resultInstall.stdout));
      }
      if (resultInstall.stderr) {
        console.log(redactPackageManagerOutput(resultInstall.stderr));
      }
    }

    if (resultInstall.status !== 0) {
      // There was some problem install the tool
      // output has already been printed out
      return false;
    }
    const nvmNodePath = getNvmToolDirectory(toolVersion);
    if (nvmNodePath) {
      return nvmNodePath;
    }
    return false;
  }
  return nvmNodePath;
}

/**
 * Retrieve sdkman tool full name
 */
function getSdkmanToolFullname(toolName) {
  return SDKMAN_JAVA_TOOL_ALIASES[toolName] || toolName;
}

/**
 * Method to check if rbenv is available.
 *
 * @returns {Boolean} true if rbenv is available. false otherwise.
 */
export function isRbenvAvailable() {
  let result = safeSpawnSync(readEnvironmentVariable("SHELL") || "bash", [
    "-i",
    "-c",
    `${readEnvironmentVariable("RBENV_CMD") || "rbenv"} --version`,
  ]);
  if (result.status !== 0) {
    result = safeSpawnSync(
      readEnvironmentVariable("RBENV_CMD") || "rbenv",
      ["--version"],
      {
        shell: isWin,
      },
    );
    return result.status === 0;
  }
}

// Upper bound for a Ruby version name, so an oversized token from a scanned
// project cannot reach rbenv.
const MAX_RUBY_VERSION_LENGTH = 64;

/**
 * Validates a Ruby version name before it is handed to rbenv, joined below
 * `$RBENV_ROOT/versions`, or used as a `docker.io/ruby` image tag. Accepts the
 * names MRI releases use, such as `3.3.6`, `3.4.0-preview1`, `2.6.0-dev` or
 * `1.8.7-p374`: the name must be a single token that starts with a digit and
 * contains only digits, ascii letters, dots, hyphens and plus signs, with
 * every separator followed by an alphanumeric character. A path separator,
 * `..`, whitespace or a leading `-` never matches, so the value can neither
 * name a file for `rbenv install` nor walk out of the versions directory.
 *
 * @param {string} rubyVersion Candidate Ruby version name
 * @returns {boolean} True when the name is safe to pass to rbenv
 */
export function isValidRubyVersionName(rubyVersion) {
  return (
    typeof rubyVersion === "string" &&
    rubyVersion.length > 0 &&
    rubyVersion.length <= MAX_RUBY_VERSION_LENGTH &&
    /^\d+(?:[-.+][0-9A-Za-z]+)*$/.test(rubyVersion)
  );
}

/**
 * Returns the rbenv binary directory for the given Ruby version.
 * Respects the `RBENV_ROOT` environment variable when set; otherwise falls back
 * to `~/.rbenv/versions/<rubyVersion>/bin`.
 *
 * @param {string} rubyVersion Ruby version string (e.g. `"3.2.2"`)
 * @returns {string} Absolute path to the rbenv bin directory for that version
 */
export function rubyVersionDir(rubyVersion) {
  return readEnvironmentVariable("RBENV_ROOT")
    ? join(
        readEnvironmentVariable("RBENV_ROOT"),
        "versions",
        rubyVersion,
        "bin",
      )
    : join(homedir(), ".rbenv", "versions", rubyVersion, "bin");
}

/**
 * Perform bundle install using Ruby container images. Not working cleanly yet.
 *
 * @param rubyVersion Ruby version
 * @param cdxgenGemHome Gem Home
 * @param filePath Path
 */
export function bundleInstallWithDocker(rubyVersion, cdxgenGemHome, filePath) {
  // The version becomes the image tag, so it must be a single safe token.
  if (!isValidRubyVersionName(rubyVersion)) {
    console.log(
      `Unable to perform bundle install with an invalid Ruby version '${rubyVersion}'. Use exact versions such as 3.3.6 or 3.4.0-preview1.`,
    );
    return false;
  }
  const ociCmd = readEnvironmentVariable("DOCKER_CMD") || "docker";
  const ociArgs = [
    "run",
    "--rm",
    "-e",
    "GEM_HOME=/gems",
    "-v",
    `/tmp:${getTmpDir()}:rw`,
    "-v",
    `${filePath}:/app:rw`,
    "-v",
    `${cdxgenGemHome}:/gems:rw`,
    "-w",
    "/app",
    "-it",
    `docker.io/ruby:${rubyVersion}`,
    "bash",
    "-c",
    "bundle",
    "install",
  ];
  console.log(`Performing bundle install with: ${ociCmd}`);
  // The container's own output is a diagnostic. Inheriting stdout would let it
  // interleave with the BOM document when the caller asked for `-o -`, so the
  // child's stdout is pointed at the diagnostic stream instead.
  const result = safeSpawnSync(ociCmd, ociArgs, {
    shell: isWin,
    stdio: ["inherit", diagnosticStream, "inherit"],
  });
  if (result.error || result.status !== 0) {
    return false;
  }
  if (safeExistsSync(join(filePath, "Gemfile.lock"))) {
    console.log(
      "Gemfile.lock was generated successfully. Thank you for trying this feature!",
    );
  }
  return result.status === 0;
}

/**
 * Install a particular ruby version using rbenv.
 *
 * @param rubyVersion Ruby version to install
 * @param filePath File path
 */
export function installRubyVersion(rubyVersion, filePath) {
  // The version is an rbenv argument and a directory name below the rbenv
  // root, so reject anything that is not a single version token before
  // spawning.
  if (!isValidRubyVersionName(rubyVersion)) {
    if (rubyVersion) {
      console.log(
        `Unable to install Ruby with an invalid version '${rubyVersion}'. Use exact versions such as 3.3.6 or 3.4.0-preview1.`,
      );
    }
    return { fullToolBinDir: undefined, status: false };
  }
  const existingRuby = collectRubyInfo(filePath);
  if (isRubyVersionActive(existingRuby, rubyVersion)) {
    return { fullToolBinDir: undefined, status: true };
  }
  const fullToolBinDir = rubyVersionDir(rubyVersion);
  if (safeExistsSync(fullToolBinDir)) {
    const result = safeSpawnSync(
      readEnvironmentVariable("RBENV_CMD") || "rbenv",
      ["local", rubyVersion],
      {
        shell: isWin,
      },
    );
    if (result.error || result.status !== 0) {
      if (result.stdout) {
        console.log(redactPackageManagerOutput(result.stdout));
      }
      if (result.stderr) {
        console.log(redactPackageManagerOutput(result.stderr));
      }
      recordLedgerEvent(LEDGER_EVENT_KINDS.COMMAND_FAILED, {
        ecosystem: "ruby",
        tool: "rbenv",
        command: `rbenv local ${rubyVersion}`,
        exitCode: typeof result.status === "number" ? result.status : undefined,
        detail: `Selecting Ruby ${rubyVersion} with rbenv local did not succeed.`,
        outputExcerpt: commandOutputText(result),
      });
    }
    if (result.status === 0) {
      return { fullToolBinDir, status: true };
    }
  }
  // Check if we're trying to install Ruby 1.x or 2.x
  if (rubyVersion.startsWith("1.")) {
    recordDegradation("ruby.version.unsupported-host", {
      ecosystem: "ruby",
      tool: "ruby",
      impact: "transitive-deps",
      wanted: rubyVersion,
      detail:
        "Building Ruby 1.x on this host is unsupported; a matching legacy container image is required to build this project.",
    });
    console.log(
      `Ruby version ${rubyVersion} requires very old versions of Linux such as debian:8. Consider using the container image "ghcr.io/cdxgen/debian-ruby18:master" to build the application first and then invoke cdxgen with the arguments "--lifecycle pre-build".`,
    );
    console.log("The below install step is likely to fail.");
  } else if (
    rubyVersion.startsWith("2.") &&
    readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true"
  ) {
    recordDegradation("ruby.build-deps.missing", {
      ecosystem: "ruby",
      tool: "ruby",
      impact: "transitive-deps",
      wanted: rubyVersion,
      detail:
        "Building Ruby 2.x on this host requires development libraries that are not installed.",
    });
    console.log(
      `Installing Ruby version ${rubyVersion} requires specific development libraries. Consider using the custom container image "ghcr.io/cdxgen/cdxgen-debian-ruby26:v13" instead.`,
    );
    console.log("The below install step is likely to fail.");
  }
  console.log(
    `Attempting to install Ruby ${rubyVersion} using rbenv. This might take a while ...`,
  );
  if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") === "true") {
    console.log(
      `To speed up this step, use bind mounts. Example: "--mount type=bind,src=/tmp/rbenv,dst=/root/.rbenv/versions/${rubyVersion}"`,
    );
  }
  recordLedgerEvent(LEDGER_EVENT_KINDS.COMMAND_ATTEMPTED, {
    ecosystem: "ruby",
    tool: "rbenv",
    command: `rbenv install ${rubyVersion}`,
    detail: `Installing Ruby ${rubyVersion} with rbenv.`,
  });
  const result = safeSpawnSync(
    readEnvironmentVariable("RBENV_CMD") || "rbenv",
    ["install", rubyVersion],
    {
      shell: isWin,
    },
  );
  if (result.error || result.status !== 0) {
    recordLedgerEvent(LEDGER_EVENT_KINDS.COMMAND_FAILED, {
      ecosystem: "ruby",
      tool: "rbenv",
      command: `rbenv install ${rubyVersion}`,
      exitCode: typeof result.status === "number" ? result.status : undefined,
      detail: `The rbenv install of Ruby ${rubyVersion} did not succeed.`,
      outputExcerpt: commandOutputText(result),
    });
    if (result.stdout) {
      console.log(redactPackageManagerOutput(result.stdout));
    }
    if (result.stderr) {
      console.log(redactPackageManagerOutput(result.stderr));
    }
    if (isMac) {
      console.log(
        "Try running the commands `sudo xcode-select --install` followed by `xcodebuild -runFirstLaunch`.",
      );
      console.log(
        "TIP: Run the command `brew info ruby` and follow the instructions to set the environment variables sLDFLAGS, CPPFLAGS, and PKG_CONFIG_PATH.",
      );
    }
    if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") === "true") {
      console.log(
        "Are there any devel packages that could be included in the cdxgen container image to avoid these errors? Start a discussion thread here: https://github.com/cdxgen/cdxgen/discussions",
      );
    } else {
      console.log(
        `TIP: Try using the custom container image "ghcr.io/cdxgen/cdxgen-debian-ruby34" with the argument "-t ruby${rubyVersion}"`,
      );
    }
  }
  return { fullToolBinDir, status: result.status === 0 };
}

/**
 * Method to install bundler using gem.
 *
 * @param rubyVersion Ruby version
 * @param bundlerVersion Bundler version
 */
export function installRubyBundler(rubyVersion, bundlerVersion) {
  if (!isValidRubyVersionName(rubyVersion)) {
    return false;
  }
  const minRubyVersion = "3.1.0";
  let bundlerWarningShown = false;
  if (!bundlerVersion && compareLoose(rubyVersion, minRubyVersion) === -1) {
    console.log(
      `Default installation for bundler requires Ruby >= ${minRubyVersion}. Attempting to detect and install an older version of bundler for Ruby ${rubyVersion}.`,
    );
    bundlerWarningShown = true;
  }
  const fullToolBinDir = rubyVersionDir(rubyVersion);
  if (safeExistsSync(fullToolBinDir)) {
    const gemInstallArgs = ["install", "bundler"];
    if (bundlerVersion) {
      gemInstallArgs.push("-v");
      gemInstallArgs.push(bundlerVersion);
    }
    if (!bundlerWarningShown) {
      if (bundlerVersion) {
        console.log(
          `Installing bundler ${bundlerVersion} using ${join(fullToolBinDir, "gem")}`,
        );
      } else {
        console.log(
          `Installing bundler using ${join(fullToolBinDir, "gem")} ${gemInstallArgs.join(" ")}`,
        );
      }
    }
    const result = safeSpawnSync(join(fullToolBinDir, "gem"), gemInstallArgs, {
      shell: isWin,
    });
    if (bundlerWarningShown) {
      if (result.stderr?.includes("Try installing it with")) {
        const oldBundlerVersion = result.stderr
          .split("`\n")[0]
          .split("Try installing it with `")
          .pop()
          .split(" ")
          .pop()
          .replaceAll("`", "");
        if (/^\d+/.test(oldBundlerVersion)) {
          console.log(
            `The last version of bundler to support your Ruby & RubyGems was ${oldBundlerVersion}. cdxgen will now attempt to install this version.`,
          );
          return installRubyBundler(rubyVersion, oldBundlerVersion);
        }
      }
    } else {
      if (result.error || result.status !== 0) {
        if (result.stdout) {
          console.log(redactPackageManagerOutput(result.stdout));
        }
        if (result.stderr) {
          console.log(redactPackageManagerOutput(result.stderr));
        }
      }
      return result.status === 0;
    }
  }
  return false;
}

/**
 * Method to perform bundle install
 *
 * @param cdxgenGemHome cdxgen Gem home
 * @param rubyVersion Ruby version
 * @param bundleCommand Bundle command to use
 * @param basePath working directory
 *
 * @returns {boolean} true if the install was successful. false otherwise.
 */
export function performBundleInstall(
  cdxgenGemHome,
  rubyVersion,
  bundleCommand,
  basePath,
) {
  if (arch() !== "x64") {
    console.log(
      `INFO: Many Ruby packages have limited support for ${arch()} architecture. Run the cdxgen container image with --platform=linux/amd64 for best experience.`,
    );
  }
  let installArgs = ["install"];
  if (readEnvironmentVariable("BUNDLE_INSTALL_ARGS")) {
    installArgs = installArgs.concat(
      readEnvironmentVariable("BUNDLE_INSTALL_ARGS").split(" "),
    );
  }
  const gemFileLock = join(basePath, "Gemfile.lock");
  console.log(
    `Invoking ${bundleCommand} ${installArgs.join(" ")} from ${basePath} with GEM_HOME ${cdxgenGemHome}. Please wait ...`,
  );
  recordLedgerEvent(LEDGER_EVENT_KINDS.COMMAND_ATTEMPTED, {
    ecosystem: "ruby",
    tool: "bundler",
    command: `${bundleCommand} ${installArgs.join(" ")}`,
    path: basePath,
    detail: "Installing the project dependencies with bundler.",
  });
  let result = safeSpawnSync(bundleCommand, installArgs, {
    shell: isWin,
    cwd: basePath,
    env: {
      ...process.env,
      GEM_HOME: cdxgenGemHome,
    },
  });
  if (result.error || result.status !== 0) {
    recordLedgerEvent(LEDGER_EVENT_KINDS.COMMAND_FAILED, {
      ecosystem: "ruby",
      tool: "bundler",
      command: `${bundleCommand} ${installArgs.join(" ")}`,
      path: basePath,
      exitCode: typeof result.status === "number" ? result.status : undefined,
      detail: "The bundle install did not succeed.",
      outputExcerpt: commandOutputText(result),
    });
    let pythonWarningShown = false;
    let rubyVersionWarningShown = false;
    if (
      result?.stderr?.includes("requires python 2 to be installed") ||
      result?.stdout?.includes("requires python 2 to be installed")
    ) {
      pythonWarningShown = true;
      console.log(
        "A native module requires python 2 to be installed. Please install python 2.7.18 from https://www.python.org/downloads/release/python-2718/.",
      );
      console.log(
        "NOTE: Python 2.7.x has now reached end-of-life. Python 2.7.18, is the FINAL RELEASE of Python 2.7.x. It will no longer be supported or updated. You should stop using this project in production and decommission immediately.",
      );
      console.log(
        "Further, the project might need older versions of gcc and other build tools which might not be readily available in this environment.",
      );
      if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") === "true") {
        console.log(
          "cdxgen container images do not bundle Python 2. Run cdxgen in cli mode to proceed with the SBOM generation.",
        );
      }
      console.log(
        "Alternatively, ensure Gemfile.lock is present locally and invoke cdxgen with the argument `--lifecycle pre-build`.",
      );
    }
    if (
      result?.stderr?.includes("Running `bundle update ") ||
      result?.stdout?.includes("Running `bundle update ")
    ) {
      console.log(
        "Gemfile.lock appears to be outdated. Attempting automated update.",
      );
      const packageToUpdate = result.stderr
        .split("Running `bundle update ")
        .pop()
        .split("`")[0];
      let updateArgs = ["update"];
      if (packageToUpdate?.length && !packageToUpdate.includes(" ")) {
        updateArgs.push(packageToUpdate);
      }
      if (readEnvironmentVariable("BUNDLE_UPDATE_ARGS")) {
        updateArgs = updateArgs.concat(
          readEnvironmentVariable("BUNDLE_UPDATE_ARGS").split(" "),
        );
      }
      console.log(`${bundleCommand}`);
      recordLedgerEvent(LEDGER_EVENT_KINDS.COMMAND_ATTEMPTED, {
        ecosystem: "ruby",
        tool: "bundler",
        command: `${bundleCommand} ${updateArgs.join(" ")}`,
        path: basePath,
        detail: "Updating the outdated lockfile with bundler.",
      });
      result = safeSpawnSync(bundleCommand, updateArgs, {
        shell: isWin,
        cwd: basePath,
        env: {
          ...process.env,
          GEM_HOME: cdxgenGemHome,
        },
      });
      if (result.error || result.status !== 0) {
        recordLedgerEvent(LEDGER_EVENT_KINDS.COMMAND_FAILED, {
          ecosystem: "ruby",
          tool: "bundler",
          command: `${bundleCommand} ${updateArgs.join(" ")}`,
          path: basePath,
          exitCode:
            typeof result.status === "number" ? result.status : undefined,
          detail: "The bundle update did not succeed.",
          outputExcerpt: commandOutputText(result),
        });
        console.log("------------");
        if (result.stdout) {
          console.log(redactPackageManagerOutput(result.stdout));
        }
        if (result.stderr) {
          console.log(redactPackageManagerOutput(result.stderr));
        }
        console.log("------------");
      }
      return result.status === 0;
    }
    if (
      result?.stderr?.includes("Your Ruby version is ") ||
      result?.stdout?.includes("Your Ruby version is ")
    ) {
      console.log(
        "This project requires a specific version of Ruby. The version requirements can be found in the error message below.",
      );
      rubyVersionWarningShown = true;
    }
    if (result?.stderr?.includes("requires rubygems version")) {
      console.log(
        "This project requires a specific version of RubyGems. To do this, the existing version must be uninstalled followed by installing the required version. `sudo gem uninstall rubygems-update -v <existing version>` and then `sudo gem install rubygems-update -v <required version>`.",
      );
      rubyVersionWarningShown = true;
      if (safeExistsSync(gemFileLock)) {
        console.log("Run `bundle install` command to troubleshoot the build.");
      } else {
        console.log(
          "Try building this project directly and set the environment variable CDXGEN_GEM_HOME with the gems directory. Look for any Dockerfile or CI workflow files for information regarding the exact version of Ruby, RubyGems, Bundler needed to build this project.",
        );
      }
      if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") === "true") {
        console.log(
          "TIP: Create your own container image by using an existing Ruby base image from here: https://github.com/cdxgen/cdxgen/tree/master/ci/images/debian",
        );
      }
    }
    if (result?.stderr?.includes("Bundler cannot continue")) {
      console.log(
        'Bundle install is unable to continue due to a dependency resolution and build issue. Running bundle install without certain groups might work in such instances. Try running cdxgen with the environment variable `BUNDLE_INSTALL_ARGS`. Example: to skip `test` group, set the variable `"BUNDLE_INSTALL_ARGS=--without test"`',
      );
      console.log(
        "NOTE: The generated SBOM would be incomplete with this workaround.",
      );
    }
    if (result?.stderr?.includes("Target architecture x64 is only supported")) {
      console.log(
        "A gem native extension requires x64/amd64 architecture. Run the cdxgen container image with the argument '--platform=linux/amd64'.",
      );
    }
    if (
      !pythonWarningShown &&
      (result?.stderr?.includes("Failed to build gem native extension") ||
        result?.stderr?.includes("Gem::Ext::BuildError"))
    ) {
      console.log(
        "Bundler failed to build some gem native extension(s). Carefully review the below error to install any required development libraries.",
      );
    }
    console.log("------------");
    if (result.stdout) {
      console.log(redactPackageManagerOutput(result.stdout));
    }
    if (result.stderr) {
      console.log(redactPackageManagerOutput(result.stderr));
    }
    console.log("------------");
    if (
      readEnvironmentVariable("CDXGEN_IN_CONTAINER") === "true" &&
      !rubyVersionWarningShown
    ) {
      console.log(
        "Are there any devel packages that could be included in the cdxgen container image to avoid these errors? Start a discussion thread here: https://github.com/cdxgen/cdxgen/discussions",
      );
      console.log("------------");
    } else if (rubyVersion) {
      console.log(
        `TIP: Try using the custom container image "ghcr.io/cdxgen/cdxgen-debian-ruby34" with the argument "-t ruby${rubyVersion}".`,
      );
    } else {
      console.log(
        `TIP: Try invoking cdxgen with a Ruby version type. With the custom container image "ghcr.io/cdxgen/cdxgen-debian-ruby34", you can pass the argument "-t ruby<version>". Example: "-t ruby3.3.6"`,
      );
    }
  }
  return result.status === 0;
}

/**
 * Validates if a git ref name is safe to use in commands.
 *
 * @param {string} refName The git ref name to check
 * @returns {boolean} True if the ref name is safe, false otherwise
 */
function isSafeRef(refName) {
  if (!refName || typeof refName !== "string") {
    return false;
  }
  if (refName.startsWith("-")) {
    return false;
  }
  return /^[A-Za-z0-9._/@+-]+$/.test(refName);
}

// Upper bound for the commit window so a caller-supplied count cannot blow up
// the git invocation.
const MAX_GIT_LOG_COUNT = 100000;

/**
 * Coerce a caller-supplied commit count into a safe, bounded positive integer.
 * The result is always a plain integer, so it can never carry shell
 * metacharacters into the (potentially shell-invoked, on Windows) git command.
 *
 * @param {*} maxCount Requested commit count (may be any type)
 * @param {number} [fallback] Default when the value is missing/invalid
 * @returns {number} A positive integer in [1, MAX_GIT_LOG_COUNT]
 */
function safeGitLogCount(maxCount, fallback = 20) {
  const n = Number.parseInt(maxCount, 10);
  if (!Number.isInteger(n) || n <= 0) {
    return fallback;
  }
  return Math.min(n, MAX_GIT_LOG_COUNT);
}

/**
 * Validates that a commit-ish (hash or ref) is safe to place in a git command.
 * Reuses the ref charset (alphanumerics, `._/@+-`, no leading `-`), which also
 * covers hex object names and symbolic refs such as `HEAD`.
 *
 * @param {string} commitish Commit hash or ref
 * @returns {boolean} True when safe to use as a git argument
 */
function isSafeCommitish(commitish) {
  return isSafeRef(commitish);
}

/**
 * Retrieves the commit logs for a git repo with detailed author, committer, parents, signatures, and body.
 *
 * @param {string} dir Repo directory
 * @param {number} maxCount Maximum number of commits to retrieve
 * @returns {Array<Object>} Array of detailed commit objects
 */
export function gitLogCommitsDetailed(dir, maxCount = 20) {
  const count = safeGitLogCount(maxCount);
  const output = execGitCommand(dir, [
    "log",
    "-n",
    `${count}`,
    "--encoding=UTF-8",
    "--format=%H%n%an%n%ae%n%cn%n%ce%n%P%n%G?%n%B%x00",
  ]);
  if (!output) {
    return [];
  }
  const commits = [];
  const parts = output.split("\0");
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) {
      continue;
    }
    // Only the seven fields before the message are split into lines.
    const lines = trimmed.split("\n", 7);
    if (lines.length < 7) {
      continue;
    }
    const hash = lines[0]?.trim();
    const authorName = lines[1]?.trim() || "";
    const authorEmail = lines[2]?.trim() || "";
    const committerName = lines[3]?.trim() || "";
    const committerEmail = lines[4]?.trim() || "";
    const parents = lines[5]?.trim() ? lines[5].trim().split(/\s+/) : [];
    const signatureStatus = lines[6]?.trim() || "N";
    const message = trimmed.slice(lines.join("\n").length + 1).trim();

    // Check if Signed-off-by trailer is present
    const hasSignedOff = /signed-off-by:/i.test(message);

    if (isObjectId(hash)) {
      commits.push({
        hash,
        authorName,
        authorEmail,
        committerName,
        committerEmail,
        parents,
        signatureStatus,
        message,
        hasSignedOff,
      });
    }
  }
  return commits;
}

/**
 * Determines whether a path looks like a test/spec file, using path-segment and
 * filename patterns rather than a naive substring match (which would flag files
 * such as `src/attestation.js` or `contest.py`).
 *
 * @param {string} filePath Repo-relative file path
 * @returns {boolean} True if the path is a test/spec source file
 */
function isTestPath(filePath) {
  if (!filePath) {
    return false;
  }
  return (
    /(^|\/)(tests?|specs?|__tests__|__mocks__|testing)\//i.test(filePath) ||
    /(^|\/)(test|spec)_[^/]+$/i.test(filePath) ||
    /[._-](test|spec|tests|specs)\.[A-Za-z0-9]+$/i.test(filePath)
  );
}

/**
 * Determines whether a path is a CI/build/script file where a bare `|| true`
 * suppression is a meaningful quality-gate-weakening signal.
 *
 * @param {string} filePath Repo-relative file path
 * @returns {boolean} True if the path is a CI/build/script file
 */
function isCiOrScriptPath(filePath) {
  if (!filePath) {
    return false;
  }
  return (
    filePath.includes(".github/workflows") ||
    /(^|\/)\.gitlab-ci\.yml$/i.test(filePath) ||
    /(^|\/)(Makefile|makefile|Justfile)$/.test(filePath) ||
    /\.(sh|bash|bat|ps1|mk)$/i.test(filePath) ||
    filePath.endsWith("package.json") ||
    /(azure-pipelines|\.circleci\/|Jenkinsfile|\.drone|bitbucket-pipelines)/i.test(
      filePath,
    )
  );
}

/**
 * High-signal quality-gate weakening tokens. These are conservative on purpose:
 * they only match constructs that intentionally silence failures or bypass
 * verification, to keep the false-positive rate low for ordinary refactors.
 */
const CI_WEAKENING_PATTERNS = [
  /continue-on-error\s*:\s*true/i,
  /--no-verify\b/,
  /HUSKY\s*=\s*0/,
  /--ignore-scripts\b/,
  /pytest\.mark\.skip\b/,
];

/**
 * Rename limit (`-l`) for the git show of a commit. To find renames git
 * compares the content of each removed file with that of each added file, by
 * default up to 1000 x 1000 pairs per commit, and a small pack can hold a
 * history of commits that fill this matrix.
 */
const GIT_DIFF_RENAME_LIMIT = 100;

/**
 * Runs a git show on a commit hash and analyzes the diff for test-file
 * deletions and quality-gate-weakening changes (e.g. `|| true`,
 * `continue-on-error: true`, `--no-verify`). Detection is intentionally
 * conservative to avoid false positives from ordinary refactors.
 *
 * @param {string} dir Repo directory
 * @param {string} commitHash Commit hash to analyze
 * @returns {Object} Commit diff analysis results
 */
export function gitCommitDiffAnalysis(dir, commitHash) {
  const empty = {
    testFilesDeleted: [],
    weakeningTokens: [],
    touchedFiles: [],
    addedLinesCount: 0,
    deletedLinesCount: 0,
  };
  // Reject anything that is not a safe commit-ish (hex hash or ref); this keeps
  // shell metacharacters and option-like values out of the git argument.
  if (!isSafeCommitish(commitHash)) {
    return empty;
  }
  // --no-ext-diff / --no-textconv block .gitattributes-driven external diff and
  // textconv drivers (arbitrary shell commands) from an untrusted repo.
  // --submodule=short stops `diff.submodule=diff` from starting a nested
  // `git diff` inside a submodule, which would run without those two options.
  // -l bounds the inexact rename detection and takes precedence over a
  // diff.renameLimit in the repo config. Past the limit git still pairs the
  // files that moved unchanged and reports the others as removed and added.
  // A longer patch is read up to MAX_GIT_OUTPUT_BYTES, so its line counts
  // are then lower bounds.
  let truncated = false;
  const output = execGitCommand(
    dir,
    [
      "show",
      "--no-ext-diff",
      "--no-textconv",
      "--submodule=short",
      `-l${GIT_DIFF_RENAME_LIMIT}`,
      commitHash,
    ],
    {
      onTruncated: () => {
        truncated = true;
      },
    },
  );
  if (!output) {
    return empty;
  }

  const testFilesDeleted = [];
  const weakeningTokens = [];
  const touchedFiles = [];
  let addedLinesCount = 0;
  let deletedLinesCount = 0;

  // Parse the diff
  const lines = output.split("\n");
  if (truncated) {
    // The last line was cut in the middle.
    lines.pop();
  }
  let currentFile = "";
  let currentFileIsTest = false;
  let currentFileIsCi = false;

  for (const line of lines) {
    // Check file headers
    if (line.startsWith("diff --git ")) {
      currentFile = "";
      currentFileIsTest = false;
      currentFileIsCi = false;
      const parts = line.split(" ");
      if (parts.length >= 4) {
        let file = parts[2];
        if (file.startsWith("a/")) {
          file = file.substring(2);
        }
        touchedFiles.push(file);
        currentFile = file;
        currentFileIsTest = isTestPath(file);
        currentFileIsCi = isCiOrScriptPath(file);
      }
    } else if (line.startsWith("--- a/")) {
      const oldFile = line.substring(6).trim();
      if (!currentFile) {
        currentFile = oldFile;
        currentFileIsTest = isTestPath(oldFile);
        currentFileIsCi = isCiOrScriptPath(oldFile);
      }
    } else if (line.startsWith("+++ /dev/null") && currentFileIsTest) {
      // Whole test file removed
      testFilesDeleted.push(currentFile);
    } else if (line.startsWith("+") && !line.startsWith("+++")) {
      addedLinesCount++;
      // Quality-gate weakening tokens are only meaningful inside CI/build/script
      // config files. Matching them in arbitrary source or docs produces false
      // positives (e.g. a linter's own rule set, or documentation that merely
      // mentions `--no-verify`), so they are scoped to CI/script files.
      if (currentFileIsCi) {
        const addedContent = line.substring(1);
        if (
          CI_WEAKENING_PATTERNS.some((re) => re.test(addedContent)) ||
          /\|\|\s*true\b/.test(addedContent)
        ) {
          weakeningTokens.push(addedContent.trim());
        }
      }
    } else if (line.startsWith("-") && !line.startsWith("---")) {
      deletedLinesCount++;
    }
  }

  return {
    testFilesDeleted,
    weakeningTokens,
    touchedFiles,
    addedLinesCount,
    deletedLinesCount,
  };
}

/**
 * Retrieves the git-ai notes metadata for recent commits.
 *
 * @param {string} dir Repo directory
 * @param {Object} [options] Options for note retrieval
 * @param {string} [options.ref] Notes reference path (defaults to refs/notes/ai)
 * @param {number} [options.maxCount] Maximum commits to scan (defaults to 20)
 * @returns {Array<Object>} Array of note objects { hash, note }
 */
export function gitAiNotes(dir, options = {}) {
  const ref = options.ref || "refs/notes/ai";
  const maxCount = safeGitLogCount(options.maxCount);

  if (!isSafeRef(ref)) {
    return [];
  }

  const output = execGitCommand(dir, [
    "log",
    "-n",
    `${maxCount}`,
    `--notes=${ref}`,
    "--encoding=UTF-8",
    "--format=%H%n%N%x00",
  ]);

  if (!output) {
    return [];
  }

  const notes = [];
  const parts = output.split("\0");
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) {
      continue;
    }
    const newlineIdx = trimmed.indexOf("\n");
    let hash = "";
    let noteContent = "";
    if (newlineIdx === -1) {
      hash = trimmed;
    } else {
      hash = trimmed.substring(0, newlineIdx).trim();
      noteContent = trimmed.substring(newlineIdx + 1).trim();
    }

    if (isObjectId(hash) && noteContent) {
      notes.push({ hash, note: noteContent });
    }
  }
  return notes;
}

// Revert/hotfix/rollback intent in a commit subject. Scoped to the subject line
// (not the full body) to avoid matching commits that merely discuss a revert.
const REVERT_HOTFIX_RE = /\b(?:revert|roll[- ]?back|hot[- ]?fix)\b/i;

/**
 * Retrieves recent commits whose subject indicates a revert, hotfix, or
 * rollback. Bounded to the same recency window as the other collectors — unlike
 * `git log --grep`, which traverses the entire history looking for matches.
 *
 * @param {string} dir Repo directory
 * @param {number} maxCount Maximum number of recent commits to scan
 * @returns {Array<Object>} Array of { hash, message } revert/hotfix commits
 */
export function gitRevertsAndHotfixes(dir, maxCount = 20) {
  const count = safeGitLogCount(maxCount);
  const output = execGitCommand(dir, [
    "log",
    "-n",
    `${count}`,
    "--encoding=UTF-8",
    "--format=%H%n%B%x00",
  ]);

  if (!output) {
    return [];
  }

  const entries = [];
  const parts = output.split("\0");
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) {
      continue;
    }
    // Only the hash and the subject are split off; the message stays one
    // string.
    const newlineIdx = trimmed.indexOf("\n");
    const hash = (
      newlineIdx === -1 ? trimmed : trimmed.substring(0, newlineIdx)
    ).trim();
    const message =
      newlineIdx === -1 ? "" : trimmed.substring(newlineIdx + 1).trim();
    const subjectEnd = message.indexOf("\n");
    const subject =
      subjectEnd === -1 ? message : message.substring(0, subjectEnd);
    if (isObjectId(hash) && REVERT_HOTFIX_RE.test(subject)) {
      entries.push({ hash, message });
    }
  }
  return entries;
}

// process.versions keys whose configure flag is named differently.
const NODE_SHARED_FLAG_NAMES = {
  ares: "cares",
  libffi: "ffi",
  llhttp: "http_parser",
  uv: "libuv",
};

/**
 * Whether the running Node.js links a bundled dependency as a shared library,
 * from the `node_shared_<name>` configure variables it reports.
 *
 * @param {string} name key of process.versions
 * @param {Object} [variables] configure variables, process.config.variables
 *   by default
 * @returns {string|undefined} `shared`, `bundled`, or undefined when the build
 *   does not say
 */
export function nodeComponentLinkage(
  name,
  variables = globalThis.process?.config?.variables,
) {
  const flag = `node_shared_${NODE_SHARED_FLAG_NAMES[name] || name}`;
  if (!variables || !(flag in variables)) {
    return undefined;
  }
  const value = variables[flag];
  return value === true || value === "true" ? "shared" : "bundled";
}

/**
 * Get information about the runtime.
 *
 * @returns {Object} Object containing the name and version of the runtime
 */
export function getRuntimeInformation() {
  const runtimeInfo = {};
  if (isDeno) {
    runtimeInfo.runtime = "Deno";
    runtimeInfo.version = globalThis.Deno.version.deno;
  } else if (isBun) {
    runtimeInfo.runtime = "Bun";
    runtimeInfo.version = globalThis.Bun.version;
  } else if (isNode) {
    runtimeInfo.runtime = "Node.js";
    runtimeInfo.version = globalThis.process.versions.node;
    const report = readRuntimeReport();
    const nodeSourceUrl = report?.header?.release?.sourceUrl;
    // Collect the bundled components in node.js
    if (report?.header?.componentVersions) {
      const nodeBundledComponents = [];
      for (const [name, version] of Object.entries(
        report.header.componentVersions,
      )) {
        if (name === "node") {
          continue;
        }
        const bundledPurl = tryBuildPurl({
          type: "generic",
          name,
          version: version || null,
        });
        // A distro or Homebrew build links some of these as shared libraries
        // (`configure --shared-brotli`); the version is then the shared
        // library's, and updating Node.js alone does not update it.
        const linkage = nodeComponentLinkage(name);
        const apkg = {
          name,
          version,
          description:
            linkage === "shared"
              ? `Linked by Node.js ${runtimeInfo.version} as a shared library`
              : `Bundled with Node.js ${runtimeInfo.version}`,
          type: "library",
          scope: "excluded",
          ...(linkage
            ? { properties: [{ name: "cdx:node:linkage", value: linkage }] }
            : {}),
        };
        applyPurl(apkg, bundledPurl);
        if (nodeSourceUrl) {
          apkg.externalReferences = [
            {
              url: nodeSourceUrl,
              type: "source-distribution",
              comment: "Node.js release url",
            },
          ];
        }
        nodeBundledComponents.push(apkg);
      }
      if (nodeBundledComponents.length) {
        runtimeInfo.components = nodeBundledComponents;
      }
    }
    if (report?.sharedObjects) {
      const osSharedObjects = [];
      for (const aso of report.sharedObjects) {
        const name = basename(aso);
        if (name === "node" || name.toLowerCase() === "node.exe") {
          continue;
        }
        const apkg = {
          name,
          type: "library",
          scope: "excluded",
        };
        // The absolute library path belongs in the purl subpath, which is
        // relative by definition: a leading slash or a Windows drive makes the
        // purl invalid, and names like libstdc++.so.6 need percent-encoding.
        // The path is also the only thing distinguishing two libraries that
        // share a basename, so it has to reach the bom-ref too;
        // `pkg:generic/${name}` collided.
        applyPurl(
          apkg,
          tryBuildPurl({
            type: "generic",
            name,
            subpath: aso
              ? String(aso)
                  .replaceAll("\\", "/")
                  .replace(/^[A-Za-z]:/, "")
                  .replace(/^\/+/, "")
              : null,
          }),
        );
        osSharedObjects.push(apkg);
      }
      if (osSharedObjects.length) {
        // Append rather than assign: the bundled-component list built above is
        // stored in the same property and was being silently discarded.
        runtimeInfo.components = [
          ...(runtimeInfo.components ?? []),
          ...osSharedObjects,
        ];
      }
    }
  } else {
    runtimeInfo.runtime = "Unknown";
    runtimeInfo.version = "N/A";
  }

  // The runtime hosting the cdxgen run is part of the report's
  // reproducibility context, so it is recorded alongside the scanned tools.
  const runtimeTools = { Deno: "deno", Bun: "bun", "Node.js": "node" };
  const runtimeTool = runtimeTools[runtimeInfo.runtime];
  if (runtimeTool && runtimeInfo.version && runtimeInfo.version !== "N/A") {
    recordLedgerEvent(LEDGER_EVENT_KINDS.TOOL_RESOLVED, {
      ecosystem: "generic",
      tool: runtimeTool,
      found: runtimeInfo.version,
      source: "runtime",
      detail:
        "The runtime hosting this cdxgen run, recorded for report reproducibility.",
    });
  }
  return runtimeInfo;
}

/**
 * Checks for dangerous Unicode characters that could enable homograph attacks
  if (zeroWidthChars.test(str)) {
    return true;
  }

  // Check for control characters (except common ones like \n, \r, \t)
  const controlChars = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/;
  return controlChars.test(str);
}
// biome-ignore-end lint/suspicious/noControlCharactersInRegex: validation

/**
 * Get version and runtime information
 */
export function retrieveCdxgenVersion() {
  const packageJsonAsString = readFileSync(
    join(dirNameStr, "package.json"),
    "utf-8",
  );
  const packageJson = JSON.parse(packageJsonAsString);

  const runtimeInfo = getRuntimeInformation();

  return `\x1b[1mCycloneDX Generator ${packageJson.version}\x1b[0m\nRuntime: ${runtimeInfo.runtime}, Version: ${runtimeInfo.version}`;
}

/**
 * Retrieve the version of the cdxgen plugins binary package from package.json.
 *
 * Reads the local package.json and searches the `optionalDependencies` for a package
 * whose name starts with `@cdxgen/cdxgen-plugins-bin`, returning its declared version.
 *
 * @returns {string|undefined} Version string of the plugins binary package, or undefined if not found
 */
export function retrieveCdxgenPluginVersion() {
  const packageJsonAsString = readFileSync(
    join(dirNameStr, "package.json"),
    "utf-8",
  );
  const packageJson = JSON.parse(packageJsonAsString);
  for (const adepName of Object.keys(packageJson.optionalDependencies || {})) {
    if (adepName.startsWith("@cdxgen/cdxgen-plugins-bin")) {
      return packageJson.optionalDependencies[adepName];
    }
  }
  return undefined;
}
