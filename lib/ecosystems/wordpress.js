import { basename, isAbsolute, join, relative, resolve } from "node:path";

import {
  readScanFileHead,
  readScanFileText,
  realPathWithin,
} from "../core/boundedFile.js";
import { recordDegradation } from "../core/buildLedger.js";
import { getAllFiles } from "../core/fs.js";
import { trimComponents } from "../inventory/depsUtils.js";
import { buildWordPressPurl } from "../inventory/purl.js";

/**
 * Plugin and theme directories read per site. Single-file plugins have the same
 * limit of their own.
 */
export const MAX_WORDPRESS_DIRECTORIES = 5000;

// The bytes get_file_data() reads for the headers of a plugin or a theme.
const HEADER_BYTES = 8 * 1024;

const MAX_VERSION_FILE_BYTES = 64 * 1024;

const MAX_DESCRIPTION_LENGTH = 200;

const VERSION_PATTERN = /^[0-9][A-Za-z0-9.+_-]{0,63}$/;

const SLUG_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

// Matched against one trimmed line.
const WP_VERSION_PATTERN = /^\$wp_version\s*=\s*(['"])([^'"]*)\1\s*;/;

const CONTENT_FILES =
  "{plugins/*.php,plugins/*/*.php,mu-plugins/*.php,themes/*/style.css}";

/**
 * Read one header of a plugin or theme file the way WordPress does in
 * get_file_data(): the header may follow spaces, tabs, `/`, `*`, `#`, `@` or
 * an opening PHP tag on its line, its name is matched without regard to case,
 * a trailing comment or PHP closing tag is not part of the value, and the
 * first line naming the header decides.
 *
 * @param {string} text Start of the file
 * @param {string} name Header name, such as `Version`
 * @returns {string} The value, or an empty string
 */
export function readWordPressHeader(text, name) {
  const wanted = `${name}:`.toLowerCase();
  for (const line of String(text).replaceAll("\r", "\n").split("\n")) {
    let at = 0;
    while (line[at] === " " || line[at] === "\t") {
      at++;
    }
    at = line.slice(at, at + 5).toLowerCase() === "<?php" ? at + 5 : 0;
    while (at < line.length && " \t/*#@".includes(line[at])) {
      at++;
    }
    if (line.slice(at, at + wanted.length).toLowerCase() !== wanted) {
      continue;
    }
    let value = line.slice(at + wanted.length);
    for (const terminator of ["*/", "?>"]) {
      const end = value.indexOf(terminator);
      if (end !== -1) {
        value = value.slice(0, end);
      }
    }
    return value.trim();
  }
  return "";
}

/**
 * Read the version a `wp-includes/version.php` assigns to `$wp_version`,
 * without running any PHP.
 *
 * @param {string} text File content
 * @returns {string|undefined} The version, when it looks like one
 */
export function readWordPressCoreVersion(text) {
  for (const rawLine of String(text).replaceAll("\r", "\n").split("\n")) {
    // A comment line starts with its marker, so the pattern cannot match it.
    const match = WP_VERSION_PATTERN.exec(rawLine.trim());
    if (match) {
      return usableVersion(match[2]);
    }
  }
  return undefined;
}

function usableVersion(value) {
  return VERSION_PATTERN.test(value) ? value : undefined;
}

function usableSlug(value) {
  return SLUG_PATTERN.test(value) ? value.toLowerCase() : undefined;
}

function compareText(left, right) {
  if (left === right) {
    return 0;
  }
  return left < right ? -1 : 1;
}

/**
 * The directory that holds the scanned one for containment and for relative
 * names: the root filesystem of an image or rootfs scan, else the scanned
 * directory.
 */
function scannedRoot(path, options) {
  const imageDir = options.allLayersExplodedDir;
  if (!imageDir) {
    return resolve(path);
  }
  const inside = relative(resolve(imageDir), resolve(path));
  return isAbsolute(inside) || inside.split(/[\\/]/)[0] === ".."
    ? resolve(path)
    : resolve(imageDir);
}

// Read a file of the scanned tree. wp-config.php holds credentials, so it is
// not opened, whether it is named directly or through a link.
function readSiteFile(reader, file, maxBytes, root) {
  const real = realPathWithin(file, root);
  if (!real || basename(real).toLowerCase() === "wp-config.php") {
    return undefined;
  }
  return reader(real, maxBytes, root);
}

function findFiles(path, pattern, options, root) {
  return getAllFiles(path, pattern, options, root)
    .map((file) => ({
      file,
      segments: relative(resolve(path), file).split(/[\\/]/),
    }))
    .sort((a, b) => compareText(a.segments.join("/"), b.segments.join("/")));
}

function findCores(path, options, root) {
  const cores = [];
  for (const { file, segments } of findFiles(
    path,
    "**/wp-includes/version.php",
    options,
    root,
  )) {
    const dirSegments = segments.slice(0, -2);
    // A copy of core inside a plugin or a theme is not an installed site.
    if (dirSegments.some((segment) => segment.toLowerCase() === "wp-content")) {
      continue;
    }
    cores.push({ file, directory: dirSegments.join("/").toLowerCase() });
  }
  return cores;
}

/**
 * Group the plugin and theme files below each content directory. A content
 * directory is a `wp-content`, or the `app` directory of a Bedrock site, which
 * sits beside the `wp` directory that holds core.
 */
function findContentDirectories(path, options, root, cores) {
  // Scanning a wp-content directory itself: every name is relative to it, and
  // one nested inside a plugin is not another content directory.
  const isContentDirectory =
    basename(resolve(path)).toLowerCase() === "wp-content";
  const coreDirectories = new Set(cores.map((core) => core.directory));
  const isContent = (segment, index, segments) => {
    const name = segment.toLowerCase();
    return (
      name === "wp-content" ||
      (name === "app" &&
        coreDirectories.has(
          [...segments.slice(0, index), "wp"].join("/").toLowerCase(),
        ))
    );
  };
  const matches = findFiles(
    path,
    isContentDirectory ? CONTENT_FILES : `**/{wp-content,app}/${CONTENT_FILES}`,
    options,
    root,
  );
  const sites = new Map();
  for (const { file, segments } of matches) {
    const at = isContentDirectory ? -1 : segments.findIndex(isContent);
    if (at === -1 && !isContentDirectory) {
      continue;
    }
    const [area, entry, inner, ...rest] = segments.slice(at + 1);
    const areaName = area?.toLowerCase();
    const isFile = entry !== undefined && inner === undefined;
    const isInDirectory = inner !== undefined && !rest.length;
    let kind;
    let directory;
    if (areaName === "plugins" && (isFile || isInDirectory)) {
      kind = "plugin";
      directory = isInDirectory;
    } else if (areaName === "mu-plugins" && isFile) {
      kind = "plugin";
      directory = false;
    } else if (areaName === "themes" && isInDirectory) {
      kind = "theme";
      directory = true;
    } else {
      continue;
    }
    const contentDir = segments.slice(0, at + 1).join("/");
    let site = sites.get(contentDir);
    if (!site) {
      site = { directories: new Map(), files: new Map() };
      sites.set(contentDir, site);
    }
    const group = directory ? site.directories : site.files;
    const key = `${areaName}/${entry}`;
    let candidate = group.get(key);
    if (!candidate) {
      candidate = { kind, directory, entry, files: [] };
      group.set(key, candidate);
    }
    candidate.files.push(file);
  }
  return sites;
}

function withinBudget(candidates, contentDir, path) {
  const keys = [...candidates.keys()].sort(compareText);
  if (keys.length > MAX_WORDPRESS_DIRECTORIES) {
    recordDegradation("php.wordpress.budget-exhausted", {
      ecosystem: "php",
      impact: "components",
      path: join(path, contentDir),
      detail: `${keys.length} plugins and themes were found and ${MAX_WORDPRESS_DIRECTORIES} were read.`,
    });
  }
  return keys
    .slice(0, MAX_WORDPRESS_DIRECTORIES)
    .map((key) => candidates.get(key));
}

function wordPressComponent({ kind, slug, version, title, file, root }) {
  const purl = buildWordPressPurl({ kind, slug, version });
  if (!purl) {
    return undefined;
  }
  const properties = [{ name: "cdx:purl:proposedType", value: "wordpress" }];
  if (version) {
    properties.push({
      name: "cdx:php:appVersionSource",
      value: relative(root, file).split(/[\\/]/).join("/"),
    });
  }
  properties.push({ name: "internal:SrcFile", value: file });
  const component = {
    group: kind === "core" ? "wordpress" : `wordpress/${kind}`,
    name: kind === "core" ? "wordpress" : slug,
    type: kind === "core" ? "application" : "library",
    purl,
    "bom-ref": decodeURIComponent(purl),
    properties,
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          { technique: "manifest-analysis", confidence: 1, value: file },
        ],
      },
    },
  };
  if (version) {
    component.version = version;
  }
  if (title) {
    component.description = title.slice(0, MAX_DESCRIPTION_LENGTH);
  }
  return component;
}

// The component of one plugin or theme: the first of its files that declares
// the name header, preferring the file named after the directory.
function extensionComponent(candidate, root) {
  const { kind, directory, entry } = candidate;
  const isHello = !directory && entry.toLowerCase() === "hello.php";
  const slug = isHello
    ? "hello-dolly"
    : usableSlug(directory ? entry : entry.slice(0, -".php".length));
  if (!slug) {
    return undefined;
  }
  const preferred = `${slug}.php`;
  const files = [...candidate.files].sort(
    (a, b) =>
      Number(basename(b).toLowerCase() === preferred) -
        Number(basename(a).toLowerCase() === preferred) ||
      compareText(basename(a), basename(b)),
  );
  const nameHeader = kind === "theme" ? "Theme Name" : "Plugin Name";
  for (const file of files) {
    const head = readSiteFile(readScanFileHead, file, HEADER_BYTES, root);
    const title = head && readWordPressHeader(head, nameHeader);
    if (title) {
      return wordPressComponent({
        kind,
        slug,
        version: usableVersion(readWordPressHeader(head, "Version")),
        title,
        file,
        root,
      });
    }
  }
  return undefined;
}

/**
 * Find the WordPress core, plugins and themes installed below a directory,
 * from the files on disk. Handles the classic layout, Bedrock (core in
 * `web/wp`, content in `web/app`) and a `wp-content` directory without core.
 * No PHP is run and wp-config.php is never opened.
 *
 * Core is the component in the group `wordpress`; plugins are in
 * `wordpress/plugin` and themes in `wordpress/theme`. The same code found
 * twice at one version is one component with both files in its evidence.
 * Core without a readable version is left out; a plugin or theme without one
 * is listed without a version.
 *
 * @param {string} path Directory to search
 * @param {object} [options] CLI options; `exclude` and
 *   `allLayersExplodedDir` are honoured
 * @returns {object[]} CycloneDX components, ordered by where they were found
 */
export function findWordPressComponents(path, options = {}) {
  const root = scannedRoot(path, options);
  const components = [];
  const cores = findCores(path, options, root);
  for (const { file } of cores) {
    const text = readSiteFile(
      readScanFileText,
      file,
      MAX_VERSION_FILE_BYTES,
      root,
    );
    const version = text && readWordPressCoreVersion(text);
    if (version) {
      components.push(
        wordPressComponent({ kind: "core", version, file, root }),
      );
    }
  }
  const sites = findContentDirectories(path, options, root, cores);
  for (const contentDir of [...sites.keys()].sort(compareText)) {
    const { directories, files } = sites.get(contentDir);
    for (const group of [directories, files]) {
      for (const candidate of withinBudget(group, contentDir, path)) {
        components.push(extensionComponent(candidate, root));
      }
    }
  }
  return trimComponents(components.filter(Boolean));
}
