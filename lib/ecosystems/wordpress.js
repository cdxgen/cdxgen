import { basename, dirname, join, resolve, sep } from "node:path";

import { recordDegradation } from "../core/buildLedger.js";
import { getAllFiles, safeExistsSync, safeStatSync } from "../core/fs.js";
import { trimComponents } from "../inventory/depsUtils.js";
import { buildWordPressPurl, tryBuildPurl } from "../inventory/purl.js";
import {
  createApplicationComponent,
  phpCodeLines,
  readApplicationFile,
  readApplicationFileHead,
  scanRelativePath,
  validApplicationVersion,
} from "./phpApplicationFiles.js";

/**
 * Plugin and theme directories read per site. Single-file plugins have the same
 * limit of their own.
 */
export const MAX_WORDPRESS_DIRECTORIES = 5000;

// The bytes get_file_data() reads for the headers of a plugin or a theme.
const HEADER_BYTES = 8 * 1024;

const MAX_DESCRIPTION_LENGTH = 200;

const SLUG_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

// Matched against one line of code.
const WP_VERSION_PATTERN = /^\$wp_version\s*=\s*(['"])([^'"]*)\1\s*;/;

const CONTENT_FILES =
  "{plugins/*.php,plugins/*/*.php,mu-plugins/*.php,themes/*/style.css}";

// Below a directory: the core directory and the content directory of each
// layout. The classic one, Bedrock seen from its web directory, and Bedrock
// seen from the project that holds that directory.
const LAYOUTS = [
  { core: "", content: "wp-content" },
  { core: "wp", content: "app" },
  { core: "web/wp", content: "web/app" },
];

// Composer packages that hold WordPress core.
const CORE_PACKAGES = [
  ["johnpbloch", "wordpress-core"],
  ["roots", "wordpress-no-content"],
  ["roots", "wordpress-full"],
];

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
  for (const line of phpCodeLines(String(text))) {
    const match = WP_VERSION_PATTERN.exec(line);
    if (match) {
      return validApplicationVersion(match[2]);
    }
  }
  return undefined;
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

function isDirectory(path) {
  return Boolean(safeStatSync(path)?.isDirectory());
}

/**
 * The directories of a scanned path, up to two levels below it, that look like
 * the home of a WordPress site: the one holding `wp-includes`, the one holding
 * `wp-content`, and for a Bedrock core, in `wp` beside `app`, the directory
 * above it instead. A copy of core kept inside a plugin or a theme is not a
 * site.
 *
 * @param {string} scanPath Scanned path of an image or root filesystem
 * @param {object} options CLI options
 * @returns {string[]} Absolute directories
 */
export function findWordPressDirectories(scanPath, options) {
  const base = resolve(scanPath);
  const files = getAllFiles(
    base,
    `{,*/,*/*/}{wp-includes/version.php,wp-content/${CONTENT_FILES}}`,
    {
      ...options,
      includeNodeModulesDir: false,
      exclude: [...(options.exclude || []), "**/vendor/**"],
    },
  );
  const directories = new Set();
  for (const file of files) {
    const segments = scanRelativePath(base, file).split("/");
    const contentAt = segments.findIndex(
      (segment) => segment.toLowerCase() === "wp-content",
    );
    if (contentAt !== -1) {
      directories.add(join(base, ...segments.slice(0, contentAt)));
      continue;
    }
    const directory = join(base, ...segments.slice(0, -2));
    const parent = dirname(directory);
    const isBedrock =
      basename(directory).toLowerCase() === "wp" &&
      isDirectory(join(parent, "app"));
    directories.add(isBedrock ? parent : directory);
  }
  return [...directories].filter(
    (directory) => directory === base || directory.startsWith(`${base}${sep}`),
  );
}

// The plugin and theme files of one content directory, grouped into one
// candidate for each plugin or theme.
function findCandidates(directory, content, rootDir, options) {
  const prefix = content ? `${content}/` : "";
  const contentDir = content
    ? join(directory, ...content.split("/"))
    : directory;
  const files = getAllFiles(
    directory,
    `${prefix}${CONTENT_FILES}`,
    options,
    rootDir,
  )
    .map((file) => ({
      file,
      segments: scanRelativePath(contentDir, file).split("/"),
    }))
    .sort((a, b) => compareText(a.segments.join("/"), b.segments.join("/")));
  const directories = new Map();
  const singleFiles = new Map();
  for (const { file, segments } of files) {
    const [area, entry, inner] = segments;
    const areaName = area.toLowerCase();
    const kind = areaName === "themes" ? "theme" : "plugin";
    const inDirectory = inner !== undefined;
    const group = inDirectory ? directories : singleFiles;
    const key = `${areaName}/${entry}`;
    let candidate = group.get(key);
    if (!candidate) {
      candidate = { kind, inDirectory, entry, files: [] };
      group.set(key, candidate);
    }
    candidate.files.push(file);
  }
  return [directories, singleFiles].flatMap((group) =>
    withinBudget(group, contentDir),
  );
}

function withinBudget(candidates, contentDir) {
  const keys = [...candidates.keys()].sort(compareText);
  if (keys.length > MAX_WORDPRESS_DIRECTORIES) {
    recordDegradation("php.wordpress.budget-exhausted", {
      ecosystem: "php",
      impact: "components",
      path: contentDir,
      detail: `${keys.length} plugins and themes were found and ${MAX_WORDPRESS_DIRECTORIES} were read.`,
    });
  }
  return keys
    .slice(0, MAX_WORDPRESS_DIRECTORIES)
    .map((key) => candidates.get(key));
}

// The versions a Composer lock can give the release `version`: with a leading
// v, and for core also with the patch number some packages add to X.Y.
function lockVersions(version, isCore) {
  const versions = [version];
  if (isCore && version.split(".").length === 2 && !version.includes("-")) {
    versions.push(`${version}.0`);
  }
  return [...versions, ...versions.map((value) => `v${value}`)];
}

// The purls Composer knows a plugin, a theme or core by.
function composerPurls(kind, slug, version) {
  if (!version) {
    return [];
  }
  const packages =
    kind === "core"
      ? CORE_PACKAGES
      : [
          [`wpackagist-${kind}`, slug],
          [`wp-${kind}`, slug],
        ];
  return packages.flatMap(([namespace, name]) =>
    lockVersions(version, kind === "core")
      .map((value) =>
        tryBuildPurl({ type: "composer", namespace, name, version: value }),
      )
      .filter(Boolean),
  );
}

function wordPressComponent({ kind, slug, version, title, file, rootDir }) {
  const purl = buildWordPressPurl({ kind, slug, version });
  if (!purl) {
    return undefined;
  }
  const source = scanRelativePath(rootDir, file);
  return {
    ...createApplicationComponent({
      purl,
      group: kind === "core" ? "wordpress" : `wordpress/${kind}`,
      name: kind === "core" ? "wordpress" : slug,
      type: kind === "core" ? "application" : "library",
      version,
      description: title?.slice(0, MAX_DESCRIPTION_LENGTH),
      versionSource: version ? source : undefined,
      location: source,
      properties: [{ name: "cdx:purl:proposedType", value: "wordpress" }],
    }),
    sameAs: composerPurls(kind, slug, version),
  };
}

// The component of one plugin or theme: the first of its files that declares
// the name header, preferring the file named after the directory.
function extensionComponent(candidate, rootDir) {
  const { kind, inDirectory, entry } = candidate;
  const isHello = !inDirectory && entry.toLowerCase() === "hello.php";
  const slug = isHello
    ? "hello-dolly"
    : usableSlug(inDirectory ? entry : entry.slice(0, -".php".length));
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
    const head = readApplicationFileHead(file, rootDir, HEADER_BYTES);
    const title = head && readWordPressHeader(head, nameHeader);
    if (title) {
      return wordPressComponent({
        kind,
        slug,
        version: validApplicationVersion(readWordPressHeader(head, "Version")),
        title,
        file,
        rootDir,
      });
    }
  }
  return undefined;
}

/**
 * Detect the WordPress site whose home is `directory`, from the files on disk:
 * the classic layout, Bedrock (core in `web/wp`, content in `web/app`), a
 * `wp-content` without core, and a `wp-content` directory scanned by itself.
 * No PHP is run and wp-config.php is never opened.
 *
 * Core is the component in the group `wordpress`; plugins are in
 * `wordpress/plugin` and themes in `wordpress/theme`. Core without a readable
 * version is left out; a plugin or theme without one is listed without a
 * version. `rootComponent` is set only when core was found.
 *
 * @param {string} directory Absolute directory
 * @param {string} rootDir Root of the scan
 * @param {object} [options] CLI options
 * @returns {object|undefined} A `DetectedApplication` of phpApplications.js
 */
export function detectWordPressApplication(directory, rootDir, options = {}) {
  const components = [];
  const candidates = [];
  let coreVersion;
  let versionSource;
  const layouts =
    basename(directory).toLowerCase() === "wp-content"
      ? [{ content: "" }]
      : LAYOUTS;
  for (const { core, content } of layouts) {
    const hasContent = isDirectory(join(directory, ...content.split("/")));
    if (core !== undefined) {
      const file = join(
        directory,
        ...core.split("/"),
        "wp-includes",
        "version.php",
      );
      // `app` and `wp` are common names, so Bedrock needs both of them.
      if (core && !(hasContent && safeExistsSync(file))) {
        continue;
      }
      const text = readApplicationFile(file, rootDir);
      const version = text && readWordPressCoreVersion(text);
      if (version) {
        coreVersion ??= version;
        versionSource ??= scanRelativePath(rootDir, file);
        components.push(
          wordPressComponent({ kind: "core", version, file, rootDir }),
        );
      }
    }
    if (hasContent) {
      candidates.push(...findCandidates(directory, content, rootDir, options));
    }
  }
  for (const candidate of candidates) {
    components.push(extensionComponent(candidate, rootDir));
  }
  const listed = components.filter(Boolean);
  if (!listed.length) {
    return undefined;
  }
  // The locks of the site: beside its home, in its content directory, and
  // above its home, where the project of a site in `web` or `public` is.
  const lockDirectories = [
    directory,
    ...layouts.map(({ content }) => join(directory, ...content.split("/"))),
    join(directory, "web"),
    dirname(directory),
  ];
  const application = {
    directory,
    name: "wordpress",
    components: trimComponents(listed).map((component) => ({
      ...component,
      sameAsDirectories: lockDirectories,
    })),
  };
  const purl =
    coreVersion &&
    tryBuildPurl({ type: "generic", name: "wordpress", version: coreVersion });
  if (purl) {
    application.version = coreVersion;
    application.versionSource = versionSource;
    application.rootComponent = {
      type: "application",
      group: "",
      name: "wordpress",
      version: coreVersion,
      purl,
      "bom-ref": decodeURIComponent(purl),
    };
  }
  return application;
}
