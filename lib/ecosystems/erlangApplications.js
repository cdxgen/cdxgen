// Reader of the compiled Erlang applications in a root filesystem.
//
// Every application of an Erlang system, whether it was written in Erlang,
// Elixir or Gleam, is a directory `<name>-<version>` or `<name>` with a resource
// file `ebin/<name>.app`. That file is an Erlang term,
// `{application, cowboy, [{vsn, "2.22.0"}, {applications, [kernel, ranch]}]}.`,
// which names the application, its version and the applications it needs. An
// `.ez` archive is a zip of such directories, and an escript can hold the same
// archive after a few lines of text, as rabbitmqctl and rebar3 do.
// https://www.erlang.org/doc/apps/kernel/app.html
// https://www.erlang.org/doc/apps/erts/escript_cmd.html
//
// The files come from a scanned image. They are read as text, with limits, and
// never evaluated. Only the properties named here are parsed, because the `env`
// of an application can hold any term.

import { closeSync, readSync } from "node:fs";
import { join } from "node:path";

import { openRegularFile, readRegularTextFile } from "../core/boundedFile.js";
import { listRootfsFiles } from "../core/rootfsFiles.js";
import { ui } from "../core/ui.js";
import { openZipArchive } from "../core/zipArchive.js";
import { applyPurl, tryBuildPurl } from "../inventory/purl.js";
import { describeInstalledPackages } from "./installedPackages.js";
import { parseErlangTerms } from "./parsers-rebar.js";

const MAX_APP_BYTES = 1024 * 1024;
const MAX_APPLICATIONS = 4096;
const MAX_ARCHIVES = 512;
const MAX_ARCHIVE_APP_BYTES = 8 * MAX_APP_BYTES;
const MAX_NAME_LENGTH = 255;
const MAX_ESCRIPT_HEAD_BYTES = 256;
const ESCRIPT_PATH = /(?:^|\/)(?:s?bin|escripts?)\/[^/.]+$|\.escript$/;
const WANTED_PROPERTY = /^\{\s*(?:vsn|description|applications)\s*,/;
const APP_FILE = /(?:^|\/)ebin\/([^/]+)\.app$/;
const VERSION = /^[0-9A-Za-z][0-9A-Za-z._+~-]{0,127}$/;
const OTP_VERSION = /^\d+(?:\.\d+){0,7}(?:-rc\d+)?$/;

/**
 * Where the token that starts at a position ends, for the tokens that can hold
 * a bracket: strings, quoted atoms, characters such as `${` and comments.
 *
 * @param {string} text Source text
 * @param {number} start Position of the first character
 * @returns {number} Position after the token, or after the character
 */
function skipToken(text, start) {
  const first = text[start];
  if (first === "%") {
    const end = text.indexOf("\n", start);
    return end === -1 ? text.length : end;
  }
  if (first === "$") {
    return start + (text[start + 1] === "\\" ? 3 : 2);
  }
  let pos = start + 1;
  if (first === '"' || first === "'") {
    while (pos < text.length && text[pos] !== first) {
      pos += text[pos] === "\\" ? 2 : 1;
    }
    pos += 1;
  }
  return pos;
}

/**
 * Read the name, the version, the description and the needed applications out
 * of the text of an `.app` file.
 *
 * @param {string} text Text of the file
 * @returns {{name: string, version: string, description: string|undefined,
 *   applications: string[]}|undefined} The application, or undefined when the
 *   text is none, or gives no name or no usable version
 */
export function parseErlangApp(text) {
  const properties = new Map();
  let header;
  let depth = 0;
  let termStart = 0;
  let propertyStart = 0;
  for (let pos = 0; pos < text.length; ) {
    const char = text[pos];
    if (char === "{" || char === "[") {
      depth += 1;
      if (depth === 1) {
        termStart = pos;
      } else if (depth === 2 && !header) {
        header = parseErlangTerms(`${text.slice(termStart, pos)}[]}.`)[0];
        if (header?.[0] !== "application") {
          return undefined;
        }
      } else if (depth === 3) {
        propertyStart = pos;
      }
    } else if (char === "}" || char === "]") {
      depth -= 1;
      if (depth === 0) {
        break;
      }
      const property = text.slice(propertyStart, pos + 1);
      if (depth === 2 && WANTED_PROPERTY.test(property)) {
        const [key, value] = parseErlangTerms(`${property}.`)[0] || [];
        // The runtime takes the first of two properties with one name.
        if (key && !properties.has(key)) {
          properties.set(key, value);
        }
      }
    }
    pos = skipToken(text, pos);
  }
  const name = header?.[1];
  const version = properties.get("vsn");
  if (
    typeof name !== "string" ||
    !name ||
    name.length > MAX_NAME_LENGTH ||
    typeof version !== "string" ||
    !VERSION.test(version) ||
    !/\d/.test(version)
  ) {
    return undefined;
  }
  const description = properties.get("description");
  const applications = properties.get("applications");
  return {
    name,
    version,
    description:
      typeof description === "string" && description ? description : undefined,
    applications: Array.isArray(applications)
      ? applications.filter((app) => typeof app === "string")
      : [],
  };
}

/**
 * The name of the Hex package that an application was installed from. rebar3 and
 * mix keep the `hex_metadata.config` of the package beside `ebin`. Without that
 * file nothing says where the application came from.
 *
 * @param {string} rootDir Root filesystem
 * @param {string} appDir Directory of the application, relative to the root
 * @param {{name: string, version: string}} app The application
 * @returns {string|undefined} Name of the package
 */
function hexPackageOf(rootDir, appDir, app) {
  const text = readRegularTextFile(
    join(rootDir, appDir, "hex_metadata.config"),
    MAX_APP_BYTES,
    rootDir,
  );
  if (!text) {
    return undefined;
  }
  const metadata = new Map(
    parseErlangTerms(text).filter(
      (term) => Array.isArray(term) && term.length === 2,
    ),
  );
  const name = metadata.get("name");
  return typeof name === "string" &&
    (metadata.get("app") ?? name) === app.name &&
    metadata.get("version") === app.version
    ? name
    : undefined;
}

// An escript has any name, so the files of the directories for programs are
// told apart by their first line.
function isEscript(rootDir, file) {
  if (!ESCRIPT_PATH.test(file)) {
    return false;
  }
  const opened = openRegularFile(join(rootDir, file), rootDir);
  if (!opened) {
    return false;
  }
  try {
    const head = Buffer.alloc(MAX_ESCRIPT_HEAD_BYTES);
    const length = readSync(opened.fd, head, 0, head.length, 0);
    const [line] = head.toString("latin1", 0, length).split("\n", 1);
    return line.startsWith("#!") && /\bescript\b/.test(line);
  } catch {
    return false;
  } finally {
    closeSync(opened.fd);
  }
}

/**
 * Read the applications in an archive.
 *
 * @param {string} rootDir Root filesystem
 * @param {string} file Path of the archive below it
 * @returns {Object[]} Applications
 */
function readArchivedApplications(rootDir, file) {
  const archive = openZipArchive(
    join(rootDir, file),
    rootDir,
    MAX_ARCHIVE_APP_BYTES,
  );
  if (!archive) {
    return [];
  }
  try {
    return archive.names
      .filter((name) => APP_FILE.test(name))
      .slice(0, MAX_APPLICATIONS)
      .map((name) => applicationOf(name, archive.read(name, MAX_APP_BYTES)))
      .filter(Boolean);
  } finally {
    archive.close();
  }
}

const parentOf = (path) => path.slice(0, Math.max(path.lastIndexOf("/"), 0));

/**
 * Parse one `.app` file. The runtime only loads a file that has the name of its
 * application.
 *
 * @param {string} path Path of the file, in the root or in an archive
 * @param {string|undefined} text Text of the file
 * @returns {Object|undefined} The application
 */
function applicationOf(path, text) {
  const app = text ? parseErlangApp(text) : undefined;
  return app && APP_FILE.exec(path)?.[1] === app.name ? app : undefined;
}

/**
 * Read every application of a root filesystem.
 *
 * @param {string} rootDir Root filesystem
 * @param {string[]} files listRootfsFiles() of it
 * @returns {{applications: Object[], otpFiles: string[]}} Applications, each
 *   with the `location` it was read from, the directory `libDir` it is
 *   installed in, and `hexName`; and the version files of Erlang/OTP
 */
function readApplications(rootDir, files) {
  const found = [];
  const appFiles = files.filter((file) => APP_FILE.test(file));
  const archives = files.filter(
    (file) => file.endsWith(".ez") || isEscript(rootDir, file),
  );
  for (const file of appFiles.slice(0, MAX_APPLICATIONS)) {
    const app = applicationOf(
      file,
      readRegularTextFile(join(rootDir, file), MAX_APP_BYTES, rootDir),
    );
    if (app) {
      const appDir = parentOf(parentOf(file));
      found.push({
        ...app,
        hexName: hexPackageOf(rootDir, appDir, app),
        libDir: parentOf(appDir),
        location: file,
      });
    }
  }
  for (const file of archives.slice(0, MAX_ARCHIVES)) {
    // The program of an escript finds its own applications first, and those
    // of Erlang/OTP outside.
    const libDir = file.endsWith(".ez") ? parentOf(file) : file;
    for (const app of readArchivedApplications(rootDir, file)) {
      if (found.length < MAX_APPLICATIONS) {
        found.push({ ...app, libDir, location: file });
      }
    }
  }
  if (
    appFiles.length > MAX_APPLICATIONS ||
    archives.length > MAX_ARCHIVES ||
    found.length === MAX_APPLICATIONS
  ) {
    ui.log.debug(
      "The root filesystem has more Erlang applications than cdxgen reads, so some are not listed.",
    );
  }
  return {
    applications: found,
    otpFiles: files.filter((file) =>
      /\/releases\/[^/]+\/OTP_VERSION$/.test(file),
    ),
  };
}

/**
 * Describe an installed Erlang/OTP by the version in
 * `<root>/releases/<major>/OTP_VERSION`.
 *
 * @param {string} version Version of Erlang/OTP
 * @param {string} location Path of the file, starting with a slash
 * @returns {Object|undefined} Platform component
 */
function runtimeOf(version, location) {
  const [release, candidate] = version.split("-");
  const component = {
    type: "platform",
    name: "erlang",
    version,
    cpe: `cpe:2.3:a:erlang:erlang\\/otp:${release}:${candidate || "*"}:*:*:*:*:*:*`,
    properties: [{ name: "internal:SrcFile", value: location }],
    evidence: { occurrences: [{ location }] },
  };
  const purl = tryBuildPurl({ type: "generic", name: "erlang", version });
  return purl ? applyPurl(component, purl) : undefined;
}

/**
 * List the Erlang applications installed in a root filesystem, and the
 * Erlang/OTP that brought some of them.
 *
 * An application is `pkg:otp/<name>@<version>`, the purl type for applications
 * known by their resource file, or `pkg:hex` when the metadata of the Hex
 * package is beside it. The applications of Erlang/OTP are listed like the
 * others: each has its own version, and advisories name them one by one. The
 * runtime depends on those in its own library directory.
 *
 * @param {string} rootDir Root filesystem
 * @param {string[]} [files] listRootfsFiles() of it
 * @returns {{components: Object[], dependencies: Object[]}} Components, and a
 *   dependency entry for each
 */
export function collectErlangApplications(
  rootDir,
  files = listRootfsFiles(rootDir),
) {
  const { applications, otpFiles } = readApplications(rootDir, files);
  const { components, dependencies } = describeInstalledPackages(
    applications.map((app) => ({
      ...app,
      name: app.hexName || app.name,
      purl: tryBuildPurl({
        type: app.hexName ? "hex" : "otp",
        name: app.hexName || app.name,
        version: app.version,
      }),
      tree: app.libDir,
      provides: [app.name],
      needs: app.applications,
    })),
  );
  const runtimes = new Map();
  for (const file of otpFiles) {
    const otpRoot = parentOf(parentOf(parentOf(file)));
    const libDir = otpRoot ? `${otpRoot}/lib` : "lib";
    const own = new Set(
      applications
        .filter((app) => app.libDir === libDir)
        .map((app) => `/${app.location}`),
    );
    // A patched installation has two asterisks after its version.
    const version = readRegularTextFile(join(rootDir, file), 256, rootDir)
      ?.trim()
      .replace(/\*\*$/, "");
    if (!own.size || !version || !OTP_VERSION.test(version)) {
      continue;
    }
    const runtime = runtimeOf(version, `/${file}`);
    const ref = runtime?.["bom-ref"];
    if (!runtime || runtimes.has(ref)) {
      runtimes.get(ref)?.evidence.occurrences.push({ location: `/${file}` });
      continue;
    }
    runtimes.set(ref, runtime);
    dependencies.push({
      ref,
      dependsOn: components
        .filter(({ evidence }) =>
          evidence.occurrences.some(({ location }) => own.has(location)),
        )
        .map((component) => component["bom-ref"])
        .sort(),
    });
  }
  return { components: [...components, ...runtimes.values()], dependencies };
}
