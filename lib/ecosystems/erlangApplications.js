// Reader of the compiled Erlang applications in a root filesystem.
//
// Every application of an Erlang system, whether it was written in Erlang,
// Elixir or Gleam, is a directory `<name>-<version>` or `<name>` with a resource
// file `ebin/<name>.app`. That file is an Erlang term,
// `{application, cowboy, [{vsn, "2.22.0"}, {applications, [kernel, ranch]}]}.`,
// which names the application, its version and the applications it needs. An
// `.ez` archive is a zip of such directories.
// https://www.erlang.org/doc/apps/kernel/app.html
//
// The files come from a scanned image. They are read as text, with limits, and
// never evaluated. Only the properties named here are parsed, because the `env`
// of an application can hold any term.

import "../core/directoryOrder.js";

import { lstatSync } from "node:fs";
import { join } from "node:path";

import { globSync } from "glob";

import { readRegularTextFile, realPathWithin } from "../core/boundedFile.js";
import { sanitizeBomText } from "../core/propertySanitizer.js";
import { ui } from "../core/ui.js";
import { readZipEntriesMatching } from "../inventory/deps.js";
import { applyPurl, tryBuildPurl } from "../inventory/purl.js";
import { parseErlangTerms } from "./parsers-rebar.js";

const MAX_APP_BYTES = 1024 * 1024;
const MAX_APPLICATIONS = 4096;
const MAX_ARCHIVES = 512;
const MAX_ARCHIVE_BYTES = 128 * 1024 * 1024;
const MAX_ARCHIVE_APP_BYTES = 8 * MAX_APP_BYTES;
const MAX_TEXT_LENGTH = 1024;
const MAX_NAME_LENGTH = 255;
const WANTED_PROPERTY = /^\{\s*(?:vsn|description|applications)\s*,/;
const APP_FILE = /(?:^|\/)ebin\/([^/]+)\.app$/;
const VERSION = /^[0-9A-Za-z][0-9A-Za-z._+~-]{0,127}$/;
const OTP_VERSION = /^\d+(?:\.\d+){0,7}(?:-rc\d+)?$/;
const IGNORE = ["dev/**", "proc/**", "sys/**"];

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
      typeof description === "string" && description
        ? sanitizeBomText(description.slice(0, MAX_TEXT_LENGTH))
        : undefined,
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

function isSmallFile(file, maxBytes) {
  try {
    return lstatSync(file).size <= maxBytes;
  } catch {
    return false;
  }
}

function findFiles(rootDir, pattern) {
  try {
    return globSync(pattern, {
      cwd: rootDir,
      absolute: false,
      nodir: true,
      dot: true,
      follow: false,
      ignore: IGNORE,
    })
      .map((file) => file.replaceAll("\\", "/"))
      .sort();
  } catch {
    return [];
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
 * @returns {Promise<{applications: Object[], otpFiles: string[]}>} Applications,
 *   each with the `location` it was read from, the directory `libDir` it is
 *   installed in, and `hexName`; and the version files of Erlang/OTP
 */
async function readApplications(rootDir) {
  const found = [];
  const files = findFiles(rootDir, "**/{ebin/*.app,*.ez,OTP_VERSION}");
  const appFiles = files.filter((file) => file.endsWith(".app"));
  const archives = files.filter((file) => file.endsWith(".ez"));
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
    const archive = realPathWithin(join(rootDir, file), rootDir);
    if (!archive || !isSmallFile(archive, MAX_ARCHIVE_BYTES)) {
      continue;
    }
    const entries = await readZipEntriesMatching(archive, ".app", {
      maxEntryBytes: MAX_APP_BYTES,
      maxTotalBytes: MAX_ARCHIVE_APP_BYTES,
    });
    for (const { name, data } of entries) {
      const app = applicationOf(name, data);
      if (app && found.length < MAX_APPLICATIONS) {
        found.push({ ...app, libDir: parentOf(file), location: file });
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

function componentOf(app, location) {
  const component = {
    type: "library",
    name: app.hexName || app.name,
    version: app.version,
    properties: [{ name: "internal:SrcFile", value: location }],
    evidence: {
      identity: [
        {
          field: "purl",
          confidence: 1,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: 1,
              value: location,
            },
          ],
          concludedValue: location,
        },
      ],
      occurrences: [{ location }],
    },
  };
  if (app.description) {
    component.description = app.description;
  }
  const purl = tryBuildPurl({
    type: app.hexName ? "hex" : "otp",
    name: component.name,
    version: app.version,
  });
  return purl ? applyPurl(component, purl) : undefined;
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
 * @returns {Promise<{components: Object[], dependencies: Object[]}>} Components,
 *   and a dependency entry for each
 */
export async function collectErlangApplications(rootDir) {
  const { applications, otpFiles } = await readApplications(rootDir);
  const byRef = new Map();
  const edges = new Map();
  const add = (component) => {
    const ref = component["bom-ref"];
    const known = byRef.get(ref);
    if (known) {
      known.evidence.occurrences.push(...component.evidence.occurrences);
    } else {
      byRef.set(ref, component);
      edges.set(ref, new Set());
    }
    return ref;
  };
  const installed = [];
  // Refs by directory and name, and by name alone
  const inDirectory = new Map();
  const byName = new Map();
  for (const app of applications) {
    const component = componentOf(app, `/${app.location}`);
    if (!component) {
      continue;
    }
    const ref = add(component);
    installed.push({ app, ref });
    if (!inDirectory.has(app.libDir)) {
      inDirectory.set(app.libDir, new Map());
    }
    for (const index of [inDirectory.get(app.libDir), byName]) {
      if (!index.has(app.name)) {
        index.set(app.name, new Set());
      }
      index.get(app.name).add(ref);
    }
  }
  for (const { app, ref } of installed) {
    for (const needed of new Set(app.applications)) {
      // Applications of one system share a directory, and those of Erlang/OTP
      // are in another. With several versions there is no telling which is used.
      const candidates =
        inDirectory.get(app.libDir).get(needed) || byName.get(needed);
      const [target] = candidates || [];
      if (candidates?.size === 1 && target !== ref) {
        edges.get(ref).add(target);
      }
    }
  }
  for (const file of otpFiles) {
    const otpRoot = parentOf(parentOf(parentOf(file)));
    const own = inDirectory.get(otpRoot ? `${otpRoot}/lib` : "lib");
    // A patched installation has two asterisks after its version.
    const version = readRegularTextFile(join(rootDir, file), 256, rootDir)
      ?.trim()
      .replace(/\*\*$/, "");
    if (!own || !version || !OTP_VERSION.test(version)) {
      continue;
    }
    const runtime = runtimeOf(version, `/${file}`);
    if (runtime) {
      const ref = add(runtime);
      for (const refs of own.values()) {
        for (const target of refs) {
          edges.get(ref).add(target);
        }
      }
    }
  }
  return {
    components: [...byRef.values()],
    dependencies: [...edges].map(([ref, dependsOn]) => ({
      ref,
      dependsOn: [...dependsOn].sort(),
    })),
  };
}
