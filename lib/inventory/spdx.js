import { readFileSync } from "node:fs";
import { join } from "node:path";

import { readEnvironmentVariable } from "../core/activity.js";
import { readRegularTextFile } from "../core/boundedFile.js";
import { safeExistsSync } from "../core/fs.js";
// `dirNameStr` comes from the leaf module, not from utils.js: it is read here at
// module-evaluation time, and spdx.js <-> utils.js is a cycle, so importing it
// from utils.js would hit the temporal dead zone. See lib/helpers/paths.js.
import { dirNameStr } from "../core/paths.js";
import { urlHostMatches } from "../core/urls.js";
import { normalizeLicense, parseSpdxExpression } from "./licenseEnhancer.js";

const licenseMapping = JSON.parse(
  readFileSync(join(dirNameStr, "data", "lic-mapping.json"), "utf-8"),
);
/**
 * Parsed list of SPDX license identifiers loaded from `data/spdx-licenses.json`.
 *
 * @type {string[]}
 */
export const spdxLicenses = JSON.parse(
  readFileSync(join(dirNameStr, "data", "spdx-licenses.json"), "utf-8"),
);
const knownLicenses = JSON.parse(
  readFileSync(join(dirNameStr, "data", "known-licenses.json"), "utf-8"),
);
const MAX_LICENSE_ID_LENGTH = 100;
// License and notice texts are a few tens of kB; this leaves room for the
// large NOTICE files of some projects.
const MAX_LICENSE_TEXT_BYTES = 1024 * 1024;

/**
 * Method to determine if a license is a valid SPDX license expression
 *
 * @param {string} license License string
 * @returns {boolean} true if the license is a valid SPDX license expression
 * @see https://spdx.dev/learn/handling-license-info/
 **/
export function isSpdxLicenseExpression(license) {
  if (!license) {
    return false;
  }
  // When enhancement is enabled (default), prefer the vendored parser: a valid
  // AST that is not a single bare license id is an expression.
  if (readEnvironmentVariable("CDXGEN_LICENSE_ENHANCE") !== "false") {
    const parsed = parseSpdxExpression(license);
    if (parsed.ast) {
      return parsed.ast.type !== "License" || parsed.ast.plus;
    }
    // The parser could not build an AST; fall back to an operator/paren
    // heuristic (intentionally stricter than the legacy path below: a bare
    // name with whitespace such as "BSD New" must not count as an expression
    // so it can normalize to a single id).
    return (
      /[(]/.test(license) ||
      /\b(AND|OR|WITH)\b/i.test(license) ||
      license.endsWith("+")
    );
  }
  // Legacy heuristic used only when license enhancement is disabled.
  return /[(\s]/.test(license) || license.endsWith("+");
}

/**
 * Whether a value has the form of a single SPDX license id such as `MIT` or
 * `GPL-2.0+`. The id does not have to be in the bundled list, which can be
 * older than the source of the value. Meant for fields in which a registry or
 * an API reports one id: an expression, a license name and a license text
 * are all refused, and so is anything longer than an id gets.
 *
 * @param {unknown} value Value to check
 * @returns {boolean} true if the value looks like an SPDX license id
 */
export function isSpdxLicenseIdLike(value) {
  return (
    typeof value === "string" &&
    value.length <= MAX_LICENSE_ID_LENGTH &&
    /^[A-Za-z0-9][A-Za-z0-9.-]*\+?$/.test(value)
  );
}

// Manifest formats whose documentation defines a list of licenses as a choice
// between them, keyed by the cdxgen package type that reads the format. The
// Maven model reference
// (https://maven.apache.org/ref/3.9.9/maven-model/maven.html) says of a
// `<licenses>` list that "the user can select any of them, not that they must
// accept all". npm gives `(MIT OR Apache-2.0)` as the replacement for the
// deprecated `licenses` array of package.json
// (https://docs.npmjs.com/cli/configuring-npm/package-json#license), and
// Composer writes that an array names "a choice between licenses ('disjunctive
// license')" (https://getcomposer.org/doc/04-schema.md). An ecosystem is added
// here only when its documentation says the same: the RubyGems specification
// reference, for one, states that "the array itself does not state how the
// licenses combine" (https://guides.rubygems.org/specification-reference/), so
// a gem keeps one entry per license.
const LICENSE_CHOICE_ECOSYSTEMS = new Set(["maven", "npm", "composer"]);

/**
 * Return the SPDX OR expression that a list of license values stands for when
 * the ecosystem's manifest format defines the list as a choice and every value
 * names one id on the SPDX License List, or undefined otherwise. A joined
 * operand is always a plain id, so the expression needs no parentheses. Lists
 * with fewer than two distinct ids, mixed lists and lists with free text or
 * URLs keep one entry per license, because neither the choice nor the id of
 * every entry is known.
 *
 * @param {Array} license License values of one package
 * @param {string|undefined} ecosystem Package type the values were read from
 * @returns {string|undefined} "A OR B" or undefined
 */
function toLicenseChoiceExpression(license, ecosystem) {
  if (
    !ecosystem ||
    license.length < 2 ||
    !LICENSE_CHOICE_ECOSYSTEMS.has(ecosystem)
  ) {
    return undefined;
  }
  const ids = [];
  for (const entry of license) {
    if (typeof entry !== "string" || !spdxLicenses.includes(entry)) {
      return undefined;
    }
    if (!ids.includes(entry)) {
      ids.push(entry);
    }
  }
  return ids.length > 1 ? ids.join(" OR ") : undefined;
}

/**
 * Convert the array of licenses to a CycloneDX 1.5 compliant license array.
 * This should return an array containing:
 * - one or more SPDX license if no expression is present
 * - the license of the expression if one expression is present
 * - a unified conditional 'OR' license expression if more than one expression is present
 *
 * @param {Array} licenses Array of licenses
 * @returns {Array} CycloneDX 1.5 compliant license array
 */
export function adjustLicenseInformation(licenses) {
  if (!licenses || !Array.isArray(licenses)) {
    return [];
  }

  const expressions = licenses.filter((f) => {
    return f.expression;
  });
  if (expressions.length >= 1) {
    if (expressions.length > 1) {
      return [
        {
          expression: expressions
            .map((e) => e.expression || "")
            .filter(Boolean)
            .join(" OR "),
        },
      ];
    }
    return [{ expression: expressions[0].expression }];
  }
  return licenses.map((l) => {
    if (typeof l.license === "object") {
      return l;
    }
    return { license: l };
  });
}

/**
 * Performs a lookup + validation of the license specified in the
 * package. If the license is a valid SPDX license ID, set the 'id'
 * and url of the license object, otherwise, set the 'name' of the license
 * object. A list of several SPDX license ids becomes one OR expression when
 * the ecosystem named by `ecosystem` documents the list as a choice; without
 * an ecosystem the entries stay separate, so the meaning of one ecosystem's
 * manifest never reaches another.
 *
 * @param {Object} pkg Package
 * @param {string} [ecosystem] Package type whose manifest carries the license
 * @returns {Array|undefined} CycloneDX licenses
 */
export function getLicenses(pkg, ecosystem) {
  let license = pkg.license && (pkg.license.type || pkg.license);
  if (license) {
    if (!Array.isArray(license)) {
      license = [license];
    }
    const choiceExpression = toLicenseChoiceExpression(license, ecosystem);
    if (choiceExpression) {
      return [{ expression: choiceExpression }];
    }
    return adjustLicenseInformation(
      license
        .filter((l) => l !== undefined)
        .map((l) => {
          let licenseContent = {};
          if (typeof l === "string" || l instanceof String) {
            if (
              spdxLicenses.some((v) => {
                return l === v;
              })
            ) {
              licenseContent.id = l;
              licenseContent.url = `https://opensource.org/licenses/${l}`;
            } else if (l.startsWith("http")) {
              const knownLicense = getKnownLicense(l, pkg);
              if (knownLicense) {
                licenseContent.id = knownLicense.id;
                licenseContent.name = knownLicense.name;
              }
              // We always need a name to avoid validation errors
              // Issue: #469
              if (!licenseContent.name && !licenseContent.id) {
                licenseContent.name = "CUSTOM";
              }
              licenseContent.url = l;
            } else if (isSpdxLicenseExpression(l)) {
              licenseContent.expression = l;
            } else {
              licenseContent.name = l;
            }
          } else if (Object.keys(l).length) {
            licenseContent = { ...l };
            if (
              licenseContent.type &&
              !licenseContent.id &&
              !licenseContent.name &&
              !licenseContent.expression
            ) {
              if (spdxLicenses.includes(licenseContent.type)) {
                licenseContent.id = licenseContent.type;
              } else if (isSpdxLicenseExpression(licenseContent.type)) {
                licenseContent.expression = licenseContent.type;
              } else {
                licenseContent.name = licenseContent.type;
              }
            }
            if (
              !licenseContent.id &&
              !licenseContent.name &&
              !licenseContent.expression &&
              licenseContent.url?.startsWith("http")
            ) {
              const knownLicense = getKnownLicense(licenseContent.url, pkg);
              if (knownLicense) {
                if (knownLicense.id) {
                  licenseContent.id = knownLicense.id;
                } else if (knownLicense.name) {
                  licenseContent.name = knownLicense.name;
                }
              }
            }
            if (
              !licenseContent.id &&
              !licenseContent.name &&
              !licenseContent.expression
            ) {
              licenseContent.name = "CUSTOM";
            }
            delete licenseContent.type;
          } else {
            return undefined;
          }
          const enableEnhance =
            readEnvironmentVariable("CDXGEN_LICENSE_ENHANCE") !== "false";
          const licenseRef =
            readEnvironmentVariable("CDXGEN_LICENSE_REF") === "true";
          if (enableEnhance) {
            licenseContent = normalizeLicense(licenseContent, {
              licenseRef,
              pkg,
              getKnownLicense,
            });
          }
          if (!licenseContent.id) {
            addLicenseText(pkg, l, licenseContent);
          }
          return licenseContent;
        }),
    );
  }
  const knownLicense = getKnownLicense(undefined, pkg);
  if (knownLicense) {
    return [{ license: knownLicense }];
  }
  return undefined;
}

/**
 * Method to retrieve known license by known-licenses.json
 *
 * @param {String} licenseUrl Repository url
 * @param {String} pkg Bom ref
 * @return {Object} Objetct with SPDX license id or license name
 */
export function getKnownLicense(licenseUrl, pkg) {
  if (urlHostMatches(licenseUrl, "opensource.org")) {
    const possibleId = licenseUrl
      .toLowerCase()
      .replace("https://", "http://")
      .replace("http://www.opensource.org/licenses/", "");
    for (const spdxLicense of spdxLicenses) {
      if (spdxLicense.toLowerCase() === possibleId) {
        return { id: spdxLicense };
      }
    }
  } else if (urlHostMatches(licenseUrl, "apache.org")) {
    const possibleId = licenseUrl
      .toLowerCase()
      .replace("https://", "http://")
      .replace("http://www.apache.org/licenses/license-", "apache-")
      .replace(".txt", "");
    for (const spdxLicense of spdxLicenses) {
      if (spdxLicense.toLowerCase() === possibleId) {
        return { id: spdxLicense };
      }
    }
  }
  for (const akLicGroup of knownLicenses) {
    if (
      akLicGroup.packageNamespace === "*" ||
      pkg.purl?.startsWith(akLicGroup.packageNamespace)
    ) {
      for (const akLic of akLicGroup.knownLicenses) {
        if (akLic.group && akLic.name) {
          if (akLic.group === "." && akLic.name === pkg.name) {
            return { id: akLic.license, name: akLic.licenseName };
          }
          if (
            pkg.group?.includes(akLic.group) &&
            (akLic.name === pkg.name || akLic.name === "*")
          ) {
            return { id: akLic.license, name: akLic.licenseName };
          }
        }
        if (akLic.urlIncludes && licenseUrl?.includes(akLic.urlIncludes)) {
          return { id: akLic.license, name: akLic.licenseName };
        }
        if (akLic.urlEndswith && licenseUrl?.endsWith(akLic.urlEndswith)) {
          return { id: akLic.license, name: akLic.licenseName };
        }
      }
    }
  }
  return undefined;
}

/**
 * Tries to find a file containing the license text based on commonly
 * used naming and content types. If a candidate file is found, add
 * the text to the license text object and stop.
 */
export function addLicenseText(pkg, l, licenseContent) {
  // Without the package's own directory there is nothing to look in: the
  // template below would yield `undefined/LICENSE`, a path relative to the
  // working directory that every package of the scan shares, so one such
  // file in the scanned tree would be copied onto every component.
  if (typeof pkg?.realPath !== "string" || !pkg.realPath.length) {
    return;
  }
  const licenseFilenames = [
    "LICENSE",
    "License",
    "license",
    "LICENCE",
    "Licence",
    "licence",
    "NOTICE",
    "Notice",
    "notice",
  ];
  const licenseContentTypes = {
    "text/plain": "",
    "text/txt": ".txt",
    "text/markdown": ".md",
    "text/xml": ".xml",
  };
  /* Loops over different name combinations starting from the license specified
       naming (e.g., 'LICENSE.Apache-2.0') and proceeding towards more generic names. */
  for (const licenseName of [`.${l}`, ""]) {
    for (const licenseFilename of licenseFilenames) {
      for (const [licenseContentType, fileExtension] of Object.entries(
        licenseContentTypes,
      )) {
        const licenseFilepath = `${pkg.realPath}/${licenseFilename}${licenseName}${fileExtension}`;
        if (safeExistsSync(licenseFilepath)) {
          licenseContent.text = readLicenseText(
            licenseFilepath,
            licenseContentType,
          );
          return;
        }
      }
    }
  }
}

/**
 * Read the file from the given path to the license text object and includes
 * content-type attribute, if not default. Returns the license text object.
 * Only a regular file of at most MAX_LICENSE_TEXT_BYTES is read, since the
 * text is stored on every component that names the license.
 */
export function readLicenseText(licenseFilepath, licenseContentType) {
  const licenseText = readRegularTextFile(
    licenseFilepath,
    MAX_LICENSE_TEXT_BYTES,
  );
  if (licenseText) {
    const licenseContentText = { content: licenseText };
    if (licenseContentType !== "text/plain") {
      licenseContentText["contentType"] = licenseContentType;
    }
    return licenseContentText;
  }
  return null;
}

/**
 * Method to find the spdx license id from name
 *
 * @param {string} name License full name
 */
export function findLicenseId(name) {
  if (!name) {
    return undefined;
  }
  const upperName = name.toUpperCase();
  for (const l of licenseMapping) {
    if (l.names.includes(name) || l.exp.toUpperCase() === upperName) {
      return l.exp;
    }
  }
  return name && (name.includes("\n") || name.length > MAX_LICENSE_ID_LENGTH)
    ? guessLicenseId(name)
    : name;
}

/**
 * Identify a license from the title and opening of its full text. A license
 * text quotes other licenses (the GNU GPL's text names the GNU Lesser GPL),
 * so the substring scan of `guessLicenseId` alone can name the wrong one.
 *
 * @param {string} content License file contents
 * @returns {string|undefined} SPDX license id or expression
 */
export function licenseIdFromText(content) {
  if (typeof content !== "string" || !content.trim()) {
    return undefined;
  }
  const head = content.slice(0, 4000).replace(/\s+/g, " ").trim().toUpperCase();
  const version = (prefix) => {
    const at = head.indexOf(prefix);
    if (at < 0) {
      return undefined;
    }
    const tail = head.slice(at + prefix.length, at + prefix.length + 60);
    const match = tail.match(/VERSION (\d(?:\.\d)?)/);
    return match?.[1];
  };
  // the first lines name the license; quotations of others come later, so
  // of the GNU licenses the one named first is the one the text is
  const title = head.slice(0, 200);
  const gnu = [
    ["GNU AFFERO GENERAL PUBLIC LICENSE", { 3: "AGPL-3.0-only" }],
    [
      "GNU LESSER GENERAL PUBLIC LICENSE",
      { 3: "LGPL-3.0-only", 2.1: "LGPL-2.1-only", 2: "LGPL-2.0-only" },
    ],
    [
      "GNU LIBRARY GENERAL PUBLIC LICENSE",
      { 2.1: "LGPL-2.1-only", 2: "LGPL-2.0-only" },
    ],
    [
      "GNU GENERAL PUBLIC LICENSE",
      { 3: "GPL-3.0-only", 2: "GPL-2.0-only", 1: "GPL-1.0-only" },
    ],
  ]
    .map(([name, ids]) => ({ name, ids, at: title.indexOf(name) }))
    .filter((t) => t.at >= 0)
    .sort((a, b) => a.at - b.at)[0];
  if (gnu) {
    return gnu.ids[version(gnu.name)];
  }
  if (head.includes("APACHE LICENSE") && head.includes("VERSION 2.0")) {
    return head.includes("LLVM EXCEPTION")
      ? "Apache-2.0 WITH LLVM-exception"
      : "Apache-2.0";
  }
  if (
    title.includes("MOZILLA PUBLIC LICENSE") &&
    head.includes("VERSION 2.0")
  ) {
    return "MPL-2.0";
  }
  if (title.includes("BOOST SOFTWARE LICENSE - VERSION 1.0")) {
    return "BSL-1.0";
  }
  if (
    head.includes(
      "THIS IS FREE AND UNENCUMBERED SOFTWARE RELEASED INTO THE PUBLIC DOMAIN",
    )
  ) {
    return "Unlicense";
  }
  if (head.includes("PERMISSION IS HEREBY GRANTED, FREE OF CHARGE")) {
    return "MIT";
  }
  if (
    head.includes(
      "PERMISSION TO USE, COPY, MODIFY, AND/OR DISTRIBUTE THIS SOFTWARE FOR ANY PURPOSE WITH OR WITHOUT FEE IS HEREBY GRANTED",
    )
  ) {
    return "ISC";
  }
  if (
    head.includes("THIS SOFTWARE IS PROVIDED 'AS-IS'") &&
    head.includes(
      "PERMISSION IS GRANTED TO ANYONE TO USE THIS SOFTWARE FOR ANY PURPOSE",
    )
  ) {
    return "Zlib";
  }
  if (head.includes("REDISTRIBUTION AND USE IN SOURCE AND BINARY FORMS")) {
    if (head.includes("ALL ADVERTISING MATERIALS MENTIONING")) {
      return "BSD-4-Clause";
    }
    return head.includes("NEITHER THE NAME") ||
      head.includes("THE NAME OF THE AUTHOR MAY NOT BE USED")
      ? "BSD-3-Clause"
      : "BSD-2-Clause";
  }
  return undefined;
}

// The GNU licenses by the title line their text opens with, and their SPDX
// ids by version.
const GNU_LICENSE_TITLES = {
  "GNU AFFERO GENERAL PUBLIC LICENSE": { 3: "AGPL-3.0-only" },
  "GNU LESSER GENERAL PUBLIC LICENSE": {
    3: "LGPL-3.0-only",
    2.1: "LGPL-2.1-only",
    2: "LGPL-2.0-only",
  },
  "GNU LIBRARY GENERAL PUBLIC LICENSE": {
    2.1: "LGPL-2.1-only",
    2: "LGPL-2.0-only",
  },
  "GNU GENERAL PUBLIC LICENSE": {
    3: "GPL-3.0-only",
    2: "GPL-2.0-only",
    1: "GPL-1.0-only",
  },
};

// Phrases that only the grant of one license carries, so finding one anywhere
// in a notice means that license is granted, not merely mentioned.
const LICENSE_GRANT_PHRASES = [
  ["PERMISSION IS HEREBY GRANTED, FREE OF CHARGE", "MIT"],
  [
    "PERMISSION TO USE, COPY, MODIFY, AND/OR DISTRIBUTE THIS SOFTWARE FOR ANY PURPOSE WITH OR WITHOUT FEE IS HEREBY GRANTED",
    "ISC",
  ],
  [
    "PERMISSION IS GRANTED TO ANYONE TO USE THIS SOFTWARE FOR ANY PURPOSE",
    "Zlib",
  ],
  [
    "THIS IS FREE AND UNENCUMBERED SOFTWARE RELEASED INTO THE PUBLIC DOMAIN",
    "Unlicense",
  ],
  ["BOOST SOFTWARE LICENSE - VERSION 1.0", "BSL-1.0"],
  ["MOZILLA PUBLIC LICENSE VERSION 2.0", "MPL-2.0"],
  ["MOZILLA PUBLIC LICENSE, VERSION 2.0", "MPL-2.0"],
  ["MOZILLA PUBLIC LICENSE, V. 2.0", "MPL-2.0"],
  [
    "CREATIVE COMMONS ATTRIBUTION 4.0 INTERNATIONAL PUBLIC LICENSE",
    "CC-BY-4.0",
  ],
  [
    "CREATIVE COMMONS ATTRIBUTION-SHAREALIKE 4.0 INTERNATIONAL PUBLIC LICENSE",
    "CC-BY-SA-4.0",
  ],
  ["CC0 1.0 UNIVERSAL", "CC0-1.0"],
];

/**
 * Identify every license a notice grants, in the order the notice grants
 * them. A notice can grant several: one LICENSE file holding an MIT grant and
 * an Apache-2.0 grant (gopkg.in/yaml.v3), or a choice of licenses followed by
 * each full text (github.com/spdx/tools-golang). A license text quotes others
 * (the GNU GPL names the GNU Lesser GPL, the MPL names the GNU licenses), so
 * only phrases that a grant carries count: a GNU license is found by its title
 * standing on a line of its own, the others by a sentence of their grant.
 * A notice none of these phrases match falls back to {@link guessLicenseId}.
 *
 * @param {string} content License file contents
 * @returns {string[]} SPDX license ids or expressions; empty when none is
 *   recognized
 */
export function guessLicenseIds(content) {
  if (typeof content !== "string" || !content.trim()) {
    return [];
  }
  const text = content.replace(/\s+/g, " ").toUpperCase();
  const found = [];
  const add = (at, id) => {
    if (at >= 0 && id) {
      found.push({ at, id });
    }
  };
  // Walk the lines alongside `text`, so a title line is placed in it.
  let offset = 0;
  for (const line of content.split("\n")) {
    const normalized = line.replace(/\s+/g, " ").trim().toUpperCase();
    const at = normalized ? text.indexOf(normalized, offset) : -1;
    if (at < 0) {
      continue;
    }
    offset = at + normalized.length;
    const ids = GNU_LICENSE_TITLES[normalized];
    if (ids) {
      const version = text
        .slice(offset, offset + 60)
        .match(/VERSION (\d(?:\.\d)?)/)?.[1];
      add(at, ids[version]);
    }
  }
  for (const marker of [
    "APACHE LICENSE VERSION 2.0",
    "APACHE LICENSE, VERSION 2.0",
    "APACHE LICENSE 2.0",
  ]) {
    add(
      text.indexOf(marker),
      text.includes("LLVM EXCEPTION")
        ? "Apache-2.0 WITH LLVM-exception"
        : "Apache-2.0",
    );
  }
  for (const [phrase, id] of LICENSE_GRANT_PHRASES) {
    add(text.indexOf(phrase), id);
  }
  // A notice can hold several BSD texts (one per copyright holder), each read
  // up to where the next one starts.
  const bsdPhrase = "REDISTRIBUTION AND USE IN SOURCE AND BINARY FORMS";
  for (
    let bsdAt = text.indexOf(bsdPhrase);
    bsdAt >= 0;
    bsdAt = text.indexOf(bsdPhrase, bsdAt + bsdPhrase.length)
  ) {
    const nextAt = text.indexOf(bsdPhrase, bsdAt + bsdPhrase.length);
    const clauses = text.slice(
      bsdAt,
      Math.min(bsdAt + 2000, nextAt < 0 ? text.length : nextAt),
    );
    add(
      bsdAt,
      clauses.includes("ALL ADVERTISING MATERIALS MENTIONING")
        ? "BSD-4-Clause"
        : clauses.includes("NEITHER THE NAME") ||
            clauses.includes("THE NAME OF THE AUTHOR MAY NOT BE USED")
          ? "BSD-3-Clause"
          : "BSD-2-Clause",
    );
  }
  const ids = [];
  for (const { id } of found.sort((a, b) => a.at - b.at)) {
    if (!ids.includes(id)) {
      ids.push(id);
    }
  }
  if (ids.length) {
    return ids;
  }
  const guessed = guessLicenseId(content);
  return guessed ? [guessed] : [];
}

/**
 * Method to guess the spdx license id from license contents
 *
 * @param {string} content License file contents
 */
export function guessLicenseId(content) {
  const fromText = licenseIdFromText(content);
  if (fromText) {
    return fromText;
  }
  // Upper-cased once: the text can be a whole licence file and is searched
  // once per known licence name.
  content = content.replace(/\n/g, " ").toUpperCase();
  for (const l of licenseMapping) {
    for (const j in l.names) {
      if (content.indexOf(l.names[j].toUpperCase()) > -1) {
        return l.exp;
      }
    }
  }
  return undefined;
}
