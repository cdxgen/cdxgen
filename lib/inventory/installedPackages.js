// What the readers of the pacman and xbps databases share: the components of
// installed packages and the dependencies between them.
//
// The records come from files of a scanned root filesystem. Every value that
// reaches a component is stripped of control characters and bounded here.
//
// Packages have no CPE: both kinds of distribution correct flaws in a new
// revision of the same upstream version, which a CPE cannot tell.

import { sanitizeBomText, sanitizeBomUrl } from "../core/propertySanitizer.js";

const MAX_TEXT_LENGTH = 1024;
const MAX_PATH_LENGTH = 4096;
// A virtual package can have many providers, and all of them are linked.
const MAX_PROVIDERS = 16;

// Control characters, bidirectional overrides and zero-width characters become
// a blank.
function printableText(value, maxLength) {
  const text = `${value ?? ""}`
    .slice(0, maxLength * 2)
    .replace(
      // biome-ignore lint/suspicious/noControlCharactersInRegex: control characters are what this removes
      /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]+/g,
      " ",
    )
    .toWellFormed()
    .trim();
  return text.length > maxLength ? `${text.slice(0, maxLength - 3)}...` : text;
}

/**
 * The path of an installed file, as a package database writes it.
 *
 * @param {string|undefined} text Absolute path, possibly with a line end
 * @returns {string|undefined} The path, or undefined when it is relative, too
 *   long, or has a parent directory or a control character in it
 */
export function installedFilePath(text) {
  const path = `${text ?? ""}`.trimEnd();
  return path.length > 1 &&
    path.length <= MAX_PATH_LENGTH &&
    path[0] === "/" &&
    !path.split("/").includes("..") &&
    // biome-ignore lint/suspicious/noControlCharactersInRegex: control characters are what this rejects
    !/[\u0000-\u001f\u007f]/.test(path)
    ? path
    : undefined;
}

/**
 * The text as a distribution id or version that a purl and a property can
 * hold.
 *
 * @param {string|undefined} text Text of a release file
 * @returns {string|undefined} Lower-case token, or undefined
 */
export function distroToken(text) {
  const token = `${text || ""}`.trim().toLowerCase();
  return /^[a-z0-9][a-z0-9._+~-]{0,63}$/.test(token) ? token : undefined;
}

/**
 * Link the installed packages. A dependency on a package that is not installed
 * gives no edge. A name that no package has is looked up among the names the
 * packages provide. Of the names one dependency is known by, the first that is
 * installed counts, and otherwise the first that another package provides.
 *
 * @param {Object[]} records Package records with `ref`, `depends`, `provides`
 * @returns {{ref: string, dependsOn: string[]}[]} One entry for each package
 */
function linkPackages(records) {
  const refsByName = new Map();
  const providers = new Map();
  for (const record of records) {
    refsByName.set(record.name, record.ref);
  }
  for (const record of records) {
    for (const name of record.provides) {
      const list = providers.get(name) || [];
      if (list.length < MAX_PROVIDERS && !list.includes(record.ref)) {
        list.push(record.ref);
      }
      providers.set(name, list);
    }
  }
  return records.map((record) => {
    const dependsOn = new Set();
    for (const names of record.depends) {
      const installed = names.find((name) => refsByName.has(name));
      const provided = names.find((name) => providers.has(name));
      const refs = installed
        ? [refsByName.get(installed)]
        : providers.get(provided) || [];
      for (const ref of refs) {
        dependsOn.add(ref);
      }
    }
    dependsOn.delete(record.ref);
    return { ref: record.ref, dependsOn: [...dependsOn].sort() };
  });
}

const isPrintableToken = (text) => /^[\x21-\x7e]{1,256}$/.test(text || "");

/**
 * Build the components and the dependency graph of the packages of one
 * database.
 *
 * @param {Object[]} records Package records; each gets its `ref`
 * @param {Object} context Facts all of them share
 * @param {string} context.database Path of the database in the filesystem
 * @param {string} context.namespace Distribution id
 * @param {(record: Object) => string|null} context.purlOf Purl of a record
 * @param {(record: Object) => Object[]} context.propertiesOf Properties of a record
 * @param {(record: Object) => Object[]} context.licensesOf CycloneDX licences
 *   of a record
 * @returns {{components: Object[], dependencies: Object[], entries: Object[]}}
 *   `entries` has the bom-ref, the installed files and the maintainer of every
 *   package
 */
export function buildPackageInventory(records, context) {
  const components = [];
  const entries = [];
  const linked = [];
  const seen = new Set();
  for (const record of records) {
    // Neither pacman nor xbps allows blanks or control characters in these.
    if (![record.name, record.version].every(isPrintableToken)) {
      continue;
    }
    const purl = context.purlOf(record);
    const ref = purl ? decodeURIComponent(purl) : undefined;
    if (!ref || seen.has(ref)) {
      continue;
    }
    seen.add(ref);
    record.ref = ref;
    linked.push(record);
    const component = {
      type: "library",
      group: context.namespace,
      name: record.name,
      version: record.version,
      purl,
      "bom-ref": ref,
      evidence: {
        identity: [
          {
            field: "purl",
            confidence: 1,
            methods: [
              {
                technique: "manifest-analysis",
                confidence: 1,
                value: context.database,
              },
            ],
          },
        ],
      },
    };
    const description = sanitizeBomText(
      printableText(record.description, MAX_TEXT_LENGTH),
    );
    if (description) {
      component.description = description;
    }
    const licenses = context.licensesOf(record);
    if (licenses.length) {
      component.licenses = licenses;
    }
    if (record.hashes?.length) {
      component.hashes = record.hashes;
    }
    const url = printableText(record.url, MAX_TEXT_LENGTH);
    if (/^https?:\/\/[^\s<>"]+$/i.test(url)) {
      component.externalReferences = [
        { type: "website", url: sanitizeBomUrl(url) },
      ];
    }
    const properties = context
      .propertiesOf(record)
      .map(({ name, value }) => ({
        name,
        value: sanitizeBomText(printableText(value, MAX_TEXT_LENGTH)),
      }))
      .filter(({ value }) => value);
    if (properties.length) {
      component.properties = properties;
    }
    components.push(component);
    entries.push({
      component,
      files: record.files,
      maintainer: printableText(record.maintainer, MAX_TEXT_LENGTH),
      ref,
    });
  }
  return { components, dependencies: linkPackages(linked), entries };
}
