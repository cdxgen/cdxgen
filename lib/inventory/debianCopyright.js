// Reader of the copyright file that every Debian package installs in
// usr/share/doc/<package>, which is the only place where such a package states
// its licences.
// https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/

import { readRegularTextFile } from "../core/boundedFile.js";
import { rootfsReadPath } from "../core/rootfsLinks.js";
import { getSpdxListedLicenseId } from "./spdxExpression.js";

// The file of chromium, one of the longest, has less than 4 MiB.
const MAX_COPYRIGHT_BYTES = 8 * 1024 * 1024;
const MAX_LICENSES = 128;
const MAX_NAME_LENGTH = 128;

const PACKAGE_NAME = /^[a-z0-9][a-z0-9+.-]{0,127}$/;
const GNU_NAME = /^(AGPL|GPL|LGPL|GFDL)(-NIV)?-(\d)(?:\.(\d))?(?:\.0)?(\+?)$/i;
// Short names of the format that differ from the id of the same licence
const OTHER_NAMES = { expat: "MIT", cc0: "CC0-1.0" };

/**
 * Turn a short name of the copyright format into a CycloneDX licence. A name
 * gets an SPDX id only when it means that one licence. `BSD`, `GPL` without a
 * version, or a name the package made up stays a name.
 *
 * @param {string} name Short name, such as `GPL-2+`
 * @returns {{id: string}|{name: string}} Licence
 */
const toLicense = (name) => {
  const gnu = GNU_NAME.exec(name);
  const id = gnu
    ? `${gnu[1].toUpperCase()}-${gnu[3]}.${gnu[4] ?? 0}${gnu[2] ? "-no-invariants" : ""}-${gnu[5] ? "or-later" : "only"}`
    : (OTHER_NAMES[name.toLowerCase()] ?? name);
  const listedId = getSpdxListedLicenseId(id);
  return listedId ? { id: listedId } : { name };
};

// "GPL-2+ with OpenSSL exception" is one licence. Everything else is taken
// apart: the format joins names with `or`, `and` and a comma.
const splitNames = (value) =>
  value.split(/\s+(?:or|and)\s+|\s*[,|]\s*(?:(?:or|and)\s+)?/i);

const GNU_FAMILIES = {
  affero: "AGPL",
  "free documentation": "GFDL",
  lesser: "LGPL",
  library: "LGPL",
};

// "GNU Lesser General Public License as published by the Free Software
// Foundation; either version 2.1 of the License, or (at your option) any later
// version", with the words of one sentence in between.
const LATER_VERSION =
  /\bGNU (?:(affero|lesser|library) )?(?:general public|(free documentation)) licen[sc]e(?:(?!\bGNU\b)[^.]){0,160}?\bversion (\d(?:\.\d)?)(?: of the licen[sc]e)?,? or,? (?:\(at your option\),? )?any later version/gi;

/**
 * Read the licences of a text that does not follow the machine-readable
 * format. The policy of Debian has it refer to the common licences by file
 * name, and `GPL-2` there names the file with the text, for code under version
 * 2 only as well as for code under any later version. The text decides, and
 * when it does not, the name of the file is all that is reported.
 *
 * @param {string} text Content of the copyright file
 * @returns {Object[]} Licences
 */
const referredLicenses = (text) => {
  const files = new Set();
  for (const [, file] of text.matchAll(
    /\/usr\/share\/common-licenses\/([A-Za-z][\w.+-]{0,40}\w)/g,
  )) {
    files.add(file);
  }
  const words = files.size ? text.replace(/[\s*#]+/g, " ") : "";
  const allowsLater = /\blater\b/i.test(words);
  const laterVersions = [
    ...new Set(
      Array.from(words.matchAll(LATER_VERSION), ([, kind, doc, version]) => {
        const family = GNU_FAMILIES[(kind ?? doc)?.toLowerCase()] ?? "GPL";
        return `${family}-${version.replace(/\.0$/, "")}`;
      }),
    ),
  ];
  return [...files].flatMap((file) => {
    if (/^(?:Apache|MPL|CC0)-/.test(file)) {
      return [toLicense(file)];
    }
    if (!/^(?:AGPL|GPL|LGPL|GFDL)(?:-\d(?:\.\d)?)?$/.test(file)) {
      return [{ name: file }];
    }
    const later = laterVersions.filter(
      (name) => name === file || name.startsWith(`${file}-`),
    );
    if (later.length) {
      return later.map((name) => toLicense(`${name}+`));
    }
    return [
      file.includes("-") && !allowsLater
        ? toLicense(file)
        : { name: `common-licenses/${file}` },
    ];
  });
};

/**
 * Parse the copyright file of a Debian package.
 *
 * The result lists every licence the file names, for any part of the source
 * package. It does not say that all of them apply to the package.
 *
 * @param {string} text Content of the file
 * @returns {Object[]} CycloneDX licence choices, empty when none is stated
 */
export function parseDebianCopyright(text) {
  const values = new Set();
  if (/^Format(?:-Specification)?:/im.test(text.slice(0, 4096))) {
    for (const [, value] of text.matchAll(
      /^License:[ \t]*(\S[^\n]{0,1000})$/gim,
    )) {
      values.add(value.trim());
    }
  }
  let licenses;
  if (values.size) {
    const names = new Set([...values].flatMap(splitNames));
    licenses = [...names]
      .map((name) => name.trim())
      .filter((name) => name && name !== "none")
      .map(toLicense);
    const [only] = values;
    if (
      values.size === 1 &&
      licenses.length > 1 &&
      licenses.every(({ id }) => id) &&
      !only.includes(",") &&
      !(/ and /i.test(only) && / or /i.test(only))
    ) {
      const operator = / or /i.test(only) ? " OR " : " AND ";
      return [{ expression: licenses.map(({ id }) => id).join(operator) }];
    }
  } else {
    licenses = referredLicenses(text);
  }
  const unique = new Map();
  for (const license of licenses) {
    const key = license.id ?? license.name;
    if (key.length <= MAX_NAME_LENGTH && unique.size < MAX_LICENSES) {
      unique.set(key, { license });
    }
  }
  return [...unique.values()];
}

/**
 * Read the licences of an installed Debian package.
 *
 * @param {string} rootDir Root filesystem
 * @param {string} packageName Name of the binary package
 * @returns {Object[]|undefined} CycloneDX licence choices, or undefined when
 *   the package has no copyright file
 */
export function readDebianLicenses(rootDir, packageName) {
  if (!PACKAGE_NAME.test(packageName)) {
    return undefined;
  }
  const text = readRegularTextFile(
    rootfsReadPath(rootDir, `usr/share/doc/${packageName}/copyright`),
    MAX_COPYRIGHT_BYTES,
    rootDir,
  );
  return text === undefined ? undefined : parseDebianCopyright(text);
}
