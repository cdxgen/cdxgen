/**
 * The license tables of `data/`, each read once on first use.
 */

import { readDataJson } from "../core/dataFiles.js";

const loaded = new Map();

// Only a successful read is kept, so a failing file is reported on every use.
const loadOnce = (fileName, tables) => {
  let data = loaded.get(fileName);
  if (!data) {
    data = readDataJson(fileName, tables);
    loaded.set(fileName, data);
  }
  return data;
};

/** @returns {{licenses: Object, exceptions: Object}} The SPDX License List */
export const loadSpdxLicenseList = () =>
  loadOnce("spdx-license-list.json", ["licenses", "exceptions"]);

/** @returns {Object} License database entries by key */
export const loadLicenseDb = () => loadOnce("license-db.json.gz");

/** @returns {Object} SPDX identifiers by normalised license name */
export const loadLicenseAliases = () => loadOnce("license-aliases.json.gz");

/** @returns {Object} Replacements of deprecated SPDX identifiers */
export const loadLicenseDeprecations = () =>
  loadOnce("license-deprecations.json");
