/** Reading the cases and preparing the directory each run scans. */

import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import Ajv2020 from "ajv/dist/2020.js";

export const CORPUS_DIR = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
);
export const CASES_DIR = join(CORPUS_DIR, "cases");

const readJson = (file) => JSON.parse(readFileSync(file, "utf-8"));

export function caseValidator() {
  const ajv = new Ajv2020({
    allErrors: true,
    strict: true,
    strictRequired: false,
  });
  return ajv.compile(readJson(join(CORPUS_DIR, "case.schema.json")));
}

/**
 * @param {string} [casesDir]
 * @returns {Object[]} every case, validated, with `dir` set
 */
export function loadCases(casesDir = CASES_DIR) {
  const validate = caseValidator();
  return readdirSync(casesDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort()
    .map((name) => {
      const dir = join(casesDir, name);
      const testCase = readJson(join(dir, "case.json"));
      if (!validate(testCase)) {
        throw new Error(
          `${name}/case.json is not valid: ${JSON.stringify(validate.errors)}`,
        );
      }
      if (testCase.id !== name) {
        throw new Error(`${name}/case.json names the case ${testCase.id}`);
      }
      return { ...testCase, dir };
    });
}

/**
 * Copies what a case scans to `target`: its own `files` directory, or the
 * named files of an existing fixture, which is used by reference so that there
 * is one copy of it.
 */
export function materialize(testCase, target) {
  mkdirSync(target, { recursive: true });
  if (!testCase.fixture) {
    cpSync(join(testCase.dir, "files"), target, { recursive: true });
    return;
  }
  const root = resolve(testCase.dir, testCase.fixture.path);
  for (const file of testCase.fixture.include) {
    const source = join(root, file);
    if (!existsSync(source)) {
      throw new Error(`${testCase.id}: fixture file ${file} is missing`);
    }
    mkdirSync(dirname(join(target, file)), { recursive: true });
    cpSync(source, join(target, file));
  }
}
