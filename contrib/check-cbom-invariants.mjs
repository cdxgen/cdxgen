#!/usr/bin/env node
// Checks the CBOM invariants of issue 4930 section 6 against one or more BOMs
// (see lib/validator/cbomInvariants.js for the rules).
//
// Usage: node contrib/check-cbom-invariants.mjs <bom.json|-> [...]
// Exits non-zero when any invariant is violated; prints one line per
// violation. Pass --quiet to print a summary only.

import { readFileSync } from "node:fs";

import { checkCbomInvariants } from "../lib/validator/cbomInvariants.js";

const quiet = process.argv.includes("--quiet");
const args = process.argv.slice(2).filter((arg) => arg !== "--quiet");
if (!args.length) {
  console.log("usage: node contrib/check-cbom-invariants.mjs <bom.json> [...]");
  process.exit(2);
}
let total = 0;
let files = 0;
for (const file of args) {
  let bom;
  try {
    bom = JSON.parse(
      file === "-" ? readFileSync(0, "utf-8") : readFileSync(file, "utf-8"),
    );
  } catch (error) {
    console.log(`${file}: unreadable (${error.message})`);
    total++;
    continue;
  }
  files++;
  const violations = checkCbomInvariants(bom, file);
  if (!quiet) {
    for (const violation of violations) {
      console.log(violation);
    }
  }
  total += violations.length;
}
console.log(`${files} BOM(s) checked, ${total} violation(s)`);
process.exit(total ? 1 : 0);
