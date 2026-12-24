/**
 * The rules OpenSSL applies to a cipher string, for the suites the string
 * names (#4962). A keyword such as HIGH names no suite, so the answer is
 * never expanded from one; a keyword only decides what happens to the named
 * suites it covers. Which suites a keyword covers, and the security level a
 * suite stays selected at, come from data/tls-cipher-suites.json, which holds
 * the output of `openssl ciphers -V`. TLS 1.3 suites are configured apart
 * from the string and no rule applies to them.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";

const cipherData = JSON.parse(
  readFileSync(join(dirNameStr, "data", "tls-cipher-suites.json"), "utf-8"),
);

/** Suite name to [IANA code point, strength bits, highest @SECLEVEL]. */
export const TLS_CIPHER_SUITES = cipherData.suites;

/**
 * The name in TLS_CIPHER_SUITES of each standard suite name, such as
 * `TLS_RSA_WITH_AES_128_CBC_SHA`, the spelling Java configures.
 */
export const TLS_STANDARD_SUITE_NAMES = cipherData.standardNames;

const keywordMembers = new Map(
  Object.entries(cipherData.keywords).map(([keyword, members]) => [
    keyword,
    new Set(members),
  ]),
);

const isTls13 = (name) => name.startsWith("TLS_");

const covers = (selector, suite) =>
  selector
    .split("+")
    .every((part) => part === suite || keywordMembers.get(part)?.has(suite));

/**
 * Applies a cipher string to the suites it names.
 *
 * @param {string} value Cipher string as configured
 * @returns {{named: string[], selected: string[]}} The suites the string
 *   names below TLS 1.3, and those of them that stay selected, in the order
 *   of preference the string gives them
 */
export function applyCipherString(value) {
  const items = String(value || "")
    .split(/[:,;\s]+/)
    .filter(Boolean);
  const named = [
    ...new Set(
      items.filter(
        (item) => Object.hasOwn(TLS_CIPHER_SUITES, item) && !isTls13(item),
      ),
    ),
  ];
  let selected = [];
  const killed = new Set();
  let securityLevel;
  for (const item of items) {
    if (item === "@STRENGTH") {
      selected.sort(
        (left, right) =>
          TLS_CIPHER_SUITES[right][1] - TLS_CIPHER_SUITES[left][1],
      );
      continue;
    }
    if (item.startsWith("@")) {
      if (item.startsWith("@SECLEVEL=")) {
        securityLevel = Number(item.slice("@SECLEVEL=".length));
      }
      continue;
    }
    const operator = "!-+".includes(item[0]) ? item[0] : "";
    const selector = item.slice(operator.length);
    const matched = named.filter((suite) => covers(selector, suite));
    if (operator === "") {
      for (const suite of matched) {
        if (!killed.has(suite) && !selected.includes(suite)) {
          selected.push(suite);
        }
      }
      continue;
    }
    const moved = selected.filter((suite) => matched.includes(suite));
    selected = selected.filter((suite) => !matched.includes(suite));
    if (operator === "+") {
      selected.push(...moved);
    } else if (operator === "!") {
      for (const suite of matched) {
        killed.add(suite);
      }
    }
  }
  if (securityLevel > 0) {
    selected = selected.filter(
      (suite) => TLS_CIPHER_SUITES[suite][2] >= securityLevel,
    );
  }
  return { named, selected };
}
