import { readFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { safeSpawnSync } from "../core/fs.js";
import { resolvePluginBinary } from "../inventory/plugins.js";

// The pack cdxgen loads on each platform, mirroring the switch in lib/cli/index.js.
const PACK_FILES = {
  win32: "queries-win.json",
  darwin: "queries-darwin.json",
  linux: "queries.json",
};
const packFile = PACK_FILES[process.platform] || PACK_FILES.linux;
const osqueryBin = resolvePluginBinary("osquery");

/**
 * Split a query into identifier and keyword tokens. Quoted string literals
 * are skipped, so keywords inside a pattern or a value never count.
 *
 * @param {string} sql Query text
 * @returns {string[]} Tokens
 */
function sqlTokens(sql) {
  const tokens = [];
  let current = "";
  let quoted = false;
  for (const char of sql) {
    if (char === "'" || char === '"') {
      if (current) {
        tokens.push(current);
        current = "";
      }
      quoted = !quoted;
    } else if (!quoted) {
      if (/[A-Za-z0-9_]/.test(char)) {
        current += char;
      } else if (current) {
        tokens.push(current);
        current = "";
      }
    }
  }
  if (current) {
    tokens.push(current);
  }
  return tokens;
}

// A FROM or JOIN is followed by the table name, unless the query subselects
// there, in which case the next token is a keyword.
const KEYWORDS_AFTER_FROM_OR_JOIN = new Set(["SELECT", "UNNEST"]);

/**
 * List the tables a single query reads, named after FROM and JOIN.
 *
 * @param {string} sql Query text
 * @returns {string[]} Table names in first-seen order
 */
function referencedTables(sql) {
  const tokens = sqlTokens(sql);
  const tables = [];
  for (let i = 0; i < tokens.length; i++) {
    const keyword = tokens[i].toUpperCase();
    if (keyword !== "FROM" && keyword !== "JOIN") {
      continue;
    }
    const candidate = tokens[i + 1];
    if (
      !candidate ||
      KEYWORDS_AFTER_FROM_OR_JOIN.has(candidate.toUpperCase())
    ) {
      continue;
    }
    if (!tables.includes(candidate.toLowerCase())) {
      tables.push(candidate.toLowerCase());
    }
  }
  return tables;
}

describe("the osquery query packs against the bundled osquery tables", () => {
  it("only reads tables the bundled osquery registers on this platform", () => {
    if (!osqueryBin) {
      console.log(
        `No osquery binary resolved (install the cdxgen-plugins-bin package for this platform or set OSQUERY_CMD), so the tables of ${packFile} are not checked against the osquery registry.`,
      );
      return;
    }
    const args = [
      "--S",
      "--disable_database",
      "--json",
      "select name from osquery_registry where registry = 'table';",
    ];
    // The darwin flags match executeOsQuery(), which needs them to run under sudo.
    if (process.platform === "darwin") {
      args.push("--allow_unsafe", "--disable_logging", "--disable_events");
    }
    const result = safeSpawnSync(osqueryBin, args, { timeout: 60000 });
    assert.strictEqual(
      result.status,
      0,
      `the osquery registry query failed: ${result.stderr || result.stdout}`,
    );
    const registry = new Set(
      JSON.parse(result.stdout).map((row) => String(row.name).toLowerCase()),
    );
    const pack = JSON.parse(
      readFileSync(
        join(import.meta.dirname, "..", "..", "data", packFile),
        "utf-8",
      ),
    );
    const missing = [];
    for (const [category, entry] of Object.entries(pack)) {
      for (const table of referencedTables(entry.query)) {
        if (!registry.has(table)) {
          missing.push(`${category}: ${table}`);
        }
      }
    }
    assert.deepEqual(
      missing,
      [],
      `every table in ${packFile} must exist in the bundled osquery registry`,
    );
  });
});
