import { homedir } from "node:os";
import { join } from "node:path";

import { readEnvironmentVariable } from "../core/activity.js";
import { safeExistsSync } from "../core/fs.js";
import { isWin } from "../core/paths.js";
import { readBoundedText } from "./agentHarnessUtils.js";
import { reduceMarketplaceSource } from "./agentOrigin.js";
import { parseJsonLike } from "./jsonLike.js";

/**
 * The VS Code agent plugin marketplaces the user configured, read from the
 * `chat.plugins.marketplaces` array of strings in the VS Code user
 * settings.json (agent plugin reference, code.visualstudio.com, pinned in
 * cdxgen/cdxgen#5080). Each entry is a shorthand GitHub repository, a git
 * URL, or a file URI, and is recorded reduced to scheme, host and
 * repository on the Copilot component, where the marketplace allowlist can
 * check it. The Copilot CLI installed-plugins folder is not read: its path
 * is not confirmed on an installed copy (cdxgen/cdxgen#5080), and until it
 * is, nothing is guessed.
 */

// Largest settings.json read. A user settings file can carry a lot of
// unrelated state, so the cap is generous.
const MAX_SETTINGS_BYTES = 2 * 1024 * 1024;

/**
 * The user settings.json of VS Code, per platform.
 *
 * @param {string} home Home directory to resolve against
 * @returns {string|undefined} The settings path, or undefined
 */
export function vscodeUserSettingsPath(home) {
  if (isWin) {
    const appData =
      readEnvironmentVariable("APPDATA") || join(home, "AppData", "Roaming");
    return join(appData, "Code", "User", "settings.json");
  }
  if (process.platform === "darwin") {
    return join(
      home,
      "Library",
      "Application Support",
      "Code",
      "User",
      "settings.json",
    );
  }
  const xdgConfigHome =
    readEnvironmentVariable("XDG_CONFIG_HOME") || join(home, ".config");
  return join(xdgConfigHome, "Code", "User", "settings.json");
}

/**
 * Read the configured agent plugin marketplaces.
 *
 * @param {string} home Home directory the settings are read from
 * @param {Object} [options] Scan options; vscodeUserSettingsPath overrides
 *   the settings location for tests
 * @returns {string[]} Marketplace sources reduced to scheme, host and
 *   repository, sorted, without duplicates
 */
export function readVscodePluginMarketplaces(home, options = {}) {
  const settingsPath =
    options.vscodeUserSettingsPath || vscodeUserSettingsPath(home);
  if (!settingsPath || !safeExistsSync(settingsPath)) {
    return [];
  }
  const raw = readBoundedText(settingsPath, MAX_SETTINGS_BYTES);
  if (raw === undefined) {
    return [];
  }
  let settings;
  try {
    settings = parseJsonLike(raw);
  } catch {
    // VS Code settings tolerate comments; a file neither parser accepts is
    // skipped rather than half-read.
    return [];
  }
  const marketplaces = settings?.["chat.plugins.marketplaces"];
  if (!Array.isArray(marketplaces)) {
    return [];
  }
  const reduced = [];
  for (const entry of marketplaces) {
    const source = reduceMarketplaceSource(`${entry ?? ""}`.trim());
    if (source) {
      reduced.push(source);
    }
  }
  return [...new Set(reduced)].sort();
}

/**
 * Read the VS Code Copilot state into the shared harness registry shape.
 *
 * @param {Object} harnessDirs Resolved harness directories
 * @param {Object} [options] Scan options
 * @returns {Object} The registry state of the harness
 */
export function readCopilotRegistry(harnessDirs, options = {}) {
  const home = harnessDirs.home || homedir();
  const marketplaces = readVscodePluginMarketplaces(home, options);
  return {
    harness: "copilot",
    records: [],
    components: [],
    services: [],
    dependencies: [],
    policy: marketplaces.length
      ? { "cdx:agent:marketplaceSource": marketplaces.join(",") }
      : {},
    counts: {},
  };
}
