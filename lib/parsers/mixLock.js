import { build } from "@cdxgen/cdx-purl";

import { gitRemoteRepositoryUrl } from "./gitmodules.js";

/**
 * The elements of the Elixir tuple or list that starts at an offset.
 *
 * Only brackets, commas and quoted text are told apart, which is enough to
 * separate the elements of a mix.lock entry. Text that ends early yields the
 * elements read until there.
 *
 * @param {string} text Text of a mix.lock line, or an element of an entry
 * @param {number} [start] Offset of the opening bracket
 * @returns {string[]} Text of each element, trimmed
 */
function elixirElements(text, start = 0) {
  const elements = [];
  let depth = 0;
  let quoted = false;
  let from = start + 1;
  const endElement = (end) => {
    const element = text.slice(from, end).trim();
    if (element) {
      elements.push(element);
    }
  };
  for (let index = start; index < text.length; index++) {
    const character = text[index];
    if (quoted) {
      if (character === "\\") {
        index++;
      } else if (character === '"') {
        quoted = false;
      }
    } else if (character === '"') {
      quoted = true;
    } else if (character === "{" || character === "[") {
      depth++;
    } else if (character === "}" || character === "]") {
      depth--;
      if (depth === 0) {
        endElement(index);
        return elements;
      }
    } else if (character === "," && depth === 1) {
      endElement(index);
      from = index + 1;
    }
  }
  endElement(text.length);
  return elements;
}

/**
 * The text of an atom such as `:jason` or of a string such as `"1.4.0"`.
 *
 * @param {string|undefined} element Element of an entry
 * @returns {string} The name or the text, without its punctuation
 */
function elixirText(element) {
  return (element || "").replace(/^:/, "").replaceAll('"', "");
}

/**
 * Read the entries of a mix.lock file. Mix writes each one on a line of its
 * own: `"app": {:hex, :package, "version", "inner checksum", [managers],
 * [dependencies], "repository", "outer checksum"}` for a Hex package, where
 * the outer checksum is the SHA-256 of the package tarball and older versions
 * of Mix leave out the last elements, and `"app": {:git, "url", "commit",
 * [options]}` for a git checkout.
 *
 * @param {string} mixData Contents of a mix.lock file
 * @returns {Object[]} Component of each entry, with the application name it is
 *   locked under as `app` and those of its dependencies as `dependencies`
 */
function readMixLock(mixData) {
  const entries = [];
  for (const line of (mixData || "").split("\n")) {
    const start = line.search(/\{\s*:(?:hex|git)\s*,/);
    if (start === -1) {
      continue;
    }
    const [kind, ...elements] = elixirElements(line, start);
    const app = line.slice(0, start).split('"').at(-2);
    if (kind === ":hex") {
      const name = elixirText(elements[0]);
      const version = elixirText(elements[1]);
      if (!name || !version || elements.length < 3) {
        continue;
      }
      const checksum = elixirText(elements[6]);
      const component = { name, version };
      if (/^[0-9a-f]{64}$/i.test(checksum)) {
        component._integrity = `sha256-${checksum.toLowerCase()}`;
      }
      entries.push({
        app: app || name,
        component,
        ref: decodeURIComponent(build({ type: "hex", name, version })),
        dependencies: elixirElements(elements[4] || "").map((dependency) =>
          elixirText(elixirElements(dependency)[0]),
        ),
      });
      continue;
    }
    const commit = elixirText(elements[1]);
    if (!app || !commit) {
      continue;
    }
    const repository = gitRemoteRepositoryUrl(elixirText(elements[0]));
    const purl = build({
      type: "hex",
      name: app,
      version: commit,
      qualifiers: repository
        ? { vcs_url: `git+${repository}@${commit}` }
        : undefined,
    });
    const ref = decodeURIComponent(purl);
    entries.push({
      app,
      component: {
        name: app,
        version: commit,
        purl,
        "bom-ref": ref,
        ...(repository
          ? { externalReferences: [{ type: "vcs", url: repository }] }
          : {}),
      },
      ref,
      dependencies: [],
    });
  }
  return entries;
}

/**
 * The packages a mix.lock file locks.
 *
 * @param {string} mixData Contents of a mix.lock file
 * @returns {Object[]} Components
 */
export function mixLockComponents(mixData) {
  return readMixLock(mixData).map((entry) => entry.component);
}

/**
 * The dependencies between the packages of a mix.lock file. A dependency that
 * is not locked, such as an optional one the project does not use, is left out.
 *
 * @param {string} mixData Contents of a mix.lock file
 * @returns {Object[]} Dependency entries with `ref` and `dependsOn`
 */
export function mixLockDependencies(mixData) {
  const entries = readMixLock(mixData);
  const refByApp = new Map(entries.map((entry) => [entry.app, entry.ref]));
  return entries.map((entry) => ({
    ref: entry.ref,
    dependsOn: [
      ...new Set(
        entry.dependencies.map((app) => refByApp.get(app)).filter(Boolean),
      ),
    ].sort(),
  }));
}
