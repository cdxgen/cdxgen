// Prints the tag of the release whose container images are rebuilt: the
// highest stable version, whatever its publication date, because older series
// get patch releases after newer ones.
//
// Usage: node determine-rebuild-tags.js releases.json
import fs from "node:fs";

const STABLE_TAG = /^v(\d+)\.(\d+)\.(\d+)$/;

/**
 * Finds the tag of the highest stable release.
 *
 * @param {Object[]} releases Output of `gh release list` with the fields tagName, isDraft and isPrerelease, in any order
 * @returns {string|undefined} Tag such as v13.12.1, or undefined if there is none
 */
export function findLastRelease(releases) {
  const versions = releases
    .filter((release) => !release.isDraft && !release.isPrerelease)
    .map((release) => STABLE_TAG.exec(release.tagName))
    .filter(Boolean)
    .map(([tag, ...parts]) => ({ tag, parts: parts.map(Number) }));
  versions.sort(
    ({ parts: a }, { parts: b }) => b[0] - a[0] || b[1] - a[1] || b[2] - a[2],
  );
  return versions[0]?.tag;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const releases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
  if (!Array.isArray(releases)) {
    throw new TypeError("Expected a JSON array of releases");
  }
  const tag = findLastRelease(releases);
  if (!tag) {
    throw new Error("No stable release found");
  }
  console.log(tag);
}
