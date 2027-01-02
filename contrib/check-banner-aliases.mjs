#!/usr/bin/env node
/**
 * Look for banner names that data/js-banner-aliases.json should correct.
 *
 * cdnjs publishes the minified files of thousands of libraries, and knows the
 * npm package most of them come from. This script reads the banner of each file
 * the way a scan does, and lists the names that npm contradicts:
 *
 * - alias: npm has this version only of the package named in the fourth column.
 * - nothing: npm has no such version of the name, and no package of the same
 *   repository. The banner is better not tied to any package.
 * - compare: npm has the version, but cdnjs takes the file from another package.
 *
 * Each line has to be judged by hand, since cdnjs also lists forks and packages
 * that were renamed.
 *
 * usage: node contrib/check-banner-aliases.mjs [library...]
 */
import process from "node:process";

import { findBanners } from "../lib/ecosystems/minjs.js";

const CDNJS = "https://api.cdnjs.com/libraries";
// Banners stand at the head of a file.
const HEAD_BYTES = 16 * 1024;
const CONCURRENCY = 8;
const NPM_NAME = /^(?:@[\w.-]+\/)?[\w.-]+$/;

async function request(url, headers = {}) {
  for (let attempt = 0; ; attempt++) {
    try {
      const response = await fetch(url, {
        headers,
        signal: AbortSignal.timeout(30000),
      });
      if (response.status !== 429 && response.status < 500) {
        return response;
      }
    } catch (err) {
      if (attempt === 3) {
        throw err;
      }
    }
    if (attempt === 3) {
      throw new Error(`${url} does not answer`);
    }
    await new Promise((resolve) => setTimeout(resolve, 2000 * 2 ** attempt));
  }
}

const packages = new Map();

/** The versions and the repository of an npm package, if there is one. */
function npmPackage(name) {
  if (!packages.has(name)) {
    const url = `https://registry.npmjs.org/${name.replaceAll("/", "%2f")}`;
    packages.set(
      name,
      (async () => {
        // The short form of the document names no repository.
        const short = await request(url, {
          accept: "application/vnd.npm.install-v1+json",
        });
        if (!short.ok) {
          return { versions: [] };
        }
        const versions = Object.keys((await short.json()).versions ?? {});
        const latest = await request(`${url}/latest`);
        const { repository } = latest.ok ? await latest.json() : {};
        return { versions, repository: repositoryKey(repository) };
      })(),
    );
  }
  return packages.get(name);
}

/** The name of a repository without its owner, who can change. */
function repositoryKey(repository) {
  const url = typeof repository === "string" ? repository : repository?.url;
  return url
    ?.toLowerCase()
    .replace(/\/(?:tree|blob)\/.*$/, "")
    .replace(/(?:\.git)?\/?(?:#.*)?$/, "")
    .split("/")
    .pop();
}

async function check({ name: library, latest, filename }) {
  if (!filename?.endsWith(".js")) {
    return undefined;
  }
  const response = await request(latest, {
    range: `bytes=0-${HEAD_BYTES - 1}`,
  });
  if (!response.ok) {
    return undefined;
  }
  const head = (await response.text()).slice(0, HEAD_BYTES);
  // Other comments in the file can be those of packages bundled with it.
  const [found] = findBanners(head, filename.split("/").pop());
  if (!found) {
    return undefined;
  }
  const answer = {
    library,
    filename,
    key: found.key.toLowerCase(),
    found: `${found.name}@${found.version}`,
  };
  const { autoupdate, repository } = await (
    await request(
      `${CDNJS}/${encodeURIComponent(library)}?fields=autoupdate,repository`,
    )
  ).json();
  const npm = await npmPackage(found.name);
  const published =
    autoupdate?.source === "npm" ? autoupdate.target : undefined;
  if (npm.versions.includes(found.version)) {
    return published && published.toLowerCase() !== found.name
      ? { ...answer, verdict: "compare", published }
      : answer;
  }
  // The package that has this version, would be a right alias.
  for (const name of new Set([published, library, library.toLowerCase()])) {
    if (
      NPM_NAME.test(name || "") &&
      (await npmPackage(name)).versions.includes(found.version)
    ) {
      return { ...answer, verdict: "alias", published: name };
    }
  }
  // A release that npm lacks is still a release of the same project.
  return npm.repository && npm.repository === repositoryKey(repository)
    ? answer
    : { ...answer, verdict: "nothing", published };
}

const only = process.argv.slice(2);
const { results } = await (
  await request(`${CDNJS}?fields=version,filename`)
).json();
const libraries = results.filter(
  ({ name }) => !only.length || only.includes(name),
);
const answers = [];
let next = 0;
await Promise.all(
  Array.from({ length: CONCURRENCY }, async () => {
    while (next < libraries.length) {
      const library = libraries[next++];
      try {
        answers.push(await check(library));
      } catch (err) {
        console.error(`${library.name} was not checked: ${err.message}`);
      }
    }
  }),
);
const named = answers.filter(Boolean);
const problems = named
  .filter(({ verdict }) => verdict)
  .sort((a, b) =>
    `${a.verdict} ${a.library}` < `${b.verdict} ${b.library}` ? -1 : 1,
  );
for (const each of problems) {
  console.log(
    [
      each.verdict,
      each.key,
      each.found,
      each.published ?? "",
      `${each.library}/${each.filename}`,
    ].join("\t"),
  );
}
console.error(
  `${libraries.length} libraries, ${named.length} named by their banner, ${problems.length} to look at.`,
);
