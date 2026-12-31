/**
 * Self-hosted .NET applications in an extracted image or root filesystem.
 *
 * Advisories name such an application by its GitHub repository. Its main
 * assembly rarely names that repository, so the known applications are listed
 * here. The version comes from dosai: the `<app>.deps.json` beside the
 * assembly often holds the default 1.0.0 instead (jellyfin/1.0.0 in Jellyfin
 * 10.11.6).
 *
 * The scanned tree is untrusted. Assemblies are never run, and each must be a
 * file that resolves inside the root of the scan.
 */

import "../core/directoryOrder.js";

import { basename, dirname, join } from "node:path";

import { globSync } from "glob";

import { realPathWithin } from "../core/boundedFile.js";
import { tryBuildPurl } from "../inventory/purl.js";

export const DOTNET_APP_VERSION_SOURCE_PROPERTY = "cdx:dotnet:appVersionSource";
// How many installations of known applications one image is searched for.
export const MAX_APPLICATIONS = 16;
const FILE_VERSION_PATTERN = /^\d{1,10}(?:\.\d{1,10}){3}$/;

/**
 * The applications cdxgen knows. `assembly` is the name of the main assembly,
 * and `versionParts` how many parts of its four-part file version the releases
 * of the application use.
 *
 * Kavita is left out, because its assembly holds 1.0.0.0 instead of the version
 * of the release.
 */
export const DOTNET_APPLICATIONS = [
  { assembly: "jellyfin", repository: "jellyfin/jellyfin", versionParts: 3 },
  { assembly: "Sonarr", repository: "Sonarr/Sonarr", versionParts: 4 },
  { assembly: "Radarr", repository: "Radarr/Radarr", versionParts: 4 },
  { assembly: "Lidarr", repository: "Lidarr/Lidarr", versionParts: 4 },
  { assembly: "Prowlarr", repository: "Prowlarr/Prowlarr", versionParts: 4 },
  { assembly: "jackett", repository: "Jackett/Jackett", versionParts: 3 },
  { assembly: "EmbyServer", repository: "MediaBrowser/Emby", versionParts: 4 },
  {
    assembly: "BTCPayServer",
    repository: "btcpayserver/btcpayserver",
    versionParts: 3,
  },
  {
    assembly: "DnsServerApp",
    repository: "TechnitiumSoftware/DnsServer",
    versionParts: 3,
  },
  {
    assembly: "Nop.Web",
    repository: "nopSolutions/nopCommerce",
    versionParts: 3,
  },
];

/**
 * @typedef {Object} DotnetApplication
 * @property {{assembly: string, repository: string, versionParts: number}} app
 *   Table entry
 * @property {string} assemblyPath Absolute path of the main assembly
 * @property {string} location Path of the main assembly in the image, starting
 *   with a slash. The one of the executable when that holds the assembly
 * @property {import("../inventory/dotnetBundle.js").BundledFile} [bundledAssembly]
 *   Entry of the main assembly in a single-file application. `assemblyPath` is
 *   then the path of the executable
 */

/**
 * Find the known applications of a root filesystem. The .NET host needs an
 * `<app>.runtimeconfig.json` beside the main assembly, which tells an
 * application from a library of the same name.
 *
 * @param {string} rootDir Extracted root filesystem
 * @param {string[]} [ownedPaths] Root-relative paths a package database owns
 * @returns {DotnetApplication[]} Applications, in path order
 */
export function findDotnetApplications(rootDir, ownedPaths = []) {
  if (!rootDir) {
    return [];
  }
  const names = DOTNET_APPLICATIONS.map((app) => app.assembly).join(",");
  let files = [];
  try {
    files = globSync(`**/{${names}}.runtimeconfig.json`, {
      cwd: rootDir,
      absolute: false,
      nodir: true,
      dot: true,
      follow: false,
      ignore: ["dev/**", "proc/**", "sys/**"],
    })
      .map((file) => file.replaceAll("\\", "/"))
      .sort();
  } catch {
    return [];
  }
  const owned = new Set(
    (ownedPaths || []).map((p) => p.replace(/^\/+/, "").replaceAll("\\", "/")),
  );
  const found = [];
  for (const file of files) {
    const assembly = basename(file, ".runtimeconfig.json");
    const app = DOTNET_APPLICATIONS.find(
      (known) => known.assembly === assembly,
    );
    const assemblyFile = `${file.slice(0, -".runtimeconfig.json".length)}.dll`;
    const assemblyPath = realPathWithin(join(rootDir, assemblyFile), rootDir);
    if (!app || !assemblyPath || owned.has(assemblyFile)) {
      continue;
    }
    found.push({ app, assemblyPath, location: `/${assemblyFile}` });
    if (found.length === MAX_APPLICATIONS) {
      break;
    }
  }
  return found;
}

/**
 * Tell whether a single-file application is a known one.
 * The executable can have any name, so the application is known by the main
 * assembly and the runtime configuration it holds.
 *
 * @param {string} rootDir Extracted root filesystem
 * @param {{file: string, files: import("../inventory/dotnetBundle.js").BundledFile[]}} bundle
 *   Single-file application that `collectDotnetAppPackages()` found
 * @returns {DotnetApplication|undefined} The application, when it is known
 */
export function findBundledDotnetApplication(rootDir, { file, files }) {
  const entryOf = (path) => files.find((entry) => entry.path === path);
  for (const app of DOTNET_APPLICATIONS) {
    const bundledAssembly = entryOf(`${app.assembly}.dll`);
    if (bundledAssembly && entryOf(`${app.assembly}.runtimeconfig.json`)) {
      return {
        app,
        assemblyPath: join(rootDir, file),
        location: `/${file}`,
        bundledAssembly,
      };
    }
  }
  return undefined;
}

/**
 * Turn the file version of a main assembly into the version of the application.
 *
 * @param {Object} app Table entry
 * @param {unknown} fileVersion Four-part file version, as dosai reports it
 * @returns {string|undefined} Version, or undefined when the file has none
 */
export function dotnetApplicationVersion(app, fileVersion) {
  if (
    typeof fileVersion !== "string" ||
    !FILE_VERSION_PATTERN.test(fileVersion) ||
    fileVersion === "0.0.0.0"
  ) {
    return undefined;
  }
  return fileVersion.split(".").slice(0, app.versionParts).join(".");
}

/**
 * Build the component of an application.
 *
 * @param {DotnetApplication} application Application found in the image
 * @param {unknown} fileVersion File version of its main assembly
 * @returns {Object|undefined} Component, or undefined without a version
 */
export function createDotnetApplicationComponent(application, fileVersion) {
  const { app, location } = application;
  const version = dotnetApplicationVersion(app, fileVersion);
  if (!version) {
    return undefined;
  }
  const [namespace, name] = app.repository.split("/");
  const purl = tryBuildPurl({ type: "github", namespace, name, version });
  if (!purl) {
    return undefined;
  }
  return {
    type: "application",
    group: namespace.toLowerCase(),
    name: name.toLowerCase(),
    version,
    purl,
    "bom-ref": decodeURIComponent(purl),
    externalReferences: [
      { type: "vcs", url: `https://github.com/${app.repository}` },
    ],
    properties: [{ name: DOTNET_APP_VERSION_SOURCE_PROPERTY, value: location }],
    evidence: {
      identity: [
        {
          field: "purl",
          confidence: 0.8,
          methods: [
            { technique: "binary-analysis", confidence: 0.8, value: location },
          ],
          concludedValue: purl,
        },
      ],
      occurrences: [{ location }],
    },
  };
}

/**
 * The NuGet packages and runtimes an application ships. Those are the ones a
 * deps.json file in its own directory lists, or for a single-file application
 * the ones listed inside its executable. Another program in the directory that
 * is a single file has its own packages.
 *
 * @param {DotnetApplication} application Application found in the image
 * @param {Object[]} components Components of `collectDotnetAppPackages()`
 * @returns {string[]} Sorted bom-refs
 */
export function dotnetApplicationDependencies(application, components) {
  const directory = dirname(application.location);
  return components
    .filter((component) =>
      component.evidence?.occurrences?.some(
        ({ location }) =>
          location === application.location ||
          (!application.bundledAssembly &&
            location.endsWith(".deps.json") &&
            dirname(location) === directory),
      ),
    )
    .map((component) => component["bom-ref"])
    .sort();
}
