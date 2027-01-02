/**
 * The catalogue of messages cdxgen reports when something goes wrong.
 *
 * Every entry has a code, one sentence on what happened and one on what to do.
 * A code is `CDX` and four digits, taken from the range of its area in
 * {@link MESSAGE_AREAS}. A code never changes its meaning and is never given to
 * another message, so it can be searched for and matched in a script.
 * `docs/MESSAGES.md` is generated from this file by
 * `contrib/gen-messages-doc.mjs`.
 *
 * Texts hold no version of a tool and no image tag. Such things are values that
 * the caller passes in, and container images come from {@link containerImage}.
 */

import { recordNote } from "./notes.js";
import { redactPackageManagerOutput } from "./outputRedaction.js";
import { CDXGEN_VERSION } from "./state.js";
import { escapeControlCharacters } from "./text.js";

const DOCS_URL =
  "https://github.com/cdxgen/cdxgen/blob/master/docs/MESSAGES.md";
const MAX_VALUE_LENGTH = 200;
const ACTION_INDENT = " ".repeat(8);
const PLACEHOLDER = /\{([A-Za-z]+)\}/g;

/** The areas of the catalogue and the range of numbers each one owns. */
export const MESSAGE_AREAS = Object.freeze({
  cli: { title: "Command line and input", from: 1000, to: 1099 },
  output: { title: "Output, validation and signing", from: 1100, to: 1199 },
  java: { title: "Java, Gradle, Maven and sbt", from: 1200, to: 1299 },
  javascript: { title: "JavaScript", from: 1300, to: 1399 },
  python: { title: "Python", from: 1400, to: 1499 },
  compiled: { title: "Go, Rust and .NET", from: 1500, to: 1599 },
  scripting: {
    title: "Ruby, PHP, Swift and other languages",
    from: 1600,
    to: 1699,
  },
  containers: {
    title: "Containers and operating system packages",
    from: 1700,
    to: 1799,
  },
  network: {
    title: "Downloads, registries and submission",
    from: 1800,
    to: 1899,
  },
  analysis: { title: "Source and binary analysis", from: 1900, to: 1999 },
});

/** Words used for a placeholder whose value the caller did not pass. */
const NEUTRAL_VALUES = Object.freeze({
  count: "some",
  path: "given",
  file: "given",
  name: "given",
  host: "unknown host",
  tool: "build tool",
  reason: "no reason given",
});

/**
 * The reference of a cdxgen container image at the tag of this release.
 *
 * @param {string} [variant] Name after `cdxgen-`, such as `temurin-java21`.
 *   Without one the default image is named.
 * @returns {string} Image reference with its tag
 */
export function containerImage(variant) {
  const name = variant ? `cdxgen-${variant}` : "cdxgen";
  return `ghcr.io/cdxgen/${name}:v${CDXGEN_VERSION.split(".")[0]}`;
}

/**
 * The page that describes a code.
 *
 * @param {string} code Message code
 * @returns {string} URL of the heading in the generated documentation
 */
export function messageDocUrl(code) {
  return `${DOCS_URL}#${code.toLowerCase()}`;
}

// Each row is code, severity, what happened, what to do and, where the action
// names a container image, the variant used when the caller passes none.
const ENTRIES = {
  cli: [
    [
      "CDX1001",
      "error",
      "The path {path} does not exist.",
      "Check the spelling, or pass -t docker if it names a container image.",
    ],
    [
      "CDX1002",
      "error",
      "The path {path} cannot be read ({reason}).",
      "Give the current user read access to the path, or scan another directory.",
    ],
    [
      "CDX1003",
      "error",
      "The option {name} is not known.",
      "Run cdxgen --help to see the options.",
    ],
    [
      "CDX1004",
      "error",
      "The project type {name} is not known.",
      "Pick a type listed in docs/PROJECT_TYPES.md and pass it with -t.",
    ],
    [
      "CDX1005",
      "error",
      "More than one path was given: {name} was not expected.",
      "Pass one path, or separate several directories with commas.",
    ],
    [
      "CDX1006",
      "error",
      "The option values cannot be used together or are not supported: {reason}",
      "Change the options named above and run cdxgen --help to see the accepted values.",
    ],
    [
      "CDX1007",
      "error",
      "The config file {file} could not be parsed.",
      "Fix the syntax of the file, or remove it from the directory.",
    ],
    [
      "CDX1008",
      "warning",
      "The config file {file} sets {name}, which cdxgen ignores.",
      "Pass the option on the command line if you meant it.",
    ],
    [
      "CDX1009",
      "security",
      "The config file sets server-url but the API key comes from you, so the server was ignored.",
      "Pass --server-url on the command line to send the BOM there.",
    ],
    [
      "CDX1010",
      "error",
      "The path {path} is outside CDXGEN_ALLOWED_PATHS or is not allowed on this platform.",
      "Scan a directory inside the allowed paths, or add it to CDXGEN_ALLOWED_PATHS.",
    ],
    [
      "CDX1011",
      "error",
      "The package URL {name} could not be resolved to a source repository.",
      "Check the purl, or scan a git URL or a local checkout instead.",
    ],
    [
      "CDX1012",
      "error",
      "The git source {name} cannot be used: {reason}",
      "Check the URL, and set CDXGEN_GIT_ALLOWED_HOSTS to name the hosts you trust.",
    ],
    [
      "CDX1013",
      "error",
      "Secure mode needs a list of allowed git hosts before it clones a repository.",
      "Set CDXGEN_GIT_ALLOWED_HOSTS to the hosts you trust.",
    ],
    [
      "CDX1014",
      "warning",
      "No git tag matches version {version}, so the default branch is scanned.",
      "Pass --git-branch with the branch or tag you want.",
    ],
    [
      "CDX1015",
      "error",
      "The directory {path} does not exist in the cloned repository.",
      "Check the subdirectory in the URL.",
    ],
    [
      "CDX1016",
      "warning",
      "The path {path} contains spaces, which can break build tools.",
      "Rename the directories without spaces.",
    ],
    [
      "CDX1017",
      "error",
      "A required option is missing: {name}.",
      "Add the option and run cdxgen again.",
    ],
    [
      "CDX1018",
      "warning",
      "{name} is skipped in dry run mode.",
      "Run without --dry-run to perform this step.",
    ],
    [
      "CDX1019",
      "error",
      "The terminal interface needs the cdxui binary, which is not installed.",
      "Install @cdxgen/cdxgen-plugins-bin, or set CDXUI_CMD to a cdxui binary.",
    ],
    [
      "CDX1020",
      "error",
      "Secure mode needs permission {name}, which Node.js was not given.",
      "Start Node.js with the --permission flags listed in docs/PERMISSIONS.md.",
    ],
    [
      "CDX1021",
      "warning",
      "The current user cannot read every directory, so the OBOM is incomplete.",
      "Run cdxgen with elevated rights to inventory the whole system.",
    ],
    [
      "CDX1022",
      "warning",
      "{tool} {name} could not be installed, so the scan uses the tools already present.",
      "Check the version and that the install directory is writable, and run with --verbose to see the error.",
    ],
  ],
  output: [
    [
      "CDX1101",
      "error",
      "No BOM was made for {path}, so nothing was written.",
      "Name the ecosystem with -t, add -r for nested projects, or run with --verbose to see what was tried.",
    ],
    [
      "CDX1102",
      "error",
      "The scan failed: {reason}.",
      "Fix the problem named here and run the scan again.",
    ],
    [
      "CDX1103",
      "error",
      "The BOM does not match the CycloneDX schema.",
      "Run cdx-validate -i on the file to see the errors, and report a bug if cdxgen wrote the bad field.",
    ],
    [
      "CDX1104",
      "error",
      "The SPDX export failed validation, so it was not written.",
      "Run again with --verbose to see the errors, and report them to cdxgen.",
    ],
    [
      "CDX1105",
      "error",
      "The BOM could not be signed: {reason}",
      "Check that the private key is in PEM format and that SBOM_SIGN_ALGORITHM matches its key type.",
    ],
    [
      "CDX1106",
      "warning",
      "A signing key is set without an algorithm, so the BOM is not signed.",
      "Set SBOM_SIGN_ALGORITHM, or set it to none to silence this message.",
    ],
    [
      "CDX1107",
      "error",
      "The file {file} could not be written ({reason}).",
      "Check that the directory exists and that the current user can write to it.",
    ],
    [
      "CDX1108",
      "error",
      "The BOM audit found problems at or above the failure severity.",
      "Fix the findings, or change the limit with --bom-audit-fail-severity.",
    ],
    [
      "CDX1109",
      "error",
      "The introspection score {score} is below the required {threshold}.",
      "Fix the problems in the introspection report, or lower --introspect-fail-below.",
    ],
    [
      "CDX1110",
      "warning",
      "This specification version has no version ranges, so they were left out.",
      "Pass --spec-version {version} to keep them.",
    ],
    [
      "CDX1111",
      "warning",
      "The dependency tree may be incomplete: {reason}",
      "Commit a lock file and install the dependencies before the scan.",
    ],
    [
      "CDX1112",
      "warning",
      "The file {file} could not be parsed, so what it lists is missing from the BOM.",
      "Fix the syntax of the file and scan again, or run with --verbose to see the parse error.",
    ],
    [
      "CDX1113",
      "warning",
      "The file {file} could not be read or is larger than the limit, so it was skipped.",
      "Check that it is a regular file inside the project that the current user can read.",
    ],
    [
      "CDX1150",
      "error",
      "{path} is not a readable BOM.",
      "Name a CycloneDX JSON or protobuf file, or an image with an attached BOM.",
    ],
    [
      "CDX1151",
      "error",
      "Failed to parse {file}: {reason}",
      "Check that the file is complete CycloneDX JSON.",
    ],
    [
      "CDX1152",
      "error",
      "The key file {file} cannot be used: {reason}",
      "Name a readable key file with --public-key or --secret-key.",
    ],
    [
      "CDX1153",
      "error",
      "The audit could not run: {reason}",
      "Fix the problem named here and run cdx-audit again.",
    ],
    [
      "CDX1170",
      "error",
      "{file} was not signed: {reason}",
      "Correct the problem and run cdx-sign again.",
    ],
    [
      "CDX1171",
      "error",
      "{file} was not converted: {reason}",
      "Correct the problem and run cdx-convert again.",
    ],
    [
      "CDX1172",
      "error",
      "Converting {file} would lose data, so --fail-on-loss stopped it.",
      "Leave out --fail-on-loss to write the output with these losses.",
    ],
  ],
  java: [
    [
      "CDX1201",
      "error",
      "Gradle could not resolve the dependencies of {name}.",
      "Run with --verbose to see the Gradle output. Check that the project builds with the Java and Gradle here, or use the image {image}.",
      "temurin-java21",
    ],
    [
      "CDX1202",
      "error",
      "Gradle does not recognise an option that cdxgen or GRADLE_ARGS passed.",
      "Remove the option from GRADLE_ARGS, or update the Gradle wrapper of the project. Run with --verbose to see which one.",
    ],
    [
      "CDX1203",
      "error",
      "Gradle could not start because this Gradle does not support the installed Java.",
      "Set JAVA_HOME to a JDK that the Gradle wrapper supports, or use the image {image}.",
      "temurin-java21",
    ],
    [
      "CDX1204",
      "error",
      "Gradle could not read the version catalog of the project.",
      "Fix the catalog file and check that the Gradle build runs.",
    ],
    [
      "CDX1205",
      "error",
      "Maven could not build the dependency tree of {path}, so only its direct dependencies are listed.",
      "Run with --verbose to see the Maven output. Run mvn install there, pass arguments with MVN_ARGS, or use the image {image}.",
      "temurin-java21",
    ],
    [
      "CDX1206",
      "warning",
      "Maven failed on some modules, so the BOM is incomplete.",
      "Run with --verbose to see which modules failed and build the project before the scan.",
    ],
    [
      "CDX1207",
      "error",
      "The project is not a Maven project that can be built here.",
      "Run cdxgen with -t gradle if it uses Gradle, or scan the directory that holds the parent pom.xml.",
    ],
    [
      "CDX1208",
      "warning",
      "sbt could not list the projects of {path}, so they were found by searching the files.",
      "Check that sbt runs in the project directory, or set SBT_CMD.",
    ],
    [
      "CDX1209",
      "error",
      "sbt could not resolve the dependencies of {name}.",
      "Run with --verbose to see the output. Check that sbt and Scala suit the project, use sbt-dependency-lock, or use the image {image}.",
      "java",
    ],
    [
      "CDX1210",
      "error",
      "Bazel did not return any packages for {name}.",
      "Run with --verbose to see the output. Check that bazel is installed and builds the target, or set BAZEL_TARGET to one that does.",
    ],
    [
      "CDX1211",
      "warning",
      "The repository that {tool} downloads from is rate limiting this machine.",
      "Set up a mirror or wait, then run the scan again.",
    ],
    [
      "CDX1212",
      "warning",
      "The Java dependencies were not installed because installation is disabled.",
      "Remove --no-install-deps to resolve the full dependency tree.",
    ],
    [
      "CDX1213",
      "error",
      "Mill could not resolve the dependencies of {name}.",
      "Run with --verbose to see the Mill output, and check that the build runs with mill.",
    ],
    [
      "CDX1214",
      "warning",
      "Maven failed in {path}, which also holds Gradle build files.",
      "Run cdxgen with -t gradle if Gradle is what builds this project.",
    ],
    [
      "CDX1215",
      "warning",
      "Maven could not copy the dependencies of every module in {path}. Jars read for class names: {found}.",
      "Run mvn install there so that the modules can find each other, or pass extra arguments with MVN_ARGS, and scan again.",
    ],
    [
      "CDX1216",
      "warning",
      "Maven found no usable POM for {libraries} in {path}, so their dependencies are missing from the BOM.",
      "Run mvn -U dependency:tree there until it no longer warns about a POM, or pass extra arguments with MVN_ARGS, and scan again.",
    ],
  ],
  javascript: [
    [
      "CDX1301",
      "error",
      "The {tool} install failed, so the BOM is empty or less precise.",
      "Run with --verbose to see the {tool} output, or pass --no-install-deps and commit the lock file.",
    ],
    [
      "CDX1302",
      "warning",
      "The installed Node.js cannot build this project.",
      "Pass a project type that names the Node.js version it needs, such as the ones in docs/PROJECT_TYPES.md.",
    ],
    [
      "CDX1303",
      "warning",
      "npm could not resolve the peer dependencies.",
      "Set NPM_INSTALL_ARGS to --legacy-peer-deps and run the scan again.",
    ],
    [
      "CDX1304",
      "warning",
      "A native module failed to build with node-gyp.",
      "Install the compilers it needs, or run on linux/amd64 with the image {image}.",
      "node",
    ],
    [
      "CDX1305",
      "warning",
      "No lock file was found in {path}, so the BOM may differ from one run to the next.",
      "Generate a lock file with your package manager and commit it.",
    ],
    [
      "CDX1306",
      "error",
      "The lock file {file} could not be parsed, so its dependencies are missing.",
      "Regenerate the lock file with the package manager that wrote it.",
    ],
    [
      "CDX1307",
      "warning",
      "The lock file {file} is newer than cdxgen supports.",
      "Update cdxgen, and treat the components from this file as unchecked.",
    ],
    [
      "CDX1308",
      "security",
      "The package {name} on disk does not match the lock file.",
      "Delete node_modules, reinstall from the lock file and check where the package came from.",
    ],
    [
      "CDX1309",
      "security",
      "Settings in the .npmrc files of the scanned project were ignored for the install.",
      "Put a setting you need in your own npm configuration.",
    ],
    [
      "CDX1310",
      "warning",
      "A workspace of {name} was left out: {reason}.",
      "Keep workspace patterns and names inside the project and unique.",
    ],
    [
      "CDX1311",
      "warning",
      "An extension file of the project is not recorded in the lock file, so the graph is unverified.",
      "Regenerate the lock file so that it records the file.",
    ],
    [
      "CDX1312",
      "warning",
      "The archive {path} could not be read, so its contents are missing.",
      "Check that the file is a complete Electron archive.",
    ],
    [
      "CDX1313",
      "warning",
      "bun.lock is missing in {path} and was not generated: {reason}.",
      "Run {tool} there and commit bun.lock.",
    ],
    [
      "CDX1314",
      "error",
      "The binary lock file {file} could not be converted, so its dependencies are missing.",
      "Write a text lock file with bun install --save-text-lockfile and commit it.",
    ],
    [
      "CDX1315",
      "warning",
      "An extension file changed after the lock file was written, so the dependency graph is unverified.",
      "Regenerate the lock file so that it records the file.",
    ],
    [
      "CDX1316",
      "security",
      "{count} lock file entries point outside the project root and were left out.",
      "Check the lock file named here and where it came from.",
    ],
    [
      "CDX1317",
      "security",
      "{count} lock file entries point outside the project root and were kept.",
      "Check the lock file named here, or use secure mode, which leaves them out.",
    ],
    [
      "CDX1318",
      "error",
      "No npm shrinkwrap or pnpm lock file was found in {path}, so no JavaScript dependencies were collected.",
      "Install the dependencies with your package manager and commit its lock file.",
    ],
    [
      "CDX1319",
      "warning",
      "The installed npm packages were not read to the end, since {reason}, so components inside them are missing.",
      "Scan the projects in the directory one by one.",
    ],
    [
      "CDX1320",
      "warning",
      "{count} programs in the installed npm packages were not read, so components inside them are missing: {reason}.",
      "Install blint with pip or set BLINT_CMD, or use the cdxgen container image.",
    ],
    [
      "CDX1321",
      "warning",
      "No deno.lock was found for the Deno project in {path}, which declares external dependencies, so the BOM may lack them or their exact versions.",
      'Run deno install there and commit deno.lock, or set "lock" to false in the manifest to work without one. Packages imported only by npm:, jsr: or https: specifiers in source files are not checked.',
    ],
  ],
  python: [
    [
      "CDX1401",
      "error",
      "The virtual environment could not be created.",
      "Install a Python that the project supports, or set PYTHON_CMD to it. Run with --verbose to see the error.",
    ],
    [
      "CDX1402",
      "error",
      "Poetry could not install the dependencies.",
      "Run with --verbose to see the Poetry output. Activate the Poetry environment of the project and run cdxgen again.",
    ],
    [
      "CDX1403",
      "error",
      "pip could not install every dependency, so the BOM is incomplete.",
      "Run with --verbose to see the pip output. Install the build tools needed, try --feature-flags safe-pip-install, or use the image {image}.",
      "python313",
    ],
    [
      "CDX1404",
      "error",
      "A version specifier is not valid for this Python.",
      "Scan with a project type for another Python version, as listed in docs/PROJECT_TYPES.md.",
    ],
    [
      "CDX1405",
      "warning",
      "uv was not found or could not install the dependencies.",
      "Put uv on the PATH, or install the dependencies before the scan.",
    ],
    [
      "CDX1406",
      "warning",
      "The Python dependency tree could not be built.",
      "Run with --verbose to see the error, and add --feature-flags safe-pip-install to recover a partial tree.",
    ],
    [
      "CDX1407",
      "warning",
      "The dependency tree of the workspace is flat and therefore wrong.",
      "Scan the root directory that holds every member of the workspace.",
    ],
    [
      "CDX1408",
      "warning",
      "The file {file} was not found, so the dependencies it locks are missing.",
      "Create the lock file with your package manager and commit it.",
    ],
    [
      "CDX1409",
      "error",
      "The pixi install failed: {reason}",
      "Install pixi and run pixi install in the project before the scan.",
    ],
    [
      "CDX1410",
      "security",
      "Secure mode did not run {tool}, so dependencies come from the files only.",
      "Turn secure mode off only for a project you trust.",
    ],
    [
      "CDX1411",
      "warning",
      "The package {name} could not be installed.",
      "Check the name and version, and that the package index you use has it.",
    ],
    [
      "CDX1412",
      "error",
      "The lock file {file} could not be parsed, so the locked dependencies are missing.",
      "Regenerate the lock file with the tool that wrote it, or run with --verbose to see the parse error.",
    ],
  ],
  compiled: [
    [
      "CDX1501",
      "warning",
      "go mod graph failed for {path}, so the dependency tree of the module is incomplete.",
      "Check that the module builds with go build, and set GOPRIVATE and credentials for private modules. Run with --verbose to see the output of go.",
    ],
    [
      "CDX1502",
      "error",
      "go list failed for {path}, so only what go.mod and go mod graph name is listed.",
      "Check that the module builds with go build, or scan the built binary with -t binary --lifecycle post-build. Run with --verbose to see the output of go.",
    ],
    [
      "CDX1503",
      "warning",
      "No package of the Go module {name} matches this platform, so go.mod was used instead.",
      "Set GOOS, GOARCH or CGO_ENABLED to the target you build for.",
    ],
    [
      "CDX1504",
      "warning",
      "The Go dependencies come from go.sum only, which may be inaccurate.",
      "Install Go and keep go.mod in the scanned directory.",
    ],
    [
      "CDX1505",
      "warning",
      "{path} has no Cargo.toml of its own, so rusi analyzes one crate only.",
      "Scan each crate directory to get evidence for: {name}.",
    ],
    [
      "CDX1506",
      "warning",
      "Some Cargo workspace members of {file} were left out: {reason}",
      "Keep the workspace patterns inside the project and narrow them.",
    ],
    [
      "CDX1507",
      "error",
      "The Go build of {path} could not be listed with the given build settings ({reason}), so its components can include modules that the build does not have.",
      "Check that go build works there with the same --golem-overlay, --golem-mod, --golem-tags, --golem-goexperiment and --golem-patterns.",
    ],
    [
      "CDX1531",
      "warning",
      "cargo metadata failed, so the dependency graph may be incomplete.",
      "Run cargo metadata in the project and fix the error it reports, or run with --verbose to see it here.",
    ],
    [
      "CDX1532",
      "error",
      "A cargo command failed.",
      "Check that cargo is installed and can build the project. Run with --verbose to see the output.",
    ],
    [
      "CDX1533",
      "warning",
      "The package {name} in the Cargo files could not be parsed.",
      "Regenerate Cargo.lock with cargo.",
    ],
    [
      "CDX1534",
      "warning",
      "An edge of the Rust dependency graph is ambiguous: {name}.",
      "Regenerate Cargo.lock with a current cargo.",
    ],
    [
      "CDX1561",
      "warning",
      "The .NET dependencies could not be restored, so the BOM may be incomplete.",
      "Run {tool} restore before the scan, or use the image {image}. Run with --verbose to see the output.",
      "debian-dotnet9",
    ],
    [
      "CDX1562",
      "warning",
      "The project needs a .NET SDK that is not installed.",
      "Add a global.json, set DOTNET_ROLL_FORWARD, or use the image {image}.",
      "debian-dotnet9",
    ],
    [
      "CDX1563",
      "warning",
      "The project uses packages that the configured NuGet feeds do not have.",
      "Add the private feed to your NuGet configuration before the scan.",
    ],
    [
      "CDX1564",
      "warning",
      "This project needs msbuild or a Windows machine to restore.",
      "Restore with msbuild on Windows, then run cdxgen there.",
    ],
    [
      "CDX1565",
      "warning",
      "No correct dependency tree was found in project.assets.json.",
      "Restore with the SDK the project needs and scan again.",
    ],
    [
      "CDX1566",
      "warning",
      "{file} imports {name}, which could not be read, so package versions may be missing. Packages without a version: {count}.",
      "Scan the directory that holds the imported file, or run dotnet restore before the scan.",
    ],
  ],
  scripting: [
    [
      "CDX1601",
      "error",
      "bundle install failed.",
      "Check that bundle is installed and the gems build, or commit Gemfile.lock and pass --lifecycle pre-build. Run with --verbose to see the output.",
    ],
    [
      "CDX1602",
      "warning",
      "A native gem extension could not be built.",
      "Install the development libraries it names, or use the image {image}.",
      "debian-ruby34",
    ],
    [
      "CDX1603",
      "warning",
      "This project needs another Ruby or RubyGems version.",
      "Pass a Ruby project type such as the ones in docs/PROJECT_TYPES.md, or use the image {image}.",
      "debian-ruby34",
    ],
    [
      "CDX1604",
      "warning",
      "Some bundler groups were excluded, so their gems may be missing.",
      "Install all groups, or unset BUNDLE_WITHOUT.",
    ],
    [
      "CDX1605",
      "warning",
      "The module names of the gems could not be collected.",
      "Run bundle install first and set CDXGEN_GEM_HOME or GEM_HOME.",
    ],
    [
      "CDX1606",
      "warning",
      "The installed gems hold more than {size} MiB of Ruby source, so the module names of some gems are missing.",
      "Set CDXGEN_GEM_HOME to a directory that holds only the gems of this project.",
    ],
    [
      "CDX1631",
      "error",
      "Composer was not found.",
      "Install composer and put it on the PATH, or set COMPOSER_CMD.",
    ],
    [
      "CDX1632",
      "error",
      "composer install failed.",
      "Run composer install in the project and fix the error it reports, or run with --verbose to see it here.",
    ],
    [
      "CDX1633",
      "error",
      "The composer file {file} is not valid.",
      "Regenerate composer.lock with composer.",
    ],
    [
      "CDX1661",
      "warning",
      "Swift could not resolve the package in {path}.",
      "Scan the directory with the full sources, or build on macOS. Run with --verbose to see the output of swift.",
    ],
    [
      "CDX1662",
      "error",
      "No Podfile.lock was found for {path}, so CocoaPods dependencies are missing.",
      "Run pod install and commit Podfile.lock.",
    ],
    [
      "CDX1663",
      "warning",
      "CocoaPods could not resolve the Podfile, so pods are listed without their targets.",
      "Run pod install in the project, and set CDXGEN_DEBUG_MODE=debug to see the error.",
    ],
    [
      "CDX1664",
      "error",
      "Swift could not resolve the package in {path}, so its dependencies are missing.",
      "Commit Package.resolved, scan the directory with the full sources, or build on macOS. Run with --verbose to see the output of swift.",
    ],
    [
      "CDX1681",
      "warning",
      "{tool} did not work, so the manifest was read by hand.",
      "Install {tool} and put it on the PATH. Run with --verbose to see its output.",
    ],
    [
      "CDX1682",
      "warning",
      "Some {name} hashes could not be resolved, so the dependency graph may be partial.",
      "Fetch the dependencies with the build tool before the scan.",
    ],
  ],
  containers: [
    [
      "CDX1701",
      "error",
      "Docker or Podman could not be reached.",
      "Start the daemon, or set DOCKER_CMD or DOCKER_HOST to the one you use.",
    ],
    [
      "CDX1702",
      "error",
      "The image {name} could not be pulled.",
      "Check the name, log in to the registry, then try docker pull or podman pull.",
    ],
    [
      "CDX1703",
      "warning",
      "The pull of {name} did not finish in time.",
      "Set CDXGEN_DOCKER_PULL_TIMEOUT_MS to a larger value.",
    ],
    [
      "CDX1704",
      "error",
      "{name} is not a valid image reference.",
      "Pass an image as registry/name:tag or by digest.",
    ],
    [
      "CDX1705",
      "error",
      "The image {name} could not be exported or extracted.",
      "Save it with docker save and scan the tar file, or run with --verbose.",
    ],
    [
      "CDX1706",
      "error",
      "The image archive {path} was not found or could not be read.",
      "Check the path of the archive.",
    ],
    [
      "CDX1707",
      "warning",
      "{count} images named by the manifests could not be pulled, so their packages are missing.",
      "Log in to the registries, or build the images before the scan.",
    ],
    [
      "CDX1708",
      "warning",
      "The layer {name} of the image could not be read and was skipped.",
      "Pull the image again and scan it again.",
    ],
    [
      "CDX1709",
      "security",
      "The image holds {name}, which points outside the unpacked archive and was skipped.",
      "Check where the image came from.",
    ],
    [
      "CDX1710",
      "warning",
      "This image can only be scanned with tools that are missing here.",
      "Run the scan on a machine with that runtime, or export the image and scan the tar file.",
    ],
    [
      "CDX1711",
      "security",
      "The login in {name} was not sent to {host}, because it belongs to another registry.",
      "If the login is for {host}, set DOCKER_SERVER_ADDRESS to that host, and correct the serveraddress inside DOCKER_AUTH_CONFIG when it has one. Otherwise log in to {host} with docker login.",
    ],
    [
      "CDX1712",
      "error",
      "No platform of the image {name} is complete in the local copy.",
      "Run {command}, then scan it again.",
    ],
    [
      "CDX1713",
      "error",
      "The image {name} is not available for the platform {platform}.",
      "Try {command}.",
    ],
    [
      "CDX1714",
      "error",
      "{name} is not an image platform.",
      "Pass --platform as os/architecture, such as linux/amd64 or linux/arm/v7.",
    ],
    [
      "CDX1715",
      "warning",
      "The image has more than {count} system files that no package owns, and only these were listed.",
      "Set CDXGEN_MAX_UNPACKAGED_FILES to a larger number.",
    ],
    [
      "CDX1731",
      "warning",
      "The operating system packages of {path} were not scanned.",
      "Install @cdxgen/cdxgen-plugins-bin, or use the image {image}.",
    ],
    [
      "CDX1732",
      "warning",
      "The query {name} of the operating system returned output that could not be read.",
      "Run with --verbose, and report a bug if the query is meant for this platform.",
    ],
    [
      "CDX1733",
      "warning",
      "The helper {tool} failed.",
      "Check that @cdxgen/cdxgen-plugins-bin is installed, or run with --verbose.",
    ],
    [
      "CDX1734",
      "warning",
      "The operating system packages of {path} were not read completely: {reason}.",
      "Scan again, raise CDXGEN_TIMEOUT_MS if the time ran out, or run with --verbose for the output of trivy.",
    ],
    [
      "CDX1735",
      "warning",
      "The crates of {count} Rust programs in the image are not listed: {reason}.",
      "Install blint or set BLINT_CMD, and raise CDXGEN_TIMEOUT_MS if the time ran out.",
    ],
  ],
  network: [
    [
      "CDX1801",
      "warning",
      "{host} is rate limiting or failing, so cdxgen stopped calling it for a while.",
      "Wait and scan again, set GITHUB_TOKEN for GitHub, or use a mirror.",
    ],
    [
      "CDX1802",
      "warning",
      "The metadata of {name} could not be fetched.",
      "Check the network and proxy settings, or run without metadata lookups.",
    ],
    [
      "CDX1803",
      "warning",
      "{name} was not found in the registry.",
      "Check the name, or configure the private registry that holds it.",
    ],
    [
      "CDX1804",
      "security",
      "The download of {name} failed its checksum and was skipped.",
      "Check the source of the file before you use it.",
    ],
    [
      "CDX1805",
      "security",
      "The registry returned a document that names another package, so it was ignored.",
      "Check the registry configuration.",
    ],
    [
      "CDX1806",
      "warning",
      "A download is larger than the limit or not usable: {name}.",
      "Check the source, or raise the limit named in docs/ENV.md.",
    ],
    [
      "CDX1807",
      "error",
      "The Dependency-Track server URL is not a valid http or https URL.",
      "Pass --server-url with an absolute URL.",
    ],
    [
      "CDX1808",
      "error",
      "The host {host} is not in CDXGEN_ALLOWED_HOSTS.",
      "Add the host to CDXGEN_ALLOWED_HOSTS if you trust it.",
    ],
    [
      "CDX1809",
      "error",
      "The arguments for Dependency-Track are incomplete.",
      "Pass --project-id, or --project-name, and name the parent by UUID or by name and version.",
    ],
    [
      "CDX1810",
      "error",
      "Dependency-Track rejected the API key.",
      "Pass --api-key with a key that may create projects and upload a BOM.",
    ],
    [
      "CDX1811",
      "error",
      "{host} does not accept the BOM upload.",
      "Check that --server-url points at the API server of Dependency-Track.",
    ],
    [
      "CDX1812",
      "error",
      "The BOM could not be sent to Dependency-Track: {reason}",
      "Check the server URL, the network and the API key, then submit the file again.",
    ],
    [
      "CDX1813",
      "error",
      "Dependency-Track accepts CycloneDX 1.x only, so this BOM cannot be uploaded.",
      "Pass --spec-version with a 1.x version.",
    ],
    [
      "CDX1814",
      "security",
      "The BOM was not uploaded because only the config file names the destination.",
      "Pass the option on the command line, or trust the host with --internal-registry.",
    ],
    [
      "CDX1815",
      "error",
      "Publishing to the Transparency Exchange API failed: {reason}",
      "Check --tea-publish, --tea-leaf-identifier and --tea-token. The local BOM was written.",
    ],
    [
      "CDX1816",
      "warning",
      "The upstream BOM could not be fetched, so the local BOM is used.",
      "Check the value of --tea-fetch.",
    ],
    [
      "CDX1817",
      "error",
      "git stopped after its time limit.",
      "Set CDXGEN_GIT_TIMEOUT_MS to a larger value.",
    ],
    [
      "CDX1818",
      "warning",
      "A git server redirected, which cdxgen does not follow under the host allow list.",
      "Use the current URL of the repository.",
    ],
    [
      "CDX1819",
      "security",
      "{name} has no checksum that can be checked, {reason}.",
      "Check the source of the file before you use it.",
    ],
    [
      "CDX1820",
      "warning",
      "The search of Maven Central did not answer for {count} archives: {named} have a likely name, and {files} are listed as files.",
      "Scan again later to have them confirmed by their checksum.",
    ],
    [
      "CDX1821",
      "warning",
      "The archive {path} names too many files (limit {limit} MB), so packages inside it may be missing.",
      "Unpack the archive and scan the directory.",
    ],
  ],
  analysis: [
    [
      "CDX1901",
      "warning",
      "atom needs a newer Java than the one it found.",
      "Set JAVA_HOME to a supported JDK, or use the image {image}.",
      "",
    ],
    [
      "CDX1902",
      "warning",
      "atom did not finish in time and was stopped, so its results are incomplete.",
      "Set ATOM_TIMEOUT to allow more time.",
    ],
    [
      "CDX1903",
      "warning",
      "atom failed, so the BOM lacks what comes from source analysis.",
      "Run with CDXGEN_DEBUG_MODE=debug to see the error, and check ATOM_CMD if you set it.",
    ],
    [
      "CDX1904",
      "warning",
      "The dosai analysis of .NET failed, so its evidence is missing.",
      "Install @cdxgen/cdxgen-plugins-bin, or set DOSAI_CMD to a dosai binary.",
    ],
    [
      "CDX1905",
      "warning",
      "A .NET SDK is needed for the slices and none was found.",
      "Install the SDK, or use the image {image}.",
      "debian-dotnet9",
    ],
    [
      "CDX1906",
      "warning",
      "blint is not available or failed.",
      "Install blint with pip, or use the cdxgen container image.",
    ],
    [
      "CDX1907",
      "warning",
      "The analysis report {file} could not be read.",
      "Delete the file and run the scan again.",
    ],
    [
      "CDX1908",
      "warning",
      "The native helper cdxrs could not be used, so the JavaScript path ran.",
      "Nothing is needed. Set CDXGEN_NO_RUST to skip the helper.",
    ],
    [
      "CDX1909",
      "warning",
      "The {tool} analysis of {path} failed ({reason}), so its evidence is missing from the BOM.",
      "Check that @cdxgen/cdxgen-plugins-bin is installed, and run with --verbose to see the output.",
    ],
    [
      "CDX1910",
      "warning",
      "The installed {tool} has no {name} mode, so those findings are missing.",
      "Update @cdxgen/cdxgen-plugins-bin.",
    ],
    [
      "CDX1911",
      "warning",
      "The {tool} report could not be kept at {path} ({reason}); this run still uses it.",
      "Choose a path that the current user can write to and that holds no other file.",
    ],
    [
      "CDX1912",
      "security",
      "golem ran with cgo enabled on {name}, so #cgo directives in the analysed repository could run commands on this host.",
      "Update Go to {version} or later, or scan only repositories you trust.",
    ],
    [
      "CDX1913",
      "warning",
      "The {tool} report is incomplete: {reason}.",
      "See the cdx:{tool}:diagnostic metadata properties of the BOM.",
    ],
    [
      "CDX1914",
      "warning",
      "{reason}, so dosai could not run and the .NET evidence it provides is missing.",
      "Install the .NET runtime or SDK from https://dotnet.microsoft.com/download, or set DOSAI_CMD to the self-contained dosai (-full suffix) from https://github.com/owasp-dep-scan/dosai/releases.",
    ],
    [
      "CDX1915",
      "warning",
      "dosai did not finish within {reason} and was stopped, so its evidence for {path} is missing or incomplete.",
      "Allow more time with CDXGEN_TIMEOUT_MS (milliseconds, every external command).",
    ],
    [
      "CDX1916",
      "warning",
      "dosai wrote more console output than CDXGEN_MAX_BUFFER allows and was stopped, so its evidence for {path} is missing or incomplete.",
      "Raise CDXGEN_MAX_BUFFER (bytes).",
    ],
    [
      "CDX1917",
      "warning",
      "dosai was stopped by {name} before it finished, so its evidence for {path} is missing or incomplete.",
      "A SIGKILL usually means the system ran out of memory; free memory or scan a smaller tree.",
    ],
    [
      "CDX1918",
      "warning",
      "A firmware image could not be linked to this host: {reason}",
      "Pass BOMs of cdxgen -t firmware to --firmware-image-boms, from update capsules for this device.",
    ],
    [
      "CDX1919",
      "warning",
      "cargo changed {file} during the scan, and the file could not be put back.",
      "Check that the current user can write to it, and restore it from version control.",
    ],
    [
      "CDX1920",
      "warning",
      "The AI inventory of {path} is incomplete, because the file could not be scanned: {reason}.",
      "Check that the file is valid. If it is, report it with the file or a part of it that gives the same message.",
    ],
    [
      "CDX1950",
      "warning",
      "The analysis gave no evidence for any component: {reason}",
      "Check that the source directory and -l match the BOM, and run again with CDXGEN_DEBUG_MODE=debug.",
    ],
  ],
};

/** Every message, keyed by its code. */
export const MESSAGES = Object.freeze(
  Object.fromEntries(
    Object.entries(ENTRIES).flatMap(([area, rows]) =>
      rows.map(([code, severity, what, action, image]) => [
        code,
        Object.freeze({
          code,
          area,
          severity,
          what,
          action,
          ...(image === undefined ? {} : { image }),
          doc: messageDocUrl(code),
        }),
      ]),
    ),
  ),
);

/**
 * Make a value fit for a message: control characters are escaped, credentials
 * in URLs and in the environment are removed, and the length is bounded.
 *
 * @param {*} value Value taken from the caller, possibly from a scanned project
 * @returns {string} The bounded text
 */
function cleanValue(value) {
  const joined = Array.isArray(value)
    ? value.join(", ")
    : value instanceof Error
      ? value.message
      : String(value);
  const text = escapeControlCharacters(
    redactPackageManagerOutput(joined.replace(/\s+/g, " ").trim()),
  );
  return text.length > MAX_VALUE_LENGTH
    ? `${text.slice(0, MAX_VALUE_LENGTH - 3)}...`
    : text;
}

/**
 * Fill the placeholders of a catalogue entry.
 *
 * A placeholder without a value takes a neutral word and is listed in
 * `missing`, which tests use to find a call site that passes too little. The
 * `{image}` placeholder has a default image for the entries that name one.
 *
 * @param {string} code Message code
 * @param {Object} [values] Values by placeholder name
 * @returns {{code: string, what: string, action: string, text: string, missing: string[]}}
 *   The filled message. `text` is the code and the two sentences on two lines.
 * @throws {Error} When the code is not in the catalogue
 */
export function formatMessage(code, values = {}) {
  const entry = Object.hasOwn(MESSAGES, code) ? MESSAGES[code] : undefined;
  if (!entry) {
    throw new Error(`Unknown message code: ${code}`);
  }
  const missing = [];
  const fill = (template) =>
    template.replace(PLACEHOLDER, (_match, name) => {
      const value = values[name];
      if (value !== undefined && value !== null && value !== "") {
        return cleanValue(value);
      }
      if (name === "image" && entry.image !== undefined) {
        return containerImage(entry.image);
      }
      missing.push(name);
      return Object.hasOwn(NEUTRAL_VALUES, name)
        ? NEUTRAL_VALUES[name]
        : "unknown";
    });
  const what = fill(entry.what);
  const action = fill(entry.action);
  return {
    code,
    what,
    action,
    text: `${code} ${what}\n${ACTION_INDENT}${action}`,
    missing,
  };
}

/**
 * Record a catalogue message as a note. Notes of one code are folded together.
 *
 * @param {string} code Message code
 * @param {Object} [values] Values by placeholder name
 * @param {Object} [context] Where the problem happened
 * @param {string} [context.ecosystem] Ecosystem that was being scanned
 * @param {string} [context.subject] Path, module or image concerned
 * @param {boolean} [context.decision] Whether the user has to decide something,
 *   which keeps the note from being folded
 * @returns {{code: string, what: string, action: string, text: string, missing: string[]}}
 *   The filled message
 */
export function reportMessage(
  code,
  values,
  { ecosystem, subject, decision } = {},
) {
  const message = formatMessage(code, values);
  recordNote({
    kind: code,
    code,
    severity: MESSAGES[code].severity,
    ecosystem,
    subject: subject === undefined ? undefined : cleanValue(subject),
    message: message.what,
    action: message.action,
    decision,
  });
  return message;
}

/**
 * Report what ended a command. A catalogue value has a length limit, so a
 * longer reason is also printed whole.
 *
 * @param {string} code Message code, whose text has a `{reason}` placeholder
 * @param {{reason: string}} values Values by placeholder name
 * @returns {void}
 */
export function reportFailure(code, values) {
  const reason = escapeControlCharacters(
    redactPackageManagerOutput(`${values.reason}`.trim()),
  );
  const cut = reason.length > MAX_VALUE_LENGTH;
  reportMessage(code, values);
  if (cut) {
    console.error(reason);
  }
}
