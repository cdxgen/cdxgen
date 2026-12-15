# Lesson 27 - C and C++ SBOMs with Conan, vcpkg, and meson

C and C++ are awkward ecosystems for SBOMs. There is no single lockfile that
describes the world. A project might use Conan, vcpkg, CMake `FetchContent`, git
submodules, meson WrapDB, or just vendor headers straight into the tree. cdxgen
handles all of these in one pass, but it pays to know which inputs it actually
reads and what it does with each.

This lesson walks through generating an SBOM for a C/C++ project, explains the
priority order cdxgen applies, and shows how to read the result.

## Goal

By the end of this lesson you should be able to:

1. Generate an SBOM for any C/C++ project with `cdxgen -t c++`.
2. Predict which files cdxgen will parse and which dependencies end up in the
   BOM.
3. Tell apart resolved dependencies, version requirements, and vendored code.
4. Wire a C/C++ SBOM step into CI.

## Learning Objective

Understand the C/C++ BOM lifecycle in cdxgen: what `createCppBom` reads, how
Conan, vcpkg, meson, and CMake contribute, and how to interpret the resulting
purls and properties.

## 1) The project type and what cdxgen parses

The project type alias is broad on purpose (see `PROJECT_TYPE_ALIASES` in
`lib/core/env.js`):

```
c: ["c", "cpp", "c++", "conan", "collider", "cmake", "meson", "vcpkg"]
```

Any of `c`, `cpp`, `c++`, `conan`, `collider`, `cmake`, `meson` or `vcpkg`
routes to `createCppBom` in
`lib/cli/nativeBom.js`. From one project root, cdxgen looks for all of these in a
single scan:

| File                                                         | Parser                        | What it contributes                                                               |
| ------------------------------------------------------------ | ----------------------------- | --------------------------------------------------------------------------------- |
| `conan.lock`                                                 | `parseConanLockData`          | Resolved packages plus a dependency graph                                         |
| `conanfile.txt`                                              | `parseConanData`              | Flat requires/build_requires list, with scope                                     |
| `collider.lock`                                              | `parseColliderLockData`       | Resolved packages and graph                                                       |
| `CMakeLists.txt`, `*.cmake`                                  | `parseCmakeLikeFile`          | Parent project, `find_package` requirements, configure-time downloads             |
| `meson.build`                                                | `parseCmakeLikeFile`          | Parent project, `dependency()` declarations                                       |
| `vcpkg.json`                                                 | `getCppModules` (cppEvidence) | Parent project and declared dependencies                                          |
| `CMakeCache.txt`                                             | `resolveCmakeContext`         | Resolved versions, FetchContent pins, submodule pins                              |
| `CMakePresets.json`, `CMakeUserPresets.json`                 | `resolveCppBuildContext`      | Configure presets (formulation), and where the build trees are                    |
| `compile_commands.json`, `CMakeFiles/*/CMake*Compiler.cmake` | `resolveCppBuildContext`      | Compilers (formulation), hardening options, the project's own include directories |

There is a deliberate priority: Conan lock files come first because they carry
resolved versions and a real graph. If no lock exists, cdxgen falls back to
`conanfile.txt`. The CMake-like files are parsed afterwards and their entries are
collapsed separately so a `find_package` requirement never overwrites a resolved
Conan version.

Run it:

```bash
cdxgen -t c++ -o bom.json .
```

An explicit `-t c` (or `cpp`, `c++`) also runs include analysis with atom in
header mode; `--deep` switches it to a full parse with function bodies (see
step 6).

## 2) Conan support

`parseConanLockData` understands both Conan formats:

- **Conan 1.x** (`graph_lock.nodes`): every node with a `ref` becomes a
  component, and the `requires` / `build_requires` edges become the dependency
  graph. Node `0` is the parent project.
- **Conan 2.x** (`requires` map): each entry becomes a flat component. The
  `%recipe` suffix is stripped before building the purl.

Conan references are converted to `pkg:conan/...` purls. From a lockfile you get
versions and a tree:

```bash
jq '.components[] | select(.purl | startswith("pkg:conan")) | {name, version, purl}' bom.json
```

When only `conanfile.txt` is present, `parseConanData` reads the `[requires]`
and `[build_requires]` sections. The scope is set accordingly:

- `[requires]` -> `scope: required`
- `[build_requires]` -> `scope: optional`

This is a flat list with no graph, because `conanfile.txt` does not encode one.

Note that `conanfile.py` is not parsed directly. If your project uses the Python
form, export a `conan.lock` first (`conan lock create`) so cdxgen can read
resolved coordinates.

## 3) vcpkg support

cdxgen reads the vcpkg manifest, `vcpkg.json`, with `parseVcpkgManifest`
(`lib/ecosystems/cppEvidence.js`). The read runs no tool, so it happens in every
C/C++ scan, including an auto-detected one where the atom analysis of step 6 is
skipped. When present the manifest is treated as a strong hint about the parent
project and its direct dependencies:

- The manifest `name` and `version` become the parent component.
- Each entry in `dependencies[]` becomes a `generic` component. String entries
  and object entries with a `name` are both accepted. A dependency that declares
  `host: true` is tagged `scope: optional`.
- A port's version is the one vcpkg installed, read from
  `vcpkg_installed/vcpkg/info` in the project or a build directory, with its
  triplet in `cdx:vcpkg:triplet`. Without an installed tree, a version the
  manifest pins in `overrides` is used, marked `cdx:vcpkg:versionSource=override`;
  its `port-version` is a packaging revision and is kept apart in
  `cdx:vcpkg:portVersion`. A `version>=` constraint is only a lower bound, so it
  is recorded as `cdx:vcpkg:minimumVersion` and never becomes the version.

List the vcpkg-sourced components:

```bash
jq '.components[] | select(.evidence.identity.methods[0].value | endswith("vcpkg.json")) | .name' bom.json
```

## 4) Meson and the WrapDB

`meson.build` is parsed by the same `parseCmakeLikeFile` routine that handles
CMake. For meson it specifically recognises:

- `project(name, version: ...)` for the parent component.
- `dependency('foo', version: '...')` declarations. A `>=`/`<=` string is
  recorded as a version specifier; a plain number becomes the version.

Meson dependencies often arrive under a local name that differs from the
upstream package. cdxgen improves confidence here by consulting the bundled
Meson WrapDB (`data/wrapdb-releases.json`, loaded as `mesonWrapDB`). When a
scraped name matches a `PkgProvides` entry, the component is renamed to its
canonical WrapDB name, tagged `cdx:meson:wrapdb:wrap` and
`cdx:meson:wrapdb:latestVersion`, and given the wrap's release archive as a
`distribution` external reference carrying its SHA-256. The hash stays on the
reference: it describes that release, not necessarily the version the project
builds. Confidence rises from 0 to 0.5 because the name and URL are now known.

The project's own `subprojects/*.wrap` files pin what a `dependency()` falls back
to, and cdxgen reads them for the version. A WrapDB wrap records
`wrapdb_version = <upstream>-<wrap revision>`; any `[wrap-file]` names the
`directory` and archive the release unpacks to; a `[wrap-git]` pins a `revision`
that is often a version tag. The wrap's `[provide]` section says which
dependency names it answers. The component then carries the version,
`cdx:meson:wrap`, `cdx:meson:wrap:versionSource` and, for a WrapDB wrap,
`cdx:meson:wrap:revision`, and its confidence rises to 0.7.

## 5) CMake: cache resolution and FetchContent

`CMakeLists.txt` scraping gives you `find_package` names and version
requirements, but not resolved versions. To resolve them, cdxgen reads the build
tree through `resolveCmakeContext` in `lib/ecosystems/cmakeResolver.js`. It looks
for `CMakeCache.txt` in the build directories the project's CMake presets
configure (see below), then in `build/`, `build-*/`, `out/`, `builddir/` and
`cmake-build-*/` at the root and one level below `build/`, `out/` and
`out/build/`, or at an explicit path you pass with `--cmake-cache`.

From the cache and surrounding files it recovers:

- **Resolved versions** for `find_package` entries, recorded with the property
  `cdx:cmake:resolvedVia=cmake-cache`.
- **FetchContent dependencies**, by reading the generated
  `<name>-populate-gitclone.cmake` script for the `GIT_REPOSITORY` and `GIT_TAG`.
  These become components tagged `cdx:cmake:depKind=fetch` and
  `cdx:cmake:resolvedVia=gitclone-script`.
- **Git submodules**, via the gitlinks in the index (`git ls-files --stage`)
  and each checked-out submodule's own commit and tags, combined with
  `.gitmodules`. `git submodule status` is not run, since it can make git run
  a filter command from the scanned repository's config. These become
  components tagged
  `cdx:cmake:depKind=submodule`. An uninitialised submodule is flagged with
  `cdx:cmake:uninitialised=true`, which is the normal case for shallow CI
  clones; the version degrades to the commit SHA.

Without a build tree, the dependencies a project downloads at configure time are
read from the CMake files themselves: `FetchContent_Declare`,
`ExternalProject_Add` and the CPM.cmake `CPMAddPackage` family (shorthand and
keyword forms). A git repository becomes a `pkg:github` purl (or `pkg:generic`
with a `vcs_url`) at its `GIT_TAG`; a GitHub archive URL becomes a `pkg:github`
purl at the ref it names; any other URL becomes a `pkg:generic` purl with a
`download_url` (user information and query strings removed), and `URL_HASH` a
hash. These components are tagged `cdx:cmake:depKind` = `fetch`,
`external-project` or `cpm` and `cdx:cmake:resolvedVia=cmake-lists`. When the
build tree resolves the same dependency, the gitclone entry replaces the
declared one, and a `find_package` of a fetched name does not add a second
component. CMake command names are matched in any case (`FIND_PACKAGE`,
`PROJECT`).

`find_dependency()` is read with `find_package` semantics, because that is
what the `CMakeFindDependencyMacro` contract gives it: the first argument is
the package and a numeric second argument is the version requirement. A
dependency or project name that cannot form a purl is skipped with a log
line, so a malformed CMake file costs you a warning, not a failed scan or a
nameless purl.

A `project()` declared in a `CMakeLists.txt` below the scan root is a part of
the project, not a dependency: it becomes a sub-component of the root project
(`metadata.component.components`) with `cdx:cmake:subprojectDir` naming its
directory. With no project at the root, the sub-projects are listed as
components.

When several `CMakeLists.txt` files request different versions of the same
package (`find_package(Boost 1.54)` in one, `find_package(Boost 1.64)` in
another), `collapseCmakeVersions` keeps one entry at the highest version and
records the full set under `cdx:cmake:versionRequirements`.

### Presets, compilers and hardening

`CMakePresets.json` and `CMakeUserPresets.json` (schema versions 1 to 10) are
read with their `include` files. Presets are resolved as CMake does: `inherits`
chains (the first parent wins), hidden templates, `cacheVariables` and
`environment` merged key by key, and the macros `${sourceDir}`,
`${sourceParentDir}`, `${sourceDirName}`, `${presetName}`, `${generator}`,
`${hostSystemName}`, `${fileDir}`, `${dollar}`, `${pathListSep}`, `$env{}` and
`$penv{}`. Of cdxgen's own environment the last two read only `HOME`,
`USERPROFILE`, `TMPDIR`, `TEMP`, `TMP`, `CC`, `CXX`, `CMAKE_BUILD_TYPE`,
`CMAKE_GENERATOR`, `CMAKE_TOOLCHAIN_FILE`, `VCPKG_ROOT`,
`VCPKG_INSTALLATION_ROOT` and `VCPKG_DEFAULT_TRIPLET`; the macro of any other
variable stays as written, so a repository cannot copy a token from the
environment into the BOM. `condition` objects are evaluated for the host cdxgen
runs on; `matches` conditions are not, since their regular expressions come
from the repository. Each visible configure preset becomes a formulation component
(`type: data`) with its generator, build directory, build type, compilers,
toolchain file (a vcpkg toolchain is flagged with `cdx:cmake:preset:vcpkg`)
and the hardening options its flag variables set. Its build directory is where
cdxgen then looks for `CMakeCache.txt` and `compile_commands.json`.

The compilers of the build become formulation components (`type: platform`).
cdxgen reads CMake's own description of each compiler in the configured build
tree (`CMakeFiles/<version>/CMake<LANG>Compiler.cmake`: the compiler's path,
CMake's id and its version), and for a compiler the compilation database names
that CMake did not describe it runs `<compiler> --version` and classifies the
answer: gcc, clang, apple-clang, msvc, clang-cl, nvcc, icx, icc, nvhpc, or a
compiler built on the EDG front end (its banner mentions the Edison Design
Group; such a component carries `cdx:cpp:frontend=edg`). Only a driver named
like one of these compilers is run, and only when it is found on the `PATH` or
named by an absolute path in one of the `PATH`'s directories: a compilation
database can come with the code it describes, so a compiler inside the project,
or elsewhere in the checkout a scanned directory belongs to, is never run. A
compiler outside those directories, such as a cross compiler under `/opt`, is
recognised from CMake's description when the build tree has one, and otherwise
recorded by name. In secure mode no compiler is run, and only an explicit
`--compile-commands` is read: one given on the command line or as
`CDXGEN_COMPILE_COMMANDS`. A config file in the working directory can come with
the code as well, so a `compile-commands` it sets is ignored there with a
warning.

The project component carries the security-hardening options the build uses:
`cdx:cpp:hardening:fortifySource`, `stackProtector`, `pie`, `relro`,
`cfProtection`, `sanitizers`, `glibcxxAssertions`, `stackClashProtection`,
`msvcBufferSecurityCheck` and `msvcControlFlowGuard`. From a compilation
database each setting takes its most common value, with the number of units
using it in `cdx:cpp:hardening:<setting>:units` (out of
`cdx:cpp:compileCommands:units`); link-time settings such as RELRO come from
the configured build tree's linker flags, which a compilation database does not
show. `cdx:cmake:buildType` names the configuration the evidence describes.

```bash
jq '.metadata.component.properties[] | select(.name | startswith("cdx:cpp:hardening"))' bom.json
jq '.formulation[].components[] | select(.type == "platform" or .type == "data") | {type, name, version}' bom.json
```

Inspect the CMake-resolved dependencies:

```bash
jq '.components[] | select(.purl | startswith("pkg:github")) | {name, version,
  depKind: (.properties[] | select(.name=="cdx:cmake:depKind") | .value)}' bom.json
```

## 6) Vendored libraries and build-vs-runtime scope

C/C++ projects routinely vendor third-party code as headers or static archives.
cdxgen addresses this in two ways:

1. **CMake context boundaries.** FetchContent and submodule entries are
   distinguished from plain `find_package` requirements by the `cdx:cmake:depKind`
   property. A submodule pinned to a commit SHA is a real, checked-out thing; a
   `find_package` line is a version requirement the build may or may not satisfy.
2. **Code carried under its own license.** A directory with its own license
   file (`LICENSE`, `LICENCE`, `COPYING`, with or without an extension or a
   suffix such as `LICENSE-MIT`) whose license differs from the project's is a
   vendored component: `pkg:generic/<directory>#<path>`, the license it states
   (in `licenses` and `evidence.licenses`), `cdx:vendored=true`,
   `cdx:vendored:path` and `cdx:vendored:licenseFile`. The license is read from
   the text's own title first, since a license text quotes others (the GNU GPL
   names the GNU Lesser GPL). Directories CMake already knows as fetched or
   submodule sources, and build trees, are not searched, and a directory inside
   a vendored one is part of it. Headers under a vendored directory are not
   the project's own headers. The version comes from the library's own version
   header when it is one cdxgen knows (brotli's `c/common/version.h`, `zlib.h`,
   zstd's `lib/zstd.h`, lz4's `lib/lz4.h`, `png.h`, `sqlite3.h`, expat's
   `lib/expat.h`), which also gives the component the CPE NVD names it by, or
   else from the directory's `CMakeLists.txt` `project(... VERSION ...)`;
   `cdx:vendored:versionSource` names the file. A vendored brotli tree also
   carries `cdx:brotli:c:blockSwitchFix`, read from its `decode.h`, which the
   `BROTLI-RCE-002` audit rule checks for CVE-2026-111497. Bazel workspaces
   under `third_party/`, `vendor/` or `external/` belong to the copied
   project: they are neither built nor read for `bazel_dep` entries.
3. **Include analysis with atom.** When C/C++ is requested explicitly with `-t`,
   or `--deep` is passed (and the project is not a container/OS scan),
   `getCppModules` invokes the `atom` companion helper to produce C usage
   slices: in header mode (`atom -l h`, no function bodies) by default, and as a
   full parse (`atom -l c`) with `--deep`. Every `#include` is resolved to a file, mapped to an
   OS package when possible, and otherwise emitted as a `generic` component with
   a `Filename` identity method. Imported symbols are recorded under
   `internal:ImportedSymbols`. A header that is the project's own is not a component: one found under the
   project root, its `include/` or `src/` directory, or an include directory of
   the project's compilation database (the first 4096 are searched), outside the source directories of its
   fetched, submodule and vendored dependencies. A C standard library or POSIX
   header (`stdio.h`, `sys/mman.h`, `unistd.h`, ...) is a component only when an
   OS package provides it. Unless a usages slice is reused, neither atom nor
   the osquery lookup of installed development packages runs when the tree has
   no C or C++ source, header or module file outside `node_modules` and dot
   directories.

   Each include's usages slice names the file it
   resolved to (`resolvedPath`) and the functions the including file calls
   that the header declares (`importedSymbols`, with function bodies parsed).
   The resolved file then attributes the header exactly: to the project
   itself, to a fetched, submodule or vendored dependency whose directory
   holds it, to the vcpkg port that installed it
   (`vcpkg_installed/vcpkg/info/*.list`; a declared port then gets the
   installed version and `cdx:vcpkg:triplet`), to the Conan package in the
   cache (Conan 1 paths, or the Conan 2 cache database under `CONAN_HOME`), or
   to the OS package that owns the file (`dpkg-query -S`, `rpm -qf`,
   `apk info -W`, or the Homebrew Cellar). The imported symbols become the
   component's `internal:ImportedSymbols`, and `evinse -l c` uses them to
   attach occurrence evidence for the calls.

When the project has a JSON compilation database, atom parses each file with
the include paths, macros and language its build uses instead of guessing them.
cdxgen looks for `compile_commands.json` in the scan root, then in the same
build directories as `CMakeCache.txt` (next to the `--cmake-cache` file, the
presets' build directories, then the conventional ones), and passes the first
it finds to atom (`--frontend-args compile-commands=<path>`).
`--compile-commands <file|dir>` names a database
explicitly, for an out-of-tree build. CMake writes the database with
`-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`, Meson always does, and `bear -- make`
records one for other builds. atom asks the GCC or Clang driver a command names
for its predefined macros, but only a driver found on the `PATH` or given by an
absolute path outside the project; since a database can come with the code it
describes, secure mode (`CDXGEN_SECURE_MODE=true`) uses only an explicit
`--compile-commands`. The same database is used by `evinse -l c`.

This step uses the atom companion, a native binary on most platforms, needing
Java 23+ only on the jar-based darwin-amd64, windows-arm64, and linux-arm64-musl
triples, which is why a scan that detects C/C++ among other project types runs
it only with `--deep`, and container and OS scans skip it entirely.

## 7) CI sketch

C/C++ benefits from building first, so the CMake cache and FetchContent scripts
exist for cdxgen to read:

```yaml
jobs:
  sbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          submodules: recursive
      - name: Configure build
        run: cmake -S . -B build
      - name: Generate SBOM
        run: cdxgen -t c++ -o bom.json --deep .
      - uses: actions/upload-artifact@v4
        with:
          name: sbom
          path: bom.json
```

Checking out submodules recursively avoids the uninitialised-pinned-to-SHA case,
and a configured build tree lets cdxgen resolve real versions instead of
emitting requirements.

## What to take away

1. `cdxgen -t c++` scans for Conan, vcpkg, meson, CMake, and collider inputs in
   one pass, in that priority order.
2. Lock files (`conan.lock`, `collider.lock`) give resolved versions and a graph;
   manifest files (`conanfile.txt`, `vcpkg.json`, `CMakeLists.txt`,
   `meson.build`) give declared dependencies and requirements.
3. vcpkg support reads `vcpkg.json` only, not the installed tree; a preset
   using vcpkg's toolchain is flagged in formulation.
4. CMake cache resolution turns `find_package` requirements into resolved
   components and separately captures FetchContent and submodule pins.
5. Include analysis via atom (header mode for an explicit `-t c`, a full parse
   with `--deep`) is how vendored headers and static libraries get represented;
   the project's own headers are left out.
6. CMake presets and the compilation database describe the build itself:
   configure presets and compilers in formulation, hardening options on the
   project component.
