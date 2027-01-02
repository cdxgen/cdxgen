# Messages

When something goes wrong, cdxgen reports a code, what happened and what to do. A code is `CDX` followed by four digits. A code never changes its meaning and is never given to another message, so it is safe to search for it or to match it in a script.

Words in braces, such as `{path}`, are filled in by cdxgen. Where a message names a container image, cdxgen uses the tag of your release.

This page is generated from `lib/core/messages.js`. Run `node contrib/gen-messages-doc.mjs` after changing it.

| Codes | Area |
| --- | --- |
| CDX1000 to CDX1099 | Command line and input |
| CDX1100 to CDX1199 | Output, validation and signing |
| CDX1200 to CDX1299 | Java, Gradle, Maven and sbt |
| CDX1300 to CDX1399 | JavaScript |
| CDX1400 to CDX1499 | Python |
| CDX1500 to CDX1599 | Go, Rust and .NET |
| CDX1600 to CDX1699 | Ruby, PHP, Swift and other languages |
| CDX1700 to CDX1799 | Containers and operating system packages |
| CDX1800 to CDX1899 | Downloads, registries and submission |
| CDX1900 to CDX1999 | Source and binary analysis |

## CDX1001

Command line and input, error.

The path {path} does not exist.

**What to do:** Check the spelling, or pass -t docker if it names a container image.

## CDX1002

Command line and input, error.

The path {path} cannot be read ({reason}).

**What to do:** Give the current user read access to the path, or scan another directory.

## CDX1003

Command line and input, error.

The option {name} is not known.

**What to do:** Run cdxgen --help to see the options.

## CDX1004

Command line and input, error.

The project type {name} is not known.

**What to do:** Pick a type listed in docs/PROJECT_TYPES.md and pass it with -t.

## CDX1005

Command line and input, error.

More than one path was given: {name} was not expected.

**What to do:** Pass one path, or separate several directories with commas.

## CDX1006

Command line and input, error.

The option values cannot be used together or are not supported: {reason}

**What to do:** Change the options named above and run cdxgen --help to see the accepted values.

## CDX1007

Command line and input, error.

The config file {file} could not be parsed.

**What to do:** Fix the syntax of the file, or remove it from the directory.

## CDX1008

Command line and input, warning.

The config file {file} sets {name}, which cdxgen ignores.

**What to do:** Pass the option on the command line if you meant it.

## CDX1009

Command line and input, security.

The config file sets server-url but the API key comes from you, so the server was ignored.

**What to do:** Pass --server-url on the command line to send the BOM there.

## CDX1010

Command line and input, error.

The path {path} is outside CDXGEN_ALLOWED_PATHS or is not allowed on this platform.

**What to do:** Scan a directory inside the allowed paths, or add it to CDXGEN_ALLOWED_PATHS.

## CDX1011

Command line and input, error.

The package URL {name} could not be resolved to a source repository.

**What to do:** Check the purl, or scan a git URL or a local checkout instead.

## CDX1012

Command line and input, error.

The git source {name} cannot be used: {reason}

**What to do:** Check the URL, and set CDXGEN_GIT_ALLOWED_HOSTS to name the hosts you trust.

## CDX1013

Command line and input, error.

Secure mode needs a list of allowed git hosts before it clones a repository.

**What to do:** Set CDXGEN_GIT_ALLOWED_HOSTS to the hosts you trust.

## CDX1014

Command line and input, warning.

No git tag matches version {version}, so the default branch is scanned.

**What to do:** Pass --git-branch with the branch or tag you want.

## CDX1015

Command line and input, error.

The directory {path} does not exist in the cloned repository.

**What to do:** Check the subdirectory in the URL.

## CDX1016

Command line and input, warning.

The path {path} contains spaces, which can break build tools.

**What to do:** Rename the directories without spaces.

## CDX1017

Command line and input, error.

A required option is missing: {name}.

**What to do:** Add the option and run cdxgen again.

## CDX1018

Command line and input, warning.

{name} is skipped in dry run mode.

**What to do:** Run without --dry-run to perform this step.

## CDX1019

Command line and input, error.

The terminal interface needs the cdxui binary, which is not installed.

**What to do:** Install @cdxgen/cdxgen-plugins-bin, or set CDXUI_CMD to a cdxui binary.

## CDX1020

Command line and input, error.

Secure mode needs permission {name}, which Node.js was not given.

**What to do:** Start Node.js with the --permission flags listed in docs/PERMISSIONS.md.

## CDX1021

Command line and input, warning.

The current user cannot read every directory, so the OBOM is incomplete.

**What to do:** Run cdxgen with elevated rights to inventory the whole system.

## CDX1022

Command line and input, warning.

{tool} {name} could not be installed, so the scan uses the tools already present.

**What to do:** Check the version and that the install directory is writable, and run with --verbose to see the error.

## CDX1101

Output, validation and signing, error.

No BOM was made for {path}, so nothing was written.

**What to do:** Name the ecosystem with -t, add -r for nested projects, or run with --verbose to see what was tried.

## CDX1102

Output, validation and signing, error.

The scan failed: {reason}.

**What to do:** Fix the problem named here and run the scan again.

## CDX1103

Output, validation and signing, error.

The BOM does not match the CycloneDX schema.

**What to do:** Run cdx-validate -i on the file to see the errors, and report a bug if cdxgen wrote the bad field.

## CDX1104

Output, validation and signing, error.

The SPDX export failed validation, so it was not written.

**What to do:** Run again with --verbose to see the errors, and report them to cdxgen.

## CDX1105

Output, validation and signing, error.

The BOM could not be signed: {reason}

**What to do:** Check that the private key is in PEM format and that SBOM_SIGN_ALGORITHM matches its key type.

## CDX1106

Output, validation and signing, warning.

A signing key is set without an algorithm, so the BOM is not signed.

**What to do:** Set SBOM_SIGN_ALGORITHM, or set it to none to silence this message.

## CDX1107

Output, validation and signing, error.

The file {file} could not be written ({reason}).

**What to do:** Check that the directory exists and that the current user can write to it.

## CDX1108

Output, validation and signing, error.

The BOM audit found problems at or above the failure severity.

**What to do:** Fix the findings, or change the limit with --bom-audit-fail-severity.

## CDX1109

Output, validation and signing, error.

The introspection score {score} is below the required {threshold}.

**What to do:** Fix the problems in the introspection report, or lower --introspect-fail-below.

## CDX1110

Output, validation and signing, warning.

This specification version has no version ranges, so they were left out.

**What to do:** Pass --spec-version {version} to keep them.

## CDX1111

Output, validation and signing, warning.

The dependency tree may be incomplete: {reason}

**What to do:** Commit a lock file and install the dependencies before the scan.

## CDX1112

Output, validation and signing, warning.

The file {file} could not be parsed, so what it lists is missing from the BOM.

**What to do:** Fix the syntax of the file and scan again, or run with --verbose to see the parse error.

## CDX1113

Output, validation and signing, warning.

The file {file} could not be read or is larger than the limit, so it was skipped.

**What to do:** Check that it is a regular file inside the project that the current user can read.

## CDX1150

Output, validation and signing, error.

{path} is not a readable BOM.

**What to do:** Name a CycloneDX JSON or protobuf file, or an image with an attached BOM.

## CDX1151

Output, validation and signing, error.

Failed to parse {file}: {reason}

**What to do:** Check that the file is complete CycloneDX JSON.

## CDX1152

Output, validation and signing, error.

The key file {file} cannot be used: {reason}

**What to do:** Name a readable key file with --public-key or --secret-key.

## CDX1153

Output, validation and signing, error.

The audit could not run: {reason}

**What to do:** Fix the problem named here and run cdx-audit again.

## CDX1170

Output, validation and signing, error.

{file} was not signed: {reason}

**What to do:** Correct the problem and run cdx-sign again.

## CDX1171

Output, validation and signing, error.

{file} was not converted: {reason}

**What to do:** Correct the problem and run cdx-convert again.

## CDX1172

Output, validation and signing, error.

Converting {file} would lose data, so --fail-on-loss stopped it.

**What to do:** Leave out --fail-on-loss to write the output with these losses.

## CDX1201

Java, Gradle, Maven and sbt, error.

Gradle could not resolve the dependencies of {name}.

**What to do:** Run with --verbose to see the Gradle output. Check that the project builds with the Java and Gradle here, or use the image {image}.

`{image}` is `ghcr.io/cdxgen/cdxgen-temurin-java21`.

## CDX1202

Java, Gradle, Maven and sbt, error.

Gradle does not recognise an option that cdxgen or GRADLE_ARGS passed.

**What to do:** Remove the option from GRADLE_ARGS, or update the Gradle wrapper of the project. Run with --verbose to see which one.

## CDX1203

Java, Gradle, Maven and sbt, error.

Gradle could not start because this Gradle does not support the installed Java.

**What to do:** Set JAVA_HOME to a JDK that the Gradle wrapper supports, or use the image {image}.

`{image}` is `ghcr.io/cdxgen/cdxgen-temurin-java21`.

## CDX1204

Java, Gradle, Maven and sbt, error.

Gradle could not read the version catalog of the project.

**What to do:** Fix the catalog file and check that the Gradle build runs.

## CDX1205

Java, Gradle, Maven and sbt, error.

Maven could not build the dependency tree of {path}, so only its direct dependencies are listed.

**What to do:** Run with --verbose to see the Maven output. Run mvn install there, pass arguments with MVN_ARGS, or use the image {image}.

`{image}` is `ghcr.io/cdxgen/cdxgen-temurin-java21`.

## CDX1206

Java, Gradle, Maven and sbt, warning.

Maven failed on some modules, so the BOM is incomplete.

**What to do:** Run with --verbose to see which modules failed and build the project before the scan.

## CDX1207

Java, Gradle, Maven and sbt, error.

The project is not a Maven project that can be built here.

**What to do:** Run cdxgen with -t gradle if it uses Gradle, or scan the directory that holds the parent pom.xml.

## CDX1208

Java, Gradle, Maven and sbt, warning.

sbt could not list the projects of {path}, so they were found by searching the files.

**What to do:** Check that sbt runs in the project directory, or set SBT_CMD.

## CDX1209

Java, Gradle, Maven and sbt, error.

sbt could not resolve the dependencies of {name}.

**What to do:** Run with --verbose to see the output. Check that sbt and Scala suit the project, use sbt-dependency-lock, or use the image {image}.

`{image}` is `ghcr.io/cdxgen/cdxgen-java`.

## CDX1210

Java, Gradle, Maven and sbt, error.

Bazel did not return any packages for {name}.

**What to do:** Run with --verbose to see the output. Check that bazel is installed and builds the target, or set BAZEL_TARGET to one that does.

## CDX1211

Java, Gradle, Maven and sbt, warning.

The repository that {tool} downloads from is rate limiting this machine.

**What to do:** Set up a mirror or wait, then run the scan again.

## CDX1212

Java, Gradle, Maven and sbt, warning.

The Java dependencies were not installed because installation is disabled.

**What to do:** Remove --no-install-deps to resolve the full dependency tree.

## CDX1213

Java, Gradle, Maven and sbt, error.

Mill could not resolve the dependencies of {name}.

**What to do:** Run with --verbose to see the Mill output, and check that the build runs with mill.

## CDX1214

Java, Gradle, Maven and sbt, warning.

Maven failed in {path}, which also holds Gradle build files.

**What to do:** Run cdxgen with -t gradle if Gradle is what builds this project.

## CDX1215

Java, Gradle, Maven and sbt, warning.

Maven could not copy the dependencies of every module in {path}. Jars read for class names: {found}.

**What to do:** Run mvn install there so that the modules can find each other, or pass extra arguments with MVN_ARGS, and scan again.

## CDX1216

Java, Gradle, Maven and sbt, warning.

Maven found no usable POM for {libraries} in {path}, so their dependencies are missing from the BOM.

**What to do:** Run mvn -U dependency:tree there until it no longer warns about a POM, or pass extra arguments with MVN_ARGS, and scan again.

## CDX1301

JavaScript, error.

The {tool} install failed, so the BOM is empty or less precise.

**What to do:** Run with --verbose to see the {tool} output, or pass --no-install-deps and commit the lock file.

## CDX1302

JavaScript, warning.

The installed Node.js cannot build this project.

**What to do:** Pass a project type that names the Node.js version it needs, such as the ones in docs/PROJECT_TYPES.md.

## CDX1303

JavaScript, warning.

npm could not resolve the peer dependencies.

**What to do:** Set NPM_INSTALL_ARGS to --legacy-peer-deps and run the scan again.

## CDX1304

JavaScript, warning.

A native module failed to build with node-gyp.

**What to do:** Install the compilers it needs, or run on linux/amd64 with the image {image}.

`{image}` is `ghcr.io/cdxgen/cdxgen-node`.

## CDX1305

JavaScript, warning.

No lock file was found in {path}, so the BOM may differ from one run to the next.

**What to do:** Generate a lock file with your package manager and commit it.

## CDX1306

JavaScript, error.

The lock file {file} could not be parsed, so its dependencies are missing.

**What to do:** Regenerate the lock file with the package manager that wrote it.

## CDX1307

JavaScript, warning.

The lock file {file} is newer than cdxgen supports.

**What to do:** Update cdxgen, and treat the components from this file as unchecked.

## CDX1308

JavaScript, security.

The package {name} on disk does not match the lock file.

**What to do:** Delete node_modules, reinstall from the lock file and check where the package came from.

## CDX1309

JavaScript, security.

Settings in the .npmrc files of the scanned project were ignored for the install.

**What to do:** Put a setting you need in your own npm configuration.

## CDX1310

JavaScript, warning.

A workspace of {name} was left out: {reason}.

**What to do:** Keep workspace patterns and names inside the project and unique.

## CDX1311

JavaScript, warning.

An extension file of the project is not recorded in the lock file, so the graph is unverified.

**What to do:** Regenerate the lock file so that it records the file.

## CDX1312

JavaScript, warning.

The archive {path} could not be read, so its contents are missing.

**What to do:** Check that the file is a complete Electron archive.

## CDX1313

JavaScript, warning.

bun.lock is missing in {path} and was not generated: {reason}.

**What to do:** Run {tool} there and commit bun.lock.

## CDX1314

JavaScript, error.

The binary lock file {file} could not be converted, so its dependencies are missing.

**What to do:** Write a text lock file with bun install --save-text-lockfile and commit it.

## CDX1315

JavaScript, warning.

An extension file changed after the lock file was written, so the dependency graph is unverified.

**What to do:** Regenerate the lock file so that it records the file.

## CDX1316

JavaScript, security.

{count} lock file entries point outside the project root and were left out.

**What to do:** Check the lock file named here and where it came from.

## CDX1317

JavaScript, security.

{count} lock file entries point outside the project root and were kept.

**What to do:** Check the lock file named here, or use secure mode, which leaves them out.

## CDX1318

JavaScript, error.

No npm shrinkwrap or pnpm lock file was found in {path}, so no JavaScript dependencies were collected.

**What to do:** Install the dependencies with your package manager and commit its lock file.

## CDX1319

JavaScript, warning.

The installed npm packages were not read to the end, since {reason}, so components inside them are missing.

**What to do:** Scan the projects in the directory one by one.

## CDX1320

JavaScript, warning.

{count} programs in the installed npm packages were not read, so components inside them are missing: {reason}.

**What to do:** Install blint with pip or set BLINT_CMD, or use the cdxgen container image.

## CDX1321

JavaScript, warning.

No deno.lock was found for the Deno project in {path}, which declares external dependencies, so the BOM may lack them or their exact versions.

**What to do:** Run deno install there and commit deno.lock, or set "lock" to false in the manifest to work without one. Packages imported only by npm:, jsr: or https: specifiers in source files are not checked.

## CDX1401

Python, error.

The virtual environment could not be created.

**What to do:** Install a Python that the project supports, or set PYTHON_CMD to it. Run with --verbose to see the error.

## CDX1402

Python, error.

Poetry could not install the dependencies.

**What to do:** Run with --verbose to see the Poetry output. Activate the Poetry environment of the project and run cdxgen again.

## CDX1403

Python, error.

pip could not install every dependency, so the BOM is incomplete.

**What to do:** Run with --verbose to see the pip output. Install the build tools needed, try --feature-flags safe-pip-install, or use the image {image}.

`{image}` is `ghcr.io/cdxgen/cdxgen-python313`.

## CDX1404

Python, error.

A version specifier is not valid for this Python.

**What to do:** Scan with a project type for another Python version, as listed in docs/PROJECT_TYPES.md.

## CDX1405

Python, warning.

uv was not found or could not install the dependencies.

**What to do:** Put uv on the PATH, or install the dependencies before the scan.

## CDX1406

Python, warning.

The Python dependency tree could not be built.

**What to do:** Run with --verbose to see the error, and add --feature-flags safe-pip-install to recover a partial tree.

## CDX1407

Python, warning.

The dependency tree of the workspace is flat and therefore wrong.

**What to do:** Scan the root directory that holds every member of the workspace.

## CDX1408

Python, warning.

The file {file} was not found, so the dependencies it locks are missing.

**What to do:** Create the lock file with your package manager and commit it.

## CDX1409

Python, error.

The pixi install failed: {reason}

**What to do:** Install pixi and run pixi install in the project before the scan.

## CDX1410

Python, security.

Secure mode did not run {tool}, so dependencies come from the files only.

**What to do:** Turn secure mode off only for a project you trust.

## CDX1411

Python, warning.

The package {name} could not be installed.

**What to do:** Check the name and version, and that the package index you use has it.

## CDX1412

Python, error.

The lock file {file} could not be parsed, so the locked dependencies are missing.

**What to do:** Regenerate the lock file with the tool that wrote it, or run with --verbose to see the parse error.

## CDX1501

Go, Rust and .NET, warning.

go mod graph failed for {path}, so the dependency tree of the module is incomplete.

**What to do:** Check that the module builds with go build, and set GOPRIVATE and credentials for private modules. Run with --verbose to see the output of go.

## CDX1502

Go, Rust and .NET, error.

go list failed for {path}, so only what go.mod and go mod graph name is listed.

**What to do:** Check that the module builds with go build, or scan the built binary with -t binary --lifecycle post-build. Run with --verbose to see the output of go.

## CDX1503

Go, Rust and .NET, warning.

No package of the Go module {name} matches this platform, so go.mod was used instead.

**What to do:** Set GOOS, GOARCH or CGO_ENABLED to the target you build for.

## CDX1504

Go, Rust and .NET, warning.

The Go dependencies come from go.sum only, which may be inaccurate.

**What to do:** Install Go and keep go.mod in the scanned directory.

## CDX1505

Go, Rust and .NET, warning.

{path} has no Cargo.toml of its own, so rusi analyzes one crate only.

**What to do:** Scan each crate directory to get evidence for: {name}.

## CDX1506

Go, Rust and .NET, warning.

Some Cargo workspace members of {file} were left out: {reason}

**What to do:** Keep the workspace patterns inside the project and narrow them.

## CDX1507

Go, Rust and .NET, error.

The Go build of {path} could not be listed with the given build settings ({reason}), so its components can include modules that the build does not have.

**What to do:** Check that go build works there with the same --golem-overlay, --golem-mod, --golem-tags, --golem-goexperiment and --golem-patterns.

## CDX1531

Go, Rust and .NET, warning.

cargo metadata failed, so the dependency graph may be incomplete.

**What to do:** Run cargo metadata in the project and fix the error it reports, or run with --verbose to see it here.

## CDX1532

Go, Rust and .NET, error.

A cargo command failed.

**What to do:** Check that cargo is installed and can build the project. Run with --verbose to see the output.

## CDX1533

Go, Rust and .NET, warning.

The package {name} in the Cargo files could not be parsed.

**What to do:** Regenerate Cargo.lock with cargo.

## CDX1534

Go, Rust and .NET, warning.

An edge of the Rust dependency graph is ambiguous: {name}.

**What to do:** Regenerate Cargo.lock with a current cargo.

## CDX1561

Go, Rust and .NET, warning.

The .NET dependencies could not be restored, so the BOM may be incomplete.

**What to do:** Run {tool} restore before the scan, or use the image {image}. Run with --verbose to see the output.

`{image}` is `ghcr.io/cdxgen/cdxgen-debian-dotnet9`.

## CDX1562

Go, Rust and .NET, warning.

The project needs a .NET SDK that is not installed.

**What to do:** Add a global.json, set DOTNET_ROLL_FORWARD, or use the image {image}.

`{image}` is `ghcr.io/cdxgen/cdxgen-debian-dotnet9`.

## CDX1563

Go, Rust and .NET, warning.

The project uses packages that the configured NuGet feeds do not have.

**What to do:** Add the private feed to your NuGet configuration before the scan.

## CDX1564

Go, Rust and .NET, warning.

This project needs msbuild or a Windows machine to restore.

**What to do:** Restore with msbuild on Windows, then run cdxgen there.

## CDX1565

Go, Rust and .NET, warning.

No correct dependency tree was found in project.assets.json.

**What to do:** Restore with the SDK the project needs and scan again.

## CDX1566

Go, Rust and .NET, warning.

{file} imports {name}, which could not be read, so package versions may be missing. Packages without a version: {count}.

**What to do:** Scan the directory that holds the imported file, or run dotnet restore before the scan.

## CDX1601

Ruby, PHP, Swift and other languages, error.

bundle install failed.

**What to do:** Check that bundle is installed and the gems build, or commit Gemfile.lock and pass --lifecycle pre-build. Run with --verbose to see the output.

## CDX1602

Ruby, PHP, Swift and other languages, warning.

A native gem extension could not be built.

**What to do:** Install the development libraries it names, or use the image {image}.

`{image}` is `ghcr.io/cdxgen/cdxgen-debian-ruby34`.

## CDX1603

Ruby, PHP, Swift and other languages, warning.

This project needs another Ruby or RubyGems version.

**What to do:** Pass a Ruby project type such as the ones in docs/PROJECT_TYPES.md, or use the image {image}.

`{image}` is `ghcr.io/cdxgen/cdxgen-debian-ruby34`.

## CDX1604

Ruby, PHP, Swift and other languages, warning.

Some bundler groups were excluded, so their gems may be missing.

**What to do:** Install all groups, or unset BUNDLE_WITHOUT.

## CDX1605

Ruby, PHP, Swift and other languages, warning.

The module names of the gems could not be collected.

**What to do:** Run bundle install first and set CDXGEN_GEM_HOME or GEM_HOME.

## CDX1606

Ruby, PHP, Swift and other languages, warning.

The installed gems hold more than {size} MiB of Ruby source, so the module names of some gems are missing.

**What to do:** Set CDXGEN_GEM_HOME to a directory that holds only the gems of this project.

## CDX1631

Ruby, PHP, Swift and other languages, error.

Composer was not found.

**What to do:** Install composer and put it on the PATH, or set COMPOSER_CMD.

## CDX1632

Ruby, PHP, Swift and other languages, error.

composer install failed.

**What to do:** Run composer install in the project and fix the error it reports, or run with --verbose to see it here.

## CDX1633

Ruby, PHP, Swift and other languages, error.

The composer file {file} is not valid.

**What to do:** Regenerate composer.lock with composer.

## CDX1661

Ruby, PHP, Swift and other languages, warning.

Swift could not resolve the package in {path}.

**What to do:** Scan the directory with the full sources, or build on macOS. Run with --verbose to see the output of swift.

## CDX1662

Ruby, PHP, Swift and other languages, error.

No Podfile.lock was found for {path}, so CocoaPods dependencies are missing.

**What to do:** Run pod install and commit Podfile.lock.

## CDX1663

Ruby, PHP, Swift and other languages, warning.

CocoaPods could not resolve the Podfile, so pods are listed without their targets.

**What to do:** Run pod install in the project, and set CDXGEN_DEBUG_MODE=debug to see the error.

## CDX1664

Ruby, PHP, Swift and other languages, error.

Swift could not resolve the package in {path}, so its dependencies are missing.

**What to do:** Commit Package.resolved, scan the directory with the full sources, or build on macOS. Run with --verbose to see the output of swift.

## CDX1681

Ruby, PHP, Swift and other languages, warning.

{tool} did not work, so the manifest was read by hand.

**What to do:** Install {tool} and put it on the PATH. Run with --verbose to see its output.

## CDX1682

Ruby, PHP, Swift and other languages, warning.

Some {name} hashes could not be resolved, so the dependency graph may be partial.

**What to do:** Fetch the dependencies with the build tool before the scan.

## CDX1701

Containers and operating system packages, error.

Docker or Podman could not be reached.

**What to do:** Start the daemon, or set DOCKER_CMD or DOCKER_HOST to the one you use.

## CDX1702

Containers and operating system packages, error.

The image {name} could not be pulled.

**What to do:** Check the name, log in to the registry, then try docker pull or podman pull.

## CDX1703

Containers and operating system packages, warning.

The pull of {name} did not finish in time.

**What to do:** Set CDXGEN_DOCKER_PULL_TIMEOUT_MS to a larger value.

## CDX1704

Containers and operating system packages, error.

{name} is not a valid image reference.

**What to do:** Pass an image as registry/name:tag or by digest.

## CDX1705

Containers and operating system packages, error.

The image {name} could not be exported or extracted.

**What to do:** Save it with docker save and scan the tar file, or run with --verbose.

## CDX1706

Containers and operating system packages, error.

The image archive {path} was not found or could not be read.

**What to do:** Check the path of the archive.

## CDX1707

Containers and operating system packages, warning.

{count} images named by the manifests could not be pulled, so their packages are missing.

**What to do:** Log in to the registries, or build the images before the scan.

## CDX1708

Containers and operating system packages, warning.

The layer {name} of the image could not be read and was skipped.

**What to do:** Pull the image again and scan it again.

## CDX1709

Containers and operating system packages, security.

The image holds {name}, which points outside the unpacked archive and was skipped.

**What to do:** Check where the image came from.

## CDX1710

Containers and operating system packages, warning.

This image can only be scanned with tools that are missing here.

**What to do:** Run the scan on a machine with that runtime, or export the image and scan the tar file.

## CDX1711

Containers and operating system packages, security.

The login in {name} was not sent to {host}, because it belongs to another registry.

**What to do:** If the login is for {host}, set DOCKER_SERVER_ADDRESS to that host, and correct the serveraddress inside DOCKER_AUTH_CONFIG when it has one. Otherwise log in to {host} with docker login.

## CDX1712

Containers and operating system packages, error.

No platform of the image {name} is complete in the local copy.

**What to do:** Run {command}, then scan it again.

## CDX1713

Containers and operating system packages, error.

The image {name} is not available for the platform {platform}.

**What to do:** Try {command}.

## CDX1714

Containers and operating system packages, error.

{name} is not an image platform.

**What to do:** Pass --platform as os/architecture, such as linux/amd64 or linux/arm/v7.

## CDX1715

Containers and operating system packages, warning.

The image has more than {count} system files that no package owns, and only these were listed.

**What to do:** Set CDXGEN_MAX_UNPACKAGED_FILES to a larger number.

## CDX1731

Containers and operating system packages, warning.

The operating system packages of {path} were not scanned.

**What to do:** Install @cdxgen/cdxgen-plugins-bin, or use the image {image}.

## CDX1732

Containers and operating system packages, warning.

The query {name} of the operating system returned output that could not be read.

**What to do:** Run with --verbose, and report a bug if the query is meant for this platform.

## CDX1733

Containers and operating system packages, warning.

The helper {tool} failed.

**What to do:** Check that @cdxgen/cdxgen-plugins-bin is installed, or run with --verbose.

## CDX1734

Containers and operating system packages, warning.

The operating system packages of {path} were not read completely: {reason}.

**What to do:** Scan again, raise CDXGEN_TIMEOUT_MS if the time ran out, or run with --verbose for the output of trivy.

## CDX1735

Containers and operating system packages, warning.

The crates of {count} Rust programs in the image are not listed: {reason}.

**What to do:** Install blint or set BLINT_CMD, and raise CDXGEN_TIMEOUT_MS if the time ran out.

## CDX1801

Downloads, registries and submission, warning.

{host} is rate limiting or failing, so cdxgen stopped calling it for a while.

**What to do:** Wait and scan again, set GITHUB_TOKEN for GitHub, or use a mirror.

## CDX1802

Downloads, registries and submission, warning.

The metadata of {name} could not be fetched.

**What to do:** Check the network and proxy settings, or run without metadata lookups.

## CDX1803

Downloads, registries and submission, warning.

{name} was not found in the registry.

**What to do:** Check the name, or configure the private registry that holds it.

## CDX1804

Downloads, registries and submission, security.

The download of {name} failed its checksum and was skipped.

**What to do:** Check the source of the file before you use it.

## CDX1805

Downloads, registries and submission, security.

The registry returned a document that names another package, so it was ignored.

**What to do:** Check the registry configuration.

## CDX1806

Downloads, registries and submission, warning.

A download is larger than the limit or not usable: {name}.

**What to do:** Check the source, or raise the limit named in docs/ENV.md.

## CDX1807

Downloads, registries and submission, error.

The Dependency-Track server URL is not a valid http or https URL.

**What to do:** Pass --server-url with an absolute URL.

## CDX1808

Downloads, registries and submission, error.

The host {host} is not in CDXGEN_ALLOWED_HOSTS.

**What to do:** Add the host to CDXGEN_ALLOWED_HOSTS if you trust it.

## CDX1809

Downloads, registries and submission, error.

The arguments for Dependency-Track are incomplete.

**What to do:** Pass --project-id, or --project-name, and name the parent by UUID or by name and version.

## CDX1810

Downloads, registries and submission, error.

Dependency-Track rejected the API key.

**What to do:** Pass --api-key with a key that may create projects and upload a BOM.

## CDX1811

Downloads, registries and submission, error.

{host} does not accept the BOM upload.

**What to do:** Check that --server-url points at the API server of Dependency-Track.

## CDX1812

Downloads, registries and submission, error.

The BOM could not be sent to Dependency-Track: {reason}

**What to do:** Check the server URL, the network and the API key, then submit the file again.

## CDX1813

Downloads, registries and submission, error.

Dependency-Track accepts CycloneDX 1.x only, so this BOM cannot be uploaded.

**What to do:** Pass --spec-version with a 1.x version.

## CDX1814

Downloads, registries and submission, security.

The BOM was not uploaded because only the config file names the destination.

**What to do:** Pass the option on the command line, or trust the host with --internal-registry.

## CDX1815

Downloads, registries and submission, error.

Publishing to the Transparency Exchange API failed: {reason}

**What to do:** Check --tea-publish, --tea-leaf-identifier and --tea-token. The local BOM was written.

## CDX1816

Downloads, registries and submission, warning.

The upstream BOM could not be fetched, so the local BOM is used.

**What to do:** Check the value of --tea-fetch.

## CDX1817

Downloads, registries and submission, error.

git stopped after its time limit.

**What to do:** Set CDXGEN_GIT_TIMEOUT_MS to a larger value.

## CDX1818

Downloads, registries and submission, warning.

A git server redirected, which cdxgen does not follow under the host allow list.

**What to do:** Use the current URL of the repository.

## CDX1819

Downloads, registries and submission, security.

{name} has no checksum that can be checked, {reason}.

**What to do:** Check the source of the file before you use it.

## CDX1820

Downloads, registries and submission, warning.

The search of Maven Central did not answer for {count} archives: {named} have a likely name, and {files} are listed as files.

**What to do:** Scan again later to have them confirmed by their checksum.

## CDX1821

Downloads, registries and submission, warning.

The archive {path} names too many files (limit {limit} MB), so packages inside it may be missing.

**What to do:** Unpack the archive and scan the directory.

## CDX1901

Source and binary analysis, warning.

atom needs a newer Java than the one it found.

**What to do:** Set JAVA_HOME to a supported JDK, or use the image {image}.

`{image}` is `ghcr.io/cdxgen/cdxgen`.

## CDX1902

Source and binary analysis, warning.

atom did not finish in time and was stopped, so its results are incomplete.

**What to do:** Set ATOM_TIMEOUT to allow more time.

## CDX1903

Source and binary analysis, warning.

atom failed, so the BOM lacks what comes from source analysis.

**What to do:** Run with CDXGEN_DEBUG_MODE=debug to see the error, and check ATOM_CMD if you set it.

## CDX1904

Source and binary analysis, warning.

The dosai analysis of .NET failed, so its evidence is missing.

**What to do:** Install @cdxgen/cdxgen-plugins-bin, or set DOSAI_CMD to a dosai binary.

## CDX1905

Source and binary analysis, warning.

A .NET SDK is needed for the slices and none was found.

**What to do:** Install the SDK, or use the image {image}.

`{image}` is `ghcr.io/cdxgen/cdxgen-debian-dotnet9`.

## CDX1906

Source and binary analysis, warning.

blint is not available or failed.

**What to do:** Install blint with pip, or use the cdxgen container image.

## CDX1907

Source and binary analysis, warning.

The analysis report {file} could not be read.

**What to do:** Delete the file and run the scan again.

## CDX1908

Source and binary analysis, warning.

The native helper cdxrs could not be used, so the JavaScript path ran.

**What to do:** Nothing is needed. Set CDXGEN_NO_RUST to skip the helper.

## CDX1909

Source and binary analysis, warning.

The {tool} analysis of {path} failed ({reason}), so its evidence is missing from the BOM.

**What to do:** Check that @cdxgen/cdxgen-plugins-bin is installed, and run with --verbose to see the output.

## CDX1910

Source and binary analysis, warning.

The installed {tool} has no {name} mode, so those findings are missing.

**What to do:** Update @cdxgen/cdxgen-plugins-bin.

## CDX1911

Source and binary analysis, warning.

The {tool} report could not be kept at {path} ({reason}); this run still uses it.

**What to do:** Choose a path that the current user can write to and that holds no other file.

## CDX1912

Source and binary analysis, security.

golem ran with cgo enabled on {name}, so #cgo directives in the analysed repository could run commands on this host.

**What to do:** Update Go to {version} or later, or scan only repositories you trust.

## CDX1913

Source and binary analysis, warning.

The {tool} report is incomplete: {reason}.

**What to do:** See the cdx:{tool}:diagnostic metadata properties of the BOM.

## CDX1914

Source and binary analysis, warning.

{reason}, so dosai could not run and the .NET evidence it provides is missing.

**What to do:** Install the .NET runtime or SDK from https://dotnet.microsoft.com/download, or set DOSAI_CMD to the self-contained dosai (-full suffix) from https://github.com/owasp-dep-scan/dosai/releases.

## CDX1915

Source and binary analysis, warning.

dosai did not finish within {reason} and was stopped, so its evidence for {path} is missing or incomplete.

**What to do:** Allow more time with CDXGEN_TIMEOUT_MS (milliseconds, every external command).

## CDX1916

Source and binary analysis, warning.

dosai wrote more console output than CDXGEN_MAX_BUFFER allows and was stopped, so its evidence for {path} is missing or incomplete.

**What to do:** Raise CDXGEN_MAX_BUFFER (bytes).

## CDX1917

Source and binary analysis, warning.

dosai was stopped by {name} before it finished, so its evidence for {path} is missing or incomplete.

**What to do:** A SIGKILL usually means the system ran out of memory; free memory or scan a smaller tree.

## CDX1918

Source and binary analysis, warning.

A firmware image could not be linked to this host: {reason}

**What to do:** Pass BOMs of cdxgen -t firmware to --firmware-image-boms, from update capsules for this device.

## CDX1919

Source and binary analysis, warning.

cargo changed {file} during the scan, and the file could not be put back.

**What to do:** Check that the current user can write to it, and restore it from version control.

## CDX1920

Source and binary analysis, warning.

The AI inventory of {path} is incomplete, because the file could not be scanned: {reason}.

**What to do:** Check that the file is valid. If it is, report it with the file or a part of it that gives the same message.

## CDX1950

Source and binary analysis, warning.

The analysis gave no evidence for any component: {reason}

**What to do:** Check that the source directory and -l match the BOM, and run again with CDXGEN_DEBUG_MODE=debug.
