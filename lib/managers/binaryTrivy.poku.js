import { spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

import { assert, describe, it } from "poku";

const moduleUrl = (path) => pathToFileURL(resolve("lib", path)).href;

// Deno needs `run`, permissions and the repository config to resolve npm
// imports from outside the repository.
const scriptArgs = (script) =>
  globalThis.Deno
    ? ["run", "--allow-all", "--config", resolve("deno.json"), script]
    : [script];

const RPMDB = "usr/lib/sysimage/rpm/rpmdb.sqlite";

// The report of trivy on two rpm packages, without the facts named in `lost`.
function trivyBom({ lost = [] } = {}) {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    components: [
      ["bash", "x86_64", ["bash(x86-64)"]],
      ["tzdata", "noarch", []],
    ].map(([name, architecture, capabilities]) => ({
      "bom-ref": `pkg:rpm/photon/${name}@1-1?arch=${architecture}`,
      type: "library",
      name,
      version: "1-1",
      purl: `pkg:rpm/photon/${name}@1-1?arch=${architecture}&distro=photon-5.0`,
      properties: [
        ...(lost.includes("metadata")
          ? []
          : [["PackageArchitecture", architecture]]),
        ...(lost.includes("capabilities")
          ? []
          : capabilities.map((value) => ["Capability", value])),
      ].map(([key, value]) => ({
        name: `aquasecurity:trivy:${key}`,
        value,
      })),
    })),
  };
}

// Scans a root filesystem in a child process, with a shell script in place of
// trivy. `runs` holds what each run does: the text to write as its output, or
// a shell command. The last one is repeated.
function scan({ runs, database = true, environment, files = {} }) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-trivy-runs-"));
  try {
    const root = join(dir, "root");
    mkdirSync(join(root, RPMDB, ".."), { recursive: true });
    mkdirSync(join(root, "etc"));
    writeFileSync(
      join(root, "etc", "os-release"),
      'ID=photon\nVERSION_ID=5.0\nNAME="VMware Photon OS"\n',
    );
    if (database) {
      writeFileSync(join(root, RPMDB), "");
    }
    for (const [path, content] of Object.entries(files)) {
      mkdirSync(join(root, path, ".."), { recursive: true });
      writeFileSync(join(root, path), content);
    }
    const counter = join(dir, "count");
    writeFileSync(counter, "");
    const lines = [
      "#!/bin/sh",
      `echo "$*" >> "${counter}"`,
      `run=$(grep -c "" "${counter}")`,
      `[ "$run" -gt ${runs.length} ] && run=${runs.length}`,
      'while [ "$1" != "--output" ]; do shift; done',
      'case "$run" in',
    ];
    runs.forEach((run, index) => {
      const file = join(dir, `run-${index}`);
      if (run.command === undefined) {
        writeFileSync(
          file,
          typeof run.output === "string"
            ? run.output
            : JSON.stringify(run.output),
        );
      }
      lines.push(`${index + 1}) ${run.command ?? `cat "${file}" > "$2"`} ;;`);
    });
    lines.push("esac", "");
    const trivy = join(dir, "trivy");
    writeFileSync(trivy, lines.join("\n"));
    chmodSync(trivy, 0o755);
    const script = join(dir, "scan.mjs");
    writeFileSync(
      script,
      `import { getOSPackages } from ${JSON.stringify(moduleUrl("managers/binary.js"))};
import { getNotes } from ${JSON.stringify(moduleUrl("core/notes.js"))};
const { osPackages, osPackageFiles, unpackagedFiles, dependenciesList } = await getOSPackages(${JSON.stringify(root)}, { Env: [] }, {});
console.log("@@" + JSON.stringify(osPackages));
console.log("##" + JSON.stringify(dependenciesList));
console.log("%%" + JSON.stringify([osPackageFiles, unpackagedFiles]));
console.log(getNotes().map(({ message }) => message).join("\\n"));
`,
    );
    const result = spawnSync(process.execPath, scriptArgs(script), {
      encoding: "utf-8",
      env: {
        ...process.env,
        CDXGEN_PLUGINS_DIR: join(dir, "no-plugins"),
        TRUSTINSPECTOR_CMD: join(dir, "no-trustinspector"),
        TRIVY_CMD: trivy,
        ...environment,
      },
      maxBuffer: 64 * 1024 * 1024,
    });
    const line = result.stdout.split("\n").find((l) => l.startsWith("@@"));
    assert.ok(line, result.stderr || result.stdout);
    const dependencies = result.stdout
      .split("\n")
      .find((l) => l.startsWith("##"));
    const fileLine = result.stdout.split("\n").find((l) => l.startsWith("%%"));
    const [packageFiles, unpackagedFiles] = JSON.parse(fileLine.slice(2));
    return {
      dependencies: JSON.parse(dependencies.slice(2)),
      packageFiles,
      unpackagedFiles,
      packages: JSON.parse(line.slice(2)).filter(({ purl }) =>
        /^pkg:(?:rpm|deb)\//.test(purl),
      ),
      calls: readFileSync(counter, "utf-8").trim().split("\n"),
      output: `${result.stdout}\n${result.stderr}`,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const INCOMPLETE = /operating system packages of .* not read completely: /;

const factsNamed = (packages, suffix) =>
  packages
    .flatMap(({ properties }) => properties || [])
    .filter(({ name }) => name.endsWith(suffix));

// A shell script cannot stand in for the helper on Windows.
if (process.platform !== "win32") {
  describe("getOSPackages() with a trivy that loses data", () => {
    it("repeats a scan that lost the metadata of the rpm packages", () => {
      for (const lost of [
        ["capabilities"],
        ["metadata"],
        ["capabilities", "metadata"],
      ]) {
        const { packages, calls, output } = scan({
          runs: [{ output: trivyBom({ lost }) }, { output: trivyBom() }],
        });
        assert.strictEqual(calls.length, 2, lost.join());
        assert.strictEqual(packages.length, 2);
        assert.strictEqual(factsNamed(packages, ":Capability").length, 1);
        assert.strictEqual(
          factsNamed(packages, ":PackageArchitecture").length,
          2,
        );
        assert.doesNotMatch(output, INCOMPLETE);
      }
    });

    it("repeats a scan that failed because a file vanished", () => {
      const vanished = {
        command:
          'echo "Error: lstat rpmdb.sqlite-shm: no such file or directory" >&2; exit 1',
      };
      const repeated = scan({ runs: [vanished, { output: trivyBom() }] });
      assert.strictEqual(repeated.calls.length, 2);
      assert.strictEqual(repeated.packages.length, 2);
      assert.doesNotMatch(repeated.output, INCOMPLETE);
      assert.doesNotMatch(repeated.output, /rpmdb.sqlite-shm/);
      const failed = scan({ runs: [vanished] });
      assert.strictEqual(failed.calls.length, 3);
      assert.match(failed.output, INCOMPLETE);
    });

    it("says so when the metadata stays away, and keeps the packages", () => {
      const { packages, calls, output } = scan({
        runs: [{ output: trivyBom({ lost: ["metadata"] }) }],
      });
      assert.strictEqual(calls.length, 3);
      assert.strictEqual(packages.length, 2);
      assert.match(output, INCOMPLETE);
      assert.match(output, /could not read all their metadata/);
    });

    it("takes a list without metadata as it is when nothing was lost", () => {
      const bare = { output: trivyBom({ lost: ["capabilities", "metadata"] }) };
      // The packages of a distroless image come from a manifest.
      const manifest = scan({ runs: [bare], database: false });
      assert.strictEqual(manifest.calls.length, 1);
      assert.strictEqual(manifest.packages.length, 2);
      assert.doesNotMatch(manifest.output, INCOMPLETE);
      const withoutCapabilities = scan({
        runs: [{ output: trivyBom({ lost: ["capabilities"] }) }],
        environment: { TRIVY_CDXGEN_INCLUDE_OS_CAPABILITIES: "false" },
      });
      assert.strictEqual(withoutCapabilities.calls.length, 1);
      assert.doesNotMatch(withoutCapabilities.output, INCOMPLETE);
    });

    it("says why the packages are missing when trivy fails", () => {
      for (const [run, reason, environment] of [
        [{ command: "exit 1" }, "trivy failed"],
        [{ command: "exit 0" }, "trivy wrote no output"],
        [{ output: '{"components": [' }, "output of trivy could not be read"],
        [
          { command: "exec sleep 60" },
          "trivy ran out of time",
          { CDXGEN_TIMEOUT_MS: "1000" },
        ],
      ]) {
        const { packages, calls, output } = scan({ runs: [run], environment });
        assert.strictEqual(calls.length, 1, reason);
        assert.strictEqual(packages.length, 0, reason);
        assert.match(output, INCOMPLETE, reason);
        assert.ok(output.includes(reason), reason);
      }
    });

    it("gives trivy the time limit of cdxgen", () => {
      const { calls } = scan({
        runs: [{ output: trivyBom() }],
        environment: { CDXGEN_TIMEOUT_MS: "1800000" },
      });
      assert.match(calls[0], /--timeout 1800000ms /);
    });
  });

  describe("packages in the report of trivy", () => {
    it("takes the licences of a Debian package from its copyright file", () => {
      const component = (name) => ({
        "bom-ref": `pkg:deb/debian/${name}@1`,
        type: "library",
        name,
        version: "1",
        purl: `pkg:deb/debian/${name}@1?arch=amd64&distro=debian-13`,
        licenses: ["Artistic-2.0", "GPL-3.0-or-later WITH Foo-exception"].map(
          (licence) => ({ license: { name: licence } }),
        ),
      });
      const { packages } = scan({
        runs: [
          {
            output: {
              bomFormat: "CycloneDX",
              specVersion: "1.7",
              components: ["perl", "silent"].map(component),
            },
          },
        ],
        files: {
          "etc/os-release": "ID=debian\nVERSION_ID=13\n",
          "usr/share/doc/perl/copyright":
            "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\nFiles: *\nLicense: GPL-1+ or Artistic\n\nFiles: a\nLicense: X11\n",
          "usr/share/doc/silent/copyright": "All rights reserved.\n",
        },
      });
      const licensesOf = (name) =>
        packages.find((item) => item.name === name).licenses;
      assert.deepStrictEqual(licensesOf("perl"), [
        { license: { id: "GPL-1.0-or-later" } },
        { license: { name: "Artistic" } },
        { license: { id: "X11" } },
      ]);
      assert.strictEqual(licensesOf("silent"), undefined);
    });

    it("lists the files that only dpkg knows, under their package", () => {
      const component = (name, files) => ({
        "bom-ref": `pkg:deb/debian/${name}@1`,
        type: "library",
        name,
        version: "1",
        purl: `pkg:deb/debian/${name}@1?arch=amd64&distro=debian-13`,
        properties: files.map((value) => ({
          name: "aquasecurity:trivy:InstalledFile",
          value,
        })),
      });
      const { dependencies, packageFiles, packages, unpackagedFiles } = scan({
        runs: [
          {
            output: {
              bomFormat: "CycloneDX",
              specVersion: "1.7",
              components: [
                component("login", ["/usr/bin/su"]),
                component("python3.13", []),
              ],
            },
          },
        ],
        files: {
          "etc/os-release": "ID=debian\nVERSION_ID=13\n",
          "etc/pam.d/su": "auth",
          "etc/shadow": "root:secret",
          "etc/local.conf": "local",
          "usr/bin/su": "su",
          "var/lib/dpkg/info/login:amd64.list":
            "/.\n/etc\n/etc/pam.d\n/etc/pam.d/su\n/etc/shadow\n/etc/missing\n/usr/bin/su\n/../../outside\nrelative\n",
          "var/lib/dpkg/info/login:amd64.conffiles": "/etc/pam.d/su\n",
          "var/lib/dpkg/info/login:i386.list": "/etc/local.conf\n",
          "var/lib/dpkg/info/python3.13.list": "/.\n",
          "var/lib/dpkg/info/python3.list": "/.\n",
          "var/lib/dpkg/status.d/python3.13": "Package: python3.13\n",
        },
      });
      const pathOf = ({ properties }) =>
        properties.find(({ name }) => name === "internal:SrcFile").value;
      const filesOf = (name) => {
        const ref = packages.find((c) => c.name === name)["bom-ref"];
        const provided = dependencies
          .filter((d) => d.ref === ref && d.provides)
          .flatMap((d) => d.provides);
        return packageFiles
          .filter((c) => provided.includes(c["bom-ref"]))
          .map(pathOf)
          .sort();
      };
      assert.deepStrictEqual(filesOf("login"), [
        "/etc/pam.d/su",
        "/usr/bin/su",
        "/var/lib/dpkg/info/login:amd64.conffiles",
        "/var/lib/dpkg/info/login:amd64.list",
      ]);
      assert.deepStrictEqual(filesOf("python3.13"), [
        "/var/lib/dpkg/info/python3.13.list",
        "/var/lib/dpkg/status.d/python3.13",
      ]);
      assert.deepStrictEqual(unpackagedFiles.map(pathOf).sort(), [
        "/etc/local.conf",
        "/etc/os-release",
        "/usr/lib/sysimage/rpm/rpmdb.sqlite",
        "/var/lib/dpkg/info/login:i386.list",
        "/var/lib/dpkg/info/python3.list",
      ]);
      // The configuration of a command is not the command
      const risks = (path) =>
        packageFiles
          .find((c) => pathOf(c) === path)
          .properties.filter(({ name }) => name.startsWith("cdx:"));
      assert.ok(risks("/usr/bin/su").length);
      assert.deepStrictEqual(risks("/etc/pam.d/su"), []);
    });

    it("names the distro alike for every package and keeps all edges", () => {
      const bom = trivyBom();
      const [bash, tzdata] = bom.components.map((c) => c["bom-ref"]);
      bom.dependencies = [
        { ref: bash, dependsOn: [tzdata] },
        { ref: tzdata, dependsOn: [bash] },
      ];
      const { packages, dependencies } = scan({ runs: [{ output: bom }] });
      const refs = packages.map((c) => c["bom-ref"]);
      assert.strictEqual(refs.length, 2);
      for (const ref of refs) {
        assert.match(ref, /distro=photon-5\.0&distro_name=photon$/);
        const { dependsOn } = dependencies.find((d) => d.ref === ref);
        assert.deepStrictEqual(
          dependsOn,
          refs.filter((other) => other !== ref),
        );
      }
    });

    it("does not depend on the order of the packages in the report", () => {
      const bom = trivyBom();
      const reversed = { ...bom, components: bom.components.toReversed() };
      const refsOf = (output) =>
        scan({ runs: [{ output }] }).packages.map((c) => c["bom-ref"]);
      assert.deepStrictEqual(refsOf(reversed), refsOf(bom));
    });
  });
}
