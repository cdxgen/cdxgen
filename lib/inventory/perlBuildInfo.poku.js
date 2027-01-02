import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import {
  attachPerlBuild,
  isPerlBinaryName,
  readPerlBuildVersion,
} from "./perlBuildInfo.js";

const config = (version) =>
  `# This file was created by configpm when Perl was built.\npackage Config;\nsub DESTROY {}\ntie %Config, 'Config', {\n    so => 'so',\n    version => '${version}',\n};\n`;
const header = (subversion) =>
  `#define PERL_REVISION\t5\t\t/* age */\n#define PERL_VERSION\t40\t\t/* epoch */\n#define PERL_SUBVERSION\t${subversion}\t\t/* generation */\n`;

const read = (files, binary) => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-perl-"));
  try {
    for (const [name, content] of Object.entries(files)) {
      mkdirSync(dirname(join(root, name)), { recursive: true });
      writeFileSync(join(root, name), content);
    }
    return readPerlBuildVersion(join(root, binary), root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
};

describe("the version of an unpackaged Perl", () => {
  it("knows the names of the interpreter", () => {
    for (const name of ["/usr/local/bin/perl", "C:\\p\\perl.exe", "perl5.44.0"])
      assert.ok(isPerlBinaryName(name), name);
    for (const name of ["perldoc", "perl5", "/usr/bin/perlbug", "xperl"])
      assert.ok(!isPerlBinaryName(name), name);
  });

  const LIB = "usr/local/lib/perl5";
  it("reads Config.pm, or the header when it is not there", () => {
    assert.deepStrictEqual(
      read(
        { [`${LIB}/5.44.0/x86_64-linux-gnu/Config.pm`]: config("5.44.0") },
        "usr/local/bin/perl",
      ),
      { version: "5.44.0", source: "Config.pm" },
    );
    assert.deepStrictEqual(
      read(
        { "opt/perl/lib/5.40.2/aarch64-linux/CORE/patchlevel.h": header(2) },
        "opt/perl/bin/perl5.40.2",
      ),
      { version: "5.40.2", source: "patchlevel.h" },
    );
  });

  it("does not guess between releases", () => {
    const files = {
      [`${LIB}/5.44.0/x86_64-linux-gnu/Config.pm`]: config("5.44.0"),
      [`${LIB}/5.42.1/x86_64-linux-gnu/Config.pm`]: config("5.42.1"),
    };
    assert.strictEqual(read(files, "usr/local/bin/perl"), undefined);
    assert.strictEqual(
      read(files, "usr/local/bin/perl5.42.1").version,
      "5.42.1",
    );
  });

  it("gives none when the files do not state it", () => {
    for (const files of [
      {},
      { [`${LIB}/5.44.0/x86_64-linux-gnu/Config.pm`]: config("5.43.0") },
      { [`${LIB}/5.44.0/x86_64-linux-gnu/Config.pm`]: "version => '5" },
      { [`${LIB}/5.44.0/x86_64-linux-gnu/CORE/patchlevel.h`]: header(2) },
    ]) {
      assert.strictEqual(read(files, "usr/local/bin/perl"), undefined);
    }
  });

  it("makes one runtime of several executables", () => {
    const inventory = { runtimeComponents: [], dependencies: [] };
    const build = { version: "5.44.0", source: "Config.pm" };
    for (const name of ["perl", "perl5.44.0"]) {
      const file = { name, "bom-ref": `file:${name}`, properties: [] };
      attachPerlBuild(inventory, file, build);
      assert.deepStrictEqual(file.properties, [
        { name: "cdx:perl:buildVersion", value: "5.44.0" },
        { name: "cdx:perl:buildVersionSource", value: "Config.pm" },
      ]);
    }
    assert.deepStrictEqual(inventory.runtimeComponents, [
      {
        type: "platform",
        name: "perl",
        version: "5.44.0",
        cpe: "cpe:2.3:a:perl:perl:5.44.0:*:*:*:*:*:*:*",
        purl: "pkg:generic/perl@5.44.0",
        "bom-ref": "pkg:generic/perl@5.44.0",
      },
    ]);
    assert.deepStrictEqual(inventory.dependencies, [
      { ref: "pkg:generic/perl@5.44.0", dependsOn: [] },
      { ref: "file:perl", dependsOn: ["pkg:generic/perl@5.44.0"] },
      { ref: "file:perl5.44.0", dependsOn: ["pkg:generic/perl@5.44.0"] },
    ]);
  });
});
