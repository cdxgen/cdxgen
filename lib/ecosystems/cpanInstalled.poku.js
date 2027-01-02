import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { listRootfsFiles } from "../core/rootfsFiles.js";
import { collectCpanPackages, readPerlModuleVersion } from "./cpanInstalled.js";

const SITE = "usr/local/lib/perl5/site_perl/5.44.0";
const ARCH = `${SITE}/x86_64-linux-gnu`;

const collect = (files) => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-cpan-"));
  try {
    for (const [name, content] of Object.entries(files)) {
      mkdirSync(dirname(join(root, name)), { recursive: true });
      writeFileSync(
        join(root, name),
        typeof content === "string" ? content : JSON.stringify(content),
      );
    }
    return collectCpanPackages(root, listRootfsFiles(root));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
};
const purls = (files) => collect(files).components.map(({ purl }) => purl);

const perllocal = (...rows) =>
  rows
    .map(
      ([
        name,
        version,
      ]) => `=head2 Sat Jan  2 10:00:00 2027: C<Module> L<${name}|${name}>

=over 4

=item *

C<installed into: /${SITE}>

=item *

C<VERSION: ${version}>

=back
`,
    )
    .join("\n");

describe("readPerlModuleVersion()", () => {
  const CASES = [
    ['our $VERSION = "1.7047";', "1.7047"],
    ["$VERSION = '1.94';", "1.94"],
    ["our $VERSION = '2.091'; # comment", "2.091"],
    ["our $VERSION=1.25;", "1.25"],
    ["  $Foo::Bar::VERSION = '0.01_02';", "0.01_02"],
    ["BEGIN { our $VERSION = '3.0' }", "3.0"],
    ["{\n  $Foo::VERSION = '4.1';\n}", "4.1"],
    ["package Foo 1.002;", "1.002"],
    ["package Foo v1.2.3 {", "v1.2.3"],
    ['our $VERSION = version->declare("v1.2.3");', "v1.2.3"],
    ["our $VERSION = qv('1.2.3');", "1.2.3"],
    ["=head1 X\n$VERSION = '9';\n=cut\n$VERSION = '1.0';", "1.0"],
    ["our $VERSION;\n$VERSION = '1.0';", "1.0"],
    // Not what the module has, or not known without running it
    ["our $VERSION = $Other::VERSION;", undefined],
    ["our $VERSION = '1.0' . '2';", undefined],
    ["our $VERSION = sprintf('%d.%d', 1, 2);", undefined],
    ["our $VERSION = '1.2.3'->numify;", undefined],
    ["our $MY_VERSION = '1.0';", undefined],
    ["if ($VERSION == 1.0) {", undefined],
    ["__END__\nour $VERSION = '1.0';", undefined],
    ["# our $VERSION = '1.0';", undefined],
    [`our $VERSION = '1${"0".repeat(2000)}';`, undefined],
  ];
  it("reads a literal and nothing else", () => {
    for (const [source, version] of CASES) {
      assert.strictEqual(readPerlModuleVersion(source), version, source);
    }
  });

  it("takes time in proportion to the size of the source", () => {
    const started = Date.now();
    for (const line of [
      " ".repeat(1000),
      `$${"::".repeat(500)}`,
      `package ${"a::".repeat(330)}`,
      `$VERSION = '${"1.".repeat(450)}`,
    ]) {
      readPerlModuleVersion(`${line}\n`.repeat(1000));
    }
    assert.ok(Date.now() - started < 2000);
  });
});

describe("collectCpanPackages()", () => {
  it("lists distributions by their packlist", () => {
    const files = {
      // The modules of Perl itself
      "usr/local/lib/perl5/5.44.0/x86_64-linux-gnu/.packlist":
        "/usr/local/lib/perl5/5.44.0/strict.pm\n",
      "usr/local/lib/perl5/5.44.0/strict.pm": "our $VERSION = '1.13';",
      "usr/local/lib/perl5/5.44.0/x86_64-linux-gnu/perllocal.pod": perllocal(
        ["Net::SSLeay", "1.93"],
        ["Net::SSLeay", "1.94"],
        ["LWP", "6.77"],
      ),
      // Its version is only in perllocal.pod
      [`${ARCH}/auto/Net/SSLeay/.packlist`]: `/${ARCH}/Net/SSLeay.pm type=file\n/usr/local/share/man/man3/Net::SSLeay.3\n`,
      [`${ARCH}/Net/SSLeay.pm`]: "our $VERSION = compute();",
      [`${ARCH}/auto/LWP/.packlist`]: `/${SITE}/LWP.pm\n`,
      [`${SITE}/LWP.pm`]: "",
      // Its version is only in the module
      [`${ARCH}/auto/App/cpanminus/.packlist`]: `/${SITE}/App/cpanminus.pm\n/usr/local/bin/cpanm\n`,
      [`${SITE}/App/cpanminus.pm`]: 'our $VERSION = "1.7047";',
      // Uninstalled, and without a version
      [`${ARCH}/auto/Gone/.packlist`]: `/${SITE}/Gone.pm\n`,
      [`${ARCH}/auto/Odd/.packlist`]: `/${SITE}/Odd.pm\n`,
      [`${SITE}/Odd.pm`]: "our $VERSION = $Other::VERSION;",
    };
    const { components, dependencies } = collect(files);
    assert.deepStrictEqual(
      components.map(({ purl }) => purl),
      [
        "pkg:cpan/App-cpanminus@1.7047",
        "pkg:cpan/libwww-perl@6.77",
        "pkg:cpan/Net-SSLeay@1.94",
      ],
    );
    assert.strictEqual(dependencies.length, 3);
    assert.deepStrictEqual(components[0].evidence.occurrences, [
      { location: `/${ARCH}/auto/App/cpanminus/.packlist` },
    ]);
  });

  const record = (dist, install, meta) => ({
    [`${ARCH}/.meta/${dist}/install.json`]: { dist, ...install },
    [`${ARCH}/.meta/${dist}/MYMETA.json`]: meta ?? {},
  });
  const requiring = (...names) => ({
    runtime: { requires: Object.fromEntries(names.map((name) => [name, "0"])) },
  });

  it("prefers what cpanm recorded, and links distributions", () => {
    const { components, dependencies } = collect({
      ...record(
        "libwww-perl-6.77",
        {
          name: "LWP",
          version: "6.77",
          pathname: "O/OA/OALDERS/libwww-perl-6.77.tar.gz",
          provides: {
            LWP: { file: "lib/LWP.pm", version: "6.77" },
            "LWP::UserAgent": { file: "lib/LWP/UserAgent.pm" },
          },
        },
        {
          name: "libwww-perl",
          abstract: "The World-Wide Web library for Perl",
          license: ["perl_5"],
          prereqs: requiring("perl", "URI::Escape", "Net::SSLeay", "Absent"),
        },
      ),
      // An upgrade leaves the record of the earlier version
      ...record("URI-5.10", {
        name: "URI",
        provides: { URI: { version: "5.10" }, "URI::Escape": {} },
      }),
      ...record("URI-5.9", {
        name: "URI",
        provides: { URI: { version: "5.9" }, "URI::Escape": {} },
      }),
      ...record("Gone-1.0", { name: "Gone", provides: { Gone: {} } }),
      [`${SITE}/LWP.pm`]: "our $VERSION = '6.77';",
      [`${SITE}/URI.pm`]: "our $VERSION = '5.10';",
      [`${ARCH}/auto/LWP/.packlist`]: `/${SITE}/LWP.pm\n`,
      [`${ARCH}/auto/Net/SSLeay/.packlist`]: `/${ARCH}/Net/SSLeay.pm\n`,
      [`${ARCH}/Net/SSLeay.pm`]: "$VERSION = '1.94';",
    });
    assert.deepStrictEqual(components.map(({ purl }) => purl).sort(), [
      "pkg:cpan/Net-SSLeay@1.94",
      "pkg:cpan/OALDERS/libwww-perl@6.77",
      "pkg:cpan/URI@5.10",
    ]);
    const lwp = components.find(({ name }) => name === "libwww-perl");
    assert.strictEqual(lwp.description, "The World-Wide Web library for Perl");
    assert.deepStrictEqual(lwp.license, [
      "Artistic-1.0-Perl OR GPL-1.0-or-later",
    ]);
    assert.deepStrictEqual(
      dependencies.find(({ ref }) => ref === lwp["bom-ref"]).dependsOn,
      ["pkg:cpan/Net-SSLeay@1.94", "pkg:cpan/URI@5.10"],
    );
  });

  it("does not mix the library directories of a file system", () => {
    const other = "opt/app/lib/perl5/x86_64-linux-gnu";
    const { dependencies } = collect({
      ...record(
        "Foo-1.0",
        { name: "Foo", provides: { Foo: {} } },
        { prereqs: requiring("URI") },
      ),
      [`${SITE}/Foo.pm`]: "",
      [`${ARCH}/auto/URI/.packlist`]: `/${SITE}/URI.pm\n`,
      [`${SITE}/URI.pm`]: "our $VERSION = '5.10';",
      [`${other}/auto/URI/.packlist`]: "/opt/app/lib/perl5/URI.pm\n",
      "opt/app/lib/perl5/URI.pm": "our $VERSION = '1.0';",
    });
    assert.deepStrictEqual(
      dependencies.find(({ ref }) => ref.includes("Foo")).dependsOn,
      ["pkg:cpan/URI@5.10"],
    );
  });

  it("survives records with fields of another type", () => {
    const main = { [`${SITE}/Foo.pm`]: "our $VERSION = '1.0';" };
    const good = {
      dist: "Foo-1.0",
      name: "Foo",
      version: "1.0",
      pathname: "A/AB/ABC/Foo-1.0.tar.gz",
      provides: { Foo: { version: "1.0" } },
    };
    const meta = {
      name: "Foo",
      version: "1.0",
      abstract: "x",
      license: ["mit"],
      prereqs: requiring("URI"),
    };
    const ODD = [
      null,
      1,
      true,
      [],
      ["a"],
      {},
      { toString: 1 },
      "",
      "../x",
      "a b",
    ];
    for (const value of ODD) {
      for (const field of Object.keys(good)) {
        purls({
          ...main,
          [`${ARCH}/.meta/Foo-1.0/install.json`]: { ...good, [field]: value },
          [`${ARCH}/.meta/Foo-1.0/MYMETA.json`]: {},
        });
      }
      for (const changed of [
        ...Object.keys(meta).map((field) => ({ ...meta, [field]: value })),
        { ...meta, license: [value] },
        { ...meta, prereqs: { runtime: value } },
        { ...meta, prereqs: { runtime: { requires: value } } },
      ]) {
        assert.deepStrictEqual(
          purls({
            ...main,
            [`${ARCH}/.meta/Foo-1.0/install.json`]: good,
            [`${ARCH}/.meta/Foo-1.0/MYMETA.json`]: changed,
          }),
          ["pkg:cpan/ABC/Foo@1.0"],
        );
      }
      purls({
        ...main,
        [`${ARCH}/.meta/Foo-1.0/install.json`]: {
          ...good,
          provides: { Foo: { version: value }, [String(value?.[0])]: value },
        },
        [`${ARCH}/.meta/Foo-1.0/MYMETA.json`]: value ?? "null",
      });
    }
    for (const text of ["", "{", "[]", "null", '"x"']) {
      assert.deepStrictEqual(
        purls({ ...main, [`${ARCH}/.meta/Foo-1.0/install.json`]: text }),
        [],
      );
    }
  });

  it("reads nothing outside the file system", () => {
    assert.deepStrictEqual(
      purls({
        [`${ARCH}/auto/Foo/.packlist`]: "/../../../../etc/passwd\n/etc/hosts\n",
      }),
      [],
    );
  });
});
