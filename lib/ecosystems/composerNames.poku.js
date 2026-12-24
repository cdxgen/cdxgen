import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { getLedgerEvents, resetLedgerEvents } from "../core/buildLedger.js";
import { composerDeclaredNames, scanPhpDeclarations } from "./composerNames.js";

function withTree(files, run) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-composer-names-"));
  const dir = join(root, "project");
  try {
    mkdirSync(dir);
    for (const [file, content] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, file)), { recursive: true });
      writeFileSync(join(dir, file), content);
    }
    return run(dir, root);
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
}

// What composerDeclaredNames gives each package, by package name
function declared(dir, packages, options = {}) {
  const found = composerDeclaredNames(packages, {
    vendorDir: join(dir, "vendor"),
    scanRoot: dir,
    ...options,
  });
  return Object.fromEntries(
    packages
      .filter((pkg) => found.has(pkg))
      .map((pkg) => [
        pkg.name,
        [found.get(pkg).namesFrom, found.get(pkg).names],
      ]),
  );
}

const php = (body) => `<?php\n${body}\n`;

describe("scanPhpDeclarations()", () => {
  it("skips text, comments and strings, and reads namespaces", () => {
    const source = `class Html {}
<?php
// class LineComment {}
# class HashComment {}
/* class BlockComment {} */
$a = 'class Single \\' {';
$b = "class Double \\" { \${x} {$y["class Quoted"]}";
$c = \`class Backtick\`;
$d = <<<SQL
class Heredoc {
  SQL;
$e = <<<'NOW'
class Nowdoc {
NOW;
namespace Acme;
#[Attr(Foo::class, "]")]
final class A {}
abstract readonly class B {}
interface C {} trait D {} enum E: string {}
?> class Outside {} <? class Short {} // ?> class AfterClose {}
<?= 1 ?>
<?php namespace Other\\Deep { class F {} } namespace { class G {} function g() {} }`;
    assert.deepStrictEqual(scanPhpDeclarations(source), {
      classes: [
        "Acme\\A",
        "Acme\\B",
        "Acme\\C",
        "Acme\\D",
        "Acme\\E",
        "Acme\\Short",
        "Other\\Deep\\F",
        "G",
      ],
      functions: ["g"],
    });
  });

  it("takes top level functions, but no methods or nested ones", () => {
    const { classes, functions } = scanPhpDeclarations(
      php(`namespace N;
use function Other\\imported;
use Other\\{Thing, function grouped};
if (!function_exists('N\\\\guarded')) { function guarded(array $x = []): array { function nested() {} } }
function &byReference() {}
$closure = function () use ($a) { function inClosure() {} };
$arrow = fn($x) => $x;
$anonymous = new class(function () {}) extends Base { public function method() {} };
$plain = new class { function other() {} };
echo Foo::class, $foo->class, $foo?->function, Foo::function();
call(class: 1, function: 2);
class K { const ENUM = 1, CLASS_ = 2; public function enum() {} public static function class() {} }
interface I { public function declared(); }
$enum = enum($x);
function last() {}`),
    );
    assert.deepStrictEqual(classes, ["N\\K", "N\\I"]);
    assert.deepStrictEqual(functions, [
      "N\\guarded",
      "N\\byReference",
      "N\\last",
    ]);
  });

  it("adds the names class_alias gives", () => {
    const { classes } = scanPhpDeclarations(
      php(`class_alias('New\\\\Name', 'Old_Name');
\\class_alias(Some\\Thing::class, "Legacy\\\\Thing");
class_alias($dynamic, 'Ignored');
class_alias('A', $alsoIgnored);
$x->class_alias('A', 'Method');`),
    );
    assert.deepStrictEqual(classes, ["Old_Name", "Legacy\\Thing"]);
  });

  it("allows bytes above ASCII in names", () => {
    assert.deepStrictEqual(scanPhpDeclarations(php("class Ünï {}")).classes, [
      "Ünï",
    ]);
  });

  it("is linear on hostile input of several megabytes", () => {
    const size = 4 * 1024 * 1024;
    const fill = (text) => text.repeat(Math.ceil(size / text.length));
    const hostile = [
      "<<<A\n",
      `<<<${"A".repeat(1000)}\n${fill("AAAA\n")}`,
      "<<<",
      "/*",
      "'\\",
      '"',
      "# ",
      "(",
      "{",
      "new class(",
      "class_alias(",
      '"{$',
      '"{$a["',
      "function x(",
      "namespace ",
      `namespace ${"a\\".repeat(size / 4)}; class B {}\n`,
      "<?php ?>",
      "#[",
    ];
    for (const text of hostile) {
      const start = process.hrtime.bigint();
      scanPhpDeclarations(`<?php ${fill(text)}`);
      const ms = Number(process.hrtime.bigint() - start) / 1e6;
      assert.ok(ms < 10000, `${text.slice(0, 20)} took ${ms} ms`);
    }
  });
});

describe("composerDeclaredNames()", () => {
  it("reads classmap entries with wildcards and exclusions", () => {
    withTree(
      {
        "vendor/acme/map/lib/A.php": php("class MapA {} function ignored() {}"),
        "vendor/acme/map/lib/b.inc": php("class MapB {}"),
        "vendor/acme/map/lib/c.txt": php("class MapText {}"),
        "vendor/acme/map/lib/.hidden.php": php("class MapHidden {}"),
        "vendor/acme/map/lib/Tests/T.php": php("class MapTest {}"),
        "vendor/acme/map/lib/x/deep/fixtures/F.php": php("class MapFixture {}"),
        "vendor/acme/map/lib/x/skip1.php": php("class MapSkipped {}"),
        "vendor/acme/map/addons/one/src/One.php": php("class AddonOne {}"),
        "vendor/acme/map/addons/two/src/Two.php": php("class AddonTwo {}"),
        "vendor/acme/map/addons/two/other/No.php": php("class AddonOther {}"),
        "vendor/acme/map/Single.php": php("class SingleFile {}"),
        "vendor/acme/map/unlisted.php": php("class Unlisted {}"),
      },
      (dir) => {
        const result = declared(dir, [
          {
            name: "acme/map",
            autoload: {
              classmap: ["/lib/", "addons/*/src", "Single.php", 7, null, {}],
              "exclude-from-classmap": [
                "/lib/Tests/",
                "**/fixtures/",
                "lib/x/skip*.php",
              ],
            },
          },
        ]);
        assert.deepStrictEqual(result["acme/map"], [
          "installed-files",
          ["AddonOne", "AddonTwo", "MapA", "MapB", "SingleFile"],
        ]);
      },
    );
  });

  it("reads files and empty prefixes, and the whole folder without either", () => {
    withTree(
      {
        "vendor/acme/whole/entry.php": php("function entry_fn() {}"),
        "vendor/acme/whole/inc/Rest.php": php("class Rest {}"),
        "vendor/acme/whole/Tests/T.php": php("class WholeTest {}"),
        "vendor/acme/whole/demo/D.php": php("class WholeDemo {}"),
        "vendor/acme/whole/vendor/x/y/V.php": php("class Nested {}"),
        "vendor/acme/nothing/a.php": php("class NoAutoload {}"),
        "vendor/acme/fallback/src/F.php": php(
          "class Fallback {} function no_fn() {}",
        ),
        "vendor/acme/mixed/src/In.php": php("namespace Mixed; class In {}"),
        "vendor/acme/mixed/boot.php": php(
          "namespace Mixed; class Also {} function helper() {}",
        ),
        "vendor/acme/mixed/global.php": php(
          "function mixed_fn() {} class Mixed_Global {}",
        ),
        "vendor/acme/mixed/unlisted.php": php("class MixedUnlisted {}"),
        "vendor/acme/psr/src/P.php": php("class PsrOnly {}"),
      },
      (dir) => {
        const result = declared(dir, [
          { name: "acme/whole", autoload: { files: ["entry.php"] } },
          { name: "acme/nothing" },
          { name: "acme/fallback", autoload: { "psr-0": { "": "src" } } },
          {
            name: "acme/mixed",
            autoload: {
              "psr-4": { "Mixed\\": "src/" },
              files: ["boot.php", "global.php"],
            },
          },
          { name: "acme/psr", autoload: { "psr-4": { "Psr\\": "src/" } } },
          { name: "acme/meta", type: "metapackage" },
          { name: "acme/absent" },
        ]);
        assert.deepStrictEqual(result, {
          "acme/whole": ["installed-files", ["Rest", "entry_fn()"]],
          "acme/nothing": ["installed-files", ["NoAutoload"]],
          "acme/fallback": ["installed-files", ["Fallback"]],
          "acme/mixed": ["installed-files", ["Mixed_Global", "mixed_fn()"]],
        });
      },
    );
  });

  it("drops the classes of PHP and every name of a polyfill", () => {
    withTree(
      {
        "vendor/acme/compat/a.php": php(
          "class Error {} interface stringable {} class Redis {} class Kept {} namespace Acme; class Error {}",
        ),
        "vendor/symfony/polyfill-php80/b.php": php("class Poly {}"),
      },
      (dir) => {
        const result = declared(dir, [
          { name: "acme/compat", autoload: { classmap: ["a.php"] } },
          {
            name: "symfony/polyfill-php80",
            autoload: { classmap: ["b.php"] },
          },
        ]);
        assert.deepStrictEqual(result, {
          "acme/compat": ["installed-files", ["Acme\\", "Kept"]],
        });
      },
    );
  });

  it("folds a namespace only one package declares or claims", () => {
    withTree(
      {
        "vendor/a/a/x.php": php(`namespace Own; class One {}
namespace Own\\Sub; class Two {} function f() {}
namespace Shared; class Three {}
namespace Above\\Below; class Four {}
namespace Claimed\\Part; class Five {}
namespace Twig_X; class Six {}
namespace Under; class Seven {}
namespace { class Global_One {} }`),
        "vendor/b/b/y.php": php(
          "namespace shared; class Other {} namespace Above; class Parent_ {} namespace Under\\Child; class C {}",
        ),
      },
      (dir) => {
        const result = declared(dir, [
          { name: "a/a", autoload: { classmap: ["x.php"] } },
          {
            name: "b/b",
            autoload: {
              classmap: ["y.php"],
              "psr-4": { "Claimed\\": "src/" },
              "psr-0": { Twig_: "lib/" },
            },
          },
        ]);
        assert.deepStrictEqual(result["a/a"][1], [
          // b/b declares classes in `Above`, above this one
          "Above\\Below\\Four",
          "Claimed\\Part\\Five",
          "Global_One",
          "Own\\",
          "Shared\\Three",
          "Twig_X\\Six",
          "Under\\Seven",
        ]);
        assert.deepStrictEqual(result["b/b"][1], [
          "Above\\Parent_",
          "Under\\Child\\C",
          "shared\\Other",
        ]);
      },
    );
  });

  it("keeps the functions of a folded namespace", () => {
    withTree(
      {
        "vendor/a/a/x.php": php(
          "namespace Own; class One {} function f() {} namespace Own\\Sub; class Two {}",
        ),
      },
      (dir) => {
        const result = declared(dir, [
          { name: "a/a", autoload: { files: ["x.php"] } },
        ]);
        assert.deepStrictEqual(result["a/a"][1], ["Own\\", "Own\\f()"]);
      },
    );
  });

  it("leaves out what the package's own PSR prefixes cover", () => {
    withTree(
      {
        "vendor/a/a/x.php": php(
          "namespace Lib\\In; class Covered {} function covered() {} namespace { class Pre_Covered {} class Outside {} function Pre_fn() {} }",
        ),
      },
      (dir) => {
        const result = declared(dir, [
          {
            name: "a/a",
            autoload: {
              "psr-4": { "Lib\\": "src/" },
              "psr-0": { Pre_: "lib/" },
              files: ["x.php"],
            },
          },
        ]);
        assert.deepStrictEqual(result["a/a"][1], ["Outside", "Pre_fn()"]);
      },
    );
  });

  it("keeps a class that only starts like a PSR prefix", () => {
    const code = "class Foo {}\nclass Foo_A {}\nclass FooBar {}";
    const autoload = { "psr-0": { Foo: "src/" }, classmap: ["lib/"] };
    withTree({ "vendor/acme/foo/lib/a.php": php(code) }, (dir) => {
      assert.deepEqual(declared(dir, [{ name: "acme/foo", autoload }]), {
        "acme/foo": ["installed-files", ["FooBar"]],
      });
    });
  });

  it("follows install-path and ignores a tree outside the scan root", () => {
    withTree(
      {
        "vendor/composer/installed.json": JSON.stringify({
          packages: [
            { name: "a/moved", "install-path": "../../plugins/moved" },
            { name: "a/outside", "install-path": "../../../outside" },
            { name: "a/whole-project", "install-path": "../.." },
          ],
        }),
        "plugins/moved/m.php": php("class Moved {}"),
        "../outside/o.php": php("class Outside {}"),
        "src/App.php": php("class App {}"),
      },
      (dir) => {
        const names = ["a/moved", "a/outside", "a/whole-project"];
        const result = declared(
          dir,
          [...names, "../.."].map((name) => ({
            name,
            autoload: { classmap: ["."] },
          })),
        );
        assert.deepStrictEqual(result["a/moved"], [
          "installed-files",
          ["Moved"],
        ]);
        assert.strictEqual(result["a/outside"][0], "file-names");
        assert.deepStrictEqual(result["a/outside"][1], ["outside"]);
        // A directory that holds the vendor directory is not a package
        assert.strictEqual(result["a/whole-project"][0], "unknown");
        assert.strictEqual(result["../.."][0], "unknown");
      },
    );
  });

  if (process.platform !== "win32") {
    it("follows no link inside a package", () => {
      withTree(
        {
          "vendor/a/a/real.php": php("class Real {}"),
          "secret/S.php": php("class Secret {}"),
          "../outside/o.php": php("class Outside {}"),
        },
        (dir, root) => {
          const pkgDir = join(dir, "vendor/a/a");
          symlinkSync(join(dir, "secret"), join(pkgDir, "linked"));
          symlinkSync(join(root, "outside"), join(pkgDir, "out"));
          symlinkSync(".", join(pkgDir, "loop"));
          symlinkSync(join(dir, "secret/S.php"), join(pkgDir, "s.php"));
          const result = declared(dir, [
            {
              name: "a/a",
              autoload: {
                classmap: [
                  ".",
                  "linked",
                  "out",
                  "s.php",
                  "l*/",
                  "../../../secret",
                ],
                files: ["linked/S.php", "../../../../outside/o.php"],
              },
            },
          ]);
          assert.deepStrictEqual(result["a/a"][1], ["Real"]);
        },
      );
    });
  }

  it("guesses names from autoload files when nothing is installed", () => {
    withTree({}, (dir) => {
      const result = declared(dir, [
        {
          name: "adodb/adodb-php",
          autoload: {
            files: ["adodb.inc.php", "src/functions.php", "bad-name.php"],
          },
        },
        {
          name: "a/tcpdf",
          autoload: { classmap: ["include/", "tcpdf.php", "Error.php"] },
        },
        { name: "a/helpers", autoload: { files: ["src/helpers.php"] } },
        { name: "a/dompdf", autoload: { "psr-4": { "": "src" } } },
        { name: "a/psr", autoload: { "psr-4": { "A\\": "src" } } },
        { name: "a/none" },
        { name: "a/meta", type: "metapackage" },
      ]);
      assert.deepStrictEqual(result, {
        "adodb/adodb-php": ["file-names", ["adodb"]],
        "a/tcpdf": ["file-names", ["tcpdf"]],
        "a/helpers": ["unknown", []],
        "a/dompdf": ["file-names", ["dompdf"]],
      });
    });
  });

  it("records a degradation when a limit cuts the names short", () => {
    withTree(
      {
        "vendor/a/a/1.php": php("namespace N; class One {}"),
        "vendor/a/a/2.php": php("class Two {}"),
        "vendor/b/b/big.php": php(`class Big {} //${"x".repeat(200)}`),
        "vendor/c/c/3.php": php("class C1 {} class C2 {} class C3 {}"),
      },
      (dir) => {
        const packages = [
          { name: "a/a", autoload: { classmap: ["."] } },
          { name: "b/b", autoload: { classmap: ["."] } },
          { name: "c/c", autoload: { classmap: ["."] } },
        ];
        process.env.CDXGEN_INTROSPECT = "true";
        for (const [limits, expected] of [
          [{ files: 1 }, { "a/a": ["N\\One"] }],
          [{ fileBytes: 100 }, { "b/b": [] }],
          [{ lockBytes: 40 }, { "c/c": [] }],
          [{ names: 2 }, { "c/c": ["C1", "C2"] }],
          [{ entries: 1 }, { "a/a": [] }],
          [{ lockEntries: 2 }, { "c/c": [] }],
        ]) {
          resetLedgerEvents();
          const result = declared(dir, packages, { limits });
          for (const [name, names] of Object.entries(expected)) {
            assert.deepStrictEqual(
              result[name],
              ["installed-files-partial", names],
              JSON.stringify(limits),
            );
          }
          assert.deepStrictEqual(
            getLedgerEvents().map((event) => event.remediationId),
            ["php.composer.declared-names-truncated"],
            JSON.stringify(limits),
          );
        }
        resetLedgerEvents();
        declared(dir, packages);
        assert.deepStrictEqual(getLedgerEvents(), []);
        delete process.env.CDXGEN_INTROSPECT;
      },
    );
  });
});
