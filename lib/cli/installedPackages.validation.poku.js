// The command line over a root file system with a package of each store that
// cdxgen reads itself, with and without a licence. It writes a BOM only when
// the BOM is valid.

import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import process from "node:process";

import { assert, it } from "poku";

const RUNTIME_ARGS = globalThis.Deno
  ? ["run", "-A", "--config", resolve("deno.json")]
  : [];

const R_LIB = "usr/local/lib/R/site-library";
const ROCKS = "usr/local/lib/luarocks/rocks-5.4";
const PERL = "usr/local/lib/perl5/site_perl/5.40.0";
const META = `${PERL}/x86_64-linux/.meta/Try-Tiny-0.31`;

const rPackage = (name, fields = "") =>
  `Package: ${name}\nVersion: 1.2-3\n${fields}Built: R 4.6.2; ; 2026-12-01 10:00:00 UTC; unix\n`;
const pear = (name, license) =>
  `a:${license ? 4 : 3}:{s:4:"name";s:${name.length}:"${name}";s:7:"channel";s:12:"pear.php.net";s:7:"version";a:1:{s:7:"release";s:5:"1.0.0";}${
    license ? `s:7:"license";s:${license.length}:"${license}";` : ""
  }}`;

const FILES = {
  "etc/os-release": 'ID=debian\nVERSION_ID="13"\n',
  "usr/lib/erlang/lib/kernel-10.2/ebin/kernel.app":
    '{application, kernel, [{description, "ERTS"}, {vsn, "10.2"}, {applications, []}]}.\n',
  [`${META}/MYMETA.json`]: JSON.stringify({
    name: "Try-Tiny",
    version: "0.31",
    license: ["mit"],
  }),
  [`${META}/install.json`]: JSON.stringify({
    name: "Try::Tiny",
    version: "0.31",
    dist: "Try-Tiny-0.31",
    pathname: "E/ET/ETHER/Try-Tiny-0.31.tar.gz",
    target: "Try::Tiny",
    provides: { "Try::Tiny": { file: "Tiny.pm", version: "0.31" } },
  }),
  [`${PERL}/Try/Tiny.pm`]: "package Try::Tiny; 1;\n",
  [`${R_LIB}/cli/DESCRIPTION`]: rPackage(
    "cli",
    "License: GPL-2 | GPL (>= 3)\n",
  ),
  [`${R_LIB}/knitr/DESCRIPTION`]: rPackage("knitr"),
  [`${ROCKS}/luafilesystem/1.9.0-1/rock_manifest`]: "rock_manifest = {}\n",
  "usr/lib/php/.registry/archive_tar.reg": pear("Archive_Tar", "BSD-3-Clause"),
  "usr/lib/php/.registry/console_getopt.reg": pear("Console_Getopt"),
};

it("the BOM with the packages of every store is valid", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-stores-valid-"));
  try {
    const root = join(dir, "root");
    for (const [file, content] of Object.entries(FILES)) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), content);
    }
    const bomFile = join(dir, "bom.json");
    const result = spawnSync(
      process.execPath,
      [
        ...RUNTIME_ARGS,
        resolve("bin/cdxgen.js"),
        "-t",
        "rootfs",
        "--no-install-deps",
        "-o",
        bomFile,
        root,
      ],
      {
        encoding: "utf-8",
        env: { ...process.env, CDXGEN_PLUGINS_DIR: join(dir, "no-plugins") },
      },
    );
    const output = `${result.stdout}${result.stderr}`;
    assert.strictEqual(result.status, 0, output);
    assert.ok(existsSync(bomFile), output);
    const { components } = JSON.parse(readFileSync(bomFile, "utf-8"));
    const licensed = Object.fromEntries(
      components.map(({ purl, licenses }) => [purl, !!licenses?.length]),
    );
    for (const [purl, hasLicense] of [
      ["pkg:otp/kernel@10.2", false],
      ["pkg:cpan/ETHER/Try-Tiny@0.31", true],
      ["pkg:cran/cli@1.2-3", true],
      ["pkg:cran/knitr@1.2-3", false],
      ["pkg:luarocks/luafilesystem@1.9.0-1", false],
      ["pkg:generic/pear.php.net/Archive_Tar@1.0.0", true],
      ["pkg:generic/pear.php.net/Console_Getopt@1.0.0", false],
    ]) {
      assert.strictEqual(licensed[purl], hasLicense, `${purl} ${output}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
