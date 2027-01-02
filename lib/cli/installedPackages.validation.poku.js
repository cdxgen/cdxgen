// The command line over a root file system with a package of each store and
// archive that cdxgen reads itself, with and without the optional fields. It
// writes a BOM only when the BOM is valid.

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

import { zipOf } from "../../test/helpers/zipFixture.js";

const RUNTIME_ARGS = globalThis.Deno
  ? ["run", "-A", "--config", resolve("deno.json")]
  : [];

const CONDA = "opt/conda";
const RUSTY = "lib/python3.14/site-packages/rusty-1.0.0.dist-info";
const R_LIB = "usr/local/lib/R/site-library";
const ROCKS = "usr/local/lib/luarocks/rocks-5.4";
const PERL = "usr/local/lib/perl5/site_perl/5.40.0";
const PHP_EXTENSIONS = "lib/php/extensions/no-debug-non-zts-20250925";
const META = `${PERL}/x86_64-linux/.meta/Try-Tiny-0.31`;

const rPackage = (name, fields = "") =>
  `Package: ${name}\nVersion: 1.2-3\n${fields}Built: R 4.6.2; ; 2026-12-01 10:00:00 UTC; unix\n`;
const pear = (name, license) =>
  `a:${license ? 4 : 3}:{s:4:"name";s:${name.length}:"${name}";s:7:"channel";s:12:"pear.php.net";s:7:"version";a:1:{s:7:"release";s:5:"1.0.0";}${
    license ? `s:7:"license";s:${license.length}:"${license}";` : ""
  }}`;

const FILES = {
  // The crates in the SBOM of a Python package that conda installed
  [`${CONDA}/conda-meta/rusty-1.0.0-py314_0.json`]: JSON.stringify({
    name: "rusty",
    version: "1.0.0",
    build: "py314_0",
    channel: "https://conda.anaconda.org/conda-forge/linux-64",
  }),
  [`${CONDA}/${RUSTY}/METADATA`]:
    "Metadata-Version: 2.4\nName: rusty\nVersion: 1.0.0\n",
  [`${CONDA}/${RUSTY}/INSTALLER`]: "conda\n",
  [`${CONDA}/${RUSTY}/sboms/rusty.cyclonedx.json`]: JSON.stringify({
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    components: ["itoa", "serde"].map((name) => ({
      type: "library",
      "bom-ref": `registry+https://github.com/rust-lang/crates.io-index#${name}@1.0.0`,
      name,
      version: "1.0.0",
      purl: `pkg:cargo/${name}@1.0.0`,
      // A word that changes the type of a component at the top level
      description: "A framework",
    })),
  }),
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
  // An extension without a registry entry has no optional fields.
  [`usr/local/${PHP_EXTENSIONS}/apcu.so`]: "apcu",
  [`usr/${PHP_EXTENSIONS}/igbinary.so`]: "igbinary",
  "usr/local/bin/democtl": Buffer.concat([
    Buffer.from("#!/usr/bin/env escript\n%%! -escript main demo\n"),
    zipOf({
      "demo/ebin/demo.app":
        '{application, demo, [{description, "Demo"}, {vsn, "4.4.2"}, {applications, [kernel, plain]}]}.\n',
      "plain/ebin/plain.app": '{application, plain, [{vsn, "1.0.0"}]}.\n',
    }),
  ]),
  "usr/share/python-wheels/setuptools-84.2.1-py3-none-any.whl": zipOf({
    "setuptools-84.2.1.dist-info/METADATA": [
      "Metadata-Version: 2.4",
      "Name: setuptools",
      "Version: 84.2.1",
      "Summary: Build packages",
      "Author: PyPA",
      "License-Expression: MIT",
      "Keywords: build,packaging",
      "Home-page: https://example.com",
      "Project-URL: Source, https://example.com/source",
      "Requires-Python: >=3.10",
      "",
    ].join("\n"),
    "setuptools/_vendor/zipp-3.23.0.dist-info/METADATA":
      "Metadata-Version: 2.1\nName: zipp\nVersion: 3.23.0\nLicense: MIT\n",
    "setuptools/_vendor/tomli-2.4.0.dist-info/METADATA":
      "Metadata-Version: 2.1\nName: tomli\nVersion: 2.4.0\n",
    "setuptools/_vendor/vendored.txt": "packaging==26.3\n",
    "setuptools/_vendor/packaging/__init__.py": "",
  }),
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
      [`pkg:generic/apcu.so#usr/local/${PHP_EXTENSIONS}/apcu.so`, false],
      [`pkg:generic/igbinary.so#usr/${PHP_EXTENSIONS}/igbinary.so`, false],
      ["pkg:otp/demo@4.4.2", false],
      ["pkg:otp/plain@1.0.0", false],
      ["pkg:pypi/setuptools@84.2.1", true],
      ["pkg:pypi/zipp@3.23.0", true],
      ["pkg:pypi/tomli@2.4.0", false],
      ["pkg:pypi/packaging@26.3", false],
    ]) {
      assert.strictEqual(licensed[purl], hasLicense, `${purl} ${output}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
