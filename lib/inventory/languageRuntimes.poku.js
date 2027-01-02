import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { listRootfsFiles } from "../core/rootfsFiles.js";
import { collectLanguageRuntimes } from "./languageRuntimes.js";

const collect = (files, { links = {}, owned = [], components = [] } = {}) => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "cdxgen-runtimes-")));
  try {
    for (const [name, content] of Object.entries(files)) {
      mkdirSync(dirname(join(root, name)), { recursive: true });
      writeFileSync(join(root, name), content);
    }
    for (const [name, target] of Object.entries(links)) {
      mkdirSync(dirname(join(root, name)), { recursive: true });
      symlinkSync(target, join(root, name));
    }
    return collectLanguageRuntimes(
      components,
      root,
      listRootfsFiles(root),
      new Set(owned),
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
};
const summary = (...args) =>
  collect(...args).components.map(({ purl, cpe }) => [
    purl,
    cpe?.split(":").slice(3, 7).join(":"),
  ]);
const python = (version) => `#define PY_VERSION      \t"${version}"\n`;

describe("language runtimes that no package owns", () => {
  const CASES = {
    "CPython from its header": [
      {
        "usr/local/bin/python3.13": "",
        "usr/local/include/python3.13/patchlevel.h": python("3.13.18"),
      },
      "python@3.13.18",
      "python:python:3.13.18:*",
    ],
    "a pre-release of CPython without the GIL": [
      {
        "opt/py/bin/python3.15t": "",
        "opt/py/include/python3.15t/patchlevel.h": python("3.15.0rc1"),
      },
      "python@3.15.0rc1",
      "python:python:3.15.0:rc1",
    ],
    "CPython without headers": [
      { "usr/local/bin/python3.13": "ELF\x003.13.\x003.13.18\x003.13.18\x00" },
      "python@3.13.18",
      "python:python:3.13.18:*",
    ],
    "PyPy, whose executables are also named python": [
      {
        "opt/pypy/bin/pypy3.11": "",
        "opt/pypy/include/pypy3.11/patchlevel.h": `${python("3.11.15")}#define PYPY_VERSION "8.0.1"\n`,
      },
      "pypy@8.0.1",
      undefined,
    ],
    Deno: [
      {
        "usr/bin/deno":
          "OTel-OTLP-Exporter-Deno/0.84.0Deno/2.9.10+1a2b3c4x86_64Deno/\n",
      },
      "deno@2.9.10",
      "deno:deno:2.9.10:*",
    ],
    Bun: [
      { "usr/local/bin/bun": "\x00Bun v1.5.0 (1a2b3c4d)\x00Bun v" },
      "bun@1.5.0",
      undefined,
    ],
    Lua: [
      { "usr/local/bin/lua5.4": "\x00Lua 5.4\x00Lua 5.4.9  Copyright (C)" },
      "lua@5.4.9",
      "lua:lua:5.4.9:*",
    ],
    LuaJIT: [
      { "usr/local/bin/luajit": "\x00LuaJIT 2.1.1753364724\x00" },
      "luajit@2.1.1753364724",
      "luajit:luajit:2.1.1753364724:*",
    ],
    R: [
      {
        "usr/local/bin/R": "#!/bin/sh\n",
        "usr/local/lib/R/library/base/DESCRIPTION":
          "Package: base\nVersion: 4.6.2\nPriority: base\n",
      },
      "r@4.6.2",
      "r-project:r:4.6.2:*",
    ],
    Julia: [
      {
        "usr/local/julia/bin/julia": "",
        "usr/local/julia/include/julia/julia_version.h":
          '#define JULIA_VERSION_STRING "1.13.0-rc3"\n',
      },
      "julia@1.13.0-rc3",
      "julialang:julia:1.13.0:rc3",
    ],
    Dart: [
      { "usr/lib/dart/bin/dart": "", "usr/lib/dart/version": "3.10.4\n" },
      "dart@3.10.4",
      "dart:dart_software_development_kit:3.10.4:*",
    ],
    Perl: [
      {
        "usr/local/bin/perl": "",
        "usr/local/lib/perl5/5.44.0/x86_64-linux/Config.pm":
          "tie %Config, 'Config', {\n    version => '5.44.0',\n};\n",
      },
      "perl@5.44.0",
      "perl:perl:5.44.0:*",
    ],
  };
  for (const [name, [files, runtime, cpe]] of Object.entries(CASES)) {
    it(`reads the version of ${name}`, () => {
      assert.deepStrictEqual(summary(files), [[`pkg:generic/${runtime}`, cpe]]);
    });
  }

  const INSTALLED = CASES["CPython from its header"][0];

  it("has one runtime for all files of an installation", () => {
    const components = [
      "/usr/local/bin/python3.13",
      "/usr/local/lib/libpython3.13.so.1.0",
    ].map((location) => ({
      "bom-ref": `file:${location}`,
      properties: [{ name: "internal:SrcFile", value: location }],
    }));
    const found = collect(
      { ...INSTALLED, "usr/local/lib/libpython3.13.so.1.0": "" },
      { components, links: { "usr/local/bin/python3": "python3.13" } },
    );
    const ref = "pkg:generic/python@3.13.18";
    assert.deepStrictEqual(
      found.components.map(({ evidence }) => evidence.occurrences),
      [
        [
          { location: "/usr/local/bin/python3.13" },
          { location: "/usr/local/lib/libpython3.13.so.1.0" },
          { location: "/usr/local/bin/python3" },
        ],
      ],
    );
    assert.deepStrictEqual(found.dependencies, [
      { ref, dependsOn: [] },
      ...components.map((file) => ({ ref: file["bom-ref"], dependsOn: [ref] })),
    ]);
    assert.deepStrictEqual(components[0].properties.slice(1), [
      { name: "cdx:python:buildVersion", value: "3.13.18" },
      { name: "cdx:python:buildVersionSource", value: "patchlevel.h" },
    ]);
  });

  it("leaves out environments and runtimes that a package owns", () => {
    const copy = {
      "venv/pyvenv.cfg": "home = /usr/local/bin\n",
      "venv/bin/python3.13": "ELF\x003.13.18\x00",
    };
    assert.deepStrictEqual(summary(copy), []);
    assert.deepStrictEqual(
      summary({ ...INSTALLED, "usr/local/conda-meta/history": "" }),
      [],
    );
    assert.deepStrictEqual(
      summary(INSTALLED, {
        owned: ["/usr/local/bin/python3.13"],
        links: { "opt/bin/python3": "/usr/local/bin/python3.13" },
      }),
      [],
    );
    assert.deepStrictEqual(
      summary({
        "nix/store/abc-deno/bin/deno": "Deno/2.9.10+1a2b3c4",
        "srv/node_modules/bun/bin/bun": "Bun v1.5.0 (1a2b3c4d)",
      }),
      [],
    );
  });

  it("does not guess a version", () => {
    for (const files of [
      { "usr/local/bin/python3": "ELF\x003.13.18\x00" },
      { "usr/local/bin/python3.13": "\x003.13.18\x003.13.17\x00" },
      { "usr/local/bin/python3.13": "#!/bin/sh\n" },
      {
        ...INSTALLED,
        "usr/local/include/python3.13/patchlevel.h": '#define PY_VERSION "x"',
      },
      {
        "opt/bin/python": "",
        "opt/include/python3.12/patchlevel.h": python("3.12.1"),
        "opt/include/python3.13/patchlevel.h": python("3.13.1"),
      },
      { "usr/bin/deno": "deno Deno/2.9.10" },
      { "usr/bin/bun": "Bun v1.5" },
      { "usr/bin/lua": "Lua 5.4" },
      { "usr/bin/R": "R version 4.6.2" },
      { "usr/bin/julia": "julia 1.11.6" },
      { "usr/bin/dart": "", "usr/version": "3.10" },
      { "usr/bin/perl": "" },
    ]) {
      assert.deepStrictEqual(summary(files), [], JSON.stringify(files));
    }
  });
});
