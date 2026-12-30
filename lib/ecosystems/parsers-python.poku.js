import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getNotes } from "../core/notes.js";
import { markerExcludesCPython } from "./parsers-python.js";
import {
  derivePythonLockMetadataFileName,
  parseMojoProject,
  parsePiplockData,
  parsePixiLockFile,
  parsePixiTomlFile,
  parsePyLockData,
  parsePyProjectManifestDependencies,
  parsePyProjectTomlFile,
  parsePyRequiresDist,
  parseReqEnvMarkers,
  parseReqFile,
  parseSetupCfgManifestDependencies,
  parseSetupPyFile,
} from "./utils.js";

it("Parse requires dist string", () => {
  assert.deepStrictEqual(
    parsePyRequiresDist("lazy-object-proxy (&gt;=1.4.0)"),
    {
      name: "lazy-object-proxy",
      version: "1.4.0",
    },
  );
  assert.deepStrictEqual(parsePyRequiresDist("wrapt (&lt;1.13,&gt;=1.11)"), {
    name: "wrapt",
    version: "1.13",
  });
  assert.deepStrictEqual(
    parsePyRequiresDist(
      'typed-ast (&lt;1.5,&gt;=1.4.0) ; implementation_name == "cpython" and python_version &lt; "3.8"',
    ),
    { name: "typed-ast", version: "1.5" },
  );
  assert.deepStrictEqual(parsePyRequiresDist("asgiref (&lt;4,&gt;=3.2.10)"), {
    name: "asgiref",
    version: "4",
  });
  assert.deepStrictEqual(parsePyRequiresDist("pytz"), {
    name: "pytz",
    version: "",
  });
  assert.deepStrictEqual(parsePyRequiresDist("sqlparse (&gt;=0.2.2)"), {
    name: "sqlparse",
    version: "0.2.2",
  });
  assert.deepStrictEqual(
    parsePyRequiresDist("argon2-cffi (&gt;=16.1.0) ; extra == 'argon2'"),
    { name: "argon2-cffi", version: "16.1.0" },
  );
  assert.deepStrictEqual(parsePyRequiresDist("bcrypt ; extra == 'bcrypt'"), {
    name: "bcrypt",
    version: "",
  });
});

it("parseSetupPyFile", async () => {
  let deps = await parseSetupPyFile(`install_requires=[
    'colorama>=0.4.3',
    'libsast>=1.0.3',
],`);
  assert.deepStrictEqual(deps.length, 2);
  assert.deepStrictEqual(deps[0].name, "colorama");

  deps = await parseSetupPyFile(
    `install_requires=['colorama>=0.4.3','libsast>=1.0.3',],`,
  );
  assert.deepStrictEqual(deps.length, 2);
  assert.deepStrictEqual(deps[0].name, "colorama");

  deps = await parseSetupPyFile(
    `install_requires=['colorama>=0.4.3','libsast>=1.0.3']`,
  );
  assert.deepStrictEqual(deps.length, 2);
  assert.deepStrictEqual(deps[0].name, "colorama");

  deps = await parseSetupPyFile(
    `install_requires=['colorama>=0.4.3', 'libsast>=1.0.3']`,
  );
  assert.deepStrictEqual(deps.length, 2);
  assert.deepStrictEqual(deps[0].name, "colorama");

  deps = await parseSetupPyFile(`install_requires=[
'colorama>=0.4.3',
'libsast>=1.0.3',
]`);
  assert.deepStrictEqual(deps.length, 2);
  assert.deepStrictEqual(deps[0].name, "colorama");

  deps = await parseSetupPyFile(
    readFileSync("./test/data/setup-impacket.py", "utf-8"),
  );
  assert.deepStrictEqual(deps.length, 7);
  assert.ok(deps);

  // One entry per line must cost time linear in the number of lines
  const manyLines = Array.from({ length: 150000 }, (_, i) => `'pkg${i}>=1.0',`);
  deps = await parseSetupPyFile(
    `setup(\n  name='x',\n  install_requires=[\n${manyLines.join("\n")}\n  ],\n)`,
  );
  assert.deepStrictEqual(deps.length, 150000);
  assert.deepStrictEqual(deps[0].name, "pkg0");
  assert.deepStrictEqual(deps[149999].name, "pkg149999");
});

describe("parseSetupPyFile multi-clause specifiers", () => {
  const prop = (dep, name) =>
    dep.properties?.find((p) => p.name === name)?.value;

  it("keeps every clause of the issue reproducer", async () => {
    const deps = await parseSetupPyFile(`from setuptools import setup

setup(
    name="demo",
    version="0.1.0",
    install_requires=[
        "urllib3>=1.26.0,<2.0.0",
        "werkzeug!=3.0.0,==3.0.3",
    ],
)
`);
    assert.deepStrictEqual(deps.length, 2);
    assert.deepStrictEqual(deps[0].name, "urllib3");
    assert.deepStrictEqual(deps[0].version, null);
    assert.deepStrictEqual(
      prop(deps[0], "cdx:pypi:versionSpecifiers"),
      ">=1.26.0,<2.0.0",
    );
    assert.deepStrictEqual(deps[1].name, "werkzeug");
    assert.deepStrictEqual(deps[1].version, "3.0.3");
    assert.deepStrictEqual(
      prop(deps[1], "cdx:pypi:versionSpecifiers"),
      "!=3.0.0,==3.0.3",
    );
  });

  it("agrees with requirements.txt lines", async () => {
    const fromSetup = await parseSetupPyFile(
      `install_requires=['urllib3>=1.26.0,<2.0.0', 'werkzeug!=3.0.0,==3.0.3']`,
    );
    assert.deepStrictEqual(fromSetup.length, 2);
    assert.deepStrictEqual(fromSetup[1].version, "3.0.3");
  });

  it("handles extras, markers and a single line list", async () => {
    const deps = await parseSetupPyFile(
      `install_requires=["requests[security,socks]>=2.0,<3", "tomli>=1.1; python_version < '3.11'", 'six']`,
    );
    assert.deepStrictEqual(
      deps.map((d) => d.name),
      ["requests", "tomli", "six"],
    );
    assert.deepStrictEqual(prop(deps[0], "cdx:pypi:extras"), "security,socks");
    assert.deepStrictEqual(
      prop(deps[0], "cdx:pypi:versionSpecifiers"),
      ">=2.0,<3",
    );
    assert.deepStrictEqual(
      prop(deps[1], "cdx:pip:markers"),
      "python_version < '3.11'",
    );
    assert.deepStrictEqual(deps[2].version, null);
  });

  it("reads spaced assignments, comments and lines without a trailing comma", async () => {
    const deps = await parseSetupPyFile(`setup(
    install_requires = [
        # runtime
        'a>=1,<2',  # why, because
        'b==2.0'
    ],
    extras_require={"dev": ["pytest>=7,<9"]},
)`);
    assert.deepStrictEqual(
      deps.map((d) => d.name),
      ["a", "b"],
    );
    assert.deepStrictEqual(deps[1].version, "2.0");
  });

  it("keeps single clause behaviour", async () => {
    const deps = await parseSetupPyFile(
      `install_requires=['ldap3==2.5.1', 'flask>=1.0', 'six']`,
    );
    assert.deepStrictEqual(deps[0].version, "2.5.1");
    assert.deepStrictEqual(deps[1].version, null);
    assert.deepStrictEqual(
      prop(deps[1], "cdx:pypi:versionSpecifiers"),
      ">=1.0",
    );
    assert.deepStrictEqual(deps[2].name, "six");
  });

  it("never joins literals that a conditional or operator separates", async () => {
    const names = async (list) =>
      (await parseSetupPyFile(`setup(install_requires=[${list}])`)).map(
        (d) => `${d.name}@${d.version}`,
      );
    assert.deepStrictEqual(
      await names(
        `"enum34" if sys.version_info < (3,4) else "six==1.0", "b==2"`,
      ),
      ["b@2"],
    );
    assert.deepStrictEqual(await names(`"a>=1" if PY3 else "a>=0.5", "b==2"`), [
      "b@2",
    ]);
    assert.deepStrictEqual(await names(`"a" + ">=1", "b==2"`), ["b@2"]);
    assert.deepStrictEqual(await names(`"a==%s" % ver, "b==2"`), ["b@2"]);
    assert.deepStrictEqual(await names(`"a=={}".format(ver), "b==2"`), ["b@2"]);
    assert.deepStrictEqual(await names(`f"a=={ver}", "b==2"`), ["b@2"]);
    assert.deepStrictEqual(await names(`dep("a==1"), "b==2"`), ["b@2"]);
  });

  it("joins implicitly concatenated literals across whitespace and comments", async () => {
    const deps = await parseSetupPyFile(`setup(install_requires=[
      "a>=1"  # lower bound
      ",<2",
      "b==2",
    ])`);
    assert.deepStrictEqual(
      deps.map((d) => d.name),
      ["a", "b"],
    );
    assert.deepStrictEqual(
      deps[0].properties.find((p) => p.name === "cdx:pypi:versionSpecifiers")
        .value,
      ">=1,<2",
    );
  });

  it("reads a === clause with white space after the operator, wildcard included", async () => {
    const deps = await parseSetupPyFile(`setup(install_requires=[
      "sp1 === 1.0",
      "sp3=== 1.0",
      "sp4 === 1.0; python_version<'3.12'",
      "sp8 === 1.0, !=0.5",
      "o1===1.*",
    ])`);
    const row = (dep) => [
      dep.name,
      dep.version,
      dep.properties?.find((p) => p.name === "cdx:pypi:versionSpecifiers")
        ?.value,
    ];
    assert.deepStrictEqual(deps.map(row), [
      ["sp1", "1.0", "===1.0"],
      ["sp3", "1.0", "===1.0"],
      ["sp4", "1.0", "===1.0"],
      ["sp8", "1.0", "===1.0,!=0.5"],
      ["o1", null, "===1.*"],
    ]);
  });

  it("reads parenthesised requirements and tuples of requirements", async () => {
    const deps = await parseSetupPyFile(`setup(install_requires=[
      ("a>=1" ",<2"),
      ("c==3"),
      ("d==4", "e==5"),
      "b==2",
    ])`);
    assert.deepStrictEqual(
      deps.map((d) => d.name),
      ["a", "c", "d", "e", "b"],
    );
    assert.deepStrictEqual(
      deps[0].properties.find((p) => p.name === "cdx:pypi:versionSpecifiers")
        .value,
      ">=1,<2",
    );
  });

  it("matches only the install_requires keyword that is code", async () => {
    const names = async (source) =>
      (await parseSetupPyFile(source)).map((d) => d.name);
    assert.deepStrictEqual(
      await names(`# install_requires = ["x"]
setup(install_requires=["a==1"])`),
      ["a"],
    );
    assert.deepStrictEqual(
      await names(`tests_install_requires = ["zz==1"]
setup(install_requires=["a==1"])`),
      ["a"],
    );
    assert.deepStrictEqual(
      await names(
        `setup(description="uses install_requires=[ ", install_requires=["a==1"])`,
      ),
      ["a"],
    );
    assert.deepStrictEqual(
      await names(`"""docs: install_requires = ["x"]"""
cfg.install_requires = ["y==1"]
setup(install_requires=["a==1"])`),
      ["a"],
    );
  });

  it("reads past a backslash line continuation", async () => {
    const names = async (source) =>
      (await parseSetupPyFile(source)).map((d) => d.name);
    for (const newline of ["\n", "\r\n", "\r"]) {
      assert.deepStrictEqual(
        await names(`setup(install_requires=["a==1", \\${newline} "b==2"])`),
        ["a", "b"],
      );
      const deps = await parseSetupPyFile(
        `setup(install_requires=["a>=1" \\${newline} ",<2", "b==2"])`,
      );
      assert.deepStrictEqual(
        deps.map((d) => d.name),
        ["a", "b"],
      );
      assert.deepStrictEqual(
        deps[0].properties.find((p) => p.name === "cdx:pypi:versionSpecifiers")
          .value,
        ">=1,<2",
      );
    }
  });

  it("reads a continuation between the keyword, the equals sign and the list", async () => {
    for (const newline of ["\n", "\r\n", "\r"]) {
      for (const source of [
        `install_requires = \\${newline}    ["a==1"]`,
        `install_requires=\\${newline}["a==1"]`,
        `install_requires \\${newline} = ["a==1"]`,
      ]) {
        const deps = await parseSetupPyFile(`setup(${source})`);
        assert.deepStrictEqual(
          deps.map((d) => d.name),
          ["a"],
          JSON.stringify(source),
        );
      }
    }
  });

  it("treats a backslash line break inside a string as a continuation", async () => {
    for (const newline of ["\n", "\r\n", "\r"]) {
      const deps = await parseSetupPyFile(
        `setup(install_requires=["req\\${newline}uests==2.0", "b>=1,\\${newline}<2"])`,
      );
      assert.deepStrictEqual(
        deps.map((d) => `${d.name}@${d.version}`),
        ["requests@2.0", "b@null"],
      );
      assert.deepStrictEqual(
        deps[1].properties.find((p) => p.name === "cdx:pypi:versionSpecifiers")
          .value,
        ">=1,<2",
      );
    }
  });

  it("ends a comment at a lone carriage return", async () => {
    const deps = await parseSetupPyFile(
      'setup(install_requires=["a==1", # comment\r"b==2"])',
    );
    assert.deepStrictEqual(
      deps.map((d) => d.name),
      ["a", "b"],
    );
  });

  it("uses Unicode identifier rules and Python whitespace", async () => {
    const names = async (source) =>
      (await parseSetupPyFile(source)).map((d) => d.name);
    assert.deepStrictEqual(
      await names(`\u00e9install_requires = ["x==9"]
setup(install_requires=["a==1"])`),
      ["a"],
    );
    assert.deepStrictEqual(
      await names(`install_requires\u00e9 = ["x==9"]
setup(install_requires=["a==1"])`),
      ["a"],
    );
    assert.deepStrictEqual(
      await names('setup(install_requires=[\f"a==1",\v"b==2"])'),
      ["a", "b"],
    );
  });

  it("matches an annotated install_requires assignment", async () => {
    const names = async (source) =>
      (await parseSetupPyFile(source)).map((d) => d.name);
    assert.deepStrictEqual(
      await names(`install_requires: list[str] = ["a==1", "b==2"]
setup(install_requires=install_requires)`),
      ["a", "b"],
    );
    assert.deepStrictEqual(
      await names(`install_requires : "list[str]" = ("c==3",)`),
      ["c"],
    );
    assert.deepStrictEqual(
      await names(`d = {install_requires: x}
setup(install_requires=["a==1"])`),
      ["a"],
    );
  });

  it("stays linear when lists never close or hold no literal", async () => {
    // Without the resume point, every line re-read the rest of the text.
    const started = Date.now();
    for (const line of [
      "install_requires=[x\n",
      "install_requires=(a,\n",
      'install_requires=["a\n',
      "install_requires: list[\n",
    ]) {
      assert.deepStrictEqual(await parseSetupPyFile(line.repeat(20000)), []);
    }
    assert.ok(Date.now() - started < 20000, "parsing took far too long");
    const deps = await parseSetupPyFile(
      `${"install_requires=[x]\n".repeat(20000)}setup(install_requires=["a==1"])`,
    );
    assert.deepStrictEqual(
      deps.map((d) => d.name),
      ["a"],
    );
  });

  it("returns an empty list for a non-literal list", async () => {
    for (const source of [
      "setup(install_requires=[r for r in read() if r])",
      "setup(install_requires=read_requirements())",
    ]) {
      assert.deepStrictEqual(await parseSetupPyFile(source), []);
    }
  });

  it("uses the list given to setup() over an earlier assignment of the same name", async () => {
    const names = async (source) =>
      (await parseSetupPyFile(source)).map((d) => d.name);
    assert.deepStrictEqual(
      await names(
        "install_requires = ['top==1']\nsetup(install_requires=['inner==2'])",
      ),
      ["inner"],
    );
    // a keyword of another call does not count as the setup() argument
    assert.deepStrictEqual(
      await names(
        "other(install_requires=['x==1'])\nsetup(name='n', install_requires=['inner==2'], extras_require={'t': ['e']})",
      ),
      ["inner"],
    );
  });

  it("reads the list of the variable that setup() names", async () => {
    const names = async (source) =>
      (await parseSetupPyFile(source)).map((d) => d.name);
    assert.deepStrictEqual(
      await names("REQ = ['a', 'b>=1']\nsetup(name='n', install_requires=REQ)"),
      ["a", "b"],
    );
    // the last assignment before the call wins
    assert.deepStrictEqual(
      await names(
        "REQ = ['old']\nREQ = ('new',)\nsetup(install_requires=REQ,)",
      ),
      ["new"],
    );
    // a list that is built from others is not read as a whole
    assert.deepStrictEqual(
      await names("REQ = ['a']\nsetup(install_requires=REQ + ['b'])"),
      [],
    );
    assert.deepStrictEqual(await names("setup(install_requires=missing)"), []);
  });

  it("keeps every clause whatever the order of the exact clause", async () => {
    const read = async (requirement) => {
      const [dep] = await parseSetupPyFile(
        `setup(install_requires=['${requirement}'])`,
      );
      return [
        dep.version,
        dep.properties?.find((p) => p.name === "cdx:pypi:versionSpecifiers")
          ?.value,
      ];
    };
    assert.deepStrictEqual(await read("e==1.0,!=1.0.1"), [
      "1.0",
      "==1.0,!=1.0.1",
    ]);
    assert.deepStrictEqual(await read("w!=3.0.0,==3.0.3"), [
      "3.0.3",
      "!=3.0.0,==3.0.3",
    ]);
    assert.deepStrictEqual(await read("x>=1,==2,<3"), ["2", ">=1,==2,<3"]);
    // a lone pin is the version and nothing else
    assert.deepStrictEqual(await read("a==1.0"), ["1.0", undefined]);
    assert.deepStrictEqual(await read("a (==1.0)"), ["1.0", undefined]);
    // the parentheses of a set stay whether or not a pin is found
    assert.deepStrictEqual(await read("p (>=1,==1.5)"), ["1.5", "(>=1,==1.5)"]);
    assert.deepStrictEqual(await read("q (>=1,<3)"), [null, "(>=1,<3)"]);
    // the pin loses the white space after its operator, as on the atom path
    assert.deepStrictEqual(await read("sp == 1.0 , != 0.9"), [
      "1.0",
      "==1.0,!= 0.9",
    ]);
    assert.deepStrictEqual(await read("w>=1, ==2"), ["2", ">=1,==2"]);
    assert.deepStrictEqual(await read("n==1.0.*,!=1.0.3"), [
      null,
      "==1.0.*,!=1.0.3",
    ]);
  });

  it("leaves out requirements whose name is not ASCII", async () => {
    const warnings = [];
    const original = console.warn;
    console.warn = (message) => warnings.push(String(message));
    let deps;
    try {
      deps = await parseSetupPyFile(
        "setup(install_requires=['café>=1', 'naïve-pkg==2', '日本==3', 'ok>=1'])",
      );
    } finally {
      console.warn = original;
    }
    assert.deepStrictEqual(
      deps.map((d) => d.name),
      ["ok"],
    );
    const own = warnings.filter((w) => w.includes("name is ASCII"));
    assert.deepStrictEqual(own.length, 3);
    assert.ok(own[0].includes("café"));
  });

  it("returns nothing when install_requires is not a literal list", async () => {
    assert.deepStrictEqual(
      await parseSetupPyFile("setup(install_requires=read_requirements())"),
      [],
    );
  });
});

describe("parseReqEnvMarkers", () => {
  it("should handle empty or null input", () => {
    assert.deepStrictEqual(parseReqEnvMarkers(null), []);
    assert.deepStrictEqual(parseReqEnvMarkers(undefined), []);
    assert.deepStrictEqual(parseReqEnvMarkers(""), []);
  });

  it("should parse simple marker with string comparison", () => {
    const result = parseReqEnvMarkers('platform_system == "Linux"');
    assert.deepStrictEqual(result, [
      {
        variable: "platform_system",
        operator: "==",
        value: "Linux",
      },
    ]);
  });

  it("should parse simple marker with numeric comparison", () => {
    const result = parseReqEnvMarkers('python_version >= "3.6"');
    assert.deepStrictEqual(result, [
      {
        variable: "python_version",
        operator: ">=",
        value: "3.6",
      },
    ]);
  });

  it("should parse marker without quotes", () => {
    const result = parseReqEnvMarkers("platform_system == Linux");
    assert.deepStrictEqual(result, [
      {
        variable: "platform_system",
        operator: "==",
        value: "Linux",
      },
    ]);
  });

  it('should parse "and" combination', () => {
    const result = parseReqEnvMarkers(
      'python_version >= "3.6" and platform_system == "Linux"',
    );
    assert.deepStrictEqual(result, [
      {
        variable: "python_version",
        operator: ">=",
        value: "3.6",
      },
      {
        operator: "and",
      },
      {
        variable: "platform_system",
        operator: "==",
        value: "Linux",
      },
    ]);
  });

  it('should parse "or" combination', () => {
    const result = parseReqEnvMarkers(
      'python_version < "3.6" or platform_system == "Windows"',
    );
    assert.deepStrictEqual(result, [
      {
        variable: "python_version",
        operator: "<",
        value: "3.6",
      },
      {
        operator: "or",
      },
      {
        variable: "platform_system",
        operator: "==",
        value: "Windows",
      },
    ]);
  });

  it('should parse complex combinations with both "and" and "or"', () => {
    const result = parseReqEnvMarkers(
      'python_version >= "3.6" and platform_system == "Linux" or platform_machine == "x86_64"',
    );
    assert.deepStrictEqual(result, [
      {
        variable: "python_version",
        operator: ">=",
        value: "3.6",
      },
      {
        operator: "and",
      },
      {
        variable: "platform_system",
        operator: "==",
        value: "Linux",
      },
      {
        operator: "or",
      },
      {
        variable: "platform_machine",
        operator: "==",
        value: "x86_64",
      },
    ]);
  });

  it("should handle negation operators", () => {
    const result = parseReqEnvMarkers('platform_system != "Windows"');
    assert.deepStrictEqual(result, [
      {
        variable: "platform_system",
        operator: "!=",
        value: "Windows",
      },
    ]);
  });

  it("should handle less than and greater than operators", () => {
    const result = parseReqEnvMarkers(
      'python_version < "3.10" and implementation_version > "2.0"',
    );
    assert.deepStrictEqual(result, [
      {
        variable: "python_version",
        operator: "<",
        value: "3.10",
      },
      {
        operator: "and",
      },
      {
        variable: "implementation_version",
        operator: ">",
        value: "2.0",
      },
    ]);
  });

  it("should handle complex real-world example", () => {
    const result = parseReqEnvMarkers(
      'platform_system!="Darwin" or platform_machine!="arm64"',
    );
    assert.deepStrictEqual(result, [
      {
        variable: "platform_system",
        operator: "!=",
        value: "Darwin",
      },
      {
        operator: "or",
      },
      {
        variable: "platform_machine",
        operator: "!=",
        value: "arm64",
      },
    ]);
  });

  it("should handle multiple spaces and normalize them", () => {
    const result = parseReqEnvMarkers(
      'python_version   >=   "3.6"    and    platform_system   ==   "Linux"',
    );
    assert.deepStrictEqual(result, [
      {
        variable: "python_version",
        operator: ">=",
        value: "3.6",
      },
      {
        operator: "and",
      },
      {
        variable: "platform_system",
        operator: "==",
        value: "Linux",
      },
    ]);
  });

  it("should handle markers with no spaces around operators", () => {
    const result = parseReqEnvMarkers(
      'python_version>="3.6" and platform_system=="Linux"',
    );
    assert.deepStrictEqual(result, [
      {
        variable: "python_version",
        operator: ">=",
        value: "3.6",
      },
      {
        operator: "and",
      },
      {
        variable: "platform_system",
        operator: "==",
        value: "Linux",
      },
    ]);
  });

  it("should handle complex marker with implementation_name", () => {
    const result = parseReqEnvMarkers('implementation_name == "pypy"');
    assert.deepStrictEqual(result, [
      {
        variable: "implementation_name",
        operator: "==",
        value: "pypy",
      },
    ]);
  });

  it("should handle sys_platform marker", () => {
    const result = parseReqEnvMarkers('sys_platform == "darwin"');
    assert.deepStrictEqual(result, [
      {
        variable: "sys_platform",
        operator: "==",
        value: "darwin",
      },
    ]);
  });

  it("should handle unrecognized patterns as raw tokens", () => {
    const result = parseReqEnvMarkers(
      'unknown_function() or platform_system == "Linux"',
    );
    assert.deepStrictEqual(result, [
      {
        raw: "unknown_function()",
      },
      {
        operator: "or",
      },
      {
        variable: "platform_system",
        operator: "==",
        value: "Linux",
      },
    ]);
  });

  it("should handle single complex condition", () => {
    const result = parseReqEnvMarkers('python_full_version >= "3.6.0"');
    assert.deepStrictEqual(result, [
      {
        variable: "python_full_version",
        operator: ">=",
        value: "3.6.0",
      },
    ]);
  });

  it("should preserve case sensitivity in values", () => {
    const result = parseReqEnvMarkers(
      'platform_system == "Windows" or platform_system == "windows"',
    );
    assert.deepStrictEqual(result, [
      {
        variable: "platform_system",
        operator: "==",
        value: "Windows",
      },
      {
        operator: "or",
      },
      {
        variable: "platform_system",
        operator: "==",
        value: "windows",
      },
    ]);
  });

  it("should handle markers with numbers and dots", () => {
    const result = parseReqEnvMarkers('python_version == "3.9.5"');
    assert.deepStrictEqual(result, [
      {
        variable: "python_version",
        operator: "==",
        value: "3.9.5",
      },
    ]);
  });

  it("should handle extra whitespace trimming", () => {
    const result = parseReqEnvMarkers('  python_version >= "3.6"  ');
    assert.deepStrictEqual(result, [
      {
        variable: "python_version",
        operator: ">=",
        value: "3.6",
      },
    ]);
  });
});

it("gives every component of a requirements file evidence of its own", async () => {
  const deps = await parseReqFile(
    "./test/data/requirements.comments.txt",
    false,
  );
  const distinct = (values) => new Set(values).size;
  assert.strictEqual(distinct(deps.map((dep) => dep.evidence)), deps.length);
  assert.strictEqual(
    distinct(deps.map((dep) => dep.evidence.identity.methods)),
    deps.length,
  );
});

it("parse requirements.txt", async () => {
  let deps = await parseReqFile("./test/data/requirements.comments.txt", false);
  assert.deepStrictEqual(deps.length, 31);
  deps = await parseReqFile("./test/data/requirements.freeze.txt", false);
  assert.deepStrictEqual(deps.length, 113);
  assert.deepStrictEqual(deps[0], {
    name: "elasticsearch",
    version: "8.6.2",
    scope: "required",
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/requirements.freeze.txt",
      },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 0.5,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.5,
            value: "./test/data/requirements.freeze.txt",
          },
        ],
      },
    },
  });
  deps = await parseReqFile("./test/data/chen-science-requirements.txt", false);
  assert.deepStrictEqual(deps.length, 88);
  assert.deepStrictEqual(deps[0], {
    name: "aiofiles",
    version: "23.2.1",
    scope: undefined,
    evidence: {
      identity: {
        field: "purl",
        confidence: 0.5,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.5,
            value: "./test/data/chen-science-requirements.txt",
          },
        ],
      },
    },
    hashes: [
      {
        alg: "SHA-256",
        content:
          "19297512c647d4b27a2cf7c34caa7e405c0d60b5560618a29a9fe027b18b0107",
      },
      {
        alg: "SHA-256",
        content:
          "84ec2218d8419404abcb9f0c02df3f34c6e0a68ed41072acfb1cef5cbc29051a",
      },
    ],
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/chen-science-requirements.txt",
      },
      {
        name: "cdx:pip:markers",
        value: 'python_full_version >= "3.8.1" and python_version < "3.12"',
      },
      {
        name: "cdx:pip:structuredMarkers",
        value:
          '[{"variable":"python_full_version","operator":">=","value":"3.8.1"},{"operator":"and"},{"variable":"python_version","operator":"<","value":"3.12"}]',
      },
    ],
  });
  deps = await parseReqFile(
    "./test/data/requirements-lock.linux_py3.txt",
    false,
  );
  assert.deepStrictEqual(deps.length, 377);
  assert.deepStrictEqual(
    deps
      .filter(({ name }) => ["configparser", "setuptools"].includes(name))
      .map(({ name, version, hashes }) => [name, version, hashes.length]),
    [
      ["configparser", "4.0.2", 1],
      ["setuptools", "65.6.3", 1],
    ],
  );
  assert.deepStrictEqual(deps[0], {
    name: "adal",
    scope: undefined,
    version: "1.2.2",
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/requirements-lock.linux_py3.txt",
      },
    ],
    hashes: [
      {
        alg: "SHA-256",
        content:
          "fd17e5661f60634ddf96a569b95d34ccb8a98de60593d729c28bdcfe360eaad1",
      },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 0.5,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.5,
            value: "./test/data/requirements-lock.linux_py3.txt",
          },
        ],
      },
    },
  });
  assert.deepStrictEqual(deps[1], {
    name: "aenum",
    version: "3.1.0",
    scope: undefined,
    evidence: {
      identity: {
        field: "purl",
        confidence: 0.5,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.5,
            value: "./test/data/requirements-lock.linux_py3.txt",
          },
        ],
      },
    },
    hashes: [
      {
        alg: "SHA-256",
        content:
          "1f92fb906e3d745064e85f9a1937006ee341e00a35ecd8b7f899041b8e1d67d7",
      },
      {
        alg: "SHA-256",
        content:
          "f8401f1a258436719ed013444ab37ff22a72517e0e3097058dd1511cf284447c",
      },
    ],
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/requirements-lock.linux_py3.txt",
      },
    ],
  });
  assert.deepStrictEqual(deps[deps.length - 2], {
    name: "zipp",
    scope: undefined,
    version: "0.6.0",
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/requirements-lock.linux_py3.txt",
      },
    ],
    hashes: [
      {
        alg: "SHA-256",
        content:
          "f06903e9f1f43b12d371004b4ac7b06ab39a44adc747266928ae6debfa7b3335",
      },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 0.5,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.5,
            value: "./test/data/requirements-lock.linux_py3.txt",
          },
        ],
      },
    },
  });
  deps = await parseReqFile("./test/data/extra-ml-requirements.txt", false);
  assert.deepStrictEqual(deps.length, 47);
  for (const d of deps) {
    if (d.version) {
      assert.ok(!d.version.includes(";"));
    }
  }
  deps = await parseReqFile(
    "./test/data/req_files/requirements-with-license.txt",
    false,
  );
  assert.deepStrictEqual(deps.length, 19);
  for (const d of deps) {
    assert.ok(d.licenses);
    assert.ok(d.licenses.length);
  }
});

it("parse requirements.txt enriches distribution references when package metadata fetch is enabled", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-req-pypi-"));
  const reqFile = path.join(tempDir, "requirements.txt");
  const agentGetStub = sinon.stub().resolves({
    body: {
      info: {
        author: "",
        author_email: "",
        classifiers: [],
        license: "",
        license_expression: "",
        name: "requests",
        summary: "HTTP client",
        version: "2.31.0",
      },
      releases: {
        "2.31.0": [
          {
            digests: { sha256: "abc123" },
            filename: "requests-2.31.0-py3-none-any.whl",
            packagetype: "bdist_wheel",
            url: "https://files.pythonhosted.org/packages/example/requests-2.31.0-py3-none-any.whl",
          },
        ],
      },
    },
  });
  writeFileSync(reqFile, "requests==2.31.0\n", "utf-8");
  const { parseReqFile: mockedParseReqFile } = await esmock(
    "./utils.js",
    {},
    {
      "../core/httpClient.js": {
        createHttpClient: sinon.stub().returns({ get: agentGetStub }),
      },
    },
  );
  try {
    const deps = await mockedParseReqFile(reqFile, true);
    assert.strictEqual(deps.length, 1);
    assert.ok(
      deps[0].externalReferences?.some(
        (reference) =>
          reference.type === "distribution" && reference.url.endsWith(".whl"),
      ),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parse requirements.txt skips option lines written with a backslash", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-req-option-"));
  const reqFile = path.join(tempDir, "requirements.txt");
  writeFileSync(
    reqFile,
    ["requests==2.31.0", "\\--log=pip.log", "\\-r other.txt", ""].join("\n"),
    "utf-8",
  );
  try {
    const deps = await parseReqFile(reqFile, false);
    assert.deepStrictEqual(
      deps.map((pkg) => pkg.name),
      ["requests"],
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parse requirements.txt keeps url credentials out of the components", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-req-url-"));
  const reqFile = path.join(tempDir, "requirements.txt");
  writeFileSync(
    reqFile,
    [
      "requests==2.32.3",
      "flask>=2.0,<3 --config-settings=a=b",
      "https://ci-bot:secret@pkgs.example.com/internal_sdk-1.0-py3-none-any.whl",
      "https://files.example.com/dl/reports-2.4.tar.gz?X-Amz-Signature=secret",
      "git+https://x-access-token:secret@github.com/acme/private-lib.git@v1.2.0",
      "-e git+https://secret@github.com/acme/other-lib.git",
      "hg+https://ci-bot:secret@hg.example.com/hglib",
      "./libs/local-lib",
      "bar @ hg+https://ci-bot:secret@hg.example.com/bar",
      "foo @ https://ci-bot:secret@pkgs.example.com/foo-1.0-py3-none-any.whl",
      "git+https://x-access-token:secret@github.com/acme/named-lib.git#egg=named-lib",
      "spaced [extra] @ https://u:secret@pkgs.example.com/spaced-1.0.whl",
      "opts @ https://u:secret@pkgs.example.com/opts-1.0.whl --config-settings=a=b",
      "",
    ].join("\n"),
    "utf-8",
  );
  try {
    const deps = await parseReqFile(reqFile, false);
    assert.deepStrictEqual(
      deps.map((pkg) => pkg.name),
      ["requests", "flask", "bar", "foo", "named-lib", "spaced", "opts"],
    );
    assert.ok(!JSON.stringify(deps).includes("secret"));
    const property = (name, propertyName) =>
      deps
        .find((pkg) => pkg.name === name)
        .properties?.find((prop) => prop.name === propertyName)?.value;
    assert.strictEqual(
      property("flask", "cdx:pypi:versionSpecifiers"),
      ">=2.0,<3",
    );
    assert.strictEqual(
      property("opts", "cdx:pypi:manifestSource"),
      "https://pkgs.example.com/opts-1.0.whl",
    );
    for (const name of ["bar", "spaced"]) {
      assert.strictEqual(
        property(name, "cdx:pypi:versionSpecifiers"),
        undefined,
        name,
      );
      assert.strictEqual(
        property(name, "cdx:pypi:manifestSource"),
        undefined,
        name,
      );
    }
    assert.strictEqual(
      property("foo", "cdx:pypi:manifestSource"),
      "https://pkgs.example.com/foo-1.0-py3-none-any.whl",
    );
    assert.strictEqual(
      property("named-lib", "cdx:pypi:manifestSource"),
      "git+https://github.com/acme/named-lib.git",
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parsePyLockData keeps credentials out of a git manifest source", async () => {
  const commit = "0123456789abcdef0123456789abcdef01234567";
  const retMap = await parsePyLockData(
    `version = 1

[[package]]
name = "gitpkg"
version = "2.0.0"
source = { git = "https://bot:secret@github.com/acme/gitpkg?rev=main&token=secret#${commit}" }

[[package]]
name = "urlpkg"
version = "1.0.0"
source = { url = "https://files.example.com/urlpkg-1.0.0.tar.gz?X-Amz-Signature=secret#sha256=abc" }
`,
    "uv.lock",
    undefined,
  );
  const manifestSources = Object.fromEntries(
    retMap.pkgList.map((pkg) => [
      pkg.name,
      pkg.properties.find((prop) => prop.name === "cdx:pypi:manifestSource")
        ?.value,
    ]),
  );
  assert.deepStrictEqual(manifestSources, {
    gitpkg: `git+https://github.com/acme/gitpkg#${commit}`,
    urlpkg: "https://files.example.com/urlpkg-1.0.0.tar.gz",
  });
});

it("parse requirements.txt captures direct manifest sources", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-req-source-"));
  const reqFile = path.join(tempDir, "requirements.txt");
  writeFileSync(
    reqFile,
    [
      "requests @ https://example.com/packages/requests-2.31.0.whl  # MIT",
      "-e git+https://github.com/acme/private-lib.git#egg=private-lib",
      "",
    ].join("\n"),
    "utf-8",
  );
  try {
    const deps = await parseReqFile(reqFile, false);
    const requestsPkg = deps.find((pkg) => pkg.name === "requests");
    assert.ok(requestsPkg);
    assert.ok(
      requestsPkg.properties.some(
        (property) =>
          property.name === "cdx:pypi:manifestSourceType" &&
          property.value === "url",
      ),
    );
    assert.ok(
      requestsPkg.properties.some(
        (property) =>
          property.name === "cdx:pypi:manifestSource" &&
          property.value === "https://example.com/packages/requests-2.31.0.whl",
      ),
    );
    assert.deepStrictEqual(requestsPkg.licenses, [
      {
        license: {
          id: "MIT",
        },
      },
    ]);
    const privateLibPkg = deps.find((pkg) => pkg.name === "private-lib");
    assert.ok(privateLibPkg);
    assert.ok(
      privateLibPkg.properties.some(
        (property) =>
          property.name === "cdx:pypi:manifestSourceType" &&
          property.value === "git",
      ),
    );
    assert.ok(
      privateLibPkg.properties.some(
        (property) =>
          property.name === "cdx:pypi:editable" && property.value === "true",
      ),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parses a pyproject.toml with PEP 735 mixed-type dependency-groups (TOML 1.0)", () => {
  // @iarna/toml enforced TOML 0.5's "inline lists must be a single type" rule, which TOML
  // 1.0 removed; PEP 735 dependency-groups mix an inline table with strings, so real
  // projects (pydantic's vendored pydantic-core) carry a pyproject.toml that parser
  // rejected. smol-toml is TOML 1.0 - the file must parse and the groups must come back.
  const tmpDir = mkdtempSync(path.join(tmpdir(), "toml10-pyproject-"));
  try {
    const mixed = path.join(tmpDir, "pyproject.toml");
    writeFileSync(
      mixed,
      `[project]
name = 'mixed-groups'
version = '1.0.0'

[dependency-groups]
testing = [
    { include-group = "dev" },
    'coverage',
]
`,
    );
    const retMap = parsePyProjectTomlFile(mixed);
    assert.ok(retMap.parentComponent, "the project component must exist");
    assert.strictEqual(retMap.parentComponent.name, "mixed-groups");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

it("parsePyProjectTomlFile drops uv members whose braces expand to too many patterns", () => {
  const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-uv-members-"));
  try {
    const tomlFile = path.join(tmpDir, "pyproject.toml");
    writeFileSync(
      tomlFile,
      `[project]
name = 'uv-root'
version = '1.0.0'

[tool.uv.workspace]
members = ["packages/*", "x${"{a,b}".repeat(17)}", "{1..100000}"]
`,
    );
    const retMap = parsePyProjectTomlFile(tomlFile);
    assert.deepStrictEqual(retMap.workspacePaths, [
      "packages/**/pyproject.toml",
    ]);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

it("parse pyproject.toml", () => {
  let retMap = parsePyProjectTomlFile("./test/data/pyproject.toml");
  assert.deepStrictEqual(retMap.parentComponent, {
    author: "Team AppThreat <cloud@appthreat.com>",
    "bom-ref": "pkg:pypi/cpggen@1.9.0",
    description:
      "Generate CPG for multiple languages for code and threat analysis",
    evidence: {
      identity: {
        confidence: 1,
        field: "purl",
        methods: [
          {
            confidence: 1,
            technique: "manifest-analysis",
            value: "./test/data/pyproject.toml",
          },
        ],
      },
    },
    homepage: {
      url: "https://github.com/AppThreat/cpggen",
    },
    license: "Apache-2.0",
    name: "cpggen",
    purl: "pkg:pypi/cpggen@1.9.0",
    repository: {
      url: "https://github.com/AppThreat/cpggen",
    },
    tags: [
      "atom",
      "code analysis",
      "code property graph",
      "cpg",
      "joern",
      "static analysis",
      "threat analysis",
    ],
    type: "application",
    version: "1.9.0",
  });
  assert.ok(retMap.poetryMode);
  retMap = parsePyProjectTomlFile("./test/data/pyproject-author-comma.toml");
  assert.deepStrictEqual(retMap.parentComponent, {
    author: "Rasa Technologies GmbH <hi@rasa.com>",
    "bom-ref": "pkg:pypi/rasa@3.7.0a1",
    purl: "pkg:pypi/rasa@3.7.0a1",
    evidence: {
      identity: {
        confidence: 1,
        field: "purl",
        methods: [
          {
            confidence: 1,
            technique: "manifest-analysis",
            value: "./test/data/pyproject-author-comma.toml",
          },
        ],
      },
    },
    description:
      "Open source machine learning framework to automate text- and voice-based conversations: NLU, dialogue management, connect to Slack, Facebook, and more - Create chatbots and voice assistants",
    homepage: {
      url: "https://rasa.com",
    },
    license: "Apache-2.0",
    name: "rasa",
    repository: {
      url: "https://github.com/rasahq/rasa",
    },
    tags: [
      "bot",
      "bot-framework",
      "botkit",
      "bots",
      "chatbot",
      "chatbot-framework",
      "conversational-ai",
      "machine-learning",
      "machine-learning-library",
      "nlp",
      "rasa conversational-agents",
    ],
    type: "application",
    version: "3.7.0a1",
  });
  assert.deepStrictEqual(Object.keys(retMap.directDepsKeys).length, 86);
  assert.deepStrictEqual(Object.keys(retMap.groupDepsKeys).length, 36);
  retMap = parsePyProjectTomlFile("./test/data/pyproject_uv.toml");
  assert.deepStrictEqual(retMap.parentComponent, {
    authors: [
      {
        email: "redowan.nafi@gmail.com",
        name: "Redowan Delowar",
      },
    ],
    "bom-ref": "pkg:pypi/fastapi-nano@0.1.0",
    purl: "pkg:pypi/fastapi-nano@0.1.0",
    description: "A minimal FastAPI project template.",
    evidence: {
      identity: {
        confidence: 1,
        field: "purl",
        methods: [
          {
            confidence: 1,
            technique: "manifest-analysis",
            value: "./test/data/pyproject_uv.toml",
          },
        ],
      },
    },
    name: "fastapi-nano",
    tags: ["cookiecutter", "docker", "fastapi", "minimal", "template"],
    version: "0.1.0",
    type: "application",
    properties: [
      {
        name: "cdx:pypi:requiresPython",
        value: ">=3.11",
      },
    ],
  });
  retMap = parsePyProjectTomlFile("./test/data/pyproject_uv2.toml");
  assert.deepStrictEqual(retMap.parentComponent, {
    name: "una-root",
    evidence: {
      identity: {
        confidence: 1,
        field: "purl",
        methods: [
          {
            confidence: 1,
            technique: "manifest-analysis",
            value: "./test/data/pyproject_uv2.toml",
          },
        ],
      },
    },
    "bom-ref": "pkg:pypi/una-root@0",
    purl: "pkg:pypi/una-root@0",
    properties: [
      {
        name: "cdx:pypi:requiresPython",
        value: ">=3.11",
      },
    ],
    version: "0",
    type: "application",
  });
  assert.ok(retMap.uvMode);
  assert.deepStrictEqual(retMap.directDepsKeys, {
    "hatch-una": true,
    una: true,
  });
});

it("parse pixi.toml with workspace metadata", () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pixi-workspace-"));
  const pixiTomlFile = path.join(tempDir, "pixi.toml");
  writeFileSync(
    pixiTomlFile,
    `
[workspace]
name = "pixi-workspace-app"
version = "0.1.0"
description = "Workspace metadata test"
homepage = "https://pixi.sh"
repository = "https://github.com/prefix-dev/pixi"
    `.trim(),
    "utf-8",
  );
  try {
    assert.deepStrictEqual(parsePixiTomlFile(pixiTomlFile), {
      description: "Workspace metadata test",
      name: "pixi-workspace-app",
      version: "0.1.0",
      externalReferences: [
        { type: "website", url: "https://pixi.sh" },
        { type: "vcs", url: "https://github.com/prefix-dev/pixi" },
      ],
    });
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parse pixi.toml with legacy project metadata", () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pixi-project-"));
  const pixiTomlFile = path.join(tempDir, "pixi.toml");
  writeFileSync(
    pixiTomlFile,
    `
[project]
name = "pixi-project-app"
version = "0.2.0"
description = "Project metadata test"
homepage = "https://example.com/pixi-project"
repository = "https://example.com/pixi-project.git"
    `.trim(),
    "utf-8",
  );
  try {
    assert.deepStrictEqual(parsePixiTomlFile(pixiTomlFile), {
      description: "Project metadata test",
      name: "pixi-project-app",
      version: "0.2.0",
      externalReferences: [
        { type: "website", url: "https://example.com/pixi-project" },
        { type: "vcs", url: "https://example.com/pixi-project.git" },
      ],
    });
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parse pixi.lock skips a document the YAML wrapper refuses", () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pixi-refused-"));
  try {
    const lockFile = path.join(tempDir, "pixi.lock");
    // A collection used as a mapping key is refused by the wrapper.
    writeFileSync(lockFile, "version: 6\n? [a, b]\n: c\n");
    const parsed = parsePixiLockFile(lockFile, tempDir);
    assert.deepStrictEqual(parsed.pkgList, []);
    assert.deepStrictEqual(parsed.rootList, []);
    const note = getNotes().find(
      (entry) => entry.code === "CDX1412" && entry.subject === lockFile,
    );
    assert.strictEqual(note?.ecosystem, "py");
    assert.strictEqual(note.severity, "error");
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parse pixi.lock sets evidence method value", () => {
  const parsedData = parsePixiLockFile(
    "./test/data/pixi-workspace-repotest/pixi.lock",
    "./test/data/pixi-workspace-repotest",
  );
  assert.deepStrictEqual(
    parsedData.pkgList[0].evidence.identity.methods[0].value,
    "./test/data/pixi-workspace-repotest/.pixi/envs/default",
  );
});

it("parse pixi.lock records the download url as a distribution, not a supplier", () => {
  const parsedData = parsePixiLockFile(
    "./test/data/pixi-workspace-repotest/pixi.lock",
    "./test/data/pixi-workspace-repotest",
  );
  const [pkg] = parsedData.pkgList;
  assert.deepStrictEqual(pkg.distribution, {
    url: "https://conda.anaconda.org/conda-forge/linux-64/python-3.12.7-h9e4cc4f_0_cpython.conda",
  });
  assert.strictEqual(pkg.supplier, undefined);
  assert.ok(
    pkg.properties.some(
      (property) =>
        property.name === "cdx:pixi:build" &&
        property.value === "h9e4cc4f_0_cpython",
    ),
  );
});

it("parse pixi.lock leaves out a download url that carries a channel token", () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pixi-token-"));
  const pixiLockFile = path.join(tempDir, "pixi.lock");
  writeFileSync(
    pixiLockFile,
    [
      "version: 1",
      "packages:",
      "  - kind: conda",
      "    name: private-pkg",
      "    version: 1.0.0",
      "    build: py_0",
      "    build_number: 0",
      "    subdir: noarch",
      "    url: https://conda.anaconda.org/t/secret-token/private/noarch/private-pkg-1.0.0-py_0.conda",
      "  - kind: conda",
      "    name: query-pkg",
      "    version: 1.0.0",
      "    build: py_0",
      "    build_number: 0",
      "    subdir: noarch",
      "    url: https://user:pass@example.com/noarch/query-pkg-1.0.0-py_0.conda?token=abc",
      "",
    ].join("\n"),
    "utf-8",
  );
  try {
    const { pkgList } = parsePixiLockFile(pixiLockFile, tempDir);
    const byName = Object.fromEntries(pkgList.map((pkg) => [pkg.name, pkg]));
    assert.strictEqual(byName["private-pkg"].distribution, undefined);
    assert.deepStrictEqual(byName["query-pkg"].distribution, {
      url: "https://example.com/noarch/query-pkg-1.0.0-py_0.conda",
    });
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parse pixi.lock sets evidence method value without explicit path", () => {
  const parsedData = parsePixiLockFile(
    "./test/data/pixi-workspace-repotest/pixi.lock",
  );
  assert.deepStrictEqual(
    parsedData.pkgList[0].evidence.identity.methods[0].value,
    "./test/data/pixi-workspace-repotest/.pixi/envs/default",
  );
});

it("parse malformed pixi.toml returns empty metadata", () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pixi-malformed-"));
  const pixiTomlFile = path.join(tempDir, "pixi.toml");
  writeFileSync(
    pixiTomlFile,
    `
[workspace]
name = "broken"
version = "0.1.0
    `.trim(),
    "utf-8",
  );
  try {
    assert.deepStrictEqual(parsePixiTomlFile(pixiTomlFile), {});
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parse pyproject.toml with custom poetry source", () => {
  const retMap = parsePyProjectTomlFile(
    "./test/data/pyproject_with_custom_poetry_source.toml",
  );
  assert.deepStrictEqual(retMap.parentComponent, {
    author: "Team AppThreat <cloud@appthreat.com>",
    "bom-ref": "pkg:pypi/cpggen@1.9.0",
    purl: "pkg:pypi/cpggen@1.9.0",
    description:
      "Generate CPG for multiple languages for code and threat analysis",
    evidence: {
      identity: {
        confidence: 1,
        field: "purl",
        methods: [
          {
            confidence: 1,
            technique: "manifest-analysis",
            value: "./test/data/pyproject_with_custom_poetry_source.toml",
          },
        ],
      },
    },
    homepage: {
      url: "https://github.com/AppThreat/cpggen",
    },
    license: "Apache-2.0",
    name: "cpggen",
    repository: {
      url: "https://github.com/AppThreat/cpggen",
    },
    tags: [
      "atom",
      "code analysis",
      "code property graph",
      "cpg",
      "joern",
      "static analysis",
      "threat analysis",
    ],
    version: "1.9.0",
    type: "application",
  });
  assert.ok(retMap.poetryMode);
  assert.deepStrictEqual(Object.keys(retMap.directDepsKeys).length, 6);
});

it("parse pyproject.toml captures dependency manifest sources", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pyproject-source-"));
  const pyProjectFile = path.join(tempDir, "pyproject.toml");
  writeFileSync(
    pyProjectFile,
    `
[project]
name = "demo-app"
version = "0.1.0"
dependencies = ["anyio[http2] @ https://example.com/packages/anyio.whl"]

[tool.poetry.dependencies]
python = ">=3.11"
poetry-git = { git = "https://github.com/acme/poetry-git.git" }

[tool.uv.sources]
uv-path = { path = "../libs/uv-path" }
    `.trim(),
    "utf-8",
  );
  try {
    const pyProjectData = parsePyProjectTomlFile(pyProjectFile);
    assert.deepStrictEqual(pyProjectData.dependencySourceMap.anyio, {
      type: "url",
      value: "https://example.com/packages/anyio.whl",
    });
    assert.strictEqual(pyProjectData.directDepsKeys.anyio, true);
    assert.deepStrictEqual(pyProjectData.dependencySourceMap["poetry-git"], {
      type: "git",
      value: "https://github.com/acme/poetry-git.git",
    });
    assert.deepStrictEqual(pyProjectData.dependencySourceMap["uv-path"], {
      type: "path",
      value: "../libs/uv-path",
    });

    const retMap = await parsePyLockData(
      readFileSync("./test/data/uv.lock", { encoding: "utf-8" }),
      "./test/data/uv.lock",
      pyProjectFile,
    );
    const anyioPkg = retMap.pkgList.find((pkg) => pkg.name === "anyio");
    assert.ok(anyioPkg);
    assert.ok(
      anyioPkg.properties.some(
        (property) =>
          property.name === "cdx:pypi:manifestSourceType" &&
          property.value === "url",
      ),
    );
    assert.ok(
      anyioPkg.properties.some(
        (property) =>
          property.name === "cdx:pypi:manifestSource" &&
          property.value === "https://example.com/packages/anyio.whl",
      ),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("normalizes pyproject direct dependency keys when matching pylock packages", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pylock-normalize-"));
  const pyProjectFile = path.join(tempDir, "pyproject.toml");
  const pyLockFile = path.join(tempDir, "pylock.toml");
  writeFileSync(
    pyProjectFile,
    `
[project]
name = "normalize-demo"
version = "1.0.0"
dependencies = [
  "demo_pkg @ https://example.com/packages/demo-pkg-1.0.0.whl",
]
    `.trim(),
    "utf-8",
  );
  writeFileSync(
    pyLockFile,
    `
lock-version = "1.0"
created-by = "poku"

[[packages]]
name = "demo-pkg"
version = "1.0.0"
index = "https://pypi.org/simple/"
wheels = [
  { name = "demo_pkg-1.0.0-py3-none-any.whl", url = "https://example.com/packages/demo-pkg-1.0.0.whl", size = 1234, upload-time = 2026-01-01T00:00:00+00:00, hashes = { sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" } },
]
    `.trim(),
    "utf-8",
  );
  try {
    const retMap = await parsePyLockData(
      readFileSync(pyLockFile, { encoding: "utf-8" }),
      pyLockFile,
      pyProjectFile,
    );
    assert.strictEqual(retMap.rootList.length, 1);
    assert.strictEqual(retMap.rootList[0].name, "demo-pkg");
    assert.ok(
      retMap.rootList[0].properties.some(
        (property) =>
          property.name === "cdx:pypi:manifestSourceType" &&
          property.value === "url",
      ),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

// Issue #4898: manifest entries with dotted PyPI names (ruamel.yaml,
// zope.interface, zope.testing) must match their PEP 503 normalised lockfile
// names (ruamel-yaml, zope-interface, zope-testing), so they land in the
// root dependsOn and keep the dev-group scope and property.
it("matches dotted pyproject names against uv.lock packages", async () => {
  const retMap = await parsePyLockData(
    readFileSync("./test/data/uv-dotted-names.lock", { encoding: "utf-8" }),
    "./test/data/uv-dotted-names.lock",
    "./test/data/pyproject-dotted-names.toml",
  );
  const rootDeps = retMap.dependenciesList.find(
    (dep) => dep.ref === "pkg:pypi/demo-app@0.1.0",
  );
  assert.ok(rootDeps, "Root component has a dependencies entry");
  assert.ok(
    rootDeps.dependsOn.includes("pkg:pypi/ruamel-yaml@0.18.6"),
    `ruamel-yaml missing from root dependsOn: ${rootDeps.dependsOn}`,
  );
  assert.ok(
    rootDeps.dependsOn.includes("pkg:pypi/zope-interface@7.2"),
    `zope-interface missing from root dependsOn: ${rootDeps.dependsOn}`,
  );
  assert.ok(
    rootDeps.dependsOn.includes("pkg:pypi/requests@2.32.3"),
    `requests missing from root dependsOn: ${rootDeps.dependsOn}`,
  );
  const zopeTesting = retMap.pkgList.find((pkg) => pkg.name === "zope-testing");
  assert.ok(zopeTesting, "zope-testing component found");
  assert.strictEqual(zopeTesting.scope, "optional");
  assert.ok(
    zopeTesting.properties.some(
      (property) =>
        property.name === "cdx:pyproject:group" && property.value === "dev",
    ),
    "zope-testing keeps the dev group property",
  );
  const pytest = retMap.pkgList.find((pkg) => pkg.name === "pytest");
  assert.ok(pytest, "pytest component found");
  assert.strictEqual(pytest.scope, "optional");
});

it("matches dotted pyproject names against poetry.lock packages", async () => {
  const retMap = await parsePyLockData(
    readFileSync("./test/data/poetry-dotted-names.lock", { encoding: "utf-8" }),
    "./test/data/poetry-dotted-names.lock",
    "./test/data/pyproject-poetry-dotted-names.toml",
  );
  const rootDeps = retMap.dependenciesList.find(
    (dep) => dep.ref === "pkg:pypi/demo-app@0.1.0",
  );
  assert.ok(rootDeps, "Root component has a dependencies entry");
  assert.ok(rootDeps.dependsOn.includes("pkg:pypi/ruamel-yaml@0.18.6"));
  assert.ok(rootDeps.dependsOn.includes("pkg:pypi/zope-interface@7.2"));
  const zopeTesting = retMap.pkgList.find((pkg) => pkg.name === "zope-testing");
  assert.ok(zopeTesting, "zope-testing component found");
  assert.strictEqual(zopeTesting.scope, "optional");
  assert.ok(
    zopeTesting.properties.some(
      (property) =>
        property.name === "cdx:pyproject:group" && property.value === "dev",
    ),
    "zope-testing keeps the dev group property",
  );
});

it("matches dotted pyproject names against pylock.toml packages", async () => {
  const retMap = await parsePyLockData(
    readFileSync("./test/data/pylock-dotted-names.toml", { encoding: "utf-8" }),
    "./test/data/pylock-dotted-names.toml",
    "./test/data/pyproject-dotted-names.toml",
  );
  const rootDeps = retMap.dependenciesList.find(
    (dep) => dep.ref === "pkg:pypi/demo-app@0.1.0",
  );
  assert.ok(rootDeps, "Root component has a dependencies entry");
  assert.ok(rootDeps.dependsOn.includes("pkg:pypi/ruamel-yaml@0.18.6"));
  assert.ok(rootDeps.dependsOn.includes("pkg:pypi/zope-interface@7.2"));
  const zopeTesting = retMap.pkgList.find((pkg) => pkg.name === "zope-testing");
  assert.ok(zopeTesting, "zope-testing component found");
  assert.strictEqual(zopeTesting.scope, "optional");
  assert.ok(
    zopeTesting.properties.some(
      (property) =>
        property.name === "cdx:pyproject:group" && property.value === "dev",
    ),
    "zope-testing keeps the dev group property",
  );
});

it("matches pdm.lock metadata.files keys with a dotted name and version", async () => {
  const retMap = await parsePyLockData(
    readFileSync("./test/data/pdm-dotted-names.lock", { encoding: "utf-8" }),
    "./test/data/pdm-dotted-names.lock",
  );
  const ruamelYaml = retMap.pkgList.find((pkg) => pkg.name === "ruamel-yaml");
  assert.ok(ruamelYaml, "ruamel-yaml component found");
  // The [metadata.files] key "ruamel.yaml 0.18.6" carries a dotted name and a
  // dotted version. Both are matched to the locked package, so the wheel and
  // sdist of the entry become file components of it.
  const fileComponents = (ruamelYaml.components || []).map((c) => c.name);
  assert.ok(
    fileComponents.includes("ruamel.yaml-0.18.6-py3-none-any.whl"),
    `metadata.files entry not matched to ruamel-yaml: ${JSON.stringify(fileComponents)}`,
  );
});

it("parse python lock files", async () => {
  // Every type:file component (incl. nested) must carry a non-empty name -
  // nameless components fail cdxgen's default schema validation (issue #4225).
  const assertNoNamelessFileComponents = (parsed, label) => {
    const walk = (components) =>
      (components || []).every(
        (component) =>
          (component.type !== "file" ||
            (typeof component.name === "string" &&
              component.name.length > 0)) &&
          walk(component.components),
      );
    assert.ok(
      parsed.pkgList.every((p) => walk(p.components)),
      `Expected no nameless type:file components from ${label}`,
    );
  };
  let retMap = await parsePyLockData(
    readFileSync("./test/data/poetry.lock", { encoding: "utf-8" }),
    "./test/data/poetry.lock",
  );
  assert.deepStrictEqual(retMap.pkgList.length, 32);
  assert.deepStrictEqual(retMap.pkgList[2].scope, "optional");
  assert.deepStrictEqual(retMap.dependenciesList.length, 32);
  assertNoNamelessFileComponents(retMap, "poetry.lock");
  retMap = await parsePyLockData(
    readFileSync("./test/data/poetry1.lock", { encoding: "utf-8" }),
    "./test/data/poetry1.lock",
  );
  assert.deepStrictEqual(retMap.pkgList.length, 68);
  // 68 packages + 1 entry for the parent component (cpggen) whose first-level
  // edges are seeded from pyproject.toml [tool.poetry.dependencies].
  assert.deepStrictEqual(retMap.dependenciesList.length, 69);
  retMap = await parsePyLockData(
    readFileSync("./test/data/poetry-cpggen.lock", { encoding: "utf-8" }),
    "./test/data/poetry-cpggen.lock",
  );
  assert.deepStrictEqual(retMap.pkgList.length, 69);
  // 69 packages + 1 entry for the parent component.
  assert.deepStrictEqual(retMap.dependenciesList.length, 70);
  retMap = await parsePyLockData(
    readFileSync("./test/data/pdm.lock", { encoding: "utf-8" }),
    "./test/data/pdm.lock",
  );
  assert.deepStrictEqual(retMap.pkgList.length, 39);
  // 37 packages with transitive edges + 1 entry for the parent component.
  assert.deepStrictEqual(retMap.dependenciesList.length, 38);
  const pdmBlinkerPkg = retMap.pkgList.find((p) => p.name === "blinker");
  assert.ok(
    pdmBlinkerPkg.externalReferences?.some(
      (reference) =>
        reference.type === "distribution" && reference.url.endsWith(".whl"),
    ),
    "Expected pdm.lock metadata files to populate distribution externalReferences",
  );
  assert.ok(
    pdmBlinkerPkg.components?.length,
    "Expected pdm.lock metadata files to produce file components",
  );
  assert.ok(
    pdmBlinkerPkg.components.every(
      (component) => typeof component.name === "string" && component.name,
    ),
    "Expected every pdm.lock file component to have a name",
  );
  assert.ok(
    pdmBlinkerPkg.components.some((component) =>
      component.name.endsWith(".whl"),
    ),
    "Expected pdm.lock file component name to be derived from the url basename",
  );
  assertNoNamelessFileComponents(retMap, "pdm.lock");
  retMap = await parsePyLockData(
    readFileSync("./test/data/uv.lock", { encoding: "utf-8" }),
    "./test/data/uv.lock",
  );
  assert.deepStrictEqual(retMap.pkgList.length, 63);
  // 63 packages + 1 entry for the parent component seeded from the
  // neighbouring pyproject.toml.
  assert.deepStrictEqual(retMap.dependenciesList.length, 64);
  const uvAnyioPkg = retMap.pkgList.find((p) => p.name === "anyio");
  assert.ok(
    uvAnyioPkg.externalReferences?.some(
      (reference) =>
        reference.type === "distribution" && reference.url.endsWith(".whl"),
    ),
    "Expected uv.lock packages to populate distribution externalReferences",
  );
  assertNoNamelessFileComponents(retMap, "uv.lock");
  retMap = await parsePyLockData(
    readFileSync("./test/data/uv-workspace.lock", { encoding: "utf-8" }),
    "./test/data/uv-workspace.lock",
    "./test/data/pyproject_uv-workspace.toml",
  );
  assert.deepStrictEqual(retMap.pkgList.length, 9);
  assert.deepStrictEqual(retMap.rootList.length, 9);
  // 9 packages + 1 entry for the workspace root (my-app). The member
  // pyproject.toml files do not exist next to the lock, so rootList falls
  // back to every locked package; the root edge itself must stay precise and
  // contain only the [project.dependencies] entry (my-lib) that resolved.
  assert.deepStrictEqual(retMap.dependenciesList.length, 10);
  const workspaceRootEntry = retMap.dependenciesList.find(
    (adep) => adep.ref === "pkg:pypi/my-app@0.1.0",
  );
  assert.ok(
    workspaceRootEntry,
    "expected a dependencies entry for the workspace root my-app",
  );
  assert.deepStrictEqual(workspaceRootEntry.dependsOn, [
    "pkg:pypi/my-lib@0.1.0",
  ]);
  assertNoNamelessFileComponents(retMap, "uv-workspace.lock");
  retMap = await parsePyLockData(
    readFileSync("./test/data/pylock.toml", { encoding: "utf-8" }),
    "./test/data/pylock.toml",
  );
  assert.deepStrictEqual(retMap.pkgList.length, 2);
  assert.deepStrictEqual(retMap.dependenciesList.length, 2);
  assert.ok(
    retMap.pyLockProperties.some((p) => p.name === "cdx:pylock:lock_version"),
  );
  const attrsPkg = retMap.pkgList.find((p) => p.name === "attrs");
  assert.ok(
    attrsPkg.properties.some((p) => p.name === "cdx:pylock:marker"),
    "Expected pylock marker custom property for attrs package",
  );
  assert.ok(
    attrsPkg.components?.length,
    "Expected pylock wheel entry to produce file component",
  );
  assert.ok(
    attrsPkg.externalReferences?.some(
      (reference) =>
        reference.type === "distribution" && reference.url.endsWith(".whl"),
    ),
    "Expected pylock package to retain distribution externalReferences",
  );
  assertNoNamelessFileComponents(retMap, "pylock.toml");
  const cattrsPkg = retMap.pkgList.find((p) => p.name === "cattrs");
  assert.ok(
    cattrsPkg.properties.some(
      (p) =>
        p.name === "cdx:pypi:registry" &&
        p.value === "https://internal.example/simple",
    ),
    "Expected non-default pylock index to map to cdx:pypi:registry",
  );
  retMap = await parsePyLockData(
    readFileSync("./test/data/pylock-named/pylock.dev.toml", {
      encoding: "utf-8",
    }),
    "./test/data/pylock-named/pylock.dev.toml",
  );
  assert.deepStrictEqual(retMap.pkgList.length, 1);
  assert.ok(
    retMap.pkgList[0].components?.[0]?.hashes?.some((h) => h.alg === "SHA-256"),
    "Expected sha-256 pylock hash to normalize to SHA-256",
  );
  assertNoNamelessFileComponents(retMap, "pylock.dev.toml");
}, 120000);

it("seeds the root component dependsOn from the manifest for uv.lock", async () => {
  // Regression test for issue #4343: with pyproject.toml + uv.lock the root
  // component used to end up with an empty dependsOn, because
  // parsePyLockData skipped the parent while iterating the lock entries and
  // nothing re-seeded its first-level edges. The lock fixture mirrors real
  // uv output: it contains the root project itself (virtual source, runtime
  // dependencies, [package.dev-dependencies] and [package.metadata]), so
  // the skip-and-seed path is exercised end to end. The pyproject declares
  // two runtime deps (Click, packaging - deliberately mixed case and loose
  // specifier) and one dev dep (pytest via [tool.uv] dev-dependencies).
  const retMap = await parsePyLockData(
    readFileSync("./test/data/uv-root-repro/uv.lock", { encoding: "utf-8" }),
    "./test/data/uv-root-repro/uv.lock",
    "./test/data/uv-root-repro/pyproject.toml",
  );
  assert.ok(retMap.parentComponent, "parentComponent should be resolved");
  const rootRef = retMap.parentComponent["bom-ref"];
  assert.strictEqual(rootRef, "pkg:pypi/uv-root-repro@2.0.0");

  // The root project is described by metadata.component, not as a component.
  assert.deepStrictEqual(retMap.pkgList.length, 5);
  assert.ok(
    !retMap.pkgList.some((apkg) => apkg.name === "uv-root-repro"),
    "the root project must be skipped from the component list",
  );

  const rootEntry = retMap.dependenciesList.find(
    (adep) => adep.ref === rootRef,
  );
  assert.ok(
    rootEntry,
    "dependenciesList should contain an entry for the root component",
  );
  // Only the runtime [project.dependencies] that resolved in the lock, in
  // their normalised hyphenated form. The dev dependency (pytest), its own
  // transitive (iniconfig), and the marker-conditional colorama stay out.
  assert.deepStrictEqual(rootEntry.dependsOn, [
    "pkg:pypi/click@8.1.7",
    "pkg:pypi/packaging@24.1",
  ]);

  // Transitive edges within the lock must be preserved.
  const clickEntry = retMap.dependenciesList.find(
    (adep) => adep.ref === "pkg:pypi/click@8.1.7",
  );
  assert.deepStrictEqual(clickEntry?.dependsOn, ["pkg:pypi/colorama@0.4.6"]);
  const pytestEntry = retMap.dependenciesList.find(
    (adep) => adep.ref === "pkg:pypi/pytest@8.3.5",
  );
  assert.deepStrictEqual(pytestEntry?.dependsOn, [
    "pkg:pypi/iniconfig@2.0.0",
    "pkg:pypi/packaging@24.1",
  ]);
});

it("seeds the root component dependsOn for poetry manifests with mixed-case keys", async () => {
  // [tool.poetry.dependencies] keeps the author's casing (Click = "^8.1"),
  // which used to miss every normalised lookup and left the root component
  // without any edge - the same symptom as issue #4343, on the poetry path.
  const retMap = await parsePyLockData(
    readFileSync("./test/data/poetry1.lock", { encoding: "utf-8" }),
    "./test/data/poetry1.lock",
    "./test/data/pyproject_poetry_mixed_case.toml",
  );
  const rootRef = retMap.parentComponent["bom-ref"];
  assert.strictEqual(rootRef, "pkg:pypi/poetry-mixed-case@1.0.0");
  const rootEntry = retMap.dependenciesList.find(
    (adep) => adep.ref === rootRef,
  );
  assert.ok(
    rootEntry,
    "mixed-case poetry dependencies must still resolve to a root edge",
  );
  // Click and PackageURL_Python normalise and resolve against the lock;
  // HTTPX is not locked, so it is dropped instead of left dangling.
  assert.deepStrictEqual(rootEntry.dependsOn, [
    "pkg:pypi/click@8.1.3",
    "pkg:pypi/packageurl-python@0.10.4",
  ]);
  // [tool.poetry.group.dev.dependencies] keeps the author's casing as well,
  // and group membership decides the component scope.
  const richPkg = retMap.pkgList.find((apkg) => apkg.name === "rich");
  assert.strictEqual(richPkg.scope, "optional");
  assert.ok(
    richPkg.properties.some(
      (aprop) => aprop.name === "cdx:pyproject:group" && aprop.value === "dev",
    ),
    "a mixed-case dev group dependency must still be marked as a group member",
  );
});

it("derive python lock metadata file name", () => {
  // poetry.lock entries carry an explicit `file` key.
  assert.strictEqual(
    derivePythonLockMetadataFileName({
      file: "blinker-1.6.2-py3-none-any.whl",
      hash: "sha256:abc",
    }),
    "blinker-1.6.2-py3-none-any.whl",
  );
  // A `file` value that is itself a path should be reduced to its basename.
  assert.strictEqual(
    derivePythonLockMetadataFileName({ file: "dist/foo-1.0.tar.gz" }),
    "foo-1.0.tar.gz",
  );

  // pdm.lock entries carry a `url` instead of `file`.
  assert.strictEqual(
    derivePythonLockMetadataFileName({
      url: "https://files.pythonhosted.org/packages/0d/f1/blinker-1.6.2-py3-none-any.whl",
      hash: "sha256:abc",
    }),
    "blinker-1.6.2-py3-none-any.whl",
  );
  assert.strictEqual(
    derivePythonLockMetadataFileName({
      url: "https://files.pythonhosted.org/packages/e8/f9/blinker-1.6.2.tar.gz",
    }),
    "blinker-1.6.2.tar.gz",
  );
  // Query strings and fragments must be stripped from URL-derived names.
  assert.strictEqual(
    derivePythonLockMetadataFileName({
      url: "https://example.com/pkg/foo-1.0-py3-none-any.whl?token=secret#sha256=deadbeef",
    }),
    "foo-1.0-py3-none-any.whl",
  );
  // Percent-encoded characters in the URL basename should be decoded.
  assert.strictEqual(
    derivePythonLockMetadataFileName({
      url: "https://example.com/pkg/foo%2Bbar-1.0-py3-none-any.whl",
    }),
    "foo+bar-1.0-py3-none-any.whl",
  );
  // A relative / non-absolute url should still yield a basename.
  assert.strictEqual(
    derivePythonLockMetadataFileName({ url: "subdir/foo-1.0.tar.gz" }),
    "foo-1.0.tar.gz",
  );

  // pylock.toml / uv.lock artifacts can carry an explicit `name`.
  assert.strictEqual(
    derivePythonLockMetadataFileName({
      name: "attrs-25.1.0-py3-none-any.whl",
      url: "https://example.com/wherever/attrs.whl",
    }),
    "attrs-25.1.0-py3-none-any.whl",
  );
  // ... or a local `path`.
  assert.strictEqual(
    derivePythonLockMetadataFileName({
      path: "./dist/cattrs-24.1.2.tar.gz",
    }),
    "cattrs-24.1.2.tar.gz",
  );

  // Precedence: explicit file/name win over path, which wins over url.
  assert.strictEqual(
    derivePythonLockMetadataFileName({
      file: "explicit-1.0.whl",
      path: "./dist/path-1.0.whl",
      url: "https://example.com/url-1.0.whl",
    }),
    "explicit-1.0.whl",
  );
  assert.strictEqual(
    derivePythonLockMetadataFileName({
      path: "./dist/path-1.0.whl",
      url: "https://example.com/url-1.0.whl",
    }),
    "path-1.0.whl",
  );

  // Edge cases: nothing derivable -> undefined.
  assert.strictEqual(derivePythonLockMetadataFileName(undefined), undefined);
  assert.strictEqual(derivePythonLockMetadataFileName(null), undefined);
  assert.strictEqual(derivePythonLockMetadataFileName("foo.whl"), undefined);
  assert.strictEqual(derivePythonLockMetadataFileName({}), undefined);
  assert.strictEqual(
    derivePythonLockMetadataFileName({ hash: "sha256:abc" }),
    undefined,
  );
  // Empty / whitespace-only values are ignored.
  assert.strictEqual(
    derivePythonLockMetadataFileName({ file: "   ", url: "  " }),
    undefined,
  );
  // Non-string values are ignored.
  assert.strictEqual(
    derivePythonLockMetadataFileName({ file: 123, name: {}, url: [] }),
    undefined,
  );
  // A url whose pathname has no basename (root / trailing slash) is undefined.
  assert.strictEqual(
    derivePythonLockMetadataFileName({ url: "https://example.com/" }),
    undefined,
  );
});

it("parse pipfile.lock with hashes", async () => {
  const deps = await parsePiplockData(
    JSON.parse(readFileSync("./test/data/Pipfile.lock", { encoding: "utf-8" })),
  );
  assert.deepStrictEqual(deps.length, 46);
}, 120000);

describe("parseMojoProject", () => {
  it("extracts parent and Mojo dependencies as generic with proposedType", () => {
    const { pkgList, parentComponent } = parseMojoProject(
      "./test/data/mojo-smoke/mojoproject.toml",
    );
    assert.strictEqual(parentComponent.name, "mojo-smoke");
    assert.strictEqual(parentComponent.version, "0.3.0");
    assert.strictEqual(pkgList.length, 2);

    const algorithm = pkgList.find((p) => p.name === "algorithm");
    assert.ok(algorithm);
    // The ==0.1.0 specifier is normalised to a concrete version.
    assert.strictEqual(algorithm.version, "0.1.0");
    assert.strictEqual(algorithm.purl, "pkg:generic/algorithm@0.1.0");
    assert.strictEqual(algorithm.scope, "required");
    const proposed = algorithm.properties.find(
      (p) => p.name === "cdx:purl:proposedType",
    );
    assert.strictEqual(proposed.value, "mojo");

    const mojoLib = pkgList.find((p) => p.name === "mojo-lib");
    assert.strictEqual(mojoLib.version, "0.2.1");

    // Mojo packages never squat an unregistered pkg:mojo/ type.
    for (const pkg of pkgList) {
      assert.ok(
        pkg.purl.startsWith("pkg:generic/"),
        `${pkg.name} must be generic, got ${pkg.purl}`,
      );
    }
  });

  it("returns empty results for a missing file", () => {
    const { pkgList, parentComponent } = parseMojoProject(
      "./test/data/missing-mojoproject.toml",
    );
    assert.deepEqual(pkgList, []);
    assert.deepEqual(parentComponent, {});
  });
});

describe("an unparseable python lock file always ranks a repair", () => {
  const CORRUPT_TOML = "[[packages]]\nthis is not toml =====\n";

  /**
   * Parse a deliberately corrupt lock file and collect the remediation ids
   * the failure recorded.
   *
   * @param {string} lockFileName Lock file name the parse failure is attributed to.
   * @returns {Promise<string[]>} Remediation ids recorded by the failure.
   */
  async function degradationIdsFor(lockFileName) {
    const ledger = await import("../core/buildLedger.js");
    // Recording is gated on the environment the CLI sets after parsing its
    // arguments, read live, so the test turns it on for its own call rather
    // than depending on how the suite was invoked.
    const previous = process.env.CDXGEN_INTROSPECT;
    process.env.CDXGEN_INTROSPECT = "true";
    // The ledger is process-global and every test in this file writes to it,
    // so the failing path is what identifies this call's own events.
    const lockPath = path.join(
      mkdtempSync(path.join(tmpdir(), "cdxgen-pylock-")),
      lockFileName,
    );
    try {
      await parsePyLockData(CORRUPT_TOML, lockPath);
    } finally {
      if (previous === undefined) {
        delete process.env.CDXGEN_INTROSPECT;
      } else {
        process.env.CDXGEN_INTROSPECT = previous;
      }
    }
    // The ledger redacts the user's home directory to `~` when it records a
    // path, so on Windows — where the default %TEMP% lives under the profile
    // — the stored path differs from lockPath by exactly that rewrite.
    // Compare against the redacted form or the equality never holds.
    const redactedPath = lockPath.split(homedir()).join("~");
    return ledger
      .getLedgerEvents()
      .filter(
        (event) =>
          event.remediationId &&
          (event.path === lockPath || event.path === redactedPath),
      )
      .map((event) => event.remediationId);
  }

  it("names the manager that owns the failing lock file", async () => {
    assert.deepEqual(await degradationIdsFor("uv.lock"), [
      "python.lockfile-unparseable.uv",
    ]);
    assert.deepEqual(await degradationIdsFor("poetry.lock"), [
      "python.lockfile-unparseable.poetry",
    ]);
    assert.deepEqual(await degradationIdsFor("pdm.lock"), [
      "python.lockfile-unparseable.pdm",
    ]);
  });

  it("falls back to the generic repair for a standards-named lock file", async () => {
    // PEP 751's pylock.toml belongs to no single manager, and a lock file
    // that names no manager must still rank a repair: without one the SBOM
    // silently loses its locked versions and the report proposes nothing.
    assert.deepEqual(await degradationIdsFor("pylock.toml"), [
      "python.lockfile-unparseable",
    ]);
  });
});

describe("parsePyLockData resilience to an unparseable workspace pyproject.toml", () => {
  // Historic context: @iarna/toml 2.2.5 enforced TOML 0.5's "inline lists must be a
  // single type" rule, which TOML 1.0 removed, and PEP 735 dependency groups mix an
  // inline table (`include-group`) with strings - so real projects carried a
  // pyproject.toml that parser rejected (pydantic's vendored `pydantic-core` among
  // them), a workspace member's parse returned no parent component, and reading its
  // `bom-ref` anyway threw and took the whole SBOM down. cdxgen now parses TOML with
  // smol-toml (TOML 1.0), so the mixed-array file PARSES; these resilience tests stay
  // as the regression guard for the empty-parent path they were built for.
  const mixedArrayPyProject = `[project]
name = 'broken-member'
version = '1.0.0'

[dependency-groups]
testing = [
    { include-group = "dev" },
    'coverage',
]
`;

  const rootPyProject = `[project]
name = 'demo-root'
version = '1.0.0'
dependencies = ['anyio']

[tool.uv.workspace]
members = ['packages/*']
`;

  const scaffold = () => {
    const tmpRoot = mkdtempSync(path.join(tmpdir(), "pyproj-workspace-"));
    mkdirSync(path.join(tmpRoot, "packages", "broken-member"), {
      recursive: true,
    });
    writeFileSync(path.join(tmpRoot, "pyproject.toml"), rootPyProject);
    writeFileSync(
      path.join(tmpRoot, "packages", "broken-member", "pyproject.toml"),
      mixedArrayPyProject,
    );
    writeFileSync(
      path.join(tmpRoot, "uv.lock"),
      readFileSync("./test/data/uv.lock", { encoding: "utf-8" }),
    );
    return tmpRoot;
  };

  it("does not throw, and still returns the locked components", async () => {
    const tmpRoot = scaffold();
    try {
      const lockFile = path.join(tmpRoot, "uv.lock");
      const retMap = await parsePyLockData(
        readFileSync(lockFile, { encoding: "utf-8" }),
        lockFile,
        path.join(tmpRoot, "pyproject.toml"),
      );
      assert.ok(retMap);
      assert.ok(retMap.pkgList.length > 0);
      assert.ok(retMap.pkgList.some((pkg) => pkg.name === "anyio"));
    } finally {
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it("records no parent ref for the unreadable member rather than an undefined one", async () => {
    const tmpRoot = scaffold();
    try {
      const lockFile = path.join(tmpRoot, "uv.lock");
      const retMap = await parsePyLockData(
        readFileSync(lockFile, { encoding: "utf-8" }),
        lockFile,
        path.join(tmpRoot, "pyproject.toml"),
      );
      // absence assertion: the old dereference produced an `undefined` parent ref and
      // pushed it into the tree; nothing may reference a missing parent.
      for (const dep of retMap.dependenciesList || []) {
        assert.ok(dep.ref, "every dependency entry must carry a ref");
        for (const on of dep.dependsOn || []) {
          assert.ok(on, "dependsOn must not contain an undefined ref");
        }
      }
    } finally {
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});

describe("parsePyLockData workspace manifest paths", () => {
  it("names the member manifest relative to the scanned directory", async () => {
    // internal:workspaceSrcFile is not rewritten by post-processing, so an
    // absolute path here would put the scanning host's layout into the BOM.
    const tmpRoot = mkdtempSync(path.join(tmpdir(), "pyproj-workspace-src-"));
    try {
      const workspaceDir = path.join(tmpRoot, "backend");
      mkdirSync(path.join(workspaceDir, "packages", "acme-lib"), {
        recursive: true,
      });
      writeFileSync(
        path.join(workspaceDir, "pyproject.toml"),
        `[project]
name = "acme-app"
version = "1.0.0"
dependencies = ["acme-lib"]

[tool.uv.workspace]
members = ["packages/*"]

[tool.uv.sources]
acme-lib = { workspace = true }
`,
      );
      writeFileSync(
        path.join(workspaceDir, "packages", "acme-lib", "pyproject.toml"),
        `[project]
name = "acme-lib"
version = "1.0.0"
dependencies = ["attrs"]
`,
      );
      const lockFile = path.join(workspaceDir, "uv.lock");
      writeFileSync(
        lockFile,
        `version = 1
requires-python = ">=3.12"

[manifest]
members = ["acme-app", "acme-lib"]

[[package]]
name = "acme-app"
version = "1.0.0"
source = { virtual = "." }
dependencies = [{ name = "acme-lib" }]

[[package]]
name = "acme-lib"
version = "1.0.0"
source = { editable = "packages/acme-lib" }
dependencies = [{ name = "attrs" }]

[[package]]
name = "attrs"
version = "25.1.0"
source = { registry = "https://pypi.org/simple" }
`,
      );
      const workspaceSrcFiles = async (options) => {
        const retMap = await parsePyLockData(
          readFileSync(lockFile, { encoding: "utf-8" }),
          lockFile,
          undefined,
          options,
        );
        const attrs = retMap.pkgList.find((pkg) => pkg.name === "attrs");
        return [
          ...new Set(
            attrs.properties
              .filter((prop) => prop.name === "internal:workspaceSrcFile")
              .map((prop) => prop.value),
          ),
        ];
      };
      assert.deepStrictEqual(await workspaceSrcFiles(), [
        path.join("packages", "acme-lib", "pyproject.toml"),
      ]);
      assert.deepStrictEqual(
        await workspaceSrcFiles({ projectRoot: tmpRoot }),
        [path.join("backend", "packages", "acme-lib", "pyproject.toml")],
      );
    } finally {
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});

describe("PEP 440 versions with reserved characters", () => {
  it("parseReqFile keeps epochs, local labels and arbitrary equality", async () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-req-pep440-"));
    try {
      const reqFile = path.join(tempDir, "requirements.txt");
      writeFileSync(
        reqFile,
        [
          "torch==2.1.0+cpu",
          "epochpkg==1!0.2.0",
          "arbitrary===1!2.0+local",
          "spaced == 3.4.5",
          "scm-app==0.1.dev3+g1234abc",
          "",
        ].join("\n"),
      );
      const pkgList = await parseReqFile(reqFile, false);
      const versions = Object.fromEntries(
        pkgList.map((p) => [p.name, p.version]),
      );
      assert.deepStrictEqual(versions, {
        torch: "2.1.0+cpu",
        epochpkg: "1!0.2.0",
        arbitrary: "1!2.0+local",
        spaced: "3.4.5",
        "scm-app": "0.1.dev3+g1234abc",
      });
      // An exact pin, spaced or not, is not a range worth recording.
      const spaced = pkgList.find((p) => p.name === "spaced");
      assert.ok(
        !(spaced.properties || []).some(
          (p) => p.name === "cdx:pypi:versionSpecifiers",
        ),
      );
    } finally {
      rmSync(tempDir, { force: true, recursive: true });
    }
  });

  it("parsePiplockData strips an arbitrary-equality pin whole", async () => {
    const deps = await parsePiplockData({
      _meta: {},
      default: {
        epochpkg: { version: "===1!0.2.0" },
        torch: { version: "==2.1.0+cpu" },
      },
    });
    assert.deepStrictEqual(
      Object.fromEntries(deps.map((p) => [p.name, p.version])),
      { epochpkg: "1!0.2.0", torch: "2.1.0+cpu" },
    );
  });

  it("parseReqFile keeps a range or wildcard out of the component version", async () => {
    const pkgList = await parseReqFile(
      "./test/data/pip-requirement-ranges/requirements.txt",
      false,
    );
    const requirementMap = Object.fromEntries(
      pkgList.map((pkg) => {
        const property = (name) =>
          (pkg.properties || []).find((p) => p.name === name)?.value;
        return [
          pkg.name,
          {
            version: pkg.version ?? null,
            specifiers: property("cdx:pypi:versionSpecifiers") ?? null,
            extras: property("cdx:pypi:extras") ?? null,
          },
        ];
      }),
    );
    assert.deepStrictEqual(requirementMap, {
      httpx: { version: null, specifiers: ">=0.27", extras: null },
      six: { version: null, specifiers: "<2.0", extras: null },
      idna: { version: null, specifiers: "!=1.5", extras: null },
      attrs: { version: null, specifiers: "~=23.1", extras: null },
      requests: { version: null, specifiers: ">=2.31,<3", extras: null },
      markupsafe: { version: null, specifiers: "(>=2.0)", extras: null },
      pytz: { version: null, specifiers: "==2024.*", extras: null },
      werkzeug: {
        version: "3.0.3",
        specifiers: "!=3.0.0,==3.0.3",
        extras: null,
      },
      flask: { version: "3.0.0", specifiers: "==3.0.0,!=3.0.1", extras: null },
      certifi: { version: "2024.2.2", specifiers: null, extras: null },
      "charset-normalizer": {
        version: "3.3.2",
        specifiers: "===3.3.2",
        extras: null,
      },
      urllib3: { version: null, specifiers: null, extras: null },
      aiohttp: { version: "3.9.5", specifiers: null, extras: "speedups" },
      uvicorn: { version: null, specifiers: ">=0.29", extras: "standard" },
      ninja: { version: "1.11.1", specifiers: null, extras: null },
    });
    // A duplicated name would otherwise be hidden by the name-keyed map.
    assert.strictEqual(
      pkgList.length,
      Object.keys(requirementMap).length,
      "each requirement must appear exactly once",
    );
  });

  it("parseSetupPyFile keeps a range out of the component version", async () => {
    const deps = await parseSetupPyFile(
      `install_requires=['colorama>=0.4.3','libsast==1.0.3']`,
    );
    const requirementMap = Object.fromEntries(
      deps.map((pkg) => {
        const property = (name) =>
          (pkg.properties || []).find((p) => p.name === name)?.value;
        return [
          pkg.name,
          {
            version: pkg.version ?? null,
            specifiers: property("cdx:pypi:versionSpecifiers") ?? null,
          },
        ];
      }),
    );
    assert.deepStrictEqual(requirementMap, {
      colorama: { version: null, specifiers: ">=0.4.3" },
      libsast: { version: "1.0.3", specifiers: null },
    });
  });

  it("parseMojoProject keeps a PEP 440 epoch", () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-mojo-epoch-"));
    try {
      const projectFile = path.join(tempDir, "mojoproject.toml");
      writeFileSync(
        projectFile,
        [
          "[project]",
          'name = "mojo-epoch"',
          'version = "0.1.0"',
          "",
          "[dependencies]",
          'epochlib = "==1!2.0"',
          "",
        ].join("\n"),
      );
      const { pkgList } = parseMojoProject(projectFile);
      const dep = pkgList.find((p) => p.name === "epochlib");
      assert.strictEqual(dep.version, "1!2.0");
    } finally {
      rmSync(tempDir, { force: true, recursive: true });
    }
  });
});

describe("requirements.txt comment parsing stays linear and preserves comments", () => {
  it("extracts inline comments into license evidence", async () => {
    const reqDir = mkdtempSync(path.join(tmpdir(), "cdxgen-req-comment-"));
    try {
      const reqFile = path.join(reqDir, "requirements.txt");
      writeFileSync(
        reqFile,
        ["flask==1.0  # MIT License", "requests==2.31.0", ""].join("\n"),
      );
      const pkgList = await parseReqFile(reqFile);
      const flask = pkgList.find((pkg) => pkg.name === "flask");
      assert.ok(flask, "flask component must be parsed");
      assert.ok(
        flask.licenses?.length,
        "the inline MIT comment must be captured as license evidence",
      );
      const requests = pkgList.find((pkg) => pkg.name === "requests");
      assert.ok(requests, "requests component must be parsed");
    } finally {
      rmSync(reqDir, { recursive: true, force: true });
    }
  });

  it("a long whitespace run without a hash is cheap (ReDoS regression)", async () => {
    const reqDir = mkdtempSync(path.join(tmpdir(), "cdxgen-req-redos-"));
    try {
      const reqFile = path.join(reqDir, "requirements.txt");
      // 200 KB of internal whitespace with no '#'. The pre-fix
      // /\\s+#(.*)$/ regex backtracked quadratically over this line
      // (~21 s per file).
      writeFileSync(reqFile, `flask==1.0\na${" ".repeat(200 * 1024)}!\n`);
      const pkgList = await parseReqFile(reqFile);
      assert.ok(Array.isArray(pkgList));
    } finally {
      rmSync(reqDir, { recursive: true, force: true });
    }
  });
});

describe("requirements.txt line parsing stays linear (ReDoS regression)", () => {
  // Each of these lines must cost time linear in its length.
  const pathologicalLines = {
    "a marker that is one long run of letters": `flask==1.0; ${"a".repeat(200 * 1024)}`,
    "a git requirement followed by a long run of hashes": `git+https://example.com/repo.git${"#".repeat(200 * 1024)}`,
    "a long name followed by a line separator": `${"a".repeat(200 * 1024)}\u2028b`,
  };
  for (const [title, line] of Object.entries(pathologicalLines)) {
    it(`${title} is cheap`, async () => {
      const reqDir = mkdtempSync(path.join(tmpdir(), "cdxgen-req-redos-"));
      try {
        const reqFile = path.join(reqDir, "requirements.txt");
        writeFileSync(reqFile, `${line}\nrequests==2.31.0\n`);
        const pkgList = await parseReqFile(reqFile);
        assert.ok(pkgList.find((pkg) => pkg.name === "requests"));
      } finally {
        rmSync(reqDir, { recursive: true, force: true });
      }
    });
  }

  it("keeps a marker without an operator as a raw token", () => {
    const run = "a".repeat(200 * 1024);
    assert.deepStrictEqual(
      parseReqEnvMarkers(`${run} and python_version >= "3.8"`),
      [
        { raw: run },
        { operator: "and" },
        { variable: "python_version", operator: ">=", value: "3.8" },
      ],
    );
  });

  it("still finds the variable after a non-letter prefix", () => {
    assert.deepStrictEqual(parseReqEnvMarkers('(os_name == "nt")'), [
      { variable: "os_name", operator: "==", value: "nt" },
    ]);
  });

  it("ends a git requirement at the first hash", async () => {
    const reqDir = mkdtempSync(path.join(tmpdir(), "cdxgen-req-egg-"));
    try {
      const reqFile = path.join(reqDir, "requirements.txt");
      writeFileSync(
        reqFile,
        "git+https://example.com/acme/lib.git#subdirectory=a#b&egg=acme-lib\n",
      );
      const pkgList = await parseReqFile(reqFile);
      assert.strictEqual(pkgList.length, 1);
      assert.strictEqual(pkgList[0].name, "acme-lib");
      assert.strictEqual(
        pkgList[0].properties.find((p) => p.name === "cdx:pypi:manifestSource")
          .value,
        "git+https://example.com/acme/lib.git",
      );
    } finally {
      rmSync(reqDir, { recursive: true, force: true });
    }
  });
});

describe("uv.lock extras and interpreter markers", () => {
  const fixture = path.join("test", "data", "brotli-exposure", "uv-extras");

  it("keeps the extra edges of a package that has no required dependencies", async () => {
    const lockFile = path.join(fixture, "uv.lock");
    const retMap = await parsePyLockData(
      readFileSync(lockFile, { encoding: "utf-8" }),
      lockFile,
      path.join(fixture, "pyproject.toml"),
    );
    const urllib3 = retMap.dependenciesList.find(
      (d) => d.ref === "pkg:pypi/urllib3@2.8.0",
    );
    assert.deepStrictEqual(urllib3?.dependsOn, [
      "pkg:pypi/brotli@1.2.0",
      "pkg:pypi/brotlicffi@1.2.0.2",
    ]);
    const byName = Object.fromEntries(retMap.pkgList.map((p) => [p.name, p]));
    // brotlicffi is only for interpreters other than CPython.
    assert.strictEqual(byName.brotlicffi.scope, "optional");
    assert.deepStrictEqual(
      byName.brotlicffi.properties.filter((p) => p.name === "cdx:pip:markers"),
      [
        {
          name: "cdx:pip:markers",
          value: "platform_python_implementation != 'CPython'",
        },
      ],
    );
    assert.notStrictEqual(byName.brotli.scope, "optional");
    // A marker that does not exclude CPython leaves the package alone.
    assert.notStrictEqual(byName.pycparser.scope, "optional");
    assert.ok(
      !byName.pycparser.properties?.some((p) => p.name === "cdx:pip:markers"),
    );
  });

  it("leaves a direct dependency alone however the manifest spells it", async () => {
    const lockFile = path.join(fixture, "uv.lock");
    const work = mkdtempSync(path.join(tmpdir(), "cdxgen-uv-direct-"));
    try {
      const manifest = path.join(work, "pyproject.toml");
      writeFileSync(
        manifest,
        readFileSync(path.join(fixture, "pyproject.toml"), "utf-8").replace(
          '"urllib3[brotli]>=2.2"',
          '"urllib3[brotli]>=2.2", "BrotliCFFI>=1.2"',
        ),
      );
      const retMap = await parsePyLockData(
        readFileSync(lockFile, { encoding: "utf-8" }),
        lockFile,
        manifest,
      );
      const brotlicffi = retMap.pkgList.find((p) => p.name === "brotlicffi");
      assert.notStrictEqual(brotlicffi.scope, "optional");
      assert.ok(
        !brotlicffi.properties?.some((p) => p.name === "cdx:pip:markers"),
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});

describe("markerExcludesCPython()", () => {
  it("decides only implementation clauses", () => {
    for (const marker of [
      "platform_python_implementation != 'CPython'",
      'platform_python_implementation == "PyPy"',
      "implementation_name == 'pypy'",
      "implementation_name != 'cpython' and sys_platform == 'linux'",
      "platform_python_implementation == 'PyPy' or implementation_name == 'graalpy'",
    ]) {
      assert.ok(markerExcludesCPython(marker), marker);
    }
    for (const marker of [
      "platform_python_implementation == 'CPython'",
      "implementation_name != 'PyPy'",
      "sys_platform == 'win32'",
      "platform_python_implementation != 'CPython' or sys_platform == 'linux'",
      "(platform_python_implementation != 'CPython')",
      "",
      undefined,
    ]) {
      assert.ok(!markerExcludesCPython(marker), `${marker}`);
    }
  });

  it("decides a marker with a long whitespace run", () => {
    // 200 KB of whitespace that no operator follows, and an operator that
    // follows such a run.
    const filler = " ".repeat(200 * 1024);
    assert.ok(!markerExcludesCPython(`python_version >= '3.9${filler}'`));
    assert.ok(
      markerExcludesCPython(
        `implementation_name != 'cpython'${filler}and sys_platform == 'linux'`,
      ),
    );
  });
});

describe("parsePyLockData() without pyproject.toml", () => {
  it("reads a uv workspace lock file that sits alone in its directory", async () => {
    // no pyproject.toml next to the lock, so there is no project to hold
    // the workspace members
    const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-uv-lock-only-"));
    const lockFile = path.join(tmpDir, "uv.lock");
    writeFileSync(
      lockFile,
      readFileSync("./test/data/uv-workspace.lock", { encoding: "utf-8" }),
    );
    const consoleLogStub = sinon.stub(console, "log");
    let retMap;
    try {
      retMap = await parsePyLockData(
        readFileSync(lockFile, { encoding: "utf-8" }),
        lockFile,
        undefined,
      );
    } finally {
      consoleLogStub.restore();
      rmSync(tmpDir, { recursive: true, force: true });
    }
    assert.ok(retMap.pkgList.length > 0, "the locked packages are read");
    assert.strictEqual(retMap.parentComponent, undefined);
    const messages = consoleLogStub
      .getCalls()
      .map((call) => String(call.args[0]));
    assert.ok(
      !messages.some((message) => message.includes("specified in undefined")),
      "no warning names an undefined pyproject.toml",
    );
    assert.deepStrictEqual(
      messages.filter((message) => message.includes("workspace")),
      [
        `The workspace members in ${lockFile} are read without a pyproject.toml, so there is no project to list them under.`,
      ],
      "one message for the lock file",
    );
  });
});

describe("parsePyProjectTomlFile() dependency groups", () => {
  it("records each group once per package and bounds the groups per name", async () => {
    // Every locked version of a package receives one cdx:pyproject:group
    // property per recorded group.
    const tmpDir = mkdtempSync(path.join(tmpdir(), "pyproject-groups-"));
    try {
      writeFileSync(
        path.join(tmpDir, "pyproject.toml"),
        `[project]
name = "app"
version = "1.0"

[dependency-groups]
dev = ["a", "a>=1", "b"]
${"x".repeat(200)} = ["a"]
${Array.from({ length: 100 }, (_, i) => `g${i} = ["a"]`).join("\n")}
`,
      );
      const lockFile = path.join(tmpDir, "uv.lock");
      writeFileSync(
        lockFile,
        `version = 1
${Array.from(
  { length: 50 },
  (_, i) => `[[package]]
name = "a"
version = "${i}"
`,
).join("\n")}
[[package]]
name = "b"
version = "1"
`,
      );
      const { groupDepsKeys } = parsePyProjectTomlFile(
        path.join(tmpDir, "pyproject.toml"),
      );
      assert.deepStrictEqual(groupDepsKeys.b, ["dev"]);
      assert.strictEqual(groupDepsKeys.a.length, 32);
      assert.strictEqual(groupDepsKeys.a[0], "dev");
      assert.strictEqual(groupDepsKeys.a.filter((g) => g === "dev").length, 1);
      assert.ok(!groupDepsKeys.a.some((g) => g.length > 128));
      const retMap = await parsePyLockData(
        readFileSync(lockFile, { encoding: "utf-8" }),
        lockFile,
        path.join(tmpDir, "pyproject.toml"),
      );
      const groupProps = retMap.pkgList.flatMap((p) =>
        p.properties.filter((prop) => prop.name === "cdx:pyproject:group"),
      );
      assert.strictEqual(groupProps.length, 50 * 32 + 1);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("records a dependency source only when it is a string of usable length", () => {
    const tmpDir = mkdtempSync(path.join(tmpdir(), "pyproject-sources-"));
    try {
      writeFileSync(
        path.join(tmpDir, "pyproject.toml"),
        `[project]
name = "app"
version = "1.0"

[tool.uv.sources]
short = { git = "https://git.example/short.git" }
long = { git = "https://git.example/${"x".repeat(5000)}" }
numeric = { git = 5 }
constructor = { path = "../libs/constructor" }

[dependency-groups]
dev = ["constructor"]
`,
      );
      const { dependencySourceMap, groupDepsKeys } = parsePyProjectTomlFile(
        path.join(tmpDir, "pyproject.toml"),
      );
      assert.deepStrictEqual(Object.keys(dependencySourceMap).sort(), [
        "constructor",
        "short",
      ]);
      assert.deepStrictEqual(groupDepsKeys.constructor, ["dev"]);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("parsePyLockData() [metadata.files] of a name locked more than once", () => {
  const fileNames = (pkg) => (pkg.components || []).map((c) => c.name);

  it("gives each poetry version only its own files", async () => {
    const retMap = await parsePyLockData(
      `[[package]]
name = "numpy"
version = "1.24.0"

[[package]]
name = "numpy"
version = "1.26.4"

[[package]]
name = "python-dateutil"
version = "2.8.2"

[[package]]
name = "python-dateutil"
version = "2.9.0"

[metadata]
lock-version = "1.1"
[metadata.files]
numpy = [
  {file = "numpy-1.24.0-cp39-cp39-manylinux.whl", hash = "sha256:aa"},
  {file = "numpy-1.24.0.tar.gz", hash = "sha256:bb"},
  {file = "numpy-1.26.4-cp312-cp312-win_amd64.whl", hash = "sha256:cc"},
  {file = "numpy-1.26.4.tar.gz", hash = "sha256:dd"},
  {file = "numpy-1.26.4-1.24.0-1.26.4.whl", hash = "sha256:ee"},
]
python-dateutil = [
  {file = "python_dateutil-2.8.2-py2.py3-none-any.whl", hash = "sha256:ff"},
  {file = "python-dateutil-2.8.2.tar.gz", hash = "sha256:00"},
  {file = "python_dateutil-2.9.0.tar.gz", hash = "sha256:11"},
]
`,
      "poetry.lock",
      undefined,
    );
    assert.deepStrictEqual(retMap.pkgList.map(fileNames), [
      ["numpy-1.24.0-cp39-cp39-manylinux.whl", "numpy-1.24.0.tar.gz"],
      ["numpy-1.26.4-cp312-cp312-win_amd64.whl", "numpy-1.26.4.tar.gz"],
      [
        "python_dateutil-2.8.2-py2.py3-none-any.whl",
        "python-dateutil-2.8.2.tar.gz",
      ],
      ["python_dateutil-2.9.0.tar.gz"],
    ]);
  });

  it("reads the version of a long sdist name", async () => {
    const longName = `${"a-".repeat(50000)}1.0.tar.gz`;
    const retMap = await parsePyLockData(
      `[[package]]
name = "a"
version = "1.0"

[[package]]
name = "a"
version = "2.0"

[metadata]
lock-version = "1.1"
[metadata.files]
a = [
  {file = "${longName}", hash = "sha256:aa"},
  {file = "a-2.0.tar.gz", hash = "sha256:bb"},
]
`,
      "poetry.lock",
      undefined,
    );
    assert.deepStrictEqual(retMap.pkgList.map(fileNames), [
      [longName],
      ["a-2.0.tar.gz"],
    ]);
  });

  it("does not copy one list onto every version or repeat of a name", async () => {
    let lockData = "";
    for (let i = 0; i < 50; i++) {
      lockData += `[[package]]\nname = "a"\nversion = "${i}"\n\n`;
      lockData += `[[package]]\nname = "b"\nversion = "0"\n\n`;
    }
    lockData += "[metadata]\n[metadata.files]\na = [\n";
    for (let i = 0; i < 50; i++) {
      lockData += `  {file = "f${i}"},\n`;
    }
    lockData += ']\n"b 0" = [\n';
    for (let i = 0; i < 50; i++) {
      lockData += `  {file = "b-0-${i}.whl"},\n`;
    }
    lockData += "]\n";
    const retMap = await parsePyLockData(lockData, "pdm.lock", undefined);
    const fileComponents = retMap.pkgList.reduce(
      (count, pkg) => count + fileNames(pkg).length,
      0,
    );
    assert.strictEqual(fileComponents, 50);
  });
});

describe("parsePyLockData() with several lock files beside one pyproject.toml", () => {
  it("parses the manifest and expands its workspace patterns once", async () => {
    const tmpDir = mkdtempSync(path.join(tmpdir(), "pyproject-cache-"));
    try {
      writeFileSync(
        path.join(tmpDir, "pyproject.toml"),
        `[project]
name = "cache-app"
version = "1.0"
dependencies = ["six"]

[tool.uv.workspace]
members = ["packages/*"]
`,
      );
      mkdirSync(path.join(tmpDir, "packages", "member"), { recursive: true });
      writeFileSync(
        path.join(tmpDir, "packages", "member", "pyproject.toml"),
        `[project]
name = "cache-member"
version = "0.1"
`,
      );
      const lockText = `lock-version = "1.0"
created-by = "poku"

[[packages]]
name = "six"
version = "1.16.0"
`;
      const lockFiles = ["pylock.one.toml", "pylock.two.toml"].map((name) => {
        const lockFile = path.join(tmpDir, name);
        writeFileSync(lockFile, lockText);
        return lockFile;
      });
      const { parseToml: realParseToml } = await import("../core/toml.js");
      const parsedManifests = [];
      const { parsePyLockData: parsePyLockDataCounted } = await esmock(
        "./parsers-python.js",
        {
          "../core/toml.js": {
            parseToml: (text) => {
              if (text.includes("[project]")) {
                parsedManifests.push(
                  text.includes("cache-app") ? "app" : "member",
                );
              }
              return realParseToml(text);
            },
          },
        },
      );
      const options = {
        pyProjectCache: new Map(),
        workspaceFilesCache: new Map(),
      };
      const results = [];
      for (const lockFile of lockFiles) {
        results.push(
          await parsePyLockDataCounted(
            readFileSync(lockFile, "utf-8"),
            lockFile,
            undefined,
            options,
          ),
        );
      }
      assert.deepStrictEqual(parsedManifests.sort(), ["app", "member"]);
      assert.strictEqual(options.workspaceFilesCache.size, 1);
      // Each call gets its own parent component to add to.
      assert.notStrictEqual(
        results[0].parentComponent,
        results[1].parentComponent,
      );
      for (const retMap of results) {
        assert.strictEqual(retMap.parentComponent.name, "cache-app");
        assert.strictEqual(retMap.parentComponent.components.length, 0);
        assert.strictEqual(
          retMap.parentComponent.properties.filter(
            (prop) => prop.name === "cdx:pylock:created_by",
          ).length,
          1,
        );
        assert.deepStrictEqual(
          retMap.pkgList.map((pkg) => pkg.name),
          ["six"],
        );
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("parsePyLockData() keeps lock file credentials out of the BOM", () => {
  it("cleans pylock properties, artifact urls and external references", async () => {
    const commit = "0123456789abcdef0123456789abcdef01234567";
    const retMap = await parsePyLockData(
      `lock-version = "1.0"
created-by = "example-locker"

[tool.example-locker]
index-url = "https://ci-bot:idx-secret@pkgs.example.com/simple"

[[packages]]
name = "internal-sdk"
version = "1.0.0"
index = "https://pkgs.example.com/simple/?token=qry-secret"

[[packages.wheels]]
name = "internal_sdk-1.0.0-py3-none-any.whl"
url = "https://files.example.com/internal_sdk-1.0.0-py3-none-any.whl?X-Amz-Signature=sig-secret"
hashes = { sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" }

[packages.sdist]
name = "internal_sdk-1.0.0.tar.gz"
url = "https://bot:sdist-secret@files.example.com/internal_sdk-1.0.0.tar.gz"

[packages.tool.example-locker]
upload-token = "upl-secret"

[[packages]]
name = "vcs-lib"
version = "2.0.0"

[packages.vcs]
type = "git"
url = "https://x:vcs-secret@git.example.com/vcs-lib.git#${commit}"
commit-id = "${commit}"
`,
      "pylock.toml",
      undefined,
    );
    const serialized = JSON.stringify(retMap);
    for (const secret of [
      "idx-secret",
      "qry-secret",
      "sig-secret",
      "sdist-secret",
      "upl-secret",
      "vcs-secret",
    ]) {
      assert.ok(!serialized.includes(secret), secret);
    }
    const sdk = retMap.pkgList.find((pkg) => pkg.name === "internal-sdk");
    assert.deepStrictEqual(
      sdk.externalReferences.map((ref) => ref.url).sort(),
      [
        "https://files.example.com/internal_sdk-1.0.0-py3-none-any.whl",
        "https://files.example.com/internal_sdk-1.0.0.tar.gz",
      ],
    );
    const vcsLib = retMap.pkgList.find((pkg) => pkg.name === "vcs-lib");
    assert.deepStrictEqual(
      vcsLib.externalReferences.map((ref) => [ref.type, ref.url]),
      [["vcs", `https://git.example.com/vcs-lib.git#${commit}`]],
    );
    assert.ok(serialized.includes(commit));
  });
});

describe("parsePyLockData() with repeated uv entries", () => {
  const workspaceTree = (members, memberDirs = ["m"]) => {
    const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-uv-repeat-"));
    for (const dir of memberDirs) {
      mkdirSync(path.join(tmpDir, dir));
    }
    writeFileSync(
      path.join(tmpDir, "pyproject.toml"),
      `[project]\nname = "root"\nversion = "1"\n[tool.uv.workspace]\nmembers = ${JSON.stringify(members)}\n`,
    );
    writeFileSync(
      path.join(tmpDir, memberDirs[0], "pyproject.toml"),
      '[project]\nname = "my_lib"\nversion = "1"\ndependencies = ["x"]\n',
    );
    return tmpDir;
  };
  const workspaceRefsOf = (pkg) =>
    pkg.properties.filter((p) => p.name === "internal:workspaceRef");

  it("lists a workspace member once however often it is named", async () => {
    // the same member directory, repeated and matched by a second pattern
    const tmpDir = workspaceTree(["m", "m", "./m"]);
    const lockFile = path.join(tmpDir, "uv.lock");
    // the same member, repeated, nested and under both of its spellings
    const lockData =
      'version = 1\n[manifest]\nmembers = ["my-lib", "my-lib", "my_lib", ["my-lib"], ["my-lib"]]\n[[package]]\nname = "x"\nversion = "1"\n';
    writeFileSync(lockFile, lockData);
    let retMap;
    try {
      retMap = await parsePyLockData(lockData, lockFile, undefined);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
    assert.deepStrictEqual(
      retMap.parentComponent.components.map((c) => c.name),
      ["my_lib"],
    );
    const xPkg = retMap.pkgList.find((p) => p.name === "x");
    assert.deepStrictEqual(workspaceRefsOf(xPkg), [
      { name: "internal:workspaceRef", value: "pkg:pypi/my-lib@1" },
    ]);
    assert.deepStrictEqual(
      retMap.parentComponent.components[0].properties.filter(
        (p) => p.name === "internal:is_workspace",
      ).length,
      1,
    );
  });

  it("reads a member once when several links lead to its directory", async () => {
    if (process.platform === "win32") {
      return;
    }
    const tmpDir = workspaceTree(["m*"]);
    for (let index = 1; index <= 5; index++) {
      symlinkSync("m", path.join(tmpDir, `m${index}`));
    }
    const lockFile = path.join(tmpDir, "uv.lock");
    const lockData = 'version = 1\n[[package]]\nname = "x"\nversion = "1"\n';
    writeFileSync(lockFile, lockData);
    let retMap;
    try {
      retMap = await parsePyLockData(lockData, lockFile, undefined);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
    assert.deepStrictEqual(
      workspaceRefsOf(retMap.pkgList.find((p) => p.name === "x")).length,
      1,
    );
  });

  it("hands the workspace properties to a dependency once however often it is listed", async () => {
    const tmpDir = workspaceTree(["m"]);
    const lockFile = path.join(tmpDir, "uv.lock");
    const lockData = `version = 1\n[[package]]\nname = "a"\nversion = "1"\n[[package]]\nname = "x"\nversion = "1"\ndependencies = [${'{ name = "a" }, '.repeat(200)}]\n`;
    writeFileSync(lockFile, lockData);
    let retMap;
    try {
      retMap = await parsePyLockData(lockData, lockFile, undefined);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
    const aPkg = retMap.pkgList.find((p) => p.name === "a");
    assert.strictEqual(workspaceRefsOf(aPkg).length, 1);
    assert.deepStrictEqual(
      retMap.dependenciesList.find((d) => d.ref === "pkg:pypi/x@1").dependsOn,
      ["pkg:pypi/a@1"],
    );
  });
});

describe("parsePyProjectManifestDependencies", () => {
  const manifestDir = path.join(
    path.dirname(fileURLToPath(import.meta.url)),
    "..",
    "..",
    "test",
    "data",
    "pyproject-manifest-only",
  );
  const manifestFile = path.join(manifestDir, "pyproject.toml");

  it("records the declared requirements as external components", () => {
    const result = parsePyProjectManifestDependencies(
      manifestFile,
      "pkg:pypi/acme-manifest-only-app@1.4.2",
    );
    const byName = (name) =>
      result.components.find((c) => c.name === name) ||
      result.components.find((c) => c.name === name.replaceAll("_", "-"));
    // A plain dependency is required, ranged only through the property, and
    // provided by the environment rather than bundled with the product.
    const requests = byName("requests");
    assert.strictEqual(requests?.scope, "required");
    assert.strictEqual(requests?.isExternal, true);
    assert.strictEqual(requests?.type, "library");
    assert.strictEqual(requests?.version, undefined);
    assert.ok(requests?.purl.startsWith("pkg:pypi/requests"), requests?.purl);
    assert.ok(
      (requests?.properties || []).some(
        (p) =>
          p.name === "cdx:pypi:declaredVersionRange" &&
          p.value === "requests>=2.0",
      ),
      JSON.stringify(requests?.properties),
    );
    assert.strictEqual(byName("flask")?.scope, "required");
    // An optional-dependencies group is optional.
    assert.strictEqual(byName("pytest")?.scope, "optional");
    // The root's dependency graph lists the declared components.
    assert.deepStrictEqual(result.dependencies, [
      {
        ref: "pkg:pypi/acme-manifest-only-app@1.4.2",
        dependsOn: ["pkg:pypi/flask", "pkg:pypi/pytest", "pkg:pypi/requests"],
      },
    ]);
  });

  it("keeps the extras and the marker in the property of the base package", () => {
    const result = parsePyProjectManifestDependencies(
      manifestFile,
      "pkg:pypi/acme-manifest-only-app@1.4.2",
    );
    const requestsEntries = result.components.filter(
      (c) => c.name === "requests",
    );
    // One component per declaration; the caller's trim merges them.
    assert.strictEqual(requestsEntries.length, 2);
    const markerEntry = requestsEntries.find((c) => c.scope === "optional");
    assert.ok(
      (markerEntry?.properties || []).some(
        (p) =>
          p.name === "cdx:pypi:declaredVersionRange" &&
          p.value === "requests[security]>=2.0; python_version<'3.11'",
      ),
      JSON.stringify(markerEntry?.properties),
    );
  });

  it("returns empty lists for a manifest that does not parse", () => {
    const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pyproj-"));
    try {
      const badFile = path.join(tmpDir, "pyproject.toml");
      writeFileSync(badFile, "[project\nname = broken");
      const result = parsePyProjectManifestDependencies(badFile, "pkg:pypi/x");
      assert.deepStrictEqual(result.components, []);
      assert.deepStrictEqual(result.dependencies, []);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("drops entries that name a module of the standard library", () => {
    const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pyproj-"));
    try {
      const manifestFile = path.join(tmpDir, "pyproject.toml");
      writeFileSync(
        manifestFile,
        '[project]\nname = "x"\ndependencies = ["os", "typing-extensions>=4.0"]\n',
      );
      const result = parsePyProjectManifestDependencies(manifestFile, null);
      assert.deepStrictEqual(
        result.components.map((c) => c.name),
        ["typing-extensions"],
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("records poetry entries and skips the interpreter key", () => {
    const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pyproj-"));
    try {
      const manifestFile = path.join(tmpDir, "pyproject.toml");
      writeFileSync(
        manifestFile,
        [
          "[tool.poetry]",
          'name = "x"',
          "[tool.poetry.dependencies]",
          'python = "^3.10"',
          'click = "^8.1"',
          'requests = { version = "^2.0", optional = true }',
          'urlLib = { git = "https://github.com/acme/url-lib.git", tag = "v1.0" }',
          "[tool.poetry.group.dev.dependencies]",
          'pytest = "^7.0"',
        ].join("\n"),
      );
      const result = parsePyProjectManifestDependencies(manifestFile, null);
      const byName = (name) => result.components.find((c) => c.name === name);
      assert.strictEqual(byName("python"), undefined);
      assert.strictEqual(byName("click")?.scope, "required");
      assert.strictEqual(byName("requests")?.scope, "optional");
      assert.deepStrictEqual(
        (byName("requests")?.properties || []).find(
          (p) => p.name === "cdx:pypi:declaredVersionRange",
        )?.value,
        "^2.0",
      );
      // A group without the optional flag installs with the project, so its
      // entries are required
      assert.strictEqual(byName("pytest")?.scope, "required");
      assert.strictEqual(byName("urlLib")?.scope, "required");
      assert.ok(
        (byName("urlLib")?.properties || []).some(
          (p) => p.value === "https://github.com/acme/url-lib.git",
        ),
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("reads the optional flag of the poetry group table", () => {
    const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pyproj-"));
    try {
      const manifestFile = path.join(tmpDir, "pyproject.toml");
      writeFileSync(
        manifestFile,
        [
          "[tool.poetry]",
          'name = "x"',
          "[tool.poetry.group.main.dependencies]",
          'requests = "^2.0"',
          'shim = { version = "^1.0", optional = true }',
          "[tool.poetry.group.dev]",
          "optional = true",
          "[tool.poetry.group.dev.dependencies]",
          'pytest = "^7.0"',
          "[tool.poetry.group.lint.dependencies]",
          'ruff = ">=0.4"',
        ].join("\n"),
      );
      const result = parsePyProjectManifestDependencies(manifestFile, null);
      const byName = (name) => result.components.find((c) => c.name === name);
      // The default main group installs with poetry install
      assert.strictEqual(byName("requests")?.scope, "required");
      // An entry-level optional still wins inside a non-optional group
      assert.strictEqual(byName("shim")?.scope, "optional");
      // A group marked optional installs only on demand
      assert.strictEqual(byName("pytest")?.scope, "optional");
      // A group without the flag is required, whatever its name
      assert.strictEqual(byName("ruff")?.scope, "required");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("cleans the credentials of a poetry git or url source", () => {
    const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-pyproj-"));
    try {
      const manifestFile = path.join(tmpDir, "pyproject.toml");
      writeFileSync(
        manifestFile,
        [
          "[tool.poetry]",
          'name = "x"',
          "[tool.poetry.dependencies]",
          'private = { git = "https://ci-token:ghp_abc123@github.com/acme/lib.git", branch = "main" }',
          'mirror = { url = "https://user:pass@example.com/pkg.tar.gz?token=secret" }',
        ].join("\n"),
      );
      const result = parsePyProjectManifestDependencies(manifestFile, null);
      const byName = (name) => result.components.find((c) => c.name === name);
      const rangeOf = (name) =>
        (byName(name)?.properties || []).find(
          (p) => p.name === "cdx:pypi:declaredVersionRange",
        )?.value;
      assert.strictEqual(rangeOf("private"), "https://github.com/acme/lib.git");
      assert.strictEqual(rangeOf("mirror"), "https://example.com/pkg.tar.gz");
      assert.ok(
        !JSON.stringify(result).includes("ghp_abc123"),
        "a credential reached the declared components",
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("parseSetupCfgManifestDependencies", () => {
  it("records install_requires and extras_require entries", () => {
    const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-setupcfg-"));
    try {
      const setupCfgFile = path.join(tmpDir, "setup.cfg");
      writeFileSync(
        setupCfgFile,
        [
          "[metadata]",
          "name = acme-setupcfg-app",
          "version = 2.3.0",
          "",
          "[options]",
          "install_requires =",
          "    requests>=2.0",
          "    flask",
          "",
          "[options.extras_require]",
          "test =",
          "    pytest>=7.0,<9.0",
        ].join("\n"),
      );
      const result = parseSetupCfgManifestDependencies(
        setupCfgFile,
        "pkg:pypi/acme-setupcfg-app@2.3.0",
      );
      const byName = (name) => result.components.find((c) => c.name === name);
      assert.strictEqual(result.name, "acme-setupcfg-app");
      assert.strictEqual(result.version, "2.3.0");
      assert.strictEqual(byName("requests")?.scope, "required");
      assert.strictEqual(byName("flask")?.scope, "required");
      assert.strictEqual(byName("pytest")?.scope, "optional");
      assert.ok(
        (byName("pytest")?.properties || []).some(
          (p) => p.value === "pytest>=7.0,<9.0",
        ),
      );
      assert.deepStrictEqual(result.dependencies, [
        {
          ref: "pkg:pypi/acme-setupcfg-app@2.3.0",
          dependsOn: ["pkg:pypi/flask", "pkg:pypi/pytest", "pkg:pypi/requests"],
        },
      ]);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("ignores an identity setuptools would have to evaluate", () => {
    const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-setupcfg-"));
    try {
      const setupCfgFile = path.join(tmpDir, "setup.cfg");
      writeFileSync(
        setupCfgFile,
        "[metadata]\nname = attr: acme.__version__\nversion = file: VERSION\n",
      );
      const result = parseSetupCfgManifestDependencies(setupCfgFile, null);
      assert.strictEqual(result.name, undefined);
      assert.strictEqual(result.version, undefined);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

const lockHex = (char, length = 64) => char.repeat(length);
const referencesByPurl = async (lockData) => {
  const { pkgList } = await parsePyLockData(lockData, "");
  return new Map(
    pkgList.map((pkg) => [
      pkg.purl,
      (pkg.externalReferences || []).map(({ url, hashes }) => [
        url.split("/").pop(),
        hashes?.map((h) => `${h.alg}:${h.content}`),
      ]),
    ]),
  );
};

it("parsePyLockData records uv.lock hashes on the reference of each file", async () => {
  const references = await referencesByPurl(`
version = 1

[[package]]
name = "forked"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://h/forked-1.0.tar.gz", hash = "sha256:${lockHex("A")}" }
wheels = [
  { url = "https://h/forked-1.0-py3-none-any.whl", hash = "blake2b:${lockHex("b")}" },
  { url = "https://h/forked-1.0-nohash.whl" },
  { url = "https://h/forked-1.0-bad.whl", hash = "sha256:abc" },
]

[[package]]
name = "forked"
version = "2.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://h/forked-2.0.tar.gz", hash = "sha512:${lockHex("c", 128)}" }

[[package]]
name = "direct-sdist"
version = "1.0"
source = { url = "https://h/direct-sdist-1.0.tar.gz" }
sdist = { hash = "sha256:${lockHex("d")}" }

[[package]]
name = "direct-wheel"
version = "1.0"
source = { url = "https://u:secret@h/direct_wheel-1.0-py3-none-any.whl" }
wheels = [{ url = "https://u:secret@h/direct_wheel-1.0-py3-none-any.whl", hash = "sha256:${lockHex("e")}" }]

[[package]]
name = "local"
version = "1.0"
source = { path = "local-1.0.tar.gz" }
sdist = { hash = "sha256:${lockHex("f")}" }
`);
  assert.deepStrictEqual(references.get("pkg:pypi/forked@1.0"), [
    ["forked-1.0.tar.gz", [`SHA-256:${lockHex("a")}`]],
    ["forked-1.0-py3-none-any.whl", [`BLAKE2b-256:${lockHex("b")}`]],
    ["forked-1.0-nohash.whl", undefined],
    ["forked-1.0-bad.whl", undefined],
  ]);
  assert.deepStrictEqual(references.get("pkg:pypi/forked@2.0"), [
    ["forked-2.0.tar.gz", [`SHA-512:${lockHex("c", 128)}`]],
  ]);
  assert.deepStrictEqual(references.get("pkg:pypi/direct-sdist@1.0"), [
    ["direct-sdist-1.0.tar.gz", [`SHA-256:${lockHex("d")}`]],
  ]);
  const directWheel = references.get("pkg:pypi/direct-wheel@1.0");
  assert.strictEqual(directWheel.length, 2);
  for (const [fileName, hashes] of directWheel) {
    assert.strictEqual(fileName, "direct_wheel-1.0-py3-none-any.whl");
    assert.deepStrictEqual(hashes, [`SHA-256:${lockHex("e")}`]);
  }
  assert.deepStrictEqual(references.get("pkg:pypi/local@1.0"), []);
  assert.ok(!JSON.stringify([...references]).includes("secret"));
});

it("parsePyLockData records pylock.toml hashes on archive, sdist and wheel references", async () => {
  const references = await referencesByPurl(`
lock-version = "1.0"
created-by = "test"

[[packages]]
name = "a"
version = "1.0"
sdist = { url = "https://h/a-1.0.tar.gz", hashes = { sha256 = "${lockHex("a")}", md5 = "${lockHex("b", 32)}" } }
wheels = [{ url = "https://h/a-1.0-py3-none-any.whl", hashes = { sha-256 = "${lockHex("c")}", sha224 = "${lockHex("d", 56)}" } }]

[[packages]]
name = "b"
version = "1.0"
archive = { url = "https://h/b-1.0.zip", hashes = { sha3_512 = "${lockHex("e", 128)}" } }
`);
  assert.deepStrictEqual(references.get("pkg:pypi/a@1.0"), [
    ["a-1.0.tar.gz", [`MD5:${lockHex("b", 32)}`, `SHA-256:${lockHex("a")}`]],
    ["a-1.0-py3-none-any.whl", [`SHA-256:${lockHex("c")}`]],
  ]);
  assert.deepStrictEqual(references.get("pkg:pypi/b@1.0"), [
    ["b-1.0.zip", [`SHA3-512:${lockHex("e", 128)}`]],
  ]);
});

it("parsePyLockData records poetry and pdm hashes where a reference exists", async () => {
  const references = await referencesByPurl(`
[[package]]
name = "from-url"
version = "1.0"
files = [{ file = "from-url-1.0.tar.gz", hash = "sha256:${lockHex("a")}" }]

[package.source]
type = "url"
url = "https://h/from-url-1.0.tar.gz"

[[package]]
name = "from-index"
version = "1.0"
files = [{ file = "from_index-1.0.tar.gz", hash = "sha256:${lockHex("b")}" }]

[package.source]
type = "legacy"
url = "https://index.example/simple"

[[package]]
name = "old-poetry"
version = "1.0"

[package.source]
type = "url"
url = "https://h/old-poetry-1.0.tar.gz"

[[package]]
name = "old-pdm"
version = "1.0"

[metadata.files]
old-poetry = [{ file = "old-poetry-1.0.tar.gz", hash = "sha1:${lockHex("c", 40)}" }]
"old-pdm 1.0" = [{ url = "https://h/old-pdm-1.0.tar.gz", hash = "sha256:${lockHex("d")}" }]
`);
  assert.deepStrictEqual(references.get("pkg:pypi/from-url@1.0"), [
    ["from-url-1.0.tar.gz", [`SHA-256:${lockHex("a")}`]],
  ]);
  assert.deepStrictEqual(references.get("pkg:pypi/from-index@1.0"), [
    ["simple", undefined],
  ]);
  assert.deepStrictEqual(references.get("pkg:pypi/old-poetry@1.0"), [
    ["old-poetry-1.0.tar.gz", [`SHA-1:${lockHex("c", 40)}`]],
  ]);
  assert.deepStrictEqual(references.get("pkg:pypi/old-pdm@1.0"), [
    ["old-pdm-1.0.tar.gz", [`SHA-256:${lockHex("d")}`]],
  ]);
});

it("parsePyLockData names the algorithms of lock file components the CycloneDX way", async () => {
  const { pkgList } = await parsePyLockData(
    `
[[package]]
name = "a"
version = "1.0"

[metadata.files]
a = [
  { file = "a-1.0.tar.gz", hash = "sha1:${lockHex("a", 40)}" },
  { file = "a-1.0.zip", hash = "md5:${lockHex("b", 32)}" },
  { file = "a-1.0.tar.bz2", hash = "sha3_256:${lockHex("c")}" },
  { file = "a-1.0.tar.xz", hash = "sha224:${lockHex("d", 56)}" },
]
`,
    "poetry.lock",
  );
  assert.deepStrictEqual(
    pkgList[0].components.map((c) => c.hashes?.[0].alg),
    ["SHA-1", "MD5", "SHA3-256", undefined],
  );
});

describe("parseReqFile() reads lines the way pip does", () => {
  const digest = (character) => character.repeat(64);
  const read = async (content, files = {}, scan = undefined) => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-req-pip-"));
    try {
      for (const [name, text] of Object.entries({
        ...files,
        "requirements.txt": content,
      })) {
        mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
        writeFileSync(path.join(dir, name), text);
      }
      const deps = await parseReqFile(
        path.join(dir, "requirements.txt"),
        false,
        undefined,
        scan,
      );
      return deps.map((dep) => ({
        ...dep,
        file: path
          .relative(dir, dep.evidence.identity.methods[0].value)
          .replaceAll("\\", "/"),
      }));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const pins = (deps) =>
    deps.map(({ name, version }) => (version ? `${name}==${version}` : name));
  const property = (dep, name) =>
    dep.properties.find((prop) => prop.name === name)?.value;

  it("keeps a standard library name that means a distribution", async () => {
    assert.deepStrictEqual(
      pins(
        await read(
          [
            "setuptools==69.5.1",
            "pip",
            "argparse",
            "enum>=0.4",
            "json[fast]",
            'os ; python_version < "3"',
            `sys --hash=sha256:${digest("a")}`,
            "typing @ https://example.com/typing-3.7.whl",
            "asyncio==3.4.3",
          ].join("\n"),
        ),
      ),
      [
        "setuptools==69.5.1",
        "pip",
        "argparse",
        "enum",
        "json",
        "os",
        "sys",
        "typing",
        "asyncio==3.4.3",
      ],
    );
    assert.deepStrictEqual(await read("os\nsys\njson\nJSON\nre  # MIT\n"), []);
  });

  it("applies the same rule to declared dependencies", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-req-declared-"));
    try {
      const file = path.join(dir, "pyproject.toml");
      writeFileSync(
        file,
        `[project]\nname = "x"\ndependencies = ["os", "json", "setuptools>=60", "argparse", "sys==1.0"]\n`,
      );
      assert.deepStrictEqual(
        parsePyProjectManifestDependencies(file).components.map((c) => c.name),
        ["setuptools", "argparse", "sys"],
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("joins continuations without a space and never into a comment", async () => {
    assert.deepStrictEqual(
      pins(
        await read(
          "flask==3.0.\\\n3\n# built in C:\\\nidna==3.7\nsix==1.16.0 \\ # x\n",
        ),
      ),
      ["flask==3.0.3", "idna==3.7", "six==1.16.0"],
    );
  });

  it("splits lines at every line end pip knows", async () => {
    assert.deepStrictEqual(pins(await read("a==1\rb==2\r\nc==3\u2028d==4\n")), [
      "a==1",
      "b==2",
      "c==3",
      "d==4",
    ]);
  });

  it("reads a hash in every form of the option", async () => {
    const [dep] = await read(
      `a==1 --hash sha256:${digest("a")} --hash "sha256:${digest("b")}" \\\n  --has=sha256:${digest("c")}\t--hash=sha512:${digest("d")}${digest("d")}\n`,
    );
    assert.deepStrictEqual(dep.version, "1");
    assert.deepStrictEqual(
      dep.hashes.map(({ alg, content }) => `${alg}:${content[0]}`),
      ["SHA-256:a", "SHA-256:b", "SHA-256:c", "SHA-512:d"],
    );
    const [invalid] = await read(
      "a==1 --hash=sha256:abc --hash=constructor:ab --hash=nothing\n",
    );
    assert.strictEqual(invalid.version, "1");
    assert.strictEqual(invalid.hashes, undefined);
  });

  it("keeps the requirement before any option, and no option text", async () => {
    const deps = await read(
      [
        "chardet==5.2.0 -C KEY=sekret",
        'certifi==2024.2.2 ; python_version > "3" --config-settings "TOKEN=sekret"',
        'idna==3.7 ; python_version > "3"--config-settings TOKEN=sekret',
        `six==1.16.0 --hash=sha256:${digest("a")} --config-settings "A=sekret`,
        "attrs==23.1.0 --no-such-option sekret",
        "numpy==1.0 -Z",
        "tab==1.0\t--config-settings A=sekret",
      ].join("\n"),
    );
    assert.deepStrictEqual(pins(deps), [
      "chardet==5.2.0",
      "certifi==2024.2.2",
      "idna==3.7",
      "six==1.16.0",
      "attrs==23.1.0",
      "numpy==1.0",
      "tab==1.0",
    ]);
    assert.strictEqual(
      property(deps[1], "cdx:pip:markers"),
      'python_version > "3"',
    );
    assert.strictEqual(property(deps[2], "cdx:pip:markers"), undefined);
    assert.strictEqual(deps[3].hashes.length, 1);
    assert.ok(!JSON.stringify(deps).includes("sekret"));
  });

  it("does not expand environment variables", async () => {
    process.env.CDXGEN_POKU_REQ_VALUE = "expanded";
    try {
      const deps = await read(
        [
          "a==$" + "{CDXGEN_POKU_REQ_VALUE}",
          "b @ https://$" + "{CDXGEN_POKU_REQ_VALUE}@example.com/b.whl",
          "$" + "{CDXGEN_POKU_REQ_VALUE}==1",
        ].join("\n"),
      );
      assert.deepStrictEqual(pins(deps), ["a", "b"]);
      assert.ok(!JSON.stringify(deps).includes("expanded"));
    } finally {
      delete process.env.CDXGEN_POKU_REQ_VALUE;
    }
  });

  it("reads UTF-16 and UTF-32 files with a byte order mark", async () => {
    const text = "\ufeffrequests==2.32.3\r\nidna==3.7\r\n";
    const littleEndian = Buffer.from(text, "utf16le");
    const wide = Buffer.concat(
      Array.from(text, (character) => {
        const unit = Buffer.alloc(4);
        unit.writeUInt32LE(character.codePointAt(0));
        return unit;
      }),
    );
    for (const content of [
      littleEndian,
      Buffer.from(littleEndian).swap16(),
      wide,
      Buffer.from(wide).swap32(),
      Buffer.from(text, "utf8"),
      Buffer.concat([
        Buffer.from("# coding: latin-1\n# caf"),
        Buffer.from([0xe9]),
        Buffer.from("\nrequests==2.32.3\nidna==3.7\n"),
      ]),
    ]) {
      assert.deepStrictEqual(pins(await read(content)), [
        "requests==2.32.3",
        "idna==3.7",
      ]);
    }
  });

  it("names an editable install only by a direct reference or an egg", async () => {
    const deps = await read(
      [
        "-e .",
        "-e . --config-settings editable_mode=compat",
        "-e src/modules",
        "-e tools",
        "--editable=./x[dev]",
        "src/modules",
        "git@example.com:acme/tool.git",
        "dist-1.0.tar.gz",
        '-e "git+https://example.com/a.git@main#egg=a&subdirectory=x"',
        "-e git+https://example.com/b.git#egg=b[dev] --config-settings k=v",
        "-e c @ git+https://bot:sekret@example.com/c.git",
        "https://example.com/d.zip;sig=sekret#egg=d ; os_name == 'nt'",
      ].join("\n"),
    );
    assert.deepStrictEqual(pins(deps), ["a", "b", "c", "d"]);
    assert.deepStrictEqual(
      deps.map((dep) => property(dep, "cdx:pypi:editable")),
      ["true", "true", "true", undefined],
    );
    assert.strictEqual(property(deps[1], "cdx:pypi:extras"), "dev");
    assert.strictEqual(property(deps[3], "cdx:pip:markers"), "os_name == 'nt'");
    assert.ok(!JSON.stringify(deps).includes("sekret"));
  });

  it("makes no component of prose but keeps a name with a loose version", async () => {
    assert.deepStrictEqual(
      pins(
        await read(
          "These are the requirements.\npassword hunter2\nnumpy  1.26.4  py39_0\nflask=1.0\nconstructor==1.0\n__proto__==1.0\n",
        ),
      ),
      ["numpy", "flask", "constructor==1.0"],
    );
  });

  it("follows local includes in order and names the included file", async () => {
    const deps = await read(
      "a==1\n-r deps/base.txt\n--requirement=./more.txt\n-rthird.txt\n-c constraints.txt\nz==1 -r ignored.txt\n",
      {
        "deps/base.txt":
          "# Basic requirements\nb==1\n-r ../requirements.txt\n-r nested.txt\n",
        "deps/nested.txt": "c==1\n-r base.txt\n",
        "more.txt": "d==1\n-r deps/nested.txt\n",
        "third.txt": "e==1\n",
        "constraints.txt": "limited<2\n",
        "ignored.txt": "ignored==1\n",
      },
    );
    assert.deepStrictEqual(
      deps.map(({ name, file, scope }) => [name, file, scope]),
      [
        ["a", "requirements.txt", undefined],
        ["b", "deps/base.txt", "required"],
        ["c", "deps/nested.txt", undefined],
        ["d", "more.txt", undefined],
        ["e", "third.txt", undefined],
        ["z", "requirements.txt", undefined],
      ],
    );
  });

  it("reports the includes it does not read", async () => {
    const outside = mkdtempSync(path.join(tmpdir(), "cdxgen-req-outside-"));
    const originalWarn = console.warn;
    console.warn = () => undefined;
    try {
      writeFileSync(path.join(outside, "host.txt"), "host-secret==1\n");
      assert.deepStrictEqual(
        pins(
          await read(
            [
              `-r ${path.join(outside, "host.txt").replaceAll("\\", "/")}`,
              "-r https://bot:sekret@example.com/remote.txt",
              "-r //host/share/remote.txt",
              "-r missing.txt",
              "-r deps",
              "-r",
              "a==1",
            ].join("\n"),
            { "deps/x.txt": "x\n" },
          ),
        ),
        ["a==1"],
      );
      try {
        symlinkSync(
          path.join(outside, "host.txt"),
          path.join(outside, "probe.txt"),
        );
      } catch (_err) {
        // Creating links needs extra rights on some Windows runners.
        return;
      }
      const project = path.join(outside, "project");
      mkdirSync(project);
      symlinkSync(
        path.join(outside, "host.txt"),
        path.join(project, "linked.txt"),
      );
      const file = path.join(project, "requirements.txt");
      writeFileSync(file, "-r linked.txt\nb==1\n");
      assert.deepStrictEqual(pins(await parseReqFile(file, false)), ["b==1"]);
    } finally {
      console.warn = originalWarn;
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("bounds the depth and the number of the included files", async () => {
    const chain = {};
    const wide = [];
    for (let i = 0; i < 150; i++) {
      chain[`chain${i}.txt`] = `deep${i}==1\n-r chain${i + 1}.txt\n`;
      chain[`wide${i}.txt`] = `wide${i}==1\n`;
      wide.push(`-r wide${i}.txt`);
    }
    const originalWarn = console.warn;
    console.warn = () => undefined;
    try {
      assert.strictEqual((await read("-r chain0.txt\n", chain)).length, 10);
      assert.strictEqual((await read(wide.join("\n"), chain)).length, 100);
    } finally {
      console.warn = originalWarn;
    }
  });

  it("stays linear on long lines", async () => {
    const size = 1_000_000;
    for (const line of [
      `a ${"-q ".repeat(size / 3)}`,
      `a==1${" ".repeat(size)}x`,
      `a -C ${'"'.repeat(size - 1)}`,
      `a${" \\".repeat(size / 2)}`,
      `a;${"'".repeat(size - 1)}`,
      `a;${"os_name and ".repeat(size / 12)}`,
      `git+https://example.com/x#${"&egg".repeat(size / 4)}`,
      "\n".repeat(size),
    ]) {
      const started = performance.now();
      await read(line);
      assert.ok(performance.now() - started < 5000, line.slice(0, 40));
    }
  });
});
