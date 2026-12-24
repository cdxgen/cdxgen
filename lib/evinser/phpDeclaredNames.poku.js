import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, it } from "poku";

import { createComposerClassResolver } from "../ecosystems/composerAutoload.js";
import {
  attributeCallsites,
  collectDataFlowFrames,
  initFromSbom,
  parseObjectSlices,
} from "./evinser.js";

const component = (
  name,
  { declared, namesFrom, namespaces, version = "1.0.0" },
) => ({
  name,
  purl: `pkg:composer/${name}@${version}`,
  evidence: {},
  properties: [
    declared === undefined
      ? undefined
      : { name: "internal:DeclaredNames", value: declared },
    namesFrom === undefined
      ? undefined
      : { name: "cdx:composer:namesFrom", value: namesFrom },
    namespaces === undefined
      ? undefined
      : { name: "internal:Namespaces", value: namespaces },
  ].filter(Boolean),
});

const installed = (name, declared, more = {}) =>
  component(name, { declared, namesFrom: "installed-files", ...more });

const locationsByName = (locations) =>
  Object.fromEntries(
    Object.entries(locations)
      .filter(([, keys]) => keys.size)
      .map(([purl, keys]) => [
        purl.slice("pkg:composer/".length),
        [...keys].sort(),
      ]),
  );

// One record per entry `[module, path, kind, extra]`, each on its own line
async function callsites(components, records, dirPath = "/nowhere") {
  const { purlImportsMap } = initFromSbom(components, "php");
  const locations = {};
  await attributeCallsites(
    {
      callsites: records.map(([module, path, kind, extra], i) => ({
        file: "src/a.php",
        line: i + 1,
        col: 0,
        module,
        path,
        kind,
        ...extra,
      })),
    },
    "php",
    components,
    purlImportsMap,
    locations,
    {},
    undefined,
    dirPath,
  );
  return locationsByName(locations);
}

async function usages(components, objectSlices, userDefinedTypes, resolver) {
  const { purlImportsMap } = initFromSbom(components, "php");
  const locations = {};
  await parseObjectSlices(
    "php",
    { objectSlices, userDefinedTypes },
    {},
    {},
    locations,
    purlImportsMap,
    undefined,
    resolver,
  );
  return locationsByName(locations);
}

const slice = (usageList) => ({
  fileName: "src/a.php",
  fullName: "Lab\\A->f",
  usages: usageList,
});

const call = (resolvedMethod, lineNumber, isExternal = true) => ({
  targetObj: { resolvedMethod, lineNumber, isExternal, typeFullName: "ANY" },
});

const param = (typeFullName, lineNumber) => ({
  targetObj: { typeFullName, lineNumber, label: "PARAM" },
});

const at = (line) => `src/a.php:${line}:0`;

it("matches declared class and function names whole, in any letter case", async () => {
  const components = [
    installed("t/tcpdf", "TCPDF,Acme\\Pdf\\Writer"),
    installed("a/adodb", "ADONewConnection(),Acme\\helper()"),
  ];
  assert.deepStrictEqual(
    await callsites(components, [
      ["tcpdf", "", "new"],
      ["Tcpdf", "Output", "call"],
      ["\\acme\\pdf\\WRITER", "", "extends"],
      ["adonewconnection", "", "call"],
      ["ACME\\Helper", "", "call"],
      ["TCPDF_Other", "", "new"],
      ["Acme\\Pdf\\Writer\\Sub", "", "new"],
    ]),
    {
      "t/tcpdf@1.0.0": [at(1), at(2), at(3)],
      "a/adodb@1.0.0": [at(4), at(5)],
    },
  );
});

it("keeps functions and classes of one name apart", async () => {
  const components = [
    installed("a/classes", "App,str_slug"),
    installed("b/functions", "app(),str_slug()"),
  ];
  assert.deepStrictEqual(
    await callsites(components, [
      ["app", "", "call"],
      ["app", "", "new"],
      ["app", "make", "call"],
      ["str_slug", "", "decltype"],
      ["str_slug", "", "call"],
      ["app_foo", "", "call"],
    ]),
    {
      "a/classes@1.0.0": [at(2), at(3), at(4)],
      "b/functions@1.0.0": [at(1), at(5)],
    },
  );
});

it("never matches a function without a namespace with a PSR prefix", async () => {
  const components = [
    component("t/twig", { namespaces: "Twig_, Acme\\" }),
    installed("l/framework", "app()", { namespaces: "App" }),
  ];
  assert.deepStrictEqual(
    await callsites(components, [
      ["twig_escape_filter", "", "call"],
      ["TWIG_ENVIRONMENT", "", "new"],
      ["app_foo", "", "call"],
      ["app", "", "call"],
      ["acme\\run", "", "call"],
    ]),
    {
      "t/twig@1.0.0": [at(2), at(5)],
      "l/framework@1.0.0": [at(4)],
    },
  );
});

it("prefers an exact name, then the longest of declared and PSR prefixes", async () => {
  const components = [
    component("a/wide", { namespaces: "PHPUnit\\" }),
    installed("b/framework", "PHPUnit\\Framework\\"),
    installed("c/one", "PHPUnit\\Framework\\Special"),
    component("d/deeper", { namespaces: "PHPUnit\\Framework\\Sub\\" }),
  ];
  assert.deepStrictEqual(
    await callsites(components, [
      ["PHPUnit\\Util\\X", "", "new"],
      ["phpunit\\framework\\TestCase", "", "extends"],
      ["PHPUnit\\Framework\\Special", "", "new"],
      ["PHPUnit\\Framework\\Sub\\Y", "", "new"],
    ]),
    {
      "a/wide@1.0.0": [at(1)],
      "b/framework@1.0.0": [at(2)],
      "c/one@1.0.0": [at(3)],
      "d/deeper@1.0.0": [at(4)],
    },
  );
});

it("uses a guess only for a class nothing else covers, by its whole name", async () => {
  const components = [
    component("g/guess", {
      declared: "Parsedown,Twig_Environment,Shared\\Thing,helper(),Guessed\\",
      namesFrom: "file-names",
    }),
    installed("r/real", "Parsedown_Real,Declared"),
    component("g/other", { declared: "Declared", namesFrom: "file-names" }),
    component("t/twig", { namespaces: "Twig_" }),
    component("s/one", { namespaces: "Shared\\" }),
    component("s/two", { namespaces: "Shared\\" }),
  ];
  assert.deepStrictEqual(
    await callsites(components, [
      ["parsedown", "", "new"],
      ["parsedown", "", "call"],
      ["ParsedownExtra", "", "new"],
      ["Declared", "", "new"],
      ["Twig_Environment", "", "new"],
      ["Shared\\Thing", "", "new"],
      ["helper", "", "call"],
      ["Guessed\\X", "", "new"],
    ]),
    {
      "g/guess@1.0.0": [at(1)],
      "r/real@1.0.0": [at(4)],
      "t/twig@1.0.0": [at(5)],
    },
  );
});

it("leaves a name two packages declare unattributed, and credits both versions", async () => {
  const components = [
    installed("a/one", "Mailer"),
    installed("b/two", "mailer"),
    installed("c/lib", "Lib", { version: "1.0.0" }),
    installed("c/lib", "Lib", { version: "2.0.0" }),
    component("g/one", { declared: "Guess", namesFrom: "file-names" }),
    component("g/two", { declared: "Guess", namesFrom: "file-names" }),
    component("p/psr", { namespaces: "Mailer" }),
  ];
  assert.deepStrictEqual(
    await callsites(components, [
      ["Mailer", "", "new"],
      ["Lib", "", "new"],
      ["Guess", "", "new"],
    ]),
    { "c/lib@1.0.0": [at(2)], "c/lib@2.0.0": [at(2)] },
  );
});

it("reads every property of a component merged from several locks", async () => {
  const merged = component("acme/pdf", {
    declared: "Guess",
    namesFrom: "file-names",
  });
  merged.properties.push(
    { name: "internal:DeclaredNames", value: "PDF, make_pdf()" },
    { name: "cdx:composer:namesFrom", value: "installed-files-partial" },
  );
  assert.deepEqual(
    await callsites(
      [merged],
      [
        ["PDF", "", "new"],
        ["make_pdf", "", "call"],
      ],
    ),
    { "acme/pdf@1.0.0": ["src/a.php:1:0", "src/a.php:2:0"] },
  );
});

it("does not credit PHP's own names to a package", async () => {
  const components = [
    installed("s/polyfill", "Stringable,ValueError,mb_substr(),String"),
  ];
  assert.deepStrictEqual(
    await callsites(components, [
      ["mb_substr", "", "call", { builtin: true }],
      ["Stringable", "", "ref", { builtin: true }],
    ]),
    {},
  );
  // the usages slice marks nothing as builtin
  assert.deepStrictEqual(
    await usages(components, [
      slice([
        call("ValueError->__construct", 1),
        param("Stringable", 2),
        param("string", 3),
        param("String", 4),
      ]),
    ]),
    {},
  );
});

it("reads old and hostile BOMs", async () => {
  const long = "A".repeat(100000);
  const components = [
    component("o/old", { namespaces: "Old\\" }),
    component("e/empty", { namespaces: "", declared: ",, ,()" }),
    installed("h/hostile", `__proto__,constructor,toString(),${long},\\`),
    installed("n/number", 42),
    component("u/unknown", { declared: "Unknown", namesFrom: "unknown" }),
    component("x/unmarked", { declared: "Unmarked" }),
  ];
  assert.deepStrictEqual(
    await callsites(components, [
      ["Old\\X", "", "new"],
      ["__proto__", "", "new"],
      ["constructor", "", "new"],
      ["toString", "", "call"],
      [long, "", "new"],
      ["valueOf", "", "new"],
      ["Unknown", "", "new"],
      ["Unmarked", "", "new"],
    ]),
    {
      "o/old@1.0.0": [at(1)],
      "h/hostile@1.0.0": [at(2), at(3), at(4)],
    },
  );
  assert.deepStrictEqual(
    await usages(components, [
      slice([call("__proto__::x", 1), call("hasOwnProperty::x", 2)]),
    ]),
    { "h/hostile@1.0.0": ["src/a.php#1"] },
  );
});

it("finds the uses of declared classes without a namespace in usages", async () => {
  const components = [
    installed("s/swift", "Swift_Message,Swift_Mailer,Swift_Transport,app()"),
    component("g/guess", { declared: "Guessed", namesFrom: "file-names" }),
    component("t/twig", { namespaces: "Twig_" }),
  ];
  assert.deepStrictEqual(
    await usages(components, [
      slice([
        call("Swift_Message::newInstance", 1),
        call("swift_mailer->send", 2),
        param("SWIFT_TRANSPORT", 3),
        {
          targetObj: { typeFullName: "ANY" },
          invokedCalls: [
            {
              resolvedMethod: "<unresolvedNamespace>\\$x->send",
              paramTypes: ["Swift_Message"],
              isExternal: true,
              lineNumber: 4,
            },
          ],
        },
        // a function, a guess, a PSR prefix and the scanned code's own
        call("app", 5),
        call("Guessed->run", 6),
        param("Twig_Environment", 7),
        call("Swift_Message->send", 8, false),
      ]),
    ]),
    {
      "s/swift@1.0.0": [
        "src/a.php#1",
        "src/a.php#2",
        "src/a.php#3",
        "src/a.php#4",
      ],
    },
  );
});

it("leaves an application class of a library's name alone, in any letter case", async () => {
  const components = [
    installed("t/tcpdf", "TCPDF,Acme\\Writer", { namespaces: "Acme\\" }),
  ];
  assert.deepStrictEqual(
    await usages(
      components,
      [
        slice([
          call("tcpdf->__construct", 1),
          param("Tcpdf", 2),
          param("acme\\writer", 3),
        ]),
      ],
      [{ name: "TCPDF" }, { name: "Acme\\Writer" }],
    ),
    {},
  );
});

it("finds extends, type hint, catch and static constant uses", async () => {
  const components = [installed("k/kinds", "Base,Hint,Failure,Consts")];
  const records = [
    ["Base", "", "extends"],
    ["Hint", "", "decltype"],
    ["Failure", "", "ref"],
    ["Consts", "FOO", "ref"],
  ];
  assert.deepStrictEqual(await callsites(components, records), {
    "k/kinds@1.0.0": [at(1), at(2), at(3), at(4)],
  });
  assert.deepStrictEqual(
    await usages(
      components,
      [],
      [
        {
          name: "Lab\\A",
          fileName: "src/a.php",
          fields: [{ name: "p", typeFullName: "Hint", lineNumber: 9 }],
        },
      ],
    ),
    { "k/kinds@1.0.0": ["src/a.php#9"] },
  );
});

it("matches namespaced declared names and prefixes in usages", async () => {
  const components = [
    installed("a/map", "Acme\\Pdf\\Writer,Acme\\helper(),Vendor\\Ns\\"),
    component("b/psr", { namespaces: "Acme\\" }),
  ];
  assert.deepStrictEqual(
    await usages(components, [
      slice([
        call("acme\\pdf\\writer->save", 1),
        call("Acme\\helper", 2),
        call("vendor\\ns\\Thing::make", 3),
        call("Acme\\Other->x", 4),
      ]),
    ]),
    {
      "a/map@1.0.0": ["src/a.php#1", "src/a.php#2", "src/a.php#3"],
      "b/psr@1.0.0": ["src/a.php#4"],
    },
  );
});

it("credits data flow nodes typed with a declared class", async () => {
  const { purlImportsMap } = initFromSbom(
    [installed("t/tcpdf", "TCPDF")],
    "php",
  );
  const node = (id, typeFullName) => ({
    id,
    typeFullName,
    parentFileName: "src/a.php",
    lineNumber: id,
  });
  const frames = await collectDataFlowFrames(
    "php",
    {},
    {
      graph: { nodes: [node(1, "tcpdf"), node(2, "string")] },
      paths: [[1, 2]],
    },
    {},
    {},
    purlImportsMap,
  );
  assert.deepStrictEqual(Object.keys(frames), ["pkg:composer/t/tcpdf@1.0.0"]);
});

it("lets the installed class file settle a name two packages declare", async () => {
  const dir = mkdtempSync(join(tmpdir(), "phpnames-"));
  const write = (file, text) => {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), text);
  };
  try {
    write(
      "vendor/composer/installed.json",
      JSON.stringify({
        packages: [{ name: "a/one", autoload: { "psr-0": { Mail: "lib" } } }],
      }),
    );
    write("vendor/a/one/lib/Mail.php", "");
    const components = [installed("a/one", "Mail"), installed("b/two", "Mail")];
    assert.deepStrictEqual(
      await callsites(components, [["Mail", "", "new"]], dir),
      { "a/one@1.0.0": [at(1)] },
    );
    assert.deepStrictEqual(
      await usages(
        components,
        [slice([call("Mail->send", 1)])],
        [],
        createComposerClassResolver(dir),
      ),
      { "a/one@1.0.0": ["src/a.php#1"] },
    );
    // a function record is not looked up as a class file
    assert.deepStrictEqual(
      await callsites(components, [["Mail", "", "call"]], dir),
      {},
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
