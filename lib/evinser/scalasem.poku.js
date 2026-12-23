import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import esmock from "esmock";
import { assert, it } from "poku";
import sinon from "sinon";

import { defaultEvidenceLanguage, mergeServiceDefinitions } from "./evinser.js";
import { findPurlLocations } from "./scalasem.js";

const jwtComponent = {
  purl: "pkg:maven/com.github.jwt-scala/jwt-core@11.0.4?repository_url=https:%2F%2Frepo1.maven.org%2Fmaven2&type=jar",
  properties: [
    {
      name: "internal:Namespaces",
      value: "jwt.core.JwtClaim\njwt.core.JwtHeader",
    },
  ],
};

it("findPurlLocations maps used types to component purls", () => {
  const semanticsSlice = {
    "src/main/scala/App.scala": {
      sourceFile: "src/main/scala/App.scala",
      usedTypes: ["jwt.core.JwtClaim", "jwt.core.Unknown"],
    },
  };
  const retMap = findPurlLocations([jwtComponent], semanticsSlice);
  assert.deepStrictEqual(retMap.purlLocationMap[jwtComponent.purl], [
    "src/main/scala/App.scala",
  ]);
  // Non-scala entries and the config key are ignored
  assert.deepStrictEqual(
    findPurlLocations([jwtComponent], { config: { routes: [] } }),
    { purlLocationMap: {} },
  );
});

// A Windows semantics slice names source files with backslashes; the occurrence
// keys use forward slashes so the same place is one occurrence whatever spelled
// it (issue 4726).
it("findPurlLocations keys a backslash source file with forward slashes", () => {
  const retMap = findPurlLocations([jwtComponent], {
    "src\\main\\scala\\App.scala": {
      sourceFile: "src\\main\\scala\\App.scala",
      usedTypes: ["jwt.core.JwtClaim"],
    },
  });
  assert.deepStrictEqual(retMap.purlLocationMap[jwtComponent.purl], [
    "src/main/scala/App.scala",
  ]);
});

it("findPurlLocations publishes the checked key, not the entry's sourceFile", () => {
  const projectDir = join(tmpdir(), "cdxgen-scala-app");
  const retMap = findPurlLocations(
    [jwtComponent],
    {
      "src/main/scala/App.scala": {
        sourceFile:
          "https://ci-bot:secret@git.example.test/raw?token=abc&file=App.scala",
        usedTypes: ["jwt.core.JwtClaim"],
      },
      "a/../src/main/scala/Other.scala": {
        sourceFile: "/home/someone/work/app/src/main/scala/Other.scala",
        usedTypes: ["jwt.core.JwtHeader"],
      },
      [resolve(projectDir, "src", "main", "scala", "Third.scala")]: {
        usedTypes: ["jwt.core.JwtClaim"],
      },
    },
    projectDir,
  );
  assert.deepStrictEqual(retMap.purlLocationMap[jwtComponent.purl], [
    "src/main/scala/App.scala",
    "src/main/scala/Other.scala",
    "src/main/scala/Third.scala",
  ]);
});

it("findPurlLocations bounds the recorded locations and skips repeated types", () => {
  const components = [];
  for (let i = 0; i < 200; i++) {
    components.push({
      purl: `pkg:composer/vendor/pkg${i}@1.0.0`,
      properties: [{ name: "internal:Namespaces", value: "a" }],
    });
  }
  const slice = {};
  // One very long location shared by 200 components exceeds the budget.
  slice[`${"d/".repeat(100000)}Long.scala`] = { usedTypes: ["a", "a$b"] };
  slice["Short.scala"] = { usedTypes: new Array(5000).fill("a") };
  const warnings = [];
  const originalWarn = console.warn;
  console.warn = (m) => warnings.push(m);
  let retMap;
  try {
    retMap = findPurlLocations(components, slice, ".");
  } finally {
    console.warn = originalWarn;
  }
  let total = 0;
  for (const locations of Object.values(retMap.purlLocationMap)) {
    total += locations.reduce((n, l) => n + l.length, 0);
  }
  assert.ok(total <= 8 * 1024 * 1024);
  assert.ok(warnings.length === 1);
  // The short entry still reaches every component.
  for (const apurl of components.map((c) => c.purl)) {
    assert.ok(retMap.purlLocationMap[apurl].includes("Short.scala"));
  }
});

it("the scala report is persisted to the absolute semantics slices file", async () => {
  const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-scala-slice-"));
  const outerDir = mkdtempSync(join(tmpdir(), "cdxgen-scala-outer-"));
  const absoluteFile = join(outerDir, "custom-semantics.json");
  const bomFile = join(projectDir, "bom.json");
  writeFileSync(
    bomFile,
    JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: 1.5,
      components: [],
    }),
  );
  const atomUtils = await import("../inventory/atomUtils.js");
  const executeAtom = sinon.stub().returns(undefined);
  const { analyzeProject } = await esmock(
    "./evinser.js",
    {},
    {
      "../inventory/atomUtils.js": {
        ...atomUtils,
        executeAtom,
      },
    },
  );
  try {
    const stub = join(outerDir, "scalasem-stub.js");
    writeFileSync(
      stub,
      `require("node:fs").writeFileSync(process.argv[3], JSON.stringify({_meta: {schemaVersion: "scalasem/2", projectPath: process.argv[2]}, config: {routes: []}, modules: []}));`,
    );
    const retMap = await analyzeProject(undefined, {
      _: [projectDir],
      language: "scala",
      input: bomFile,
      output: join(outerDir, "bom.evinse.json"),
      semanticsSlicesFile: absoluteFile,
      scalasemCommand: stub,
    });
    assert.strictEqual(retMap.semanticsSlicesFile, absoluteFile);
    assert.ok(existsSync(absoluteFile), "the report was not persisted");
    // atom is never part of the scala path
    assert.ok(!executeAtom.called, "atom was invoked for scala");
    assert.strictEqual(retMap.atomFile, undefined);
    assert.strictEqual(retMap.usagesSlicesFile, undefined);
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
    rmSync(outerDir, { recursive: true, force: true });
  }
});

it("openapi services and semantics locations survive without atom", async () => {
  const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-scala-ev-"));
  mkdirSync(join(projectDir, "src", "main", "scala"), { recursive: true });
  writeFileSync(
    join(projectDir, "src", "main", "scala", "App.scala"),
    "object App",
  );
  const bomFile = join(projectDir, "bom.json");
  const component = {
    ...jwtComponent,
    evidence: {
      occurrences: [{ location: "src/main/scala/App.scala", line: 7 }],
    },
  };
  writeFileSync(
    bomFile,
    JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: 1.5,
      components: [component],
    }),
  );
  const semanticsSlicesFile = join(projectDir, "semantics.slices.json");
  const slice = {
    "src/main/scala/App.scala": {
      sourceFile: "src/main/scala/App.scala",
      usedTypes: ["jwt.core.JwtClaim"],
    },
  };
  slice.padding = "x".repeat(2048);
  writeFileSync(semanticsSlicesFile, JSON.stringify(slice));
  const openapiFile = join(projectDir, "scala-openapi.json");
  writeFileSync(
    openapiFile,
    JSON.stringify({
      paths: {
        "/accounts/{id}": {
          get: { operationId: "getAccount" },
        },
      },
    }),
  );
  try {
    const atomUtils = await import("../inventory/atomUtils.js");
    const executeAtom = sinon.stub().returns(undefined);
    const stub = join(projectDir, "scalasem-stub.js");
    writeFileSync(
      stub,
      `require("node:fs").writeFileSync(process.argv[3], JSON.stringify({_meta: {schemaVersion: "scalasem/2", projectPath: process.argv[2]}, config: {routes: []}, modules: []}));`,
    );
    const { analyzeProject } = await esmock(
      "./evinser.js",
      {},
      {
        "../inventory/atomUtils.js": {
          ...atomUtils,
          executeAtom,
        },
      },
    );
    const retMap = await analyzeProject(
      {},
      {
        _: [projectDir],
        language: "sbt",
        input: bomFile,
        output: join(projectDir, "bom.evinse.json"),
        semanticsSlicesFile,
        openapiSpecFile: "scala-openapi.json",
        scalasemCommand: stub,
      },
    );
    // The seeded occurrence and the version 1 slice location are merged
    const locations = retMap.purlLocationMap[component.purl];
    assert.ok(
      locations.has("src/main/scala/App.scala#7"),
      `seeded occurrence lost: ${[...locations]}`,
    );
    assert.ok(
      locations.has("src/main/scala/App.scala"),
      `semantics location lost: ${[...locations]}`,
    );
    // Services were detected from the OpenAPI spec although the report has
    // none, and atom stayed out of it
    const serviceNames = Object.keys(retMap.servicesMap);
    assert.strictEqual(serviceNames.length, 1, `${serviceNames} not detected`);
    assert.ok(serviceNames[0].startsWith("service-accounts"));
    assert.ok(!executeAtom.called, "atom was invoked for scala");
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("a project with no package takes its language from the build manifest", () => {
  const mavenDir = mkdtempSync(join(tmpdir(), "cdxgen-nodeps-maven-"));
  const pythonDir = mkdtempSync(join(tmpdir(), "cdxgen-nodeps-python-"));
  const emptyDir = mkdtempSync(join(tmpdir(), "cdxgen-nodeps-empty-"));
  try {
    writeFileSync(join(mavenDir, "pom.xml"), "<project/>");
    writeFileSync(join(pythonDir, "requirements.txt"), "");
    const emptyBom = { components: [] };
    assert.strictEqual(defaultEvidenceLanguage(mavenDir, emptyBom), "java");
    assert.strictEqual(defaultEvidenceLanguage(pythonDir, emptyBom), "python");
    assert.strictEqual(defaultEvidenceLanguage(emptyDir, emptyBom), undefined);
    // The packages still decide when the BOM lists some.
    const npmBom = { components: [{ purl: "pkg:npm/left-pad@1.3.0" }] };
    assert.strictEqual(defaultEvidenceLanguage(mavenDir, npmBom), "js");
  } finally {
    for (const dir of [mavenDir, pythonDir, emptyDir]) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

it("a plain --evidence run over a Scala build takes the Scala path", () => {
  const sbtDir = mkdtempSync(join(tmpdir(), "cdxgen-scala-default-"));
  const plainDir = mkdtempSync(join(tmpdir(), "cdxgen-plain-default-"));
  try {
    writeFileSync(join(sbtDir, "build.sbt"), "");
    const mavenBom = {
      components: [{ purl: "pkg:maven/org.typelevel/cats-core_3@2.13.0" }],
    };
    assert.strictEqual(defaultEvidenceLanguage(sbtDir, mavenBom), "scala");
    assert.strictEqual(defaultEvidenceLanguage(plainDir, mavenBom), "java");
  } finally {
    rmSync(sbtDir, { recursive: true, force: true });
    rmSync(plainDir, { recursive: true, force: true });
  }
});

it("a route the report and an OpenAPI spec both name is one service", () => {
  const servicesMap = {
    "service-users{id}-get": {
      endpoints: new Set(["/users/{id}"]),
      properties: [
        { name: "cdx:service:httpMethod", value: "GET" },
        { name: "cdx:scalasem:endpoint:framework", value: "http4s" },
      ],
    },
  };
  mergeServiceDefinitions(servicesMap, {
    "service-users{id}-get": {
      endpoints: new Set(["/users/{id}"]),
      properties: [
        { name: "cdx:service:httpMethod", value: "get" },
        { name: "internal:operationId", value: "getUser" },
      ],
    },
    "service-health-get": { endpoints: new Set(["/health"]), properties: [] },
  });
  assert.deepStrictEqual(Object.keys(servicesMap).sort(), [
    "service-health-get",
    "service-users{id}-get",
  ]);
  const merged = servicesMap["service-users{id}-get"];
  assert.deepStrictEqual(
    merged.properties.map((property) => property.name),
    [
      "cdx:service:httpMethod",
      "cdx:scalasem:endpoint:framework",
      "internal:operationId",
    ],
  );
});

it("merging a service named __proto__ does not write to Object.prototype", () => {
  // JSON.parse makes `__proto__` an own key, the way a parsed report would
  const source = JSON.parse(
    '{"__proto__":{"properties":[{"name":"a","value":"b"}],"authenticated":true}}',
  );
  mergeServiceDefinitions({}, source);
  for (const name of ["endpoints", "properties", "authenticated"]) {
    assert.strictEqual({}[name], undefined);
  }
  const servicesMap = mergeServiceDefinitions(Object.create(null), source);
  assert.deepStrictEqual(Object.keys(servicesMap), ["__proto__"]);
});

it("the scala path reads the slices and the OpenAPI spec the user passes", async () => {
  const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-scala-user-"));
  const component = {
    purl: "pkg:maven/com.example/lib@1.0.0",
    "bom-ref": "pkg:maven/com.example/lib@1.0.0",
  };
  const bomFile = join(projectDir, "bom.json");
  writeFileSync(
    bomFile,
    JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: 1.6,
      components: [component],
    }),
  );
  const report = JSON.parse(
    readFileSync(
      join("test", "data", "scalasem", "services-jvm.json"),
      "utf-8",
    ),
  );
  report._meta.projectPath = projectDir;
  const stub = join(projectDir, "scalasem-stub.js");
  writeFileSync(
    stub,
    `require("node:fs").writeFileSync(process.argv[3], ${JSON.stringify(JSON.stringify(report))});`,
  );
  const reachablesFile = join(projectDir, "user-reachables.json");
  writeFileSync(
    reachablesFile,
    JSON.stringify({
      reachables: [
        {
          purls: [component.purl],
          flows: [
            {
              parentFileName: "src/main/scala/App.scala",
              parentPackageName: "demo",
              parentClassName: "demo.App",
              parentMethodName: "main",
              lineNumber: 3,
              code: "Lib.call()",
              tags: "",
            },
            {
              parentFileName: "src/main/scala/App.scala",
              parentPackageName: "demo",
              parentClassName: "demo.App",
              parentMethodName: "run",
              lineNumber: 9,
              code: "Lib.call()",
              tags: "",
            },
          ],
        },
      ],
      padding: "x".repeat(2048),
    }),
  );
  const usagesFile = join(projectDir, "user-usages.json");
  writeFileSync(
    usagesFile,
    readFileSync(join("test", "data", "usages.json"), "utf-8"),
  );
  writeFileSync(
    join(projectDir, "openapi.json"),
    JSON.stringify({
      paths: {
        "/cask/hello/{name}": { get: { operationId: "hello" } },
        "/only-in-spec": { post: { operationId: "specOnly" } },
      },
    }),
  );
  const atomUtils = await import("../inventory/atomUtils.js");
  const executeAtom = sinon.stub().returns(undefined);
  const { analyzeProject } = await esmock(
    "./evinser.js",
    {},
    { "../inventory/atomUtils.js": { ...atomUtils, executeAtom } },
  );
  try {
    const retMap = await analyzeProject(
      {},
      {
        _: [projectDir],
        language: "scala",
        input: bomFile,
        output: join(projectDir, "bom.evinse.json"),
        scalasemCommand: stub,
        withReachables: true,
        reachablesSlicesFile: reachablesFile,
        usagesSlicesFile: usagesFile,
        openapiSpecFile: "openapi.json",
      },
    );
    assert.ok(!executeAtom.called, "atom was invoked for scala");
    assert.strictEqual(retMap.usagesSlicesFile, usagesFile);
    assert.strictEqual(retMap.reachablesSlicesFile, reachablesFile);
    assert.ok(retMap.dataFlowFrames[component.purl]?.length, "no user frames");
    // The report's route and the spec's route are one service; the spec's
    // own route is added, whatever the report found.
    const hello = retMap.servicesMap["service-caskhello{name}-get"];
    assert.ok(hello, Object.keys(retMap.servicesMap).join(","));
    assert.ok(
      hello.properties.some(
        (property) => property.name === "cdx:scalasem:endpoint:framework",
      ),
    );
    assert.ok(retMap.servicesMap["service-only-in-spec-post"]);
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("findPurlLocations claims nothing for an empty namespace", () => {
  const empty = {
    purl: "pkg:maven/a/b@1",
    properties: [{ name: "internal:Namespaces", value: "" }],
  };
  assert.deepStrictEqual(
    findPurlLocations([empty], {
      "a.scala": { usedTypes: ["$anon"] },
    }),
    { purlLocationMap: {} },
  );
});
