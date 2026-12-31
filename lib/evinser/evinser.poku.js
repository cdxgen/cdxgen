import fs, {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { fullFormats } from "ajv-formats/dist/formats.js";
import { assert, it } from "poku";
import sinon from "sinon";

import { PROJECT_TYPE_ALIASES } from "../core/env.js";
import { keepResolvedNpmVersions } from "../ecosystems/npmVersionResolution.js";
import { normalizeDosaiServiceMap } from "../inventory/dosai.js";
import { validateBom } from "../validator/bomValidator.js";
import {
  analyzeProject,
  attachSensitiveDataClassifications,
  attributeCIncludes,
  attributeJsCallsites,
  attributeJsModules,
  collectDataFlowFrames,
  collectGoServices,
  collectReachableFrames,
  collectSensitiveDataClassifications,
  constructServiceName,
  createSlice,
  detectServicesFromOpenAPI,
  detectServicesFromUsages,
  evidenceProjectTypes,
  extractEndpoints,
  framePicker,
  framePickerCandidates,
  indexVersionlessCrypto,
  indexVersionlessPurls,
  initFromSbom,
  loadReusableSemanticsSlice,
  mergeAnalyzerMetadataProperties,
  parseObjectSlices,
  parseSemanticSlices,
  parseSliceUsages,
  readNamespaceMap,
  sliceFileOption,
  versionlessPurlKey,
  writeMemorySafetySarifFile,
} from "./evinser.js";

it("Service detection test", () => {
  const usageSlice = JSON.parse(
    readFileSync("./test/data/usages.json", { encoding: "utf-8" }),
  );
  const objectSlices = usageSlice.objectSlices;
  const servicesMap = {};
  for (const slice of objectSlices) {
    detectServicesFromUsages("java", slice, servicesMap);
    assert.ok(servicesMap);
    const serviceName = constructServiceName("java", slice);
    assert.ok(serviceName);
  }
});

// services[].endpoints is an iri-reference. The OpenAPI and usage detectors
// keep route templates readable; normalizeDosaiServiceMap, which turns every
// evinse service map into services[], percent-encodes them.
it("writes OpenAPI and usage-slice endpoints as URI references", () => {
  const openapiServices = {};
  detectServicesFromOpenAPI(
    "java",
    "./test/data/openapi/openapi-spec.json",
    openapiServices,
  );
  assert.ok(
    openapiServices[
      "service-communityapiv2communityposts{postId}-get"
    ].endpoints.has("/community/api/v2/community/posts/{postId}"),
  );
  const usageServices = {};
  const usageSlice = JSON.parse(
    readFileSync("./test/data/usages.json", { encoding: "utf-8" }),
  );
  for (const slice of usageSlice.objectSlices) {
    detectServicesFromUsages("java", slice, usageServices);
  }
  assert.ok(Object.keys(usageServices).length);
  const services = normalizeDosaiServiceMap({
    ...openapiServices,
    ...usageServices,
  });
  const endpoints = services.flatMap((service) => service.endpoints);
  assert.ok(
    endpoints.includes("/community/api/v2/community/posts/%7BpostId%7D"),
  );
  assert.ok(endpoints.includes("/identity/api/v2/admin/videos/%7Bvideo_id%7D"));
  for (const endpoint of endpoints) {
    assert.ok(fullFormats["uri-reference"].test(endpoint), endpoint);
    assert.ok(!/[{}\s<>]/.test(endpoint), endpoint);
  }
});

it("fills services[].data[] from sensitive-data tags in the service's file (#5004)", () => {
  const slice = {
    fullName: "app.handlers:send",
    fileName: "app/handlers.py",
    usages: [
      {
        targetObj: { code: "@app.post('/send')" },
        invokedCalls: [
          { code: "requests.post('https://api.example.com/send')" },
        ],
      },
    ],
  };
  const servicesMap = {};
  detectServicesFromUsages("python", slice, servicesMap);
  const entries = Object.values(servicesMap);
  assert.strictEqual(entries.length, 1);
  assert.strictEqual(entries[0].fileName, "app/handlers.py");

  const byFile = collectSensitiveDataClassifications({
    graph: {
      nodes: [
        {
          id: 1,
          tags: "sensitive-data, pii-email",
          parentFileName: "app/handlers.py",
        },
        { id: 2, tags: "pci-card", parentFileName: "other/billing.py" },
        { id: 3, tags: "crypto", parentFileName: "app/handlers.py" },
      ],
    },
  });
  assert.deepStrictEqual([...(byFile.get("app/handlers.py") || [])].sort(), [
    "PII",
    "sensitive-data",
  ]);
  attachSensitiveDataClassifications(servicesMap, byFile);
  const [service] = normalizeDosaiServiceMap(servicesMap);
  assert.deepStrictEqual(
    service.data.map((d) => [d.classification, d.flow]),
    [
      ["PII", "unknown"],
      ["sensitive-data", "unknown"],
    ],
  );
  // A service in a file with no sensitive tags gains no data entry.
  const clean = {
    svc: {
      endpoints: new Set(["https://x.example.com"]),
      fileName: "app/clean.py",
    },
  };
  attachSensitiveDataClassifications(
    clean,
    collectSensitiveDataClassifications({
      graph: {
        nodes: [
          { id: 1, tags: "pii-email", parentFileName: "app/handlers.py" },
        ],
      },
    }),
  );
  assert.strictEqual(clean.svc.data, undefined);
});

// A Path Item Object holds its operations beside summary, description,
// servers, parameters, $ref and any number of x- extensions. Only the
// operations are services: a spec that lists one long path with thousands of
// extension keys must not fan out into thousands of services repeating it.
it("reads only the operations of an OpenAPI path item", () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-openapi-"));
  try {
    const extensions = {};
    for (let i = 0; i < 500; i++) {
      extensions[`x-${i}`] = {};
    }
    const specFile = join(root, "openapi.json");
    writeFileSync(
      specFile,
      JSON.stringify({
        openapi: "3.1.0",
        info: { title: "orders", version: "1" },
        paths: {
          "/orders/{id}": {
            summary: "Orders",
            parameters: [],
            get: { operationId: "getOrder", ...extensions },
            post: {},
            ...extensions,
          },
          "/not-a-path-item": "bbbbbbb",
          "/null-item": null,
          "/bad-operation": { get: "bbbbbbb", delete: null },
        },
      }),
    );
    const servicesMap = {};
    detectServicesFromOpenAPI("go", specFile, servicesMap);
    assert.deepStrictEqual(Object.keys(servicesMap).sort(), [
      "service-orders{id}-get",
      "service-orders{id}-post",
    ]);
    assert.deepStrictEqual(servicesMap["service-orders{id}-get"].properties, [
      { name: "cdx:service:httpMethod", value: "get" },
      { name: "internal:operationId", value: "getOrder" },
    ]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// The services an OpenAPI spec yields do not depend on the usage slice, so
// the spec is read once per parseObjectSlices() call. A spec without paths
// yields no service and must leave the usage slices as the fallback.
it("reads the OpenAPI spec once, whatever the number of usage slices", async () => {
  const usageSlice = JSON.parse(
    readFileSync("./test/data/usages.json", { encoding: "utf-8" }),
  );
  const dir = mkdtempSync(join(tmpdir(), "evinse-openapi-"));
  const specFile = join(dir, "openapi.json");
  const dbObjMap = { Namespaces: { findAll: async () => [] } };
  // Deno does not pass a replaced node:fs function on to its importers, so the
  // reads are counted under Node.js and Bun only.
  const countsReads = !globalThis.Deno;
  const openSpy = sinon.spy(fs, "openSync");
  syncBuiltinESMExports();
  try {
    const fromUsages = await parseObjectSlices("java", usageSlice, dbObjMap);
    assert.ok(Object.keys(fromUsages.servicesMap).length > 1);
    writeFileSync(specFile, JSON.stringify({ openapi: "3.0.0", paths: {} }));
    const noPaths = await parseObjectSlices(
      "java",
      usageSlice,
      dbObjMap,
      {},
      {},
      {},
      specFile,
    );
    if (countsReads) {
      assert.strictEqual(openSpy.withArgs(specFile).callCount, 1);
    }
    assert.deepStrictEqual(noPaths.servicesMap, fromUsages.servicesMap);
    // A spec with paths is preferred over the slices
    writeFileSync(
      specFile,
      JSON.stringify({ openapi: "3.0.0", paths: { "/health": { get: {} } } }),
    );
    const withPaths = await parseObjectSlices(
      "java",
      usageSlice,
      dbObjMap,
      {},
      {},
      {},
      specFile,
    );
    if (countsReads) {
      assert.strictEqual(openSpy.withArgs(specFile).callCount, 2);
    }
    assert.deepStrictEqual(Object.keys(withPaths.servicesMap), [
      "service-health-get",
    ]);
  } finally {
    openSpy.restore();
    syncBuiltinESMExports();
    rmSync(dir, { force: true, recursive: true });
  }
});

it("extract endpoints test", () => {
  assert.deepStrictEqual(
    extractEndpoints("java", '@GetMapping(value = { "/", "/home" })'),
    ["/", "/home"],
  );
  assert.deepStrictEqual(
    extractEndpoints(
      "java",
      '@PostMapping(value = "/issue", consumes = MediaType.APPLICATION_XML_VALUE)',
    ),
    ["/issue"],
  );
  assert.deepStrictEqual(extractEndpoints("java", '@GetMapping("/token")'), [
    "/token",
  ]);
  assert.deepStrictEqual(
    extractEndpoints(
      "javascript",
      'router.use("/api/v2/users",userRoutes.routes(),userRoutes.allowedMethods())',
    ),
    ["/api/v2/users"],
  );
  assert.deepStrictEqual(
    extractEndpoints(
      "javascript",
      "app.use('/encryptionkeys', serveIndexMiddleware, serveIndex('encryptionkeys', { icons: true, view: 'details' }))",
    ),
    ["/encryptionkeys"],
  );
  assert.deepStrictEqual(
    extractEndpoints(
      "javascript",
      "app.use(express.static(path.resolve('frontend/dist/frontend')))",
    ),
    ["frontend/dist/frontend"],
  );
  assert.deepStrictEqual(
    extractEndpoints(
      "javascript",
      "app.use('/ftp(?!/quarantine)/:file', fileServer())",
    ),
    ["/ftp(?!/quarantine)/:file"],
  );
  assert.deepStrictEqual(
    extractEndpoints(
      "javascript",
      "app.use('/rest/basket/:id', security.isAuthorized())",
    ),
    ["/rest/basket/:id"],
  );
  assert.deepStrictEqual(
    extractEndpoints(
      "javascript",
      "app.get(['/.well-known/security.txt', '/security.txt'], verify.accessControlChallenges())",
    ),
    ["/.well-known/security.txt", "/security.txt"],
  );
  assert.deepStrictEqual(
    extractEndpoints(
      "javascript",
      'router.post("/convert",async(ctx:Context):Promise<void>=>{constparameters=ctx.request.body;constbatchClient=newBatchClient({region:"us-west-1"});constcommand=newSubmitJobCommand({jobName:parameters?.jobName,jobQueue:"FOO-ARN",jobDefinition:"BAR-ARN",parameters,});try{constobjectsOutput=awaitbatchClient.send(command);ctx.response.body=objectsOutput;}catch(err){//Poorexceptionhandlingctx.response.body=err;}})',
    ),
    ["/convert"],
  );
  assert.deepStrictEqual(
    extractEndpoints(
      "java",
      '@RequestMapping(path = "/{name}", method = RequestMethod.GET)',
    ),
    ["/{name}"],
  );
  assert.deepStrictEqual(
    extractEndpoints("java", "@RequestMapping(method = RequestMethod.POST)"),
    [],
  );
  assert.deepStrictEqual(
    extractEndpoints(
      "java",
      '@RequestMapping(value = "/{accountName}", method = RequestMethod.GET)',
    ),
    ["/{accountName}"],
  );
});

it("parseSemanticSlices", () => {
  const semanticsSlice = JSON.parse(
    readFileSync("./test/data/swiftsem/semantics.slices.json", {
      encoding: "utf-8",
    }),
  );
  const bomJson = JSON.parse(
    readFileSync("./test/data/swiftsem/bom-hakit.json", {
      encoding: "utf-8",
    }),
  );
  const retMap = parseSemanticSlices(
    "swift",
    bomJson.components,
    semanticsSlice,
  );
  assert.ok(retMap);
});

it("parseSemanticSlices attributes Swift usages through resolved module references", () => {
  // Created by cdxgen from a real build of a package that depends on
  // swift-argument-parser, SWXMLHash, and Yams
  const semanticsSlice = JSON.parse(
    readFileSync("./test/data/swiftsem/semantics-swift-argparser-demo.json", {
      encoding: "utf-8",
    }),
  );
  const { components } = JSON.parse(
    readFileSync("./test/data/swiftsem/bom-argparser-demo-components.json", {
      encoding: "utf-8",
    }),
  );
  const retMap = parseSemanticSlices("swift", components, semanticsSlice);
  // The slice keys the file by its absolute path, /src/argparser-demo/Sources/…;
  // the occurrence names it relative to the slice's projectPath
  const main = "Sources/argparser-demo/main.swift";
  // swift-argument-parser provides the ArgumentParser module: the import, the
  // ParsableCommand conformance, and the @Option property wrapper
  assert.deepStrictEqual(
    retMap.purlLocationMap[
      "pkg:swift/github.com/apple/swift-argument-parser@1.8.2"
    ],
    [`${main}#1`, `${main}#6`, `${main}#7`],
  );
  assert.deepStrictEqual(
    retMap.purlLocationMap["pkg:swift/github.com/drmohundro/SWXMLHash@7.0.2"],
    [`${main}#12`, `${main}#13`, `${main}#2`],
  );
  // Packages match by repository location, so a different version in the
  // SBOM still resolves; `dump(object:)` is on line 15
  assert.deepStrictEqual(
    retMap.purlLocationMap["pkg:swift/github.com/jpsim/Yams@5.4.0"],
    [`${main}#15`, `${main}#3`],
  );
  // The root package has no purl and gets no evidence
  assert.strictEqual(Object.keys(retMap.purlLocationMap).length, 3);
  // A same-named fork the build did not use gets nothing
  const fork = parseSemanticSlices(
    "swift",
    [{ name: "Yams", purl: "pkg:swift/github.com/someone/Yams@1.0.0" }],
    semanticsSlice,
  );
  assert.deepStrictEqual(fork.purlLocationMap, {});
  // Further pins of the same repository do not get another copy of the
  // locations of its modules
  const pins = parseSemanticSlices(
    "swift",
    ["5.4.0", "5.0.0", "5.0.1"].map((version) => ({
      name: "Yams",
      purl: `pkg:swift/github.com/jpsim/Yams@${version}`,
    })),
    semanticsSlice,
  );
  assert.deepStrictEqual(pins.purlLocationMap, {
    "pkg:swift/github.com/jpsim/Yams@5.4.0": [`${main}#15`, `${main}#3`],
  });
});

it("parseSemanticSlices tolerates slices without swift symbols", () => {
  // A semantics file from another analyzer (dosai/rusi/golem shape) must not
  // crash the swift evidence flow
  const retMap = parseSemanticSlices(
    "swift",
    [{ name: "Yams", purl: "pkg:swift/github.com/jpsim/Yams@5.4.0" }],
    { Metadata: {}, methods: [], dataflows: [] },
  );
  assert.deepStrictEqual(retMap.purlLocationMap, {});
});

it("keys Swift module-reference occurrences with forward slashes", () => {
  // a Windows semantics slice names the file with backslashes
  const retMap = parseSemanticSlices(
    "swift",
    [{ name: "Yams", purl: "pkg:swift/github.com/jpsim/Yams@5.4.0" }],
    {
      packages: [{ identity: "yams", name: "Yams", modules: ["Yams"] }],
      fileIndexes: {
        "src\\App\\main.swift": { moduleReferences: { Yams: [3, 7] } },
      },
    },
  );
  assert.deepStrictEqual(
    retMap.purlLocationMap["pkg:swift/github.com/jpsim/Yams@5.4.0"],
    ["src/App/main.swift#3", "src/App/main.swift#7"],
  );
});

it("names Swift occurrences relative to the project directory", () => {
  const components = [
    { name: "Yams", purl: "pkg:swift/github.com/jpsim/Yams@5.4.0" },
  ];
  const purl = components[0].purl;
  const tempDir = mkdtempSync(join(tmpdir(), "evinse-swift-paths-"));
  try {
    const realDir = join(realpathSync(tempDir), "app");
    mkdirSync(realDir);
    const main = join(realDir, "Sources", "App", "main.swift");
    const outside = join(realpathSync(tempDir), "elsewhere", "other.swift");
    const slice = (projectPath, fileIndexes) => ({
      ...(projectPath ? { projectPath } : {}),
      packages: [{ identity: "yams", name: "Yams", modules: ["Yams"] }],
      buildSymbols: { Yams: ["dump(object:)"] },
      fileIndexes,
    });
    // Module references and the symbol matching of older slices alike
    for (const fileIndexes of [
      { [main]: { moduleReferences: { Yams: [1] } } },
      { [main]: { symbolLocations: { "dump(object:)": [1] } } },
    ]) {
      assert.deepStrictEqual(
        parseSemanticSlices("swift", components, slice(realDir, fileIndexes))
          .purlLocationMap[purl],
        ["Sources/App/main.swift#1"],
      );
    }
    // A slice that does not record its project is read against the scanned
    // directory; a file outside the project keeps only its name
    const legacy = slice(undefined, {
      [main]: { moduleReferences: { Yams: [1] } },
      [outside]: { moduleReferences: { Yams: [2] } },
    });
    assert.deepStrictEqual(
      parseSemanticSlices("swift", components, legacy, realDir).purlLocationMap[
        purl
      ],
      ["Sources/App/main.swift#1", "other.swift#2"],
    );
    assert.deepStrictEqual(
      parseSemanticSlices("swift", components, legacy).purlLocationMap[purl],
      ["main.swift#1", "other.swift#2"],
    );
    // `swift build` reports the sources of a project scanned through a
    // symlink under the resolved directory
    if (process.platform !== "win32") {
      const linkDir = join(tempDir, "link");
      symlinkSync(realDir, linkDir);
      assert.deepStrictEqual(
        parseSemanticSlices(
          "swift",
          components,
          slice(linkDir, {
            [main]: { moduleReferences: { Yams: [1] } },
            [join(linkDir, "Sources", "App", "b.swift")]: {
              moduleReferences: { Yams: [4] },
            },
          }),
        ).purlLocationMap[purl],
        ["Sources/App/b.swift#4", "Sources/App/main.swift#1"],
      );
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("loadReusableSemanticsSlice only reuses slices of this project", () => {
  const tempDir = mkdtempSync(join(tmpdir(), "evinse-semantics-"));
  try {
    const bomFile = join(tempDir, "bom.json");
    const slicesFile = join(tempDir, "semantics.slices.json");
    const swiftSlice = readFileSync(
      "./test/data/swiftsem/semantics-swift-argparser-demo.json",
      { encoding: "utf-8" },
    );
    writeFileSync(bomFile, "{}");
    const past = new Date(Date.now() - 60_000);
    utimesSync(bomFile, past, past);
    writeFileSync(slicesFile, swiftSlice);
    // Same project, newer than the SBOM
    assert.ok(
      loadReusableSemanticsSlice(
        "swift",
        slicesFile,
        bomFile,
        "/src/argparser-demo",
      ),
    );
    // Another project's slice left behind in the working directory
    assert.strictEqual(
      loadReusableSemanticsSlice("swift", slicesFile, bomFile, "/src/other"),
      undefined,
    );
    // Older than the SBOM that cdxgen --evidence just wrote
    utimesSync(slicesFile, new Date(past - 60_000), new Date(past - 60_000));
    assert.strictEqual(
      loadReusableSemanticsSlice(
        "swift",
        slicesFile,
        bomFile,
        "/src/argparser-demo",
      ),
      undefined,
    );
    // A dosai report under the default file name is not a swift slice
    writeFileSync(
      slicesFile,
      JSON.stringify({ Metadata: { padding: "x".repeat(2048) }, methods: [] }),
    );
    assert.strictEqual(
      loadReusableSemanticsSlice("swift", slicesFile, bomFile, tempDir),
      undefined,
    );
    // Scala reports belong to the scalasem analyzer, which checks its own;
    // the generic reuse never takes one.
    mkdirSync(join(tempDir, "src", "main", "scala"), { recursive: true });
    writeFileSync(
      join(tempDir, "src", "main", "scala", "App.scala"),
      "object App",
    );
    writeFileSync(
      slicesFile,
      JSON.stringify({
        "src/main/scala/App.scala": {
          usedTypes: ["cats.effect.IO"],
          padding: "x".repeat(2048),
        },
      }),
    );
    assert.strictEqual(
      loadReusableSemanticsSlice("scala", slicesFile, bomFile, tempDir),
      undefined,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("names the slice-file option every slice type reads", () => {
  // The CLI declares these flags; yargs camel-cases them before evinse sees
  // them, so a hyphenated slice type has to be camel-cased to match.
  const declared = new Set([
    "usagesSlicesFile",
    "dataFlowSlicesFile",
    "reachablesSlicesFile",
    "semanticsSlicesFile",
  ]);
  for (const sliceType of ["usages", "data-flow", "reachables", "semantics"]) {
    assert.ok(
      declared.has(sliceFileOption(sliceType)),
      `${sliceType} resolves to ${sliceFileOption(sliceType)}, which no CLI flag provides`,
    );
  }
  assert.strictEqual(sliceFileOption("data-flow"), "dataFlowSlicesFile");
});

// The language becomes part of the slice and atom file names, and a config
// file in the scanned tree can set the project type it comes from.
it("creates no slice for a language that is not a plain name", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "cdxgen-slice-language-"));
  try {
    const projectDir = join(workDir, "project");
    const neighbourDir = join(workDir, "neighbour");
    mkdirSync(projectDir);
    mkdirSync(neighbourDir);
    const neighbourChunk = join(neighbourDir, "js-reachables.slices_1.json");
    writeFileSync(neighbourChunk, "[]");
    const options = { output: join(projectDir, "bom.json") };
    for (const language of [
      "../neighbour/js",
      "..\\neighbour\\js",
      join(neighbourDir, "js"),
      "..",
      "--remove-atom",
    ]) {
      for (const sliceType of ["usages", "reachables"]) {
        assert.deepStrictEqual(
          await createSlice(language, projectDir, sliceType, options),
          {},
          `${language} must not name a ${sliceType} slice`,
        );
      }
    }
    assert.ok(existsSync(neighbourChunk));
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

it("replaces an earlier analyzer run's metadata instead of appending", () => {
  const component = {
    name: "app",
    properties: [
      { name: "cdx:rusi:backend", value: "stable" },
      { name: "cdx:rusi:requestedBackend", value: "compiler" },
      { name: "cdx:rusi:dataFlowCategories", value: "env->process-exec" },
      { name: "cdx:golem:toolVersion", value: "1.0.0" },
      { name: "SrcFile", value: "Cargo.toml" },
    ],
  };
  mergeAnalyzerMetadataProperties(component, [
    { name: "cdx:rusi:backend", value: "compiler" },
    { name: "cdx:rusi:dataFlowCategories", value: "param-0->network-request" },
  ]);
  assert.deepStrictEqual(
    component.properties.map((p) => `${p.name}=${p.value}`),
    [
      "cdx:golem:toolVersion=1.0.0",
      "SrcFile=Cargo.toml",
      "cdx:rusi:backend=compiler",
      "cdx:rusi:dataFlowCategories=param-0->network-request",
    ],
  );
});

it("leaves metadata untouched when an analyzer run emits nothing", () => {
  const component = {
    properties: [{ name: "cdx:rusi:backend", value: "stable" }],
  };
  mergeAnalyzerMetadataProperties(component, []);
  mergeAnalyzerMetadataProperties(undefined, [
    { name: "cdx:rusi:backend", value: "compiler" },
  ]);
  assert.deepStrictEqual(component.properties, [
    { name: "cdx:rusi:backend", value: "stable" },
  ]);
});

it("seeds C imports from the symbols the C/C++ collector records", () => {
  const components = [
    {
      name: "zlib1g-dev",
      purl: "pkg:deb/debian/zlib1g-dev@1.3",
      evidence: { identity: { field: "purl", confidence: 0.8 } },
      properties: [
        { name: "internal:ImportedSymbols", value: "deflate|inflate" },
      ],
    },
  ];
  // the seeded maps have no prototype, so compare plain copies of them
  assert.deepStrictEqual(
    { ...initFromSbom(components, "c").purlImportsMap },
    { "pkg:deb/debian/zlib1g-dev@1.3": ["deflate", "inflate"] },
  );
  // other languages keep reading internal:ImportedModules only
  assert.deepStrictEqual(
    { ...initFromSbom(components, "java").purlImportsMap },
    {},
  );
});

// A Windows input BOM spells occurrence locations with backslashes while the
// slices give forward slashes; the seed keys both the same way so the same
// place is one occurrence (issue 4726).
it("seeds an input BOM's backslash occurrences with forward-slash keys", () => {
  const { purlLocationMap } = initFromSbom(
    [
      {
        purl: "pkg:npm/tar@6.2.1",
        evidence: {
          occurrences: [
            { location: "src\\app\\x.ts", line: 3 },
            { location: "src\\app\\y.ts" },
          ],
        },
      },
    ],
    "js",
  );
  assert.deepStrictEqual(
    [...purlLocationMap["pkg:npm/tar@6.2.1"]],
    ["src/app/x.ts#3", "src/app/y.ts"],
  );
});

// A re-run over a previous evinse output must seed the use-site keys and
// their symbols exactly as the first run wrote them, or the fresh slice merge
// would count the same use site under a line-only key beside its use-site key.
// Discussion 4565: a declaration occurrence names the manifest a component
// without observed usage is declared by, not a use site, so it seeds nothing.
it("does not seed a declaration occurrence as a use site", () => {
  const { purlLocationMap } = initFromSbom(
    [
      {
        purl: "pkg:npm/semver@7.8.6",
        evidence: {
          occurrences: [
            { location: "package-lock.json" },
            { location: "src/index.js", line: 2 },
          ],
        },
        properties: [
          {
            name: "cdx:evidence:occurrences:declaration",
            value: "package-lock.json",
          },
        ],
      },
      {
        purl: "pkg:npm/ms@2.1.3",
        evidence: { occurrences: [{ location: "package-lock.json" }] },
        properties: [
          {
            name: "cdx:evidence:occurrences:declaration",
            value: "package-lock.json",
          },
        ],
      },
    ],
    "js",
  );
  assert.deepStrictEqual(
    [...purlLocationMap["pkg:npm/semver@7.8.6"]],
    ["src/index.js#2"],
  );
  assert.strictEqual(purlLocationMap["pkg:npm/ms@2.1.3"], undefined);
});

it("seeds a use-site occurrence with its offset and symbol", () => {
  const { purlLocationMap, purlSymbolMap } = initFromSbom(
    [
      {
        purl: "pkg:npm/tar@6.2.1",
        evidence: {
          occurrences: [
            {
              location: "src/app/x.ts",
              line: 3,
              offset: 10,
              symbol: "tar.x",
            },
            // a backslash spelling keeps both the offset and the symbol
            {
              location: "src\\app\\y.ts",
              line: 4,
              symbol: "tar.y",
            },
          ],
        },
      },
    ],
    "js",
  );
  assert.deepStrictEqual(
    [...purlLocationMap["pkg:npm/tar@6.2.1"]],
    ["src/app/x.ts:3:10", "src/app/y.ts#4"],
  );
  assert.deepStrictEqual(
    { ...purlSymbolMap["pkg:npm/tar@6.2.1"] },
    {
      "src/app/x.ts:3:10": "tar.x",
      "src/app/y.ts#4": "tar.y",
    },
  );
});

// The purl and the occurrence locations come from the input BOM. A component
// whose purl is `__proto__` must not write its occurrence symbols onto
// Object.prototype, where every process.env lookup of an unset variable
// (ATOM_CMD, ...) would find them, and a location that spells a prototype
// member must seed an entry of its own.
it("does not seed Object.prototype from an input BOM's purls and locations", () => {
  const polluting = ["__proto__", "constructor", "toString"].map((purl) => ({
    purl,
    evidence: {
      occurrences: [{ location: "EVINSE_POLLUTED", symbol: "polluted" }],
    },
    properties: [{ name: "internal:ImportedModules", value: "polluted" }],
  }));
  const regular = {
    purl: "pkg:npm/left-pad@1.3.0",
    evidence: {
      occurrences: [
        { location: "toString", symbol: "shadowed" },
        { location: "__proto__", symbol: "own" },
      ],
    },
  };
  try {
    const { purlLocationMap, purlImportsMap, purlSymbolMap } = initFromSbom(
      [...polluting, regular],
      "js",
    );
    assert.strictEqual({}.EVINSE_POLLUTED, undefined);
    assert.strictEqual(Object.EVINSE_POLLUTED, undefined);
    assert.strictEqual(process.env.EVINSE_POLLUTED, undefined);
    assert.deepStrictEqual(Object.keys(purlLocationMap), [
      "pkg:npm/left-pad@1.3.0",
    ]);
    assert.deepStrictEqual(Object.keys(purlImportsMap), []);
    assert.deepStrictEqual(
      [...purlLocationMap["pkg:npm/left-pad@1.3.0"]],
      ["toString", "__proto__"],
    );
    assert.deepStrictEqual(
      { ...purlSymbolMap["pkg:npm/left-pad@1.3.0"] },
      { toString: "shadowed", ["__proto__"]: "own" },
    );
  } finally {
    delete Object.prototype.EVINSE_POLLUTED;
    delete Object.EVINSE_POLLUTED;
  }
});

it("seeds forward-slash occurrences unchanged", () => {
  const { purlLocationMap } = initFromSbom(
    [
      {
        purl: "pkg:npm/tar@6.2.1",
        evidence: { occurrences: [{ location: "src/app/x.ts", line: 3 }] },
      },
    ],
    "js",
  );
  assert.deepStrictEqual(
    [...purlLocationMap["pkg:npm/tar@6.2.1"]],
    ["src/app/x.ts#3"],
  );
});

it("turns a C include's imported symbols into usages of the component that provides it", async () => {
  const { seedCImportsFromIncludes, parseObjectSlices } = await import(
    "./evinser.js"
  );
  const dir = mkdtempSync(join(tmpdir(), "evinse-c-includes-"));
  try {
    mkdirSync(join(dir, "third_party", "zlib"), { recursive: true });
    writeFileSync(join(dir, "third_party", "zlib", "zlib.h"), "");
    const zlib = {
      name: "zlib",
      purl: "pkg:github/madler/zlib@v1.3.1",
      evidence: { identity: { field: "purl", confidence: 0.6 } },
      properties: [{ name: "cdx:cmake:sourceDir", value: "third_party/zlib" }],
    };
    const usageSlice = {
      objectSlices: [
        {
          code: '#include "zlib.h"',
          fullName: "zlib.h",
          signature: "zlib.h",
          fileName: "src/main.c",
          lineNumber: 1,
          resolvedPath: join(dir, "third_party", "zlib", "zlib.h"),
          importedSymbols: ["deflate"],
          usages: [],
        },
        {
          code: "",
          fullName: "main",
          signature: "int(void)",
          fileName: "src/main.c",
          lineNumber: 3,
          usages: [
            {
              targetObj: {
                name: "deflate",
                typeFullName: "int",
                resolvedMethod: "deflate",
                isExternal: true,
                label: "CALL",
                lineNumber: 5,
              },
              definedBy: {
                name: "deflate",
                typeFullName: "int",
                resolvedMethod: "deflate",
                isExternal: true,
                label: "CALL",
                lineNumber: 5,
              },
              invokedCalls: [],
              argToCalls: [
                {
                  callName: "deflate",
                  resolvedMethod: "deflate",
                  isExternal: true,
                  lineNumber: 5,
                },
              ],
            },
          ],
        },
      ],
    };
    const purlImportsMap = seedCImportsFromIncludes(
      usageSlice,
      [zlib],
      dir,
      {},
    );
    assert.deepStrictEqual(purlImportsMap[zlib.purl], ["deflate"]);
    const { purlLocationMap } = await parseObjectSlices(
      "c",
      usageSlice,
      undefined,
      {},
      {},
      purlImportsMap,
    );
    assert.ok(
      [...(purlLocationMap[zlib.purl] || [])].some((l) =>
        l.startsWith("src/main.c#5"),
      ),
      JSON.stringify([...(purlLocationMap[zlib.purl] || [])]),
    );
    // a component the slices show no call to (code inside the project, such
    // as a vendored library) is used where its header is included
    const { attributeCIncludes } = await import("./evinser.js");
    mkdirSync(join(dir, "vendor", "json"), { recursive: true });
    writeFileSync(join(dir, "vendor", "json", "json.h"), "");
    const json = {
      name: "json",
      purl: "pkg:generic/json#vendor/json",
      evidence: { identity: { field: "name", confidence: 0.4 } },
      properties: [{ name: "cdx:vendored:path", value: "vendor/json" }],
    };
    const withVendored = {
      objectSlices: [
        ...usageSlice.objectSlices,
        {
          code: '#include "json.h"',
          fullName: "json.h",
          signature: "json.h",
          fileName: "src/main.c",
          lineNumber: 2,
          resolvedPath: join(dir, "vendor", "json", "json.h"),
          importedSymbols: ["json_parse"],
          usages: [],
        },
      ],
    };
    const attributed = attributeCIncludes(withVendored, [zlib, json], dir);
    assert.deepStrictEqual(
      [...attributed.symbols.get(json.purl)],
      ["json_parse"],
    );
    assert.deepStrictEqual(
      [...attributed.locations.get(json.purl)],
      ["src/main.c#2"],
    );
    assert.deepStrictEqual(
      [...attributed.locations.get(zlib.purl)],
      ["src/main.c#1"],
    );
    // a report from an atom that names no resolved file changes nothing
    const old = {
      objectSlices: usageSlice.objectSlices.map(
        ({ resolvedPath, importedSymbols, ...rest }) => rest,
      ),
    };
    assert.deepStrictEqual(seedCImportsFromIncludes(old, [zlib], dir, {}), {});
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("keys a C include occurrence from a backslash file with forward slashes", () => {
  const dir = mkdtempSync(join(tmpdir(), "evinse-c-includes-sep-"));
  try {
    mkdirSync(join(dir, "vendor", "json"), { recursive: true });
    writeFileSync(join(dir, "vendor", "json", "json.h"), "");
    const json = {
      name: "json",
      purl: "pkg:generic/json#vendor/json",
      evidence: { identity: { field: "name", confidence: 0.4 } },
      properties: [{ name: "cdx:vendored:path", value: "vendor/json" }],
    };
    // a Windows usages slice names the including file with backslashes
    const attributed = attributeCIncludes(
      {
        objectSlices: [
          {
            code: '#include "json.h"',
            fullName: "json.h",
            signature: "json.h",
            fileName: "src\\main.c",
            lineNumber: 2,
            resolvedPath: join(dir, "vendor", "json", "json.h"),
            importedSymbols: ["json_parse"],
            usages: [],
          },
        ],
      },
      [json],
      dir,
    );
    assert.deepStrictEqual(
      [...attributed.locations.get(json.purl)],
      ["src/main.c#2"],
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("attributes a Conan include to the first component of that name, a Conan one before any other", () => {
  const dir = mkdtempSync(join(tmpdir(), "evinse-c-includes-conan-"));
  try {
    // a Conan 1 cache names the package in the path of the file
    const include = (header, name) => ({
      code: `#include <${header}>`,
      fullName: header,
      fileName: "src/main.c",
      lineNumber: 1,
      resolvedPath: join(
        dir,
        ".conan",
        "data",
        name,
        "1.0",
        "_",
        "_",
        "package",
        "id",
        "include",
        header,
      ),
      importedSymbols: [`${name}_init`],
      usages: [],
    });
    const components = [
      { name: "nopurl" },
      { name: "ZLIB", purl: "pkg:generic/ZLIB@1.3" },
      { name: "Zlib", purl: "pkg:conan/zlib@1.3" },
      { name: "zlib", purl: "pkg:conan/zlib@1.2" },
      { name: "Fmt", purl: "pkg:generic/fmt@10" },
      { name: "fmt", purl: "pkg:generic/fmt@9" },
    ];
    const attributed = attributeCIncludes(
      {
        objectSlices: [
          include("zlib.h", "zlib"),
          include("core.h", "FMT"),
          include("nopurl.h", "nopurl"),
          include("absent.h", "absent"),
        ],
      },
      components,
      dir,
    );
    assert.deepStrictEqual(
      [...attributed.symbols].map(([purl, names]) => [purl, [...names]]),
      [
        ["pkg:conan/zlib@1.3", ["zlib_init"]],
        ["pkg:generic/fmt@10", ["FMT_init"]],
      ],
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Every include looks its package up, so the cost must not be the product of
// the include count and the component count.
it("reads each component name a bounded number of times however many includes there are", () => {
  const dir = mkdtempSync(join(tmpdir(), "evinse-c-includes-index-"));
  try {
    const count = 200;
    let nameReads = 0;
    const components = [];
    for (let i = 0; i < count; i++) {
      const component = { purl: `pkg:conan/lib${i}@1.0` };
      Object.defineProperty(component, "name", {
        enumerable: true,
        get() {
          nameReads += 1;
          return `lib${i}`;
        },
      });
      components.push(component);
    }
    const objectSlices = [];
    for (let i = 0; i < count; i++) {
      objectSlices.push({
        code: `#include <h${i}.h>`,
        fullName: `h${i}.h`,
        fileName: "src/main.c",
        lineNumber: i + 1,
        resolvedPath: join(
          dir,
          ".conan",
          "data",
          `absent${i}`,
          "1.0",
          "_",
          "_",
          "package",
          "id",
          "include",
          `h${i}.h`,
        ),
        importedSymbols: ["f"],
        usages: [],
      });
    }
    attributeCIncludes({ objectSlices }, components, dir);
    assert.ok(
      nameReads <= count * 10,
      `${nameReads} name reads for ${count} includes and ${count} components`,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The types of a slice are looked up by name, so the number of comparisons
// does not grow with the product of the types and the imports.
it("does not compare every slice type with the imports of every purl", async () => {
  class CountingList extends Array {
    static comparisons = 0;
    includes(value) {
      CountingList.comparisons += 1;
      return super.includes(value);
    }
  }
  const count = 100;
  const purlImportsMap = {};
  for (let i = 0; i < count; i++) {
    purlImportsMap[`pkg:generic/lib${i}@1`] = CountingList.from([
      `lib${i}.Type`,
    ]);
  }
  const slice = {
    fileName: "a",
    usages: [
      {
        invokedCalls: Array.from({ length: count }, (_v, i) => ({
          resolvedMethod: `other${i}.Type`,
          isExternal: true,
          lineNumber: i + 1,
        })),
      },
    ],
  };
  const purlLocationMap = {};
  await parseSliceUsages(
    "java",
    {},
    slice,
    {},
    purlLocationMap,
    purlImportsMap,
  );
  assert.ok(
    CountingList.comparisons < count * 2,
    `${CountingList.comparisons} comparisons for ${count} types and ${count} purls`,
  );
});

it("readNamespaceMap prefers the map written next to the input BOM", () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-ns-map-"));
  try {
    const projectDir = join(root, "src");
    const outDir = join(root, "out");
    mkdirSync(projectDir);
    mkdirSync(outDir);
    const mapping = {
      "pkg:maven/org.ex/lib@1.0?type=jar": {
        jarFile: "/cache/lib-1.0.jar",
        namespaces: ["org.ex.Lib"],
      },
    };
    // cdxgen writes <output>.map next to the BOM, not into the project.
    writeFileSync(join(outDir, "bom.json.map"), JSON.stringify(mapping));
    assert.deepStrictEqual(
      readNamespaceMap(projectDir, { input: join(outDir, "bom.json") }),
      mapping,
    );
    // The project directory is still the fallback.
    assert.strictEqual(readNamespaceMap(projectDir, {}), undefined);
    writeFileSync(join(projectDir, "bom.json.map"), JSON.stringify(mapping));
    assert.deepStrictEqual(readNamespaceMap(projectDir), mapping);
    // An empty or unreadable map is ignored.
    writeFileSync(join(outDir, "empty.json.map"), "{}");
    writeFileSync(join(outDir, "broken.json.map"), "{not json");
    assert.deepStrictEqual(
      readNamespaceMap(projectDir, { input: join(outDir, "empty.json") }),
      mapping,
    );
    assert.deepStrictEqual(
      readNamespaceMap(projectDir, { input: join(outDir, "broken.json") }),
      mapping,
    );
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

// #4498 — the Go evidence path collects services from the golem report and
// merges an OpenAPI document over them: the spec --openapi-spec-file names,
// or the openapi.json an earlier `atom-tools convert -t go` left in the repo.
it("collectGoServices merges golem services with a repo OpenAPI spec", () => {
  const root = mkdtempSync(join(tmpdir(), "evinser-go-services-"));
  try {
    const golemReport = {
      services: [
        {
          id: "service|server|example.com/app|gin",
          name: "gin",
          kind: "server",
          endpoints: [
            {
              method: "GET",
              path: "/api/users/:id",
              properties: { framework: "gin" },
            },
          ],
        },
      ],
    };
    writeFileSync(
      join(root, "openapi.json"),
      JSON.stringify({
        openapi: "3.1.0",
        info: { title: "app", version: "1.0.0" },
        paths: {
          "/api/users": { post: { operationId: "createUser" } },
        },
      }),
    );
    const servicesMap = collectGoServices(golemReport, root, {});
    const names = Object.keys(servicesMap).sort();
    assert.deepStrictEqual(names, [
      "service-apiusers-post",
      "service|server|example.com/app|gin",
    ]);
    const gin = servicesMap["service|server|example.com/app|gin"];
    assert.deepStrictEqual(Array.from(gin.endpoints), ["/api/users/%7Bid%7D"]);
    const openapiService = servicesMap["service-apiusers-post"];
    assert.deepStrictEqual(Array.from(openapiService.endpoints), [
      "/api/users",
    ]);
    assert.ok(
      openapiService.properties.some(
        (p) => p.name === "cdx:service:httpMethod" && p.value === "post",
      ),
    );
    assert.ok(
      openapiService.properties.some(
        (p) => p.name === "internal:operationId" && p.value === "createUser",
      ),
    );

    // Without an openapi.json the golem services stand alone, and a missing
    // report is not an error either.
    const bareDir = join(root, "bare");
    mkdirSync(bareDir);
    const onlyGolem = collectGoServices(golemReport, bareDir, {});
    assert.deepStrictEqual(Object.keys(onlyGolem), [
      "service|server|example.com/app|gin",
    ]);
    assert.deepStrictEqual(collectGoServices(undefined, bareDir, {}), {});

    // --openapi-spec-file names a different file than the default.
    writeFileSync(
      join(bareDir, "spec.yaml-nested.json"),
      JSON.stringify({
        paths: { "/healthz": { get: {} } },
      }),
    );
    const named = collectGoServices(undefined, bareDir, {
      openapiSpecFile: "spec.yaml-nested.json",
    });
    assert.deepStrictEqual(Object.keys(named), ["service-healthz-get"]);
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

// A golem report file holding JSON null used to crash evinse -l go.
it("collectGoServices treats a null golem report as no services", () => {
  const root = mkdtempSync(join(tmpdir(), "evinser-go-null-"));
  try {
    assert.deepStrictEqual(collectGoServices(null, root, {}), {});
    assert.deepStrictEqual(collectGoServices({ services: null }, root, {}), {});
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

// Services golem 4.1.1 reported for a Go 1.22 ServeMux, a net/http listener
// and hard-coded outbound URLs; evinse writes the endpoints into the BOM.
it("collectGoServices keeps only safe, routable endpoints", () => {
  const root = mkdtempSync(join(tmpdir(), "evinser-go-routes-"));
  try {
    const servicesMap = collectGoServices(
      {
        services: [
          {
            id: "service|external|https|admin.example.com",
            name: "admin.example.com",
            kind: "external",
            scheme: "https",
            host: "admin.example.com",
            packagePath: "example.com/urls",
            endpoints: [
              {
                path: "/panel;jsessionid=ABC123",
                url: "https://admin.example.com/panel;jsessionid=ABC123",
              },
            ],
          },
          {
            id: "service|external|https|hooks.slack.com",
            name: "hooks.slack.com",
            kind: "external",
            scheme: "https",
            host: "hooks.slack.com",
            packagePath: "example.com/urls2",
            endpoints: [
              {
                path: "/services/T000/B000/XXXXXXXXXXXXXXXXXXXXXXXX",
                url: "https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXXXXXXXXXXXXXX",
              },
            ],
          },
          {
            id: "service|server|example.com/nethttp|:8080",
            name: ":8080",
            kind: "server",
            scheme: "http",
            host: ":8080",
            packagePath: "example.com/nethttp",
            endpoints: [
              {
                path: ":8080",
                properties: { framework: "net/http", handler: "mux" },
              },
            ],
          },
          {
            id: "service|server|example.com/nethttp|net/http",
            name: "net/http",
            kind: "server",
            scheme: null,
            host: null,
            packagePath: "example.com/nethttp",
            endpoints: [
              {
                path: "/GET /items/{id}",
                properties: { framework: "net/http", handler: "items" },
              },
              {
                path: "/GET /exact/{$}",
                properties: { framework: "net/http", handler: "items" },
              },
              {
                path: "/GET example.com/hosted2/{id}",
                properties: { framework: "net/http", handler: "items" },
              },
            ],
          },
        ],
      },
      root,
      {},
    );
    const endpoints = (id) => Array.from(servicesMap[id].endpoints);
    assert.deepStrictEqual(
      endpoints("service|external|https|admin.example.com"),
      ["https://admin.example.com/panel"],
    );
    assert.deepStrictEqual(
      endpoints("service|external|https|hooks.slack.com"),
      ["https://hooks.slack.com/services"],
    );
    assert.deepStrictEqual(
      endpoints("service|server|example.com/nethttp|:8080"),
      [],
    );
    const mux = servicesMap["service|server|example.com/nethttp|net/http"];
    assert.deepStrictEqual(Array.from(mux.endpoints), [
      "/items/%7Bid%7D",
      "/exact/",
      "/hosted2/%7Bid%7D",
    ]);
    assert.deepStrictEqual(
      mux.properties
        .filter((p) =>
          ["cdx:service:httpMethod", "cdx:golem:service:host"].includes(p.name),
        )
        .map((p) => `${p.name}=${p.value}`),
      ["cdx:service:httpMethod=get", "cdx:golem:service:host=example.com"],
    );
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

it("attributes JavaScript usages by module, not by bare symbol", async () => {
  const { parseSliceUsages, jsPackageOfModule } = await import("./evinser.js");
  const purlImportsMap = {
    "pkg:npm/semver@7.6.0": ["semver", "parse", "clean"],
    "pkg:npm/%40babel/parser@8.0.7": ["@babel/parser", "parse"],
    "pkg:npm/%40scope/pkg@1.0.0": ["@scope/pkg/sub"],
    "pkg:npm/ngy-cookie@1.0.0": ["ngy-cookie", "CookieService"],
    "pkg:npm/%40angular/core@19.0.0": ["@angular/core", "inject"],
    "pkg:npm/%40cdxgen/cdx-purl@1.0.0": ["@cdxgen/cdx-purl", "Purl"],
  };
  const purlLocationMap = {};
  const call = (line, module, symbol, extra = {}) => ({
    callName: symbol,
    resolvedMethod: `${module}:${symbol}`,
    paramTypes: [],
    returnType: "ANY",
    isExternal: true,
    lineNumber: line,
    columnNumber: 1,
    code: symbol,
    module,
    symbol,
    ...extra,
  });
  const slice = {
    fileName: "lib/a.js",
    usages: [
      // @babel/parser's parse: semver also exports a `parse`, and must not get it
      {
        targetObj: { name: "ast", typeFullName: "ANY", label: "LOCAL" },
        invokedCalls: [],
        argToCalls: [call(473, "@babel/parser", "parse", { position: -1 })],
      },
      // a subpath folds to its package; node builtins and project files are no packages
      {
        targetObj: { name: "x", typeFullName: "ANY", label: "LOCAL" },
        invokedCalls: [
          call(10, "@scope/pkg/sub", "f"),
          call(11, "node:fs", "readFile"),
        ],
        argToCalls: [],
      },
      // an import binding: every call it takes part in is a use of its module
      {
        targetObj: {
          name: "CookieService",
          typeFullName: "ANY",
          label: "LOCAL",
        },
        definedBy: {
          name: "require",
          typeFullName: "ANY",
          resolvedMethod: null,
          lineNumber: 6,
          label: "CALL",
          code: 'require("ngy-cookie").CookieService',
          module: "ngy-cookie",
          symbol: "CookieService",
        },
        invokedCalls: [call(46, "@angular/core", "inject")],
        argToCalls: [],
      },
      // a value returned by a package call is not a use of the package wherever it goes
      {
        targetObj: { name: "s", typeFullName: "ANY", label: "LOCAL" },
        definedBy: {
          name: "toString",
          typeFullName: "ANY",
          resolvedMethod: "@cdxgen/cdx-purl:Purl:toString",
          lineNumber: 20,
          label: "CALL",
          module: "@cdxgen/cdx-purl",
          symbol: "Purl.toString",
        },
        invokedCalls: [
          {
            callName: "decodeURIComponent",
            resolvedMethod: "__ecma.decodeURIComponent",
            paramTypes: [],
            returnType: "ANY",
            isExternal: true,
            lineNumber: 21,
          },
        ],
        argToCalls: [],
      },
    ],
  };
  await parseSliceUsages("js", {}, slice, {}, purlLocationMap, purlImportsMap);
  const at = (purl) => [...(purlLocationMap[purl] || [])].sort();
  assert.deepStrictEqual(at("pkg:npm/%40babel/parser@8.0.7"), ["lib/a.js#473"]);
  assert.deepStrictEqual(at("pkg:npm/semver@7.6.0"), []);
  assert.deepStrictEqual(at("pkg:npm/%40scope/pkg@1.0.0"), ["lib/a.js#10"]);
  assert.deepStrictEqual(at("pkg:npm/ngy-cookie@1.0.0"), [
    "lib/a.js#46",
    "lib/a.js#6",
  ]);
  assert.deepStrictEqual(at("pkg:npm/%40angular/core@19.0.0"), ["lib/a.js#46"]);
  assert.deepStrictEqual(at("pkg:npm/%40cdxgen/cdx-purl@1.0.0"), [
    "lib/a.js#20",
  ]);
  assert.strictEqual(jsPackageOfModule("lodash/fp"), "lodash");
  assert.strictEqual(jsPackageOfModule("fs"), undefined);
  assert.strictEqual(jsPackageOfModule("./local.js"), undefined);
});

it("adds every location of a matched type, not only the first", async () => {
  const { parseSliceUsages } = await import("./evinser.js");
  const purlLocationMap = {};
  const slice = {
    fileName: "app/main.py",
    usages: [
      {
        targetObj: { name: "s", typeFullName: "ANY", label: "LOCAL" },
        invokedCalls: [5, 9].map((line) => ({
          callName: "get",
          resolvedMethod: "requests.get",
          paramTypes: [],
          returnType: "ANY",
          isExternal: true,
          lineNumber: line,
        })),
        argToCalls: [],
      },
    ],
  };
  await parseSliceUsages("python", {}, slice, {}, purlLocationMap, {
    "pkg:pypi/requests@2.32.0": ["requests"],
  });
  assert.deepStrictEqual(
    [...purlLocationMap["pkg:pypi/requests@2.32.0"]].sort(),
    ["app/main.py#5", "app/main.py#9"],
  );
});

// The same two attribution paths with a Windows slice file name: the keys must
// match the forward-slash spelling an input BOM seeds, so the same place stays
// one occurrence (issue 4726).
it("keys a usages occurrence from a backslash file like the forward-slash spelling", async () => {
  const purlLocationMap = { "pkg:npm/tar@6.2.1": new Set(["src/app/x.ts#3"]) };
  attributeJsModules(
    { invokedCalls: [{ module: "tar", lineNumber: 3 }] },
    "src\\app\\x.ts",
    { "pkg:npm/tar@6.2.1": ["tar"] },
    purlLocationMap,
  );
  assert.deepStrictEqual(
    [...purlLocationMap["pkg:npm/tar@6.2.1"]],
    ["src/app/x.ts#3"],
  );

  const pythonLocationMap = {
    "pkg:pypi/requests@2.32.0": new Set(["src/app/main.py#5"]),
  };
  await parseSliceUsages(
    "python",
    {},
    {
      fileName: "src\\app\\main.py",
      usages: [
        {
          targetObj: { name: "s", typeFullName: "ANY", label: "LOCAL" },
          invokedCalls: [
            {
              callName: "get",
              resolvedMethod: "requests.get",
              paramTypes: [],
              returnType: "ANY",
              isExternal: true,
              lineNumber: 5,
            },
          ],
          argToCalls: [],
        },
      ],
    },
    {},
    pythonLocationMap,
    { "pkg:pypi/requests@2.32.0": ["requests"] },
  );
  assert.deepStrictEqual(
    [...pythonLocationMap["pkg:pypi/requests@2.32.0"]],
    ["src/app/main.py#5"],
  );
});

it("keys a usages occurrence from a forward-slash file unchanged", async () => {
  const purlLocationMap = {};
  attributeJsModules(
    { invokedCalls: [{ module: "tar", lineNumber: 3 }] },
    "src/app/x.ts",
    { "pkg:npm/tar@6.2.1": ["tar"] },
    purlLocationMap,
  );
  assert.deepStrictEqual(
    [...purlLocationMap["pkg:npm/tar@6.2.1"]],
    ["src/app/x.ts#3"],
  );
});

it("reads the field types of user defined types", async () => {
  const { parseSliceUsages } = await import("./evinser.js");
  const purlLocationMap = {};
  const udt = {
    name: "app.main.Client",
    fileName: "app/main.py",
    fields: [
      { name: "session", typeFullName: "requests.Session", lineNumber: 4 },
    ],
    procedures: [],
  };
  await parseSliceUsages("python", {}, udt, {}, purlLocationMap, {
    "pkg:pypi/requests@2.32.0": ["requests"],
  });
  assert.deepStrictEqual(
    [...purlLocationMap["pkg:pypi/requests@2.32.0"]],
    ["app/main.py#4"],
  );
});

it("does not mistake type names for object prototype members", async () => {
  const { parseSliceUsages } = await import("./evinser.js");
  const slice = {
    fileName: "lib/a.js",
    usages: [
      {
        targetObj: { name: "x", typeFullName: "ANY", label: "LOCAL" },
        invokedCalls: ["constructor", "toString", "hasOwnProperty"].map(
          (n, i) => ({
            callName: n,
            resolvedMethod: n,
            paramTypes: [],
            returnType: "ANY",
            isExternal: true,
            lineNumber: i + 1,
          }),
        ),
        argToCalls: [],
      },
    ],
  };
  await parseSliceUsages("js", {}, slice, {}, {}, { "pkg:npm/x@1.0.0": ["x"] });
});

// The purls a single type of a slice is credited to
async function creditedFor(language, imports, type, classResolver) {
  const { parseSliceUsages } = await import("./evinser.js");
  const purlLocationMap = {};
  await parseSliceUsages(
    language,
    {},
    {
      fileName: "a",
      usages: [{ targetObj: { typeFullName: type, lineNumber: 3 } }],
    },
    {},
    purlLocationMap,
    imports,
    classResolver,
  );
  return Object.entries(purlLocationMap)
    .filter(([, locations]) => locations.size)
    .map(([purl]) => purl);
}

it("credits only the longest claim that ends on a name boundary", async () => {
  const cases = [
    // [language, imports, type, credited]
    [
      "php",
      { g: ["GuzzleHttp\\"], p: ["GuzzleHttp\\Psr7\\"] },
      "GuzzleHttp\\Psr7\\Request",
      ["p"],
    ],
    ["php", { g: ["GuzzleHttp\\"] }, "GuzzleHttp\\Client.send", ["g"]],
    ["php", { a: ["Acme"] }, "AcmeOther\\X", []],
    ["php", { a: ["Acme"] }, "Acme\\X", ["a"]],
    ["php", { a: ["Acme\\"] }, "Acme\\X->run", ["a"]],
    ["php", { t: ["Twig_"] }, "\\Twig_Environment\\x", ["t"]],
    ["php", { h: ["HTMLPurifier"] }, "HTMLPurifier_Config\\x", ["h"]],
    ["php", { e: [""], n: ["\\"] }, "Foo\\Bar", []],
    [
      "php",
      { m: ["Psr\\Http\\Message\\"], f: ["Psr\\Http\\Message\\"] },
      "Psr\\Http\\Message\\UriInterface",
      ["m", "f"],
    ],
    [
      "python",
      { r: ["requests"], o: ["requests_oauthlib"] },
      "requests_oauthlib.OAuth1",
      ["o"],
    ],
    ["python", { y: ["yaml"] }, "yamlpath.Processor", []],
    [
      "python",
      { z: ["zope"], i: ["zope.interface"] },
      "zope.interface.declarations",
      ["i"],
    ],
    ["python", { z: ["zope"], e: [""] }, "zope.event", ["z"]],
    ["ruby", { r: ["Rack"], a: ["RackAttack"] }, "RackAttack::Request", ["a"]],
    ["ruby", { r: ["Rack"] }, "RackAttack::Request", []],
    [
      "ruby",
      { r: ["Faraday"], a: ["Faraday::Retry"] },
      "Faraday::Retry::Middleware",
      ["a"],
    ],
    // atom joins a resolved method with dots
    [
      "ruby",
      { r: ["Faraday"], a: ["::Faraday::Retry"] },
      "Faraday.Retry.Middleware.initialize",
      ["a"],
    ],
    // a gem that lists only nested constants
    ["ruby", { a: ["Faraday::Retry"] }, "Faraday", ["a"]],
    ["ruby", { a: ["Faraday::Retry"] }, "Faraday::Error", ["a"]],
    ["ruby", { a: ["FaradayMiddleware::Gzip"] }, "Faraday", []],
    ["ruby", { r: ["Faraday"] }, "<tmp-0> = Faraday::Connection.new", ["r"]],
  ];
  for (const [language, imports, type, expected] of cases) {
    assert.deepStrictEqual(
      await creditedFor(language, imports, type),
      expected,
      `${language} ${type} ${JSON.stringify(imports)}`,
    );
  }
});

it("prefers the installed composer class file in the usages path", async () => {
  const imports = {
    "pkg:composer/laravel/framework@13.0.0": ["Illuminate\\"],
    "pkg:composer/laravel/ui@4.6.3": ["Illuminate\\Foundation\\Auth\\"],
  };
  const type = "Illuminate\\Foundation\\Auth\\User";
  assert.deepStrictEqual(
    await creditedFor("php", imports, type, () => ["laravel/framework"]),
    ["pkg:composer/laravel/framework@13.0.0"],
  );
  // no file, or a package the BOM does not name: the longest claim
  for (const holders of [[], ["other/package"]]) {
    assert.deepStrictEqual(
      await creditedFor("php", imports, type, () => holders),
      ["pkg:composer/laravel/ui@4.6.3"],
    );
  }
});

it("seeds no empty claim from the input BOM", () => {
  const component = (name, value) => ({
    purl: "pkg:composer/a/b@1",
    evidence: { identity: [] },
    properties: [{ name, value }],
  });
  for (const [language, name, value, expected] of [
    ["php", "internal:Namespaces", "", []],
    ["php", "internal:Namespaces", ", Foo\\", ["Foo\\"]],
    ["ruby", "internal:Namespaces", "Rack, ", ["Rack"]],
    ["python", "internal:ImportedModules", "", []],
    ["python", "internal:ImportedModules", "yaml,,six", ["yaml", "six"]],
  ]) {
    const { purlImportsMap } = initFromSbom([component(name, value)], language);
    assert.deepStrictEqual(purlImportsMap["pkg:composer/a/b@1"], expected);
  }
});

// A type is looked up in an index of the imports rather than compared with
// every import of every purl; the index keeps the three ways of matching.
it("matches a type with the imports by name, and by longest prefix for php, python and ruby", async () => {
  const imports = (sep) => ({
    "pkg:generic/whole@1": [`Foo${sep}Bar`],
    "pkg:generic/shorter@1": ["Zed", "Foo"],
    "pkg:generic/longer@1": [`Foo${sep}Bar${sep}Baz`],
    "pkg:generic/other@1": ["Qux"],
  });
  const matched = async (language, type, purlImportsMap) => {
    const purlLocationMap = {};
    const slice = {
      fileName: "a",
      usages: [
        {
          invokedCalls: [
            { resolvedMethod: type, isExternal: true, lineNumber: 3 },
          ],
        },
      ],
    };
    await parseSliceUsages(
      language,
      {},
      slice,
      {},
      purlLocationMap,
      purlImportsMap,
    );
    for (const locations of Object.values(purlLocationMap)) {
      assert.deepStrictEqual([...locations], ["a#3"]);
    }
    return Object.keys(purlLocationMap);
  };
  assert.deepStrictEqual(await matched("java", "Foo.Bar", imports(".")), [
    "pkg:generic/whole@1",
  ]);
  for (const [language, type, sep] of [
    ["php", "Foo\\Bar", "\\"],
    ["python", "Foo.Bar", "."],
  ]) {
    assert.deepStrictEqual(await matched(language, type, imports(sep)), [
      "pkg:generic/whole@1",
    ]);
  }
  // One imports map, and so one index, serves every slice of a report
  const rubyImports = imports("::");
  assert.deepStrictEqual(await matched("ruby", "Zed", rubyImports), [
    "pkg:generic/shorter@1",
  ]);
  for (const type of ["Foo::Bar", "Foo::Bar"]) {
    assert.deepStrictEqual(await matched("ruby", type, rubyImports), [
      "pkg:generic/whole@1",
      "pkg:generic/longer@1",
    ]);
  }
  const dataFlowFrames = await collectDataFlowFrames(
    "java",
    {},
    { graph: { nodes: [{ id: 1, typeFullName: "Foo.Bar" }] }, paths: [[1]] },
    {},
    {},
    imports("."),
  );
  assert.deepStrictEqual(Object.keys(dataFlowFrames), ["pkg:generic/whole@1"]);
});

it("reads JavaScript routes from the code field", () => {
  const route = 'app.get("/users/:id", (req, res) => {})';
  const slice = (entry) => ({
    fullName: "server.js::program",
    fileName: "server.js",
    usages: [
      {
        targetObj: {
          name: "app",
          typeFullName: "express:Express",
          label: "LOCAL",
        },
        invokedCalls: [entry],
      },
    ],
  });
  const fromCode = {};
  detectServicesFromUsages(
    "js",
    slice({
      callName: "get",
      resolvedMethod: "express:Express:get",
      code: route,
      lineNumber: 3,
    }),
    fromCode,
  );
  const fromResolved = {};
  detectServicesFromUsages(
    "js",
    slice({ callName: "get", resolvedMethod: route, lineNumber: 3 }),
    fromResolved,
  );
  const endpoints = (m) =>
    Object.values(m)
      .flatMap((s) => [...s.endpoints])
      .sort();
  assert.ok(endpoints(fromResolved).length > 0);
  assert.deepStrictEqual(endpoints(fromCode), endpoints(fromResolved));
});

// The callsites slice (atom `callsites`): every record's own (file, line) is an
// occurrence of each purl whose package matches the record's module. Node
// builtins and relative specifiers are not packages.
it("attributes callsites records to the packages of their modules", () => {
  const purlImportsMap = {
    "pkg:npm/tar@6.2.1": ["tar"],
    "pkg:npm/%40babel/parser@7.25.0": ["@babel/parser"],
    "pkg:npm/lodash@4.17.21": ["lodash"],
  };
  const purlLocationMap = {};
  attributeJsCallsites(
    {
      callsites: [
        {
          file: "lib/archive.js",
          line: 6,
          col: 9,
          method: "lib/archive.js::program:extract",
          module: "tar",
          path: "x",
          kind: "call",
          via: "binding",
          resolvedMethod: "tar:x",
        },
        {
          file: "lib/parse.js",
          line: 12,
          col: 3,
          method: "lib/parse.js::program",
          module: "@babel/parser",
          path: "parse",
          kind: "call",
          via: "binding",
          resolvedMethod: "@babel/parser:parse",
        },
        {
          file: "lib/builtin.js",
          line: 3,
          col: 0,
          method: "lib/builtin.js::program",
          module: "node:fs",
          path: "readFileSync",
          kind: "call",
          via: "binding",
          resolvedMethod: "node:fs:readFileSync",
        },
        {
          file: "lib/relative.js",
          line: 4,
          col: 0,
          method: "lib/relative.js::program",
          module: "./util",
          path: "f",
          kind: "ref",
          via: "binding",
          resolvedMethod: "",
        },
        {
          file: "lib/unresolved.js",
          line: 0,
          col: 0,
          method: "lib/unresolved.js::program",
          module: "lodash",
          path: "",
          kind: "ref",
          via: "binding",
          resolvedMethod: "",
        },
        {
          file: "lib/unknown-line.js",
          line: -1,
          col: -1,
          method: "lib/unknown-line.js::program",
          module: "lodash",
          path: "Model",
          kind: "extends",
          via: "name",
          resolvedMethod: "",
        },
      ],
    },
    purlImportsMap,
    purlLocationMap,
  );
  // a record with a column is keyed file:line:col (its own use site)
  assert.deepEqual(
    [...purlLocationMap["pkg:npm/tar@6.2.1"]],
    ["lib/archive.js:6:9"],
  );
  assert.deepEqual(
    [...purlLocationMap["pkg:npm/%40babel/parser@7.25.0"]],
    ["lib/parse.js:12:3"],
  );
  // node:fs and relative specifiers have no package; a record without a line (0, or
  // atom's -1 for unknown) is not an occurrence
  assert.ok(!purlLocationMap["pkg:npm/lodash@4.17.21"]);
});

// A package present in several versions gets its occurrences on every purl, the
// same behaviour the usages attribution keeps.
it("attributes a callsites record to every purl of the package", () => {
  const purlImportsMap = {
    "pkg:npm/lodash@4.17.21": ["lodash"],
    "pkg:npm/lodash@3.10.1": ["lodash"],
  };
  const purlLocationMap = {};
  attributeJsCallsites(
    {
      callsites: [
        {
          file: "src/a.js",
          line: 2,
          col: 0,
          method: "src/a.js::program",
          module: "lodash",
          path: "flatten",
          kind: "call",
          via: "binding",
          resolvedMethod: "lodash:flatten",
        },
      ],
    },
    purlImportsMap,
    purlLocationMap,
  );
  for (const purl of Object.keys(purlImportsMap)) {
    assert.deepEqual([...purlLocationMap[purl]], ["src/a.js:2:0"]);
  }
});

// One occurrence per use site (issue 4726): two callsites records on one line
// at different columns are two occurrences, each carrying its column as
// `offset` and module joined with path by "." as `symbol`. A record without a
// column keys the line and its occurrence has no `offset`; a record without a
// `path` leaves the symbol at the bare module.
it("writes one occurrence per use site, with the column as offset and the member as symbol", async () => {
  const { createEvinseFile } = await import("./evinser.js");
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-occ-sites-"));
  try {
    const purl = "pkg:npm/tar@6.2.1";
    const bomFile = join(tmpDir, "bom.json");
    const bom = {
      bomFormat: "CycloneDX",
      specVersion: 1.6,
      metadata: {},
      components: [
        {
          type: "library",
          name: "tar",
          version: "6.2.1",
          purl,
          properties: [{ name: "internal:ImportedModules", value: "tar" }],
          evidence: {},
        },
      ],
    };
    writeFileSync(bomFile, JSON.stringify(bom));
    const { purlLocationMap, purlImportsMap, purlSymbolMap } = initFromSbom(
      bom.components,
      "js",
    );
    attributeJsCallsites(
      {
        callsites: [
          // two reads of one member on one line, at columns 10 and 20
          { file: "src/app/x.ts", line: 3, col: 10, module: "tar", path: "x" },
          { file: "src/app/x.ts", line: 3, col: 20, module: "tar", path: "x" },
          // atom counts columns from 0: a use at the start of a line is column 0
          { file: "src/app/w.ts", line: 2, col: 0, module: "tar", path: "w" },
          // a record without a column (atom writes -1) names the line
          { file: "src/app/y.ts", line: 4, col: -1, module: "tar", path: "y" },
          // a record without a path leaves the symbol at the module
          { file: "src/app/z.ts", line: 5, col: 7, module: "tar", path: "" },
        ],
      },
      purlImportsMap,
      purlLocationMap,
      purlSymbolMap,
    );
    assert.deepStrictEqual([...purlLocationMap[purl]].sort(), [
      "src/app/w.ts:2:0",
      "src/app/x.ts:3:10",
      "src/app/x.ts:3:20",
      "src/app/y.ts#4",
      "src/app/z.ts:5:7",
    ]);
    const bomJson = await createEvinseFile(
      { purlLocationMap, purlSymbolMap, dataFlowFrames: {} },
      { input: bomFile, output: join(tmpDir, "bom.evinse.json") },
    );
    assert.deepStrictEqual(bomJson.components[0].evidence.occurrences, [
      { location: "src/app/w.ts", line: 2, offset: 0, symbol: "tar.w" },
      {
        location: "src/app/x.ts",
        line: 3,
        offset: 10,
        symbol: "tar.x",
      },
      {
        location: "src/app/x.ts",
        line: 3,
        offset: 20,
        symbol: "tar.x",
      },
      { location: "src/app/y.ts", line: 4, symbol: "tar.y" },
      { location: "src/app/z.ts", line: 5, offset: 7, symbol: "tar" },
    ]);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// An occurrence seeded from an input BOM with only location and line is the
// same place as a callsites occurrence at that line, so once the use site
// exists the line-only occurrence is dropped rather than kept beside it.
it("drops the line-only occurrence of a line a use site names", async () => {
  const { createEvinseFile } = await import("./evinser.js");
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-occ-subsume-"));
  try {
    const purl = "pkg:npm/tar@6.2.1";
    const bomFile = join(tmpDir, "bom.json");
    const bom = {
      bomFormat: "CycloneDX",
      specVersion: 1.6,
      metadata: {},
      components: [
        {
          type: "library",
          name: "tar",
          version: "6.2.1",
          purl,
          properties: [{ name: "internal:ImportedModules", value: "tar" }],
          evidence: {
            occurrences: [
              // a line a callsites record names, and one no record names
              { location: "src/app/x.ts", line: 3 },
              { location: "src/app/w.ts", line: 8 },
            ],
          },
        },
      ],
    };
    writeFileSync(bomFile, JSON.stringify(bom));
    const { purlLocationMap, purlImportsMap, purlSymbolMap } = initFromSbom(
      bom.components,
      "js",
    );
    attributeJsCallsites(
      {
        callsites: [
          { file: "src/app/x.ts", line: 3, col: 10, module: "tar", path: "x" },
        ],
      },
      purlImportsMap,
      purlLocationMap,
      purlSymbolMap,
    );
    const bomJson = await createEvinseFile(
      { purlLocationMap, purlSymbolMap, dataFlowFrames: {} },
      { input: bomFile, output: join(tmpDir, "bom.evinse.json") },
    );
    assert.deepStrictEqual(bomJson.components[0].evidence.occurrences, [
      { location: "src/app/w.ts", line: 8 },
      { location: "src/app/x.ts", line: 3, offset: 10, symbol: "tar.x" },
    ]);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// A re-run of evinse over its own output must give the same occurrences, not
// more: the first run writes file:line:offset keys and their symbols, and the
// second run seeds exactly those before the slice re-adds them.
it("evinse over its own output writes the same occurrences", async () => {
  const { createEvinseFile } = await import("./evinser.js");
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-occ-rerun-"));
  try {
    const purl = "pkg:npm/tar@6.2.1";
    const bomFile = join(tmpDir, "bom.json");
    const bom = {
      bomFormat: "CycloneDX",
      specVersion: 1.6,
      metadata: {},
      components: [
        {
          type: "library",
          name: "tar",
          version: "6.2.1",
          purl,
          properties: [{ name: "internal:ImportedModules", value: "tar" }],
          evidence: { occurrences: [{ location: "src/app/x.ts", line: 5 }] },
        },
      ],
    };
    writeFileSync(bomFile, JSON.stringify(bom));
    const slices = {
      callsites: [
        { file: "src/app/x.ts", line: 3, col: 10, module: "tar", path: "x" },
        { file: "src/app/x.ts", line: 5, col: 7, module: "tar", path: "x" },
        { file: "src/app/x.ts", line: 9, col: -1, module: "tar", path: "x" },
      ],
    };
    const runEvinse = async (input) => {
      const { purlLocationMap, purlImportsMap, purlSymbolMap } = initFromSbom(
        JSON.parse(readFileSync(input, "utf8")).components,
        "js",
      );
      attributeJsCallsites(
        slices,
        purlImportsMap,
        purlLocationMap,
        purlSymbolMap,
      );
      return createEvinseFile(
        { purlLocationMap, purlSymbolMap, dataFlowFrames: {} },
        {
          input,
          output: join(tmpDir, `out-${Date.now()}-${Math.random()}.json`),
        },
      );
    };
    const first = await runEvinse(bomFile);
    const firstFile = join(tmpDir, "first.json");
    writeFileSync(firstFile, JSON.stringify(first));
    const second = await runEvinse(firstFile);
    assert.deepStrictEqual(
      second.components[0].evidence.occurrences,
      first.components[0].evidence.occurrences,
    );
    assert.deepStrictEqual(first.components[0].evidence.occurrences, [
      { location: "src/app/x.ts", line: 9, symbol: "tar.x" },
      { location: "src/app/x.ts", line: 3, offset: 10, symbol: "tar.x" },
      { location: "src/app/x.ts", line: 5, offset: 7, symbol: "tar.x" },
    ]);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// The issue 4726 case whole: a Windows cdxgen BOM spells the place with
// backslashes, the callsites slice with forward slashes, and evinse writes one
// occurrence, not one per spelling.
it("writes one occurrence for the BOM's backslash spelling and the slice's forward slashes", async () => {
  const { createEvinseFile } = await import("./evinser.js");
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-occ-sep-"));
  try {
    const purl = "pkg:npm/tar@6.2.1";
    const bomFile = join(tmpDir, "bom.json");
    const bom = {
      bomFormat: "CycloneDX",
      specVersion: 1.6,
      metadata: {},
      components: [
        {
          type: "library",
          name: "tar",
          version: "6.2.1",
          purl,
          properties: [{ name: "internal:ImportedModules", value: "tar" }],
          evidence: {
            occurrences: [{ location: "src\\app\\x.ts", line: 3 }],
          },
        },
      ],
    };
    writeFileSync(bomFile, JSON.stringify(bom));
    const { purlLocationMap, purlImportsMap, purlSymbolMap } = initFromSbom(
      bom.components,
      "js",
    );
    attributeJsCallsites(
      {
        callsites: [
          { file: "src/app/x.ts", line: 3, module: "tar", path: "x" },
        ],
      },
      purlImportsMap,
      purlLocationMap,
      purlSymbolMap,
    );
    const bomJson = await createEvinseFile(
      { purlLocationMap, purlSymbolMap, dataFlowFrames: {} },
      { input: bomFile, output: join(tmpDir, "bom.evinse.json") },
    );
    assert.deepStrictEqual(bomJson.components[0].evidence.occurrences, [
      { location: "src/app/x.ts", line: 3, symbol: "tar.x" },
    ]);
    // the written file carries the same single occurrence
    const written = JSON.parse(
      readFileSync(join(tmpDir, "bom.evinse.json"), "utf8"),
    );
    assert.deepStrictEqual(written.components[0].evidence.occurrences, [
      { location: "src/app/x.ts", line: 3, symbol: "tar.x" },
    ]);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// The good twin: both spellings use forward slashes and the place stays one
// occurrence.
it("writes one occurrence when BOM and slice spell the place the same way", async () => {
  const { createEvinseFile } = await import("./evinser.js");
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-occ-same-"));
  try {
    const purl = "pkg:npm/tar@6.2.1";
    const bomFile = join(tmpDir, "bom.json");
    const bom = {
      bomFormat: "CycloneDX",
      specVersion: 1.6,
      metadata: {},
      components: [
        {
          type: "library",
          name: "tar",
          version: "6.2.1",
          purl,
          properties: [{ name: "internal:ImportedModules", value: "tar" }],
          evidence: { occurrences: [{ location: "src/app/x.ts", line: 3 }] },
        },
      ],
    };
    writeFileSync(bomFile, JSON.stringify(bom));
    const { purlLocationMap, purlImportsMap, purlSymbolMap } = initFromSbom(
      bom.components,
      "js",
    );
    attributeJsCallsites(
      {
        callsites: [
          { file: "src/app/x.ts", line: 3, module: "tar", path: "x" },
        ],
      },
      purlImportsMap,
      purlLocationMap,
      purlSymbolMap,
    );
    const bomJson = await createEvinseFile(
      { purlLocationMap, purlSymbolMap, dataFlowFrames: {} },
      { input: bomFile, output: join(tmpDir, "bom.evinse.json") },
    );
    assert.deepStrictEqual(bomJson.components[0].evidence.occurrences, [
      { location: "src/app/x.ts", line: 3, symbol: "tar.x" },
    ]);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// The crypto-generate pool is tag-driven (maintainer decision, 2026-10-27): a
// node pools its pkg: tags only when it carries crypto-generate. Code that
// merely reads encrypt/decrypt/sign - Object.assign, signing.loads - pools
// nothing, and a node without a code field must not trip the pool either. The
// records are trimmed from real atom output (django-DefectDojo,
// runs/t15-p0/django-DefectDojo, python-reachables.slices_18.json).
it("pools a purl only from a crypto-generate tag, not from code substrings", () => {
  const cryptographyFlow = {
    purls: ["pkg:pypi/cryptography@50.0.1"],
    flows: [
      {
        tags: "pkg:pypi/cryptography@50.0.1, crypto, crypto-algorithm",
        code: "AESGCM(key)",
        parentFileName: "dojo/utils.py",
        parentMethodName: "dojo_crypto_encrypt",
        lineNumber: 1041,
      },
      {
        tags: "pkg:pypi/cryptography@50.0.1, crypto, crypto-generate",
        code: 'tmp141.encrypt(nonce, plaintext.encode("utf-8"), None)',
        parentFileName: "dojo/utils.py",
        parentMethodName: "dojo_crypto_encrypt",
        lineNumber: 1041,
      },
    ],
  };
  const djangoAssignFlow = {
    purls: ["pkg:pypi/django@5.2.17"],
    flows: [
      {
        tags: "pkg:pypi/django@5.2.17",
        code: "Object.assign(settings, overrides)",
        parentFileName: "dojo/settings.py",
        lineNumber: 99,
      },
    ],
  };
  const djangoSigningFlow = {
    purls: ["pkg:pypi/django@5.2.17"],
    flows: [
      {
        tags: "pkg:pypi/django@5.2.17",
        code: "signing.loads(raw, salt = CURSOR_SALT)",
        parentFileName: "dojo/utils.py",
        lineNumber: 100,
      },
    ],
  };
  const retMap = collectReachableFrames("python", {
    reachables: [cryptographyFlow, djangoAssignFlow, djangoSigningFlow],
  });
  const pooledPurls = Object.keys(retMap.cryptoGeneratePurls).sort();
  assert.deepEqual(pooledPurls, ["pkg:pypi/cryptography@50.0.1"]);
  // `AESGCM(key)` states a generic AES-GCM with no key size: no sized
  // registry entry names it, so it pools no component (#4921). The old
  // text matching emitted the bare `aes` NIST arc OID for it, which names
  // no cipher at all.
  assert.deepEqual(
    Array.from(retMap.cryptoGeneratePurls["pkg:pypi/cryptography@50.0.1"]),
    [],
  );
  assert.deepEqual(retMap.cryptoComponents, []);
  // frames are unaffected by the pool rule
  assert.deepEqual(Object.keys(retMap.dataFlowFrames).sort(), [
    "pkg:pypi/cryptography@50.0.1",
    "pkg:pypi/django@5.2.17",
  ]);
});

// #4921: the Java fixture from the issue, as reachables flows. Each flow's
// algorithm node is tagged crypto-algorithm and states the name the way JCA
// writes it; sibling nodes state key sizes and operations.
it("collectReachableFrames() parses flow algorithm names whole, with evidence", () => {
  const node = (code, line, extra = {}) => ({
    tags: "pkg:maven/demo@1.0, crypto, crypto-algorithm",
    code,
    parentFileName: "src/main/java/demo/Crypto.java",
    parentMethodName: "seal",
    lineNumber: line,
    ...extra,
  });
  const flow = (flows) => ({ purls: ["pkg:maven/demo@1.0"], flows });
  const retMap = collectReachableFrames("java", {
    reachables: [
      flow([
        node('KeyGenerator.getInstance("AES")', 12),
        node("kg.init(256)", 13, { tags: "pkg:maven/demo@1.0, crypto" }),
        node('Cipher.getInstance("AES/GCM/NoPadding")', 15),
        node(
          "c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv))",
          16,
          {
            tags: "pkg:maven/demo@1.0, crypto",
          },
        ),
      ]),
      flow([node('Cipher.getInstance("DESede/CBC/PKCS5Padding")', 22)]),
      flow([node('Mac.getInstance("HmacSHA256")', 28)]),
      flow([node('MessageDigest.getInstance("SHA-256")', 33)]),
      flow([
        node('KeyPairGenerator.getInstance("RSA")', 37),
        node("kpg.initialize(2048)", 38, {
          tags: "pkg:maven/demo@1.0, crypto",
        }),
      ]),
      flow([node('Signature.getInstance("SHA256withRSA")', 40)]),
    ],
  });
  const byOid = new Map(
    retMap.cryptoComponents.map((c) => [c.cryptoProperties.oid, c]),
  );
  const names = retMap.cryptoComponents.map((c) => c.name).sort();
  // AES-256-GCM (sized by the init(256) sibling), 3DES-CBC with no single
  // DES beside it, hmacWithSHA256, sha-256, rsaEncryption at 2048, and
  // sha256WithRSAEncryption - and no bare AES arc, DES, des-EDE, hmacSHA or
  // rsaSignature anywhere.
  assert.deepEqual(names, [
    "3DES-CBC",
    "AES-256-GCM",
    "HMAC-SHA-256",
    "RSA-2048",
    "SHA-256",
    "SHA256-RSA",
  ]);
  const aes = byOid.get("2.16.840.1.101.3.4.1.46");
  assert.strictEqual(aes.cryptoProperties.algorithmProperties.mode, "gcm");
  assert.strictEqual(aes.cryptoProperties.algorithmProperties.padding, "raw");
  assert.ok(
    aes.cryptoProperties.algorithmProperties.cryptoFunctions.includes(
      "encrypt",
    ),
  );
  assert.ok(
    aes.properties.some(
      (p) =>
        p.name === "cdx:crypto:sourceType" && p.value === "atom:crypto-flow",
    ),
  );
  assert.ok(aes.evidence.occurrences.length >= 1);
  assert.ok(
    aes.evidence.occurrences.some((o) => o.line === 15),
    "the AES/GCM sighting carries the algorithm node's line",
  );
  const rsa = byOid.get("1.2.840.113549.1.1.1");
  assert.strictEqual(
    rsa.cryptoProperties.algorithmProperties.parameterSetIdentifier,
    "2048",
  );
  const triple = byOid.get("1.2.840.113549.3.7");
  assert.strictEqual(triple.cryptoProperties.algorithmProperties.mode, "cbc");
});

it("collectReachableFrames() states the size or curve of Java key pairs", () => {
  // The reachables slices atom wrote for small Java classes, trimmed to the
  // fields read here.
  const reachables = JSON.parse(
    readFileSync(
      new URL(
        "../../test/data/atom-key-sizes/java-reachables.json",
        import.meta.url,
      ),
      "utf-8",
    ),
  );
  const { cryptoComponents } = collectReachableFrames("java", { reachables });
  const sites = Object.fromEntries(
    cryptoComponents.map((component) => [
      component.name,
      component.evidence.occurrences.map(
        ({ location, line }) => `${location.split("/").pop()}:${line}`,
      ),
    ]),
  );
  assert.deepStrictEqual(sites, {
    // Line 26 passes an RSAKeyGenParameterSpec.
    "RSA-1024": ["KeySizes.java:14", "KeySizes.java:26"],
    "RSA-2048": ["KeySizes.java:20", "TwoKeys.java:8", "TwoKeys.java:18"],
    // Sizes atom does not resolve, and a flow of the 2048-bit key in
    // TwoKeys.java that runs on into the 1024-bit DSA generator.
    RSA: [
      "KeySizes.java:33",
      "KeySizes.java:39",
      "KeySizes.java:45",
      "KeySizes.java:55",
      "TwoKeys.java:8",
    ],
    "FFDH-1024": ["KeySizes.java:61"],
    "DSA-1024": ["KeySizes.java:67", "TwoKeys.java:11", "TwoKeys.java:24"],
    // More.java:9 is `initialize(192)` on an EC generator.
    "ECDSA-P192": ["KeySizes.java:73", "KeySizes.java:74", "More.java:9"],
    "ECDSA-P256": ["KeySizes.java:79", "KeySizes.java:80"],
    MD5: ["More.java:15"],
    "SHA-256": ["More.java:16"],
  });
  assert.deepStrictEqual(
    cryptoComponents
      .filter(
        ({ cryptoProperties }) =>
          cryptoProperties.algorithmProperties.classicalSecurityLevel < 112,
      )
      .map(({ name }) => name)
      .sort(),
    ["DSA-1024", "ECDSA-P192", "FFDH-1024", "RSA-1024"],
  );
});

it("collectReachableFrames() keeps each sighting's operations, callstack and occurrence function to its own flow", () => {
  const node = (code, line, file, method) => ({
    code,
    lineNumber: line,
    parentFileName: file,
    parentMethodName: method,
    tags: "crypto",
  });
  const { cryptoComponents } = collectReachableFrames("java", [
    {
      flows: [
        node('MessageDigest.getInstance("SHA-256")', 5, "A.java", "hashIt"),
        node("md.digest(x)", 6, "A.java", "hashIt"),
      ],
    },
    {
      flows: [
        node('MessageDigest.getInstance("SHA-256")', 9, "B.java", "other"),
        node("md.digest(y)", 10, "B.java", "other"),
      ],
    },
    {
      flows: [
        node('Mac m = Mac.getInstance("HmacSHA256")', 30, "D.java", "mac"),
        node("m.doFinal(d)", 31, "D.java", "mac"),
        node('MessageDigest.getInstance("MD5")', 32, "D.java", "mac"),
      ],
    },
  ]);
  const byName = new Map(cryptoComponents.map((c) => [c.name, c]));
  // The MD5 node after the Mac belongs to MD5, not to the HMAC.
  assert.deepStrictEqual(
    byName.get("HMAC-SHA-256").cryptoProperties.algorithmProperties
      .cryptoFunctions,
    ["tag"],
  );
  assert.deepStrictEqual(
    byName.get("MD5").cryptoProperties.algorithmProperties.cryptoFunctions,
    ["digest"],
  );
  // Two flows are two paths: the callstack is the first one only.
  const sha = byName.get("SHA-256");
  assert.deepStrictEqual(
    sha.evidence.callstack.frames.map((f) => `${f.fullFilename}:${f.line}`),
    ["A.java:5", "A.java:6"],
  );
  // Every frame carries the module the 1.6 and 1.7 schemas require.
  assert.ok(
    cryptoComponents
      .flatMap((c) => c.evidence?.callstack?.frames || [])
      .every((f) => typeof f.module === "string"),
  );
  // Each flow occurrence names its operation like a JavaScript call does.
  assert.deepStrictEqual(
    sha.evidence.occurrences.map((o) => [o.location, o.additionalContext]),
    [
      ["A.java", "cryptoFunction=digest"],
      ["B.java", "cryptoFunction=digest"],
    ],
  );
});

it("keeps pooling and frames for a crypto-generate node without code", () => {
  const retMap = collectReachableFrames("python", {
    reachables: [
      {
        purls: ["pkg:pypi/cryptography@50.0.1"],
        flows: [
          {
            tags: "pkg:pypi/cryptography@50.0.1, crypto, crypto-generate",
            parentFileName: "dojo/utils.py",
            lineNumber: 1041,
          },
        ],
      },
    ],
  });
  assert.deepEqual(Object.keys(retMap.cryptoGeneratePurls), [
    "pkg:pypi/cryptography@50.0.1",
  ]);
  assert.ok(retMap.dataFlowFrames["pkg:pypi/cryptography@50.0.1"].length);
});

// A flow purl without a version attaches to every BOM component of the same
// package name, whatever its version (maintainer decision, 2026-10-27). chen
// leaves the version off exactly when it cannot pick one between apps that pin
// the package differently (T13's bulletproof-react `pkg:npm/marked`, pinned
// 12.0.2 and 14.0.0 by two apps).
it("indexes versionless flow purls for every version of the package", () => {
  assert.equal(versionlessPurlKey("pkg:npm/marked"), "npm//marked");
  assert.equal(versionlessPurlKey("pkg:npm/marked@12.0.2"), "npm//marked");
  assert.equal(versionlessPurlKey("pkg:npm/marked@14.0.0"), "npm//marked");
  // qualifiers and subpath do not take part in the key either
  assert.equal(
    versionlessPurlKey("pkg:maven/commons-digester3@3.2?type=jar"),
    versionlessPurlKey("pkg:maven/commons-digester3"),
  );
  assert.equal(versionlessPurlKey("not-a-purl"), undefined);

  const index = indexVersionlessPurls({
    "pkg:npm/marked": [["stack-from-versionless"]],
    "pkg:npm/express@4.22.3": [["stack-from-express"]],
  });
  assert.deepEqual(Object.keys(index), ["npm//marked"]);
  // the createEvinseFile lookup: both pinned versions resolve to the
  // versionless entry, express stays on its exact purl
  assert.deepEqual(index[versionlessPurlKey("pkg:npm/marked@12.0.2")], [
    ["stack-from-versionless"],
  ]);
  assert.deepEqual(index[versionlessPurlKey("pkg:npm/marked@14.0.0")], [
    ["stack-from-versionless"],
  ]);
  assert.equal(index[versionlessPurlKey("pkg:npm/express@4.22.3")], undefined);

  const cryptoIndex = indexVersionlessCrypto({
    "pkg:npm/marked": new Set(["crypto/algorithm/aes@2.16.840.1.101.3.4.1"]),
    "pkg:npm/express@4.22.3": new Set([
      "crypto/algorithm/aes@2.16.840.1.101.3.4.1",
    ]),
  });
  assert.deepEqual(Object.keys(cryptoIndex), ["npm//marked"]);
  assert.deepEqual(Array.from(cryptoIndex["npm//marked"]), [
    "crypto/algorithm/aes@2.16.840.1.101.3.4.1",
  ]);
});

// Every version of the package is tagged, and a dependency lists the whole
// pool or nothing. Versions and algorithms both come from the scanned project,
// so the lists together stay within evinser.js's MAX_CRYPTO_PROVIDES: a lock
// file of many versions and one flow naming many algorithms must not write
// their product.
it("bounds the provides lists a versionless crypto pool adds to the BOM", async () => {
  const { createEvinseFile } = await import("./evinser.js");
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-crypto-provides-"));
  const maxProvides = 10000;
  const pool = Array.from({ length: 400 }, (_, i) => `crypto/algorithm/a${i}`);
  const run = async (versions) => {
    const purls = Array.from(
      { length: versions },
      (_, i) => `pkg:npm/a@1.0.${i}`,
    );
    const bom = {
      bomFormat: "CycloneDX",
      specVersion: 1.6,
      metadata: {},
      components: purls.map((purl) => ({
        type: "library",
        name: "a",
        version: purl.split("@")[1],
        purl,
        "bom-ref": purl,
      })),
      dependencies: purls.map((ref) => ({ ref, dependsOn: [] })),
    };
    const bomFile = join(tmpDir, `bom-${versions}.json`);
    writeFileSync(bomFile, JSON.stringify(bom));
    return createEvinseFile(
      {
        purlLocationMap: {},
        dataFlowFrames: {},
        cryptoComponents: ["crypto/algorithm/own", ...pool].map((ref) => ({
          type: "cryptographic-asset",
          name: ref,
          "bom-ref": ref,
          cryptoProperties: { assetType: "algorithm" },
        })),
        cryptoGeneratePurls: {
          "pkg:npm/a": new Set(pool),
          "pkg:npm/a@1.0.0": new Set(["crypto/algorithm/own"]),
        },
      },
      { input: bomFile, output: join(tmpDir, `bom-${versions}.evinse.json`) },
    );
  };
  try {
    // Within the bound every version lists the pool, the exactly named one
    // with its own entry as well.
    const small = await run(3);
    assert.deepStrictEqual(
      small.dependencies.map((d) => d.provides.length),
      [pool.length + 1, pool.length, pool.length],
    );
    assert.deepStrictEqual(small.dependencies[1].provides, [...pool].sort());

    const large = await run(100);
    const listed = large.dependencies.filter((d) => d.provides);
    const total = listed.reduce((n, d) => n + d.provides.length, 0);
    assert.ok(total <= maxProvides);
    assert.ok(total > maxProvides - pool.length - 1);
    assert.ok(listed.every((d) => d.provides.length >= pool.length));
    assert.strictEqual(
      large.components.filter((c) => c.tags?.includes("crypto-generate"))
        .length,
      100,
    );
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// The crypto the evidence phase attributes to the subject provides the
// subject (issue 5032): a pool keyed by the subject's purl merges into a
// dependency row for the metadata component even when the input BOM gave
// the subject none, beside the library pools the loop fills. Below
// CycloneDX 1.6 no provides is written at all, because the field does not
// exist there.
it("provides the evidence crypto of the subject's own files to the subject", async () => {
  const { createEvinseFile } = await import("./evinser.js");
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-subject-provides-"));
  try {
    const subjectPurl = "pkg:npm/app@2.0.0";
    const depPurl = "pkg:npm/leftpad@2.1.0";
    const ownRef = "crypto/algorithm/AES-256-GCM@2.16.840.1.101.3.4.1.46";
    const libRef = "crypto/algorithm/SHA-256@2.16.840.1.101.3.4.2.1";
    const cryptoComponents = [
      {
        type: "cryptographic-asset",
        name: "AES-256-GCM",
        "bom-ref": ownRef,
        cryptoProperties: {
          assetType: "algorithm",
          oid: "2.16.840.1.101.3.4.1.46",
        },
      },
      {
        type: "cryptographic-asset",
        name: "SHA-256",
        "bom-ref": libRef,
        cryptoProperties: {
          assetType: "algorithm",
          oid: "2.16.840.1.101.3.4.2.1",
        },
      },
    ];
    const cryptoGeneratePurls = {
      [subjectPurl]: new Set([ownRef]),
      [depPurl]: new Set([libRef]),
    };
    const bom = (specVersion) => ({
      bomFormat: "CycloneDX",
      specVersion,
      metadata: {
        component: {
          type: "application",
          name: "app",
          version: "2.0.0",
          purl: subjectPurl,
          "bom-ref": subjectPurl,
        },
      },
      components: [
        {
          type: "library",
          name: "leftpad",
          version: "2.1.0",
          purl: depPurl,
          "bom-ref": depPurl,
        },
      ],
      dependencies: [{ ref: depPurl, dependsOn: [] }],
    });
    const bomFile = join(tmpDir, "bom.json");
    writeFileSync(bomFile, JSON.stringify(bom(1.6)));
    const bomJson = await createEvinseFile(
      {
        purlLocationMap: {},
        dataFlowFrames: {},
        cryptoComponents,
        cryptoGeneratePurls,
      },
      {
        input: bomFile,
        output: join(tmpDir, "bom.evinse.json"),
        specVersion: 1.6,
      },
    );
    const subjectRow = bomJson.dependencies.find((d) => d.ref === subjectPurl);
    assert.ok(subjectRow, "the subject has a dependency row");
    assert.ok(
      subjectRow.provides?.includes(ownRef),
      "the subject provides the crypto of its own files",
    );
    const depRow = bomJson.dependencies.find((d) => d.ref === depPurl);
    assert.ok(depRow.provides?.includes(libRef), "the library keeps its pool");
    assert.equal(await validateBom(bomJson), true);
    // Below 1.6 the wiring is skipped: the field does not exist there.
    const bom15File = join(tmpDir, "bom-1.5.json");
    writeFileSync(bom15File, JSON.stringify(bom(1.5)));
    const bom15 = await createEvinseFile(
      {
        purlLocationMap: {},
        dataFlowFrames: {},
        cryptoComponents,
        cryptoGeneratePurls,
      },
      {
        input: bom15File,
        output: join(tmpDir, "bom-1.5.evinse.json"),
        specVersion: 1.5,
      },
    );
    for (const dependency of bom15.dependencies || []) {
      assert.ok(!dependency.provides, "no provides row below 1.6");
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// When the provides budget drops rows, the BOM says so: the subject
// component carries cdx:crypto:providesOmitted with the evidence language,
// and with subject when the subject's own row is the one dropped (issue
// 5032). The subject's row is placed before the dependency rows. A run within
// the budget adds nothing.
it("records the provides rows the budget drops on the subject component", async () => {
  const { createEvinseFile } = await import("./evinser.js");
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-provides-omitted-"));
  const pool = Array.from({ length: 400 }, (_, i) => `crypto/algorithm/a${i}`);
  const subjectPurl = "pkg:npm/app@2.0.0";
  const run = async (versions) => {
    const purls = Array.from(
      { length: versions },
      (_, i) => `pkg:npm/a@1.0.${i}`,
    );
    const bom = {
      bomFormat: "CycloneDX",
      specVersion: 1.6,
      metadata: {
        component: {
          type: "application",
          name: "app",
          version: "2.0.0",
          purl: subjectPurl,
          "bom-ref": subjectPurl,
        },
      },
      components: purls.map((purl) => ({
        type: "library",
        name: "a",
        version: purl.split("@")[1],
        purl,
        "bom-ref": purl,
      })),
      dependencies: purls.map((ref) => ({ ref, dependsOn: [] })),
    };
    const bomFile = join(tmpDir, `bom-${versions}.json`);
    writeFileSync(bomFile, JSON.stringify(bom));
    return createEvinseFile(
      {
        purlLocationMap: {},
        dataFlowFrames: {},
        cryptoComponents: [pool, "crypto/algorithm/own"].flat().map((ref) => ({
          type: "cryptographic-asset",
          name: ref,
          "bom-ref": ref,
          cryptoProperties: { assetType: "algorithm" },
        })),
        cryptoGeneratePurls: {
          "pkg:npm/a": new Set(pool),
          [subjectPurl]: new Set(["crypto/algorithm/own"]),
        },
      },
      {
        input: bomFile,
        output: join(tmpDir, `bom-${versions}.evinse.json`),
        language: "js",
        specVersion: 1.6,
      },
    );
  };
  try {
    const small = await run(3);
    assert.strictEqual(
      (small.metadata.component.properties || []).some(
        (property) => property.name === "cdx:crypto:providesOmitted",
      ),
      false,
      "a run within the budget records no omission",
    );
    assert.ok(small.dependencies.every((d) => d.provides?.length));

    const large = await run(100);
    const omitted = (large.metadata.component.properties || []).filter(
      (property) => property.name === "cdx:crypto:providesOmitted",
    );
    assert.deepStrictEqual(
      omitted.map((property) => property.value).sort(),
      ["js"],
      "the dropped dependency rows are recorded, and the subject row is not",
    );
    const subjectRow = large.dependencies.find((d) => d.ref === subjectPurl);
    assert.deepStrictEqual(
      subjectRow?.provides,
      ["crypto/algorithm/own"],
      "the subject's row is placed first, so the budget leaves it in",
    );
    assert.ok(
      large.dependencies.some((d) => !d.provides),
      "the budget dropped dependency rows",
    );
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// A subject whose own pool is larger than the whole budget cannot list it, and
// says so; a dependency's smaller pool still fits.
it("records a subject row too large for the budget and keeps the dependency rows", async () => {
  const { createEvinseFile } = await import("./evinser.js");
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-subject-over-budget-"));
  try {
    const subjectPurl = "pkg:npm/app@2.0.0";
    const depPurl = "pkg:npm/dep@1.0.0";
    const subjectPool = Array.from(
      { length: 10001 },
      (_, i) => `crypto/algorithm/s${i}`,
    );
    const bom = {
      bomFormat: "CycloneDX",
      specVersion: 1.6,
      metadata: {
        component: {
          type: "application",
          name: "app",
          version: "2.0.0",
          purl: subjectPurl,
          "bom-ref": subjectPurl,
        },
      },
      components: [
        {
          type: "library",
          name: "dep",
          version: "1.0.0",
          purl: depPurl,
          "bom-ref": depPurl,
        },
      ],
      dependencies: [{ ref: depPurl, dependsOn: [] }],
    };
    const bomFile = join(tmpDir, "bom.json");
    writeFileSync(bomFile, JSON.stringify(bom));
    const result = await createEvinseFile(
      {
        purlLocationMap: {},
        dataFlowFrames: {},
        cryptoComponents: [...subjectPool, "crypto/algorithm/dep"].map(
          (ref) => ({
            type: "cryptographic-asset",
            name: ref,
            "bom-ref": ref,
            cryptoProperties: { assetType: "algorithm" },
          }),
        ),
        cryptoGeneratePurls: {
          [subjectPurl]: new Set(subjectPool),
          [depPurl]: new Set(["crypto/algorithm/dep"]),
        },
      },
      {
        input: bomFile,
        output: join(tmpDir, "bom.evinse.json"),
        language: "js",
        specVersion: 1.6,
      },
    );
    assert.deepStrictEqual(
      (result.metadata.component.properties || [])
        .filter((property) => property.name === "cdx:crypto:providesOmitted")
        .map((property) => property.value),
      ["subject"],
    );
    assert.ok(
      !result.dependencies.find((d) => d.ref === subjectPurl)?.provides,
    );
    assert.deepStrictEqual(
      result.dependencies.find((d) => d.ref === depPurl).provides,
      ["crypto/algorithm/dep"],
    );
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// Deliberately unhandled purl class (no measured case in the corpus, T15
// evidence section 2): the same package pinned to two different versions
// produces two distinct VERSIONED flow purls. Only versionless purls are ever
// indexed, so neither version's exact lookup nor the versionless index lets a
// flow purl cross onto the other version's component.
it("does not attach a versioned flow purl to a different version", () => {
  const index = indexVersionlessPurls({ "pkg:npm/marked@12.0.2": [["stack"]] });
  assert.deepEqual(index, {});
  assert.equal(index[versionlessPurlKey("pkg:npm/marked@14.0.0")], undefined);
});

// test/data/npm-version-resolution-repotest installs ms 2.1.3 for the root and
// ms 2.0.0 for the workspace member packages/legacy. A callsites record names
// the module, not the version, so evinse must keep each record on the copy its
// file loads. The input BOM here is what cdxgen wrote before it resolved
// versions: both copies credited in both files.
it("keeps callsites occurrences on the npm version each file loads", async () => {
  const { createEvinseFile } = await import("./evinser.js");
  const fixtureDir = join(
    import.meta.dirname,
    "..",
    "..",
    "test",
    "data",
    "npm-version-resolution-repotest",
  );
  const callsitesSlice = JSON.parse(
    readFileSync(join(fixtureDir, "slices", "callsites.slices.json"), "utf8"),
  );
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-npm-versions-"));
  try {
    const both = [
      { location: "packages/legacy/index.js", line: 1 },
      { location: "src/index.js", line: 2 },
    ];
    const lib = (name, version, occurrences) => ({
      type: "library",
      name,
      version,
      purl: `pkg:npm/${name}@${version}`,
      "bom-ref": `pkg:npm/${name}@${version}`,
      properties: [{ name: "internal:ImportedModules", value: name }],
      evidence: { occurrences },
    });
    const bom = {
      bomFormat: "CycloneDX",
      specVersion: 1.6,
      metadata: {
        component: {
          type: "application",
          name: "npm-version-resolution",
          version: "1.0.0",
          purl: "pkg:npm/npm-version-resolution@1.0.0",
          "bom-ref": "pkg:npm/npm-version-resolution@1.0.0",
        },
      },
      components: [
        {
          type: "library",
          name: "legacy",
          version: "1.0.0",
          purl: "pkg:npm/legacy@1.0.0",
          "bom-ref": "pkg:npm/legacy@1.0.0",
          properties: [
            { name: "cdx:npm:isWorkspace", value: "true" },
            { name: "cdx:npm:resolvedPath", value: "packages/legacy" },
          ],
        },
        lib("ms", "2.0.0", both),
        lib("debug", "2.6.9", [{ location: "src/index.js", line: 1 }]),
        lib("ms", "2.1.3", both),
      ],
      dependencies: [
        {
          ref: "pkg:npm/npm-version-resolution@1.0.0",
          dependsOn: [
            "pkg:npm/debug@2.6.9",
            "pkg:npm/legacy@1.0.0",
            "pkg:npm/ms@2.1.3",
          ],
        },
        { ref: "pkg:npm/legacy@1.0.0", dependsOn: ["pkg:npm/ms@2.0.0"] },
        { ref: "pkg:npm/debug@2.6.9", dependsOn: ["pkg:npm/ms@2.0.0"] },
      ],
    };
    const bomFile = join(tmpDir, "bom.json");
    writeFileSync(bomFile, JSON.stringify(bom));
    const { purlLocationMap, purlImportsMap, purlSymbolMap } = initFromSbom(
      bom.components,
      "js",
    );
    const seeded = Object.fromEntries(
      Object.entries(purlLocationMap).map(([purl, keys]) => [
        purl,
        new Set(keys),
      ]),
    );
    attributeJsCallsites(
      callsitesSlice,
      purlImportsMap,
      purlLocationMap,
      purlSymbolMap,
    );
    // the record alone credits both copies of ms in both files
    assert.ok(purlLocationMap["pkg:npm/ms@2.0.0"].has("src/index.js:8:9"));
    assert.ok(
      purlLocationMap["pkg:npm/ms@2.1.3"].has("packages/legacy/index.js:3:23"),
    );
    const clearedOccurrencePurls = keepResolvedNpmVersions(
      purlLocationMap,
      purlSymbolMap,
      seeded,
      bom,
    );
    const bomJson = await createEvinseFile(
      {
        purlLocationMap,
        purlSymbolMap,
        clearedOccurrencePurls,
        dataFlowFrames: {},
      },
      { input: bomFile, output: join(tmpDir, "bom.evinse.json") },
    );
    const occurrencesOf = (purl) =>
      bomJson.components.find((c) => c.purl === purl).evidence?.occurrences;
    assert.deepStrictEqual(occurrencesOf("pkg:npm/ms@2.1.3"), [
      { location: "src/index.js", line: 2 },
      { location: "src/index.js", line: 8, offset: 9, symbol: "ms" },
    ]);
    assert.deepStrictEqual(occurrencesOf("pkg:npm/ms@2.0.0"), [
      { location: "packages/legacy/index.js", line: 1 },
      {
        location: "packages/legacy/index.js",
        line: 3,
        offset: 23,
        symbol: "ms",
      },
    ]);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// A version whose every input occurrence belongs to another copy keeps none:
// the writer must not fall back to the input BOM's occurrences for it.
it("drops the input occurrences of an npm version no file loads", async () => {
  const { createEvinseFile } = await import("./evinser.js");
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-npm-cleared-"));
  try {
    const bom = {
      bomFormat: "CycloneDX",
      specVersion: 1.6,
      metadata: {
        component: {
          type: "application",
          name: "app",
          version: "1.0.0",
          "bom-ref": "pkg:npm/app@1.0.0",
          purl: "pkg:npm/app@1.0.0",
        },
      },
      components: ["6.6.2", "7.8.1"].map((version) => ({
        type: "library",
        name: "rxjs",
        version,
        purl: `pkg:npm/rxjs@${version}`,
        "bom-ref": `pkg:npm/rxjs@${version}`,
        properties: [{ name: "internal:ImportedModules", value: "rxjs" }],
        evidence: { occurrences: [{ location: "src/app.ts", line: 3 }] },
      })),
      dependencies: [
        { ref: "pkg:npm/app@1.0.0", dependsOn: ["pkg:npm/rxjs@6.6.2"] },
      ],
    };
    const bomFile = join(tmpDir, "bom.json");
    writeFileSync(bomFile, JSON.stringify(bom));
    const { purlLocationMap, purlSymbolMap } = initFromSbom(
      bom.components,
      "js",
    );
    const seeded = Object.fromEntries(
      Object.entries(purlLocationMap).map(([purl, keys]) => [
        purl,
        new Set(keys),
      ]),
    );
    const clearedOccurrencePurls = keepResolvedNpmVersions(
      purlLocationMap,
      purlSymbolMap,
      seeded,
      bom,
    );
    const bomJson = await createEvinseFile(
      {
        purlLocationMap,
        purlSymbolMap,
        clearedOccurrencePurls,
        dataFlowFrames: {},
      },
      { input: bomFile, output: join(tmpDir, "bom.evinse.json") },
    );
    const [kept, dropped] = bomJson.components;
    assert.deepStrictEqual(kept.evidence.occurrences, [
      { location: "src/app.ts", line: 3 },
    ]);
    assert.strictEqual(dropped.evidence?.occurrences, undefined);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// One atom start writes both slices (deliverable 4690): the usages run takes
// --also-callsites and --bom-file, and a recording stub atom stands in for
// atom the same way lib/inventory/atomUtils.poku.js uses one. atom is handed
// the JVM heap flags before the subcommand, so the assertions look for the
// arguments rather than the first position.
it("runs atom once for usages and callsites, with the BOM", async () => {
  const { createSlice } = await import("./evinser.js");
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-one-run-"));
  const stubPath = join(tmpDir, "atom-stub.js");
  const logFile = join(tmpDir, "atom-args.jsonl");
  writeFileSync(
    stubPath,
    [
      'import { appendFileSync, writeFileSync } from "node:fs";',
      "const args = process.argv.slice(2);",
      'appendFileSync(process.env.STUB_LOG, JSON.stringify(args) + "\\n");',
      'const out = args.indexOf("--slice-outfile");',
      'const also = args.indexOf("--also-callsites");',
      "if (out > 0) writeFileSync(args[out + 1], JSON.stringify({ objectSlices: [] }));",
      "if (also > 0) writeFileSync(args[also + 1], JSON.stringify({ callsites: [] }));",
      'console.log("stub atom done");',
    ].join("\n"),
  );
  const projectDir = join(tmpDir, "project");
  mkdirSync(projectDir);
  writeFileSync(join(projectDir, "app.py"), "import requests\n");
  const bomFile = join(tmpDir, "bom.json");
  writeFileSync(bomFile, JSON.stringify({ components: [] }));
  const originalAtomCmd = process.env.ATOM_CMD;
  const originalStubLog = process.env.STUB_LOG;
  process.env.ATOM_CMD = `${process.execPath} ${stubPath}`;
  process.env.STUB_LOG = logFile;
  try {
    const retMap = await createSlice("python", projectDir, "usages", {
      input: bomFile,
    });
    const runs = readFileSync(logFile, "utf8").trim().split("\n");
    // one atom start, not one per slice
    assert.strictEqual(runs.length, 1);
    const args = JSON.parse(runs[0]);
    assert.ok(args.includes("usages"));
    assert.ok(args.includes("--extract-endpoints"));
    const alsoIdx = args.indexOf("--also-callsites");
    assert.strictEqual(args[alsoIdx + 1], retMap.callsitesSlicesFile);
    assert.strictEqual(
      retMap.callsitesSlicesFile.endsWith("python-callsites.slices.json"),
      true,
    );
    assert.strictEqual(
      readFileSync(retMap.callsitesSlicesFile, "utf8").includes("callsites"),
      true,
    );
    const bomIdx = args.indexOf("--bom-file");
    assert.strictEqual(args[bomIdx + 1], bomFile);
    assert.ok(retMap.slicesFile);
    assert.strictEqual(
      readFileSync(retMap.slicesFile, "utf8").includes("objectSlices"),
      true,
    );
  } finally {
    if (originalAtomCmd === undefined) {
      delete process.env.ATOM_CMD;
    } else {
      process.env.ATOM_CMD = originalAtomCmd;
    }
    if (originalStubLog === undefined) {
      delete process.env.STUB_LOG;
    } else {
      process.env.STUB_LOG = originalStubLog;
    }
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// atom pastes the slices file, the OpenAPI file name and the work dir into
// the atom-tools command line it runs through a shell, so a name a shell
// would interpret costs the endpoints and keeps the usages slice.
it("asks atom for endpoints only when no name in its shell command line would be interpreted", async () => {
  const { createSlice } = await import("./evinser.js");
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-endpoints-"));
  const stubPath = join(tmpDir, "atom-stub.js");
  const logFile = join(tmpDir, "atom-args.jsonl");
  writeFileSync(
    stubPath,
    [
      'import { writeFileSync } from "node:fs";',
      "const args = process.argv.slice(2);",
      "writeFileSync(process.env.STUB_LOG, JSON.stringify(args));",
      'const out = args.indexOf("--slice-outfile");',
      "if (out > 0) writeFileSync(args[out + 1], JSON.stringify({ objectSlices: [] }));",
    ].join("\n"),
  );
  const projectDir = join(tmpDir, "project");
  mkdirSync(projectDir);
  writeFileSync(join(projectDir, "index.js"), "");
  const originalAtomCmd = process.env.ATOM_CMD;
  const originalStubLog = process.env.STUB_LOG;
  const originalWarn = console.warn;
  let warnings = 0;
  // createSlice runs to its end before it yields, so the stub and the
  // warning counter are set around each call: other tests of this file
  // change both while this one waits.
  const atomArgs = async (options) => {
    rmSync(logFile, { force: true });
    process.env.ATOM_CMD = `${process.execPath} ${stubPath}`;
    process.env.STUB_LOG = logFile;
    console.warn = (msg) => {
      if (`${msg}`.includes("Skipping the endpoints extraction")) {
        warnings++;
      }
    };
    const pending = createSlice("js", projectDir, "usages", options);
    console.warn = originalWarn;
    await pending;
    return JSON.parse(readFileSync(logFile, "utf8"));
  };
  try {
    assert.ok(
      (
        await atomArgs({ usagesSlicesFile: join(projectDir, "usages.json") })
      ).includes("--extract-endpoints"),
    );
    mkdirSync(join(tmpDir, "d;touch RAN"));
    for (const options of [
      { usagesSlicesFile: join(projectDir, "usages$(touch RAN).json") },
      { openapiSpecFile: "o`touch RAN`.json" },
      { output: join(tmpDir, "d;touch RAN", "bom.json") },
    ]) {
      const args = await atomArgs(options);
      assert.ok(!args.includes("--extract-endpoints"), JSON.stringify(options));
      assert.ok(args.includes("--slice-outfile"));
    }
    assert.strictEqual(warnings, 3);
  } finally {
    console.warn = originalWarn;
    if (originalAtomCmd === undefined) {
      delete process.env.ATOM_CMD;
    } else {
      process.env.ATOM_CMD = originalAtomCmd;
    }
    if (originalStubLog === undefined) {
      delete process.env.STUB_LOG;
    } else {
      process.env.STUB_LOG = originalStubLog;
    }
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// atom matches -l in any case and under more names than cdxgen's project
// types; a project type from a config file must not reach a frontend that
// runs the project's build while installs are off.
it("keeps atom's build-running frontends off the project's build with installs off", async () => {
  const { createSlice } = await import("./evinser.js");
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-build-frontends-"));
  const stubPath = join(tmpDir, "atom-stub.js");
  const logFile = join(tmpDir, "atom-args.jsonl");
  writeFileSync(
    stubPath,
    [
      'import { appendFileSync, writeFileSync } from "node:fs";',
      "const args = process.argv.slice(2);",
      'appendFileSync(process.env.STUB_LOG, JSON.stringify(args) + "\\n");',
      'const out = args.indexOf("--slice-outfile");',
      "if (out > 0) writeFileSync(args[out + 1], JSON.stringify({ objectSlices: [] }));",
    ].join("\n"),
  );
  const projectDir = join(tmpDir, "project");
  mkdirSync(projectDir);
  writeFileSync(join(projectDir, "pom.xml"), "<project/>");
  const originalAtomCmd = process.env.ATOM_CMD;
  const originalStubLog = process.env.STUB_LOG;
  // createSlice runs to its end before it yields; other tests of this file
  // change the stub while this one waits.
  const slice = (language) => {
    process.env.ATOM_CMD = `${process.execPath} ${stubPath}`;
    process.env.STUB_LOG = logFile;
    return createSlice(language, projectDir, "usages", { installDeps: false });
  };
  try {
    for (const language of ["tasty", "TASTY", "sbt"]) {
      await slice(language);
    }
    assert.strictEqual(
      readFileSync(logFile, { encoding: "utf8", flag: "a+" }),
      "",
    );
    await slice("JAVASRC");
    const args = JSON.parse(readFileSync(logFile, "utf8").trim());
    assert.strictEqual(args[args.indexOf("-l") + 1], "java");
    assert.strictEqual(
      args[args.indexOf("--frontend-args") + 1],
      "delombok-mode=no-delombok,fetch-dependencies=false",
    );
  } finally {
    if (originalAtomCmd === undefined) {
      delete process.env.ATOM_CMD;
    } else {
      process.env.ATOM_CMD = originalAtomCmd;
    }
    if (originalStubLog === undefined) {
      delete process.env.STUB_LOG;
    } else {
      process.env.STUB_LOG = originalStubLog;
    }
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// A callsites file the user gave is an input, never an output: when it exists,
// atom runs for usages alone and the file is left as it is.
it("does not overwrite an existing --callsites-slices-file", async () => {
  const { createSlice } = await import("./evinser.js");
  const tmpDir = mkdtempSync(join(tmpdir(), "evinse-keep-callsites-"));
  const stubPath = join(tmpDir, "atom-stub.js");
  const logFile = join(tmpDir, "atom-args.jsonl");
  writeFileSync(
    stubPath,
    [
      'import { appendFileSync, writeFileSync } from "node:fs";',
      "const args = process.argv.slice(2);",
      'appendFileSync(process.env.STUB_LOG, JSON.stringify(args) + "\\n");',
      'const out = args.indexOf("--slice-outfile");',
      "if (out > 0) writeFileSync(args[out + 1], JSON.stringify({ objectSlices: [] }));",
      'const also = args.indexOf("--also-callsites");',
      "if (also > 0) writeFileSync(args[also + 1], JSON.stringify({ callsites: [{ never: true }] }));",
    ].join("\n"),
  );
  const projectDir = join(tmpDir, "project");
  mkdirSync(projectDir);
  writeFileSync(join(projectDir, "app.py"), "import requests\n");
  const bomFile = join(tmpDir, "bom.json");
  writeFileSync(bomFile, JSON.stringify({ components: [] }));
  const callsitesFile = join(tmpDir, "callsites.slices.json");
  writeFileSync(
    callsitesFile,
    JSON.stringify({ callsites: [{ file: "a.py", line: 1 }] }),
  );
  const originalAtomCmd = process.env.ATOM_CMD;
  const originalStubLog = process.env.STUB_LOG;
  process.env.ATOM_CMD = `${process.execPath} ${stubPath}`;
  process.env.STUB_LOG = logFile;
  try {
    const retMap = await createSlice("python", projectDir, "usages", {
      input: bomFile,
      callsitesSlicesFile: callsitesFile,
    });
    assert.strictEqual(retMap.callsitesSlicesFile, callsitesFile);
    const args = JSON.parse(readFileSync(logFile, "utf8").trim());
    assert.strictEqual(args.includes("--also-callsites"), false);
    assert.strictEqual(
      readFileSync(callsitesFile, "utf8").includes("a.py"),
      true,
    );
  } finally {
    if (originalAtomCmd === undefined) {
      delete process.env.ATOM_CMD;
    } else {
      process.env.ATOM_CMD = originalAtomCmd;
    }
    if (originalStubLog === undefined) {
      delete process.env.STUB_LOG;
    } else {
      process.env.STUB_LOG = originalStubLog;
    }
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// The stacks of a versionless flow purl go to every component of that name,
// so createEvinseFile ranks them once with framePickerCandidates instead of
// handing all of them to framePicker for each component.
it("picks the same frames from the versionless candidates as from all stacks", () => {
  const frame = (file, line) => ({ fullFilename: file, line });
  const single = (n) =>
    Array.from({ length: n }, (_, i) => [frame(`v${i % 3}.js`, i)]);
  const versionlessLists = [
    single(1),
    single(5),
    single(500),
    // the same one-frame stack recorded under every flow
    Array.from({ length: 500 }, () => [frame("same.js", 7)]),
    [...single(300), [frame("x.js", 1), frame("y.js", 2)], ...single(300)],
    [[], [frame("<unknown>", 1)]],
  ];
  const ownLists = [
    undefined,
    [[frame("own.js", 1)]],
    [[frame("v0.js", 0)], [frame("own.js", 2)]],
    [[frame("own.js", 1), frame("own.js", 2)]],
    [[frame("own.js", 1), frame("lib.js", 2), frame("app.js", 3)]],
  ];
  for (const versionless of versionlessLists) {
    const candidates = framePickerCandidates(versionless);
    assert.ok(candidates.length <= 8);
    assert.ok(candidates.length > 0);
    for (const own of ownLists) {
      assert.deepEqual(
        framePicker([...(own || []), ...candidates]),
        framePicker([...(own || []), ...versionless]),
      );
    }
  }
  assert.strictEqual(
    framePickerCandidates(
      Array.from({ length: 5000 }, () => [frame("same.js", 7)]),
    ).length,
    1,
  );
});

// A flow hands its stack to every purl it names, so the frames a component
// keeps of one stack are bounded; a short stack is kept whole.
it("keeps at most 128 distinct frames of a long stack", () => {
  const stack = Array.from({ length: 1000 }, (_, i) => ({
    fullFilename: "Program.cs",
    line: i + 1,
  }));
  const originalWarn = console.warn;
  console.warn = () => undefined;
  try {
    const picked = framePicker([stack]);
    assert.equal(picked.length, 128);
    assert.deepEqual(picked, stack.slice(0, 128));
    // repeated frames do not count against the bound
    assert.deepEqual(
      framePicker([[...stack.slice(0, 3), ...stack.slice(0, 3), ...stack]]),
      stack.slice(0, 128),
    );
    assert.deepEqual(framePicker([stack.slice(0, 5)]), stack.slice(0, 5));
  } finally {
    console.warn = originalWarn;
  }
});

// A data-flow path may name the same node any number of times. The node's
// type, and for js the code text it is derived from, is resolved once per
// node rather than once per visit, so a slice with a long code text and a
// long path costs (code length + path length), not their product.
it("resolves a data-flow node once however often a path visits it", async () => {
  const code = `a${"(".repeat(100000)}`;
  const dataFlowSlice = {
    graph: {
      nodes: [
        {
          id: 1,
          label: "IDENTIFIER",
          typeFullName: "ANY",
          code,
          parentFileName: "index.js",
          lineNumber: 1,
        },
      ],
    },
    paths: [new Array(50000).fill(1)],
  };
  const purlImportsMap = { "pkg:npm/a@1.0.0": ["a"] };
  const dfFrames = await collectDataFlowFrames(
    "js",
    {},
    dataFlowSlice,
    {},
    {},
    purlImportsMap,
  );
  assert.deepEqual(Object.keys(dfFrames), ["pkg:npm/a@1.0.0"]);
  const stacks = dfFrames["pkg:npm/a@1.0.0"];
  assert.equal(stacks.length, 1);
  assert.equal(stacks[0].length, 50000);
  assert.deepEqual(stacks[0][0], {
    package: "",
    module: "",
    function: "",
    line: 1,
    column: undefined,
    fullFilename: "index.js",
  });
  assert.deepEqual(stacks[0][49999], stacks[0][0]);
});

it("looks a java type up in the namespace store once across data-flow nodes", async () => {
  const nodes = [];
  for (let i = 1; i <= 50; i++) {
    nodes.push({
      id: i,
      label: "IDENTIFIER",
      typeFullName: "com.example.dataflow.Widget",
      parentFileName: "App.java",
      lineNumber: i,
    });
    nodes.push({
      id: 100 + i,
      label: "IDENTIFIER",
      typeFullName: "com.example.dataflow.Missing",
      parentFileName: "App.java",
      lineNumber: i,
    });
  }
  const findAll = sinon.stub().callsFake(async ({ where }) =>
    where.data.like.includes("Widget")
      ? [
          {
            purl: "pkg:maven/com.example/widget@1.0.0",
            data: { namespaces: ["com.example.dataflow.Widget"] },
          },
        ]
      : [],
  );
  const dfFrames = await collectDataFlowFrames(
    "java",
    {},
    { graph: { nodes }, paths: [nodes.map((n) => n.id)] },
    { Namespaces: { findAll } },
    {},
    {},
  );
  assert.deepEqual(Object.keys(dfFrames), [
    "pkg:maven/com.example/widget@1.0.0",
  ]);
  assert.equal(findAll.callCount, 2);
});

it("credits a jar for a java type only on a class name boundary", async () => {
  const { createOrLoad } = await import("./db.js");
  const { Namespaces } = await createOrLoad();
  for (const [name, namespaces, description] of [
    ["utils", ["org.apache.commons.io.FileUtils"], ""],
    ["pom", ["x.Y"], "replaces org.apache.commons.io.File"],
    ["inner", ["org.apache.commons.io.File$Inner"], ""],
    ["exact", ["org.apache.commons.io.File"], ""],
    ["below", ["org.apache.commons.io.File.Impl"], ""],
    ["case", ["org.apache.commons.io.file"], ""],
  ]) {
    const purl = `pkg:maven/a/${name}@1`;
    await Namespaces.findOrCreate({
      where: { purl },
      defaults: { purl, data: { pom: { description }, namespaces } },
    });
  }
  const typeFullName = "org.apache.commons.io.File";
  const dfFrames = await collectDataFlowFrames(
    "java",
    {},
    {
      graph: { nodes: [{ id: 1, typeFullName, lineNumber: 1 }] },
      paths: [[1]],
    },
    { Namespaces },
    {},
    {},
  );
  assert.deepStrictEqual(Object.keys(dfFrames).sort(), [
    "pkg:maven/a/below@1",
    "pkg:maven/a/exact@1",
    "pkg:maven/a/inner@1",
  ]);
});

it("credits data flow types to the longest claim of php, python and ruby imports", async () => {
  const credited = async (language, imports, typeFullName, classResolver) => {
    const dfFrames = await collectDataFlowFrames(
      language,
      {},
      {
        graph: { nodes: [{ id: 1, typeFullName, lineNumber: 1 }] },
        paths: [[1]],
      },
      {},
      {},
      imports,
      classResolver,
    );
    return Object.keys(dfFrames);
  };
  const php = {
    guzzle: ["GuzzleHttp\\"],
    psr7: ["GuzzleHttp\\Psr7\\"],
    empty: [""],
  };
  const python = { zope: ["zope"], iface: ["zope.interface"], app: ["app"] };
  const ruby = { F: ["Faraday"], R: ["Faraday::Retry"] };
  const cases = [
    ["php", php, "GuzzleHttp\\Client", ["guzzle"]],
    ["php", php, "GuzzleHttp\\Psr7\\Request->getBody", ["psr7"]],
    ["php", php, "GuzzleHttpX\\Client", []],
    ["python", python, "zope.event", ["zope"]],
    ["python", python, "zope.interface.declarations", ["iface"]],
    ["python", python, "zopeskel.Template", []],
    // the project's own module is not the package claiming its name
    ["python", python, "app.py:<module>.helper", []],
    ["ruby", ruby, "Faraday", ["F"]],
    ["ruby", ruby, "Faraday::Connection", ["F"]],
    ["ruby", ruby, "<tmp-0> = Faraday::Connection.new", ["F"]],
    ["ruby", ruby, "Faraday::Retry::Middleware", ["R"]],
    ["ruby", ruby, "FaradayMiddleware::Gzip", []],
    ["ruby", { R: ["Faraday::Retry"] }, "Faraday", []],
    ["ruby", { R: ["Faraday::Retry"] }, "Faraday::Error", []],
  ];
  for (const [language, imports, type, expected] of cases) {
    assert.deepStrictEqual(
      await credited(language, imports, type),
      expected,
      `${language} ${type} ${JSON.stringify(imports)}`,
    );
  }
  // the installed class file settles a nested composer namespace here too
  assert.deepStrictEqual(
    await credited(
      "php",
      {
        "pkg:composer/laravel/framework@13.0.0": ["Illuminate\\"],
        "pkg:composer/laravel/ui@4.6.3": ["Illuminate\\Foundation\\Auth\\"],
      },
      "Illuminate\\Foundation\\Auth\\User",
      () => ["laravel/framework"],
    ),
    ["pkg:composer/laravel/framework@13.0.0"],
  );
});

it("evidenceProjectTypes() maps the aliases to the language atom analyses them as", () => {
  assert.strictEqual(evidenceProjectTypes(undefined), undefined);
  assert.strictEqual(evidenceProjectTypes(["universal"]), undefined);
  assert.strictEqual(
    evidenceProjectTypes(["dockerfile", "kubernetes"]),
    undefined,
  );
  assert.deepStrictEqual(evidenceProjectTypes(["universal", "java"]), ["java"]);
  assert.deepStrictEqual(evidenceProjectTypes(["js"]), ["js"]);
  // The aliases of issue 5032 used to reach atom as raw project types it has
  // no frontend for ("No language frontend supported for language 'NPM'").
  assert.deepStrictEqual(evidenceProjectTypes(["npm"]), ["js"]);
  assert.deepStrictEqual(evidenceProjectTypes(["gradle"]), ["java"]);
  assert.deepStrictEqual(evidenceProjectTypes(["pypi"]), ["python"]);
  assert.deepStrictEqual(evidenceProjectTypes(["composer"]), ["php"]);
  assert.deepStrictEqual(evidenceProjectTypes(["bundler"]), ["ruby"]);
  assert.deepStrictEqual(evidenceProjectTypes(["apk"]), ["jar"]);
  assert.deepStrictEqual(evidenceProjectTypes(["cmake"]), ["c"]);
  assert.deepStrictEqual(evidenceProjectTypes(["node22"]), ["js"]);
  // The scala aliases keep their name for the scalasem path, however the
  // alias is spelled and whichever alias group named them.
  assert.deepStrictEqual(evidenceProjectTypes(["sbt"]), ["scala"]);
  assert.deepStrictEqual(evidenceProjectTypes(["scala3"]), ["scala"]);
  // Aliases a dedicated analyzer serves are kept as they are.
  assert.deepStrictEqual(evidenceProjectTypes(["kotlin"]), ["kotlin"]);
  assert.deepStrictEqual(evidenceProjectTypes(["golang"]), ["golang"]);
  assert.deepStrictEqual(evidenceProjectTypes(["dotnet"]), ["dotnet"]);
  assert.deepStrictEqual(evidenceProjectTypes(["swiftpm"]), ["swiftpm"]);
  // A mixed list dedupes into the languages that remain.
  assert.deepStrictEqual(
    evidenceProjectTypes(["npm", "typescript", "universal", "kotlin"]),
    ["js", "kotlin"],
  );
  // The CLI builds a comma-joined entry from -t npm,python, and the server
  // parses it the same way.
  assert.deepStrictEqual(evidenceProjectTypes(["npm,python"]), [
    "js",
    "python",
  ]);
  assert.deepStrictEqual(evidenceProjectTypes("npm"), ["js"]);
  // The container aliases of the oci group and the types no analyzer reads
  // are dropped, so the BOM decides the language instead of atom rejecting
  // them; -t oci evidence never produced anything but that rejection.
  assert.strictEqual(evidenceProjectTypes(["oci"]), undefined);
  assert.strictEqual(
    evidenceProjectTypes(["dockerfile", "maven-index"]),
    undefined,
  );
  assert.strictEqual(evidenceProjectTypes(["dart", "elixir"]), undefined);
  // The os aliases name the host cdxgen runs on, not project sources. macos
  // sits in the swift group too, and must not leak into the swift semantics
  // path through it.
  assert.strictEqual(evidenceProjectTypes(PROJECT_TYPE_ALIASES.os), undefined);
  assert.strictEqual(evidenceProjectTypes(["macos"]), undefined);
});

it("writes the memory-safety SARIF document relative to the working directory", () => {
  const workingDir = mkdtempSync(join(tmpdir(), "cdxgen-sarif-cwd-"));
  const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-sarif-project-"));
  const previousCwd = process.cwd();
  process.chdir(workingDir);
  try {
    writeMemorySafetySarifFile(
      { memorySafetySarif: "memory-safety.sarif.json", _: [projectDir] },
      {},
    );
    const sarifPath = join(workingDir, "memory-safety.sarif.json");
    assert.ok(
      existsSync(sarifPath),
      "a relative --memory-safety-sarif path lands in the working directory",
    );
    assert.ok(
      !existsSync(join(projectDir, "memory-safety.sarif.json")),
      "the document does not land in the scanned project directory",
    );
    const document = JSON.parse(readFileSync(sarifPath, "utf-8"));
    assert.strictEqual(document.version, "2.1.0");
    assert.deepStrictEqual(document.runs, []);
  } finally {
    process.chdir(previousCwd);
    rmSync(workingDir, { recursive: true, force: true });
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("analyzeProject() says which languages a run with several skips", async () => {
  const warn = sinon.stub(console, "warn");
  const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-languages-"));
  const bomFile = join(projectDir, "bom.cdx.json");
  writeFileSync(
    bomFile,
    JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: 1.7,
      components: [],
    }),
  );
  try {
    // The swift path answers without atom or a helper binary, so the run
    // completes here and the warning is the change to observe.
    await analyzeProject(
      {},
      { _: [projectDir], language: ["swift", "js"], input: bomFile },
    );
    sinon.assert.calledWith(
      warn,
      sinon.match(/analysing swift and skipping js/),
    );
  } finally {
    warn.restore();
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("collectReachableFrames() gives C flow frames the module the schema requires", () => {
  const { cryptoComponents } = collectReachableFrames("c", [
    {
      flows: [
        {
          code: "EVP_DigestInit_ex(ctx, EVP_sha256(), NULL)",
          lineNumber: 12,
          parentFileName: "src/hash.c",
          parentMethodName: "hash_it",
          tags: "crypto",
        },
      ],
    },
  ]);
  const frames = cryptoComponents.flatMap(
    (c) => c.evidence?.callstack?.frames || [],
  );
  assert.ok(frames.length, "the C flow gives a callstack");
  for (const frame of frames) {
    assert.strictEqual(frame.module, "");
  }
});

// Nodes as atom 4.0.13 records them for Python (issue 1047), trimmed. `tagged`
// marks the node atom tags crypto-algorithm.
const pyNode = (
  code,
  fullName,
  line,
  { tagged = false, label = "CALL" } = {},
) => ({
  label,
  code,
  fullName,
  lineNumber: line,
  parentFileName: "app.py",
  tags: tagged ? "crypto, crypto-generate, crypto-algorithm" : "crypto",
});
const pyAssets = (...flows) =>
  collectReachableFrames("python", {
    reachables: flows.map((nodes) => ({ flows: nodes, purls: [] })),
  }).cryptoComponents;
const pySummary = (components) =>
  components
    .map((c) => {
      const lines = c.evidence.occurrences.map((o) => o.line).join(",");
      const operations =
        c.cryptoProperties.algorithmProperties?.cryptoFunctions || [];
      return `${c.name}@${lines} [${operations.join(",")}]`;
    })
    .sort();
const CRYPTOGRAPHY = "cryptography.hazmat.primitives";

it("collectReachableFrames() names Python key classes from the fullName", () => {
  const keys = `${CRYPTOGRAPHY}.asymmetric`;
  const components = pyAssets(
    // securedrop: the receiver is desugared, so the code names no class.
    [
      pyNode(
        "tmp65.generate()",
        `${keys}.x25519.X25519PrivateKey.generate`,
        815,
        { tagged: true },
      ),
    ],
    // An import alias.
    [
      pyNode("K.generate()", `${keys}.ed448.Ed448PrivateKey.generate`, 3, {
        tagged: true,
      }),
    ],
    [
      pyNode(
        "MLKEM768PrivateKey.generate()",
        `${keys}.mlkem.MLKEM768PrivateKey.generate`,
        5,
        { tagged: true },
      ),
    ],
    [
      pyNode(
        "key.exchange(X448PublicKey.from_public_bytes(peer))",
        `${keys}.x448.X448PrivateKey.exchange`,
        7,
      ),
    ],
  );
  assert.deepStrictEqual(pySummary(components), [
    "Ed448@3 [keygen]",
    "ML-KEM-768@5 [keygen]",
    "x25519@815 [keygen]",
    "x448@7 [keyderive]",
  ]);
  assert.strictEqual(
    components.find((c) => c.name === "ML-KEM-768").cryptoProperties.oid,
    "2.16.840.1.101.3.4.4.2",
  );
});

it("collectReachableFrames() keeps AES without an OID and sizes it from its key argument only", () => {
  const algorithms = `${CRYPTOGRAPHY}.ciphers.algorithms`;
  const modes = `${CRYPTOGRAPHY}.ciphers.modes`;
  const cipher = (aes, mode, line, aesClass = "AES") => [
    pyNode(`modes.${mode}(os.urandom(16))`, `${modes}.${mode}.__init__`, line, {
      tagged: true,
    }),
    pyNode(aes, `${algorithms}.${aesClass}.__init__`, line, { tagged: true }),
    pyNode(
      `Cipher(${aes}, modes.${mode}(os.urandom(16)))`,
      `${CRYPTOGRAPHY}.ciphers.Cipher.__init__`,
      line,
      { tagged: true },
    ),
    pyNode("cipher.encryptor()", `${CRYPTOGRAPHY}.ciphers.Cipher.encryptor`, 9),
  ];
  const [sized] = pyAssets(cipher("algorithms.AES(os.urandom(32))", "CTR", 6));
  assert.strictEqual(sized.name, "AES-256-CTR");
  assert.strictEqual(
    sized["bom-ref"],
    "crypto/algorithm/AES-256-CTR@AES-256-CTR",
  );
  assert.strictEqual(sized.cryptoProperties.oid, undefined);
  const properties = sized.cryptoProperties.algorithmProperties;
  assert.strictEqual(properties.parameterSetIdentifier, "256");
  assert.strictEqual(properties.mode, "ctr");
  assert.strictEqual(properties.primitive, "block-cipher");
  assert.deepStrictEqual(properties.cryptoFunctions, ["encrypt"]);
  // `key_size // 8` and the nonce's urandom(16) state no key size.
  assert.deepStrictEqual(
    pyAssets(cipher("AES(os.urandom(key_size // 8))", "CTR", 6)).map(
      (c) => c.name,
    ),
    ["AES-CTR"],
  );
  const [gcm] = pyAssets(cipher("algorithms.AES256(key)", "GCM", 6, "AES256"));
  assert.strictEqual(gcm.name, "AES-256-GCM");
  assert.strictEqual(gcm.cryptoProperties.oid, "2.16.840.1.101.3.4.1.46");
  // securedrop: direct class imports, on attributes.
  assert.deepStrictEqual(
    pyAssets([
      pyNode(
        "Cipher(AES(self.key), CTR(self.iv), default_backend())",
        `${CRYPTOGRAPHY}.ciphers.Cipher.__init__`,
        73,
        { tagged: true },
      ),
    ]).map((c) => c.name),
    ["AES-CTR"],
  );
  const pycryptodome = (code) =>
    pyAssets([pyNode(code, "Crypto.Cipher.AES.new", 1, { tagged: true })]).map(
      (c) => c.name,
    );
  assert.deepStrictEqual(
    pycryptodome("AES.new(key, AES.MODE_CTR, nonce = os.urandom(16))"),
    ["AES-CTR"],
  );
  assert.deepStrictEqual(
    pycryptodome("AES.new(get_random_bytes(16), AES.MODE_CTR)"),
    ["AES-128-CTR"],
  );
  assert.deepStrictEqual(
    pycryptodome('AES.new(b"0123456789abcdef", AES.MODE_ECB)'),
    ["AES-128-ECB"],
  );
  assert.deepStrictEqual(
    pyAssets([
      pyNode(
        "AESGCM.generate_key(bit_length = 256)",
        `${CRYPTOGRAPHY}.ciphers.aead.AESGCM.generate_key`,
        2,
        { tagged: true },
      ),
    ]).map((c) => c.name),
    ["AES-256-GCM"],
  );
});

it("collectReachableFrames() reads single tagged Python nodes", () => {
  const components = pyAssets(
    [
      pyNode("SHA1()", `${CRYPTOGRAPHY}.hashes.SHA1.__init__`, 33, {
        tagged: true,
      }),
    ],
    [
      pyNode(
        "rsa.generate_private_key(public_exponent = 65537, key_size = 2048)",
        `${CRYPTOGRAPHY}.asymmetric.rsa.generate_private_key`,
        12,
        { tagged: true },
      ),
    ],
  );
  assert.deepStrictEqual(pySummary(components), [
    "RSA-2048@12 [keygen]",
    "SHA-1@33 []",
  ]);
});

it("collectReachableFrames() reads a Python class behind an import alias", () => {
  const summaryOf = (code, name, ...others) =>
    pySummary(
      pyAssets([
        ...others,
        pyNode(code, `${CRYPTOGRAPHY}.${name}`, 4, { tagged: true }),
      ]),
    );
  for (const [code, name, expected] of [
    ["Algorithm()", "hashes.SHA256.__init__", "SHA-256@4 []"],
    ["Algorithm()", "hashes.SHA3_256.__init__", "SHA3-256@4 []"],
    ["Algorithm()", "hashes.MD5.__init__", "MD5@4 []"],
    [
      "Algorithm(key)",
      "ciphers.algorithms.TripleDES.__init__",
      "3DES-CBC@4 []",
    ],
    ["Derivation(salt = salt)", "kdf.scrypt.Scrypt.__init__", "scrypt@4 []"],
    [
      "Derivation(algorithm = hashes.SHA256())",
      "kdf.pbkdf2.PBKDF2HMAC.__init__",
      "PBKDF2-SHA-256@4 []",
    ],
    ["Tag(key, hashes.SHA256())", "hmac.HMAC.__init__", "HMAC-SHA-256@4 []"],
    // The digest is a variable.
    ["HMAC(key, digest)", "hmac.HMAC.__init__", "HMAC@4 []"],
    ["Poly1305(key)", "poly1305.Poly1305.__init__", "Poly1305@4 []"],
    ["Tag(key)", "poly1305.Poly1305.__init__", "Poly1305@4 []"],
  ]) {
    assert.deepStrictEqual(summaryOf(code, name), [expected], code);
  }
  // Both names are aliases.
  assert.deepStrictEqual(
    summaryOf(
      "Tag(key, Algorithm())",
      "hmac.HMAC.__init__",
      pyNode("Algorithm()", `${CRYPTOGRAPHY}.hashes.SHA384.__init__`, 4, {
        tagged: true,
      }),
    ),
    ["HMAC-SHA-384@4 []", "SHA-384@4 []"],
  );
});

it("collectReachableFrames() credits a Python operation to the object it is called on", () => {
  const fernet = pyNode(
    "Fernet(Fernet.generate_key())",
    "cryptography.fernet.Fernet.__init__",
    10,
    { tagged: true },
  );
  const ed25519 = `${CRYPTOGRAPHY}.asymmetric.ed25519.Ed25519PrivateKey`;
  const generate = pyNode(
    "Ed25519PrivateKey.generate()",
    `${ed25519}.generate`,
    11,
    { tagged: true },
  );
  const sign = pyNode("tmp1.sign(d)", `${ed25519}.sign`, 11);
  const data = pyNode("tmp1.sign(d)", "", 11, { label: "IDENTIFIER" });
  const encrypt = pyNode(
    "tmp2.encrypt(nonce, d, None)",
    `${CRYPTOGRAPHY}.ciphers.aead.ChaCha20Poly1305.encrypt`,
    13,
  );
  // `d` carries data from one algorithm into the next.
  const components = pyAssets(
    [
      fernet,
      pyNode("tmp0.encrypt(d)", "cryptography.fernet.Fernet.encrypt", 10),
    ],
    [generate, sign],
    [fernet, data, sign, encrypt],
  );
  assert.deepStrictEqual(pySummary(components), [
    "AES-128-CBC@10 [keygen,encrypt]",
    // The call on an object whose constructor no flow shows.
    "ChaCha20-Poly1305@13 [encrypt]",
    "Ed25519@11 [keygen,sign]",
    "HMAC-SHA-256@10 [keygen,tag]",
  ]);
});

it("collectReachableFrames() names no algorithm for look-alike Python code", () => {
  assert.deepStrictEqual(
    pyAssets(
      [pyNode("X25519Helper()", "app.X25519Helper.__init__", 1)],
      [
        pyNode(
          "InvalidSignature()",
          "cryptography.exceptions.InvalidSignature.__init__",
          2,
          { tagged: true },
        ),
      ],
      [pyNode("aes.encrypt(data)", "app.aes.encrypt", 3)],
      [
        pyNode(
          "X25519PrivateKey.generate()",
          "app.keys.X25519PrivateKey.generate",
          4,
        ),
      ],
    ),
    [],
  );
});
