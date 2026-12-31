import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { fullFormats } from "ajv-formats/dist/formats.js";
import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getNotes } from "../core/notes.js";
import { canonicalAlgorithm } from "../inventory/cryptoIdentity.js";
import { normalizeDosaiServiceMap } from "../inventory/dosai.js";
import { jcaAlgorithmContext } from "../inventory/jcaAlgorithms.js";
import { applySpecVersionCompatibility } from "../stages/postgen/specVersionCompat.js";
import { validateBom } from "../validator/bomValidator.js";
import {
  collectKosiApiEndpoints,
  collectKosiEvidence,
  collectKosiServices,
  isKosiKotlinLanguage,
  kosiDisabled,
  kosiWorkspaceComponent,
  mergeKosiEvidence,
} from "./kosi.js";

// The BOM side of the join: cdxgen resolves Kotlin dependencies to maven
// purls, while kosi — which reads an OFFLINE classpath and never runs the
// build — names the same jars pkg:generic/<file>@<version>. Every join in
// this module has to bridge those two namings by name.
const components = [
  {
    name: "kotlin-sample-app",
    purl: "pkg:maven/com.example/kotlin-sample-app@1.0.0?type=jar",
  },
  {
    name: "timber",
    purl: "pkg:maven/com.jakewharton.timber/timber@5.0.1?type=jar",
  },
];

const workspacePurl = "pkg:generic/kotlin-sample-app@unspecified";
const timberPurl = "pkg:generic/timber-5.0.1@unspecified";

function propertyValues(map, purl, name) {
  return (map[purl] || [])
    .filter((property) => property.name === name)
    .map((property) => property.value);
}

describe("kosi helpers", () => {
  it("recognizes Kotlin language aliases", () => {
    assert.strictEqual(isKosiKotlinLanguage("kotlin"), true);
    assert.strictEqual(isKosiKotlinLanguage("kt"), true);
    assert.strictEqual(isKosiKotlinLanguage("KOTLIN"), true);
    assert.strictEqual(isKosiKotlinLanguage("java"), false);
    assert.strictEqual(isKosiKotlinLanguage(undefined), false);
  });

  it("is disabled by CDXGEN_KOSI_DISABLE, and only by its documented values", () => {
    const previous = process.env.CDXGEN_KOSI_DISABLE;
    try {
      for (const value of ["1", "true", "all", "TRUE"]) {
        process.env.CDXGEN_KOSI_DISABLE = value;
        assert.strictEqual(
          kosiDisabled(),
          true,
          `expected ${value} to disable kosi`,
        );
      }
      for (const value of ["0", "false", ""]) {
        process.env.CDXGEN_KOSI_DISABLE = value;
        assert.strictEqual(
          kosiDisabled(),
          false,
          `expected ${value} to leave kosi enabled`,
        );
      }
    } finally {
      if (previous === undefined) {
        delete process.env.CDXGEN_KOSI_DISABLE;
      } else {
        process.env.CDXGEN_KOSI_DISABLE = previous;
      }
    }
  });

  it("joins a workspace-local crypto flow to the project component", () => {
    // The regression this test exists for: crypto-flow was the one evidence
    // kind that resolved purls by EXACT match while the other four used the
    // name fallback, so a `hardcoded-secret -> crypto-asset` flow — always
    // workspace-local, hence always a pkg:generic purl — attached to
    // nothing, and the end-to-end gate failed on `no crypto-flow evidence`.
    const report = {
      crypto: {
        materials: [{ name: "apiKey", kind: "secret", function: "loadConfig" }],
      },
      dataFlow: {
        slices: [
          {
            sourceCategory: "hardcoded-secret",
            sinkCategory: "crypto-asset",
            purls: [workspacePurl],
          },
        ],
      },
    };
    const evidence = collectKosiEvidence(report, components);
    assert.deepStrictEqual(
      propertyValues(
        evidence.componentPropertiesMap,
        "pkg:maven/com.example/kotlin-sample-app@1.0.0?type=jar",
        "cdx:kosi:cryptoFlow",
      ),
      ["hardcoded-secret->crypto-asset"],
    );
    assert.strictEqual(evidence.cryptoComponents.length, 1);
    assert.strictEqual(
      evidence.cryptoComponents[0].cryptoProperties.assetType,
      "related-crypto-material",
    );
  });

  // P24: kosi's per-slice frames[] — the named hops — become the callstack
  // evidence, preferred over the node-derived walk. Every hop names its
  // FUNCTION (the node walk could only name registers), and the role rides
  // the frame's module field so a consumer can tell a dispatch hop from a
  // move.
  it("builds the callstack from kosi's named frames when the report carries them", () => {
    const report = {
      dataFlow: {
        nodes: [
          {
            id: "dfn-1",
            kind: "source",
            name: "kotlin.io.readLine",
            filePath: "src/main/kotlin/App.kt",
            modulePath: ".",
            position: { line: 3, column: 1 },
          },
          {
            id: "dfn-2",
            kind: "sink",
            name: "java.lang.Runtime.exec",
            filePath: "src/main/kotlin/Repo.kt",
            modulePath: ".",
            position: { line: 9, column: 1 },
          },
        ],
        slices: [
          {
            purls: [workspacePurl],
            nodeIds: ["dfn-1", "dfn-2"],
            sourceId: "dfn-1",
            sinkId: "dfn-2",
            sourceCategory: "untrusted-input",
            sinkCategory: "process-exec",
            pathKind: "complete",
            frames: [
              {
                function: "App.handle",
                file: "src/main/kotlin/App.kt",
                line: 3,
                role: "source",
              },
              {
                function: "Repo.query",
                file: "src/main/kotlin/Repo.kt",
                line: 7,
                role: "dispatch",
                dispatchWidth: 3,
                dispatchNarrowedBy: "single-impl",
              },
              {
                function: "Repo.query",
                file: "src/main/kotlin/Repo.kt",
                line: 9,
                role: "sink",
              },
            ],
          },
        ],
      },
    };
    const evidence = collectKosiEvidence(report, components);
    const callstacks =
      evidence.dataFlowFrames[
        "pkg:maven/com.example/kotlin-sample-app@1.0.0?type=jar"
      ] || [];
    assert.strictEqual(callstacks.length, 1, "one callstack per slice");
    const frames = callstacks[0];
    assert.strictEqual(frames.length, 3);
    assert.deepStrictEqual(
      frames.map((frame) => frame.function),
      ["App.handle", "Repo.query", "Repo.query"],
      "every hop names its function",
    );
    assert.deepStrictEqual(
      frames.map((frame) => frame.module),
      ["source", "dispatch", "sink"],
      "the hop role rides the module field",
    );
    assert.strictEqual(frames[1].line, 7);
    assert.strictEqual(frames[1].fullFilename, "src/main/kotlin/Repo.kt");
  });

  it("falls back to the node-derived callstack when frames[] is absent", () => {
    const report = {
      dataFlow: {
        nodes: [
          {
            id: "dfn-1",
            kind: "source",
            name: "kotlin.io.readLine",
            filePath: "src/main/kotlin/App.kt",
            position: { line: 3, column: 1 },
          },
        ],
        slices: [
          {
            purls: [workspacePurl],
            nodeIds: ["dfn-1"],
            sourceId: "dfn-1",
            sinkId: "dfn-1",
          },
        ],
      },
    };
    const evidence = collectKosiEvidence(report, components);
    const callstacks =
      evidence.dataFlowFrames[
        "pkg:maven/com.example/kotlin-sample-app@1.0.0?type=jar"
      ] || [];
    assert.strictEqual(callstacks.length, 1);
    assert.strictEqual(callstacks[0][0].function, "kotlin.io.readLine");
  });

  it("joins an offline pkg:generic jar purl to its resolved maven component", () => {
    const report = {
      usages: [
        {
          purl: timberPurl,
          position: { filename: "src/main/kotlin/App.kt", line: 12, column: 3 },
        },
      ],
    };
    const evidence = collectKosiEvidence(report, components);
    assert.deepStrictEqual(
      Array.from(
        evidence.purlLocationMap[
          "pkg:maven/com.jakewharton.timber/timber@5.0.1?type=jar"
        ] || [],
      ),
      ["src/main/kotlin/App.kt#12"],
    );
  });

  // A Windows kosi report names files with backslashes; the occurrence keys
  // use forward slashes so the same place is one occurrence whatever spelled it
  // (issue 4726).
  it("keys occurrences with forward slashes whatever separator the report uses", () => {
    const evidence = collectKosiEvidence(
      {
        usages: [
          {
            purl: timberPurl,
            position: {
              filename: "src\\main\\kotlin\\App.kt",
              line: 12,
              column: 3,
            },
          },
        ],
      },
      components,
    );
    assert.deepStrictEqual(
      Array.from(
        evidence.purlLocationMap[
          "pkg:maven/com.jakewharton.timber/timber@5.0.1?type=jar"
        ] || [],
      ),
      ["src/main/kotlin/App.kt#12"],
    );
  });

  // kosi spells a literal receiver as source text, so a password or key the
  // scanned code hard-codes as `"…".toCharArray()` must not reach a
  // callstack frame's function.
  it("names a usage by its callee, never by a literal receiver's source text", () => {
    const usage = (name, simpleName, line) => ({
      name,
      simpleName,
      usageKind: "call",
      purl: timberPurl,
      position: { filename: "src/main/kotlin/App.kt", line },
    });
    const report = {
      usages: [
        usage('"kS-7f3a91c2-prod-keystore".toCharArray', "toCharArray", 1),
        usage('"""raw-s3cret""".trim', "trim", 2),
        usage("4111111111111111L.toString", "toString", 3),
        usage('xs["k"]!!.uppercase', "uppercase", 4),
        usage("(1+2).toString", "toString", 5),
        usage("Req.url.build", "build", 6),
        usage("b.v!!.uppercase", "uppercase", 7),
        usage("File::class.java.getName", "getName", 8),
        usage("Odd::run", "run", 9),
      ],
    };
    const evidence = collectKosiEvidence(report, components);
    const functions = evidence.dataFlowFrames[
      "pkg:maven/com.jakewharton.timber/timber@5.0.1?type=jar"
    ].map((frames) => frames[0].function);
    assert.deepStrictEqual(functions, [
      "toCharArray",
      "trim",
      "toString",
      "uppercase",
      "toString",
      "Req.url.build",
      "b.v!!.uppercase",
      "File::class.java.getName",
      "Odd::run",
    ]);
  });

  it("invents no purl for a dependency the BOM does not carry", () => {
    const report = {
      usages: [
        {
          purl: "pkg:generic/not-in-the-bom-1.0@unspecified",
          position: { filename: "src/main/kotlin/App.kt", line: 1 },
        },
      ],
    };
    const evidence = collectKosiEvidence(report, components);
    assert.deepStrictEqual(Object.keys(evidence.purlLocationMap), []);
  });

  it("reads a purl that repeats its scheme without rescanning it (ReDoS regression)", () => {
    // 200 KB of `pkg:` and no `/`. The pre-fix artifact regex was not
    // anchored and rescanned the purl from every `pkg:` (~8 s per component).
    const evidence = collectKosiEvidence({}, [
      { name: "hostile", purl: "pkg:".repeat(50 * 1024) },
    ]);
    assert.deepStrictEqual(Object.keys(evidence.purlLocationMap), []);
  });

  it("merges the reachable pass without duplicating what the all pass found", () => {
    const report = {
      usages: [
        {
          purl: timberPurl,
          position: { filename: "src/main/kotlin/App.kt", line: 12 },
        },
      ],
    };
    const all = collectKosiEvidence(report, components);
    const merged = mergeKosiEvidence(
      all,
      collectKosiEvidence(report, components),
    );
    const maven = "pkg:maven/com.jakewharton.timber/timber@5.0.1?type=jar";
    assert.strictEqual(merged.purlLocationMap[maven].size, 1);
    assert.strictEqual(merged.cryptoComponents.length, 0);
  });

  it("marks a component as reached for a slice of the reachable pass, not for an import", () => {
    const timber = "pkg:maven/com.jakewharton.timber/timber@5.0.1?type=jar";
    const importOnly = {
      imports: [
        {
          name: "timber.log.Timber",
          purl: timberPurl,
          position: { filename: "src/main/kotlin/App.kt", line: 3 },
        },
      ],
    };
    const withSlice = {
      ...importOnly,
      dataFlow: { slices: [{ purls: [timberPurl] }] },
    };
    for (const [all, reachable, expected] of [
      [withSlice, withSlice, ["true"]],
      [withSlice, importOnly, []],
      [withSlice, undefined, []],
    ]) {
      const merged = mergeKosiEvidence(
        collectKosiEvidence(all, components),
        reachable && collectKosiEvidence(reachable, components),
      );
      assert.deepStrictEqual(
        propertyValues(
          merged.componentPropertiesMap,
          timber,
          "cdx:kosi:reachableFromRoots",
        ),
        expected,
      );
    }
  });

  it("merges long property and crypto lists", () => {
    const purl = "pkg:maven/demo/demo@1.0.0?type=jar";
    const count = 60000;
    const properties = [];
    const cryptoComponents = [];
    for (let i = 0; i < count; i++) {
      properties.push({ name: "cdx:kosi:endpoint:consumes", value: `c/${i}` });
      cryptoComponents.push({ "bom-ref": `crypto/algorithm/a${i}` });
    }
    const all = {
      purlLocationMap: {},
      dataFlowFrames: {},
      componentPropertiesMap: { [purl]: [] },
      cryptoComponents: [{ "bom-ref": "crypto/algorithm/a0" }],
    };
    const merged = mergeKosiEvidence(all, {
      purlLocationMap: {},
      dataFlowFrames: {},
      componentPropertiesMap: { [purl]: properties },
      cryptoComponents,
    });
    assert.strictEqual(merged.componentPropertiesMap[purl].length, count);
    assert.strictEqual(merged.cryptoComponents.length, count);
  });

  it("carries services[] rows through, skipping rows without an id or name", () => {
    const servicesMap = collectKosiServices(
      {
        services: [
          {
            id: "svc-1",
            name: "orders",
            endpoints: ["/orders", "/orders/{id}"],
          },
          { id: "svc-2" },
          { name: "no-id" },
        ],
      },
      {},
    );
    assert.deepStrictEqual(Object.keys(servicesMap), ["svc-1"]);
    assert.deepStrictEqual(Array.from(servicesMap["svc-1"].endpoints).sort(), [
      "/orders",
      "/orders/{id}",
    ]);
  });

  it("does not write to Object.prototype for a service id of __proto__", () => {
    const report = {
      services: [{ id: "__proto__", name: "orders", authenticated: true }],
    };
    collectKosiServices(report, {});
    assert.strictEqual({}.authenticated, undefined);
    // In a map without a prototype the service is recorded like any other
    const servicesMap = collectKosiServices(report, Object.create(null));
    assert.strictEqual({}.authenticated, undefined);
    assert.deepStrictEqual(Object.keys(servicesMap), ["__proto__"]);
  });

  it("attaches every call site of a service, and the function it sits in", () => {
    // kosi's services[] carries ONE position for the service; its urls[]
    // carries a row per call site with the enclosing symbol. A service
    // reached from two places has two occurrences only if both are read.
    const servicesMap = collectKosiServices(
      {
        services: [
          {
            id: "svc-1",
            name: "api.example.com",
            endpoints: ["https://api.example.com/v1/"],
            position: {
              filename: "src/main/kotlin/Calls.kt",
              line: 52,
              column: 41,
            },
          },
        ],
        urls: [
          {
            url: "https://api.example.com/v1/",
            raw: "https://api.example.com/v1/",
            filePath: "src/main/kotlin/Calls.kt",
            position: {
              filename: "src/main/kotlin/Calls.kt",
              line: 52,
              column: 41,
            },
            enclosingSymbol: "app.Orders.fetch",
            resolution: "literal",
          },
          {
            url: "https://api.example.com/v1/",
            raw: "https://api.example.com/v1/",
            filePath: "src/main/kotlin/Retry.kt",
            position: {
              filename: "src/main/kotlin/Retry.kt",
              line: 9,
              column: 5,
            },
            enclosingSymbol: "app.Retry.again",
            resolution: "config",
          },
        ],
      },
      {},
    );
    const service = servicesMap["svc-1"];
    assert.deepStrictEqual(
      service.evidence.occurrences.map((o) => o.location.path).sort(),
      ["src/main/kotlin/Calls.kt", "src/main/kotlin/Retry.kt"],
    );
    // The service's own position and the first url row are the SAME call
    // site and must not be counted twice.
    assert.strictEqual(service.evidence.occurrences.length, 2);
    assert.deepStrictEqual(
      service.properties
        .filter((p) => p.name === "cdx:kosi:service:enclosingSymbol")
        .map((p) => p.value)
        .sort(),
      ["app.Orders.fetch", "app.Retry.again"],
    );
    assert.deepStrictEqual(
      service.properties
        .filter((p) => p.name === "cdx:kosi:service:location")
        .map((p) => p.value)
        .sort(),
      ["src/main/kotlin/Calls.kt:52:41", "src/main/kotlin/Retry.kt:9:5"],
    );
  });

  it("keeps a call site with the service published for it", () => {
    // kosi publishes one service AND one url row per call. Joined on the URL
    // alone, n calls to one URL gave each of the n services all n call sites:
    // n² locations in the BOM, and cubic time to get there. Lines 7 and 8 are
    // separate call sites; the two calls on line 9 share one position.
    const calls = [
      { id: "svc-1", line: 7, enclosingSymbol: "app.first" },
      { id: "svc-2", line: 8, enclosingSymbol: "app.second" },
      { id: "svc-3", line: 9, enclosingSymbol: "app.third" },
      { id: "svc-4", line: 9, enclosingSymbol: "app.third" },
    ].map((call) => ({
      ...call,
      position: { filename: "Calls.kt", line: call.line, column: 5 },
    }));
    const servicesMap = collectKosiServices(
      {
        services: calls.map(({ id, position }) => ({
          id,
          name: "api.example.com",
          endpoints: ["https://api.example.com/v1/"],
          position,
        })),
        urls: calls.map(({ position, enclosingSymbol }) => ({
          url: "https://api.example.com/v1/",
          raw: "https://api.example.com/v1/",
          filePath: "Calls.kt",
          position,
          enclosingSymbol,
          resolution: "literal",
        })),
      },
      {},
    );
    for (const { id, line, enclosingSymbol } of calls) {
      const service = servicesMap[id];
      assert.deepStrictEqual(
        service.evidence.occurrences.map((o) => o.location.line),
        [line],
      );
      assert.deepStrictEqual(
        service.properties
          .filter((p) => p.name === "cdx:kosi:service:location")
          .map((p) => p.value),
        [`Calls.kt:${line}:5`],
      );
      assert.deepStrictEqual(
        service.properties
          .filter((p) => p.name === "cdx:kosi:service:enclosingSymbol")
          .map((p) => p.value),
        [enclosingSymbol],
      );
    }
  });

  it("reads the trust boundary kosi actually publishes", () => {
    // kosi emits the HYPHENATED CycloneDX key. Reading `xTrustBoundary`
    // asked for a property that is never present, so every kosi service lost
    // the flag.
    const servicesMap = collectKosiServices(
      {
        services: [
          {
            id: "svc-1",
            name: "orders",
            endpoints: ["/orders"],
            "x-trust-boundary": true,
          },
          {
            id: "svc-2",
            name: "internal",
            endpoints: ["/internal"],
            "x-trust-boundary": false,
          },
          {
            id: "svc-3",
            name: "unknown",
            endpoints: ["/u"],
            "x-trust-boundary": null,
          },
        ],
      },
      {},
    );
    assert.strictEqual(servicesMap["svc-1"]["x-trust-boundary"], true);
    // FALSE is a stated fact and must survive; only null/absent stays unset.
    assert.strictEqual(servicesMap["svc-2"]["x-trust-boundary"], false);
    assert.strictEqual(
      typeof servicesMap["svc-3"]["x-trust-boundary"],
      "undefined",
    );
  });

  it("carries kosi's security signals onto the component they name", () => {
    const evidence = collectKosiEvidence(
      {
        securitySignals: [
          {
            code: "native-interop",
            message: "JNI seam",
            symbol: "app.NativeBridge.load",
            purl: components[0].purl,
            filePath: "src/main/kotlin/Native.kt",
            position: { filename: "src/main/kotlin/Native.kt", line: 29 },
          },
          {
            // A cinterop .def file carries NO purl: it is not a module
            // source. It must still be counted, or a real finding vanishes
            // between the report and the BOM.
            code: "native-interop",
            message: "cinterop definition",
            purl: "",
            filePath: "src/nativeInterop/cinterop/hash.def",
          },
        ],
      },
      components,
    );
    assert.deepStrictEqual(
      propertyValues(
        evidence.componentPropertiesMap,
        components[0].purl,
        "cdx:kosi:securitySignalCode",
      ),
      ["native-interop"],
    );
    assert.deepStrictEqual(
      propertyValues(
        evidence.componentPropertiesMap,
        components[0].purl,
        "cdx:kosi:securitySignalSeverity",
      ),
      ["info"],
    );
    assert.ok(
      Array.from(evidence.purlLocationMap[components[0].purl]).includes(
        "src/main/kotlin/Native.kt#29",
      ),
    );
    assert.ok(
      evidence.metadataProperties.some(
        (p) => p.name === "cdx:kosi:securitySignalCount" && p.value === "2",
      ),
    );
  });

  it("publishes the trusted-proxy-config signal with its severity", () => {
    const evidence = collectKosiEvidence(
      {
        securitySignals: [
          {
            code: "trusted-proxy-config",
            message: "turns on forwarded-header handling (spring, all headers)",
            symbol: "app.WebConfig.forwardedHeaderFilter",
            purl: components[0].purl,
            filePath: "src/main/kotlin/WebConfig.kt",
            position: { filename: "src/main/kotlin/WebConfig.kt", line: 12 },
          },
        ],
      },
      components,
    );
    assert.deepStrictEqual(
      propertyValues(
        evidence.componentPropertiesMap,
        components[0].purl,
        "cdx:kosi:securitySignalSeverity",
      ),
      ["info"],
    );
  });

  it("returns empty evidence for an empty report rather than throwing", () => {
    const evidence = collectKosiEvidence({}, components);
    assert.deepStrictEqual(evidence.purlLocationMap, {});
    assert.deepStrictEqual(evidence.componentPropertiesMap, {});
    assert.deepStrictEqual(evidence.cryptoComponents, []);
  });

  it("carries kosi's inbound endpoints — and their authentication — into services", () => {
    // kosi computes consumes/produces/authentication per route; before this
    // they stopped at the report. An endpoint with NO declared
    // authentication leaves `authenticated` undefined: kosi's empty list
    // means "nothing declared here", not "this route is open".
    const servicesMap = collectKosiApiEndpoints(
      {
        apiEndpoints: [
          {
            id: "ep-000001",
            framework: "ktor",
            httpMethod: ["GET"],
            pathTemplate: "/orders/{id}",
            consumes: [],
            produces: ["application/json"],
            authentication: ["basic"],
            handlerCanonicalName: "app.Orders.byId",
          },
          {
            id: "ep-000002",
            framework: "ktor",
            httpMethod: ["GET"],
            pathTemplate: "/health",
            consumes: [],
            produces: [],
            authentication: [],
            handlerCanonicalName: "app.Health.check",
          },
          { id: "ep-000003", framework: "ktor" },
        ],
      },
      {},
    );
    assert.deepStrictEqual(Object.keys(servicesMap).sort(), [
      "service-health-get",
      "service-orders{id}-get",
    ]);
    const orders = servicesMap["service-orders{id}-get"];
    assert.deepStrictEqual(Array.from(orders.endpoints), ["/orders/{id}"]);
    assert.strictEqual(orders.authenticated, true);
    assert.strictEqual(orders.xTrustBoundary, true);
    assert.deepStrictEqual(
      orders.properties
        .filter((p) => p.name === "cdx:kosi:endpoint:authentication")
        .map((p) => p.value),
      ["basic"],
    );
    assert.deepStrictEqual(
      orders.properties
        .filter((p) => p.name === "cdx:kosi:endpoint:produces")
        .map((p) => p.value),
      ["application/json"],
    );
    const health = servicesMap["service-health-get"];
    assert.strictEqual(health.authenticated, undefined);
    assert.strictEqual(health.xTrustBoundary, undefined);
    // The map keeps kosi's template; services[] gets the iri-reference
    // CycloneDX requires, under the same service name.
    const services = normalizeDosaiServiceMap(servicesMap);
    assert.deepStrictEqual(
      services.find((service) => service.name === "service-orders{id}-get")
        .endpoints,
      ["/orders/%7Bid%7D"],
    );
    for (const endpoint of services.flatMap((service) => service.endpoints)) {
      assert.ok(fullFormats["uri-reference"].test(endpoint), endpoint);
    }
  });

  it("keeps credentials out of an inbound endpoint's route and authentication", () => {
    // kosi substitutes configuration values into the route template and
    // reports an authorization annotation with its argument, so both can
    // hold a secret the source only names or compares against.
    const token = "ghp_4f0bD81cXw93QmTz27LkVr65NsHy0aJeUiPo";
    const apiKey = "sk_live_9aQ2xLw7RmT4vB8n";
    const botToken = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw";
    const servicesMap = collectKosiApiEndpoints(
      {
        apiEndpoints: [
          {
            framework: "spring-mvc",
            httpMethod: ["POST"],
            pathTemplate: `/relay/bot${botToken}/send`,
            authentication: [],
          },
          {
            framework: "spring-mvc",
            httpMethod: ["POST"],
            pathTemplate: `/deploy/${token}/status`,
            authentication: [],
          },
          {
            framework: "spring-mvc",
            httpMethod: ["GET"],
            pathTemplate: "/metrics",
            authentication: [
              `@PreAuthorize(#key == '${apiKey}')`,
              "@Secured(ROLE_ADMIN)",
            ],
          },
          {
            // `?` is a Spring wildcard: the template is not cut there.
            framework: "spring-mvc",
            httpMethod: ["GET"],
            pathTemplate: "/files/?.txt",
            authentication: [],
          },
        ],
      },
      {},
    );
    assert.deepStrictEqual(Object.keys(servicesMap).sort(), [
      "service-deploy{redacted}status-post",
      "service-files?.txt-get",
      "service-metrics-get",
      "service-relay{redacted}send-post",
    ]);
    assert.deepStrictEqual(
      Array.from(servicesMap["service-deploy{redacted}status-post"].endpoints),
      ["/deploy/{redacted}/status"],
    );
    assert.deepStrictEqual(
      servicesMap["service-metrics-get"].properties
        .filter((p) => p.name === "cdx:kosi:endpoint:authentication")
        .map((p) => p.value),
      ["@PreAuthorize(#key == '[redacted]')", "@Secured(ROLE_ADMIN)"],
    );
    const published = JSON.stringify(normalizeDosaiServiceMap(servicesMap));
    assert.ok(!published.includes(token), published);
    assert.ok(!published.includes(apiKey), published);
    assert.ok(!published.includes(botToken), published);
  });

  it("merges a kosi endpoint into a service another detector already found", () => {
    // detectServicesFromOpenAPI names its entries the same way, so a spec
    // and a kosi run over one route converge instead of duplicating it.
    const servicesMap = {
      "service-orders-get": {
        endpoints: new Set(["/orders"]),
        authenticated: undefined,
        xTrustBoundary: undefined,
        properties: [{ name: "cdx:service:httpMethod", value: "GET" }],
      },
    };
    collectKosiApiEndpoints(
      {
        apiEndpoints: [
          {
            framework: "spring",
            httpMethod: ["GET"],
            pathTemplate: "/orders",
            authentication: ["role(ADMIN)"],
          },
        ],
      },
      servicesMap,
    );
    assert.deepStrictEqual(Object.keys(servicesMap), ["service-orders-get"]);
    assert.strictEqual(servicesMap["service-orders-get"].authenticated, true);
    assert.strictEqual(
      servicesMap["service-orders-get"].properties.filter(
        (p) => p.name === "cdx:service:httpMethod",
      ).length,
      1,
    );
  });

  // P31: kosi says per endpoint whether it READ the code behind it. An
  // unsubstantiated endpoint (a manifest component whose class is not among
  // the analysed declarations) used to become an ordinary SaaSBOM service
  // indistinguishable from a fully-analysed one — the caveat stopped at the
  // report. It now rides the service as a property; the endpoint itself is
  // still published, because the manifest is real.
  it("stamps the unsubstantiated caveat on an endpoint kosi did not read", () => {
    const servicesMap = collectKosiApiEndpoints(
      {
        apiEndpoints: [
          {
            id: "ep-000026",
            framework: "android",
            foundBy: "manifest",
            httpMethod: [],
            pathTemplate: "SettingsActivity",
            handlerCanonicalName: "",
            substantiated: false,
          },
          {
            id: "ep-000001",
            framework: "ktor",
            httpMethod: ["GET"],
            pathTemplate: "/orders",
            substantiated: true,
          },
        ],
      },
      {},
    );
    const unread = servicesMap["service-SettingsActivity-all"];
    assert.ok(unread, "the unread endpoint is still published as a service");
    assert.deepStrictEqual(
      unread.properties
        .filter((p) => p.name === "cdx:kosi:endpoint:substantiated")
        .map((p) => p.value),
      ["false"],
    );
    // Absence keeps meaning "read": a substantiated endpoint carries no
    // positive property, so the caveat stays a signal rather than noise.
    const read = servicesMap["service-orders-get"];
    assert.deepStrictEqual(
      read.properties.filter((p) =>
        p.name.startsWith("cdx:kosi:endpoint:substantiated"),
      ),
      [],
    );
  });

  it("does not stamp the caveat for reports from binaries predating substantiated", () => {
    // Old kosi binaries omit the field entirely; undefined is not false.
    const servicesMap = collectKosiApiEndpoints(
      {
        apiEndpoints: [
          {
            framework: "android",
            httpMethod: [],
            pathTemplate: "LegacyActivity",
          },
        ],
      },
      {},
    );
    assert.deepStrictEqual(
      servicesMap["service-LegacyActivity-all"].properties.filter((p) =>
        p.name.startsWith("cdx:kosi:endpoint:substantiated"),
      ),
      [],
    );
  });

  // P31: run-level degradations (coverage gaps, budget trips, unread
  // endpoints) used to vanish at the join, so a BOM from a half-read
  // repository looked exactly like one from a fully-read repository. Every
  // kosi diagnostic is now counted on the metadata component, and the
  // source-coverage numbers publish WITH their denominators.
  it("carries kosi's run-level degradations onto the BOM metadata", () => {
    const report = {
      schemaVersion: "kosi/1",
      diagnostics: [
        // Per-file entries aggregate into one population per code.
        { code: "resolution-errors", severity: "warning", count: 10 },
        { code: "resolution-errors", severity: "warning", count: 7 },
        { code: "endpoint-unsubstantiated", severity: "warning", count: 5 },
        // An entry without a count is one event, not zero.
        { code: "no-sources", severity: "warning" },
      ],
      stats: {
        sourceCoverage: {
          discovered: 12,
          present: 1039,
          testPresent: 651,
          ratio: 0.01,
          nonTestRatio: 0.03,
        },
      },
    };
    const evidence = collectKosiEvidence(report, components);
    const values = (name) =>
      evidence.metadataProperties
        .filter((p) => p.name === name)
        .map((p) => p.value);
    assert.deepStrictEqual(values("cdx:kosi:diagnostic:resolution-errors"), [
      "17",
    ]);
    assert.deepStrictEqual(
      values("cdx:kosi:diagnostic:endpoint-unsubstantiated"),
      ["5"],
    );
    assert.deepStrictEqual(values("cdx:kosi:diagnostic:no-sources"), ["1"]);
    assert.deepStrictEqual(values("cdx:kosi:sourceCoverageDiscovered"), ["12"]);
    assert.deepStrictEqual(values("cdx:kosi:sourceCoveragePresent"), ["1039"]);
    assert.deepStrictEqual(values("cdx:kosi:sourceCoverageTestPresent"), [
      "651",
    ]);
    assert.deepStrictEqual(values("cdx:kosi:sourceCoverageRatio"), ["0.01"]);
    assert.deepStrictEqual(values("cdx:kosi:sourceCoverageNonTestRatio"), [
      "0.03",
    ]);
  });

  // `degraded` is the one field kosi sets when it does not trust its own
  // counts. A native binary that found no JDK resolves every `java.*`
  // symbol to nothing and still exits 0 with a full-looking report, so the
  // counts arrive here looking exactly like a complete run's; the tag is
  // what tells them apart, and dropping it would publish the wrong number
  // with no caveat at all.
  it("publishes the degraded tag, and omits it when the run was clean", () => {
    const degraded = collectKosiEvidence(
      { schemaVersion: "kosi/1", stats: { degraded: "no-jdk" } },
      components,
    );
    assert.deepStrictEqual(
      degraded.metadataProperties
        .filter((p) => p.name === "cdx:kosi:degraded")
        .map((p) => p.value),
      ["no-jdk"],
    );
    const clean = collectKosiEvidence(
      { schemaVersion: "kosi/1", stats: { degraded: null } },
      components,
    );
    assert.strictEqual(
      clean.metadataProperties.some((p) => p.name === "cdx:kosi:degraded"),
      false,
      "a clean run must not carry an empty degradation tag",
    );
  });

  // A count alone cannot say whether a piece of the analysis is ABSENT or
  // merely imperfect: `callgraph-failed` means the call graph is not in the
  // report at all, `resolution-errors` means the run completed with partial
  // typing. Published as bare counts the warning looks like the bigger
  // problem, because its number is larger.
  it("names the diagnostics that were errors, not just their counts", () => {
    const evidence = collectKosiEvidence(
      {
        schemaVersion: "kosi/1",
        diagnostics: [
          { code: "resolution-errors", severity: "warning", count: 284 },
          { code: "callgraph-failed", severity: "error" },
          { code: "unreadable-source", severity: "error", count: 2 },
        ],
        stats: {},
      },
      components,
    );
    const value = (name) =>
      evidence.metadataProperties.find((p) => p.name === name)?.value;
    assert.strictEqual(
      value("cdx:kosi:diagnosticErrors"),
      "callgraph-failed,unreadable-source",
    );
    assert.strictEqual(value("cdx:kosi:diagnostic:callgraph-failed"), "1");
    assert.strictEqual(value("cdx:kosi:diagnostic:resolution-errors"), "284");
  });

  it("claims no errors when every diagnostic is a warning", () => {
    const evidence = collectKosiEvidence(
      {
        schemaVersion: "kosi/1",
        diagnostics: [
          { code: "classpath-partial", severity: "warning", count: 72 },
        ],
        stats: {},
      },
      components,
    );
    assert.deepStrictEqual(
      evidence.metadataProperties.filter(
        (p) => p.name === "cdx:kosi:diagnosticErrors",
      ),
      [],
    );
  });

  it("claims no degradation for a clean report", () => {
    const evidence = collectKosiEvidence(
      { schemaVersion: "kosi/1", stats: {} },
      components,
    );
    assert.deepStrictEqual(
      evidence.metadataProperties.filter((p) =>
        p.name.startsWith("cdx:kosi:diagnostic:"),
      ),
      [],
    );
    assert.deepStrictEqual(
      evidence.metadataProperties.filter((p) =>
        p.name.startsWith("cdx:kosi:sourceCoverage"),
      ),
      [],
    );
  });
});

describe("kosiWorkspaceComponent()", () => {
  it("rebuilds the purl when the module name carries Gradle quote literals", () => {
    // KotlinGoat regression: kosi echoes the settings file's quoted
    // rootProject.name into modules[].name and modules[].purl, and the
    // quoted purl failed CycloneDX validation at metadata.component.purl.
    const component = kosiWorkspaceComponent({
      name: "'KotlinGoat'",
      purl: "pkg:generic/'KotlinGoat'@unspecified",
      modulePath: ".",
    });
    assert.ok(component);
    assert.strictEqual(component.name, "KotlinGoat");
    assert.strictEqual(component.purl, "pkg:generic/KotlinGoat@unspecified");
    assert.strictEqual(component["bom-ref"], component.purl);
  });

  it("strips quotes from a name with a long inner quote run", () => {
    // rootProject.name = "a''''…''''b" in the scanned settings file, with a
    // quote run that does not end the name
    const name = `a${"'".repeat(200_000)}b`;
    const component = kosiWorkspaceComponent({
      name: `'${name}''`,
      purl: "pkg:generic/app@unspecified",
      modulePath: ".",
    });
    assert.strictEqual(component.name, name);
  });

  it("keeps a reported purl that already parses", () => {
    const component = kosiWorkspaceComponent({
      name: "sample-app",
      purl: "pkg:maven/com.example/sample-app@1.0.0",
      modulePath: ".",
    });
    assert.ok(component);
    assert.strictEqual(
      component.purl,
      "pkg:maven/com.example/sample-app@1.0.0",
    );
  });

  it("reads the version through the purl, not the text after @", () => {
    const component = kosiWorkspaceComponent({
      name: "sample-app",
      purl: "pkg:maven/com.example/sample-app@1.0.0%2Bbuild.3?type=jar",
      modulePath: ".",
    });
    assert.strictEqual(component.version, "1.0.0+build.3");
    assert.strictEqual(
      component.purl,
      "pkg:maven/com.example/sample-app@1.0.0%2Bbuild.3?type=jar",
    );
    assert.strictEqual(
      component["bom-ref"],
      "pkg:maven/com.example/sample-app@1.0.0+build.3?type=jar",
    );
  });

  it("returns no anchor when the purl cannot be salvaged", () => {
    assert.strictEqual(kosiWorkspaceComponent(undefined), undefined);
    assert.strictEqual(kosiWorkspaceComponent({ name: "app" }), undefined);
    assert.strictEqual(
      kosiWorkspaceComponent({ name: "", purl: "not a purl" }),
      undefined,
    );
  });

  it("resolves a doubled directory against the working directory for kosi", async () => {
    // depscan launches cdxgen with cwd set to the project while forwarding a
    // repo-root-relative source path; a plain resolve joins the two into a
    // directory that does not exist. analyzeKosiProject must pass the working
    // directory (the Kotlin project) to the plugin instead.
    // The working directory is the project the repo-root-relative argument
    // names: its trailing segments are the argument itself.
    const fixtureRoot = realpathSync(
      mkdtempSync(join(tmpdir(), "cdxgen-kosi-cwd-")),
    );
    const projectDir = join(
      fixtureRoot,
      "test",
      "data",
      "kotlin",
      "repos",
      "sample-app",
    );
    mkdirSync(projectDir, { recursive: true });
    writeFileSync(join(projectDir, "pom.xml"), "<project></project>\n");
    const previousCwd = process.cwd();
    process.chdir(projectDir);
    const report = { schema_version: "kosi-report-0.1", call_graph: {} };
    const safeSpawnSync = sinon.stub().callsFake((_cmd, args) => {
      const outputFile = args[args.indexOf("--out") + 1];
      writeFileSync(outputFile, JSON.stringify(report));
      return { status: 0 };
    });
    try {
      const { analyzeKosiProject: mockedAnalyze } = await esmock("./kosi.js", {
        "../inventory/plugins.js": {
          resolvePluginBinary: sinon.stub().returns("kosi"),
        },
        "../core/activity.js": {
          DEBUG_MODE: false,
          readEnvironmentVariable: () => undefined,
        },
        "../core/fs.js": {
          getTmpDir: sinon.stub().returns(tmpdir()),
          safeExistsSync: (p) => p.endsWith(".json"),
          safeMkdtempSync: (prefix) => mkdtempSync(prefix),
          safeRmSync: (dir, opts) => rmSync(dir, opts),
          safeSpawnSync,
        },
      });
      const reports = mockedAnalyze("test/data/kotlin/repos/sample-app", {});
      assert.ok(reports?.report, "expected the all-pass report to be parsed");
      sinon.assert.calledTwice(safeSpawnSync);
      // Only the all pass takes the handlers as call graph roots.
      assert.deepStrictEqual(
        safeSpawnSync
          .getCalls()
          .map(({ args: [, args] }) =>
            args.filter((_arg, at) => args[at - 1] === "--roots"),
          ),
        [["main", "handlers"], []],
      );
      for (const call of safeSpawnSync.getCalls()) {
        const args = call.args[1];
        assert.strictEqual(args[args.indexOf("--dir") + 1], projectDir);
        assert.strictEqual(call.args[2].cwd, projectDir);
      }
    } finally {
      process.chdir(previousCwd);
      rmSync(fixtureRoot, { recursive: true, force: true });
    }
  });

  it("hands kosi only the classpath jars that resolve into the project", async () => {
    // classpath.txt, .classpath and libs/ belong to the scanned tree, so a
    // jar they name outside the project (absolute, `..` or through a
    // symbolic link) must not reach kosi, which would lower its classes into
    // the report; without any jar left, kosi is pinned to its cache strategy
    // so it does not read those files itself.
    const fixtureRoot = realpathSync(
      mkdtempSync(join(tmpdir(), "cdxgen-kosi-classpath-")),
    );
    const outsideJar = join(fixtureRoot, "host", "secret.jar");
    const projectDir = join(fixtureRoot, "repo");
    mkdirSync(join(fixtureRoot, "host"));
    mkdirSync(join(projectDir, "libs"), { recursive: true });
    writeFileSync(outsideJar, "");
    writeFileSync(join(projectDir, "libs", "own.jar"), "");
    writeFileSync(join(projectDir, "settings.gradle.kts"), "\n");
    const report = { schema_version: "kosi-report-0.1", call_graph: {} };
    const runs = [];
    const safeSpawnSync = sinon.stub().callsFake((_cmd, args) => {
      const classpathIndex = args.indexOf("--classpath-file");
      runs.push({
        args,
        classpath:
          classpathIndex === -1
            ? undefined
            : readFileSync(args[classpathIndex + 1], "utf-8")
                .split("\n")
                .filter(Boolean),
      });
      writeFileSync(args[args.indexOf("--out") + 1], JSON.stringify(report));
      return { status: 0 };
    });
    // A Windows runner without symlink rights skips the links; the entries
    // that name them then point at no file and are dropped all the same.
    const link = (target, path) => {
      try {
        symlinkSync(target, path);
      } catch (_err) {
        // No symlink rights
      }
    };
    const analyze = async () => {
      runs.length = 0;
      const { analyzeKosiProject: mockedAnalyze } = await esmock("./kosi.js", {
        "../inventory/plugins.js": {
          resolvePluginBinary: sinon.stub().returns("kosi"),
        },
        "../core/fs.js": { safeSpawnSync },
      });
      mockedAnalyze(projectDir, {});
      assert.strictEqual(runs.length, 2);
      assert.deepStrictEqual(runs[1].classpath, runs[0].classpath);
      return runs[0];
    };
    try {
      link(outsideJar, join(projectDir, "linked.jar"));
      writeFileSync(
        join(projectDir, "classpath.txt"),
        `# build tool report\nlibs/own.jar\n${outsideJar}\n../host/secret.jar\nlinked.jar\n`,
      );
      writeFileSync(
        join(projectDir, ".classpath"),
        `<classpath><classpathentry kind="lib" path="${outsideJar}"/></classpath>\n`,
      );
      let run = await analyze();
      assert.deepStrictEqual(run.classpath, [
        join(projectDir, "libs", "own.jar"),
      ]);
      assert.ok(
        !run.args.includes(join(projectDir, "classpath.txt")),
        "the project's own classpath.txt must not be handed to kosi",
      );

      // A tag left open ends the .classpath scan; the entries before it count
      rmSync(join(projectDir, "classpath.txt"));
      writeFileSync(
        join(projectDir, ".classpath"),
        `<classpath><classpathentry kind="lib" path="libs/own.jar"/>${"<classpathentry ".repeat(100_000)}`,
      );
      run = await analyze();
      assert.deepStrictEqual(run.classpath, [
        join(projectDir, "libs", "own.jar"),
      ]);

      rmSync(join(projectDir, ".classpath"));
      link(outsideJar, join(projectDir, "libs", "linked.jar"));
      run = await analyze();
      assert.deepStrictEqual(run.classpath, [
        join(projectDir, "libs", "own.jar"),
      ]);

      writeFileSync(join(projectDir, "classpath.txt"), `${outsideJar}\n`);
      rmSync(join(projectDir, "libs"), { recursive: true });
      run = await analyze();
      assert.strictEqual(run.classpath, undefined);
      assert.strictEqual(
        run.args[run.args.indexOf("--classpath-strategy") + 1],
        "cache",
      );
    } finally {
      rmSync(fixtureRoot, { recursive: true, force: true });
    }
  });

  it("skips a report larger than MAX_BUFFER instead of parsing it", async () => {
    // kosi repeats the module purl, which carries rootProject.name, in every
    // usages[] row, so a small tree can write a report hundreds of MB large.
    // The report file bypasses the stdout cap safeSpawnSync enforces, so
    // runKosi has to hold it to the same bound itself.
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-kosi-large-"));
    const report = {
      schemaVersion: "kosi/1",
      usages: Array.from({ length: 50 }, (_, index) => ({
        id: `use-${index}`,
        purl: "pkg:generic/app@unspecified",
      })),
    };
    const safeSpawnSync = sinon.stub().callsFake((_cmd, args) => {
      const outputFile = args[args.indexOf("--out") + 1];
      writeFileSync(outputFile, JSON.stringify(report));
      return { status: 0 };
    });
    const log = sinon.stub(console, "log");
    try {
      const { analyzeKosiProject: mockedAnalyze } = await esmock("./kosi.js", {
        "../inventory/plugins.js": {
          resolvePluginBinary: sinon.stub().returns("kosi"),
        },
        "../core/activity.js": {
          DEBUG_MODE: false,
          readEnvironmentVariable: () => undefined,
        },
        "../core/fs.js": {
          MAX_BUFFER: 256,
          getTmpDir: sinon.stub().returns(tmpdir()),
          safeExistsSync: (p) => p.endsWith(".json"),
          safeMkdtempSync: (prefix) => mkdtempSync(prefix),
          safeRmSync: (dir, opts) => rmSync(dir, opts),
          safeSpawnSync,
        },
      });
      assert.strictEqual(mockedAnalyze(projectDir, {}), undefined);
      sinon.assert.calledOnce(safeSpawnSync);
      assert.ok(
        getNotes().some(
          (note) =>
            note.kind === "CDX1909" &&
            /the report is above the \d+ byte limit/.test(note.message),
        ),
        "expected the oversized report to be named",
      );
    } finally {
      log.restore();
      rmSync(projectDir, { recursive: true, force: true });
    }
  });
});

describe("kosi report kept at --semantics-slices-file", async () => {
  // The bytes are kept as kosi wrote them, spacing included
  const kosiText = '{"tool":{"name":"kosi"}, "usages":[]}';
  const golemText = '{"tool":{"name":"golem"},"usages":[]}';

  // A project, a directory for the named path, and a kosi whose all pass
  // answers with `output` and exits with `status`.
  const run = async (
    options,
    { output = kosiText, status = 0, reachableStatus = 0, disabled } = {},
  ) => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-kosi-project-"));
    const safeSpawnSync = sinon.stub().callsFake((_cmd, args) => {
      writeFileSync(args[args.indexOf("--out") + 1], output);
      const reachable = args[args.indexOf("--dataflow") + 1] === "reachable";
      return { status: reachable ? reachableStatus : status };
    });
    try {
      const { analyzeKosiProject: mockedAnalyze } = await esmock("./kosi.js", {
        "../inventory/plugins.js": {
          resolvePluginBinary: sinon
            .stub()
            .returns(disabled ? undefined : "kosi"),
        },
        "../core/fs.js": { safeSpawnSync },
      });
      return mockedAnalyze(projectDir, options);
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  };

  const withDir = async (callback) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-kosi-slices-"));
    try {
      await callback(dir, {
        semanticsSlicesFile: join(dir, "semantics.slices.json"),
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  await it("keeps the report of the all pass at the named path", async () => {
    await withDir(async (dir, options) => {
      const reports = await run(options, { reachableStatus: 1 });
      assert.ok(reports.report);
      assert.strictEqual(
        readFileSync(options.semanticsSlicesFile, "utf-8"),
        kosiText,
      );
      // No temporary file is left beside it
      assert.deepStrictEqual(readdirSync(dir), ["semantics.slices.json"]);
    });
  });

  // No chdir here: the working directory is shared with the other tests, which
  // may write slices of their own, so the report is looked for by its content.
  await it("leaves no file behind for the default name", async () => {
    await run({ semanticsSlicesFile: "semantics.slices.json" });
    await run({});
    for (const name of [
      "semantics.slices.json",
      "kotlin-semantics.slices.json",
    ]) {
      assert.ok(
        !existsSync(name) || readFileSync(name, "utf-8") !== kosiText,
        name,
      );
    }
  });

  await it("writes beside a report another analyzer keeps at the named path", async () => {
    await withDir(async (dir, options) => {
      writeFileSync(options.semanticsSlicesFile, golemText);
      await run(options);
      assert.strictEqual(
        readFileSync(options.semanticsSlicesFile, "utf-8"),
        golemText,
      );
      const sibling = join(dir, "kotlin-semantics.slices.json");
      assert.strictEqual(readFileSync(sibling, "utf-8"), kosiText);
      // A later failed run removes its own report and nothing else
      await run(options, { status: 1 });
      assert.deepStrictEqual(readdirSync(dir), ["semantics.slices.json"]);
    });
  });

  await it("writes nothing when both paths hold other files", async () => {
    await withDir(async (dir, options) => {
      const sibling = join(dir, "kotlin-semantics.slices.json");
      writeFileSync(options.semanticsSlicesFile, golemText);
      writeFileSync(sibling, "not a report");
      await run(options);
      assert.strictEqual(
        readFileSync(options.semanticsSlicesFile, "utf-8"),
        golemText,
      );
      assert.strictEqual(readFileSync(sibling, "utf-8"), "not a report");
    });
  });

  await it("removes an earlier report when the run produces none", async () => {
    for (const failure of [
      { status: 1 },
      { output: '{"tool":{"name":"kosi"},"usages":[' },
      { disabled: true },
    ]) {
      await withDir(async (dir, options) => {
        writeFileSync(options.semanticsSlicesFile, kosiText);
        assert.strictEqual(await run(options, failure), undefined);
        assert.deepStrictEqual(readdirSync(dir), [], JSON.stringify(failure));
      });
    }
  });

  await it("replaces a symbolic link at the named path", async () => {
    await withDir(async (dir, options) => {
      const target = join(dir, "target");
      writeFileSync(target, kosiText.replace("usages", "victim"));
      try {
        symlinkSync(target, options.semanticsSlicesFile);
      } catch (_err) {
        // A Windows runner without symlink rights
        return;
      }
      await run(options);
      assert.ok(!lstatSync(options.semanticsSlicesFile).isSymbolicLink());
      assert.ok(existsSync(target));
      assert.ok(readFileSync(target, "utf-8").includes("victim"));
    });
  });
});

describe("kosi memory-safety findings", () => {
  // A report the way kosi's memorySafetyFindings section spells it. The
  // first finding names an offline jar the way kosi does, and the second is
  // the project's own code with no purl.
  const kosiReport = {
    schemaVersion: "kosi/1",
    tool: { version: "1.0.0" },
    runtime: { kotlinVersion: "2.1.0", workingDirectory: "/project" },
    memorySafetyFindings: [
      {
        ruleId: "KOSI-MS-JNI-001",
        cwe: 130,
        kind: "native-call-length-mismatch",
        severity: "medium",
        confidence: "high",
        message:
          "writeToNative passes a buffer to the native method writeBytes with a length that is not its size",
        file: "src/main/kotlin/NativeIO.kt",
        line: 40,
        column: 9,
        function: "NativeIO.writeToNative",
        purl: "pkg:generic/libnative@1.2.0",
        flow: [
          {
            file: "src/main/kotlin/NativeIO.kt",
            line: 38,
            column: 5,
            role: "untrusted-call",
            note: "ByteBuffer.allocateDirect",
          },
          {
            file: "src/main/kotlin/NativeIO.kt",
            line: 40,
            column: 9,
            role: "escape",
            note: "writeBytes",
          },
        ],
        fingerprint: "8b0e4f27c1a29d63",
      },
      {
        ruleId: "KOSI-MS-KN-002",
        cwe: 416,
        kind: "stable-ref-after-dispose",
        severity: "medium",
        confidence: "medium",
        message:
          "onDispose uses or leaks the StableRef create() returned after dispose or never disposes it",
        file: "src/main/kotlin/Pool.kt",
        line: 77,
        column: 13,
        function: "Pool.onDispose",
        flow: [
          {
            file: "src/main/kotlin/Pool.kt",
            line: 77,
            column: 13,
            role: "use-after-free",
            note: "StableRef.dispose",
          },
        ],
        fingerprint: "52d97b30a4e8f10c",
      },
    ],
  };

  it("joins the findings through the offline-jar name index and the project anchor", () => {
    const evidence = collectKosiEvidence(
      kosiReport,
      [
        // The workspace component of this project.
        {
          name: "kotlin-sample-app",
          purl: "pkg:maven/com.example/kotlin-sample-app@1.0.0?type=jar",
        },
        // The jar kosi names pkg:generic/libnative@1.2.0 resolves by name.
        { name: "libnative", purl: "pkg:maven/com.example/libnative@1.2.0" },
      ],
      { projectPurl: "pkg:maven/com.example/kotlin-sample-app@1.0.0?type=jar" },
    );
    const libProperties = Object.fromEntries(
      evidence.componentPropertiesMap["pkg:maven/com.example/libnative@1.2.0"]
        .filter((property) => property.name.startsWith("cdx:kosi:memorySafety"))
        .map((property) => [property.name, property.value]),
    );
    assert.strictEqual(
      libProperties["cdx:kosi:memorySafety:ruleIds"],
      "KOSI-MS-JNI-001",
    );
    assert.strictEqual(libProperties["cdx:kosi:memorySafety:cwes"], "130");
    assert.strictEqual(
      libProperties["cdx:kosi:memorySafety:maxConfidence"],
      "high",
    );
    const appProperties = Object.fromEntries(
      evidence.componentPropertiesMap[
        "pkg:maven/com.example/kotlin-sample-app@1.0.0?type=jar"
      ]
        .filter((property) => property.name.startsWith("cdx:kosi:memorySafety"))
        .map((property) => [property.name, property.value]),
    );
    assert.strictEqual(
      appProperties["cdx:kosi:memorySafety:ruleIds"],
      "KOSI-MS-KN-002",
    );
    assert.strictEqual(
      appProperties["cdx:kosi:memorySafety:findingCount"],
      "1",
    );
    const appLocations = [
      ...evidence.purlLocationMap[
        "pkg:maven/com.example/kotlin-sample-app@1.0.0?type=jar"
      ],
    ];
    assert.ok(appLocations.includes("src/main/kotlin/Pool.kt#77"));
    const metadataByName = Object.fromEntries(
      evidence.metadataProperties.map((property) => [
        property.name,
        property.value,
      ]),
    );
    assert.strictEqual(
      metadataByName["cdx:kosi:memorySafety:findingCount"],
      "2",
    );
    assert.strictEqual(
      metadataByName["cdx:kosi:memorySafety:findings:KOSI-MS-JNI-001"],
      "1",
    );
  });

  it("keeps the finding messages, flow notes, and fingerprints out of the BOM", () => {
    const evidence = collectKosiEvidence(
      kosiReport,
      [
        {
          name: "kotlin-sample-app",
          purl: "pkg:maven/com.example/kotlin-sample-app@1.0.0?type=jar",
        },
        { name: "libnative", purl: "pkg:maven/com.example/libnative@1.2.0" },
      ],
      { projectPurl: "pkg:maven/com.example/kotlin-sample-app@1.0.0?type=jar" },
    );
    const values = [
      ...evidence.metadataProperties.map((property) => `${property.value}`),
      ...Object.values(evidence.componentPropertiesMap)
        .flat()
        .map((property) => `${property.value}`),
      ...Object.values(evidence.purlLocationMap)
        .flat()
        .map((location) => `${location}`),
    ];
    const forbidden = [
      "passes a buffer to the native method",
      "uses or leaks the StableRef",
      "ByteBuffer.allocateDirect",
      "StableRef.dispose",
      "writeBytes",
      "8b0e4f27c1a29d63",
      "52d97b30a4e8f10c",
    ];
    for (const value of values) {
      for (const text of forbidden) {
        assert.ok(
          !value.includes(text),
          `BOM evidence must not carry "${text}", found in "${value}"`,
        );
      }
    }
  });
});

describe("kosi key generation and locations", () => {
  const generator = (keySizeBits, curve = null, algorithm = "RSA") => ({
    algorithm,
    operation: "KeyPairGenerator",
    keySizeBits,
    curve,
    form: "literal",
    resolution: "literal",
  });
  const call = (asset, line, stated = {}) => ({
    asset,
    kind: "KeyPairGenerator",
    filePath: "src/App.kt",
    position: { filename: "src/App.kt", line },
    ...stated,
  });
  const collect = (crypto) =>
    new Map(
      collectKosiEvidence({ crypto }, []).cryptoComponents.map((component) => [
        component.name,
        component,
      ]),
    );
  const linesOf = (component) =>
    component.evidence?.occurrences.map(({ line }) => line);
  const findingsOf = (component) =>
    component.properties
      .filter(({ name }) => name === "cdx:kosi:crypto:finding")
      .map(({ value }) => value);

  it("puts each call and weak-key finding on the key of its size", () => {
    const byName = collect({
      assets: [
        generator(1024),
        generator(4096),
        generator(384, "secp384r1", "EC"),
        generator(null, null, "ML-KEM"),
      ],
      operations: [
        call("RSA", 3, { keySizeBits: 1024 }),
        call("RSA", 5, { keySizeBits: 4096 }),
        call("RSA", 5, { keySizeBits: 4096 }),
        call("EC", 7, { keySizeBits: 384, curve: "secp384r1" }),
        call("ML-KEM", 9),
      ],
      findings: [{ code: "weak-key", asset: "RSA", severity: "high" }],
    });
    assert.deepStrictEqual(linesOf(byName.get("RSA-1024")), [3]);
    assert.deepStrictEqual(linesOf(byName.get("RSA-4096")), [5]);
    assert.deepStrictEqual(linesOf(byName.get("ECDSA-P384")), [7]);
    assert.deepStrictEqual(linesOf(byName.get("ML-KEM")), [9]);
    assert.strictEqual(byName.get("ML-KEM").cryptoProperties.oid, undefined);
    assert.deepStrictEqual(findingsOf(byName.get("RSA-1024")), ["weak-key"]);
    assert.deepStrictEqual(findingsOf(byName.get("RSA-4096")), []);
  });

  it("places a call without a size only when one key can be meant", () => {
    const sizes = collect({
      assets: [generator(2048), generator(4096)],
      operations: [call("RSA", 3)],
    });
    assert.strictEqual(sizes.get("RSA-2048").evidence, undefined);
    assert.strictEqual(sizes.get("RSA-4096").evidence, undefined);
    const single = collect({
      assets: [generator(2048)],
      operations: [call("RSA", 3)],
    });
    assert.deepStrictEqual(linesOf(single.get("RSA-2048")), [3]);
  });
});

describe("kosi crypto asset mapping (#4955)", () => {
  function cryptoReport(assets, findings = []) {
    return {
      crypto: { assets, findings },
    };
  }

  // A trimmed report kosi 4.0.2 (the crypto schema of the 4.4.0 line is the
  // same) wrote for test/data/kotlin-style sources that name one entry per
  // JCA family, committed so the mapping is checked against real tool
  // output: DESede/CBC/PKCS5Padding, AES/GCM/NoPadding, HmacSHA256,
  // SHA256withRSA, SHA256withECDSA, PBKDF2WithHmacSHA256, ARCFOUR,
  // SHA-512/256, RSA/ECB/PKCS1Padding and
  // RSA/ECB/OAEPWithSHA-256AndMGF1Padding.
  const realJcaReport = JSON.parse(
    readFileSync(
      fileURLToPath(
        new URL("../../test/data/kosi/jca-names.kosi.json", import.meta.url),
      ),
      "utf-8",
    ),
  );

  it("resolves every JCA family of a real kosi report instead of dropping it", () => {
    const evidence = collectKosiEvidence(realJcaReport, [], {}, {});
    const byName = new Map(
      evidence.cryptoComponents.map((component) => [component.name, component]),
    );
    const algorithmProperties = (name) =>
      byName.get(name)?.cryptoProperties.algorithmProperties ?? {};
    const findings = (name) =>
      (byName.get(name)?.properties ?? [])
        .filter((property) => property.name === "cdx:kosi:crypto:finding")
        .map((property) => property.value);

    // A Cipher transformation: OID, primitive, mode and padding all stated,
    // and DESede named as 3DES, not DES.
    assert.strictEqual(
      byName.get("3DES-CBC")?.cryptoProperties.oid,
      "1.2.840.113549.3.7",
      `DESede resolved to ${byName.get("DES")?.name ?? byName.get("3DES-CBC")?.name}`,
    );
    assert.strictEqual(algorithmProperties("3DES-CBC").algorithmFamily, "3DES");
    assert.strictEqual(
      algorithmProperties("3DES-CBC").primitive,
      "block-cipher",
    );
    assert.strictEqual(algorithmProperties("3DES-CBC").mode, "cbc");
    assert.strictEqual(algorithmProperties("3DES-CBC").padding, "pkcs5");
    assert.ok(findings("3DES-CBC").includes("weak-cipher"));
    assert.ok(!byName.has("DES"), "DESede must not resolve to DES");

    assert.strictEqual(
      byName.get("AES")?.cryptoProperties.oid,
      "2.16.840.1.101.3.4.1",
    );
    assert.strictEqual(algorithmProperties("AES").mode, "gcm");
    assert.strictEqual(algorithmProperties("AES").padding, "raw");
    assert.strictEqual(algorithmProperties("AES").primitive, "block-cipher");

    assert.strictEqual(
      byName.get("HMAC-SHA-256")?.cryptoProperties.oid,
      "1.2.840.113549.2.9",
    );
    assert.strictEqual(algorithmProperties("HMAC-SHA-256").primitive, "mac");

    assert.strictEqual(
      byName.get("SHA256-RSA")?.cryptoProperties.oid,
      "1.2.840.113549.1.1.11",
    );
    assert.strictEqual(
      algorithmProperties("SHA256-RSA").primitive,
      "signature",
    );

    assert.strictEqual(
      byName.get("ECDSA-SHA256")?.cryptoProperties.oid,
      "1.2.840.10045.4.3.2",
    );
    assert.strictEqual(
      algorithmProperties("ECDSA-SHA256").primitive,
      "signature",
    );

    assert.strictEqual(
      byName.get("PBKDF2-SHA-256")?.cryptoProperties.oid,
      "1.2.840.113549.1.5.12",
    );
    assert.strictEqual(algorithmProperties("PBKDF2-SHA-256").primitive, "kdf");
    assert.ok(findings("PBKDF2-SHA-256").includes("low-iteration-pbkdf2"));

    assert.strictEqual(
      byName.get("RC4")?.cryptoProperties.oid,
      "1.2.840.113549.3.4",
    );
    assert.strictEqual(algorithmProperties("RC4").primitive, "stream-cipher");

    // The digest resolves (the SHA-512/t split is #4955's digest bug,
    // tested in jcaAlgorithms' own suite), and both RSA transformations of
    // the real report keep their key OID with their own padding: the
    // report writes padding: null for the PKCS1 transformation, so the
    // padding comes from the transformation name, while the OAEP asset
    // carries its padding.
    assert.strictEqual(
      byName.get("SHA-512/256")?.cryptoProperties.oid,
      "2.16.840.1.101.3.4.2.6",
      "SHA-512/256 resolves to its own digest, not SHA-512",
    );
    const rsaPaddings = evidence.cryptoComponents
      .filter(
        (component) =>
          component.cryptoProperties.oid === "1.2.840.113549.1.1.1",
      )
      .map(
        (component) => component.cryptoProperties.algorithmProperties.padding,
      )
      .sort();
    assert.deepStrictEqual(rsaPaddings, ["oaep", "pkcs1v15"]);

    // Every asset of the fixture survived: the ten names the report holds,
    // none dropped for lack of a resolvable identity.
    assert.strictEqual(
      evidence.cryptoComponents.length,
      realJcaReport.crypto.assets.length,
    );
  });

  it("resolves X25519 through the JCA table", () => {
    const context = jcaAlgorithmContext("X25519");
    const identity = canonicalAlgorithm({ name: "X25519", ...context });
    assert.strictEqual(identity?.oid, "1.3.101.110");
    assert.strictEqual(identity?.algorithmFamily, "ECDH");
    assert.strictEqual(identity?.ellipticCurve, "other/Curve25519");
  });

  it("keeps AES/ECB and AES/GCM apart and maps the TLS name to a protocol", () => {
    // A trimmed report kosi 4.0.2 wrote for a Kotlin file that configures
    // both an AES/ECB and an AES/GCM cipher and an SSLContext with
    // TLSv1.1, committed so the split and the protocol mapping are checked
    // against real tool output (issue 4955).
    const report = JSON.parse(
      readFileSync(
        fileURLToPath(
          new URL(
            "../../test/data/kosi/tls-and-modes.kosi.json",
            import.meta.url,
          ),
        ),
        "utf-8",
      ),
    );
    const evidence = collectKosiEvidence(report, [], {}, {});
    const algorithms = evidence.cryptoComponents.filter(
      (component) =>
        component.cryptoProperties?.assetType === "algorithm" &&
        component.cryptoProperties.oid === "2.16.840.1.101.3.4.1",
    );
    assert.strictEqual(algorithms.length, 2, "the two AES sites stay apart");
    const byMode = new Map(
      algorithms.map((component) => [
        component.cryptoProperties.algorithmProperties.mode,
        component,
      ]),
    );
    const ecb = byMode.get("ecb");
    const gcm = byMode.get("gcm");
    assert.ok(ecb, "the ECB site exists");
    assert.ok(gcm, "the GCM site exists");
    assert.notStrictEqual(ecb["bom-ref"], gcm["bom-ref"]);
    assert.match(ecb["bom-ref"], /-ecb-pkcs5$/, "the ECB ref names the mode");
    assert.match(gcm["bom-ref"], /-gcm-raw$/, "the GCM ref names the mode");
    // The ECB finding stays on the ECB site, not on both.
    assert.ok(
      ecb.properties.some(
        (property) =>
          property.name === "cdx:kosi:crypto:finding" &&
          property.value === "ecb-mode",
      ),
    );
    assert.ok(
      !gcm.properties.some(
        (property) =>
          property.name === "cdx:kosi:crypto:finding" &&
          property.value === "ecb-mode",
      ),
      "the ECB finding does not cover the GCM site",
    );
    // The TLS name maps to a protocol component, and the
    // insecure-tls-version finding lands on it.
    const protocol = evidence.cryptoComponents.find(
      (component) => component.cryptoProperties?.assetType === "protocol",
    );
    assert.ok(protocol, "the TLS asset becomes a protocol component");
    assert.strictEqual(protocol.name, "TLSv1.1");
    assert.strictEqual(protocol["bom-ref"], "crypto/protocol/TLSv1.1@1.1");
    assert.strictEqual(
      protocol.cryptoProperties.protocolProperties.version,
      "1.1",
    );
    assert.ok(
      protocol.properties.some(
        (property) =>
          property.name === "cdx:kosi:crypto:finding" &&
          property.value === "insecure-tls-version",
      ),
      "the insecure-tls-version finding lands on the protocol",
    );
    assert.ok(
      !evidence.metadataProperties.some((property) =>
        property.name.startsWith("cdx:kosi:crypto:finding"),
      ),
      "no finding of the real report is orphaned",
    );
  });

  it("keeps a finding whose asset has no component on the metadata properties", () => {
    // kosi states findings whose asset is null, and findings whose asset
    // resolved to nothing; both used to vanish (issue 4955). The shape is
    // the real report's, with a null asset and an unknown name.
    const evidence = collectKosiEvidence(
      {
        crypto: {
          assets: [
            {
              algorithm: "AES/ECB/PKCS5Padding",
              primitive: "block-cipher",
              mode: "ECB",
              padding: "PKCS5Padding",
              form: "literal",
            },
          ],
          findings: [
            {
              asset: null,
              code: "jwt-alg-none",
              severity: "high",
            },
            {
              asset: "SomeUnknownCipher",
              code: "weak-cipher",
              severity: "high",
            },
            {
              asset: "AES/ECB/PKCS5Padding",
              code: "ecb-mode",
              severity: "high",
            },
          ],
        },
      },
      [],
      {},
      {},
    );
    const orphanCodes = evidence.metadataProperties
      .filter((property) => property.name === "cdx:kosi:crypto:finding")
      .map((property) => property.value);
    assert.deepStrictEqual(orphanCodes, ["jwt-alg-none", "weak-cipher"]);
    const orphanAssets = evidence.metadataProperties
      .filter((property) => property.name === "cdx:kosi:crypto:findingAsset")
      .map((property) => property.value);
    assert.deepStrictEqual(orphanAssets, ["unknown", "SomeUnknownCipher"]);
    // The finding that names a component still lands there.
    const aes = evidence.cryptoComponents[0];
    assert.ok(
      aes.properties.some(
        (property) =>
          property.name === "cdx:kosi:crypto:finding" &&
          property.value === "ecb-mode",
      ),
    );
  });

  function collect(crypto) {
    return collectKosiEvidence(
      cryptoReport(crypto.assets, crypto.findings),
      [],
      {},
      {},
    );
  }

  it("reads primitive, mode and padding, and resolves the transformation OID", () => {
    const evidence = collect({
      assets: [
        {
          algorithm: "AES/ECB/PKCS5Padding",
          primitive: "block-cipher",
          mode: "ECB",
          padding: "PKCS5Padding",
          form: "literal",
          resolution: "constant",
        },
      ],
    });
    const component = evidence.cryptoComponents[0];
    assert.strictEqual(component.name, "AES");
    assert.strictEqual(component.cryptoProperties.oid, "2.16.840.1.101.3.4.1");
    const algorithmProperties = component.cryptoProperties.algorithmProperties;
    assert.strictEqual(algorithmProperties.primitive, "block-cipher");
    assert.strictEqual(algorithmProperties.mode, "ecb");
    assert.strictEqual(algorithmProperties.padding, "pkcs5");
    assert.strictEqual(algorithmProperties.algorithmFamily, "AES");
  });

  it("reads the mode and padding from the transformation when kosi writes null (#4955)", () => {
    // Real kosi 4.5.0 output writes null for the mode and the padding of a
    // transformation whose name states them ("AES/XTS/NoPadding" reports
    // mode: null and padding: null), so the name backs a field up when the
    // asset carries no value. The assets keep the real report's shape, and
    // the values are the ones KOSI_MODES and kosiPaddingOf give an asset
    // that carries them ("XTS" maps to other, "NoPadding" to raw, and the
    // PKCS1 transformation's padding resolves to pkcs1v15).
    const evidence = collect({
      assets: [
        {
          algorithm: "RSA/ECB/PKCS1Padding",
          primitive: "encryption",
          mode: null,
          padding: null,
          form: "literal",
          resolution: "constant",
        },
        {
          algorithm: "AES/XTS/NoPadding",
          primitive: "block-cipher",
          mode: null,
          padding: null,
          form: "literal",
          resolution: "constant",
        },
        // A bare algorithm names neither a mode nor a padding: the nulls
        // stay null, and the entry keeps the plain AES identity.
        {
          algorithm: "AES",
          primitive: "block-cipher",
          mode: null,
          padding: null,
          form: "literal",
        },
      ],
    });
    assert.strictEqual(
      evidence.cryptoComponents.length,
      3,
      "the RSA, XTS and bare AES entries stay three components",
    );
    const algorithmProperties = (ref) =>
      evidence.cryptoComponents.find((component) =>
        ref.test(component["bom-ref"]),
      )?.cryptoProperties.algorithmProperties;
    const rsa = algorithmProperties(/crypto\/algorithm\/RSA@.*-pkcs1v15$/);
    assert.strictEqual(rsa?.padding, "pkcs1v15");
    // The ECB of the transformation stays grammar noise on RSA, the same
    // as for an asset that carries the mode.
    assert.strictEqual(rsa?.mode, undefined);
    // The XTS site carries its own mode and padding instead of folding
    // into the bare AES entry (its bom-ref keeps the transformation's own
    // mode in the next change).
    const xts = evidence.cryptoComponents.find(
      (component) =>
        component.name === "AES" &&
        component.cryptoProperties.algorithmProperties.padding === "raw",
    );
    assert.strictEqual(xts?.cryptoProperties.algorithmProperties.mode, "other");
    assert.strictEqual(
      xts?.cryptoProperties.algorithmProperties.padding,
      "raw",
    );
    assert.notStrictEqual(
      xts?.["bom-ref"],
      "crypto/algorithm/AES@2.16.840.1.101.3.4.1",
      "the XTS site keeps its own identity",
    );
    const bare = evidence.cryptoComponents.find(
      (component) =>
        component["bom-ref"] === "crypto/algorithm/AES@2.16.840.1.101.3.4.1",
    );
    assert.strictEqual(
      bare?.cryptoProperties.algorithmProperties.mode,
      undefined,
    );
    assert.strictEqual(
      bare?.cryptoProperties.algorithmProperties.padding,
      undefined,
    );
  });

  it("carries the curve and the key size of an EC key entry", () => {
    const evidence = collect({
      assets: [
        {
          algorithm: "EC",
          primitive: "public-key",
          curve: "secp256r1",
          keySizeBits: 256,
          form: "literal",
        },
      ],
    });
    const component = evidence.cryptoComponents[0];
    assert.strictEqual(component.name, "ECDSA-P256");
    assert.strictEqual(component.cryptoProperties.oid, "1.2.840.10045.2.1");
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.ellipticCurve,
      "nist/P-256",
    );
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.classicalSecurityLevel,
      128,
    );
    // "public-key" names no primitive the schema allows, so it records
    // nothing rather than a value the validator rejects.
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.primitive,
      undefined,
    );
  });

  it("gives an ML-DSA-65 entry its OID, primitive, set and category", () => {
    const evidence = collect({
      assets: [{ algorithm: "ML-DSA-65", primitive: null, form: "literal" }],
    });
    const component = evidence.cryptoComponents[0];
    assert.strictEqual(
      component.cryptoProperties.oid,
      "2.16.840.1.101.3.4.3.18",
    );
    const algorithmProperties = component.cryptoProperties.algorithmProperties;
    assert.strictEqual(algorithmProperties.primitive, "signature");
    assert.strictEqual(algorithmProperties.parameterSetIdentifier, "65");
    assert.strictEqual(algorithmProperties.nistQuantumSecurityLevel, 3);
    assert.strictEqual(algorithmProperties.algorithmFamily, "ML-DSA");
  });

  it("keeps a kosi finding on the entry it names and drops an unresolvable asset", () => {
    const evidence = collect({
      assets: [
        {
          algorithm: "AES/ECB/PKCS5Padding",
          primitive: "block-cipher",
          mode: "ECB",
          padding: "PKCS5Padding",
        },
        { algorithm: "NotAnAlgorithmAnyoneKnows", form: "literal" },
      ],
      findings: [
        { code: "ecb-mode", asset: "AES/ECB/PKCS5Padding", severity: "high" },
        {
          code: "weak-alg",
          asset: "NotAnAlgorithmAnyoneKnows",
          severity: "high",
        },
      ],
    });
    assert.strictEqual(evidence.cryptoComponents.length, 1);
    const properties = evidence.cryptoComponents[0].properties;
    assert.ok(
      properties.some(
        (property) =>
          property.name === "cdx:kosi:crypto:finding" &&
          property.value === "ecb-mode",
      ),
      "the finding travels on its entry",
    );
    assert.ok(
      properties.some(
        (property) =>
          property.name === "cdx:kosi:crypto:findingSeverity" &&
          property.value === "high",
      ),
    );
  });

  it("maps the modes the enum does not list to other, and validates (#4955)", async () => {
    const evidence = collect({
      assets: [
        {
          algorithm: "AES/XTS",
          primitive: "block-cipher",
          mode: "XTS",
          form: "literal",
          resolution: "constant",
        },
        {
          algorithm: "AES/PCBC/PKCS5Padding",
          primitive: "block-cipher",
          mode: "PCBC",
          padding: "PKCS5Padding",
          form: "literal",
          resolution: "constant",
        },
      ],
    });
    const modes = evidence.cryptoComponents.map(
      (component) => component.cryptoProperties.algorithmProperties.mode,
    );
    assert.deepStrictEqual(modes, ["other", "other"]);
    // A mode the 1.6 and 1.7 enums do not list must not reach the BOM raw:
    // both spec versions validate the component the mapping writes.
    for (const specVersion of ["1.6", "1.7"]) {
      const valid = applySpecVersionCompatibility(
        structuredClone({
          bomFormat: "CycloneDX",
          specVersion: "1.7",
          serialNumber: "urn:uuid:8f7ba14c-9d21-4a6e-b4d2-0c5e91a2f3b4",
          version: 1,
          components: structuredClone(evidence.cryptoComponents),
        }),
        { specVersion },
      );
      assert.strictEqual(
        await validateBom(valid),
        true,
        `the mapped mode validates at ${specVersion}`,
      );
    }
  });

  it("keeps XTS and PCBC apart in the bom-refs (#4955)", async () => {
    // KOSI_MODES maps both modes to the enum value other, and a bom-ref
    // built from the mapped value folded the two sites into one component:
    // the ref keeps the transformation's own mode, while
    // algorithmProperties.mode still carries the value the 1.6 and 1.7
    // schemas accept for a mode their enum lacks.
    const evidence = collect({
      assets: [
        {
          algorithm: "AES/XTS",
          primitive: "block-cipher",
          mode: "XTS",
          form: "literal",
          resolution: "constant",
        },
        {
          algorithm: "AES/PCBC",
          primitive: "block-cipher",
          mode: "PCBC",
          form: "literal",
          resolution: "constant",
        },
      ],
    });
    assert.strictEqual(
      evidence.cryptoComponents.length,
      2,
      "the XTS and PCBC sites stay two components",
    );
    const ref = (pattern) =>
      evidence.cryptoComponents.find((component) =>
        pattern.test(component["bom-ref"]),
      );
    const xts = ref(/crypto\/algorithm\/AES@.*-xts$/);
    const pcbc = ref(/crypto\/algorithm\/AES@.*-pcbc$/);
    assert.ok(xts, "the XTS ref names the mode");
    assert.ok(pcbc, "the PCBC ref names the mode");
    assert.strictEqual(
      xts.cryptoProperties.algorithmProperties.mode,
      "other",
      "the XTS mode still travels as the schema's other",
    );
    assert.strictEqual(
      pcbc.cryptoProperties.algorithmProperties.mode,
      "other",
      "the PCBC mode still travels as the schema's other",
    );
    // A mode the 1.6 and 1.7 enums do not list must not reach the BOM
    // raw: both spec versions validate the components the mapping writes.
    for (const specVersion of ["1.6", "1.7"]) {
      const valid = applySpecVersionCompatibility(
        structuredClone({
          bomFormat: "CycloneDX",
          specVersion: "1.7",
          serialNumber: "urn:uuid:8f7ba14c-9d21-4a6e-b4d2-0c5e91a2f3b4",
          version: 1,
          components: structuredClone(evidence.cryptoComponents),
        }),
        { specVersion },
      );
      assert.strictEqual(
        await validateBom(valid),
        true,
        `the two XTS and PCBC components validate at ${specVersion}`,
      );
    }
  });

  it("keeps the padding and drops the grammar's mode on an RSA transformation (#4955)", () => {
    const evidence = collect({
      assets: [
        {
          algorithm: "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
          primitive: "encryption",
          mode: "ECB",
          padding: "OAEPWithSHA-256AndMGF1Padding",
          form: "literal",
          resolution: "constant",
        },
        {
          algorithm: "RSA/ECB/OAEPWithSHA-384AndMGF1Padding",
          primitive: "encryption",
          mode: "ECB",
          padding: "OAEPWithSHA-384AndMGF1Padding",
          form: "literal",
          resolution: "constant",
        },
        {
          algorithm: "RSA/ECB/PKCS1Padding",
          primitive: "encryption",
          mode: "ECB",
          padding: "PKCS1Padding",
          form: "literal",
          resolution: "constant",
        },
        {
          algorithm: "RSA/ECB/OAEPPadding",
          primitive: "encryption",
          mode: "ECB",
          padding: "OAEPPadding",
          form: "literal",
          resolution: "constant",
        },
      ],
    });
    // The ECB of a JCA transformation on RSA is grammar, not a fact; every
    // OAEPWith<digest> spelling is OAEP, and the plain PKCS1Padding and
    // OAEPPadding forms resolve like their long ones. The three OAEP
    // spellings are one identity, so they merge into one component.
    assert.strictEqual(evidence.cryptoComponents.length, 2);
    const properties = evidence.cryptoComponents
      .map((component) => [
        component.cryptoProperties.algorithmProperties.mode,
        component.cryptoProperties.algorithmProperties.padding,
      ])
      .sort((left, right) => String(left[1]).localeCompare(String(right[1])));
    assert.deepStrictEqual(properties, [
      [undefined, "oaep"],
      [undefined, "pkcs1v15"],
    ]);
  });

  it("pairs each finding's severity with its code (#4955)", () => {
    const evidence = collect({
      assets: [
        {
          algorithm: "AES/GCM",
          primitive: "block-cipher",
          mode: "GCM",
          form: "literal",
          resolution: "constant",
        },
      ],
      findings: [
        { asset: "AES/GCM", code: "weak-mode", severity: "low" },
        { asset: "AES/GCM", code: "weak-mode", severity: "high", cwe: "327" },
      ],
    });
    const properties = evidence.cryptoComponents[0].properties;
    const details = properties
      .filter((property) => property.name === "cdx:kosi:crypto:findingDetail")
      .map((property) => property.value);
    // Two findings of one code with different severities stay two paired
    // values instead of collapsing into one severity list.
    assert.deepEqual(details.sort(), ["weak-mode|high|327", "weak-mode|low|"]);
    const severities = properties
      .filter((property) => property.name === "cdx:kosi:crypto:findingSeverity")
      .map((property) => property.value);
    assert.deepStrictEqual(severities.sort(), ["high", "low"]);
  });

  it("reads a provider spelling whose conjunction is capitalised (#4955)", () => {
    const evidence = collect({
      assets: [
        { algorithm: "SHA256WithRSA", form: "literal", resolution: "constant" },
        { algorithm: "SHA1WITHDSA", form: "literal", resolution: "constant" },
      ],
    });
    assert.deepStrictEqual(
      evidence.cryptoComponents.map((component) => component.name).sort(),
      ["DSA-SHA1", "SHA256-RSA"],
    );
  });

  it("merges two sites of one algorithm into one component", () => {
    const evidence = collect({
      assets: [
        { algorithm: "ML-DSA-65", form: "literal", resolution: "constant" },
        { algorithm: "ML-DSA-65", form: "call" },
      ],
    });
    assert.strictEqual(evidence.cryptoComponents.length, 1);
    assert.ok(
      evidence.cryptoComponents[0].properties.some(
        (property) => property.value === "call",
      ),
      "both forms travel on the merged component",
    );
  });
});

describe("kosi algorithm argument kinds", () => {
  const position = (line) => ({
    filename: "src/main/kotlin/App.kt",
    line,
    column: 3,
  });
  const asset = (line, fields) => ({
    algorithm: "HmacSHA256",
    operation: "Mac",
    position: position(line),
    ...fields,
  });
  const operation = (line, fields) => ({
    asset: "HmacSHA256",
    kind: "Mac",
    filePath: "src/main/kotlin/App.kt",
    position: position(line),
    ...fields,
  });
  const contexts = (assets, operations) =>
    collectKosiEvidence(
      { crypto: { assets, operations } },
      [],
    ).cryptoComponents[0].evidence.occurrences.map(
      (occurrence) => occurrence.additionalContext,
    );

  it("reads the kind of an operation, or of the asset at its place", () => {
    assert.deepStrictEqual(
      contexts(
        [asset(4), asset(8, { algorithmArgumentKind: "parameter" })],
        [operation(4, { algorithmArgumentKind: "literal" }), operation(8)],
      ),
      ["nameSource=literal", "nameSource=parameter"],
    );
  });

  it("states no kind for one line whose operations disagree", () => {
    assert.deepStrictEqual(
      contexts(
        [asset(4)],
        [
          operation(4, { algorithmArgumentKind: "literal" }),
          operation(4, { algorithmArgumentKind: "constant" }),
        ],
      ),
      [undefined],
    );
  });

  it("adds nothing for a report without the fields", () => {
    assert.deepStrictEqual(contexts([asset(4)], [operation(4)]), [undefined]);
  });
});

// Trimmed from a kosi 4.7.1 report of a Spring controller whose handler
// reaches MessageDigest through two calls, beside a main that reaches a
// Cipher and a function nothing calls.
function kosiReachReport() {
  const file = "src/App.kt";
  const node = (id, canonicalName, line) => ({
    id,
    canonicalName,
    filePath: file,
    position: { filename: file, line, column: 9 },
  });
  const edge = (sourceId, targetId, line, callType = "static") => ({
    sourceId,
    targetId,
    line,
    callType,
  });
  const operation = (asset, fn, line) => ({
    asset,
    kind: asset === "AES/GCM/NoPadding" ? "Cipher" : "MessageDigest",
    function: fn,
    filePath: file,
    position: { filename: file, line },
  });
  return {
    crypto: {
      assets: [
        { algorithm: "SHA-256", operation: "MessageDigest" },
        { algorithm: "MD5", operation: "MessageDigest" },
        { algorithm: "AES/GCM/NoPadding", operation: "Cipher" },
      ],
      operations: [
        operation("SHA-256", "demo.Hasher.digest", 11),
        operation("MD5", "demo.unused", 40),
        operation("AES/GCM/NoPadding", "demo.wrap", 25),
      ],
    },
    callGraph: {
      algorithmUsed: "vta",
      nodes: [
        node("n1", "demo.Hasher.digest", 11),
        node("n2", "demo.LoginController.login", 19),
        node("n3", "demo.LoginController.sign", 21),
        node("n4", "demo.main", 29),
        node("n5", "demo.wrap", 24),
        node("n6", "demo.unused", 39),
      ],
      edges: [
        edge("n2", "n3", 19),
        edge("n3", "n1", 21),
        edge("n4", "n5", 30),
        edge("n4", "n6", 31, "lambda-value"),
        edge("n4", "n6", 32, "interface-cha"),
      ],
      reachability: [{ nodeId: "n4", distance: 0, roots: ["main"] }],
    },
    apiEndpoints: [
      {
        handlerCanonicalName: "demo.LoginController.login",
        httpMethod: ["POST"],
        pathTemplate: "/login",
        position: { filename: file, line: 19 },
      },
    ],
  };
}

it("collectKosiEvidence() states the call stack and route of a crypto use", () => {
  const { cryptoComponents } = collectKosiEvidence(kosiReachReport(), []);
  const byName = (name) => cryptoComponents.find((c) => c.name === name);
  const stack = (name) =>
    byName(name).evidence.callstack?.frames.map(
      (f) => `${f.module}.${f.function}:${f.line}`,
    );
  const property = (name, key) =>
    byName(name).properties.find((p) => p.name === key)?.value;
  assert.deepStrictEqual(stack("SHA-256"), [
    "demo.LoginController.login:19",
    "demo.LoginController.sign:21",
    "demo.Hasher.digest:11",
  ]);
  assert.strictEqual(
    property("SHA-256", "cdx:crypto:exposedBy"),
    "POST /login",
  );
  assert.strictEqual(
    property("SHA-256", "cdx:kosi:crypto:callstackEngine"),
    "kosi-callgraph-vta",
  );
  assert.deepStrictEqual(stack("AES"), ["demo.main:30", "demo.wrap:25"]);
  assert.strictEqual(property("AES", "cdx:crypto:exposedBy"), undefined);
  // An installed lambda and an interface candidate are no calls.
  assert.strictEqual(stack("MD5"), undefined);
  assert.strictEqual(
    byName("SHA-256").evidence.occurrences[0].symbol,
    "demo.Hasher.digest",
  );
});

it("collectKosiEvidence() follows the initialization of an object", () => {
  const report = kosiReachReport();
  report.callGraph.edges.push({
    sourceId: "n4",
    targetId: "n6",
    line: 33,
    callType: "initializer",
  });
  const md5 = collectKosiEvidence(report, []).cryptoComponents.find(
    (component) => component.name === "MD5",
  );
  assert.deepStrictEqual(
    md5.evidence.callstack.frames.map((f) => `${f.function}:${f.line}`),
    ["main:33", "unused:40"],
  );
});

describe("kosi library calls", () => {
  const jackson = "pkg:maven/com.fasterxml.jackson.core/jackson-databind";
  const jacksonKotlin =
    "pkg:maven/com.fasterxml.jackson.module/jackson-module-kotlin";
  const yaml = "pkg:maven/org.yaml/snakeyaml";
  const bom = (...purls) =>
    purls.map((purl) => ({
      name: purl.split("/")[2].split("@")[0],
      purl: `${purl}?type=jar`,
    }));
  const functions = [
    {
      id: "main",
      canonicalName: "demo.main",
      filePath: "src/Main.kt",
      local: true,
    },
    {
      id: "dead",
      canonicalName: "demo.neverCalled",
      filePath: "src/Dead.kt",
      local: true,
    },
  ];
  const library = (id, fields) => ({
    id,
    canonicalName: `lib.${id}`,
    filePath: "",
    external: true,
    ...fields,
  });
  const call = (sourceId, targetId, line, callType = "static") => ({
    sourceId,
    targetId,
    line,
    callType,
  });
  const report = (libraries, edges, reached = ["main"]) => ({
    callGraph: {
      nodes: [...functions, ...libraries],
      edges,
      reachability: reached.map((nodeId) => ({ nodeId, reached: true })),
    },
  });
  const places = (evidence) =>
    Object.fromEntries(
      Object.entries(evidence.purlLocationMap).map(([purl, locations]) => [
        purl,
        Array.from(locations).sort(),
      ]),
    );

  it("records a call into a library that no import names", () => {
    const evidence = collectKosiEvidence(
      report(
        [library("read", { purl: `${jackson}@2.9.8` })],
        [call("main", "read", 13), call("main", "read", 13)],
      ),
      bom(`${jackson}@2.9.8`),
    );
    const purl = `${jackson}@2.9.8?type=jar`;
    assert.deepStrictEqual(places(evidence), { [purl]: ["src/Main.kt#13"] });
    // The frame names the caller, and two calls on one line are one place.
    assert.strictEqual(evidence.dataFlowFrames[purl].length, 1);
    const [frame] = evidence.dataFlowFrames[purl][0];
    assert.strictEqual(frame.module, "demo");
    assert.strictEqual(frame.function, "main");
    assert.strictEqual(frame.fullFilename, "src/Main.kt");
    assert.strictEqual(frame.line, 13);
  });

  it("counts an import and a call on one line as one place", () => {
    const evidence = collectKosiEvidence(
      {
        ...report(
          [library("read", { purl: `${jackson}@2.9.8` })],
          [call("main", "read", 1)],
        ),
        imports: [
          {
            name: "lib.read",
            purl: `${jackson}@2.9.8`,
            position: { filename: "src/Main.kt", line: 1 },
          },
        ],
      },
      bom(`${jackson}@2.9.8`),
    );
    const purl = `${jackson}@2.9.8?type=jar`;
    assert.deepStrictEqual(places(evidence), { [purl]: ["src/Main.kt#1"] });
    assert.strictEqual(evidence.dataFlowFrames[purl].length, 1);
  });

  it("credits both libraries of an extension function", () => {
    const evidence = collectKosiEvidence(
      report(
        [
          library("readValue", {
            purl: `${jacksonKotlin}@2.9.8`,
            receiverPurl: `${jackson}@2.9.8`,
          }),
        ],
        [call("main", "readValue", 7, "receiver-typed")],
      ),
      bom(`${jackson}@2.9.8`, `${jacksonKotlin}@2.9.8`),
    );
    assert.deepStrictEqual(places(evidence), {
      [`${jacksonKotlin}@2.9.8?type=jar`]: ["src/Main.kt#7"],
      [`${jackson}@2.9.8?type=jar`]: ["src/Main.kt#7"],
    });
  });

  it("credits a library whose own purl is unknown through the receiver", () => {
    const evidence = collectKosiEvidence(
      report(
        [library("ext", { purl: "", receiverPurl: `${jackson}@2.9.8` })],
        [call("main", "ext", 7)],
      ),
      bom(`${jackson}@2.9.8`),
    );
    assert.deepStrictEqual(places(evidence), {
      [`${jackson}@2.9.8?type=jar`]: ["src/Main.kt#7"],
    });
  });

  it("credits every version in the BOM, whatever version kosi names", () => {
    const components = bom(`${yaml}@1.26`, `${yaml}@2.0`, `${jackson}@2.9.8`);
    for (const purl of [yaml, `${yaml}@1.26`, `${yaml}@9.9`]) {
      const evidence = collectKosiEvidence(
        report([library("load", { purl })], [call("main", "load", 5)]),
        components,
      );
      assert.deepStrictEqual(
        places(evidence),
        {
          [`${yaml}@1.26?type=jar`]: ["src/Main.kt#5"],
          [`${yaml}@2.0?type=jar`]: ["src/Main.kt#5"],
        },
        purl,
      );
    }
  });

  it("credits the library a usage names, once for each line", () => {
    const module = "pkg:maven/com.example/demo@1.0.0";
    const web = "pkg:maven/org.springframework/spring-web@5.3.0";
    const usage = (usageKind, name, line, libraryPurl) => ({
      name,
      simpleName: name,
      usageKind,
      purl: module,
      libraryPurl,
      position: { filename: "src/Main.kt", line, column: 3 },
    });
    const evidence = collectKosiEvidence(
      {
        ...report(
          [library("read", { purl: `${jackson}@2.9.8` })],
          [call("main", "read", 13)],
        ),
        usages: [
          usage("annotation", "RestController", 7, web),
          usage("call", "read", 13, `${jackson}@2.9.8`),
          usage("type", "ObjectMapper", 14, `${jackson}@2.9.8`),
          usage("type", "ObjectMapper", 14, `${jackson}@2.9.8`),
          usage("call", "println", 15),
        ],
      },
      bom(module, web, `${jackson}@2.9.8`),
    );
    assert.deepStrictEqual(places(evidence), {
      [`${jackson}@2.9.8?type=jar`]: ["src/Main.kt#13", "src/Main.kt#14"],
      [`${module}?type=jar`]: [
        "src/Main.kt#13",
        "src/Main.kt#14",
        "src/Main.kt#15",
        "src/Main.kt#7",
      ],
      [`${web}?type=jar`]: ["src/Main.kt#7"],
    });
    const frames = (purl) =>
      evidence.dataFlowFrames[`${purl}?type=jar`].map(([frame]) => [
        frame.module,
        frame.function,
        frame.line,
      ]);
    assert.deepStrictEqual(frames(web), [["annotation", "RestController", 7]]);
    assert.deepStrictEqual(frames(`${jackson}@2.9.8`), [
      ["demo", "main", 13],
      ["type", "ObjectMapper", 14],
    ]);
    assert.deepStrictEqual(
      propertyValues(
        evidence.componentPropertiesMap,
        `${web}?type=jar`,
        "cdx:kosi:reachableFromRoots",
      ),
      [],
    );
  });

  it("treats the root module and the JVM module of a multiplatform library as one", () => {
    const ktor = "pkg:maven/io.ktor/ktor-client-core";
    const edges = [call("main", "get", 7)];
    const credited = (purl, ...purls) =>
      Object.keys(
        places(
          collectKosiEvidence(
            report([library("get", { purl })], edges),
            bom(...purls),
          ),
        ),
      );
    const root = `${ktor}@2.3.5`;
    const jvm = `${ktor}-jvm@2.3.5`;
    assert.deepStrictEqual(credited(jvm, root), [`${root}?type=jar`]);
    assert.deepStrictEqual(credited(root, jvm), [`${jvm}?type=jar`]);
    assert.deepStrictEqual(credited(jvm, root, jvm), [
      `${root}?type=jar`,
      `${jvm}?type=jar`,
    ]);
  });

  it("records a call that nothing reaches without claiming reach", () => {
    const evidence = collectKosiEvidence(
      report(
        [
          library("read", { purl: `${jackson}@2.9.8` }),
          library("load", { purl: `${yaml}@1.26` }),
        ],
        [call("main", "read", 13), call("dead", "load", 5)],
        ["main", "read"],
      ),
      bom(`${jackson}@2.9.8`, `${yaml}@1.26`),
    );
    const reached = (purl) =>
      propertyValues(
        evidence.componentPropertiesMap,
        `${purl}?type=jar`,
        "cdx:kosi:reachableFromRoots",
      );
    assert.deepStrictEqual(
      Array.from(evidence.purlLocationMap[`${yaml}@1.26?type=jar`]),
      ["src/Dead.kt#5"],
    );
    assert.deepStrictEqual(reached(`${yaml}@1.26`), []);
    assert.deepStrictEqual(reached(`${jackson}@2.9.8`), ["true"]);
  });

  it("ignores calls that are no evidence of a library", () => {
    const evidence = collectKosiEvidence(
      report(
        [
          library("println", { purl: "", stdlib: true }),
          library("listOf", { purl: `${yaml}@1.26`, stdlib: true }),
          library("read", { purl: `${jackson}@2.9.8` }),
          library("unknown", {}),
        ],
        [
          call("main", "println", 3),
          call("main", "listOf", 4),
          call("main", "unknown", 5),
          call("main", "read", 0, "collapsed"),
          call("read", "read", 6),
          call("main", "dead", 7),
          call("missing", "read", 8),
        ],
      ),
      bom(`${jackson}@2.9.8`, `${yaml}@1.26`),
    );
    assert.deepStrictEqual(places(evidence), {});
  });

  it("reads a report without purls in the call graph", () => {
    const imports = [
      {
        name: "org.yaml.snakeyaml.Yaml",
        purl: `${yaml}@unspecified`,
        position: { filename: "src/Main.kt", line: 3 },
      },
    ];
    const old = report([library("load", {})], [call("main", "load", 5)]);
    delete old.callGraph.reachability;
    for (const kosiReport of [
      { ...old, imports },
      { imports, callGraph: null },
      { imports },
    ]) {
      assert.deepStrictEqual(
        places(collectKosiEvidence(kosiReport, bom(`${yaml}@1.26`))),
        { [`${yaml}@1.26?type=jar`]: ["src/Main.kt#3"] },
      );
    }
  });
});
