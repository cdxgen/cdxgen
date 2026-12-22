import { readFileSync as actualReadFileSync } from "node:fs";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getLicenses } from "../inventory/spdx.js";
import {
  findDuplicateBomRefs,
  validateBom,
  validatePurls,
  validateRefs,
} from "./bomValidator.js";

// Derived from upstream valid-bom-2.0.json at the pinned draft commit
// (test/data/cyclonedx-2.0-upstream/): one inventory with a subject, one
// library entry with a purl identifier asserted by the cdxgen party.
const validCycloneDx20Bom = {
  specFormat: "CycloneDX",
  specVersion: "2.0",
  serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
  version: 1,
  metadata: {
    timestamp: "2026-01-01T00:00:00Z",
  },
  definitions: {
    parties: [
      {
        refId: "party-cdxgen",
        roles: [{ role: "asserter" }],
        system: { kind: "automation", label: "cdxgen" },
      },
    ],
  },
  inventories: [
    {
      refId: "inventory-pkg:generic/demo@1.0.0",
      subject: {
        refId: "pkg:generic/demo@1.0.0",
        type: "application",
        name: "demo",
        version: "1.0.0",
        identifiers: [
          {
            party: "party-cdxgen",
            identities: [{ scheme: "purl", value: "pkg:generic/demo@1.0.0" }],
          },
        ],
      },
      components: [
        {
          refId: "pkg:npm/lodash@4.17.21",
          type: "library",
          name: "lodash",
          version: "4.17.21",
          identifiers: [
            {
              party: "party-cdxgen",
              identities: [{ scheme: "purl", value: "pkg:npm/lodash@4.17.21" }],
            },
          ],
        },
      ],
    },
  ],
  dependencies: [
    {
      ref: "pkg:generic/demo@1.0.0",
      dependsOn: ["pkg:npm/lodash@4.17.21"],
    },
    { ref: "pkg:npm/lodash@4.17.21", dependsOn: [] },
  ],
};

describe("validateBom()", () => {
  it("validates CycloneDX 2.0-dev JSON against the bundled schema", async () => {
    assert.strictEqual(await validateBom(validCycloneDx20Bom), true);
  });

  it("returns a clear validation failure for unsupported spec versions", async () => {
    const readFileSyncStub = sinon.stub();
    const consoleLogStub = sinon.stub(console, "log");
    try {
      const { validateBom } = await esmock("./bomValidator.js", {
        "node:fs": {
          readFileSync: readFileSyncStub,
        },
      });

      assert.strictEqual(
        await validateBom({ bomFormat: "CycloneDX", specVersion: "2.0.1" }),
        false,
      );
      sinon.assert.notCalled(readFileSyncStub);
      sinon.assert.calledWithMatch(
        consoleLogStub,
        "Unsupported CycloneDX specVersion '2.0.1'.",
      );
    } finally {
      consoleLogStub.restore();
    }
  });

  it("caches compiled CycloneDX schema validators by spec version", async () => {
    // Pre-compiled validators are loaded via dynamic import(); the second
    // call must reuse the cached promise rather than re-importing.
    const readFileSyncStub = sinon
      .stub()
      .callsFake((...args) => actualReadFileSync(...args));
    const { validateBom } = await esmock("./bomValidator.js", {
      "node:fs": {
        readFileSync: readFileSyncStub,
      },
    });

    assert.strictEqual(await validateBom(validCycloneDx20Bom), true);
    const readCountAfterFirstValidation = readFileSyncStub.callCount;

    assert.strictEqual(await validateBom(validCycloneDx20Bom), true);
    assert.strictEqual(
      readFileSyncStub.callCount,
      readCountAfterFirstValidation,
    );
  });
});

describe("validateSpdx()", () => {
  it("validates with the pre-compiled SPDX export validator without reading the schema file", async () => {
    const readFileSyncStub = sinon
      .stub()
      .returns(
        '{"type":"object","properties":{"@context":{"const":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld"},"@graph":{"type":"array"}}}',
      );
    const { validateSpdx } = await esmock("./bomValidator.js", {
      "node:fs": {
        readFileSync: readFileSyncStub,
      },
      "../ecosystems/utils.js": {
        DEBUG_MODE: false,
        dirNameStr: "/tmp",
        isPartialTree: sinon.stub().returns(false),
      },
      "../stages/postgen/spdxConverter.js": {
        SPDX_JSONLD_CONTEXT: "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        SPDX_SPEC_VERSION: "3.0.1",
      },
    });

    sinon.assert.notCalled(readFileSyncStub);
    assert.strictEqual(
      validateSpdx({
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [42],
      }),
      false,
    );
    sinon.assert.notCalled(readFileSyncStub);
  });

  it("keeps the pre-compiled SPDX export validator between validation calls", async () => {
    const readFileSyncStub = sinon
      .stub()
      .returns(
        '{"type":"object","properties":{"@context":{"const":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld"},"@graph":{"type":"array"}}}',
      );
    const { validateSpdx } = await esmock("./bomValidator.js", {
      "node:fs": {
        readFileSync: readFileSyncStub,
      },
      "../ecosystems/utils.js": {
        DEBUG_MODE: false,
        dirNameStr: "/tmp",
        isPartialTree: sinon.stub().returns(false),
      },
      "../stages/postgen/spdxConverter.js": {
        SPDX_JSONLD_CONTEXT: "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        SPDX_SPEC_VERSION: "3.0.1",
      },
    });

    const document = {
      "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
      "@graph": [42],
    };
    assert.strictEqual(validateSpdx(document), false);
    assert.strictEqual(validateSpdx(document), false);

    sinon.assert.notCalled(readFileSyncStub);
  });
});

describe("idn-email enforcement", () => {
  // ajv-formats has no idn-email and `strict: false` accepts any unknown
  // format, so contact addresses went unchecked here while `cdxrs validate`
  // rejected them. cdxgen registers the format itself.
  const bomWithSupplierEmail = (email) => ({
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    version: 1,
    metadata: {
      component: {
        "bom-ref": "root",
        name: "demo",
        purl: "pkg:generic/demo@1.0.0",
        type: "application",
        version: "1.0.0",
      },
      supplier: { name: "acme", contact: [{ name: "ops", email }] },
    },
    components: [],
    dependencies: [{ dependsOn: [], ref: "root" }],
  });

  it("accepts a valid contact address", async () => {
    assert.equal(
      await validateBom(bomWithSupplierEmail("ops@acme.example")),
      true,
    );
  });

  it("rejects a contact address that is not an email", async () => {
    assert.equal(
      await validateBom(bomWithSupplierEmail("plainly not an email")),
      false,
    );
  });
});

describe("uniqueItems enforcement", () => {
  const bomWith = (overrides) => ({
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    version: 1,
    metadata: {
      component: {
        "bom-ref": "root",
        name: "demo",
        purl: "pkg:generic/demo@1.0.0",
        type: "application",
        version: "1.0.0",
      },
    },
    components: [
      {
        "bom-ref": "pkg:npm/left-pad@1.3.0",
        name: "left-pad",
        purl: "pkg:npm/left-pad@1.3.0",
        type: "library",
        version: "1.3.0",
      },
    ],
    dependencies: [{ dependsOn: [], ref: "root" }],
    ...overrides,
  });
  const duplicated = (component) => [
    structuredClone(component),
    structuredClone(component),
  ];

  it("accepts a document whose arrays hold no repeats", async () => {
    assert.equal(await validateBom(bomWith({})), true);
  });

  it("rejects a repeated entry in components", async () => {
    const bom = bomWith({});
    assert.equal(
      await validateBom(bomWith({ components: duplicated(bom.components[0]) })),
      false,
    );
  });

  it("rejects a repeated entry in a nested components array", async () => {
    const bom = bomWith({});
    const parent = {
      "bom-ref": "pkg:npm/parent@1.0.0",
      components: duplicated(bom.components[0]),
      name: "parent",
      purl: "pkg:npm/parent@1.0.0",
      type: "library",
      version: "1.0.0",
    };
    assert.equal(await validateBom(bomWith({ components: [parent] })), false);
  });

  it("rejects a repeated reference in dependsOn", async () => {
    assert.equal(
      await validateBom(
        bomWith({
          dependencies: [
            {
              dependsOn: ["pkg:npm/left-pad@1.3.0", "pkg:npm/left-pad@1.3.0"],
              ref: "root",
            },
          ],
        }),
      ),
      false,
    );
  });

  it("distinguishes entries that differ only in a nested value", async () => {
    const bom = bomWith({});
    const first = structuredClone(bom.components[0]);
    const second = structuredClone(bom.components[0]);
    first["bom-ref"] = "pkg:npm/left-pad@1.3.0#a";
    second["bom-ref"] = "pkg:npm/left-pad@1.3.0#b";
    first.properties = [{ name: "cdx:npm:kind", value: "a" }];
    second.properties = [{ name: "cdx:npm:kind", value: "b" }];
    assert.equal(
      await validateBom(bomWith({ components: [first, second] })),
      true,
    );
  });

  it("compares nested entries too long to be kept as text", async () => {
    const bom = bomWith({});
    const first = { ...bom.components[0], description: `${"x".repeat(999)}a` };
    const second = { ...bom.components[0], description: `${"x".repeat(999)}b` };
    // Distinct bom-refs: sharing one would make the deep duplicate check
    // fail the document before the schema uniqueItems check is reached.
    first["bom-ref"] = "pkg:npm/left-pad@1.3.0#a";
    second["bom-ref"] = "pkg:npm/left-pad@1.3.0#b";
    const parent = { name: "parent", type: "library" };
    assert.equal(
      await validateBom(
        bomWith({ components: [{ ...parent, components: [first, second] }] }),
      ),
      true,
    );
    assert.equal(
      await validateBom(
        bomWith({ components: [{ ...parent, components: duplicated(first) }] }),
      ),
      false,
    );
    assert.equal(
      await validateBom(
        bomWith({
          components: [
            { ...parent, components: [first] },
            { ...parent, components: [second] },
          ],
        }),
      ),
      true,
    );
    assert.equal(
      await validateBom(
        bomWith({ components: duplicated({ ...parent, components: [first] }) }),
      ),
      false,
    );
  });

  it("sees a change made to the document after an earlier validation", async () => {
    const bom = bomWith({});
    const first = { ...bom.components[0], description: `${"x".repeat(999)}a` };
    const second = { ...bom.components[0], description: `${"x".repeat(999)}b` };
    bom.components = [first, second];
    // Schema only: the two entries share a bom-ref, so the deep duplicate
    // check would fail the first call for a reason beside the canonical
    // key cache this test is about.
    assert.equal(await validateBom(bom, { deep: false }), true);
    second.description = first.description;
    assert.equal(await validateBom(bom, { deep: false }), false);
  });

  it("does not serialise nested components again at every level", async () => {
    let nested = { name: "x".repeat(400_000), type: "library" };
    for (let depth = 0; depth < 300; depth++) {
      nested = {
        components: [nested, { name: "m", type: "library" }],
        name: "n",
        type: "library",
      };
    }
    const bom = bomWith({ components: [nested] });
    assert.equal(await validateBom(bom), true);
  });
});

describe("validateRefs()", () => {
  // Synchronous capture, not a sinon stub: another test in this file stubs
  // console.log across an await while its module loads, and wrapping an
  // already wrapped log throws. A capture that starts and ends inside one
  // synchronous call cannot interleave with that test.
  const captureConsoleLog = (fn) => {
    const original = console.log;
    const logged = [];
    console.log = (...args) => {
      logged.push(args);
    };
    try {
      return { result: fn(), logged };
    } finally {
      console.log = original;
    }
  };

  it("treats a missing dependsOn as empty instead of throwing", () => {
    // Protobuf round-trips drop empty dependsOn lists, including the parent's.
    const bomJson = {
      metadata: {
        component: { "bom-ref": "pkg:npm/app@1.0.0", name: "app" },
      },
      components: [{ "bom-ref": "pkg:npm/a@1.0.0", name: "a" }],
      dependencies: [{ ref: "pkg:npm/app@1.0.0" }, { ref: "pkg:npm/a@1.0.0" }],
    };
    assert.strictEqual(validateRefs(bomJson), true);
  });

  it("accepts the encoded ref of a keystore that holds certificates, and still rejects an encoded purl", () => {
    // What a rootfs scan of almalinux:9.4-minimal gives with trustinspector
    // 4.2.0, which reports the CA trust bundles as keystores.
    const keystore =
      "crypto/related-crypto-material/keystore/%2Fetc%2Fpki%2Fca-trust%2Fextracted%2Fjava%2Fcacerts";
    const certificate =
      "crypto/certificate/ISRG%20Root%20X1@sha256:96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6";
    const bomJson = {
      components: [
        { "bom-ref": keystore, name: "cacerts" },
        { "bom-ref": certificate, name: "ISRG Root X1" },
      ],
      dependencies: [
        { ref: keystore, dependsOn: [certificate] },
        { ref: certificate, dependsOn: [] },
      ],
    };
    assert.strictEqual(validateRefs(bomJson), true);
    assert.strictEqual(
      validateRefs({
        components: [{ "bom-ref": "pkg:npm/%40scope/a@1.0.0", name: "a" }],
        dependencies: [{ ref: "pkg:npm/%40scope/a@1.0.0", dependsOn: [] }],
      }),
      false,
    );
  });

  it("accepts a ref whose text holds %40 when it is the decoded purl of its component", () => {
    // A git ref named `a%40b` is the version, and the purl encodes its
    // percent sign again, so the decoded ref still holds the text.
    const purl =
      "pkg:generic/v1@a%2540b?vcs_url=git%2Bhttps:%2F%2Fh.example.com%2Fo%2Fr%40a%2540b";
    const ref = decodeURIComponent(purl);
    assert.ok(ref.includes("%40"));
    assert.strictEqual(
      validateRefs({
        components: [{ "bom-ref": ref, name: "v1", purl }],
        dependencies: [{ ref, dependsOn: [] }],
      }),
      true,
    );
    // The purl text itself is still not a ref.
    assert.strictEqual(
      validateRefs({
        components: [{ "bom-ref": purl, name: "v1", purl }],
        dependencies: [{ ref: purl, dependsOn: [] }],
      }),
      false,
    );
  });

  it("rejects a ref that is the decoded form of a name encoded twice", () => {
    for (const purl of [
      "pkg:npm/%2540scope/a@1.0.0",
      "pkg:maven/a%252Fb/c@1",
      "pkg:golang/h%253A80/x@v1",
    ]) {
      const ref = decodeURIComponent(purl);
      assert.strictEqual(
        validateRefs({
          components: [{ "bom-ref": ref, name: "x", purl }],
          dependencies: [{ ref, dependsOn: [] }],
        }),
        false,
        purl,
      );
    }
  });

  it("rejects the duplicate bom-ref of the reported repro and names it", () => {
    const bomJson = {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      version: 1,
      metadata: {
        component: { type: "application", name: "app", "bom-ref": "app" },
      },
      components: [
        { type: "library", name: "lib-a", "bom-ref": "a" },
        { type: "library", name: "lib-b", "bom-ref": "a" },
      ],
      dependencies: [
        { ref: "app", dependsOn: ["a"] },
        { ref: "a", dependsOn: [] },
      ],
    };
    assert.deepStrictEqual(findDuplicateBomRefs(bomJson), [
      { ref: "a", count: 2, paths: ["components[0]", "components[1]"] },
    ]);
    const { result, logged } = captureConsoleLog(() => validateRefs(bomJson));
    assert.strictEqual(result, false);
    assert.ok(
      logged
        .flat(Number.POSITIVE_INFINITY)
        .includes(
          "Duplicate bom-ref 'a' at components[0] and components[1] (2 occurrences)",
        ),
      JSON.stringify(logged),
    );
    const control = structuredClone(bomJson);
    control.components[1]["bom-ref"] = "b";
    control.dependencies[0].dependsOn = ["a", "b"];
    control.dependencies.push({ ref: "b", dependsOn: [] });
    assert.deepStrictEqual(findDuplicateBomRefs(control), []);
    assert.strictEqual(validateRefs(control), true);
  });

  it("does not count a dependency ref that matches a component ref as a duplicate", () => {
    const bomJson = {
      metadata: {
        component: { "bom-ref": "app", name: "app", type: "application" },
      },
      components: [{ "bom-ref": "a", name: "lib-a", type: "library" }],
      dependencies: [
        { ref: "app", dependsOn: ["a"] },
        { ref: "a", dependsOn: ["a"] },
      ],
    };
    assert.deepStrictEqual(findDuplicateBomRefs(bomJson), []);
    assert.strictEqual(validateRefs(bomJson), true);
  });

  it("detects duplicates across sections and inside nested components", () => {
    const bomJson = {
      metadata: {
        component: {
          "bom-ref": "shared",
          name: "app",
          type: "application",
          components: [{ "bom-ref": "nested", name: "child" }],
        },
      },
      components: [
        {
          "bom-ref": "outer",
          name: "outer",
          type: "library",
          components: [{ "bom-ref": "nested", name: "nested copy" }],
        },
      ],
      services: [{ "bom-ref": "shared", name: "service" }],
      vulnerabilities: [{ "bom-ref": "vuln-1" }],
      compositions: [{ "bom-ref": "vuln-1" }],
    };
    assert.deepStrictEqual(findDuplicateBomRefs(bomJson), [
      {
        ref: "shared",
        count: 2,
        paths: ["metadata.component", "services[0]"],
      },
      {
        ref: "nested",
        count: 2,
        paths: [
          "metadata.component.components[0]",
          "components[0].components[0]",
        ],
      },
      {
        ref: "vuln-1",
        count: 2,
        paths: ["vulnerabilities[0]", "compositions[0]"],
      },
    ]);
    assert.strictEqual(validateRefs(bomJson), false);
  });

  it("detects duplicates between nested services and formulation entries", () => {
    const bomJson = {
      components: [{ "bom-ref": "a", name: "lib-a", type: "library" }],
      services: [
        {
          "bom-ref": "svc",
          name: "outer",
          services: [{ "bom-ref": "a", name: "inner" }],
        },
      ],
      formulation: [
        {
          components: [{ "bom-ref": "svc", name: "formulated" }],
          workflows: [{ "bom-ref": "wf", tasks: [{ "bom-ref": "wf" }] }],
        },
      ],
    };
    assert.deepStrictEqual(findDuplicateBomRefs(bomJson), [
      {
        ref: "a",
        count: 2,
        paths: ["components[0]", "services[0].services[0]"],
      },
      {
        ref: "svc",
        count: 2,
        paths: ["services[0]", "formulation[0].components[0]"],
      },
      {
        ref: "wf",
        count: 2,
        paths: [
          "formulation[0].workflows[0]",
          "formulation[0].workflows[0].tasks[0]",
        ],
      },
    ]);
  });

  it("leaves inline copies and excluded sections out of the duplicate check", () => {
    const bomJson = {
      metadata: {
        tools: {
          components: [
            { "bom-ref": "tool", name: "cdxgen", type: "application" },
          ],
        },
        supplier: { "bom-ref": "supplier", name: "Acme" },
        component: {
          "bom-ref": "app",
          name: "app",
          type: "application",
          supplier: { "bom-ref": "supplier", name: "Acme" },
          authors: [{ "bom-ref": "author", name: "Ada" }],
        },
      },
      components: [
        {
          "bom-ref": "tool",
          name: "lib-a",
          type: "library",
          manufacturer: { "bom-ref": "supplier", name: "Acme" },
          licenses: [{ license: { "bom-ref": "tool", name: "MIT" } }],
          evidence: { occurrences: [{ "bom-ref": "app" }] },
        },
      ],
      annotations: [
        {
          "bom-ref": "annotation-1",
          annotator: {
            component: { "bom-ref": "tool", name: "cdxgen" },
          },
          subjects: [],
          text: "note",
        },
      ],
      declarations: [{ "bom-ref": "app" }],
    };
    assert.deepStrictEqual(findDuplicateBomRefs(bomJson), []);
    assert.strictEqual(validateRefs(bomJson), true);
  });

  it("treats __proto__ and constructor as ordinary refs", () => {
    for (const ref of ["__proto__", "constructor"]) {
      const bomJson = {
        metadata: {
          component: { "bom-ref": "app", name: "app", type: "application" },
        },
        components: [{ "bom-ref": ref, name: "odd", type: "library" }],
        dependencies: [
          { ref: "app", dependsOn: [ref] },
          { ref, dependsOn: [] },
        ],
      };
      assert.deepStrictEqual(findDuplicateBomRefs(bomJson), []);
      assert.strictEqual(validateRefs(bomJson), true);
      const duplicated = structuredClone(bomJson);
      duplicated.components.push({
        "bom-ref": ref,
        name: "odd copy",
        type: "library",
      });
      assert.deepStrictEqual(findDuplicateBomRefs(duplicated), [
        { ref, count: 2, paths: ["components[0]", "components[1]"] },
      ]);
      assert.strictEqual(validateRefs(duplicated), false);
    }
  });

  it("does not resolve a dangling constructor or __proto__ ref through a prototype", async () => {
    const { validateRefs: validateRefsWithWarnings } = await esmock(
      "./bomValidator.js",
      {
        "../core/activity.js": {
          DEBUG_MODE: true,
          readEnvironmentVariable: () => undefined,
        },
      },
    );
    for (const ref of ["constructor", "__proto__"]) {
      const { result, logged } = captureConsoleLog(() =>
        validateRefsWithWarnings({
          components: [],
          dependencies: [{ ref, dependsOn: [] }],
        }),
      );
      assert.strictEqual(result, true);
      const text = logged.flat().join("\n");
      assert.ok(text.includes(`Invalid ref in dependencies ${ref}`), text);
    }
    const present = captureConsoleLog(() =>
      validateRefsWithWarnings({
        components: [{ "bom-ref": "constructor", name: "odd" }],
        dependencies: [{ ref: "constructor", dependsOn: [] }],
      }),
    );
    assert.strictEqual(present.result, true);
    const presentText = present.logged.flat().join("\n");
    assert.ok(
      !presentText.includes("Invalid ref in dependencies constructor"),
      presentText,
    );
  });

  it("does not flag the root package listed as metadata and as a component", () => {
    // A manifest-only rust or dart scan puts the root package in both
    // places with the same name, version and purl. That is one entity
    // listed twice, not two entities sharing a ref.
    const rootOnly = {
      metadata: {
        component: {
          "bom-ref": "pkg:cargo/root@0.1.0",
          name: "root",
          version: "0.1.0",
          purl: "pkg:cargo/root@0.1.0",
          type: "application",
        },
      },
      components: [
        {
          "bom-ref": "pkg:cargo/root@0.1.0",
          name: "root",
          version: "0.1.0",
          purl: "pkg:cargo/root@0.1.0",
          type: "library",
        },
      ],
      dependencies: [{ ref: "pkg:cargo/root@0.1.0", dependsOn: [] }],
    };
    assert.deepStrictEqual(findDuplicateBomRefs(rootOnly), []);
    assert.strictEqual(validateRefs(rootOnly), true);
    const different = structuredClone(rootOnly);
    different.components[0].name = "other";
    assert.deepStrictEqual(findDuplicateBomRefs(different), [
      {
        ref: "pkg:cargo/root@0.1.0",
        count: 2,
        paths: ["metadata.component", "components[0]"],
      },
    ]);
    assert.strictEqual(validateRefs(different), false);
  });

  it("does not flag a workspace member nested under its grouping parent and listed at top level", () => {
    const bomJson = {
      components: [
        {
          "bom-ref": "pkg:cargo/member@1.0.0",
          name: "member",
          version: "1.0.0",
          purl: "pkg:cargo/member@1.0.0",
          type: "library",
        },
        {
          "bom-ref": "pkg:cargo/workspace@workspace",
          name: "workspace",
          type: "application",
          components: [
            {
              "bom-ref": "pkg:cargo/member@1.0.0",
              name: "member",
              version: "1.0.0",
              purl: "pkg:cargo/member@1.0.0",
              type: "library",
            },
            {
              "bom-ref": "pkg:cargo/member@1.0.0",
              name: "renamed member",
              version: "1.0.0",
              purl: "pkg:cargo/member@1.0.0",
              type: "library",
            },
          ],
        },
      ],
    };
    // The first nested entry is a grouping copy of components[0]. The
    // second names a different entity under the same ref, so the ref is
    // still reported once, with every declaring path.
    assert.deepStrictEqual(findDuplicateBomRefs(bomJson), [
      {
        ref: "pkg:cargo/member@1.0.0",
        count: 3,
        paths: [
          "components[0]",
          "components[1].components[0]",
          "components[1].components[1]",
        ],
      },
    ]);
  });

  it("does not flag a component repeated with the same identity in a formulation section", () => {
    const entry = {
      "bom-ref": "pkg:github/actions/checkout@v4",
      name: "checkout",
      version: "v4",
      purl: "pkg:github/actions/checkout@v4",
      type: "library",
    };
    // Generated BOMs mirror components into formulation for the workflow
    // graph. The same entry there is a copy, not a second declaration.
    assert.deepStrictEqual(
      findDuplicateBomRefs({
        components: [entry],
        formulation: [{ components: [{ ...entry }] }],
      }),
      [],
    );
    // A formulation entry with a different version is a different entity.
    assert.deepStrictEqual(
      findDuplicateBomRefs({
        components: [entry],
        formulation: [{ components: [{ ...entry, version: "v5" }] }],
      }),
      [
        {
          ref: "pkg:github/actions/checkout@v4",
          count: 2,
          paths: ["components[0]", "formulation[0].components[0]"],
        },
      ],
    );
    // The mirror also repeats nested children, on both sides.
    const child = {
      "bom-ref": "pkg:generic/zstd@1.5.7",
      name: "zstd",
      version: "1.5.7",
      purl: "pkg:generic/zstd@1.5.7",
      type: "library",
    };
    assert.deepStrictEqual(
      findDuplicateBomRefs({
        components: [
          {
            "bom-ref": "pkg:generic/node@1",
            name: "node",
            version: "1",
            purl: "pkg:generic/node@1",
            type: "application",
            components: [child],
          },
        ],
        formulation: [
          {
            components: [
              {
                "bom-ref": "pkg:generic/node@1",
                name: "node",
                version: "1",
                purl: "pkg:generic/node@1",
                type: "application",
                components: [{ ...child }],
              },
            ],
          },
        ],
      }),
      [],
    );
  });

  it("does not flag a composition that aggregates the metadata component", () => {
    const bomJson = {
      metadata: {
        component: {
          "bom-ref": "pkg:maven/sec/app@1.0.0",
          name: "app",
          version: "1.0.0",
          purl: "pkg:maven/sec/app@1.0.0",
          type: "library",
        },
      },
      components: [],
      compositions: [
        {
          "bom-ref": "pkg:maven/sec/app@1.0.0",
          assemblies: ["pkg:maven/sec/app@1.0.0"],
        },
      ],
    };
    assert.deepStrictEqual(findDuplicateBomRefs(bomJson), []);
    // A composition ref that is not the metadata component still counts.
    assert.deepStrictEqual(
      findDuplicateBomRefs({
        components: [
          {
            "bom-ref": "other-ref",
            name: "other",
            version: "1.0.0",
            purl: "pkg:npm/other@1.0.0",
            type: "library",
          },
        ],
        compositions: [{ "bom-ref": "other-ref" }],
      }),
      [
        {
          ref: "other-ref",
          count: 2,
          paths: ["components[0]", "compositions[0]"],
        },
      ],
    );
  });

  it("reports a nested copy that differs in type, group or hashes", () => {
    const nestedCopyBom = (top, child) => ({
      components: [
        top,
        {
          "bom-ref": "grouping-parent",
          name: "parent",
          type: "application",
          components: [child],
        },
      ],
    });
    const reported = [
      {
        ref: "shared",
        count: 2,
        paths: ["components[0]", "components[1].components[0]"],
      },
    ];
    // No purl on either side, and the types differ.
    assert.deepStrictEqual(
      findDuplicateBomRefs(
        nestedCopyBom(
          {
            "bom-ref": "shared",
            name: "thing",
            version: "1",
            type: "library",
          },
          {
            "bom-ref": "shared",
            name: "thing",
            version: "1",
            type: "operating-system",
          },
        ),
      ),
      reported,
    );
    // Same purl, but the types differ.
    assert.deepStrictEqual(
      findDuplicateBomRefs(
        nestedCopyBom(
          {
            "bom-ref": "shared",
            name: "thing",
            version: "1",
            type: "library",
            purl: "pkg:generic/thing@1",
          },
          {
            "bom-ref": "shared",
            name: "thing",
            version: "1",
            type: "operating-system",
            purl: "pkg:generic/thing@1",
          },
        ),
      ),
      reported,
    );
    // Same purl and type, but the groups differ.
    assert.deepStrictEqual(
      findDuplicateBomRefs(
        nestedCopyBom(
          {
            "bom-ref": "shared",
            name: "thing",
            version: "1",
            type: "library",
            group: "one",
            purl: "pkg:generic/thing@1",
          },
          {
            "bom-ref": "shared",
            name: "thing",
            version: "1",
            type: "library",
            group: "two",
            purl: "pkg:generic/thing@1",
          },
        ),
      ),
      reported,
    );
    // Same purl, type and group, but both sides carry different hashes.
    assert.deepStrictEqual(
      findDuplicateBomRefs(
        nestedCopyBom(
          {
            "bom-ref": "shared",
            name: "thing",
            version: "1",
            type: "library",
            purl: "pkg:generic/thing@1",
            hashes: [{ alg: "SHA-256", content: "aaa" }],
          },
          {
            "bom-ref": "shared",
            name: "thing",
            version: "1",
            type: "library",
            purl: "pkg:generic/thing@1",
            hashes: [{ alg: "SHA-256", content: "bbb" }],
          },
        ),
      ),
      reported,
    );
    // Identical in every compared field, with the same hash set in a
    // different order, is still a grouping copy.
    assert.deepStrictEqual(
      findDuplicateBomRefs(
        nestedCopyBom(
          {
            "bom-ref": "shared",
            name: "thing",
            version: "1",
            type: "library",
            purl: "pkg:generic/thing@1",
            hashes: [
              { alg: "SHA-256", content: "aaa" },
              { alg: "SHA-1", content: "ccc" },
            ],
          },
          {
            "bom-ref": "shared",
            name: "thing",
            version: "1",
            type: "library",
            purl: "pkg:generic/thing@1",
            hashes: [
              { alg: "SHA-1", content: "ccc" },
              { alg: "SHA-256", content: "aaa" },
            ],
          },
        ),
      ),
      [],
    );
    // A purl-less nested copy whose carried fields all match is the same
    // entity: a missing purl on both sides is not a difference.
    assert.deepStrictEqual(
      findDuplicateBomRefs(
        nestedCopyBom(
          {
            "bom-ref": "shared",
            name: "thing",
            version: "1",
            type: "library",
          },
          {
            "bom-ref": "shared",
            name: "thing",
            version: "1",
            type: "library",
          },
        ),
      ),
      [],
    );
  });

  it("does not hard-fail an imperfect-identity duplicate missing a purl on one copy", () => {
    const bomJson = {
      metadata: {
        component: { type: "application", name: "app", "bom-ref": "app" },
      },
      components: [
        {
          "bom-ref": "pkg:npm/left-pad@1.3.0",
          type: "library",
          name: "left-pad",
          version: "1.3.0",
          purl: "pkg:npm/left-pad@1.3.0",
        },
        {
          "bom-ref": "pkg:npm/left-pad@1.3.0",
          type: "Library",
          name: "left-pad",
          version: "1.3.0",
        },
      ],
      dependencies: [
        { ref: "app", dependsOn: ["pkg:npm/left-pad@1.3.0"] },
        { ref: "pkg:npm/left-pad@1.3.0", dependsOn: [] },
      ],
    };
    // One copy lacks the purl and spells the type with different case; the
    // fields both carry agree, so this is one package listed twice.
    assert.deepStrictEqual(findDuplicateBomRefs(bomJson), []);
    assert.strictEqual(validateRefs(bomJson), true);
    // An empty-string name counts as missing, not as a difference from a
    // copy that carries no name at all.
    assert.deepStrictEqual(
      findDuplicateBomRefs({
        components: [
          {
            "bom-ref": "x",
            type: "library",
            name: "",
            version: "1",
            purl: "pkg:generic/x@1",
          },
          { "bom-ref": "x", type: "library", version: "1" },
        ],
      }),
      [],
    );
    // Two different packages sharing one ref disagree on fields both carry.
    assert.deepStrictEqual(
      findDuplicateBomRefs({
        components: [
          {
            "bom-ref": "pkg:npm/left-pad@1.3.0",
            type: "library",
            name: "left-pad",
            version: "1.3.0",
            purl: "pkg:npm/left-pad@1.3.0",
          },
          {
            "bom-ref": "pkg:npm/left-pad@1.3.0",
            type: "library",
            name: "right-pad",
            version: "2.0.0",
            purl: "pkg:npm/right-pad@2.0.0",
          },
        ],
      }),
      [
        {
          ref: "pkg:npm/left-pad@1.3.0",
          count: 2,
          paths: ["components[0]", "components[1]"],
        },
      ],
    );
  });

  it("ignores the type flip between a metadata-tree copy and a top-level copy", () => {
    // Generated output lists the root package as an application in the
    // metadata tree and as a library in components -- including when
    // the metadata copy is nested under the root component, as the
    // SecObserve repotest scan showed.
    assert.deepStrictEqual(
      findDuplicateBomRefs({
        metadata: {
          component: {
            "bom-ref": "pkg:npm/root@1.0.0",
            type: "application",
            name: "root",
            version: "1.0.0",
            components: [
              {
                "bom-ref": "pkg:npm/runtime-env-cra@0.2.5",
                type: "application",
                name: "runtime-env-cra",
                version: "0.2.5",
                purl: "pkg:npm/runtime-env-cra@0.2.5",
              },
            ],
          },
        },
        components: [
          {
            "bom-ref": "pkg:npm/runtime-env-cra@0.2.5",
            type: "library",
            name: "runtime-env-cra",
            version: "0.2.5",
            purl: "pkg:npm/runtime-env-cra@0.2.5",
          },
        ],
      }),
      [],
    );
    // The exemption does not extend to a copy nested under a top-level
    // grouping parent: a type difference there is a different entity.
    assert.deepStrictEqual(
      findDuplicateBomRefs({
        components: [
          {
            "bom-ref": "pkg:npm/root@1.0.0",
            type: "application",
            name: "root",
            version: "1.0.0",
            components: [
              {
                "bom-ref": "pkg:npm/runtime-env-cra@0.2.5",
                type: "application",
                name: "runtime-env-cra",
                version: "0.2.5",
                purl: "pkg:npm/runtime-env-cra@0.2.5",
              },
            ],
          },
          {
            "bom-ref": "pkg:npm/runtime-env-cra@0.2.5",
            type: "library",
            name: "runtime-env-cra",
            version: "0.2.5",
            purl: "pkg:npm/runtime-env-cra@0.2.5",
          },
        ],
      }),
      [
        {
          ref: "pkg:npm/runtime-env-cra@0.2.5",
          count: 2,
          paths: ["components[0].components[0]", "components[1]"],
        },
      ],
    );
  });

  it("walks pedigree ancestors and descendants for duplicate bom-refs", () => {
    const descendantBom = {
      components: [
        {
          "bom-ref": "pkg:npm/left-pad@1.3.0",
          type: "library",
          name: "left-pad",
          version: "1.3.0",
          purl: "pkg:npm/left-pad@1.3.0",
          pedigree: {
            descendants: [
              {
                "bom-ref": "pkg:npm/left-pad@1.3.0",
                type: "library",
                name: "other",
                version: "9",
              },
            ],
          },
        },
      ],
    };
    assert.deepStrictEqual(findDuplicateBomRefs(descendantBom), [
      {
        ref: "pkg:npm/left-pad@1.3.0",
        count: 2,
        paths: ["components[0]", "components[0].pedigree.descendants[0]"],
      },
    ]);
    const ancestorBom = structuredClone(descendantBom);
    ancestorBom.components[0].pedigree = {
      ancestors: [
        {
          "bom-ref": "pkg:npm/left-pad@1.3.0",
          type: "library",
          name: "other",
          version: "9",
        },
      ],
    };
    assert.deepStrictEqual(findDuplicateBomRefs(ancestorBom), [
      {
        ref: "pkg:npm/left-pad@1.3.0",
        count: 2,
        paths: ["components[0]", "components[0].pedigree.ancestors[0]"],
      },
    ]);
    // A pedigree copy of the same entity, missing its purl, is suppressed
    // by the same copy logic as a nested component copy.
    const copyBom = structuredClone(descendantBom);
    copyBom.components[0].pedigree.descendants[0] = {
      "bom-ref": "pkg:npm/left-pad@1.3.0",
      type: "library",
      name: "left-pad",
      version: "1.3.0",
    };
    assert.deepStrictEqual(findDuplicateBomRefs(copyBom), []);
  });

  it("reports nested services that share a bom-ref", () => {
    const bomJson = {
      services: [
        { "bom-ref": "shared", name: "svc", version: "1" },
        {
          "bom-ref": "outer",
          name: "outer",
          services: [{ "bom-ref": "shared", name: "svc", version: "1" }],
        },
      ],
    };
    assert.deepStrictEqual(findDuplicateBomRefs(bomJson), [
      {
        ref: "shared",
        count: 2,
        paths: ["services[0]", "services[1].services[0]"],
      },
    ]);
  });

  it("reports a nested child of the metadata root that differs in type", () => {
    const rootWithChild = (childType) => ({
      metadata: {
        component: {
          "bom-ref": "pkg:generic/root@1",
          name: "root",
          version: "1",
          purl: "pkg:generic/root@1",
          type: "application",
          components: [
            {
              "bom-ref": "pkg:generic/root@1",
              name: "root",
              version: "1",
              purl: "pkg:generic/root@1",
              type: childType,
            },
          ],
        },
      },
      components: [],
    });
    assert.deepStrictEqual(findDuplicateBomRefs(rootWithChild("library")), [
      {
        ref: "pkg:generic/root@1",
        count: 2,
        paths: ["metadata.component", "metadata.component.components[0]"],
      },
    ]);
    assert.deepStrictEqual(
      findDuplicateBomRefs(rootWithChild("application")),
      [],
    );
  });

  it("finds a duplicate at the bottom of a deeply nested component tree", () => {
    const depth = 5000;
    let deepest = {
      "bom-ref": "deep-shared",
      name: "deep copy",
      version: "1",
      type: "library",
      purl: "pkg:generic/deep@1",
    };
    for (let level = depth; level > 0; level--) {
      deepest = {
        name: `level-${level}`,
        type: "application",
        components: [deepest],
      };
    }
    const bomJson = {
      components: [
        {
          "bom-ref": "deep-shared",
          name: "top",
          version: "1",
          type: "library",
          purl: "pkg:generic/deep@1",
          components: [deepest],
        },
      ],
    };
    const duplicates = findDuplicateBomRefs(bomJson);
    assert.strictEqual(duplicates.length, 1);
    assert.strictEqual(duplicates[0].ref, "deep-shared");
    assert.strictEqual(duplicates[0].paths[0], "components[0]");
    assert.ok(
      duplicates[0].paths[1].split(".components[0]").length > depth,
      "the deep path reaches the bottom of the tree",
    );
  });

  it("ignores missing, empty and non-string bom-refs", () => {
    const bomJson = {
      metadata: {
        component: { name: "app", type: "application" },
      },
      components: [
        { name: "one", type: "library" },
        { name: "two", type: "library" },
        { "bom-ref": "", name: "three", type: "library" },
        { "bom-ref": "", name: "four", type: "library" },
        { "bom-ref": 42, name: "five", type: "library" },
      ],
      dependencies: [],
    };
    assert.deepStrictEqual(findDuplicateBomRefs(bomJson), []);
    assert.strictEqual(validateRefs(bomJson), true);
  });
});

describe("validatePurls() cryptographic assets", () => {
  // The specification requires only assetType of cryptoProperties. Its own
  // examples declare an algorithm by family alone and certificates without
  // algorithmProperties, so neither makes a document invalid.
  const familyOnlyAlgorithm = {
    "bom-ref": "alg/ml-kem",
    type: "cryptographic-asset",
    name: "ML-KEM",
    cryptoProperties: { assetType: "algorithm" },
  };
  const bareCertificate = {
    "bom-ref": "cert/example",
    type: "cryptographic-asset",
    name: "Example certificate",
    cryptoProperties: { assetType: "certificate" },
  };
  const oidWarning =
    "cryptoProperties.oid is missing for cryptographic-asset of type algorithm alg/ml-kem ML-KEM";
  const certificateWarning =
    "cryptoProperties.algorithmProperties is missing for cryptographic-asset of type certificate cert/example Example certificate";

  it("accepts an algorithm without an oid and a certificate without algorithmProperties, and reports both as warnings", () => {
    const warnings = [];
    assert.strictEqual(
      validatePurls(
        { components: [familyOnlyAlgorithm, bareCertificate] },
        { warnings },
      ),
      true,
    );
    assert.deepStrictEqual(warnings, [oidWarning, certificateWarning]);
  });

  it("gives no warning once each has the member", () => {
    const warnings = [];
    assert.strictEqual(
      validatePurls(
        {
          components: [
            {
              ...familyOnlyAlgorithm,
              cryptoProperties: {
                assetType: "algorithm",
                oid: "2.16.840.1.101.3.4.4.2",
              },
            },
            {
              ...bareCertificate,
              cryptoProperties: {
                assetType: "certificate",
                algorithmProperties: { primitive: "signature" },
              },
            },
          ],
        },
        { warnings },
      ),
      true,
    );
    assert.deepStrictEqual(warnings, []);
  });

  it("still fails a cryptographic asset without cryptoProperties, or with a purl", () => {
    const withoutProperties = {
      "bom-ref": "alg/unknown",
      type: "cryptographic-asset",
      name: "Unknown",
    };
    assert.strictEqual(
      validatePurls({ components: [withoutProperties] }),
      false,
    );
    const warnings = [];
    assert.strictEqual(
      validatePurls(
        {
          components: [{ ...familyOnlyAlgorithm, purl: "pkg:generic/ml-kem" }],
        },
        { warnings },
      ),
      false,
    );
    assert.deepStrictEqual(warnings, [oidWarning]);
  });
});

describe("validateBom() SPDX license identifiers", () => {
  // Every identifier cdxgen may emit as license.id must be in the bundled
  // spdx.schema.json enum, or the BOM fails schema validation. Refreshing
  // data/spdx-licenses.json therefore needs the schema copy refreshed in step.
  const readData = (name) =>
    JSON.parse(
      actualReadFileSync(
        new URL(`../../data/${name}`, import.meta.url),
        "utf-8",
      ),
    );
  const spdxIds = readData("spdx-licenses.json");

  it("bundles a schema enum that covers data/spdx-licenses.json", () => {
    const schemaIds = new Set(readData("spdx.schema.json").enum);
    assert.deepStrictEqual(
      spdxIds.filter((id) => !schemaIds.has(id)),
      [],
    );
  });

  for (const specVersion of ["1.6", "1.7"]) {
    it(`accepts every known SPDX identifier as license.id in ${specVersion}`, async () => {
      // A few deprecated identifiers resolve to an expression instead; only
      // the license.id shape is under test here.
      const components = spdxIds
        .map((id) => getLicenses({ license: id }))
        .filter((licenses) => licenses?.[0]?.license?.id)
        .map((licenses, index) => ({
          "bom-ref": `pkg:generic/lic-${index}@1.0.0`,
          licenses,
          name: `lic-${index}`,
          purl: `pkg:generic/lic-${index}@1.0.0`,
          type: "library",
          version: "1.0.0",
        }));
      assert.ok(components.length > spdxIds.length - 20);
      assert.strictEqual(
        await validateBom({
          bomFormat: "CycloneDX",
          specVersion,
          serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
          version: 1,
          metadata: {
            component: {
              "bom-ref": "root",
              name: "demo",
              purl: "pkg:generic/demo@1.0.0",
              type: "application",
              version: "1.0.0",
            },
          },
          components,
          dependencies: [
            {
              dependsOn: components.map((component) => component["bom-ref"]),
              ref: "root",
            },
          ],
        }),
        true,
      );
    });
  }
});

await describe("pre-compiled CycloneDX validators", async () => {
  await it("loads one for every supported spec version", async () => {
    const thoughts = [];
    const { validateBom } = await esmock("./bomValidator.js", {
      "../core/logger.js": { thoughtLog: (message) => thoughts.push(message) },
    });
    for (const specVersion of ["1.6", "1.7", "2.0"]) {
      await validateBom(
        { bomFormat: "CycloneDX", specVersion },
        { deep: false },
      );
    }
    assert.deepStrictEqual(
      thoughts.filter((message) => String(message).includes("unavailable")),
      [],
    );
  });
});
