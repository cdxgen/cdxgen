import { assert, describe, it } from "poku";

import { validateSpdx } from "../../validator/bomValidator.js";
import {
  convertCycloneDxToSpdx,
  SPDX_JSONLD_CONTEXT,
} from "./spdxConverter.js";

function sampleBom() {
  return {
    bomFormat: "CycloneDX",
    specVersion: 1.7,
    serialNumber: "urn:uuid:1b671687-395b-41f5-a30f-a58921a69b79",
    version: 1,
    metadata: {
      timestamp: "2024-02-02T00:00:00Z",
      component: {
        type: "application",
        name: "demo-app",
        version: "1.0.0",
        "bom-ref": "pkg:generic/demo-app@1.0.0",
        properties: [{ name: "cdx:app:tier", value: "backend" }],
      },
      properties: [{ name: "cdx:bom:componentTypes", value: "library" }],
    },
    components: [
      {
        type: "library",
        name: "lodash",
        version: "4.17.21",
        purl: "pkg:npm/lodash@4.17.21",
        "bom-ref": "pkg:npm/lodash@4.17.21",
        hashes: [
          { alg: "SHA-256", content: "abc123" },
          { alg: "BLAKE2s", content: "def456" },
        ],
        properties: [{ name: "cdx:npm:hasInstallScript", value: "true" }],
        externalReferences: [
          { type: "website", url: "https://lodash.com" },
          { type: "vcs", url: "https://github.com/lodash/lodash.git" },
        ],
        author: "Legacy Author",
        authors: [{ name: "Lodash Author", email: "author@lodash.com" }],
        publisher: "OpenJS Foundation",
        maintainers: [{ name: "Lodash Maintainer" }],
        tags: ["utility", "js"],
        licenses: [{ license: { id: "MIT" } }],
      },
    ],
    dependencies: [
      {
        ref: "pkg:generic/demo-app@1.0.0",
        dependsOn: ["pkg:npm/lodash@4.17.21"],
      },
      { ref: "pkg:npm/lodash@4.17.21", dependsOn: [] },
    ],
    formulation: [
      {
        services: [
          {
            "bom-ref": "urn:example:service:api",
            name: "api-service",
            properties: [{ name: "cdx:service:httpMethod", value: "GET" }],
          },
        ],
        workflows: [
          {
            "bom-ref": "urn:example:workflow:build",
            name: "build-workflow",
            tasks: [
              {
                "bom-ref": "urn:example:task:build",
                name: "build-task",
                properties: [
                  {
                    name: "cdx:github:workflow:hasWritePermissions",
                    value: "true",
                  },
                ],
              },
            ],
          },
        ],
      },
    ],
  };
}

function minimalBom() {
  return {
    bomFormat: "CycloneDX",
    specVersion: 1.7,
    metadata: {
      timestamp: "2024-02-02T00:00:00Z",
      component: {
        type: "application",
        name: "demo-app",
        version: "1.0.0",
        purl: "pkg:generic/demo-app@1.0.0",
        "bom-ref": "pkg:generic/demo-app@1.0.0",
      },
    },
    components: [
      {
        type: "library",
        name: "left-pad",
        version: "1.3.0",
        purl: "pkg:npm/left-pad@1.3.0",
        "bom-ref": "pkg:npm/left-pad@1.3.0",
      },
    ],
    dependencies: [
      {
        ref: "pkg:generic/demo-app@1.0.0",
        dependsOn: ["pkg:npm/left-pad@1.3.0"],
      },
      { ref: "pkg:npm/left-pad@1.3.0", dependsOn: [] },
    ],
  };
}

function getExtensionPropertyMap(spdxElement) {
  const propertyMap = new Map();
  for (const extension of spdxElement?.extension || []) {
    for (const entry of extension?.extension_cdxProperty || []) {
      propertyMap.set(
        entry.extension_cdxPropName,
        entry.extension_cdxPropValue,
      );
    }
  }
  return propertyMap;
}

describe("convertCycloneDxToSpdx", () => {
  it("converts a CycloneDX BOM into SPDX 3.0.1 JSON-LD", () => {
    const spdxJson = convertCycloneDxToSpdx(sampleBom(), {
      projectName: "demo-app",
    });
    assert.strictEqual(spdxJson["@context"], SPDX_JSONLD_CONTEXT);
    assert.ok(Array.isArray(spdxJson["@graph"]));
    assert.ok(
      spdxJson["@graph"].some((element) => element.type === "SpdxDocument"),
    );
    assert.ok(
      spdxJson["@graph"].some((element) => element.type === "Relationship"),
    );
    // createdBy names an Agent element of the same document, not a bare URL.
    const createdBy = spdxJson["@graph"][0].createdBy;
    assert.strictEqual(createdBy.length, 1);
    const agent = spdxJson["@graph"].find(
      (element) => element.spdxId === createdBy[0],
    );
    assert.strictEqual(agent?.type, "SoftwareAgent");
    assert.strictEqual(agent.name, "cdxgen");
    assert.deepStrictEqual(agent.externalRef[0].locator, [
      "https://github.com/cdxgen/cdxgen",
    ]);
  });

  it("produces an export accepted by the bundled validator", () => {
    const spdxJson = convertCycloneDxToSpdx(sampleBom(), {
      projectName: "demo-app",
    });
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("maps the CycloneDX component type onto software_primaryPurpose", () => {
    const bom = sampleBom();
    bom.components = [
      {
        type: "library",
        name: "lodash",
        version: "4.17.21",
        "bom-ref": "pkg:npm/lodash@4.17.21",
      },
      {
        type: "framework",
        name: "next",
        version: "14.0.0",
        "bom-ref": "pkg:npm/next@14.0.0",
      },
      {
        type: "operating-system",
        name: "alpine-baselayout",
        version: "3.4.0",
        "bom-ref": "pkg:apk/alpine/alpine-baselayout@3.4.0",
      },
      {
        type: "device-driver",
        name: "usb-driver",
        version: "1.0",
        "bom-ref": "pkg:generic/usb-driver@1.0",
      },
      {
        type: "cryptographic-asset",
        name: "rsa-key-2048",
        version: "1.0",
        "bom-ref": "pkg:generic/rsa-key-2048@1.0",
      },
    ];
    const spdxJson = convertCycloneDxToSpdx(bom, { projectName: "demo-app" });
    const purposeOf = {};
    const extensionTypeOf = {};
    for (const element of spdxJson["@graph"]) {
      if (element.type === "software_Package") {
        purposeOf[element.name] = element.software_primaryPurpose;
        const extensions = element.extension || [];
        for (const extension of extensions) {
          for (const property of extension.extension_cdxProperty || []) {
            if (property.extension_cdxPropName === "componentType") {
              extensionTypeOf[element.name] = property.extension_cdxPropValue;
            }
          }
        }
      }
    }
    assert.strictEqual(purposeOf.lodash, "library");
    assert.strictEqual(purposeOf.next, "framework");
    assert.strictEqual(purposeOf["alpine-baselayout"], "operatingSystem");
    assert.strictEqual(purposeOf["usb-driver"], "deviceDriver");
    // A type with no SPDX purpose keeps the document schema-valid and the
    // original type travels in the extension.
    assert.strictEqual(purposeOf["rsa-key-2048"], undefined);
    assert.strictEqual(extensionTypeOf["rsa-key-2048"], "cryptographic-asset");
    assert.strictEqual(extensionTypeOf.lodash, "library");
  });

  it("exports a BOM with no components as a valid empty SPDX document", () => {
    const bom = {
      bomFormat: "CycloneDX",
      specVersion: 1.6,
      serialNumber: "urn:uuid:1b671687-395b-41f5-a30f-a58921a69b79",
      version: 1,
      metadata: { timestamp: "2024-02-02T00:00:00Z" },
    };
    const spdxJson = convertCycloneDxToSpdx(bom, { projectName: "demo-app" });
    assert.ok(spdxJson, "the conversion still produces a document");
    const document = spdxJson["@graph"].find(
      (element) => element.type === "SpdxDocument",
    );
    assert.ok(document, "the document is present");
    assert.deepStrictEqual(document.element, [], "no elements are listed");
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("converts CycloneDX 1.6 BOMs to valid SPDX 3.0.1 JSON-LD", () => {
    const bom16 = sampleBom();
    bom16.specVersion = 1.6;
    const spdxJson = convertCycloneDxToSpdx(bom16, {
      projectName: "demo-app",
    });
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("converts CycloneDX 1.7 BOMs to valid SPDX 3.0.1 JSON-LD", () => {
    const bom17 = sampleBom();
    bom17.specVersion = 1.7;
    const spdxJson = convertCycloneDxToSpdx(bom17, {
      projectName: "demo-app",
    });
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("preserves advanced CycloneDX data in SPDX extension fields", () => {
    const spdxJson = convertCycloneDxToSpdx(sampleBom(), {
      projectName: "demo-app",
    });
    const packageElement = spdxJson["@graph"].find(
      (element) => element.software_packageUrl === "pkg:npm/lodash@4.17.21",
    );
    assert.ok(packageElement);
    assert.ok(Array.isArray(packageElement.externalRef));
    assert.strictEqual(
      packageElement.externalRef[0].externalRefType,
      "altWebPage",
    );
    const packageExtensionProperties = getExtensionPropertyMap(packageElement);
    assert.strictEqual(
      packageElement.extension[0].type,
      "extension_CdxPropertiesExtension",
    );
    assert.strictEqual(
      packageExtensionProperties.get("properties.cdx:npm:hasInstallScript"),
      "true",
    );
    assert.strictEqual(
      packageExtensionProperties.get("hashes"),
      '[{"algorithm":"SHA-256","hashValue":"abc123","normalizedAlgorithm":"sha256"},{"algorithm":"BLAKE2s","hashValue":"def456"}]',
    );
    assert.strictEqual(
      packageExtensionProperties.get("author"),
      "Legacy Author",
    );
    assert.strictEqual(
      packageExtensionProperties.get("authors"),
      '[{"name":"Lodash Author","email":"author@lodash.com"}]',
    );
    assert.strictEqual(
      packageExtensionProperties.get("publisher"),
      "OpenJS Foundation",
    );
    assert.strictEqual(
      packageExtensionProperties.get("maintainers"),
      '[{"name":"Lodash Maintainer"}]',
    );
    assert.strictEqual(
      packageExtensionProperties.get("tags"),
      '["utility","js"]',
    );
    assert.strictEqual(
      packageExtensionProperties.get("licenses"),
      '[{"license":{"id":"MIT"}}]',
    );
    const documentElement = spdxJson["@graph"].find(
      (element) => element.type === "SpdxDocument",
    );
    assert.ok(documentElement);
    const documentExtensionProperties =
      getExtensionPropertyMap(documentElement);
    assert.strictEqual(
      documentElement.profileConformance.includes("extension"),
      true,
    );
    assert.strictEqual(
      documentExtensionProperties.get(
        "metadataProperties.cdx:bom:componentTypes",
      ),
      "library",
    );
    assert.strictEqual(
      documentExtensionProperties.get("formulation"),
      JSON.stringify(sampleBom().formulation),
    );
  });

  it("preserves MCP services and community skill components in SPDX export extensions", () => {
    const bom = sampleBom();
    bom.services = [
      {
        "bom-ref": "urn:service:mcp:remoteDocs:configured",
        name: "remoteDocs",
        endpoints: ["https://docs.example.com/mcp"],
        properties: [
          { name: "cdx:mcp:inventorySource", value: "config-file" },
          { name: "cdx:mcp:configFormat", value: "opencode" },
          { name: "cdx:mcp:authPosture", value: "oauth" },
        ],
      },
    ];
    bom.formulation[0].components = [
      {
        type: "file",
        name: "SKILL.md",
        "bom-ref": "file:/repo/.opencode/skills/git-release/SKILL.md",
        properties: [
          { name: "cdx:file:kind", value: "skill-file" },
          { name: "cdx:skill:name", value: "git-release" },
          {
            name: "cdx:skill:description",
            value: "Prepare consistent releases",
          },
        ],
      },
    ];

    const spdxJson = convertCycloneDxToSpdx(bom, {
      projectName: "demo-app",
    });
    const documentElement = spdxJson["@graph"].find(
      (element) => element.type === "SpdxDocument",
    );
    assert.ok(documentElement);
    const documentExtensionProperties =
      getExtensionPropertyMap(documentElement);
    assert.strictEqual(
      documentExtensionProperties.get("services"),
      JSON.stringify(bom.services),
    );
    const serviceElement = spdxJson["@graph"].find(
      (element) =>
        getExtensionPropertyMap(element).get("bomRef") ===
        "urn:service:mcp:remoteDocs:configured",
    );
    assert.ok(
      serviceElement,
      "expected synthetic SPDX element for MCP service",
    );
    assert.strictEqual(
      getExtensionPropertyMap(serviceElement).get(
        "properties.cdx:mcp:inventorySource",
      ),
      "config-file",
    );
    const skillElement = spdxJson["@graph"].find(
      (element) =>
        getExtensionPropertyMap(element).get("bomRef") ===
        "file:/repo/.opencode/skills/git-release/SKILL.md",
    );
    assert.ok(skillElement, "expected SPDX element for skill file component");
    assert.strictEqual(
      getExtensionPropertyMap(skillElement).get("properties.cdx:skill:name"),
      "git-release",
    );
  });

  it("preserves AI services and machine-learning-model properties in SPDX export extensions", () => {
    const bom = sampleBom();
    bom.services = [
      {
        "bom-ref": "urn:service:ai:openai:OpenAI-API",
        group: "openai",
        name: "OpenAI API",
        endpoints: ["https://api.openai.com/v1/responses"],
        properties: [
          { name: "cdx:ai:kind", value: "inference-service" },
          { name: "cdx:ai:modelId", value: "gpt-4o-mini" },
        ],
      },
    ];
    bom.components.push({
      "bom-ref": "urn:cdx:ai:model:openai:gpt-4o-mini",
      type: "machine-learning-model",
      group: "openai",
      name: "gpt-4o-mini",
      properties: [
        { name: "cdx:ai:provider", value: "openai" },
        { name: "cdx:ai:source", value: "source-code-analysis" },
      ],
    });

    const spdxJson = convertCycloneDxToSpdx(bom, {
      projectName: "demo-app",
    });
    const aiServiceElement = spdxJson["@graph"].find(
      (element) =>
        getExtensionPropertyMap(element).get("bomRef") ===
        "urn:service:ai:openai:OpenAI-API",
    );
    const aiModelElement = spdxJson["@graph"].find(
      (element) =>
        getExtensionPropertyMap(element).get("bomRef") ===
        "urn:cdx:ai:model:openai:gpt-4o-mini",
    );

    assert.ok(aiServiceElement, "expected SPDX element for AI service");
    assert.ok(aiModelElement, "expected SPDX element for AI model component");
    assert.strictEqual(
      getExtensionPropertyMap(aiServiceElement).get(
        "properties.cdx:ai:modelId",
      ),
      "gpt-4o-mini",
    );
    assert.strictEqual(
      getExtensionPropertyMap(aiModelElement).get("properties.cdx:ai:provider"),
      "openai",
    );
  });

  it("omits document-level SPDX extensions while package-level metadata still enables the extension profile", () => {
    const spdxJson = convertCycloneDxToSpdx(minimalBom(), {
      projectName: "demo-app",
    });
    const packageElement = spdxJson["@graph"].find(
      (element) => element.software_packageUrl === "pkg:npm/left-pad@1.3.0",
    );
    const documentElement = spdxJson["@graph"].find(
      (element) => element.type === "SpdxDocument",
    );
    assert.ok(packageElement);
    assert.ok(documentElement);
    assert.strictEqual(documentElement.extension, undefined);
    assert.strictEqual(
      documentElement.profileConformance.includes("extension"),
      true,
    );
    assert.strictEqual(
      getExtensionPropertyMap(packageElement).get("bomRef"),
      "pkg:npm/left-pad@1.3.0",
    );
  });

  it("uses component bom-ref as document name fallback before version", () => {
    const bom = sampleBom();
    delete bom.metadata.component.name;
    const spdxJson = convertCycloneDxToSpdx(bom);
    const documentElement = spdxJson["@graph"].find(
      (element) => element.type === "SpdxDocument",
    );
    assert.ok(documentElement);
    assert.strictEqual(documentElement.name, "pkg:generic/demo-app@1.0.0");
  });

  it("bounds the namespace derived from the serial number or root component name", () => {
    const documentIdFor = (bom) =>
      convertCycloneDxToSpdx(bom)["@graph"].find(
        (element) => element.type === "SpdxDocument",
      ).spdxId;
    assert.strictEqual(
      documentIdFor(sampleBom()),
      "urn:cdxgen:spdx:1b671687-395b-41f5-a30f-a58921a69b79#SPDXRef-DOCUMENT",
    );
    const shortNameBom = sampleBom();
    delete shortNameBom.serialNumber;
    assert.strictEqual(
      documentIdFor(shortNameBom),
      "urn:cdxgen:spdx:demo-app#SPDXRef-DOCUMENT",
    );
    const longSerialBom = sampleBom();
    longSerialBom.serialNumber = "a".repeat(40000);
    const otherLongSerialBom = sampleBom();
    otherLongSerialBom.serialNumber = `${"a".repeat(39999)}b`;
    const longNameBom = sampleBom();
    delete longNameBom.serialNumber;
    longNameBom.metadata.component.name = "n".repeat(40000);
    for (const bom of [longSerialBom, otherLongSerialBom, longNameBom]) {
      assert.match(
        documentIdFor(bom),
        /^urn:cdxgen:spdx:[0-9a-f]{64}#SPDXRef-DOCUMENT$/u,
      );
      assert.strictEqual(validateSpdx(convertCycloneDxToSpdx(bom)), true);
    }
    assert.notStrictEqual(
      documentIdFor(longSerialBom),
      documentIdFor(otherLongSerialBom),
    );
  });

  it("rejects malformed SPDX exports", () => {
    const spdxJson = convertCycloneDxToSpdx(sampleBom(), {
      projectName: "demo-app",
    });
    spdxJson["@context"] = "https://example.com/not-spdx";
    assert.strictEqual(validateSpdx(spdxJson), false);
  });

  it("rejects SPDX relationships with non-string from references", () => {
    const spdxJson = convertCycloneDxToSpdx(sampleBom(), {
      projectName: "demo-app",
    });
    const relationship = spdxJson["@graph"].find(
      (element) => element.type === "Relationship",
    );
    relationship.from = [relationship.from];
    assert.strictEqual(validateSpdx(spdxJson), false);
  });

  it("rejects SPDX exports with malformed extension entries", () => {
    const spdxJson = convertCycloneDxToSpdx(sampleBom(), {
      projectName: "demo-app",
    });
    const packageElement = spdxJson["@graph"].find(
      (element) => element.software_packageUrl === "pkg:npm/lodash@4.17.21",
    );
    delete packageElement.extension[0].type;
    assert.strictEqual(validateSpdx(spdxJson), false);
  });

  it("uses the official JSON-LD compact extension terms", () => {
    const spdxJson = convertCycloneDxToSpdx(sampleBom(), {
      projectName: "demo-app",
    });
    const documentElement = spdxJson["@graph"].find(
      (element) => element.type === "SpdxDocument",
    );
    assert.ok(documentElement);
    assert.strictEqual(
      documentElement.extension[0].type,
      "extension_CdxPropertiesExtension",
    );
    assert.strictEqual(
      documentElement.extension[0].extension_cdxProperty[0].type,
      "extension_CdxPropertyEntry",
    );
    assert.strictEqual(
      typeof documentElement.extension[0].extension_cdxProperty[0]
        .extension_cdxPropName,
      "string",
    );
    assert.strictEqual(
      typeof documentElement.extension[0].extension_cdxProperty[0]
        .extension_cdxPropValue,
      "string",
    );
  });
});

describe("CycloneDX-to-SPDX with introspection surface", () => {
  it("converts a BOM carrying introspection properties and annotations", () => {
    const bom = sampleBom();
    bom.metadata.properties.push(
      { name: "cdx:introspection:schemaVersion", value: "1.0" },
      { name: "cdx:introspection:tier", value: "manifest" },
      { name: "cdx:introspection:score", value: "55" },
      { name: "cdx:introspection:confidence", value: "medium" },
      { name: "cdx:introspection:ledgerComplete", value: "true" },
      { name: "cdx:introspection:ecosystem:dart:tier", value: "manifest" },
      { name: "cdx:introspection:ecosystem:dart:score", value: "55" },
      { name: "cdx:introspection:remediationCount", value: "1" },
    );
    bom.annotations = [
      {
        subjects: [bom.serialNumber],
        annotator: { component: { type: "application", name: "cdxgen" } },
        timestamp: "2026-08-30T00:00:00Z",
        text: "Build introspection: overall manifest (55/100), confidence medium; 1 remediation(s) ranked.",
      },
    ];
    const spdxJson = convertCycloneDxToSpdx(bom, { projectName: "demo-app" });
    assert.ok(spdxJson["@graph"], "the SPDX document is produced");
    assert.strictEqual(validateSpdx(spdxJson), true);
  });
});

// The three packages of the lab in cdxgen/cdxgen#5102, as cdxgen writes them
// into CycloneDX from their package-lock.json license fields.
function licenseLabBom() {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    serialNumber: "urn:uuid:5b0a3a8e-4f4e-4f43-9f3c-1f7b2f0c5102",
    version: 1,
    metadata: {
      timestamp: "2026-12-18T10:00:00Z",
      component: {
        type: "application",
        name: "spdx-licence-lab",
        version: "0.0.0",
        "bom-ref": "pkg:npm/spdx-licence-lab@0.0.0",
        purl: "pkg:npm/spdx-licence-lab@0.0.0",
      },
    },
    components: [
      {
        type: "library",
        name: "JSONStream",
        version: "1.3.5",
        "bom-ref": "pkg:npm/JSONStream@1.3.5",
        purl: "pkg:npm/JSONStream@1.3.5",
        licenses: [{ expression: "MIT OR Apache-2.0" }],
      },
      {
        type: "library",
        name: "jsonparse",
        version: "1.3.1",
        "bom-ref": "pkg:npm/jsonparse@1.3.1",
        purl: "pkg:npm/jsonparse@1.3.1",
        licenses: [{ license: { id: "MIT" } }],
      },
      {
        type: "library",
        name: "through",
        version: "2.3.8",
        "bom-ref": "pkg:npm/through@2.3.8",
        purl: "pkg:npm/through@2.3.8",
        licenses: [{ license: { id: "MIT" } }],
      },
    ],
    dependencies: [
      {
        ref: "pkg:npm/spdx-licence-lab@0.0.0",
        dependsOn: ["pkg:npm/JSONStream@1.3.5"],
      },
      {
        ref: "pkg:npm/JSONStream@1.3.5",
        dependsOn: ["pkg:npm/jsonparse@1.3.1", "pkg:npm/through@2.3.8"],
      },
    ],
  };
}

function licensesByPackage(spdxJson) {
  const byId = new Map(
    spdxJson["@graph"].map((element) => [element.spdxId, element]),
  );
  const result = {};
  for (const element of spdxJson["@graph"]) {
    if (
      element.type !== "Relationship" ||
      element.relationshipType === "dependsOn"
    ) {
      continue;
    }
    const name = byId.get(element.from).name;
    result[name] = result[name] || {};
    result[name][element.relationshipType] = element.to.map(
      (id) => byId.get(id).simplelicensing_licenseExpression,
    );
  }
  return result;
}

describe("SPDX 3.0.1 licensing", () => {
  it("writes component licenses as LicenseExpression elements with hasDeclaredLicense relationships", () => {
    const spdxJson = convertCycloneDxToSpdx(licenseLabBom());
    assert.deepStrictEqual(licensesByPackage(spdxJson), {
      JSONStream: { hasDeclaredLicense: ["MIT OR Apache-2.0"] },
      jsonparse: { hasDeclaredLicense: ["MIT"] },
      through: { hasDeclaredLicense: ["MIT"] },
    });
    const expressions = spdxJson["@graph"].filter(
      (element) => element.type === "simplelicensing_LicenseExpression",
    );
    // One element per distinct expression, shared by the packages.
    assert.deepStrictEqual(
      expressions.map((element) => element.simplelicensing_licenseExpression),
      ["MIT OR Apache-2.0", "MIT"],
    );
    const documentElement = spdxJson["@graph"].find(
      (element) => element.type === "SpdxDocument",
    );
    assert.ok(documentElement.profileConformance.includes("simpleLicensing"));
    for (const expression of expressions) {
      assert.ok(documentElement.element.includes(expression.spdxId));
    }
    // The CycloneDX licenses stay in the extension as well.
    const jsonparse = spdxJson["@graph"].find(
      (element) => element.name === "jsonparse",
    );
    assert.strictEqual(
      getExtensionPropertyMap(jsonparse).get("licenses"),
      '[{"license":{"id":"MIT"}}]',
    );
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("uses hasConcludedLicense for licenses acknowledged as concluded", () => {
    const bom = licenseLabBom();
    bom.components[0].licenses = [
      {
        expression: "Apache-2.0 WITH LLVM-exception",
        acknowledgement: "concluded",
      },
    ];
    bom.components[1].licenses = [
      { license: { id: "Apache-2.0", acknowledgement: "declared" } },
      { license: { id: "MIT", acknowledgement: "concluded" } },
    ];
    const spdxJson = convertCycloneDxToSpdx(bom);
    const licenses = licensesByPackage(spdxJson);
    assert.deepStrictEqual(licenses.JSONStream, {
      hasConcludedLicense: ["Apache-2.0 WITH LLVM-exception"],
    });
    assert.deepStrictEqual(licenses.jsonparse, {
      hasDeclaredLicense: ["Apache-2.0"],
      hasConcludedLicense: ["MIT"],
    });
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("never writes a license name or an invalid expression as an SPDX license id", () => {
    const bom = licenseLabBom();
    bom.components[0].licenses = [{ expression: "MIT/X11" }];
    bom.components[1].licenses = [{ license: { name: "BSD License" } }];
    bom.components[2].licenses = [{ license: { name: "MIT" } }];
    const spdxJson = convertCycloneDxToSpdx(bom);
    assert.deepStrictEqual(licensesByPackage(spdxJson), {
      JSONStream: { hasDeclaredLicense: ["LicenseRef-MIT-X11"] },
      jsonparse: { hasDeclaredLicense: ["LicenseRef-BSD-License"] },
      through: { hasDeclaredLicense: ["LicenseRef-MIT"] },
    });
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("writes no license element for a BOM without licenses", () => {
    const spdxJson = convertCycloneDxToSpdx(minimalBom());
    assert.ok(
      !spdxJson["@graph"].some((element) =>
        element.type.startsWith("simplelicensing_"),
      ),
    );
    const documentElement = spdxJson["@graph"].find(
      (element) => element.type === "SpdxDocument",
    );
    assert.ok(!documentElement.profileConformance.includes("simpleLicensing"));
  });

  it("rejects a license relationship that points to a package", () => {
    const spdxJson = convertCycloneDxToSpdx(licenseLabBom());
    const relationship = spdxJson["@graph"].find(
      (element) => element.relationshipType === "hasDeclaredLicense",
    );
    relationship.to = [relationship.from];
    assert.strictEqual(validateSpdx(spdxJson), false);
  });

  it("rejects license elements without the simpleLicensing profile", () => {
    const spdxJson = convertCycloneDxToSpdx(licenseLabBom());
    const documentElement = spdxJson["@graph"].find(
      (element) => element.type === "SpdxDocument",
    );
    documentElement.profileConformance =
      documentElement.profileConformance.filter(
        (profile) => profile !== "simpleLicensing",
      );
    assert.strictEqual(validateSpdx(spdxJson), false);
  });
});

describe("SPDX 3.0.1 conformance of the export", () => {
  it("writes created in the SPDX DateTime format", () => {
    const bom = sampleBom();
    bom.metadata.timestamp = "2026-12-19T10:15:30.123+03:00";
    const spdxJson = convertCycloneDxToSpdx(bom);
    assert.strictEqual(spdxJson["@graph"][0].created, "2026-12-19T07:15:30Z");
    assert.strictEqual(validateSpdx(spdxJson), true);
    bom.metadata.timestamp = "not a timestamp";
    assert.match(
      convertCycloneDxToSpdx(bom)["@graph"][0].created,
      /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/u,
    );
  });

  it("gives components whose bom-refs encode alike distinct spdxIds", () => {
    const bom = minimalBom();
    bom.components = [
      {
        type: "library",
        name: "acme-plus",
        version: "1.0.0+build.1",
        "bom-ref": "pkg:npm/acme-plus@1.0.0+build.1",
      },
      {
        type: "library",
        name: "acme-plus",
        version: "1.0.0-build.1",
        "bom-ref": "pkg:npm/acme-plus@1.0.0-build.1",
      },
    ];
    bom.dependencies = [
      {
        ref: "pkg:generic/demo-app@1.0.0",
        dependsOn: [
          "pkg:npm/acme-plus@1.0.0+build.1",
          "pkg:npm/acme-plus@1.0.0-build.1",
        ],
      },
    ];
    const spdxJson = convertCycloneDxToSpdx(bom);
    const ids = spdxJson["@graph"]
      .map((element) => element.spdxId)
      .filter(Boolean);
    assert.strictEqual(new Set(ids).size, ids.length);
    const versions = spdxJson["@graph"]
      .filter((element) => element.name === "acme-plus")
      .map((element) => element.software_packageVersion);
    assert.deepStrictEqual(versions, ["1.0.0+build.1", "1.0.0-build.1"]);
    const relationship = spdxJson["@graph"].find(
      (element) => element.relationshipType === "dependsOn",
    );
    assert.strictEqual(new Set(relationship.to).size, 2);
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("maps CycloneDX hash algorithms onto the SPDX 3.0.1 HashAlgorithm vocabulary", () => {
    const bom = minimalBom();
    bom.components[0].hashes = [
      { alg: "SHA-256", content: "aa" },
      { alg: "SHA3-256", content: "bb" },
      { alg: "BLAKE2b-512", content: "cc" },
      { alg: "Streebog-256", content: "dd" },
    ];
    const spdxJson = convertCycloneDxToSpdx(bom);
    const leftPad = spdxJson["@graph"].find(
      (element) => element.name === "left-pad",
    );
    assert.deepStrictEqual(leftPad.verifiedUsing, [
      { type: "Hash", algorithm: "sha256", hashValue: "aa" },
      { type: "Hash", algorithm: "sha3_256", hashValue: "bb" },
      { type: "Hash", algorithm: "blake2b512", hashValue: "cc" },
      {
        type: "Hash",
        algorithm: "other",
        hashValue: "dd",
        comment: "Streebog-256",
      },
    ]);
  });

  it("takes software_homePage only from a website reference", () => {
    const bom = minimalBom();
    bom.components[0].externalReferences = [
      {
        type: "distribution",
        url: "https://registry.example.com/left-pad.tgz",
      },
      { type: "documentation", url: "https://docs.example.com/left-pad" },
    ];
    const leftPad = convertCycloneDxToSpdx(bom)["@graph"].find(
      (element) => element.name === "left-pad",
    );
    assert.strictEqual(leftPad.software_homePage, undefined);
    assert.strictEqual(
      leftPad.software_downloadLocation,
      "https://registry.example.com/left-pad.tgz",
    );
    bom.components[0].externalReferences.push({
      type: "website",
      url: "https://left-pad.example.com",
    });
    assert.strictEqual(
      convertCycloneDxToSpdx(bom)["@graph"].find(
        (element) => element.name === "left-pad",
      ).software_homePage,
      "https://left-pad.example.com",
    );
  });

  it("records a CPE as an externalIdentifier", () => {
    const bom = minimalBom();
    bom.components[0].cpe = "cpe:2.3:a:example:left-pad:1.3.0:*:*:*:*:*:*:*";
    bom.metadata.component.cpe = "cpe:/a:example:demo-app:1.0.0";
    const graph = convertCycloneDxToSpdx(bom)["@graph"];
    assert.deepStrictEqual(
      graph.find((element) => element.name === "left-pad").externalIdentifier,
      [
        {
          type: "ExternalIdentifier",
          externalIdentifierType: "cpe23",
          identifier: "cpe:2.3:a:example:left-pad:1.3.0:*:*:*:*:*:*:*",
        },
      ],
    );
    assert.strictEqual(
      graph.find(
        (element) =>
          element.type === "software_Package" && element.name === "demo-app",
      ).externalIdentifier[0].externalIdentifierType,
      "cpe22",
    );
  });

  it("records the CycloneDX supplier as an Organization in suppliedBy", () => {
    const bom = minimalBom();
    bom.components.push({
      type: "library",
      name: "right-pad",
      version: "1.0.0",
      "bom-ref": "pkg:npm/right-pad@1.0.0",
      supplier: { name: "Example Packages Ltd" },
    });
    bom.components[0].supplier = {
      name: "Example Packages Ltd",
      url: ["https://packages.example.com"],
    };
    const spdxJson = convertCycloneDxToSpdx(bom);
    const organizations = spdxJson["@graph"].filter(
      (element) => element.type === "Organization",
    );
    assert.strictEqual(organizations.length, 1);
    assert.strictEqual(organizations[0].name, "Example Packages Ltd");
    assert.deepStrictEqual(organizations[0].externalRef[0].locator, [
      "https://packages.example.com",
    ]);
    for (const name of ["left-pad", "right-pad"]) {
      assert.strictEqual(
        spdxJson["@graph"].find((element) => element.name === name).suppliedBy,
        organizations[0].spdxId,
      );
    }
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("exports nested components and records them with contains", () => {
    const bom = minimalBom();
    const before = convertCycloneDxToSpdx(minimalBom());
    bom.metadata.component.components = [
      {
        type: "application",
        name: "demo-worker",
        version: "1.0.0",
        "bom-ref": "pkg:generic/demo-worker@1.0.0",
      },
    ];
    bom.components[0].components = [
      {
        type: "library",
        name: "left-pad-vendored",
        version: "0.1.0",
        "bom-ref": "pkg:npm/left-pad-vendored@0.1.0",
        components: [
          {
            type: "file",
            name: "index.js",
            "bom-ref": "file:left-pad-vendored/index.js",
          },
        ],
      },
    ];
    bom.dependencies.push({
      ref: "pkg:generic/demo-worker@1.0.0",
      dependsOn: ["pkg:npm/left-pad@1.3.0"],
    });
    const spdxJson = convertCycloneDxToSpdx(bom);
    const graph = spdxJson["@graph"];
    const elementOf = (name) =>
      graph.find(
        (element) =>
          element.type?.startsWith("software_") && element.name === name,
      );
    for (const name of ["demo-worker", "left-pad-vendored", "index.js"]) {
      assert.ok(elementOf(name), `expected an SPDX element for ${name}`);
    }
    const idOf = (name) => elementOf(name).spdxId;
    const containsTo = (name) =>
      graph.find(
        (element) =>
          element.relationshipType === "contains" &&
          element.from === idOf(name),
      )?.to;
    assert.deepStrictEqual(containsTo("demo-app"), [idOf("demo-worker")]);
    assert.deepStrictEqual(containsTo("left-pad"), [idOf("left-pad-vendored")]);
    assert.deepStrictEqual(containsTo("left-pad-vendored"), [idOf("index.js")]);
    assert.ok(
      graph.some(
        (element) =>
          element.relationshipType === "dependsOn" &&
          element.from === idOf("demo-worker") &&
          element.to.includes(idOf("left-pad")),
      ),
    );
    // The top-level components keep the ids they had without nesting.
    assert.strictEqual(
      idOf("left-pad"),
      before["@graph"].find(
        (element) =>
          element.type === "software_Package" && element.name === "left-pad",
      ).spdxId,
    );
    assert.strictEqual(validateSpdx(spdxJson), true);
  });
});
