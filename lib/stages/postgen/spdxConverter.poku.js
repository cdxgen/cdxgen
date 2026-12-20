import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import esmock from "esmock";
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
    // createdUsing names a Tool element of the same document.
    const createdUsing = spdxJson["@graph"][0].createdUsing;
    assert.strictEqual(createdUsing.length, 1);
    const tool = spdxJson["@graph"].find(
      (element) => element.spdxId === createdUsing[0],
    );
    assert.strictEqual(tool?.type, "Tool");
    assert.strictEqual(tool.name, "cdxgen");
    assert.match(tool.comment, /^Version \d+\.\d+\.\d+/u);
  });

  it("names the metadata authors and manufacturer in createdBy and cdxgen in createdUsing", () => {
    const bom = minimalBom();
    bom.metadata.authors = [
      { name: "Jane Builder", email: "jane@example.com" },
      { name: "Otto Tester", phone: "+1 234 567 890" },
    ];
    bom.metadata.author = "Jane Builder";
    bom.metadata.manufacturer = {
      name: "Example Corp",
      url: ["https://example.com"],
    };
    const spdxJson = convertCycloneDxToSpdx(bom, { projectName: "demo-app" });
    const creationInfo = spdxJson["@graph"][0];
    const byId = new Map(
      spdxJson["@graph"].map((element) => [
        element.spdxId || element["@id"],
        element,
      ]),
    );
    const creators = creationInfo.createdBy.map((id) => byId.get(id));
    assert.deepStrictEqual(
      creators.map((creator) => [creator.type, creator.name]),
      [
        ["Person", "Jane Builder"],
        ["Person", "Otto Tester"],
        ["Organization", "Example Corp"],
      ],
    );
    // Only a name is written; an email address or phone number has no SPDX
    // element and can carry secrets.
    for (const creator of creators) {
      assert.strictEqual(creator.email, undefined);
      assert.strictEqual(creator.phone, undefined);
    }
    // The BOM names who created it, so no SoftwareAgent for cdxgen is needed.
    assert.ok(
      !spdxJson["@graph"].some((element) => element.type === "SoftwareAgent"),
    );
    const tools = creationInfo.createdUsing.map((id) => byId.get(id));
    assert.strictEqual(tools.length, 1);
    assert.strictEqual(tools[0].type, "Tool");
    assert.strictEqual(tools[0].name, "cdxgen");
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("does not name cdxgen's default author, and keeps contact details out of names", () => {
    const bom = minimalBom();
    // The --author default names the tool's maintainer, not who created the
    // BOM, so the export falls back to the cdxgen SoftwareAgent.
    bom.metadata.authors = [{ name: "OWASP Foundation" }];
    let spdxJson = convertCycloneDxToSpdx(bom, { projectName: "demo-app" });
    let creator = spdxJson["@graph"].find(
      (element) => element.spdxId === spdxJson["@graph"][0].createdBy[0],
    );
    assert.strictEqual(spdxJson["@graph"][0].createdBy.length, 1);
    assert.strictEqual(creator.type, "SoftwareAgent");
    assert.ok(
      !spdxJson["@graph"].some(
        (element) =>
          element.type === "Person" && element.name === "OWASP Foundation",
      ),
    );
    // The npm parsers write a package.json author as "Name <email> (url)".
    bom.metadata.authors = [];
    bom.components = [
      {
        type: "library",
        name: "left-pad",
        version: "1.3.0",
        purl: "pkg:npm/left-pad@1.3.0",
        "bom-ref": "pkg:npm/left-pad@1.3.0",
        author: "Jane Doe <jane@example.com> (https://jane.example/?token=abc)",
      },
      {
        type: "library",
        name: "anon",
        version: "1.0.0",
        purl: "pkg:npm/anon@1.0.0",
        "bom-ref": "pkg:npm/anon@1.0.0",
        author: "jane@example.com",
      },
    ];
    spdxJson = convertCycloneDxToSpdx(bom, { projectName: "demo-app" });
    const persons = spdxJson["@graph"].filter(
      (element) => element.type === "Person",
    );
    assert.deepStrictEqual(
      persons.map((person) => person.name),
      ["Jane Doe"],
    );
    // The CycloneDX extension keeps the component as it was; no agent
    // element carries the contact details.
    const serialized = JSON.stringify(
      spdxJson["@graph"].filter((element) =>
        ["Person", "Organization", "SoftwareAgent", "Tool"].includes(
          element.type,
        ),
      ),
    );
    assert.ok(!serialized.includes("jane@example.com"));
    assert.ok(!serialized.includes("token=abc"));
    creator = spdxJson["@graph"].find(
      (element) =>
        element.name === "anon" && element.type === "software_Package",
    );
    assert.strictEqual(creator.originatedBy, undefined);
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("defines an Organization for a CDXGEN_SPDX_CREATED_BY plain name", async () => {
    const { convertCycloneDxToSpdx: convertWithCreator } = await esmock(
      "./spdxConverter.js",
      { "../../core/env.js": { CDXGEN_SPDX_CREATED_BY: "Example Corp" } },
    );
    const spdxJson = convertWithCreator(minimalBom(), {
      projectName: "demo-app",
    });
    const creationInfo = spdxJson["@graph"][0];
    const creator = spdxJson["@graph"].find(
      (element) => element.spdxId === creationInfo.createdBy[0],
    );
    assert.strictEqual(creator.type, "Organization");
    assert.strictEqual(creator.name, "Example Corp");
    assert.ok(
      !spdxJson["@graph"].some((element) => element.type === "SoftwareAgent"),
    );
    assert.strictEqual(creationInfo.createdUsing.length, 1);
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("writes an IRI value of CDXGEN_SPDX_CREATED_BY as a reference", async () => {
    const { convertCycloneDxToSpdx: convertWithCreator } = await esmock(
      "./spdxConverter.js",
      {
        "../../core/env.js": {
          CDXGEN_SPDX_CREATED_BY: "https://sbom.example/org#team",
        },
      },
    );
    const spdxJson = convertWithCreator(minimalBom(), {
      projectName: "demo-app",
    });
    assert.deepStrictEqual(spdxJson["@graph"][0].createdBy, [
      "https://sbom.example/org#team",
    ]);
    // The IRI names an Agent defined in another SPDX document, so no
    // SoftwareAgent for cdxgen is defined here either.
    assert.ok(
      !spdxJson["@graph"].some((element) => element.type === "SoftwareAgent"),
    );
    assert.strictEqual(validateSpdx(spdxJson), true);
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
      false,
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
      false,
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

const EDGE_CASE_BOM_FILE = join(
  "test",
  "data",
  "spdx-export",
  "edge-cases.cdx.json",
);

const loadEdgeCaseExport = () =>
  convertCycloneDxToSpdx(JSON.parse(readFileSync(EDGE_CASE_BOM_FILE, "utf-8")));

const elementsOfType = (spdxJson, type) =>
  spdxJson["@graph"].filter((element) => element.type === type);

const packageNamed = (spdxJson, name, version) =>
  spdxJson["@graph"].find(
    (element) =>
      (element.type === "software_Package" ||
        element.type === "software_File") &&
      element.name === name &&
      (version === undefined || element.software_packageVersion === version),
  );

// Relationship type -> license expressions that the package is related to.
const licensesOf = (spdxJson, spdxId) => {
  const expressionById = new Map(
    elementsOfType(spdxJson, "simplelicensing_LicenseExpression").map(
      (element) => [element.spdxId, element.simplelicensing_licenseExpression],
    ),
  );
  const result = {};
  for (const relationship of elementsOfType(spdxJson, "Relationship")) {
    if (
      relationship.from !== spdxId ||
      !relationship.relationshipType.endsWith("License")
    ) {
      continue;
    }
    result[relationship.relationshipType] = relationship.to.map((id) =>
      expressionById.get(id),
    );
  }
  return result;
};

const relatedIds = (spdxJson, from, relationshipType) =>
  elementsOfType(spdxJson, "Relationship")
    .filter(
      (relationship) =>
        relationship.from === from &&
        relationship.relationshipType === relationshipType,
    )
    .flatMap((relationship) => relationship.to);

describe("SPDX 3.0.1 export of the edge-case fixture", () => {
  it("is a valid export that declares the simpleLicensing profile", () => {
    const spdxJson = loadEdgeCaseExport();
    assert.strictEqual(validateSpdx(spdxJson), true);
    const document = elementsOfType(spdxJson, "SpdxDocument")[0];
    assert.deepStrictEqual(document.profileConformance, [
      "core",
      "software",
      "simpleLicensing",
    ]);
    const ids = spdxJson["@graph"].map(
      (element) => element.spdxId || element["@id"],
    );
    assert.strictEqual(new Set(ids).size, ids.length);
    // Every element the document lists is defined in the graph.
    const defined = new Set(ids);
    for (const id of document.element) {
      assert.ok(defined.has(id), id);
    }
  });

  it("reads a timestamp without an offset as UTC and drops the fraction", () => {
    assert.strictEqual(
      loadEdgeCaseExport()["@graph"][0].created,
      "2025-06-30T23:59:59Z",
    );
  });

  it("maps valid expressions, ids and acknowledgements", () => {
    const spdxJson = loadEdgeCaseExport();
    const licenses = (name) =>
      licensesOf(spdxJson, packageNamed(spdxJson, name).spdxId);
    assert.deepStrictEqual(licenses("dual"), {
      hasDeclaredLicense: ["(MIT OR Apache-2.0) AND BSD-3-Clause"],
    });
    // Lower-case operators and ids come out in the SPDX License List case.
    assert.deepStrictEqual(licenses("workspace-member"), {
      hasDeclaredLicense: ["MIT OR Apache-2.0"],
    });
    // A license exception id on its own is not a license.
    assert.deepStrictEqual(licenses("mixed-ack"), {
      hasDeclaredLicense: ["Apache-2.0", "LicenseRef-Classpath-exception-2.0"],
      hasConcludedLicense: ["GPL-2.0-only"],
    });
    assert.deepStrictEqual(licenses("with-exception"), {
      hasConcludedLicense: ["GPL-2.0-only WITH Classpath-exception-2.0"],
    });
    // The top-level copy of a component that is also nested carries the license.
    assert.deepStrictEqual(licenses("shared-util"), {
      hasDeclaredLicense: ["ISC"],
    });
    // NOASSERTION is not a license.
    assert.deepStrictEqual(licenses("spdx-edge-app"), {});
    // A choice the generator already folded into one expression stays one
    // hasDeclaredLicense relationship.
    assert.deepStrictEqual(licenses("maven-choice"), {
      hasDeclaredLicense: ["EPL-1.0 OR LGPL-2.1-only"],
    });
    // RubyGems leaves how several licenses combine undefined, so the
    // generator keeps one entry per license and the export reads as AND,
    // which is the only reading the input supports. A license the evidence
    // section detected joins them, and one the component already declares
    // is not repeated.
    assert.deepStrictEqual(licenses("gem-undecided"), {
      hasDeclaredLicense: ["BSD-2-Clause", "Ruby", "MIT"],
    });
  });

  it("never writes free text, invalid expressions or unlisted ids as SPDX ids", () => {
    const spdxJson = loadEdgeCaseExport();
    const licenses = (name) =>
      licensesOf(spdxJson, packageNamed(spdxJson, name).spdxId)
        .hasDeclaredLicense;
    assert.deepStrictEqual(licenses("bad-expressions"), ["LicenseRef-MIT-X11"]);
    assert.deepStrictEqual(licenses("bad-expressions-2"), [
      "LicenseRef-Apache-2.0",
    ]);
    assert.deepStrictEqual(licenses("unlisted-id"), [
      "LicenseRef-NOT-ON-THE-LIST",
    ]);
    assert.deepStrictEqual(licenses("explicit-ref"), [
      "LicenseRef-Acme-Commercial-EULA OR MIT",
    ]);
    // "Acme Commercial EULA" would become the reference the input already uses,
    // and its lower-case spelling is another name, so both get a suffix. A
    // license with only a URL has nothing to map.
    const freeText = licenses("free-text");
    assert.strictEqual(freeText.length, 3);
    assert.match(
      freeText[0],
      /^LicenseRef-Acme-Commercial-EULA-[0-9a-f]{12}$/u,
    );
    assert.match(
      freeText[1],
      /^LicenseRef-acme-commercial-eula-[0-9a-f]{12}$/u,
    );
    assert.strictEqual(freeText[2], "LicenseRef-Logo-artwork");
    assert.strictEqual(new Set(freeText).size, 3);
  });

  it("records decoded license text only for text content", () => {
    const spdxJson = loadEdgeCaseExport();
    const texts = elementsOfType(
      spdxJson,
      "simplelicensing_SimpleLicensingText",
    );
    assert.strictEqual(texts.length, 1);
    assert.strictEqual(texts[0].name, "Acme Commercial EULA");
    assert.strictEqual(
      texts[0].simplelicensing_licenseText,
      "Acme Commercial EULA\nAll rights reserved.\n",
    );
    const withText = elementsOfType(
      spdxJson,
      "simplelicensing_LicenseExpression",
    ).filter(
      (element) =>
        element.simplelicensing_customIdToUri?.[0]?.value === texts[0].spdxId,
    );
    assert.strictEqual(withText.length, 1);
    assert.deepStrictEqual(withText[0].simplelicensing_customIdToUri, [
      {
        type: "DictionaryEntry",
        key: withText[0].simplelicensing_licenseExpression,
        value: texts[0].spdxId,
      },
    ]);
  });

  it("points a reference with no text to the license URL, without credentials", () => {
    const spdxJson = loadEdgeCaseExport();
    const component = packageNamed(spdxJson, "url-licenses");
    const expressions = new Map(
      elementsOfType(spdxJson, "simplelicensing_LicenseExpression").map(
        (element) => [element.spdxId, element],
      ),
    );
    const declared = relatedIds(
      spdxJson,
      component.spdxId,
      "hasDeclaredLicense",
    ).map((id) => expressions.get(id));
    const links = declared.map((element) => [
      element.simplelicensing_licenseExpression,
      element.simplelicensing_customIdToUri?.[0]?.value,
    ]);
    // Two "CUSTOM" licenses with different URLs get different references,
    // and the URL that differs only in its query string is the same license.
    assert.strictEqual(links.length, 4);
    assert.deepStrictEqual(links[0], [
      "LicenseRef-CUSTOM",
      "https://a.example/LICENSE.txt",
    ]);
    assert.match(links[1][0], /^LicenseRef-CUSTOM-[0-9a-f]{12}$/u);
    assert.strictEqual(links[1][1], "https://b.example/license.html");
    assert.deepStrictEqual(links[2], [
      "LicenseRef-Bouncy-Castle-Licence",
      "https://www.bouncycastle.org/licence.html",
    ]);
    // Only http and https URLs are linked.
    assert.deepStrictEqual(links[3], ["LicenseRef-Vendor-Terms", undefined]);
    for (const element of declared) {
      const entry = element.simplelicensing_customIdToUri?.[0];
      if (entry) {
        assert.strictEqual(
          entry.key,
          element.simplelicensing_licenseExpression,
        );
      }
    }
    // The CycloneDX extension keeps the license as it was; the SPDX license
    // elements do not carry the credential.
    assert.ok(
      !JSON.stringify(
        elementsOfType(spdxJson, "simplelicensing_LicenseExpression"),
      ).includes("token=abc123"),
    );
  });

  it("does not list the extension profile, and validateSpdx accepts either form", () => {
    const spdxJson = loadEdgeCaseExport();
    const document = elementsOfType(spdxJson, "SpdxDocument")[0];
    assert.ok(
      elementsOfType(spdxJson, "software_Package").some((element) =>
        Array.isArray(element.extension),
      ),
    );
    assert.ok(!document.profileConformance.includes("extension"));
    // A document from another producer that declares the profile is still
    // accepted.
    document.profileConformance.push("extension");
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("exports nested components with contains and keeps their dependencies", () => {
    const spdxJson = loadEdgeCaseExport();
    const root = packageNamed(spdxJson, "spdx-edge-app");
    const member = packageNamed(spdxJson, "workspace-member");
    const file = packageNamed(spdxJson, "member/index.js");
    const sharedUtil = elementsOfType(spdxJson, "software_Package").filter(
      (element) => element.name === "shared-util",
    );
    assert.strictEqual(sharedUtil.length, 1);
    assert.strictEqual(file.type, "software_File");
    assert.deepStrictEqual(relatedIds(spdxJson, root.spdxId, "contains"), [
      member.spdxId,
      sharedUtil[0].spdxId,
    ]);
    assert.deepStrictEqual(relatedIds(spdxJson, member.spdxId, "contains"), [
      file.spdxId,
    ]);
    const memberDependencies = relatedIds(spdxJson, member.spdxId, "dependsOn");
    assert.strictEqual(memberDependencies.length, 3);
    assert.ok(memberDependencies.includes(sharedUtil[0].spdxId));
  });

  it("exports services with the purpose other and nested services with contains", () => {
    const spdxJson = loadEdgeCaseExport();
    const payments = packageNamed(spdxJson, "payments-api");
    const ledger = packageNamed(spdxJson, "ledger");
    assert.ok(payments, "expected an SPDX element for the top-level service");
    assert.ok(ledger, "expected an SPDX element for the nested service");
    // A running service is no library; SPDX 3.0.1 has no service class, so
    // the purpose is `other` and the service data stays in the extension.
    assert.strictEqual(payments.software_primaryPurpose, "other");
    assert.strictEqual(ledger.software_primaryPurpose, "other");
    const paymentsExtension = getExtensionPropertyMap(payments);
    assert.strictEqual(paymentsExtension.get("bomRef"), "service-payments");
    assert.strictEqual(
      getExtensionPropertyMap(ledger).get("bomRef"),
      "service-ledger",
    );
    assert.deepStrictEqual(relatedIds(spdxJson, payments.spdxId, "contains"), [
      ledger.spdxId,
    ]);
    // The service endpoints stay in the document extension with the rest of
    // the services data.
    const document = elementsOfType(spdxJson, "SpdxDocument")[0];
    assert.ok(
      getExtensionPropertyMap(document).get("services").includes("ledger"),
    );
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("gives versions that differ only in + and - their own spdxIds", () => {
    const spdxJson = loadEdgeCaseExport();
    const first = packageNamed(spdxJson, "semver-build", "1.0.0+build.1");
    const second = packageNamed(spdxJson, "semver-build", "1.0.0-build.1");
    assert.notStrictEqual(first.spdxId, second.spdxId);
    const member = packageNamed(spdxJson, "workspace-member");
    const memberDependencies = relatedIds(spdxJson, member.spdxId, "dependsOn");
    assert.ok(memberDependencies.includes(first.spdxId));
    assert.ok(memberDependencies.includes(second.spdxId));
  });

  it("maps hashes, CPEs, the home page and the supplier", () => {
    const spdxJson = loadEdgeCaseExport();
    const dual = packageNamed(spdxJson, "dual");
    assert.deepStrictEqual(
      dual.verifiedUsing.map((hash) => [hash.algorithm, hash.comment]),
      [
        ["sha512", undefined],
        ["sha3_256", undefined],
        ["blake2b256", undefined],
        ["blake3", undefined],
        ["other", "Streebog-512"],
      ],
    );
    assert.strictEqual(dual.software_homePage, "https://dual.example/");
    assert.strictEqual(
      dual.software_downloadLocation,
      "https://registry.npmjs.org/dual/-/dual-1.0.0.tgz",
    );
    assert.deepStrictEqual(dual.externalIdentifier, [
      {
        type: "ExternalIdentifier",
        externalIdentifierType: "cpe23",
        identifier: "cpe:2.3:a:acme:dual:1.0.0:*:*:*:*:*:*:*",
      },
    ]);
    const mixedAck = packageNamed(spdxJson, "mixed-ack");
    assert.strictEqual(
      mixedAck.externalIdentifier[0].externalIdentifierType,
      "cpe22",
    );
    // One Organization per distinct name.
    const organizations = elementsOfType(spdxJson, "Organization");
    assert.strictEqual(organizations.length, 2);
    const acme = organizations.find(
      (organization) => organization.name === "Acme Corp",
    );
    assert.strictEqual(dual.suppliedBy, acme.spdxId);
    assert.strictEqual(mixedAck.suppliedBy, acme.spdxId);
  });

  it("writes supplier URLs without credentials", () => {
    const spdxJson = loadEdgeCaseExport();
    const [organization] = elementsOfType(spdxJson, "Organization");
    assert.deepStrictEqual(
      organization.externalRef.map((reference) => reference.locator[0]),
      [
        "https://acme.example/vendor",
        "https://acme.example/",
        // mixed-ack names the same supplier with another URL, which joins
        // the element.
        "https://acme.example/other",
      ],
    );
    const serialized = JSON.stringify(organization);
    for (const secret of ["s3cr3t", "token=abc", "sig=xyz", "deploy:"]) {
      assert.ok(!serialized.includes(secret), secret);
    }
  });

  it("names the manufacturer and authors in originatedBy, with names only", () => {
    const spdxJson = loadEdgeCaseExport();
    const component = packageNamed(spdxJson, "gem-origin");
    const byId = new Map(
      spdxJson["@graph"].map((element) => [
        element.spdxId || element["@id"],
        element,
      ]),
    );
    const originators = component.originatedBy.map((id) => byId.get(id));
    assert.deepStrictEqual(
      originators.map((originator) => [originator.type, originator.name]),
      [
        ["Organization", "Ruby core team"],
        ["Person", "Naotoshi Seo"],
        ["Person", "Hiroshi Shibata"],
      ],
    );
    // The manufacturer that also supplies the component is the same
    // Organization element the suppliedBy property names.
    assert.strictEqual(component.suppliedBy, originators[0].spdxId);
    assert.strictEqual(
      originators[0].externalRef[0].locator[0],
      "https://www.ruby-lang.org",
    );
    // An email address or phone number reaches no agent element: a contact
    // detail has no SPDX property and can carry secrets.
    const serializedAgents = JSON.stringify(
      spdxJson["@graph"].filter((element) =>
        ["Person", "Organization", "SoftwareAgent", "Tool"].includes(
          element.type,
        ),
      ),
    );
    for (const contact of ["sonots@example.com", "+1 234 567 890"]) {
      assert.ok(!serializedAgents.includes(contact), contact);
    }
    assert.strictEqual(validateSpdx(spdxJson), true);
  });

  it("gives the same document in every time zone", () => {
    const bom = JSON.parse(readFileSync(EDGE_CASE_BOM_FILE, "utf-8"));
    bom.metadata.timestamp = "2025-01-01T00:00:00";
    assert.strictEqual(
      convertCycloneDxToSpdx(bom)["@graph"][0].created,
      "2025-01-01T00:00:00Z",
    );
  });
});

describe("SPDX 3.0.1 export of every CycloneDX fixture", () => {
  const collectJsonFiles = (dir) =>
    readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
      const entryPath = join(dir, entry.name);
      if (entry.isDirectory()) {
        return collectJsonFiles(entryPath);
      }
      return entry.name.endsWith(".json") ? [entryPath] : [];
    });

  it("converts each one into a document that validateSpdx accepts", () => {
    let converted = 0;
    const rejected = [];
    for (const file of collectJsonFiles(join("test", "data"))) {
      let bomJson;
      try {
        bomJson = JSON.parse(readFileSync(file, "utf-8"));
      } catch {
        continue;
      }
      if (bomJson?.bomFormat !== "CycloneDX") {
        continue;
      }
      converted += 1;
      if (!validateSpdx(convertCycloneDxToSpdx(bomJson))) {
        rejected.push(file);
      }
    }
    assert.ok(converted > 50, `only ${converted} CycloneDX fixtures found`);
    assert.deepStrictEqual(rejected, []);
  });
});
