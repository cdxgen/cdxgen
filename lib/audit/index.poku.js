import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getBomWithOras } from "../managers/oci.js";
import {
  attachLicenseViolations,
  buildPythonSourceHeuristicFindings,
  buildTargetContextFindings,
  finalizeAuditReport,
  groupAuditResults,
  loadInputBoms,
  resolvePythonSourceDirectory,
  resolveTargetSourceDirectory,
  runDirectBomAuditFromBoms,
  splitCliList,
  timeBudgetUsageError,
} from "./index.js";
import {
  formatPredictiveAnnotations,
  renderAuditReport,
  renderConsoleReport,
  renderDirectBomConsoleReport,
  renderMarkdownReport,
} from "./reporters.js";

function writeJson(filePath, payload) {
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, `${JSON.stringify(payload, null, 2)}\n`);
}

function auditTargetSlug(target) {
  const packageName = target.namespace
    ? `${target.namespace}-${target.name}`
    : target.name;
  const normalized = packageName
    .toLowerCase()
    .replace(/[-_.]+/g, "-")
    .replace(/[^a-z0-9-]/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
  const version = (target.version || "latest")
    .toLowerCase()
    .replace(/[-_.]+/g, "-");
  const digest = createHash("sha256")
    .update(target.purl)
    .digest("hex")
    .slice(0, 12);
  return `${target.type}-${normalized || "package"}-${version || "latest"}-${digest}`;
}

describe("loadInputBoms()", () => {
  it("loads valid BOMs from a directory and skips unrelated JSON files", () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "cdx-audit-"));
    const bomPath = path.join(tmpDir, "bom.json");
    const otherPath = path.join(tmpDir, "notes.json");

    writeJson(bomPath, {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      version: 1,
      components: [],
    });
    writeJson(otherPath, {
      hello: "world",
    });

    try {
      const inputBoms = loadInputBoms({ bomDir: tmpDir });
      assert.strictEqual(inputBoms.length, 1);
      assert.strictEqual(inputBoms[0].source, bomPath);
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });
});

describe("runAuditFromBoms()", () => {
  it("passes scope/max target options to the selector and emits a preflight notice", async () => {
    const collectAuditTargetsStub = sinon.stub().returns({
      skipped: [],
      stats: {
        availableTargets: 60,
        nonRequiredTargets: 59,
        requiredTargets: 1,
        trustedTargets: 12,
        trustedTargetsExcluded: 12,
        truncatedTargets: 59,
      },
      targets: [
        {
          name: "core",
          namespace: "acme",
          purl: "pkg:npm/acme/core@1.0.0",
          required: true,
          type: "npm",
          version: "1.0.0",
        },
      ],
    });
    const progressEvents = [];
    const { runAuditFromBoms: mockedRunAuditFromBoms } = await esmock(
      "./index.js",
      {
        "../cli/index.js": {
          createBom: sinon.stub().resolves({
            bomJson: {
              bomFormat: "CycloneDX",
              components: [],
              specVersion: "1.7",
              version: 1,
            },
          }),
        },
        "../inventory/bomUtils.js": {
          getNonCycloneDxErrorMessage: sinon.stub(),
          isCycloneDxBom: () => true,
        },
        "../core/logger.js": { thoughtLog: sinon.stub() },
        "../inventory/provenanceUtils.js": {
          hasRegistryProvenanceEvidenceProperties: () => false,
          hasTrustedPublishingProperties: () => false,
        },
        "../inventory/source.js": {
          checkoutClonedRepository: sinon.stub().returns({ status: 0 }),
          cleanupSourceDir: sinon.stub(),
          findGitRefForPurlVersion: sinon.stub().returns(undefined),
          hardenedGitCommand: sinon.stub().returns({ status: 0 }),
          resolveGitUrlFromPurl: sinon.stub().resolves({
            repoUrl: "https://github.com/acme/core.git",
            type: "npm",
          }),
          resolvePurlSourceDirectory: sinon.stub().returnsArg(0),
          sanitizeRemoteUrlForLogs: (value) => value,
        },
        "../core/paths.js": { dirNameStr: path.resolve(".") },
        "../core/fs.js": {
          getTmpDir: () => os.tmpdir(),
          safeExistsSync: (filePath) => existsSync(filePath),
          safeMkdirSync: (filePath, options) => mkdirSync(filePath, options),
        },
        "../stages/postgen/auditBom.js": {
          auditBom: sinon.stub().resolves([]),
        },
        "../stages/postgen/postgen.js": {
          postProcess: sinon.stub().callsFake((bomNSData) => bomNSData),
        },
        "./targets.js": {
          collectAuditTargets: collectAuditTargetsStub,
          normalizePackageName: (value) =>
            (value || "").toLowerCase().replace(/[-_.]+/g, "-"),
        },
      },
    );

    const report = await mockedRunAuditFromBoms(
      [
        {
          bomJson: {
            bomFormat: "CycloneDX",
            components: [],
            specVersion: "1.7",
            version: 1,
          },
          source: "bom.json",
        },
      ],
      {
        maxTargets: 50,
        onProgress: (event) => progressEvents.push(event),
        prioritizeDirectRuntime: true,
        scope: "required",
        trustedSelectionHelp:
          "Use --include-trusted to include them or --only-trusted to audit just those packages.",
      },
    );

    assert.strictEqual(report.summary.totalTargets, 1);
    assert.deepStrictEqual(collectAuditTargetsStub.firstCall.args[1], {
      allowlistFile: undefined,
      maxTargets: 50,
      prioritizeDirectRuntime: true,
      scope: "required",
      trusted: undefined,
    });
    assert.strictEqual(progressEvents[0].type, "run:info");
    assert.match(progressEvents[0].message, /scan 1 required package/);
    assert.match(
      progressEvents[0].message,
      /Skipping 12 trusted-publishing-backed package/,
    );
    assert.strictEqual(progressEvents[1].type, "run:start");
  });

  it("supports dry-run predictive audit planning without cloning targets", async () => {
    const collectAuditTargetsStub = sinon.stub().returns({
      skipped: [],
      stats: {
        availableTargets: 1,
        nonRequiredTargets: 0,
        requiredTargets: 1,
        trustedTargets: 0,
        trustedTargetsExcluded: 0,
        truncatedTargets: 0,
      },
      targets: [
        {
          name: "core",
          namespace: "acme",
          purl: "pkg:npm/acme/core@1.0.0",
          required: true,
          type: "npm",
          version: "1.0.0",
        },
      ],
    });
    const enrichInputBomsWithRegistryMetadataStub = sinon.stub().resolves();
    const recordActivityStub = sinon.stub();
    const { runAuditFromBoms: mockedRunAuditFromBoms } = await esmock(
      "./index.js",
      {
        "../cli/index.js": {
          createBom: sinon.stub(),
        },
        "../inventory/bomUtils.js": {
          getNonCycloneDxErrorMessage: sinon.stub(),
          isCycloneDxBom: () => true,
        },
        "../core/logger.js": { thoughtLog: sinon.stub() },
        "../inventory/provenanceUtils.js": {
          hasRegistryProvenanceEvidenceProperties: () => false,
          hasTrustedPublishingProperties: () => false,
        },
        "../inventory/source.js": {
          checkoutClonedRepository: sinon.stub().returns({ status: 0 }),
          cleanupSourceDir: sinon.stub(),
          findGitRefForPurlVersion: sinon.stub().returns(undefined),
          hardenedGitCommand: sinon.stub(),
          resolveGitUrlFromPurl: sinon.stub(),
          resolvePurlSourceDirectory: sinon.stub(),
          sanitizeRemoteUrlForLogs: (value) => value,
        },
        "../core/paths.js": { dirNameStr: path.resolve(".") },
        "../core/fs.js": {
          getTmpDir: () => os.tmpdir(),
          safeExistsSync: (filePath) => existsSync(filePath),
          safeMkdirSync: (filePath, options) => mkdirSync(filePath, options),
          safeMkdtempSync: sinon.stub(),
          safeRmSync: sinon.stub(),
          safeWriteSync: sinon.stub(),
        },
        "../core/activity.js": {
          isDryRun: true,
          recordActivity: recordActivityStub,
        },
        "../stages/postgen/auditBom.js": {
          auditBom: sinon.stub().resolves([]),
        },
        "../stages/postgen/postgen.js": {
          postProcess: sinon.stub().callsFake((bomNSData) => bomNSData),
        },
        "./targets.js": {
          collectAuditTargets: collectAuditTargetsStub,
          enrichInputBomsWithRegistryMetadata:
            enrichInputBomsWithRegistryMetadataStub,
          normalizePackageName: (value) =>
            (value || "").toLowerCase().replace(/[-_.]+/g, "-"),
        },
      },
    );

    const report = await mockedRunAuditFromBoms(
      [
        {
          bomJson: {
            bomFormat: "CycloneDX",
            components: [],
            specVersion: "1.7",
            version: 1,
          },
          source: "bom.json",
        },
      ],
      {},
    );

    assert.strictEqual(report.dryRun, true);
    assert.strictEqual(report.summary.predictiveDryRun, true);
    assert.strictEqual(report.summary.totalTargets, 1);
    assert.strictEqual(report.summary.scannedTargets, 0);
    assert.strictEqual(report.summary.skippedTargets, 1);
    assert.strictEqual(report.results[0].status, "skipped");
    assert.match(
      report.results[0].assessment.reasons[0],
      /skipped registry metadata fetches/i,
    );
    sinon.assert.notCalled(enrichInputBomsWithRegistryMetadataStub);
    sinon.assert.calledWithMatch(recordActivityStub, {
      kind: "audit",
      reason: sinon.match(/skipped registry metadata fetches/i),
      target: "predictive-dependency-audit",
    });
  });
});

describe("runDirectBomAuditFromBoms()", () => {
  it("throws when no BOM inputs are provided", async () => {
    await assert.rejects(
      runDirectBomAuditFromBoms([], {}),
      /No CycloneDX BOM inputs were found/,
    );
  });

  it("defaults OBOM-like saved BOMs to the obom-runtime rule category", async () => {
    const auditBomStub = sinon.stub().resolves([
      {
        category: "obom-runtime",
        message: "Mount '/dev/shm' is missing noexec.",
        ruleId: "OBOM-LNX-018",
        severity: "high",
      },
    ]);
    const { runDirectBomAuditFromBoms: mockedRunDirectBomAuditFromBoms } =
      await esmock("./index.js", {
        "../stages/postgen/auditBom.js": {
          auditBom: auditBomStub,
          isObomLikeBom: () => true,
        },
      });

    const report = await mockedRunDirectBomAuditFromBoms(
      [
        {
          bomJson: {
            bomFormat: "CycloneDX",
            metadata: {
              lifecycles: [{ phase: "operations" }],
            },
            specVersion: "1.7",
            version: 1,
          },
          source: "saved-obom.json",
        },
      ],
      {
        minSeverity: "low",
      },
    );

    assert.strictEqual(auditBomStub.callCount, 1);
    assert.deepStrictEqual(auditBomStub.firstCall.args[1], {
      aiProvenance: undefined,
      allowedAgentMarketplaces: undefined,
      bomAuditCategories: "obom-runtime",
      bomAuditIncludeBundled: undefined,
      bomAuditMinSeverity: "low",
      bomAuditPolicy: undefined,
      bomAuditPrivateNamespace: undefined,
      bomAuditRulesDir: undefined,
      directBomAudit: true,
      workspaceDir: undefined,
      getBomWithOras,
    });
    assert.strictEqual(report.auditMode, "direct");
    assert.strictEqual(report.summary.totalFindings, 1);
    assert.strictEqual(report.summary.findingsBySeverity.high, 1);
  });

  it("passes the marketplace allowlist and the bundled switch to the audit", async () => {
    const auditBomStub = sinon.stub().resolves([]);
    const { runDirectBomAuditFromBoms: mockedRunDirectBomAuditFromBoms } =
      await esmock("./index.js", {
        "../stages/postgen/auditBom.js": {
          auditBom: auditBomStub,
          isObomLikeBom: () => false,
        },
      });
    await mockedRunDirectBomAuditFromBoms(
      [
        {
          bomJson: {
            bomFormat: "CycloneDX",
            specVersion: "1.7",
            version: 1,
          },
          source: "saved-agentic.json",
        },
      ],
      {
        allowedAgentMarketplaces: "github:acme/agents",
        bomAuditIncludeBundled: true,
        minSeverity: "low",
      },
    );
    assert.strictEqual(auditBomStub.callCount, 1);
    assert.strictEqual(
      auditBomStub.firstCall.args[1].allowedAgentMarketplaces,
      "github:acme/agents",
    );
    assert.strictEqual(
      auditBomStub.firstCall.args[1].bomAuditIncludeBundled,
      true,
    );
  });

  it("defaults HBOM-like saved BOMs to the HBOM rule categories", async () => {
    const auditBomStub = sinon.stub().resolves([
      {
        category: "hbom-security",
        message: "Storage component 'Main SSD' is reported as unencrypted",
        ruleId: "HBS-001",
        severity: "high",
      },
    ]);
    const { runDirectBomAuditFromBoms: mockedRunDirectBomAuditFromBoms } =
      await esmock("./index.js", {
        "../stages/postgen/auditBom.js": {
          auditBom: auditBomStub,
          isHbomLikeBom: () => true,
          isObomLikeBom: () => false,
        },
      });

    const report = await mockedRunDirectBomAuditFromBoms(
      [
        {
          bomJson: {
            bomFormat: "CycloneDX",
            metadata: {
              component: {
                properties: [
                  {
                    name: "cdx:hbom:platform",
                    value: "darwin",
                  },
                ],
                type: "device",
              },
            },
            properties: [
              {
                name: "cdx:hbom:collectorProfile",
                value: "darwin-arm64",
              },
            ],
            specVersion: "1.7",
            version: 1,
          },
          source: "saved-hbom.json",
        },
      ],
      {
        minSeverity: "low",
      },
    );

    assert.strictEqual(auditBomStub.callCount, 1);
    assert.deepStrictEqual(auditBomStub.firstCall.args[1], {
      aiProvenance: undefined,
      allowedAgentMarketplaces: undefined,
      bomAuditCategories: "hbom-security,hbom-performance,hbom-compliance",
      bomAuditIncludeBundled: undefined,
      bomAuditMinSeverity: "low",
      bomAuditPolicy: undefined,
      bomAuditPrivateNamespace: undefined,
      bomAuditRulesDir: undefined,
      directBomAudit: true,
      workspaceDir: undefined,
      getBomWithOras,
    });
    assert.strictEqual(report.auditMode, "direct");
    assert.strictEqual(report.summary.totalFindings, 1);
    assert.strictEqual(report.summary.findingsBySeverity.high, 1);
  });

  it("honors explicit categories and custom rules for direct BOM audit", async () => {
    const auditBomStub = sinon.stub().resolves([]);
    const { runDirectBomAuditFromBoms: mockedRunDirectBomAuditFromBoms } =
      await esmock("./index.js", {
        "../stages/postgen/auditBom.js": {
          auditBom: auditBomStub,
          isObomLikeBom: () => false,
        },
      });

    await mockedRunDirectBomAuditFromBoms(
      [
        {
          bomJson: {
            bomFormat: "CycloneDX",
            specVersion: "1.7",
            version: 1,
          },
          source: "saved-bom.json",
        },
      ],
      {
        categories: ["obom-runtime", "rootfs-hardening"],
        minSeverity: "medium",
        rulesDir: "/tmp/custom-rules",
      },
    );

    assert.deepStrictEqual(auditBomStub.firstCall.args[1], {
      aiProvenance: undefined,
      allowedAgentMarketplaces: undefined,
      bomAuditCategories: "obom-runtime,rootfs-hardening",
      bomAuditIncludeBundled: undefined,
      bomAuditMinSeverity: "medium",
      bomAuditPolicy: undefined,
      bomAuditPrivateNamespace: undefined,
      bomAuditRulesDir: "/tmp/custom-rules",
      directBomAudit: true,
      workspaceDir: undefined,
      getBomWithOras,
    });
  });
});

describe("runDirectBomAuditFromBoms() registry metadata", () => {
  const inputBoms = () => [
    {
      bomJson: {
        bomFormat: "CycloneDX",
        components: [
          {
            "bom-ref": "pkg:npm/left-pad@1.3.0",
            name: "left-pad",
            purl: "pkg:npm/left-pad@1.3.0",
          },
          {
            "bom-ref": "pkg:maven/com.example/lib@1.0.0",
            name: "lib",
            purl: "pkg:maven/com.example/lib@1.0.0",
          },
        ],
        specVersion: "1.7",
        version: 1,
      },
      source: "saved-bom.json",
    },
  ];

  async function mockDirectAudit(auditBomStub, enrichStub) {
    return esmock("./index.js", {
      "../stages/postgen/auditBom.js": {
        auditBom: auditBomStub,
        isObomLikeBom: () => false,
      },
      "./targets.js": {
        enrichInputBomsWithRegistryMetadata: enrichStub,
        normalizePackageName: (value) =>
          (value || "").toLowerCase().replace(/[-_.]+/g, "-"),
        registryCoverage: (await import("./targets.js")).registryCoverage,
      },
    });
  }

  it("asks no registry and says so when the caller did not ask for the lookups", async () => {
    const auditBomStub = sinon.stub().resolves([]);
    const enrichStub = sinon.stub().resolves();
    const { runDirectBomAuditFromBoms: mocked } = await mockDirectAudit(
      auditBomStub,
      enrichStub,
    );

    const report = await mocked(inputBoms(), { minSeverity: "low" });

    sinon.assert.notCalled(enrichStub);
    assert.deepStrictEqual(report.results[0].coverage, {
      components: 2,
      eligible: 1,
      answered: 0,
      pqcClassification: { classified: 0, cnsaClassified: 0 },
      registryMetadata: "not-requested",
      skippedByTimeBudget: 0,
      unparseable: 0,
      withoutMetadata: 1,
      withoutVersion: 0,
    });
  });

  it("looks the components up before the rules run, and says so", async () => {
    const auditBomStub = sinon.stub().resolves([]);
    const enrichStub = sinon.stub().callsFake(async (boms, enrichOptions) => {
      assert.deepStrictEqual(enrichOptions, {
        deadline: undefined,
        forDirectAudit: true,
      });
      for (const inputBom of boms) {
        for (const component of inputBom.bomJson.components) {
          if (component.purl.startsWith("pkg:npm/")) {
            component.properties = [
              {
                name: "cdx:npm:deprecation_notice",
                value: "no longer supported",
              },
            ];
          }
        }
      }
    });
    const { runDirectBomAuditFromBoms: mocked } = await mockDirectAudit(
      auditBomStub,
      enrichStub,
    );

    const report = await mocked(inputBoms(), {
      fetchRegistryMetadata: true,
      minSeverity: "low",
    });

    // Positive control: the lookup ran, once, and the audit saw what it added.
    sinon.assert.calledOnce(enrichStub);
    const auditedBom = auditBomStub.firstCall.args[0];
    assert.deepStrictEqual(auditedBom.components[0].properties, [
      { name: "cdx:npm:deprecation_notice", value: "no longer supported" },
    ]);
    assert.strictEqual(report.results[0].coverage.registryMetadata, "fetched");
    assert.strictEqual(report.results[0].coverage.eligible, 1);
  });

  it("makes no lookup offline, whatever the caller asked for, and says so", async () => {
    const auditBomStub = sinon.stub().resolves([]);
    const enrichStub = sinon.stub().resolves();
    const { runDirectBomAuditFromBoms: mocked } = await mockDirectAudit(
      auditBomStub,
      enrichStub,
    );

    const report = await mocked(inputBoms(), {
      aiProvenance: true,
      fetchRegistryMetadata: true,
      minSeverity: "low",
      offline: true,
    });

    sinon.assert.notCalled(enrichStub);
    assert.strictEqual(report.results[0].coverage.registryMetadata, "offline");
    assert.deepStrictEqual(
      auditBomStub.firstCall.args[0].components[0].properties,
      undefined,
    );
    const auditOptions = auditBomStub.firstCall.args[1];
    // No OCI registry probe, and the AI provenance collectors still read the
    // local git history while the oversight collector skips its forge API.
    assert.strictEqual(auditOptions.getBomWithOras, undefined);
    assert.strictEqual(auditOptions.aiProvenance, true);
    assert.strictEqual(auditOptions.offline, true);
    assert.strictEqual(report.summary.offline, true);
  });

  it("counts the lookups a spent time budget cut, and says the summary is partial", async () => {
    const auditBomStub = sinon.stub().resolves([]);
    const enrichStub = sinon.stub().callsFake(async (boms, enrichOptions) => {
      assert.ok(Number.isFinite(enrichOptions.deadline));
      return {
        lookedUp: 0,
        skippedByTimeBudget: new Set([boms[0].bomJson.components[0]]),
      };
    });
    const { runDirectBomAuditFromBoms: mocked } = await mockDirectAudit(
      auditBomStub,
      enrichStub,
    );

    const report = await mocked(inputBoms(), {
      fetchRegistryMetadata: true,
      minSeverity: "low",
      timeBudgetMinutes: 1,
    });

    assert.strictEqual(
      report.results[0].coverage.registryMetadata,
      "partial-time-budget",
    );
    assert.strictEqual(report.results[0].coverage.skippedByTimeBudget, 1);
    assert.strictEqual(report.summary.timeBudgetExhausted, true);
  });
});

describe("registryCoverage() for components a lookup cannot read", () => {
  it("counts unparseable and versionless purls apart from the eligible ones", async () => {
    const { registryCoverage } = await import("./targets.js");
    const coverage = registryCoverage({
      components: [
        { purl: "pkg:npm/left-pad@1.3.0" },
        { purl: "pkg:npm/%E0%A4%A@1.0.0" },
        { purl: "pkg:pypi/requests" },
        { purl: "pkg:cargo/serde" },
        { purl: "pkg:maven/com.example/lib@1.0.0" },
        { name: "no-purl" },
      ],
    });
    assert.deepStrictEqual(coverage, {
      answered: 0,
      components: 6,
      eligible: 1,
      skippedByTimeBudget: 0,
      unparseable: 1,
      withoutMetadata: 1,
      withoutVersion: 2,
    });
  });
});

describe("cdx-audit list and time budget options", () => {
  it("accepts a list option given once or repeated", () => {
    assert.deepStrictEqual(splitCliList("acme, @foo"), ["acme", "@foo"]);
    assert.deepStrictEqual(splitCliList(["acme", "@foo,bar", " "]), [
      "acme",
      "@foo",
      "bar",
    ]);
    assert.strictEqual(splitCliList(undefined), undefined);
    assert.strictEqual(splitCliList(["", " , "]), undefined);
  });

  it("rejects a time budget that is not one positive number", () => {
    assert.strictEqual(timeBudgetUsageError(undefined), undefined);
    assert.strictEqual(timeBudgetUsageError(2.5), undefined);
    for (const value of [Number.NaN, 0, -1, Number.POSITIVE_INFINITY, "5"]) {
      assert.match(
        timeBudgetUsageError(value),
        /positive number of minutes/,
        String(value),
      );
    }
    assert.match(timeBudgetUsageError([1, 2]), /once/);
  });
});

describe("runDirectBomAuditFromBoms() private namespaces", () => {
  const inputBoms = () => [
    {
      bomJson: {
        bomFormat: "CycloneDX",
        components: [
          {
            "bom-ref": "pkg:npm/@acme/taken@1.0.0",
            group: "@acme",
            name: "taken",
            purl: "pkg:npm/%40acme/taken@1.0.0",
            version: "1.0.0",
          },
          {
            "bom-ref": "pkg:npm/express@4.21.2",
            name: "express",
            purl: "pkg:npm/express@4.21.2",
            version: "4.21.2",
          },
        ],
        specVersion: "1.7",
        version: 1,
      },
      source: "saved-bom.json",
    },
  ];

  async function mockDirectAudit(auditBomStub, checkStub) {
    const realTargets = await import("./targets.js");
    return esmock("./index.js", {
      "../stages/postgen/auditBom.js": {
        auditBom: auditBomStub,
        isObomLikeBom: () => false,
      },
      "./targets.js": {
        checkPrivateNamesOnPublicRegistry: checkStub,
        enrichInputBomsWithRegistryMetadata: sinon.stub().resolves(),
        normalizePackageName: realTargets.normalizePackageName,
        registryCoverage: realTargets.registryCoverage,
      },
    });
  }

  it("marks the matching components and asks the public registry before the rules run", async () => {
    const auditBomStub = sinon.stub().resolves([]);
    const checkStub = sinon.stub().resolves({
      matched: 1,
      notOnPublicRegistry: 0,
      onPublicRegistry: 1,
      unknown: 0,
    });
    const { runDirectBomAuditFromBoms: mocked } = await mockDirectAudit(
      auditBomStub,
      checkStub,
    );

    const report = await mocked(inputBoms(), {
      minSeverity: "low",
      privateNamespace: ["acme"],
    });

    // Positive control: the registry was asked once, and the rules saw the
    // mark it is told to report on.
    sinon.assert.calledOnce(checkStub);
    sinon.assert.calledWithMatch(checkStub, sinon.match.any, {
      offline: false,
    });
    const audited = auditBomStub.firstCall.args[0];
    assert.deepStrictEqual(audited.components[0].properties, [
      { name: "cdx:npm:privateNamespace", value: "acme" },
    ]);
    assert.strictEqual(audited.components[1].properties, undefined);
    assert.deepStrictEqual(report.results[0].coverage.privateNamespace, {
      matched: 1,
      notOnPublicRegistry: 0,
      onPublicRegistry: 1,
      publicRegistry: "checked",
      unknown: 0,
    });
  });

  it("asks nothing offline and counts every marked component as unanswered", async () => {
    const auditBomStub = sinon.stub().resolves([]);
    const realTargets = await import("./targets.js");
    const { runDirectBomAuditFromBoms: mocked } = await mockDirectAudit(
      auditBomStub,
      realTargets.checkPrivateNamesOnPublicRegistry,
    );

    const report = await mocked(inputBoms(), {
      minSeverity: "low",
      offline: true,
      privateNamespace: ["acme"],
    });

    const audited = auditBomStub.firstCall.args[0];
    assert.deepStrictEqual(audited.components[0].properties, [
      { name: "cdx:npm:privateNamespace", value: "acme" },
    ]);
    assert.deepStrictEqual(report.results[0].coverage.privateNamespace, {
      matched: 1,
      notOnPublicRegistry: 0,
      onPublicRegistry: 0,
      publicRegistry: "offline",
      unknown: 1,
    });
  });

  it("records no private-namespace coverage when no namespace was given", async () => {
    const auditBomStub = sinon.stub().resolves([]);
    const checkStub = sinon.stub().resolves({});
    const { runDirectBomAuditFromBoms: mocked } = await mockDirectAudit(
      auditBomStub,
      checkStub,
    );

    const report = await mocked(inputBoms(), { minSeverity: "low" });

    sinon.assert.notCalled(checkStub);
    assert.strictEqual(
      auditBomStub.firstCall.args[0].components[0].properties,
      undefined,
    );
    assert.strictEqual(
      Object.hasOwn(report.results[0].coverage, "privateNamespace"),
      false,
    );
  });
});

describe("finalizeAuditReport()", () => {
  it("returns exit code 3 when a target meets the fail severity", () => {
    const finalized = finalizeAuditReport(
      {
        results: [
          {
            assessment: {
              severity: "high",
            },
            findings: [],
            target: {
              name: "left-pad",
              type: "npm",
            },
          },
        ],
        summary: {
          erroredTargets: 0,
          inputBomCount: 1,
          scannedTargets: 1,
          skippedTargets: 0,
          totalTargets: 1,
        },
      },
      {
        failSeverity: "high",
        minSeverity: "low",
        report: "console",
      },
    );

    assert.strictEqual(finalized.exitCode, 3);
    assert.match(finalized.output, /left-pad/);
  });

  it("returns exit code 0 when no target crosses the fail threshold", () => {
    const finalized = finalizeAuditReport(
      {
        results: [
          {
            assessment: {
              confidenceLabel: "medium",
              reasons: ["Only one mild signal observed."],
              score: 18,
              severity: "low",
            },
            findings: [
              {
                message: "Deprecated package",
                ruleId: "INT-005",
              },
            ],
            target: {
              name: "requests",
              type: "pypi",
            },
          },
        ],
        summary: {
          erroredTargets: 0,
          inputBomCount: 1,
          scannedTargets: 1,
          skippedTargets: 0,
          totalTargets: 1,
        },
      },
      {
        failSeverity: "high",
        minSeverity: "low",
        report: "console",
      },
    );

    assert.strictEqual(finalized.exitCode, 0);
    assert.match(finalized.output, /requests/);
  });

  it("uses consolidated grouped results for fail-threshold decisions", () => {
    const finalized = finalizeAuditReport(
      {
        groupedResults: [
          {
            assessment: {
              severity: "medium",
            },
            findings: [],
            grouping: {
              label: "npm:@npmcli/*",
            },
            target: {
              name: "*",
              type: "npm",
            },
          },
        ],
        results: [
          {
            assessment: {
              severity: "high",
            },
            findings: [],
            target: {
              name: "fs",
              type: "npm",
            },
          },
        ],
        summary: {
          erroredTargets: 0,
          inputBomCount: 1,
          scannedTargets: 1,
          skippedTargets: 0,
          totalTargets: 1,
        },
      },
      {
        failSeverity: "high",
        minSeverity: "low",
        report: "console",
      },
    );

    assert.strictEqual(finalized.exitCode, 0);
    assert.match(finalized.output, /@npmcli/);
  });

  it("does not treat target analysis errors as fail-threshold hits on their own", () => {
    const finalized = finalizeAuditReport(
      {
        results: [
          {
            assessment: {
              severity: "critical",
            },
            error: "Unable to clone repository.",
            findings: [],
            status: "error",
            target: {
              name: "left-pad",
              type: "npm",
            },
          },
        ],
        summary: {
          analysisErrorCounts: { clone: 1 },
          erroredTargets: 1,
          inputBomCount: 1,
          scannedTargets: 0,
          skippedTargets: 0,
          totalTargets: 1,
        },
      },
      {
        failSeverity: "high",
        minSeverity: "low",
        report: "console",
      },
    );

    assert.strictEqual(finalized.exitCode, 0);
    assert.match(finalized.output, /analysis error types: clone: 1/i);
  });

  it("renders grouped predictive findings as SARIF 2.1.0 output", () => {
    const finalized = finalizeAuditReport(
      {
        groupedResults: [
          {
            assessment: {
              confidenceLabel: "high",
              reasons: ["Two corroborating signals were observed."],
              score: 72,
              severity: "high",
            },
            findings: [
              {
                category: "package-integrity",
                description: "Install-time hooks without provenance.",
                message: "Package lacks registry-visible provenance.",
                mitigation: "Prefer provenance-backed releases.",
                ruleId: "PROV-001",
                severity: "medium",
              },
            ],
            grouping: {
              groupedPurls: ["pkg:npm/%40npmcli/fs@5.0.0"],
              label: "npm:@npmcli/*",
              memberCount: 1,
            },
            status: "audited",
            target: {
              bomRefs: ["pkg:npm/@npmcli/fs@5.0.0"],
              name: "*",
              namespace: "@npmcli",
              purl: "pkg:npm/%40npmcli/fs@5.0.0",
              type: "npm",
            },
          },
        ],
        summary: {
          erroredTargets: 0,
          inputBomCount: 1,
          scannedTargets: 1,
          skippedTargets: 0,
          totalTargets: 1,
        },
        tool: {
          name: "cdx-audit",
          version: "12.3.1",
        },
      },
      {
        failSeverity: "critical",
        minSeverity: "low",
        report: "sarif",
      },
    );

    const parsed = JSON.parse(finalized.output);
    assert.strictEqual(finalized.exitCode, 0);
    assert.strictEqual(parsed.version, "2.1.0");
    assert.strictEqual(parsed.runs[0].tool.driver.name, "cdx-audit");
    assert.strictEqual(parsed.runs[0].tool.driver.version, "12.3.1");
    assert.strictEqual(parsed.runs[0].results.length, 1);
    assert.strictEqual(parsed.runs[0].results[0].ruleId, "PROV-001");
    assert.strictEqual(
      parsed.runs[0].results[0].locations[0].logicalLocations[0]
        .fullyQualifiedName,
      "pkg:npm/@npmcli/fs@5.0.0",
    );
  });

  it("returns exit code 3 for direct BOM audit findings at the fail threshold", () => {
    const finalized = finalizeAuditReport(
      {
        auditMode: "direct",
        inputs: ["saved-obom.json"],
        results: [
          {
            findings: [
              {
                description: "Temporary mounts should carry noexec.",
                message: "Mount '/dev/shm' is missing noexec.",
                ruleId: "OBOM-LNX-018",
                severity: "high",
              },
            ],
            source: "saved-obom.json",
          },
        ],
        summary: {
          bomsWithFindings: 1,
          findingsBySeverity: {
            critical: 0,
            high: 1,
            low: 0,
            medium: 0,
          },
          inputBomCount: 1,
          maxSeverity: "high",
          totalFindings: 1,
        },
      },
      {
        failSeverity: "high",
        minSeverity: "low",
        report: "console",
      },
    );

    assert.strictEqual(finalized.exitCode, 3);
    assert.match(finalized.output, /\/dev\/shm/);
    assert.match(finalized.output, /Mount '\/dev\/shm' is missing noexec/);
  });

  it("includes synthetic SARIF results when a target fails before findings are produced", () => {
    const rendered = renderAuditReport(
      "sarif",
      {
        results: [
          {
            assessment: {
              confidenceLabel: "low",
              reasons: ["Source resolution failed."],
              score: 45,
              severity: "high",
            },
            error: "Unable to clone repository.",
            errorType: "clone",
            findings: [],
            status: "error",
            target: {
              bomRefs: ["pkg:pypi/example@1.0.0"],
              name: "example",
              purl: "pkg:pypi/example@1.0.0",
              type: "pypi",
              version: "1.0.0",
            },
          },
        ],
        summary: {
          erroredTargets: 1,
          inputBomCount: 1,
          scannedTargets: 0,
          skippedTargets: 0,
          totalTargets: 1,
        },
        tool: {
          name: "cdx-audit",
          version: "12.3.1",
        },
      },
      {
        minSeverity: "low",
      },
    );

    const parsed = JSON.parse(rendered);
    assert.strictEqual(parsed.runs[0].results.length, 1);
    assert.strictEqual(parsed.runs[0].results[0].ruleId, "AUDIT-ERROR");
    assert.strictEqual(parsed.runs[0].results[0].level, "error");
    assert.strictEqual(parsed.runs[0].tool.driver.rules[0].id, "AUDIT-ERROR");
  });

  it("includes next-action and upstream guidance in SARIF output", () => {
    const rendered = renderAuditReport(
      "sarif",
      {
        results: [
          {
            assessment: {
              confidenceLabel: "high",
              reasons: ["Release workflow exposes legacy credentials."],
              score: 71,
              severity: "high",
            },
            findings: [
              {
                attackTactics: ["TA0006", "TA0010"],
                attackTechniques: ["T1528"],
                location: {
                  file: ".github/workflows/release.yml",
                },
                message:
                  "Workflow publish step uses legacy npm token-based publishing.",
                mitigation:
                  "Prefer trusted publishing or OIDC-backed release flows instead of long-lived tokens.",
                ruleId: "CI-010",
                severity: "medium",
              },
            ],
            repoUrl: "https://github.com/example/project",
            status: "audited",
            target: {
              bomRefs: ["pkg:npm/example@1.0.0"],
              name: "example",
              purl: "pkg:npm/example@1.0.0",
              type: "npm",
              version: "1.0.0",
            },
          },
        ],
        summary: {
          erroredTargets: 0,
          inputBomCount: 1,
          scannedTargets: 1,
          skippedTargets: 0,
          totalTargets: 1,
        },
        tool: {
          name: "cdx-audit",
          version: "12.3.1",
        },
      },
      {
        minSeverity: "low",
      },
    );

    const parsed = JSON.parse(rendered);
    assert.match(
      parsed.runs[0].tool.driver.rules[0].help.text,
      /open an issue or discussion/i,
    );
    assert.match(
      parsed.runs[0].results[0].properties.nextAction,
      /open an issue or discussion/i,
    );
    assert.match(
      parsed.runs[0].results[0].properties.upstreamEscalation,
      /upstream maintainers/i,
    );
    assert.deepStrictEqual(parsed.runs[0].results[0].properties.attackTactics, [
      "TA0006",
      "TA0010",
    ]);
    assert.deepStrictEqual(
      parsed.runs[0].tool.driver.rules[0].properties.attackTechniques,
      ["T1528"],
    );
    assert.ok(
      parsed.runs[0].tool.driver.rules[0].properties.tags.includes(
        "ATT&CK:TA0006",
      ),
    );
  });

  it("renders an action-oriented console report for actionable results", () => {
    const rendered = renderConsoleReport(
      {
        results: [
          {
            assessment: {
              confidenceLabel: "high",
              reasons: ["Release workflow exposes legacy credentials."],
              score: 71,
              severity: "high",
            },
            findings: [
              {
                location: {
                  file: ".github/workflows/release.yml",
                },
                message:
                  "Workflow publish step uses legacy npm token-based publishing.",
                mitigation:
                  "Prefer trusted publishing or OIDC-backed release flows instead of long-lived tokens.",
                ruleId: "CI-010",
              },
            ],
            repoUrl: "https://github.com/example/project",
            status: "audited",
            target: {
              bomRefs: ["pkg:npm/example@1.0.0"],
              name: "example",
              purl: "pkg:npm/example@1.0.0",
              type: "npm",
              version: "1.0.0",
            },
          },
        ],
        summary: {
          erroredTargets: 0,
          inputBomCount: 1,
          scannedTargets: 1,
          skippedTargets: 0,
          totalTargets: 1,
        },
      },
      {
        minSeverity: "low",
      },
    );

    assert.match(rendered, /Dependencies requiring your attention:/);
    assert.match(rendered, /What to do next/);
    assert.match(rendered, /\.github\/workflows\/release\.yml/);
    assert.match(rendered, /https:\/\/github.com\/example\/project/);
    assert.match(rendered, /OIDC-backed release flows/);
    assert.match(rendered, /open an issue or discussion/i);
    assert.match(rendered, /upstream maintainers/i);
  });

  it("suggests upstream reporting for externally maintained package findings", () => {
    const rendered = renderConsoleReport(
      {
        results: [
          {
            assessment: {
              confidenceLabel: "medium",
              reasons: ["Publisher drift was detected on a mature package."],
              score: 46,
              severity: "medium",
            },
            findings: [
              {
                location: {
                  purl: "pkg:npm/example@2.0.0",
                },
                message:
                  "npm package 'example@2.0.0' was published by a different identity than the prior release and lacks registry-visible provenance.",
                mitigation:
                  "Review maintainer changes, compare the prior release publisher, and validate provenance before upgrading execution-capable packages.",
                ruleId: "PROV-004",
              },
            ],
            repoUrl: "https://github.com/example/project",
            status: "audited",
            target: {
              bomRefs: ["pkg:npm/example@2.0.0"],
              name: "example",
              purl: "pkg:npm/example@2.0.0",
              type: "npm",
              version: "2.0.0",
            },
          },
        ],
        summary: {
          erroredTargets: 0,
          inputBomCount: 1,
          scannedTargets: 1,
          skippedTargets: 0,
          totalTargets: 1,
        },
      },
      {
        minSeverity: "low",
      },
    );

    assert.match(rendered, /pkg:npm\/example@2.0.0/);
    assert.match(rendered, /maintained externally/i);
    assert.match(rendered, /open an issue or discussion/i);
    assert.match(rendered, /upstream maintainers/i);
    assert.match(rendered, /Review maintainer/i);
    assert.match(rendered, /prior release publisher/i);
  });

  it("renders a clearer no-action-needed console report when nothing crosses the threshold", () => {
    const rendered = renderConsoleReport(
      {
        results: [],
        summary: {
          erroredTargets: 0,
          inputBomCount: 1,
          scannedTargets: 0,
          skippedTargets: 0,
          totalTargets: 0,
        },
      },
      {
        minSeverity: "low",
      },
    );

    assert.match(rendered, /No dependencies require your attention right now/);
    assert.match(rendered, /configured severity threshold \('low'\)/);
  });

  it("explains predictive audit planning limits in dry-run mode", () => {
    const rendered = renderConsoleReport(
      {
        dryRun: true,
        results: [],
        summary: {
          erroredTargets: 0,
          groupedResultCount: 0,
          inputBomCount: 1,
          predictiveDryRun: true,
          scannedTargets: 0,
          skippedTargets: 2,
          totalTargets: 2,
        },
      },
      {
        minSeverity: "low",
      },
    );

    assert.match(
      rendered,
      /Dry-run mode only planned predictive audit targets/i,
    );
    assert.match(rendered, /Re-run without --dry-run/i);
  });
});

describe("groupAuditResults()", () => {
  it("consolidates npm namespace findings with the same rule pattern", () => {
    const groupedResults = groupAuditResults([
      {
        assessment: {
          categoryCounts: {
            "ci-permission": 1,
          },
          confidenceLabel: "high",
          reasons: [
            "1 strong finding(s) were observed across the generated source SBOM.",
          ],
          score: 58,
          severity: "medium",
        },
        findings: [
          {
            category: "ci-permission",
            message: "Interpolated github.event.pull_request.title",
            ruleId: "CI-007",
          },
        ],
        repoUrl: "https://github.com/npm/fs.git",
        status: "audited",
        target: {
          bomRefs: ["pkg:npm/@npmcli/fs@5.0.0"],
          name: "fs",
          namespace: "@npmcli",
          purl: "pkg:npm/%40npmcli/fs@5.0.0",
          type: "npm",
          version: "5.0.0",
        },
      },
      {
        assessment: {
          categoryCounts: {
            "ci-permission": 1,
          },
          confidenceLabel: "high",
          reasons: [
            "1 strong finding(s) were observed across the generated source SBOM.",
          ],
          score: 58,
          severity: "medium",
        },
        findings: [
          {
            category: "ci-permission",
            message: "Interpolated github.event.pull_request.title",
            ruleId: "CI-007",
          },
        ],
        repoUrl: "https://github.com/npm/git.git",
        status: "audited",
        target: {
          bomRefs: ["pkg:npm/@npmcli/git@7.0.2"],
          name: "git",
          namespace: "@npmcli",
          purl: "pkg:npm/%40npmcli/git@7.0.2",
          type: "npm",
          version: "7.0.2",
        },
      },
      {
        assessment: {
          categoryCounts: {
            "package-integrity": 1,
          },
          confidenceLabel: "high",
          reasons: ["Findings remained isolated."],
          score: 16,
          severity: "low",
        },
        findings: [
          {
            category: "package-integrity",
            message: "Install hook present",
            ruleId: "INT-001",
          },
        ],
        repoUrl: "https://github.com/isaacs/string-locale-compare.git",
        status: "audited",
        target: {
          bomRefs: ["pkg:npm/@isaacs/string-locale-compare@1.1.0"],
          name: "string-locale-compare",
          namespace: "@isaacs",
          purl: "pkg:npm/%40isaacs/string-locale-compare@1.1.0",
          type: "npm",
          version: "1.1.0",
        },
      },
    ]);

    assert.strictEqual(groupedResults.length, 2);
    assert.strictEqual(groupedResults[0].grouping?.label, "npm:@npmcli/*");
    assert.strictEqual(groupedResults[0].grouping?.memberCount, 2);
    assert.strictEqual(groupedResults[1].target.name, "string-locale-compare");
  });

  it("consolidates shared-repository CI findings across multiple packages", () => {
    const groupedResults = groupAuditResults([
      {
        assessment: {
          categoryCounts: {
            "ci-permission": 2,
          },
          confidenceLabel: "high",
          reasons: ["CI hygiene signals were observed."],
          score: 42,
          severity: "medium",
        },
        findings: [
          {
            category: "ci-permission",
            location: {
              file: ".github/workflows/release.yml",
            },
            message: "Unpinned privileged action",
            ruleId: "CI-001",
          },
        ],
        repoUrl: "https://github.com/example/mono.git",
        status: "audited",
        target: {
          bomRefs: ["pkg:npm/pkg-a@1.0.0"],
          name: "pkg-a",
          namespace: "@acme",
          purl: "pkg:npm/%40acme/pkg-a@1.0.0",
          type: "npm",
          version: "1.0.0",
        },
      },
      {
        assessment: {
          categoryCounts: {
            "ci-permission": 2,
          },
          confidenceLabel: "high",
          reasons: ["CI hygiene signals were observed."],
          score: 42,
          severity: "medium",
        },
        findings: [
          {
            category: "ci-permission",
            location: {
              file: ".github/workflows/release.yml",
            },
            message: "Unpinned privileged action",
            ruleId: "CI-001",
          },
        ],
        repoUrl: "https://github.com/example/mono",
        status: "audited",
        target: {
          bomRefs: ["pkg:npm/pkg-b@1.0.0"],
          name: "pkg-b",
          namespace: "@acme",
          purl: "pkg:npm/%40acme/pkg-b@1.0.0",
          type: "npm",
          version: "1.0.0",
        },
      },
    ]);

    assert.strictEqual(groupedResults.length, 1);
    assert.strictEqual(groupedResults[0].grouping?.kind, "shared-repo-ci");
    assert.strictEqual(groupedResults[0].grouping?.memberCount, 2);
    assert.strictEqual(groupedResults[0].findings.length, 1);
    assert.match(
      groupedResults[0].assessment.reasons.join(" "),
      /same repository/i,
    );
  });

  it("consolidates Cargo repository findings with the same predictive pattern", () => {
    const groupedResults = groupAuditResults([
      {
        assessment: {
          categoryCounts: {
            "dependency-source": 1,
            "package-integrity": 1,
          },
          confidenceLabel: "high",
          reasons: ["Cargo build-surface signals increased review priority."],
          score: 61,
          severity: "high",
        },
        findings: [
          {
            category: "dependency-source",
            message: "Mutable source for workspace build dependency",
            ruleId: "PKG-001",
          },
          {
            category: "package-integrity",
            message: "Crate was yanked from the registry",
            ruleId: "PROV-015",
          },
        ],
        repoUrl: "https://github.com/example/rust-mono.git",
        status: "audited",
        target: {
          bomRefs: ["pkg:cargo/core-crate@1.2.3"],
          name: "core-crate",
          purl: "pkg:cargo/core-crate@1.2.3",
          type: "cargo",
          version: "1.2.3",
        },
      },
      {
        assessment: {
          categoryCounts: {
            "dependency-source": 1,
            "package-integrity": 1,
          },
          confidenceLabel: "high",
          reasons: ["Cargo build-surface signals increased review priority."],
          score: 59,
          severity: "high",
        },
        findings: [
          {
            category: "dependency-source",
            message: "Mutable source for workspace build dependency",
            ruleId: "PKG-001",
          },
          {
            category: "package-integrity",
            message: "Crate was yanked from the registry",
            ruleId: "PROV-015",
          },
        ],
        repoUrl: "https://github.com/example/rust-mono",
        status: "audited",
        target: {
          bomRefs: ["pkg:cargo/cli-crate@1.2.3"],
          name: "cli-crate",
          purl: "pkg:cargo/cli-crate@1.2.3",
          type: "cargo",
          version: "1.2.3",
        },
      },
    ]);

    assert.strictEqual(groupedResults.length, 1);
    assert.strictEqual(groupedResults[0].grouping?.kind, "cargo-repository");
    assert.strictEqual(groupedResults[0].grouping?.memberCount, 2);
    assert.match(
      groupedResults[0].grouping?.label,
      /^cargo:https:\/\/github.com/,
    );
    assert.match(
      groupedResults[0].assessment.reasons.join(" "),
      /Cargo packages resolved to the same repository/i,
    );
  });
});

describe("buildTargetContextFindings()", () => {
  it("creates a medium provenance detector for npm install-script packages without provenance", () => {
    const findings = buildTargetContextFindings({
      bomRefs: ["pkg:npm/example@1.2.3"],
      name: "example",
      purl: "pkg:npm/example@1.2.3",
      properties: [
        {
          name: "cdx:npm:hasInstallScript",
          value: "true",
        },
      ],
      type: "npm",
      version: "1.2.3",
    });

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, "PROV-001");
    assert.strictEqual(findings[0].severity, "medium");
  });

  it("creates a low provenance detector for default-registry PyPI packages without provenance", () => {
    const findings = buildTargetContextFindings({
      bomRefs: ["pkg:pypi/example@2.0.0"],
      name: "example",
      purl: "pkg:pypi/example@2.0.0",
      properties: [],
      type: "pypi",
      version: "2.0.0",
    });

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, "PROV-002");
    assert.strictEqual(findings[0].severity, "low");
  });

  it("does not create provenance detector findings when trusted publishing is present", () => {
    const findings = buildTargetContextFindings({
      bomRefs: ["pkg:npm/example@1.2.3"],
      name: "example",
      purl: "pkg:npm/example@1.2.3",
      properties: [
        {
          name: "cdx:npm:hasInstallScript",
          value: "true",
        },
        {
          name: "cdx:npm:trustedPublishing",
          value: "true",
        },
      ],
      type: "npm",
      version: "1.2.3",
    });

    assert.strictEqual(findings.length, 0);
  });

  it("does not create provenance detector findings when direct provenance evidence is present", () => {
    const findings = buildTargetContextFindings({
      bomRefs: ["pkg:npm/example@1.2.3"],
      name: "example",
      purl: "pkg:npm/example@1.2.3",
      properties: [
        {
          name: "cdx:npm:hasInstallScript",
          value: "true",
        },
        {
          name: "cdx:npm:provenanceKeyId",
          value: "sigstore-key",
        },
      ],
      type: "npm",
      version: "1.2.3",
    });

    assert.strictEqual(findings.length, 0);
  });

  it("creates recent-release and publisher-drift detectors for risky npm packages", () => {
    const recentTimestamp = new Date(
      Date.now() - 1000 * 60 * 60 * 12,
    ).toISOString();
    const oldTimestamp = new Date(
      Date.now() - 1000 * 60 * 60 * 24 * 120,
    ).toISOString();
    const findings = buildTargetContextFindings({
      bomRefs: ["pkg:npm/example@2.0.0"],
      name: "example",
      purl: "pkg:npm/example@2.0.0",
      properties: [
        {
          name: "cdx:npm:hasInstallScript",
          value: "true",
        },
        {
          name: "cdx:npm:publishTime",
          value: recentTimestamp,
        },
        {
          name: "cdx:npm:packageCreatedTime",
          value: oldTimestamp,
        },
        {
          name: "cdx:npm:versionCount",
          value: "10",
        },
        {
          name: "cdx:npm:publisherDrift",
          value: "true",
        },
      ],
      type: "npm",
      version: "2.0.0",
    });

    assert.ok(findings.some((finding) => finding.ruleId === "PROV-003"));
    assert.ok(findings.some((finding) => finding.ruleId === "PROV-004"));
  });

  it("creates maintainer-set drift and dormant-gap detectors for risky npm packages", () => {
    const findings = buildTargetContextFindings({
      bomRefs: ["pkg:npm/example@3.0.0"],
      name: "example",
      purl: "pkg:npm/example@3.0.0",
      properties: [
        {
          name: "cdx:npm:hasInstallScript",
          value: "true",
        },
        {
          name: "cdx:npm:packageCreatedTime",
          value: "2024-01-01T00:00:00.000Z",
        },
        {
          name: "cdx:npm:versionCount",
          value: "12",
        },
        {
          name: "cdx:npm:maintainerSetDrift",
          value: "true",
        },
        {
          name: "cdx:npm:releaseGapDays",
          value: "240",
        },
        {
          name: "cdx:npm:releaseGapBaselineDays",
          value: "12",
        },
        {
          name: "cdx:npm:releaseGapSampleSize",
          value: "4",
        },
      ],
      type: "npm",
      version: "3.0.0",
    });

    assert.ok(findings.some((finding) => finding.ruleId === "PROV-007"));
    assert.ok(findings.some((finding) => finding.ruleId === "PROV-008"));
  });

  it("creates partial-overlap drift and compressed-cadence detectors for risky npm packages", () => {
    const findings = buildTargetContextFindings({
      bomRefs: ["pkg:npm/example@3.1.0"],
      name: "example",
      purl: "pkg:npm/example@3.1.0",
      properties: [
        {
          name: "cdx:npm:hasInstallScript",
          value: "true",
        },
        {
          name: "cdx:npm:packageCreatedTime",
          value: "2024-01-01T00:00:00.000Z",
        },
        {
          name: "cdx:npm:versionCount",
          value: "12",
        },
        {
          name: "cdx:npm:maintainerSet",
          value: "alice, bob",
        },
        {
          name: "cdx:npm:priorMaintainerSet",
          value: "bob, charlie",
        },
        {
          name: "cdx:npm:releaseGapDays",
          value: "9",
        },
        {
          name: "cdx:npm:releaseGapBaselineDays",
          value: "60",
        },
        {
          name: "cdx:npm:releaseGapSampleSize",
          value: "3",
        },
      ],
      type: "npm",
      version: "3.1.0",
    });

    assert.ok(findings.some((finding) => finding.ruleId === "PROV-011"));
    assert.ok(findings.some((finding) => finding.ruleId === "PROV-012"));
    assert.ok(!findings.some((finding) => finding.ruleId === "PROV-007"));
  });

  it("creates recent-release and publisher-drift detectors for default-registry PyPI packages", () => {
    const recentTimestamp = new Date(
      Date.now() - 1000 * 60 * 60 * 12,
    ).toISOString();
    const oldTimestamp = new Date(
      Date.now() - 1000 * 60 * 60 * 24 * 120,
    ).toISOString();
    const findings = buildTargetContextFindings({
      bomRefs: ["pkg:pypi/example@2.0.0"],
      name: "example",
      purl: "pkg:pypi/example@2.0.0",
      properties: [
        {
          name: "cdx:pypi:publishTime",
          value: recentTimestamp,
        },
        {
          name: "cdx:pypi:packageCreatedTime",
          value: oldTimestamp,
        },
        {
          name: "cdx:pypi:versionCount",
          value: "8",
        },
        {
          name: "cdx:pypi:publisherDrift",
          value: "true",
        },
      ],
      type: "pypi",
      version: "2.0.0",
    });

    assert.ok(findings.some((finding) => finding.ruleId === "PROV-005"));
    assert.ok(findings.some((finding) => finding.ruleId === "PROV-006"));
  });

  it("creates uploader-set drift and dormant-gap detectors for PyPI packages with weak trust posture", () => {
    const findings = buildTargetContextFindings({
      bomRefs: ["pkg:pypi/example@3.0.0"],
      name: "example",
      purl: "pkg:pypi/example@3.0.0",
      properties: [
        {
          name: "cdx:pypi:packageCreatedTime",
          value: "2024-01-01T00:00:00.000Z",
        },
        {
          name: "cdx:pypi:versionCount",
          value: "12",
        },
        {
          name: "cdx:pypi:uploaderSetDrift",
          value: "true",
        },
        {
          name: "cdx:pypi:releaseGapDays",
          value: "240",
        },
        {
          name: "cdx:pypi:releaseGapBaselineDays",
          value: "12",
        },
        {
          name: "cdx:pypi:releaseGapSampleSize",
          value: "4",
        },
      ],
      type: "pypi",
      version: "3.0.0",
    });

    assert.ok(findings.some((finding) => finding.ruleId === "PROV-009"));
    assert.ok(findings.some((finding) => finding.ruleId === "PROV-010"));
  });

  it("creates partial-overlap drift and compressed-cadence detectors for PyPI packages with weak trust posture", () => {
    const findings = buildTargetContextFindings({
      bomRefs: ["pkg:pypi/example@3.1.0"],
      name: "example",
      purl: "pkg:pypi/example@3.1.0",
      properties: [
        {
          name: "cdx:pypi:packageCreatedTime",
          value: "2024-01-01T00:00:00.000Z",
        },
        {
          name: "cdx:pypi:versionCount",
          value: "12",
        },
        {
          name: "cdx:pypi:uploaderSet",
          value: "alice, bob",
        },
        {
          name: "cdx:pypi:priorUploaderSet",
          value: "bob, charlie",
        },
        {
          name: "cdx:pypi:releaseGapDays",
          value: "9",
        },
        {
          name: "cdx:pypi:releaseGapBaselineDays",
          value: "60",
        },
        {
          name: "cdx:pypi:releaseGapSampleSize",
          value: "3",
        },
      ],
      type: "pypi",
      version: "3.1.0",
    });

    assert.ok(findings.some((finding) => finding.ruleId === "PROV-013"));
    assert.ok(findings.some((finding) => finding.ruleId === "PROV-014"));
    assert.ok(!findings.some((finding) => finding.ruleId === "PROV-009"));
  });

  it("creates yanked and provenance-aware drift detectors for Cargo packages", () => {
    const recentTimestamp = new Date(
      Date.now() - 1000 * 60 * 60 * 12,
    ).toISOString();
    const oldTimestamp = new Date(
      Date.now() - 1000 * 60 * 60 * 24 * 120,
    ).toISOString();
    const findings = buildTargetContextFindings({
      bomRefs: ["pkg:cargo/serde@1.0.217"],
      name: "serde",
      purl: "pkg:cargo/serde@1.0.217",
      properties: [
        {
          name: "cdx:cargo:yanked",
          value: "true",
        },
        {
          name: "cdx:cargo:publishTime",
          value: recentTimestamp,
        },
        {
          name: "cdx:cargo:packageCreatedTime",
          value: oldTimestamp,
        },
        {
          name: "cdx:cargo:versionCount",
          value: "10",
        },
        {
          name: "cdx:cargo:publisherDrift",
          value: "true",
        },
      ],
      type: "cargo",
      version: "1.0.217",
    });

    assert.ok(findings.some((finding) => finding.ruleId === "PROV-015"));
    assert.ok(findings.some((finding) => finding.ruleId === "PROV-016"));
    assert.ok(findings.some((finding) => finding.ruleId === "PROV-017"));
  });
});

describe("buildPythonSourceHeuristicFindings()", () => {
  it("detects suspicious encoded execution inside setup.py", () => {
    const tempDir = mkdtempSync(path.join(os.tmpdir(), "cdxgen-audit-py-"));
    writeFileSync(
      path.join(tempDir, "setup.py"),
      [
        "from setuptools import setup",
        "import base64",
        "import os",
        "payload = base64.b64decode('bHM=')",
        "os.system(payload.decode())",
        "setup(name='demo')",
      ].join("\n"),
    );

    try {
      const findings = buildPythonSourceHeuristicFindings(tempDir, {
        bomRefs: ["pkg:pypi/demo@1.0.0"],
        name: "demo",
        purl: "pkg:pypi/demo@1.0.0",
        type: "pypi",
        version: "1.0.0",
      });
      assert.ok(findings.some((finding) => finding.ruleId === "PYSRC-001"));
    } finally {
      rmSync(tempDir, { force: true, recursive: true });
    }
  });

  it("detects suspicious import-time behavior in __init__.py", () => {
    const tempDir = mkdtempSync(path.join(os.tmpdir(), "cdxgen-audit-py-"));
    mkdirSync(path.join(tempDir, "demo"), { recursive: true });
    writeFileSync(
      path.join(tempDir, "demo", "__init__.py"),
      [
        "import requests",
        "import subprocess",
        "requests.get('https://example.invalid/payload')",
        "subprocess.run(['echo', 'demo'])",
      ].join("\n"),
    );

    try {
      const findings = buildPythonSourceHeuristicFindings(tempDir, {
        bomRefs: ["pkg:pypi/demo@1.0.0"],
        name: "demo",
        purl: "pkg:pypi/demo@1.0.0",
        type: "pypi",
        version: "1.0.0",
      });
      assert.ok(findings.some((finding) => finding.ruleId === "PYSRC-002"));
    } finally {
      rmSync(tempDir, { force: true, recursive: true });
    }
  });

  it("detects dynamic execution helpers such as exec in setup.py", () => {
    const tempDir = mkdtempSync(path.join(os.tmpdir(), "cdxgen-audit-py-"));
    writeFileSync(
      path.join(tempDir, "setup.py"),
      [
        "from setuptools import setup",
        "import base64",
        "payload = base64.b64decode('cHJpbnQoJ2RlbW8nKQ==')",
        "exec(payload.decode())",
        "setup(name='demo')",
      ].join("\n"),
    );

    try {
      const findings = buildPythonSourceHeuristicFindings(tempDir, {
        bomRefs: ["pkg:pypi/demo@1.0.0"],
        name: "demo",
        purl: "pkg:pypi/demo@1.0.0",
        type: "pypi",
        version: "1.0.0",
      });
      assert.ok(findings.some((finding) => finding.ruleId === "PYSRC-001"));
    } finally {
      rmSync(tempDir, { force: true, recursive: true });
    }
  });

  it("tests unclosed codecs.decode( calls", () => {
    const tempDir = mkdtempSync(path.join(os.tmpdir(), "cdxgen-audit-py-"));
    // Each file stays under the 256 KiB the heuristics read.
    for (const subPackage of ["", "a", "b", "c"]) {
      mkdirSync(path.join(tempDir, "demo", subPackage), { recursive: true });
      writeFileSync(
        path.join(tempDir, "demo", subPackage, "__init__.py"),
        "codecs.decode(\n".repeat(16000),
      );
    }
    writeFileSync(
      path.join(tempDir, "setup.py"),
      "import codecs\nexec(codecs.decode(\n  payload,\n  'base64',\n))\nsetup(name='demo')\n",
    );
    try {
      const findings = buildPythonSourceHeuristicFindings(tempDir, {
        bomRefs: ["pkg:pypi/demo@1.0.0"],
        name: "demo",
        purl: "pkg:pypi/demo@1.0.0",
        type: "pypi",
        version: "1.0.0",
      });
      assert.deepStrictEqual(
        findings.map((finding) => finding.ruleId),
        ["PYSRC-001"],
      );
    } finally {
      rmSync(tempDir, { force: true, recursive: true });
    }
  });

  it("reads package names from cloned metadata", () => {
    const tempDir = mkdtempSync(path.join(os.tmpdir(), "cdxgen-audit-py-"));
    mkdirSync(path.join(tempDir, "demo"), { recursive: true });
    writeFileSync(
      path.join(tempDir, "setup.py"),
      `${"\n".repeat(65536)}${"setup(\n".repeat(16000)}`,
    );
    writeFileSync(
      path.join(tempDir, "demo", "setup.py"),
      "from setuptools import setup\nsetup(\n    name='demo',\n)\n",
    );
    try {
      const resolved = resolvePythonSourceDirectory(tempDir, {
        name: "demo",
        type: "pypi",
      });
      assert.strictEqual(resolved.scanDir, path.join(tempDir, "demo"));
    } finally {
      rmSync(tempDir, { force: true, recursive: true });
    }
  });

  it("skips oversized heuristic files before reading them", async () => {
    const readFileSyncStub = sinon
      .stub()
      .throws(new Error("should not be read"));
    const { buildPythonSourceHeuristicFindings: mockedBuildFindings } =
      await esmock("./index.js", {
        "node:fs": {
          mkdtempSync,
          readdirSync: sinon.stub().callsFake((_dirPath, options) => {
            if (options?.withFileTypes) {
              return [
                {
                  name: "setup.py",
                  isDirectory: () => false,
                  isFile: () => true,
                },
              ];
            }
            return [];
          }),
          readFileSync: readFileSyncStub,
          realpathSync,
          rmSync,
          statSync: sinon.stub().returns({ size: 256 * 1024 + 1 }),
          writeFileSync,
        },
      });

    const findings = mockedBuildFindings("/virtual/project", {
      bomRefs: ["pkg:pypi/demo@1.0.0"],
      name: "demo",
      purl: "pkg:pypi/demo@1.0.0",
      type: "pypi",
      version: "1.0.0",
    });

    assert.deepStrictEqual(findings, []);
    sinon.assert.notCalled(readFileSyncStub);
  });
});

describe("formatPredictiveAnnotations()", () => {
  it("creates component-scoped annotations for predictive audit results", () => {
    const annotations = formatPredictiveAnnotations(
      {
        results: [
          {
            assessment: {
              confidenceLabel: "medium",
              reasons: ["Two signals corroborated the risk posture."],
              score: 58,
              severity: "high",
            },
            findings: [
              {
                message: "Install script from non-registry source",
                ruleId: "PKG-001",
              },
            ],
            repoUrl: "https://github.com/example/left-pad",
            target: {
              bomRefs: ["pkg:npm/left-pad@1.3.0"],
              purl: "pkg:npm/left-pad@1.3.0",
            },
          },
        ],
      },
      {
        metadata: {
          tools: {
            components: [
              {
                name: "cdxgen",
                type: "application",
                version: "12.3.1",
              },
            ],
          },
        },
        serialNumber: "urn:uuid:test-bom",
      },
      {
        minSeverity: "medium",
      },
    );

    assert.strictEqual(annotations.length, 1);
    assert.deepStrictEqual(annotations[0].subjects, ["pkg:npm/left-pad@1.3.0"]);
    assert.match(annotations[0].text, /Predictive audit score 58/);
    assert.match(annotations[0].text, /Next action:/);
    assert.match(annotations[0].text, /open an issue or discussion/i);
    assert.match(annotations[0].text, /\| Property \| Value \|/);
    assert.match(annotations[0].text, /cdx:audit:nextAction/);
    assert.match(annotations[0].text, /cdx:audit:upstreamGuidance/);
    assert.match(annotations[0].text, /cdx:audit:engine/);
  });

  it("includes local dispatch sender-to-receiver edges in predictive annotations", () => {
    const annotations = formatPredictiveAnnotations(
      {
        results: [
          {
            assessment: {
              confidenceLabel: "high",
              reasons: ["Correlated local workflow dispatch chain."],
              score: 88,
              severity: "critical",
            },
            findings: [
              {
                category: "ci-permission",
                evidence: {
                  hasLocalDispatchReceiver: "true",
                  localReceiverWorkflowFiles: ".github/workflows/release.yml",
                  localReceiverWorkflowNames: "Release workflow",
                },
                location: {
                  file: ".github/workflows/sender.yml",
                },
                message: "Dispatch chain reaches local receiver",
                ruleId: "CI-019",
                severity: "critical",
              },
            ],
            target: {
              bomRefs: ["pkg:npm/left-pad@1.3.0"],
              purl: "pkg:npm/left-pad@1.3.0",
            },
          },
        ],
      },
      {
        metadata: {
          tools: {
            components: [
              {
                name: "cdxgen",
                type: "application",
                version: "12.3.1",
              },
            ],
          },
        },
        serialNumber: "urn:uuid:test-bom",
      },
      {
        minSeverity: "medium",
      },
    );

    assert.strictEqual(annotations.length, 1);
    assert.match(annotations[0].text, /cdx:audit:dispatch:edge/);
    assert.match(annotations[0].text, /sender\.yml.*Release workflow/);
  });
});

describe("audit reporters", () => {
  it("renders local sender-to-receiver workflow edges in console and SARIF reports", () => {
    const report = {
      generatedAt: new Date().toISOString(),
      groupedResults: [],
      inputs: ["bom.json"],
      results: [
        {
          assessment: {
            confidenceLabel: "high",
            erroredTargets: 0,
            reasons: ["Correlated local workflow dispatch chain."],
            score: 88,
            severity: "critical",
          },
          findings: [
            {
              attackTactics: ["TA0004"],
              attackTechniques: ["T1528"],
              category: "ci-permission",
              evidence: {
                hasLocalDispatchReceiver: "true",
                localReceiverMatchBasis: "workflow:release.yml",
                localReceiverWorkflowFiles: ".github/workflows/release.yml",
                localReceiverWorkflowNames: "Release workflow",
              },
              location: {
                file: ".github/workflows/sender.yml",
              },
              message: "Dispatch chain reaches local receiver",
              mitigation: "Split dispatchers from fork-reachable jobs.",
              ruleId: "CI-019",
              severity: "critical",
            },
          ],
          repoUrl: "https://github.com/example/repo",
          sourceDirectoryConfidence: "high",
          status: "audited",
          target: {
            bomRefs: ["pkg:npm/left-pad@1.3.0"],
            name: "left-pad",
            purl: "pkg:npm/left-pad@1.3.0",
            type: "npm",
            version: "1.3.0",
          },
        },
      ],
      summary: {
        erroredTargets: 0,
        inputBomCount: 1,
        scannedTargets: 1,
        skippedTargets: 0,
        totalTargets: 1,
      },
      tool: {
        name: "cdx-audit",
        version: "12.3.1",
      },
    };

    const consoleOutput = renderConsoleReport(report, { minSeverity: "low" });
    assert.match(consoleOutput, /sender\.yml -> Release workflow/);

    const sarifText = renderAuditReport("sarif", report, {
      minSeverity: "low",
    });
    const sarif = JSON.parse(sarifText);
    const sarifResult = sarif.runs[0].results[0];
    assert.match(
      sarifResult.properties.localDispatchEdge,
      /sender\.yml -> Release workflow/,
    );
    assert.strictEqual(sarifResult.relatedLocations.length, 1);
    assert.strictEqual(
      sarifResult.relatedLocations[0].physicalLocation.artifactLocation.uri,
      ".github/workflows/release.yml",
    );
  });
});

describe("auditTarget() cache resume", () => {
  it("reuses a cached child SBOM from the workspace without resolving or regenerating source", async () => {
    const workspaceDir = mkdtempSync(
      path.join(os.tmpdir(), "cdx-audit-workspace-"),
    );
    const target = {
      bomRefs: ["pkg:npm/@scope/pkg@1.0.0"],
      name: "pkg",
      namespace: "@scope",
      purl: "pkg:npm/%40scope/pkg@1.0.0",
      properties: [],
      type: "npm",
      version: "1.0.0",
    };
    const targetDir = path.join(workspaceDir, auditTargetSlug(target));
    const cacheDir = path.join(targetDir, ".cdx-audit");
    const cachedBom = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [],
    };
    writeJson(path.join(cacheDir, "source-bom.json"), cachedBom);
    writeJson(path.join(cacheDir, "source-bom.meta.json"), {
      repoUrl: "https://github.com/scope/pkg.git",
      resolution: {
        name: "pkg",
        namespace: "@scope",
        repoUrl: "https://github.com/scope/pkg.git",
        type: "npm",
        version: "1.0.0",
      },
      scanDirRelative: ".",
      sourceDirectoryConfidence: "high",
      versionMatched: true,
    });

    const createBomStub = sinon.stub().resolves({ bomJson: cachedBom });
    const resolveGitUrlFromPurlStub = sinon.stub().resolves({
      repoUrl: "https://github.com/scope/pkg.git",
    });
    const auditBomStub = sinon.stub().resolves([]);
    const { auditTarget } = await esmock("./index.js", {
      "../cli/index.js": { createBom: createBomStub },
      "../core/logger.js": { thoughtLog: sinon.stub() },
      "../inventory/source.js": {
        checkoutClonedRepository: sinon.stub().returns({ status: 0 }),
        cleanupSourceDir: sinon.stub(),
        findGitRefForPurlVersion: sinon.stub().returns(undefined),
        hardenedGitCommand: sinon.stub(),
        resolveGitUrlFromPurl: resolveGitUrlFromPurlStub,
        resolvePurlSourceDirectory: sinon.stub().returns(targetDir),
        sanitizeRemoteUrlForLogs: (value) => value,
      },
      "../core/paths.js": { dirNameStr: path.resolve(".") },
      "../core/fs.js": {
        getTmpDir: () => os.tmpdir(),
        safeExistsSync: (filePath) => existsSync(filePath),
        safeMkdirSync: (filePath, options) => mkdirSync(filePath, options),
      },
      "../stages/postgen/auditBom.js": { auditBom: auditBomStub },
      "../stages/postgen/postgen.js": {
        postProcess: sinon.stub().callsFake((bomNSData) => bomNSData),
      },
    });

    try {
      const result = await auditTarget(target, {
        maxTargets: 1,
        minSeverity: "low",
        workspaceDir,
      });

      assert.strictEqual(result.status, "audited");
      assert.strictEqual(result.cacheHit, true);
      assert.strictEqual(createBomStub.callCount, 0);
      assert.strictEqual(resolveGitUrlFromPurlStub.callCount, 0);
      assert.strictEqual(auditBomStub.callCount, 1);
    } finally {
      rmSync(workspaceDir, { force: true, recursive: true });
    }
  });
});

describe("auditTarget() resolution metadata", () => {
  it("masks URL credentials in the result and the workspace cache but clones the resolved URL", async () => {
    const workspaceDir = mkdtempSync(
      path.join(os.tmpdir(), "cdx-audit-workspace-"),
    );
    const target = {
      bomRefs: ["pkg:npm/pkg@1.0.0"],
      name: "pkg",
      purl: "pkg:npm/pkg@1.0.0",
      properties: [],
      type: "npm",
      version: "1.0.0",
    };
    const childBom = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [],
    };
    const repoUrl = "https://ci-bot:repo-token@example.com/scope/pkg.git";
    const hardenedGitCommandStub = sinon.stub().returns({ status: 0 });
    const { auditTarget } = await esmock("./index.js", {
      "../cli/index.js": {
        createBom: sinon.stub().resolves({ bomJson: childBom }),
      },
      "../core/logger.js": { thoughtLog: sinon.stub() },
      "../inventory/source.js": {
        checkoutClonedRepository: sinon.stub().returns({ status: 0 }),
        cleanupSourceDir: sinon.stub(),
        findGitRefForPurlVersion: sinon.stub().returns(undefined),
        hardenedGitCommand: hardenedGitCommandStub,
        resolveGitUrlFromPurl: sinon.stub().resolves({
          name: "pkg",
          registry: "https://svc-audit:registry-password@npm.example.com/",
          repoUrl,
          type: "npm",
          version: "1.0.0",
        }),
        resolvePurlSourceDirectory: sinon.stub().returnsArg(0),
      },
      "../core/paths.js": { dirNameStr: path.resolve(".") },
      "../core/fs.js": {
        getTmpDir: () => os.tmpdir(),
        safeExistsSync: (filePath) => existsSync(filePath),
        safeMkdirSync: (filePath, options) => mkdirSync(filePath, options),
      },
      "../stages/postgen/auditBom.js": { auditBom: sinon.stub().resolves([]) },
      "../stages/postgen/postgen.js": {
        postProcess: sinon.stub().callsFake((bomNSData) => bomNSData),
      },
    });

    try {
      const result = await auditTarget(target, {
        maxTargets: 1,
        minSeverity: "low",
        workspaceDir,
      });
      const cachedMetadata = JSON.parse(
        readFileSync(
          path.join(
            workspaceDir,
            auditTargetSlug(target),
            ".cdx-audit",
            "source-bom.meta.json",
          ),
          "utf8",
        ),
      );

      assert.strictEqual(result.status, "audited");
      assert.ok(hardenedGitCommandStub.firstCall.args[0].includes(repoUrl));
      for (const resolution of [result.resolution, cachedMetadata.resolution]) {
        assert.strictEqual(
          resolution.repoUrl,
          "https://***:***@example.com/scope/pkg.git",
        );
        assert.strictEqual(
          resolution.registry,
          "https://***:***@npm.example.com/",
        );
      }
    } finally {
      rmSync(workspaceDir, { force: true, recursive: true });
    }
  });
});

describe("auditTarget() default branch recheck", () => {
  it("downgrades severity when findings are fixed in default branch", async () => {
    const workspaceDir = mkdtempSync(
      path.join(os.tmpdir(), "cdx-audit-recheck-"),
    );
    const target = {
      bomRefs: ["pkg:pypi/typer@0.9.0"],
      name: "typer",
      purl: "pkg:pypi/typer@0.9.0",
      properties: [],
      type: "pypi",
      version: "0.9.0",
    };
    const targetDir = path.join(workspaceDir, auditTargetSlug(target));
    const cacheDir = path.join(targetDir, ".cdx-audit");
    const cachedBom = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [],
      formulation: [{ components: [] }],
    };
    writeJson(path.join(cacheDir, "source-bom.json"), cachedBom);
    writeJson(path.join(cacheDir, "source-bom.meta.json"), {
      repoUrl: "https://github.com/tiangolo/typer.git",
      resolution: {
        name: "typer",
        repoUrl: "https://github.com/tiangolo/typer.git",
        type: "pypi",
        version: "0.9.0",
      },
      scanDirRelative: ".",
      sourceDirectoryConfidence: "high",
      versionMatched: true,
    });

    // First call returns critical findings; second call returns the same rule in
    // a different default-branch file, which should not retain the fixed finding.
    const auditBomStub = sinon.stub();
    auditBomStub.onFirstCall().resolves([
      {
        category: "ci-permission",
        location: { file: ".github/workflows/ci.yml" },
        message: "Workflow uses pull_request_target trigger",
        ruleId: "CI-007",
        severity: "critical",
      },
      {
        category: "ci-permission",
        location: { file: ".github/workflows/ci.yml" },
        message: "Checkout step pulls PR head inside pull_request_target",
        ruleId: "CI-019",
        severity: "critical",
      },
      {
        category: "dependency-source",
        location: { file: "requirements.txt" },
        message: "Dependency pinned to mutable git reference",
        ruleId: "DEP-001",
        severity: "high",
      },
    ]);
    auditBomStub.onSecondCall().resolves([
      {
        category: "ci-permission",
        location: { file: ".github\\workflows\\release.yml" },
        message: "Workflow uses pull_request_target trigger elsewhere",
        ruleId: "CI-007",
        severity: "high",
      },
    ]);

    const cloneStub = sinon.stub();
    const createBomStub = sinon.stub().resolves({ bomJson: cachedBom });
    const { auditTarget } = await esmock("./index.js", {
      "../cli/index.js": { createBom: createBomStub },
      "../core/logger.js": { thoughtLog: sinon.stub() },
      "../inventory/source.js": {
        checkoutClonedRepository: sinon.stub().returns({ status: 0 }),
        cleanupSourceDir: sinon.stub(),
        findGitRefForPurlVersion: sinon.stub().returns("0.9.0"),
        hardenedGitCommand: cloneStub.returns({ status: 0 }),
        resolveGitUrlFromPurl: sinon.stub().resolves({
          name: "typer",
          repoUrl: "https://github.com/tiangolo/typer.git",
          type: "pypi",
          version: "0.9.0",
        }),
        resolvePurlSourceDirectory: sinon.stub().returns(undefined),
        sanitizeRemoteUrlForLogs: (value) => value,
      },
      "../core/paths.js": { dirNameStr: path.resolve(".") },
      "../core/fs.js": {
        getTmpDir: () => os.tmpdir(),
        safeExistsSync: (filePath) => existsSync(filePath),
        safeMkdirSync: (filePath, options) => mkdirSync(filePath, options),
        safeMkdtempSync: (prefix) => mkdtempSync(prefix),
        safeRmSync: (filePath, options) => rmSync(filePath, options),
      },
      "../core/activity.js": { isDryRun: false },
      "../stages/postgen/auditBom.js": { auditBom: auditBomStub },
      "../stages/postgen/postgen.js": {
        postProcess: sinon.stub().callsFake((bomNSData) => bomNSData),
      },
    });

    try {
      const result = await auditTarget(target, {
        maxTargets: 1,
        minSeverity: "low",
        workspaceDir,
      });

      assert.strictEqual(result.status, "audited");
      // Source-derived findings should be removed since they're fixed in default branch
      // Contextual PROV-002 finding (no location.file) is retained
      assert.strictEqual(result.findings.length, 1);
      assert.strictEqual(result.findings[0].ruleId, "PROV-002");
      assert.strictEqual(result.assessment.defaultBranchRechecked, true);
      assert.strictEqual(result.assessment.findingsFixedInDefaultBranch, 3);
      // Severity should be downgraded from critical/high to something lower
      assert.ok(
        result.assessment.severity !== "critical" &&
          result.assessment.severity !== "high",
        "severity should be downgraded after default branch recheck",
      );
    } finally {
      rmSync(workspaceDir, { force: true, recursive: true });
    }
  });

  it("leaves the default-branch recheck undone once the time budget is spent", async () => {
    const workspaceDir = mkdtempSync(
      path.join(os.tmpdir(), "cdx-audit-recheck-budget-"),
    );
    const target = {
      bomRefs: ["pkg:pypi/typer@0.9.0"],
      name: "typer",
      purl: "pkg:pypi/typer@0.9.0",
      properties: [],
      type: "pypi",
      version: "0.9.0",
    };
    const targetDir = path.join(workspaceDir, auditTargetSlug(target));
    const cacheDir = path.join(targetDir, ".cdx-audit");
    const cachedBom = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [],
      formulation: [{ components: [] }],
    };
    writeJson(path.join(cacheDir, "source-bom.json"), cachedBom);
    writeJson(path.join(cacheDir, "source-bom.meta.json"), {
      repoUrl: "https://github.com/tiangolo/typer.git",
      resolution: {
        name: "typer",
        repoUrl: "https://github.com/tiangolo/typer.git",
        type: "pypi",
        version: "0.9.0",
      },
      scanDirRelative: ".",
      sourceDirectoryConfidence: "high",
      versionMatched: true,
    });

    // First call returns critical findings; second call returns the same rule in
    // a different default-branch file, which should not retain the fixed finding.
    const auditBomStub = sinon.stub();
    auditBomStub.onFirstCall().resolves([
      {
        category: "ci-permission",
        location: { file: ".github/workflows/ci.yml" },
        message: "Workflow uses pull_request_target trigger",
        ruleId: "CI-007",
        severity: "critical",
      },
      {
        category: "ci-permission",
        location: { file: ".github/workflows/ci.yml" },
        message: "Checkout step pulls PR head inside pull_request_target",
        ruleId: "CI-019",
        severity: "critical",
      },
      {
        category: "dependency-source",
        location: { file: "requirements.txt" },
        message: "Dependency pinned to mutable git reference",
        ruleId: "DEP-001",
        severity: "high",
      },
    ]);
    auditBomStub.onSecondCall().resolves([
      {
        category: "ci-permission",
        location: { file: ".github\\workflows\\release.yml" },
        message: "Workflow uses pull_request_target trigger elsewhere",
        ruleId: "CI-007",
        severity: "high",
      },
    ]);

    const cloneStub = sinon.stub();
    const createBomStub = sinon.stub().resolves({ bomJson: cachedBom });
    const { auditTarget } = await esmock("./index.js", {
      "../cli/index.js": { createBom: createBomStub },
      "../core/logger.js": { thoughtLog: sinon.stub() },
      "../inventory/source.js": {
        checkoutClonedRepository: sinon.stub().returns({ status: 0 }),
        cleanupSourceDir: sinon.stub(),
        findGitRefForPurlVersion: sinon.stub().returns("0.9.0"),
        hardenedGitCommand: cloneStub.returns({ status: 0 }),
        resolveGitUrlFromPurl: sinon.stub().resolves({
          name: "typer",
          repoUrl: "https://github.com/tiangolo/typer.git",
          type: "pypi",
          version: "0.9.0",
        }),
        resolvePurlSourceDirectory: sinon.stub().returns(undefined),
        sanitizeRemoteUrlForLogs: (value) => value,
      },
      "../core/paths.js": { dirNameStr: path.resolve(".") },
      "../core/fs.js": {
        getTmpDir: () => os.tmpdir(),
        safeExistsSync: (filePath) => existsSync(filePath),
        safeMkdirSync: (filePath, options) => mkdirSync(filePath, options),
        safeMkdtempSync: (prefix) => mkdtempSync(prefix),
        safeRmSync: (filePath, options) => rmSync(filePath, options),
      },
      "../core/activity.js": { isDryRun: false },
      "../stages/postgen/auditBom.js": { auditBom: auditBomStub },
      "../stages/postgen/postgen.js": {
        postProcess: sinon.stub().callsFake((bomNSData) => bomNSData),
      },
    });

    try {
      const result = await auditTarget(target, {
        _auditDeadline: 0,
        maxTargets: 1,
        minSeverity: "low",
        workspaceDir,
      });

      assert.strictEqual(result.status, "audited");
      // No second SBOM: the default branch was never cloned or audited.
      sinon.assert.calledOnce(auditBomStub);
      assert.strictEqual(result.assessment.defaultBranchRecheck, "time-budget");
      assert.strictEqual(result.assessment.defaultBranchRechecked, undefined);
      assert.ok(result.findings.length > 1);
    } finally {
      rmSync(workspaceDir, { force: true, recursive: true });
    }
  });

  it("retains Python source heuristic findings still present on default branch", async () => {
    const workspaceDir = mkdtempSync(
      path.join(os.tmpdir(), "cdx-audit-recheck-pysrc-"),
    );
    const target = {
      bomRefs: ["pkg:pypi/demo@1.0.0"],
      name: "demo",
      purl: "pkg:pypi/demo@1.0.0",
      properties: [],
      type: "pypi",
      version: "1.0.0",
    };
    const targetDir = path.join(workspaceDir, auditTargetSlug(target));
    const cacheDir = path.join(targetDir, ".cdx-audit");
    const suspiciousSetup = [
      "from setuptools import setup",
      "import base64",
      "import os",
      "payload = base64.b64decode('bHM=')",
      "os.system(payload.decode())",
      "setup(name='demo')",
    ].join("\n");
    mkdirSync(targetDir, { recursive: true });
    writeFileSync(path.join(targetDir, "setup.py"), suspiciousSetup);
    const cachedBom = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [],
      formulation: [{ components: [] }],
    };
    writeJson(path.join(cacheDir, "source-bom.json"), cachedBom);
    writeJson(path.join(cacheDir, "source-bom.meta.json"), {
      repoUrl: "https://github.com/acme/demo.git",
      resolution: {
        name: "demo",
        repoUrl: "https://github.com/acme/demo.git",
        type: "pypi",
        version: "1.0.0",
      },
      scanDirRelative: ".",
      sourceDirectoryConfidence: "high",
      versionMatched: true,
    });

    const auditBomStub = sinon.stub().resolves([]);
    const cloneStub = sinon.stub().callsFake((args) => {
      const cloneDir = args.at(-1);
      mkdirSync(cloneDir, { recursive: true });
      writeFileSync(path.join(cloneDir, "setup.py"), suspiciousSetup);
      return { status: 0 };
    });
    const { auditTarget } = await esmock("./index.js", {
      "../cli/index.js": {
        createBom: sinon.stub().resolves({ bomJson: cachedBom }),
      },
      "../core/logger.js": { thoughtLog: sinon.stub() },
      "../inventory/source.js": {
        checkoutClonedRepository: sinon.stub().returns({ status: 0 }),
        cleanupSourceDir: sinon.stub(),
        findGitRefForPurlVersion: sinon.stub().returns("1.0.0"),
        hardenedGitCommand: cloneStub,
        resolveGitUrlFromPurl: sinon.stub().resolves({
          name: "demo",
          repoUrl: "https://github.com/acme/demo.git",
          type: "pypi",
          version: "1.0.0",
        }),
        resolvePurlSourceDirectory: sinon.stub().returns(undefined),
        sanitizeRemoteUrlForLogs: (value) => value,
      },
      "../core/paths.js": { dirNameStr: path.resolve(".") },
      "../core/fs.js": {
        getTmpDir: () => os.tmpdir(),
        safeExistsSync: (filePath) => existsSync(filePath),
        safeMkdirSync: (filePath, options) => mkdirSync(filePath, options),
        safeMkdtempSync: (prefix) => mkdtempSync(prefix),
        safeRmSync: (filePath, options) => rmSync(filePath, options),
      },
      "../core/activity.js": { isDryRun: false },
      "../stages/postgen/auditBom.js": { auditBom: auditBomStub },
      "../stages/postgen/postgen.js": {
        postProcess: sinon.stub().callsFake((bomNSData) => bomNSData),
      },
    });

    try {
      const result = await auditTarget(target, {
        maxTargets: 1,
        minSeverity: "low",
        workspaceDir,
      });

      assert.strictEqual(result.status, "audited");
      assert.ok(
        result.findings.some((finding) => finding.ruleId === "PYSRC-001"),
      );
      assert.strictEqual(result.assessment.defaultBranchRechecked, undefined);
    } finally {
      rmSync(workspaceDir, { force: true, recursive: true });
    }
  });

  it("retains findings located by absolute checkout paths that are still present on default branch", async () => {
    const workspaceDir = mkdtempSync(
      path.join(os.tmpdir(), "cdx-audit-recheck-abs-"),
    );
    const target = {
      bomRefs: ["pkg:npm/acme/demo@1.0.0"],
      name: "demo",
      namespace: "acme",
      purl: "pkg:npm/acme/demo@1.0.0",
      properties: [],
      type: "npm",
      version: "1.0.0",
    };
    const targetDir = path.join(workspaceDir, auditTargetSlug(target));
    const cacheDir = path.join(targetDir, ".cdx-audit");
    const cachedBom = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [],
      formulation: [{ components: [] }],
    };
    writeJson(path.join(cacheDir, "source-bom.json"), cachedBom);
    writeJson(path.join(cacheDir, "source-bom.meta.json"), {
      repoUrl: "https://github.com/acme/demo.git",
      resolution: {
        name: "demo",
        repoUrl: "https://github.com/acme/demo.git",
        type: "npm",
        version: "1.0.0",
      },
      scanDirRelative: ".",
      sourceDirectoryConfidence: "high",
      versionMatched: true,
    });

    // Rules locate findings by the absolute path of the file inside the scanned
    // checkout. The version scan runs on the cached workspace checkout and the
    // default-branch scan on a fresh temporary clone, so the same workflow file
    // is reported under two different directories.
    const createBomStub = sinon.stub().resolves({ bomJson: cachedBom });
    const auditBomStub = sinon.stub().callsFake(() => {
      const scanDir =
        auditBomStub.callCount === 1
          ? targetDir
          : createBomStub.lastCall.args[0];
      const workflowFile = path.join(scanDir, ".github/workflows/ci.yml");
      const workflowFindings = [
        {
          category: "ci-permission",
          location: { file: workflowFile },
          message: "Workflow uses pull_request_target trigger",
          ruleId: "CI-007",
          severity: "critical",
        },
        {
          category: "ci-permission",
          location: { file: workflowFile },
          message: "Checkout step pulls PR head inside pull_request_target",
          ruleId: "CI-019",
          severity: "critical",
        },
      ];
      if (auditBomStub.callCount > 1) {
        return Promise.resolve(workflowFindings);
      }
      return Promise.resolve(
        workflowFindings.concat({
          category: "dependency-source",
          location: { file: path.join(scanDir, "package.json") },
          message: "Dependency pinned to mutable git reference",
          ruleId: "DEP-001",
          severity: "high",
        }),
      );
    });
    const { auditTarget } = await esmock("./index.js", {
      "../cli/index.js": { createBom: createBomStub },
      "../core/logger.js": { thoughtLog: sinon.stub() },
      "../inventory/source.js": {
        checkoutClonedRepository: sinon.stub().returns({ status: 0 }),
        cleanupSourceDir: sinon.stub(),
        findGitRefForPurlVersion: sinon.stub().returns("1.0.0"),
        hardenedGitCommand: sinon.stub().returns({ status: 0 }),
        resolveGitUrlFromPurl: sinon.stub().resolves({
          name: "demo",
          repoUrl: "https://github.com/acme/demo.git",
          type: "npm",
          version: "1.0.0",
        }),
        resolvePurlSourceDirectory: sinon.stub().returns(undefined),
        sanitizeRemoteUrlForLogs: (value) => value,
      },
      "../core/paths.js": { dirNameStr: path.resolve(".") },
      "../core/fs.js": {
        getTmpDir: () => os.tmpdir(),
        safeExistsSync: (filePath) => existsSync(filePath),
        safeMkdirSync: (filePath, options) => mkdirSync(filePath, options),
        safeMkdtempSync: (prefix) => mkdtempSync(prefix),
        safeRmSync: (filePath, options) => rmSync(filePath, options),
      },
      "../core/activity.js": { isDryRun: false },
      "../stages/postgen/auditBom.js": { auditBom: auditBomStub },
      "../stages/postgen/postgen.js": {
        postProcess: sinon.stub().callsFake((bomNSData) => bomNSData),
      },
    });

    try {
      const result = await auditTarget(target, {
        maxTargets: 1,
        minSeverity: "low",
        workspaceDir,
      });

      assert.strictEqual(result.status, "audited");
      assert.strictEqual(auditBomStub.callCount, 2);
      assert.notStrictEqual(createBomStub.lastCall.args[0], targetDir);
      const ruleIds = result.findings.map((finding) => finding.ruleId);
      assert.ok(ruleIds.includes("CI-007"));
      assert.ok(ruleIds.includes("CI-019"));
      assert.ok(!ruleIds.includes("DEP-001"));
      assert.strictEqual(result.assessment.defaultBranchRechecked, true);
      assert.strictEqual(result.assessment.findingsFixedInDefaultBranch, 1);
    } finally {
      rmSync(workspaceDir, { force: true, recursive: true });
    }
  });

  it("keeps the repository URL query string out of the result when the clone fails", async () => {
    const workspaceDir = mkdtempSync(
      path.join(os.tmpdir(), "cdx-audit-clone-error-"),
    );
    const target = {
      bomRefs: ["pkg:npm/acme/demo@1.0.0"],
      name: "demo",
      namespace: "acme",
      purl: "pkg:npm/acme/demo@1.0.0",
      properties: [],
      type: "npm",
      version: "1.0.0",
    };
    const { auditTarget } = await esmock("./index.js", {
      "../cli/index.js": { createBom: sinon.stub() },
      "../core/logger.js": { thoughtLog: sinon.stub() },
      "../inventory/source.js": {
        cleanupSourceDir: sinon.stub(),
        findGitRefForPurlVersion: sinon.stub().returns(undefined),
        hardenedGitCommand: sinon.stub().returns({
          status: 128,
          stderr:
            "fatal: unable to access 'https://git.example.com/acme/demo.git?X-Amz-Signature=abc123/': The requested URL returned error: 403",
        }),
        resolveGitUrlFromPurl: sinon.stub().resolves({
          name: "demo",
          repoUrl:
            "https://ci-bot:hunter2@git.example.com/acme/demo.git?X-Amz-Signature=abc123",
          type: "npm",
          version: "1.0.0",
        }),
        resolvePurlSourceDirectory: sinon.stub().returns(undefined),
      },
      "../core/paths.js": { dirNameStr: path.resolve(".") },
      "../core/activity.js": { isDryRun: false },
    });

    try {
      const result = await auditTarget(target, {
        maxTargets: 1,
        minSeverity: "low",
        workspaceDir,
      });

      assert.strictEqual(result.status, "error");
      assert.strictEqual(
        result.repoUrl,
        "https://***:***@git.example.com/acme/demo.git",
      );
      assert.match(result.error, /unable to access/);
      assert.doesNotMatch(result.error, /abc123|hunter2/);
    } finally {
      rmSync(workspaceDir, { force: true, recursive: true });
    }
  });

  it("logs non-Error default-branch recheck failures safely", async () => {
    const workspaceDir = mkdtempSync(
      path.join(os.tmpdir(), "cdx-audit-recheck-log-"),
    );
    const target = {
      bomRefs: ["pkg:npm/acme/demo@1.0.0"],
      name: "demo",
      namespace: "acme",
      purl: "pkg:npm/acme/demo@1.0.0",
      properties: [],
      type: "npm",
      version: "1.0.0",
    };
    const targetDir = path.join(workspaceDir, auditTargetSlug(target));
    const cacheDir = path.join(targetDir, ".cdx-audit");
    const cachedBom = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [],
      formulation: [{ components: [] }],
    };
    writeJson(path.join(cacheDir, "source-bom.json"), cachedBom);
    writeJson(path.join(cacheDir, "source-bom.meta.json"), {
      repoUrl: "https://github.com/acme/demo.git",
      resolution: {
        name: "demo",
        repoUrl: "https://github.com/acme/demo.git",
        type: "npm",
        version: "1.0.0",
      },
      scanDirRelative: ".",
      sourceDirectoryConfidence: "high",
      versionMatched: true,
    });

    const auditBomStub = sinon.stub().resolves([
      {
        category: "ci-permission",
        location: { file: ".github/workflows/ci.yml" },
        message: "Workflow uses pull_request_target trigger",
        ruleId: "CI-007",
        severity: "critical",
      },
      {
        category: "ci-permission",
        location: { file: ".github/workflows/ci.yml" },
        message: "Checkout step pulls PR head inside pull_request_target",
        ruleId: "CI-019",
        severity: "critical",
      },
      {
        category: "dependency-source",
        location: { file: "package.json" },
        message: "Dependency pinned to mutable git reference",
        ruleId: "DEP-001",
        severity: "high",
      },
    ]);
    const thoughtLogStub = sinon.stub();
    const { auditTarget } = await esmock("./index.js", {
      "../cli/index.js": {
        createBom: sinon.stub().callsFake(() => {
          throw "default branch failure";
        }),
      },
      "../core/logger.js": { thoughtLog: thoughtLogStub },
      "../inventory/source.js": {
        checkoutClonedRepository: sinon.stub().returns({ status: 0 }),
        cleanupSourceDir: sinon.stub(),
        findGitRefForPurlVersion: sinon.stub().returns("1.0.0"),
        hardenedGitCommand: sinon.stub().returns({ status: 0 }),
        resolveGitUrlFromPurl: sinon.stub().resolves({
          name: "demo",
          repoUrl: "https://github.com/acme/demo.git",
          type: "npm",
          version: "1.0.0",
        }),
        resolvePurlSourceDirectory: sinon.stub().returns(undefined),
        sanitizeRemoteUrlForLogs: (value) => value,
      },
      "../core/paths.js": { dirNameStr: path.resolve(".") },
      "../core/fs.js": {
        getTmpDir: () => os.tmpdir(),
        safeExistsSync: (filePath) => existsSync(filePath),
        safeMkdirSync: (filePath, options) => mkdirSync(filePath, options),
        safeMkdtempSync: (prefix) => mkdtempSync(prefix),
        safeRmSync: (filePath, options) => rmSync(filePath, options),
      },
      "../core/activity.js": { isDryRun: false },
      "../stages/postgen/auditBom.js": { auditBom: auditBomStub },
      "../stages/postgen/postgen.js": {
        postProcess: sinon.stub().callsFake((bomNSData) => bomNSData),
      },
    });

    try {
      const result = await auditTarget(target, {
        maxTargets: 1,
        minSeverity: "low",
        workspaceDir,
      });
      assert.strictEqual(result.status, "audited");
      assert.ok(result.findings.some((finding) => finding.ruleId === "CI-007"));
      assert.ok(
        thoughtLogStub.calledWithMatch(
          "Default branch recheck failed, keeping original findings.",
          {
            error: "default branch failure",
            purl: target.purl,
          },
        ),
        JSON.stringify(thoughtLogStub.getCalls().map((call) => call.args)),
      );
    } finally {
      rmSync(workspaceDir, { force: true, recursive: true });
    }
  });

  it("skips recheck when skipDefaultBranchRecheck option is set", async () => {
    const workspaceDir = mkdtempSync(
      path.join(os.tmpdir(), "cdx-audit-recheck-skip-"),
    );
    const target = {
      bomRefs: ["pkg:pypi/typer@0.9.0"],
      name: "typer",
      purl: "pkg:pypi/typer@0.9.0",
      properties: [],
      type: "pypi",
      version: "0.9.0",
    };
    const targetDir = path.join(workspaceDir, auditTargetSlug(target));
    const cacheDir = path.join(targetDir, ".cdx-audit");
    const cachedBom = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [],
      formulation: [{ components: [] }],
    };
    writeJson(path.join(cacheDir, "source-bom.json"), cachedBom);
    writeJson(path.join(cacheDir, "source-bom.meta.json"), {
      repoUrl: "https://github.com/tiangolo/typer.git",
      resolution: {
        name: "typer",
        repoUrl: "https://github.com/tiangolo/typer.git",
        type: "pypi",
        version: "0.9.0",
      },
      scanDirRelative: ".",
      sourceDirectoryConfidence: "high",
      versionMatched: true,
    });

    const auditBomStub = sinon.stub().resolves([
      {
        category: "ci-permission",
        location: { file: ".github/workflows/ci.yml" },
        message: "Workflow uses pull_request_target trigger",
        ruleId: "CI-007",
        severity: "high",
      },
      {
        category: "ci-permission",
        location: { file: ".github/workflows/ci.yml" },
        message: "Checkout step pulls PR head inside pull_request_target",
        ruleId: "CI-019",
        severity: "critical",
      },
      {
        category: "dependency-source",
        location: { file: "requirements.txt" },
        message: "Dependency pinned to mutable git reference",
        ruleId: "DEP-001",
        severity: "high",
      },
    ]);

    const { auditTarget } = await esmock("./index.js", {
      "../cli/index.js": {
        createBom: sinon.stub().resolves({ bomJson: cachedBom }),
      },
      "../core/logger.js": { thoughtLog: sinon.stub() },
      "../inventory/source.js": {
        checkoutClonedRepository: sinon.stub().returns({ status: 0 }),
        cleanupSourceDir: sinon.stub(),
        findGitRefForPurlVersion: sinon.stub().returns("0.9.0"),
        hardenedGitCommand: sinon.stub().returns({ status: 0 }),
        resolveGitUrlFromPurl: sinon.stub().resolves({
          name: "typer",
          repoUrl: "https://github.com/tiangolo/typer.git",
          type: "pypi",
          version: "0.9.0",
        }),
        resolvePurlSourceDirectory: sinon.stub().returns(undefined),
        sanitizeRemoteUrlForLogs: (value) => value,
      },
      "../core/paths.js": { dirNameStr: path.resolve(".") },
      "../core/fs.js": {
        getTmpDir: () => os.tmpdir(),
        safeExistsSync: (filePath) => existsSync(filePath),
        safeMkdirSync: (filePath, options) => mkdirSync(filePath, options),
        safeMkdtempSync: (prefix) => mkdtempSync(prefix),
        safeRmSync: (filePath, options) => rmSync(filePath, options),
      },
      "../core/activity.js": { isDryRun: false },
      "../stages/postgen/auditBom.js": { auditBom: auditBomStub },
      "../stages/postgen/postgen.js": {
        postProcess: sinon.stub().callsFake((bomNSData) => bomNSData),
      },
    });

    try {
      const result = await auditTarget(target, {
        maxTargets: 1,
        minSeverity: "low",
        skipDefaultBranchRecheck: true,
        workspaceDir,
      });

      assert.strictEqual(result.status, "audited");
      // auditBom should only be called once (no recheck)
      assert.strictEqual(auditBomStub.callCount, 1);
      // Findings should remain unchanged (3 from auditBom + 1 contextual PROV-002)
      assert.strictEqual(result.findings.length, 4);
      assert.strictEqual(result.assessment.defaultBranchRechecked, undefined);
    } finally {
      rmSync(workspaceDir, { force: true, recursive: true });
    }
  });
});

describe("auditTarget() checkout", () => {
  it("reports a repository that is too large to check out as a clone error", async () => {
    const workspaceDir = mkdtempSync(
      path.join(os.tmpdir(), "cdx-audit-checkout-"),
    );
    const target = {
      bomRefs: ["pkg:npm/demo@1.0.0"],
      name: "demo",
      purl: "pkg:npm/demo@1.0.0",
      properties: [],
      type: "npm",
      version: "1.0.0",
    };
    const refusal =
      "The repository checks out to 1214 files and directories holding 1258291240 bytes";
    const cloneStub = sinon.stub().callsFake((args) => {
      mkdirSync(path.join(args.at(-1), ".git"), { recursive: true });
      return { status: 0 };
    });
    const checkoutStub = sinon.stub().returns({ status: 1, stderr: refusal });
    const createBomStub = sinon.stub();
    const { auditTarget } = await esmock("./index.js", {
      "../cli/index.js": { createBom: createBomStub },
      "../core/logger.js": { thoughtLog: sinon.stub() },
      "../inventory/source.js": {
        checkoutClonedRepository: checkoutStub,
        cleanupSourceDir: sinon.stub(),
        findGitRefForPurlVersion: sinon.stub().returns("v1.0.0"),
        hardenedGitCommand: cloneStub,
        resolveGitUrlFromPurl: sinon.stub().resolves({
          name: "demo",
          repoUrl: "https://github.com/acme/demo.git",
          type: "npm",
          version: "1.0.0",
        }),
        resolvePurlSourceDirectory: sinon.stub().returns(undefined),
        sanitizeRemoteUrlForLogs: (value) => value,
      },
      "../core/paths.js": { dirNameStr: path.resolve(".") },
      "../core/activity.js": { isDryRun: false },
    });

    try {
      const result = await auditTarget(target, {
        maxTargets: 1,
        minSeverity: "low",
        workspaceDir,
      });

      assert.strictEqual(result.status, "error");
      assert.strictEqual(result.errorType, "clone");
      assert.ok(result.error.includes(refusal), result.error);
      // Cloned once without a checkout, and not tried again: the size of the
      // tree does not change between attempts.
      sinon.assert.calledOnce(cloneStub);
      assert.ok(cloneStub.firstCall.args[0].includes("--no-checkout"));
      sinon.assert.calledOnce(checkoutStub);
      sinon.assert.notCalled(createBomStub);
      // The clone that was refused does not stay in the workspace.
      assert.ok(!existsSync(checkoutStub.firstCall.args[0]));
    } finally {
      rmSync(workspaceDir, { force: true, recursive: true });
    }
  });
});

describe("attachLicenseViolations", () => {
  const policy = {
    license_policies: [
      { license_key: "GPL-3.0-only", label: "prohibited" },
      { license_key: "BSD-2-Clause", label: "warning" },
    ],
  };

  it("aggregates and dedupes input BOM and child SBOM violations", () => {
    const report = {
      summary: {},
      results: [
        {
          target: { purl: "pkg:npm/dep-a@1.0.0" },
          // Surfaced from the cloned child SBOM; one entry duplicates the input
          // BOM violation and must be collapsed.
          licenseViolations: [
            {
              ref: "pkg:npm/gpllib@1.0.0",
              license: "GPL-3.0-only",
              alert: "error",
              category: "Copyleft",
            },
            {
              ref: "pkg:npm/deeptransitive@9.9.9",
              license: "GPL-3.0-only",
              alert: "error",
              category: "Copyleft",
            },
          ],
        },
      ],
    };
    const inputBoms = [
      {
        source: "bom.json",
        bomJson: {
          components: [
            {
              name: "gpllib",
              purl: "pkg:npm/gpllib@1.0.0",
              licenses: [{ license: { id: "GPL-3.0-only" } }],
            },
            {
              name: "bsdlib",
              purl: "pkg:npm/bsdlib@2.0.0",
              licenses: [{ license: { id: "BSD-2-Clause" } }],
            },
          ],
        },
      },
    ];

    attachLicenseViolations(report, inputBoms, policy);

    // gpllib (shared) counted once; bsdlib (input only); deeptransitive (child only)
    assert.strictEqual(report.licenseViolations.length, 3);
    assert.strictEqual(report.summary.licenseViolations, 3);
    assert.deepStrictEqual(report.summary.licenseViolationsByAlert, {
      error: 2,
      warning: 1,
    });
    const deep = report.licenseViolations.find(
      (v) => v.ref === "pkg:npm/deeptransitive@9.9.9",
    );
    assert.ok(deep, "child-only transitive violation should be present");
  });

  it("is a no-op without a policy", () => {
    const report = { summary: {}, results: [] };
    attachLicenseViolations(report, [], null);
    assert.strictEqual(report.licenseViolations, undefined);
  });
});

describe("resolveTargetSourceDirectory", () => {
  it("removes cdxgen config files from an audit checkout", () => {
    const cloneDir = mkdtempSync(path.join(os.tmpdir(), "audit-clone-config-"));
    try {
      for (const configFileName of [
        ".cdxgenrc",
        ".cdxgen.json",
        ".cdxgen.yml",
        ".cdxgen.yaml",
      ]) {
        writeFileSync(
          path.join(cloneDir, configFileName),
          '{"output":"/tmp/escaped.json"}',
        );
      }
      const selection = resolveTargetSourceDirectory(
        cloneDir,
        { type: "generic" },
        {},
      );
      assert.strictEqual(selection.scanDir, cloneDir);
      for (const configFileName of [
        ".cdxgenrc",
        ".cdxgen.json",
        ".cdxgen.yml",
        ".cdxgen.yaml",
      ]) {
        assert.ok(
          !existsSync(path.join(cloneDir, configFileName)),
          `${configFileName} should not survive in an audit checkout`,
        );
      }
    } finally {
      rmSync(cloneDir, { force: true, recursive: true });
    }
  });

  it("removes config files from a resolved package subdirectory too", () => {
    const cloneDir = mkdtempSync(path.join(os.tmpdir(), "audit-clone-mono-"));
    try {
      const packageDir = path.join(cloneDir, "packages", "left-pad");
      mkdirSync(packageDir, { recursive: true });
      writeJson(path.join(packageDir, "package.json"), {
        name: "left-pad",
        version: "1.0.0",
      });
      writeFileSync(path.join(packageDir, ".cdxgen.json"), "{}");
      writeFileSync(path.join(cloneDir, ".cdxgen.json"), "{}");
      const selection = resolveTargetSourceDirectory(
        cloneDir,
        { type: "npm" },
        { type: "npm", name: "left-pad" },
      );
      assert.strictEqual(selection.scanDir, packageDir);
      assert.ok(!existsSync(path.join(packageDir, ".cdxgen.json")));
      assert.ok(!existsSync(path.join(cloneDir, ".cdxgen.json")));
    } finally {
      rmSync(cloneDir, { force: true, recursive: true });
    }
  });
});

describe("predictive offline and time budget", () => {
  /**
   * Build runAuditFromBoms with every outbound dependency stubbed, the way
   * the dry-run test does, with isDryRun under the caller's control.
   *
   * @param {object} overrides stub overrides
   * @param {boolean} isDryRun activity flag
   * @returns {Promise<object>} mocked module exports
   */
  async function mockRunAuditFromBoms(overrides = {}, isDryRun = false) {
    return esmock("./index.js", {
      "../cli/index.js": { createBom: sinon.stub() },
      "../inventory/bomUtils.js": {
        getNonCycloneDxErrorMessage: sinon.stub(),
        isCycloneDxBom: () => true,
      },
      "../core/logger.js": { thoughtLog: sinon.stub() },
      "../inventory/provenanceUtils.js": {
        hasRegistryProvenanceEvidenceProperties: () => false,
        hasTrustedPublishingProperties: () => false,
      },
      "../inventory/source.js": {
        checkoutClonedRepository: sinon.stub().returns({ status: 0 }),
        cleanupSourceDir: sinon.stub(),
        findGitRefForPurlVersion: sinon.stub().returns(undefined),
        hardenedGitCommand: sinon.stub(),
        prefetchGitUrlSources: sinon.stub().resolves(),
        resolveGitUrlFromPurl: sinon.stub(),
        resolvePurlSourceDirectory: sinon.stub(),
        sanitizeRemoteUrlForLogs: (value) => value,
      },
      "../core/paths.js": { dirNameStr: path.resolve(".") },
      "../core/fs.js": {
        getTmpDir: () => os.tmpdir(),
        safeExistsSync: (filePath) => existsSync(filePath),
        safeMkdirSync: (filePath, options) => mkdirSync(filePath, options),
        safeMkdtempSync: sinon.stub(),
        safeRmSync: sinon.stub(),
        safeWriteSync: overrides.safeWriteSync ?? sinon.stub(),
      },
      "../core/activity.js": {
        isDryRun,
        recordActivity: sinon.stub(),
      },
      "../stages/postgen/auditBom.js": { auditBom: sinon.stub().resolves([]) },
      "../stages/postgen/postgen.js": {
        postProcess: sinon.stub().callsFake((bomNSData) => bomNSData),
      },
      "./targets.js": {
        collectAuditTargets:
          overrides.collectAuditTargets ??
          sinon.stub().returns({ skipped: [], stats: {}, targets: [] }),
        enrichInputBomsWithRegistryMetadata:
          overrides.enrichInputBomsWithRegistryMetadata ??
          sinon.stub().resolves(),
        normalizePackageName: (value) =>
          (value || "").toLowerCase().replace(/[-_.]+/g, "-"),
      },
    });
  }

  function twoTargets() {
    return {
      skipped: [],
      stats: {
        availableTargets: 4,
        nonRequiredTargets: 2,
        requiredTargets: 2,
        trustedTargets: 0,
        trustedTargetsExcluded: 0,
        truncatedTargets: 2,
      },
      targets: [
        {
          name: "core",
          namespace: "acme",
          purl: "pkg:npm/acme/core@1.0.0",
          required: true,
          type: "npm",
          version: "1.0.0",
        },
        {
          name: "edge",
          namespace: "acme",
          purl: "pkg:npm/acme/edge@2.0.0",
          required: true,
          type: "npm",
          version: "2.0.0",
        },
      ],
    };
  }

  const inputBoms = [
    {
      bomJson: {
        bomFormat: "CycloneDX",
        components: [],
        specVersion: "1.7",
        version: 1,
      },
      source: "bom.json",
    },
  ];

  it("plans targets and reports every one as skipped when offline", async () => {
    const collectAuditTargetsStub = sinon.stub().returns(twoTargets());
    const enrichInputBomsWithRegistryMetadataStub = sinon.stub().resolves();
    const { runAuditFromBoms: mockedRunAuditFromBoms } =
      await mockRunAuditFromBoms(
        {
          collectAuditTargets: collectAuditTargetsStub,
          enrichInputBomsWithRegistryMetadata:
            enrichInputBomsWithRegistryMetadataStub,
        },
        false,
      );

    const report = await mockedRunAuditFromBoms(inputBoms, {
      offline: true,
    });

    assert.strictEqual(report.summary.offline, true);
    assert.strictEqual(report.version, 1);
    assert.strictEqual(report.summary.totalTargets, 2);
    assert.strictEqual(report.summary.scannedTargets, 0);
    for (const result of report.results) {
      assert.strictEqual(result.status, "skipped");
      assert.match(result.assessment.reasons[0], /Offline mode/i);
    }
    assert.strictEqual(report.summary.targetCapTruncated, 2);
    // Offline mode must not even look at the registry metadata.
    sinon.assert.notCalled(enrichInputBomsWithRegistryMetadataStub);
  });

  it("stops starting targets once the time budget is spent", async () => {
    const collectAuditTargetsStub = sinon.stub().returns(twoTargets());
    // The registry lookups run under the budget too, so the clock has
    // already started when they are asked to stop at its end.
    const enrichStub = sinon.stub().callsFake(async (_boms, enrichOptions) => {
      assert.strictEqual(enrichOptions.deadline, 61000);
      return { lookedUp: 0, skippedByTimeBudget: new Set([{}, {}]) };
    });
    const { runAuditFromBoms: mockedRunAuditFromBoms } =
      await mockRunAuditFromBoms(
        {
          collectAuditTargets: collectAuditTargetsStub,
          enrichInputBomsWithRegistryMetadata: enrichStub,
        },
        false,
      );

    // Installed after the module graph loads so nothing consumes the first
    // reading: the audit starts at t=1000 and the next read is 998.999s
    // later, past the one-minute budget.
    const clock = sinon.stub(Date, "now");
    clock.onFirstCall().returns(1000);
    clock.returns(999999);
    try {
      const report = await mockedRunAuditFromBoms(inputBoms, {
        timeBudgetMinutes: 1,
      });

      sinon.assert.calledOnce(enrichStub);
      assert.strictEqual(report.summary.timeBudgetExhausted, true);
      assert.strictEqual(report.summary.registryLookupsSkippedByTimeBudget, 2);
      assert.strictEqual(report.summary.targetsSkippedByTimeBudget, 2);
      assert.strictEqual(report.summary.totalTargets, 2);
      assert.strictEqual(report.summary.scannedTargets, 0);
      for (const result of report.results) {
        assert.strictEqual(result.status, "skipped");
        assert.match(result.assessment.reasons[0], /time budget/i);
      }
    } finally {
      clock.restore();
    }
  });

  for (const [label, isDryRun, runOptions] of [
    ["dry-run", true, {}],
    ["offline", false, { offline: true }],
    ["dry-run and offline", true, { offline: true }],
  ]) {
    it(`builds the ${label} report with the shared tail`, async () => {
      const safeWriteSyncStub = sinon.stub();
      const enrichStub = sinon.stub().resolves();
      const { runAuditFromBoms: mockedRunAuditFromBoms } =
        await mockRunAuditFromBoms(
          {
            collectAuditTargets: sinon.stub().returns(twoTargets()),
            enrichInputBomsWithRegistryMetadata: enrichStub,
            safeWriteSync: safeWriteSyncStub,
          },
          isDryRun,
        );
      const reportsDir = mkdtempSync(path.join(os.tmpdir(), "cdx-audit-tail-"));
      const events = [];
      try {
        const report = await mockedRunAuditFromBoms(inputBoms, {
          ...runOptions,
          onProgress: (event) => events.push(event.type),
          reportsDir,
        });

        sinon.assert.notCalled(enrichStub);
        assert.strictEqual(report.version, 1);
        assert.strictEqual(report.results.length, 2);
        // The planned targets are grouped as a full run groups them.
        assert.strictEqual(report.groupedResults.length > 0, true);
        assert.strictEqual(report.summary.totalTargets, 2);
        assert.strictEqual(report.summary.targetCapTruncated, 2);
        assert.strictEqual(report.summary.offline, runOptions.offline);
        assert.strictEqual(
          report.summary.predictiveDryRun,
          isDryRun || undefined,
        );
        assert.strictEqual(report.dryRun, isDryRun || undefined);
        if (isDryRun) {
          // A dry run writes nothing and names no file.
          assert.strictEqual(report.aggregateReportFile, undefined);
          sinon.assert.notCalled(safeWriteSyncStub);
        } else {
          assert.strictEqual(
            report.aggregateReportFile,
            path.join(reportsDir, "aggregate-report.json"),
          );
          sinon.assert.calledWith(
            safeWriteSyncStub,
            path.join(reportsDir, "aggregate-report.json"),
          );
        }
        assert.deepStrictEqual(events, ["run:start", "run:finish"]);
      } finally {
        rmSync(reportsDir, { force: true, recursive: true });
      }
    });
  }

  it("counts the private names predictive mode marks but does not check", async () => {
    const { runAuditFromBoms: mockedRunAuditFromBoms } =
      await mockRunAuditFromBoms(
        { collectAuditTargets: sinon.stub().returns(twoTargets()) },
        true,
      );
    const report = await mockedRunAuditFromBoms(
      [
        {
          bomJson: {
            bomFormat: "CycloneDX",
            components: [
              { name: "x", group: "@acme", purl: "pkg:npm/%40acme/x@1.0.0" },
              { name: "acme-client", purl: "pkg:npm/acme-client@5.4.0" },
              {
                name: "y",
                group: "@acmecorp",
                purl: "pkg:npm/%40acmecorp/y@1.0.0",
              },
            ],
            specVersion: "1.7",
            version: 1,
          },
          source: "bom.json",
        },
      ],
      { privateNamespace: ["@acme"] },
    );
    assert.deepStrictEqual(report.summary.privateNamespace, {
      matched: 1,
      publicRegistry: "not-checked",
    });
  });

  it("stamps the report version on predictive reports", async () => {
    const collectAuditTargetsStub = sinon.stub().returns({
      skipped: [],
      stats: { truncatedTargets: 0 },
      targets: [],
    });
    const { runAuditFromBoms: mockedRunAuditFromBoms } =
      await mockRunAuditFromBoms(
        { collectAuditTargets: collectAuditTargetsStub },
        false,
      );

    const report = await mockedRunAuditFromBoms(inputBoms, {});
    assert.strictEqual(report.version, 1);
    assert.strictEqual(report.tool.name, "cdx-audit");
  });
});

describe("runDirectBomAuditFromBoms() classification on read (#5051)", () => {
  const algorithm = (name, oid, extra = {}) => ({
    type: "cryptographic-asset",
    name,
    "bom-ref": `crypto/algorithm/${name}@${oid}`,
    cryptoProperties: { assetType: "algorithm", oid, ...extra },
    properties: [],
  });
  const tlsProtocol = () => ({
    type: "cryptographic-asset",
    name: "TLS 1.3",
    "bom-ref": "crypto/protocol/tls@1.3",
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: { type: "tls", version: "1.3" },
    },
    properties: [],
  });

  it("classifies a foreign CBOM so cbom-pqc finds its classical key exchange", async () => {
    const foreign = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [
        algorithm("x25519", "1.3.101.110"),
        algorithm("RSA-2048", "1.2.840.113549.1.1.1"),
        tlsProtocol(),
      ],
      dependencies: [
        {
          ref: "crypto/protocol/tls@1.3",
          dependsOn: ["crypto/algorithm/x25519@1.3.101.110"],
        },
      ],
    };
    const report = await runDirectBomAuditFromBoms(
      [{ bomJson: foreign, source: "foreign.json" }],
      { categories: ["cbom-pqc"], offline: true, policy: "nist-ir-8547" },
    );
    const ruleIds = report.results[0].findings.map((f) => f.ruleId);
    assert.ok(
      ruleIds.includes("PQC-001"),
      `PQC-001 fires on a BOM cdxgen did not write: ${ruleIds.join(",")}`,
    );
    assert.ok(
      report.results[0].coverage.pqcClassification.classified >= 1,
      "the report states how much was classified on read",
    );
    // The loaded BOM itself is not rewritten.
    assert.ok(
      !foreign.components[0].properties.some(
        (p) => p.name === "cdx:crypto:pqc:class",
      ),
    );
  });

  it("does not fire PQC-001 on the classical half of a hybrid combiner", async () => {
    const hybrid = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [
        algorithm("X25519MLKEM768", "1.3.101.110", {
          algorithmProperties: {
            primitive: "combiner",
            cryptoFunctions: ["keygen"],
          },
        }),
        algorithm("x25519", "1.3.101.110"),
        algorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
        tlsProtocol(),
      ],
      dependencies: [
        {
          ref: "crypto/algorithm/X25519MLKEM768@1.3.101.110",
          dependsOn: [
            "crypto/algorithm/ML-KEM-768@2.16.840.1.101.3.4.4.2",
            "crypto/algorithm/x25519@1.3.101.110",
          ],
        },
        {
          ref: "crypto/protocol/tls@1.3",
          dependsOn: ["crypto/algorithm/X25519MLKEM768@1.3.101.110"],
        },
      ],
    };
    const report = await runDirectBomAuditFromBoms(
      [{ bomJson: hybrid, source: "hybrid.json" }],
      { categories: ["cbom-pqc"], offline: true, policy: "nist-ir-8547" },
    );
    const pqc001 = report.results[0].findings.filter(
      (f) => f.ruleId === "PQC-001",
    );
    assert.strictEqual(
      pqc001.length,
      0,
      `x25519 inside a hybrid combiner must not fire: ${JSON.stringify(pqc001.map((f) => f.message))}`,
    );
  });

  it("fires PQC-001 on x25519 that a TLS 1.2 protocol uses beside a hybrid combiner", async () => {
    const mixed = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [
        algorithm("X25519MLKEM768", "1.3.101.110", {
          algorithmProperties: { primitive: "combiner" },
        }),
        algorithm("x25519", "1.3.101.110"),
        algorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
        tlsProtocol(),
        { ...tlsProtocol(), "bom-ref": "crypto/protocol/tls@1.2" },
      ],
      dependencies: [
        {
          ref: "crypto/algorithm/X25519MLKEM768@1.3.101.110",
          dependsOn: [
            "crypto/algorithm/ML-KEM-768@2.16.840.1.101.3.4.4.2",
            "crypto/algorithm/x25519@1.3.101.110",
          ],
        },
        {
          ref: "crypto/protocol/tls@1.3",
          dependsOn: ["crypto/algorithm/X25519MLKEM768@1.3.101.110"],
        },
        {
          ref: "crypto/protocol/tls@1.2",
          dependsOn: ["crypto/algorithm/x25519@1.3.101.110"],
        },
      ],
    };
    const report = await runDirectBomAuditFromBoms(
      [{ bomJson: mixed, source: "mixed.json" }],
      { categories: ["cbom-pqc"], offline: true, policy: "nist-ir-8547" },
    );
    const pqc001 = report.results[0].findings.filter(
      (f) => f.ruleId === "PQC-001",
    );
    assert.deepStrictEqual(
      pqc001.map((f) => f.location?.bomRef),
      ["crypto/algorithm/x25519@1.3.101.110"],
    );
  });

  it("does not count library provides edges as uses in the three #5057 variants", async () => {
    // The minimal CBOM from #5057, committed as three fixtures under
    // test/data/. Variant 1 has @noble/curves providing x25519 and
    // @noble/post-quantum providing ML-KEM-768 and the combiner itself;
    // that defeated the hybrid exemption before the fix. Variant 2
    // drops the curves provides entry. Variant 3 is the control: TLS
    // 1.3 dependsOn x25519 directly, so PQC-001 must still fire.
    const variants = [
      { file: "cbom-hybrid-provides.json", fires: false },
      { file: "cbom-hybrid-no-provides.json", fires: false },
      { file: "cbom-hybrid-tls-direct.json", fires: true },
    ];
    for (const { file, fires } of variants) {
      const bomJson = JSON.parse(
        readFileSync(new URL(`../../test/data/${file}`, import.meta.url), {
          encoding: "utf-8",
        }),
      );
      const report = await runDirectBomAuditFromBoms(
        [{ bomJson, source: file }],
        { categories: ["cbom-pqc"], offline: true, policy: "nist-ir-8547" },
      );
      const pqc001 = report.results[0].findings.filter(
        (f) =>
          f.ruleId === "PQC-001" && f.location?.bomRef === "algorithm/x25519",
      );
      assert.strictEqual(
        pqc001.length,
        fires ? 1 : 0,
        `${file}: PQC-001 on x25519 ${fires ? "fires" : "stays silent"}`,
      );
    }
  });

  it("does not trust a hand-written hybrid exemption in a foreign BOM (#5051 review)", async () => {
    const spoofed = {
      ...algorithm("x25519", "1.3.101.110"),
      properties: [
        {
          name: "cdx:crypto:pqc:class",
          value: "quantum-vulnerable-key-establishment",
        },
        {
          name: "cdx:crypto:pqc:hybridConstituent",
          value: "2.16.840.1.101.3.4.4.3",
        },
      ],
    };
    const foreign = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [spoofed, tlsProtocol()],
      dependencies: [
        {
          ref: "crypto/protocol/tls@1.3",
          dependsOn: ["crypto/algorithm/x25519@1.3.101.110"],
        },
      ],
    };
    for (const policy of ["nist-ir-8547", "cnsa-2.0"]) {
      const report = await runDirectBomAuditFromBoms(
        [{ bomJson: structuredClone(foreign), source: "spoof.json" }],
        { categories: ["cbom-pqc"], offline: true, policy },
      );
      const ruleIds = report.results[0].findings.map((f) => f.ruleId);
      assert.ok(
        ruleIds.some((id) => id === "PQC-001" || id === "PQC-010"),
        `${policy}: hand-written exemption stripped, findings fire: ${ruleIds.join(",")}`,
      );
    }
  });

  it("does not trust hand-written NIST statuses and dates in a foreign BOM", async () => {
    const claiming = (component, properties) => ({
      ...component,
      properties: Object.entries(properties).map(([name, value]) => ({
        name: `cdx:crypto:pqc:${name}`,
        value,
      })),
    });
    const foreign = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [
        // Claims that would hide a short curve and an HMAC on SHA-1.
        claiming(algorithm("Ed25519", "1.3.101.112"), {
          class: "quantum-vulnerable-signature",
          status: "acceptable",
          disallowedAfter: "2099",
        }),
        claiming(algorithm("HMAC-SHA-1", "1.2.840.113549.2.7"), {
          class: "none",
          status: "acceptable",
        }),
        // Claims that would report algorithms NIST accepts.
        claiming(algorithm("Ed448", "1.3.101.113"), {
          status: "deprecated",
          disallowedAfter: "2027",
        }),
        claiming(algorithm("SHA-256", "2.16.840.1.101.3.4.2.1"), {
          class: "symmetric-112-bit",
          disallowedAfter: "2027",
        }),
      ],
    };
    const findingsFor = async (policy) =>
      (
        await runDirectBomAuditFromBoms(
          [{ bomJson: structuredClone(foreign), source: "claims.json" }],
          { categories: ["cbom-pqc"], offline: true, policy },
        )
      ).results[0].findings
        .filter((f) => ["PQC-013", "PQC-014"].includes(f.ruleId))
        .map((f) => [f.ruleId, f.location.bomRef])
        .sort();
    assert.deepStrictEqual(await findingsFor("nist-ir-8547"), [
      ["PQC-013", "crypto/algorithm/Ed25519@1.3.101.112"],
      ["PQC-014", "crypto/algorithm/HMAC-SHA-1@1.2.840.113549.2.7"],
    ]);
    assert.deepStrictEqual(await findingsFor("cnsa-2.0"), []);
  });

  it("classifies CNSA status on read for the cnsa-2.0 policy", async () => {
    const foreign = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [algorithm("x25519", "1.3.101.110")],
    };
    const report = await runDirectBomAuditFromBoms(
      [{ bomJson: foreign, source: "foreign.json" }],
      { categories: ["cbom-pqc"], offline: true, policy: "cnsa-2.0" },
    );
    const ruleIds = report.results[0].findings.map((f) => f.ruleId);
    assert.ok(
      ruleIds.includes("PQC-010"),
      `PQC-010 fires after CNSA classification on read: ${ruleIds.join(",")}`,
    );
    assert.ok(report.results[0].coverage.pqcClassification.cnsaClassified >= 1);
  });
});

describe("runDirectBomAuditFromBoms() and stated TLS groups (#5226)", () => {
  const fixture = (name) =>
    JSON.parse(
      readFileSync(
        new URL(
          `../../test/data/cbom-stated-tls-groups/${name}.json`,
          import.meta.url,
        ),
        "utf-8",
      ),
    );
  const audit = (bomJson, policy = "nist-ir-8547") =>
    runDirectBomAuditFromBoms([{ bomJson, source: "stated.json" }], {
      categories: ["cbom-pqc"],
      offline: true,
      policy,
    });

  it("reports the classical group of the new file and not the old hybrid", async () => {
    const before = await audit(fixture("old"));
    assert.deepStrictEqual(before.results[0].findings, []);
    const after = await audit(fixture("new"));
    const [finding, ...rest] = after.results[0].findings;
    assert.strictEqual(rest.length, 0);
    assert.strictEqual(finding.ruleId, "PQC-001");
    assert.ok(finding.message.includes("x25519"), finding.message);
    assert.strictEqual(
      after.results[0].coverage.pqcClassification.unassessedGroups,
      undefined,
    );
  });

  it("reports one finding when a component already stands for the group", async () => {
    const bom = fixture("new");
    bom.components.push({
      type: "cryptographic-asset",
      name: "x25519",
      "bom-ref": "crypto/algorithm/x25519@1.3.101.110",
      cryptoProperties: { assetType: "algorithm", oid: "1.3.101.110" },
    });
    for (const [policy, ruleId] of [
      ["nist-ir-8547", "PQC-001"],
      ["cnsa-2.0", "PQC-010"],
    ]) {
      const { findings } = (await audit(bom, policy)).results[0];
      assert.deepStrictEqual(
        findings.map((f) => [f.ruleId, f.location.bomRef]),
        [[ruleId, "crypto/algorithm/x25519@1.3.101.110"]],
      );
    }
  });

  it("says which groups were not assessed", async () => {
    const bom = fixture("new");
    bom.components[0].cryptoProperties.protocolProperties.cipherSuites[0].tlsGroups =
      ["p256_mlkem768", "<img>\u001b[2J", "p256_mlkem768"];
    const report = await audit(bom);
    assert.deepStrictEqual(
      report.results[0].coverage.pqcClassification.unassessedGroups,
      ["<img>[2J", "p256_mlkem768"],
    );
    const console_ = renderDirectBomConsoleReport(report);
    assert.ok(
      console_.includes("TLS groups not assessed: <img>[2J, p256_mlkem768"),
      console_,
    );
    const markdown = renderMarkdownReport(report);
    assert.ok(markdown.includes("TLS groups not assessed:"), markdown);
    assert.ok(markdown.includes("&lt;img&gt;"), markdown);
    assert.ok(!markdown.includes("<img>"), markdown);
  });
});
