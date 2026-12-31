import process from "node:process";
import { fileURLToPath } from "node:url";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import {
  evaluateRule,
  loadRules,
  parseSafeNumber,
  parseTimeMillis,
} from "./ruleEngine.js";

const bom = {
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  metadata: { component: { name: "test-app", version: "1.0.0" } },
  components: [],
};

// The rule matches once in every BOM, so its message is interpolated once.
const messageOf = async (message) => {
  const findings = await evaluateRule(
    { id: "TEST-TEMPLATE", condition: "metadata", message },
    bom,
  );
  assert.strictEqual(findings.length, 1);
  return findings[0].message;
};

describe("rule message templates", () => {
  it("replaces placeholders with or without padding", async () => {
    assert.strictEqual(
      await messageOf(
        '{{bom.bomFormat}} {{   bom.specVersion\n}} {{ "{" & component.name }}',
      ),
      "CycloneDX 1.6 {test-app",
    );
  });

  it("scans unclosed placeholders in linear time", async () => {
    // Neither run ever closes.
    const unclosed = `{{${" ".repeat(3000)}x ${"{{".repeat(30000)}`;
    const message = await messageOf(`{{ bom.specVersion }} ${unclosed}`);
    assert.ok(
      message === `1.6 ${unclosed}`,
      "the closed placeholder is replaced and the unclosed ones are kept",
    );
  });
});

describe("values that a matched item does not have", () => {
  it("prints unknown for an absent, null or failing expression", async () => {
    assert.strictEqual(await messageOf("v{{ component.missing }}"), "vunknown");
    assert.strictEqual(
      await messageOf("{{ $prop($, 'cdx:none') }}"),
      "unknown",
    );
    assert.strictEqual(
      await messageOf("{{ $substring(5, component) }}"),
      "unknown",
    );
  });

  it("prints empty, false and zero values as they are", async () => {
    assert.strictEqual(
      await messageOf("[{{ '' }}] {{ 1 = 2 }} {{ 0 }}"),
      "[] false 0",
    );
  });

  it("keeps a GitHub Actions expression and one that does not compile", async () => {
    for (const text of [
      `TITLE: $${"{{"} github.event.pull_request.title }}`,
      "{{ name = }}",
    ]) {
      assert.strictEqual(await messageOf(text), text);
    }
  });

  it("never evaluates a value taken from the BOM", async () => {
    const hostile = `{{ 1 + 1 }} $${"{{"} x }} $&`;
    const [finding] = await evaluateRule(
      {
        id: "TEST-HOSTILE",
        condition: "components",
        message: "{{ name }}/{{ missing }}",
      },
      { ...bom, components: [{ name: hostile }] },
    );
    assert.strictEqual(finding.message, `${hostile}/unknown`);
  });

  it("leaves no template text in the findings of the built-in rules", async () => {
    const rules = await loadRules(
      fileURLToPath(new URL("../../../data/rules", import.meta.url)),
    );
    // One bare item for every placeholder of every rule: nothing it reads is
    // there. The condition is replaced so that each rule matches.
    let checked = 0;
    for (const rule of rules) {
      const [finding] = await evaluateRule(
        { ...rule, condition: "components[0]", variables: undefined },
        { ...bom, components: [{ name: "app" }] },
      );
      for (const text of [finding.message, finding.mitigation || ""]) {
        assert.ok(!/(?<!\$)\{\{/.test(text), `${rule.id}: ${text}`);
        checked++;
      }
    }
    assert.ok(checked > 500);
  });
});

describe("registry SBOM lookups", () => {
  const container = (name) => ({
    type: "container",
    name: `registry.example.com/${name}:1`,
    "bom-ref": `registry.example.com/${name}:1`,
  });
  const bomOf = (names) => ({
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    metadata: { component: { name: "test-app", version: "1.0.0" } },
    components: names.map(container),
  });
  const ruleOf = (id) => ({
    id,
    severity: "medium",
    condition:
      id === "CTR-010"
        ? "components[type = 'container' and $hasSbom($) and $not($hasSignedSbom($))]"
        : "components[type = 'container' and $not($hasSbom($))]",
    message: "{{ name }}",
  });

  it("looks the images up side by side and keeps those that have an SBOM", async () => {
    let active = 0;
    let peak = 0;
    const getBomWithOras = async () => {
      active++;
      peak = Math.max(peak, active);
      await new Promise((resolve) => setTimeout(resolve, 100));
      active--;
      return { bomFormat: "CycloneDX", components: [] };
    };
    const names = Array.from({ length: 24 }, (_, index) => `app${index}`);
    const findings = await evaluateRule(ruleOf("CTR-009"), bomOf(names), {
      getBomWithOras,
    });
    assert.strictEqual(findings.length, 0);
    assert.ok(peak > 1, "expected lookups to overlap");
  });

  it("looks an image up once for the rules that ask about it twice", async () => {
    const probed = [];
    const getBomWithOras = async (image) => {
      probed.push(image);
      return { bomFormat: "CycloneDX", components: [] };
    };
    const findings = await evaluateRule(
      ruleOf("CTR-010"),
      bomOf(["app", "app"]),
      { getBomWithOras },
    );
    assert.strictEqual(findings.length, 2);
    assert.deepStrictEqual(probed, ["registry.example.com/app:1"]);
  });

  it("raises no finding for images whose lookups never answer, and stops asking when the budget is spent", async () => {
    let calls = 0;
    const getBomWithOras = () => {
      calls++;
      return new Promise(() => undefined);
    };
    const names = Array.from({ length: 30 }, (_, index) => `app${index}`);
    for (const id of ["CTR-009", "CTR-010"]) {
      calls = 0;
      const findings = await evaluateRule(ruleOf(id), bomOf(names), {
        getBomWithOras,
      });
      assert.strictEqual(findings.length, 0, id);
      assert.ok(calls < names.length, `${calls} lookups were started`);
    }
  });

  it("raises no finding for an image whose lookup fails", async () => {
    const getBomWithOras = async () => {
      throw new Error("registry unreachable");
    };
    for (const id of ["CTR-009", "CTR-010"]) {
      const findings = await evaluateRule(ruleOf(id), bomOf(["app"]), {
        getBomWithOras,
      });
      assert.strictEqual(findings.length, 0, id);
    }
  });

  it("reports an image the registry answered has no SBOM, next to one it never answered", async () => {
    const getBomWithOras = (image) =>
      image.includes("silent")
        ? new Promise(() => undefined)
        : Promise.resolve(undefined);
    const findings = await evaluateRule(
      ruleOf("CTR-009"),
      bomOf(["bare", "silent"]),
      { getBomWithOras },
    );
    assert.deepStrictEqual(
      findings.map((finding) => finding.message),
      ["registry.example.com/bare:1"],
    );
  });

  it("asks the registry to report errors, so a failure is not an answer", async () => {
    const seen = [];
    const getBomWithOras = async (_image, _platform, options) => {
      seen.push(options);
      return undefined;
    };
    const findings = await evaluateRule(ruleOf("CTR-009"), bomOf(["app"]), {
      getBomWithOras,
    });
    assert.strictEqual(findings.length, 1);
    assert.deepStrictEqual(seen, [{ reportErrors: true }]);
  });

  it("logs the images it leaves unchecked", async () => {
    const messages = [];
    const { evaluateRule: evaluateMocked } = await esmock("./ruleEngine.js", {
      "../../core/logger.js": {
        thoughtLog: (message) => messages.push(String(message)),
      },
    });
    await evaluateMocked(ruleOf("CTR-009"), bomOf(["silent"]), {
      getBomWithOras: () => new Promise(() => undefined),
    });
    assert.ok(
      messages.some((message) =>
        message.includes("registry.example.com/silent:1"),
      ),
      messages.join("\n"),
    );
  });
});

describe("parseSafeNumber()", () => {
  it("reads numeric values and gives no value for the rest", () => {
    assert.strictEqual(parseSafeNumber("262144"), 262144);
    assert.strictEqual(parseSafeNumber("8000000000"), 8000000000);
    assert.strictEqual(parseSafeNumber(" 12.5 "), 12.5);
    assert.strictEqual(parseSafeNumber(42), 42);
    assert.strictEqual(parseSafeNumber(""), undefined);
    assert.strictEqual(parseSafeNumber("large"), undefined);
    assert.strictEqual(parseSafeNumber("12,000"), undefined);
    assert.strictEqual(parseSafeNumber(null), undefined);
    assert.strictEqual(parseSafeNumber(undefined), undefined);
    assert.strictEqual(parseSafeNumber(Number.NaN), undefined);
  });
});

describe("parseTimeMillis()", () => {
  it("reads the registry spellings, a zone-less time as UTC", () => {
    // Away from UTC, so a zone-less time read as local time would differ.
    const previousTz = process.env.TZ;
    process.env.TZ = "America/New_York";
    try {
      // PyPI's legacy upload_time carries no zone.
      assert.strictEqual(
        parseTimeMillis("2023-05-22T15:12:44"),
        Date.UTC(2023, 4, 22, 15, 12, 44),
      );
      assert.strictEqual(
        parseTimeMillis("2023-05-22 15:12:44"),
        Date.UTC(2023, 4, 22, 15, 12, 44),
      );
      // crates.io writes microseconds and an offset.
      assert.strictEqual(
        parseTimeMillis("2015-01-01T00:00:00.185236+00:00"),
        Date.UTC(2015, 0, 1, 0, 0, 0, 185),
      );
      assert.strictEqual(
        parseTimeMillis("2023-05-22T15:12:42.313790Z"),
        Date.UTC(2023, 4, 22, 15, 12, 42, 313),
      );
      assert.strictEqual(parseTimeMillis("garbage"), undefined);
      assert.strictEqual(parseTimeMillis("Tue, 1 Jan 2019"), undefined);
      assert.strictEqual(parseTimeMillis(undefined), undefined);
    } finally {
      if (previousTz === undefined) {
        delete process.env.TZ;
      } else {
        process.env.TZ = previousTz;
      }
    }
  });
});

describe("findings on files an OS package installed (#5275)", () => {
  const rule = {
    id: "TEST-OWN",
    severity: "high",
    condition: "components[type = 'cryptographic-asset']",
    message: "expired",
    mitigation: "Renew it.",
    evidence: '{ "subject": name }',
  };
  const findingFor = async (occurrences) =>
    (
      await evaluateRule(rule, {
        components: [
          {
            type: "cryptographic-asset",
            name: "CA",
            evidence: { occurrences },
          },
        ],
      })
    )[0];
  const owned = {
    location: "/usr/share/grpc/roots.pem",
    additionalContext:
      "nameSource=literal; installedBy=pkg:deb/ubuntu/libgrpc29t64@1.51.1-8ubuntu1?arch=amd64&distro=ubuntu-26.04",
  };
  const installedBy = [
    "pkg:deb/ubuntu/libgrpc29t64@1.51.1-8ubuntu1?arch=amd64&distro=ubuntu-26.04",
  ];

  it("says which locations no package owns", async () => {
    const finding = await findingFor([owned, { location: "/opt/app/1.pem" }]);
    assert.deepStrictEqual(finding.evidence, {
      subject: "CA",
      installedBy,
      installedByCount: 1,
      locationsWithoutPackage: ["/opt/app/1.pem"],
      locationsWithoutPackageCount: 1,
    });
    assert.match(finding.mitigation, /^Renew it\. Some of the files belong/);
    assert.strictEqual(finding.severity, "high");
  });

  it("points at a package update when a package owns every location", async () => {
    const finding = await findingFor([owned]);
    assert.deepStrictEqual(finding.evidence.locationsWithoutPackage, []);
    assert.match(finding.mitigation, /look for a package update first\.$/);
  });

  it("leaves other findings as they were", async () => {
    const finding = await findingFor([{ location: "/opt/app/1.pem" }]);
    assert.deepStrictEqual({ ...finding.evidence }, { subject: "CA" });
    assert.strictEqual(finding.mitigation, "Renew it.");
  });
});

describe("$transitionCutoff in a rule", () => {
  const certificate = (name, keyName) => ({
    type: "cryptographic-asset",
    name,
    "bom-ref": `crypto/certificate/${name}`,
    cryptoProperties: {
      assetType: "certificate",
      certificateProperties: {
        notValidAfter: "2028-06-01T00:00:00Z",
        relatedCryptographicAssets: [
          { type: "publicKey", ref: `crypto/public-key/${keyName}` },
        ],
      },
    },
  });
  const key = (name) => ({
    type: "cryptographic-asset",
    name,
    "bom-ref": `crypto/public-key/${name}`,
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: { type: "public-key" },
    },
  });

  it("gives a certificate the cutoff of its key's curve", async () => {
    const findings = await evaluateRule(
      {
        id: "TEST-CUTOFF",
        condition:
          "components[cryptoProperties.assetType = 'certificate' and $timeMillis(cryptoProperties.certificateProperties.notValidAfter) >= $timeMillis($transitionCutoff($))]",
        message: "{{ name }} outlives {{ $transitionCutoff($) }}",
      },
      {
        ...bom,
        components: [
          key("ECDSA-P256"),
          key("ECDSA-P384"),
          certificate("short", "ECDSA-P256"),
          certificate("long", "ECDSA-P384"),
        ],
      },
    );
    assert.deepStrictEqual(
      findings.map((finding) => finding.message),
      ["short outlives 2028-01-01T00:00:00Z"],
    );
  });

  it("gives nothing for a component that is not a cryptographic asset", async () => {
    const findings = await evaluateRule(
      {
        id: "TEST-CUTOFF",
        condition: "components[$exists($transitionCutoff($))]",
        message: "{{ name }}",
      },
      { ...bom, components: [{ type: "library", name: "plain" }] },
    );
    assert.deepStrictEqual(findings, []);
  });
});
