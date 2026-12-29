/**
 * Tests for the rules in data/rules/firmware-security.yaml. The BOMs are the
 * fixtures of test/data/firmware/rules, or small ones built here with the
 * property names of docs/FIRMWARE.md.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { flattenComponents } from "../../inventory/componentTree.js";
import { NETWORK_STACK_MODULES } from "../../inventory/firmwareFacts.js";
import { auditBom } from "./auditBom.js";

const fixtures = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../../test/data/firmware/rules",
);
const readFixture = (name) =>
  JSON.parse(readFileSync(join(fixtures, `${name}.bom.json`), "utf-8"));

const SHA = "a".repeat(64);
const IMAGE_REF = `firmware:${SHA}`;
const SNAKEOIL =
  "5e2a886d7d56dc918f16806366d4c2e1c0de23a6f1026ba5df14f0370f0e19a0";

const properties = (facts) =>
  Object.entries(facts)
    .flatMap(([name, value]) => [value].flat().map((one) => [name, one]))
    .map(([name, value]) => ({
      name: name.startsWith("cdx:") ? name : `cdx:firmware:${name}`,
      value: String(value),
    }));

const image = (facts = {}, components = [], sha = SHA) => ({
  type: "firmware",
  name: "image.bin",
  "bom-ref": `firmware:${sha}`,
  properties: properties({
    kind: "image",
    format: "composite",
    complete: true,
    ...facts,
  }),
  components,
});

const part = (path, name, facts, sha = SHA) => ({
  type: facts.fileType === "application" ? "application" : "device-driver",
  name,
  "bom-ref": `firmware:${sha}#${path}`,
  properties: properties({
    kind: "module",
    path,
    container: `firmware:${sha}`,
    ...facts,
  }),
});

const certificate = (path, variable, name, facts = {}) =>
  part(path, name, {
    kind: "certificate",
    variable,
    "cdx:crypto:algorithm": "RSA",
    "cdx:crypto:keyStrength": 2048,
    "cdx:crypto:signatureAlgorithmOid": "1.2.840.113549.1.1.11",
    ...facts,
  });

const bomOf = (component, components = []) => ({
  bomFormat: "CycloneDX",
  specVersion: "1.7",
  metadata: { component },
  components,
});

// The rule engine prints a warning for a rule that it cannot load or evaluate.
const warnings = [];
console.warn = (...args) => warnings.push(args.join(" "));

/** Audit a BOM and return its findings by rule. */
async function audit(bom) {
  const findings = await auditBom(bom, { bomAuditCategories: "firmware" });
  assert.deepStrictEqual(warnings, []);
  const byRule = new Map();
  for (const finding of findings) {
    byRule.set(finding.ruleId, [
      ...(byRule.get(finding.ruleId) || []),
      finding,
    ]);
  }
  return byRule;
}

const ids = async (bom) => [...(await audit(bom)).keys()].sort();

describe("firmware-security on whole BOMs", () => {
  it("reports the UEFI image once for each rule", async () => {
    const findings = await audit(readFixture("uefi"));
    assert.deepStrictEqual([...findings.keys()].sort(), [
      "FWS-001",
      "FWS-003",
      "FWS-007",
    ]);
    for (const list of findings.values()) {
      assert.strictEqual(list.length, 1);
      assert.strictEqual(list[0].location.bomRef, IMAGE_REF);
      assert.strictEqual(list[0].category, "firmware-security");
    }
    assert.match(
      findings.get("FWS-001")[0].message,
      /'board-1\.2\.fd' can boot over the network with UefiPxeBcDxe, Ip4Dxe$/,
    );
    assert.strictEqual(findings.get("FWS-001")[0].severity, "low");
    assert.match(findings.get("FWS-007")[0].message, /encrypted: the volume/);
  });

  it("reports the embedded Linux image", async () => {
    const findings = await audit(readFixture("embedded-linux"));
    assert.deepStrictEqual([...findings.keys()].sort(), [
      "FWS-006",
      "FWS-008",
      "FWS-009",
    ]);
    assert.match(
      findings.get("FWS-008")[0].message,
      /starts a telnet server from its filesystem rootfs$/,
    );
    assert.strictEqual(findings.get("FWS-008")[0].severity, "high");
    assert.deepStrictEqual(findings.get("FWS-008")[0].evidence.services, [
      "a telnet server",
    ]);
  });

  it("finds the same in flat BOMs and below metadata.component", async () => {
    for (const name of ["uefi", "embedded-linux"]) {
      const expected = await ids(readFixture(name));
      const flat = readFixture(name);
      flat.components = flattenComponents(flat.components).map(
        ({ components, ...rest }) => rest,
      );
      assert.deepStrictEqual(await ids(flat), expected, `${name} flat`);
      const inside = readFixture(name);
      inside.metadata.component.components = inside.components;
      inside.components = [];
      assert.deepStrictEqual(await ids(inside), expected, `${name} inside`);
    }
  });

  it("keeps the images of a directory apart", async () => {
    const other = "b".repeat(64);
    const bom = bomOf({ type: "firmware", name: "updates" }, [
      image({}, [part("0.1", "UefiPxeBcDxe", {})]),
      image(
        {},
        [part("0.1", "Shell", { fileType: "application" }, other)],
        other,
      ),
    ]);
    const findings = await audit(bom);
    assert.deepStrictEqual([...findings.keys()].sort(), ["FWS-001", "FWS-003"]);
    assert.strictEqual(findings.get("FWS-001").length, 1);
    assert.strictEqual(findings.get("FWS-001")[0].location.bomRef, IMAGE_REF);
    assert.strictEqual(
      findings.get("FWS-003")[0].location.bomRef,
      `firmware:${other}`,
    );
  });

  it("finds nothing in a BOM without firmware", async () => {
    assert.deepStrictEqual(
      await ids(
        bomOf({ type: "application", name: "app" }, [
          { type: "library", name: "Shell", "bom-ref": "pkg:npm/shell@1" },
        ]),
      ),
      [],
    );
  });
});

describe("firmware-security module rules", () => {
  it("FWS-001 knows every module of the network stack", async () => {
    for (const name of NETWORK_STACK_MODULES) {
      const findings = await audit(
        bomOf(image(), [part("0.1", "HttpBootDxe", {}), part("0.2", name, {})]),
      );
      const [finding] = findings.get("FWS-001");
      assert.strictEqual(finding.evidence.affectedCount, 2, name);
    }
  });

  it("FWS-001 needs a module that boots", async () => {
    assert.deepStrictEqual(
      await ids(bomOf(image(), [part("0.1", "Ip4Dxe", {})])),
      [],
    );
    assert.deepStrictEqual(
      await ids(
        bomOf(image(), [part("0.1", "genroms/pxe.rom", { kind: "data" })]),
      ),
      ["FWS-001"],
    );
    assert.deepStrictEqual(
      await ids(
        bomOf(image(), [part("0.1", "pxelinux.cfg", { kind: "data" })]),
      ),
      [],
    );
  });

  it("FWS-002 reads the build target, and the debug path without one", async () => {
    const debug = part("0.1", "PeiCore", { "edk2:buildTarget": "NOOPT" });
    assert.deepStrictEqual(await ids(bomOf(image(), [debug])), ["FWS-002"]);
    for (const [debugPath, expected] of [
      ["/build/Vendor/DEBUG_GCC5/X64/A/DEBUG/A.dll", ["FWS-002"]],
      ["c:\\Build\\Vendor\\DEBUG_VS2019\\X64\\A\\DEBUG\\A.pdb", ["FWS-002"]],
      ["/build/Vendor/RELEASE_GCC5/X64/A/DEBUG/A.dll", []],
    ]) {
      assert.deepStrictEqual(
        await ids(bomOf(image(), [part("0.1", "A", { debugPath })])),
        expected,
        debugPath,
      );
    }
  });

  it("FWS-003 finds the shell by GUID and diagnostic applications", async () => {
    const tools = [
      part("0.1", "7C04A583-9E3E-4F1C-AD65-E05268D0B4D1", {
        guid: "7c04a583-9e3e-4f1c-ad65-e05268d0b4d1",
      }),
      part("0.2", "MemoryDiag", { fileType: "application" }),
    ];
    const findings = await audit(bomOf(image(), tools));
    assert.strictEqual(findings.get("FWS-003")[0].evidence.affectedCount, 2);
    assert.deepStrictEqual(
      await ids(
        bomOf(image(), [
          part("0.1", "UiApp", { fileType: "application" }),
          part("0.2", "DiagnosticsDxe", { fileType: "driver" }),
        ]),
      ),
      [],
    );
  });

  it("names twelve parts at most", async () => {
    const modules = Array.from({ length: 200 }, (_, at) =>
      part(`0.${at}`, `Module${at}`, { "edk2:buildTarget": "DEBUG" }),
    );
    const [finding] = (await audit(bomOf(image(), modules))).get("FWS-002");
    assert.match(finding.message, /Module11 and 188 more$/);
    assert.strictEqual(finding.evidence.affectedRefs.length, 12);
    assert.strictEqual(finding.evidence.affectedCount, 200);
  });
});

describe("firmware-security signature rules", () => {
  it("FWS-004 reports an unsigned capsule", async () => {
    const capsule = image({
      format: "uefi-capsule",
      esrtGuid: "6B7A3A2C-1E2F-4B0E-9C3A-2F3D4C5B6A79",
      "signature:status": "unsigned",
    });
    const [finding] = (await audit(bomOf(capsule))).get("FWS-004");
    assert.strictEqual(finding.severity, "high");
    assert.deepStrictEqual(finding.evidence.esrtGuids, [
      "6B7A3A2C-1E2F-4B0E-9C3A-2F3D4C5B6A79",
    ]);
  });

  it("FWS-004 judges the payloads and not the wrapper around them", async () => {
    const wrapper = image({
      format: "uefi-capsule",
      "signature:status": "unsigned",
    });
    const payload = (status) =>
      part("0.1", "payload", {
        kind: "data",
        format: "fmp-payload",
        "signature:status": status,
      });
    assert.deepStrictEqual(await ids(bomOf(wrapper, [payload("signed")])), []);
    assert.deepStrictEqual(await ids(bomOf(wrapper, [payload("unsigned")])), [
      "FWS-004",
    ]);
  });

  it("FWS-004 says nothing about modules, coreboot or raw flash", async () => {
    for (const format of ["fmap", "cbfs", "intel-flash", "composite"]) {
      const flash = image({ format, "signature:status": "unsigned" });
      const module = part("0.1", "DxeCore", { "signature:status": "unsigned" });
      assert.deepStrictEqual(await ids(bomOf(flash, [module])), [], format);
    }
  });

  it("FWS-005 reports a digest that does not match", async () => {
    const module = part("0.1", "Updater", {
      "signature:status": "digest-mismatch",
      "signature:signer": "CN=Vendor",
    });
    const [finding] = (await audit(bomOf(image(), [module]))).get("FWS-005");
    assert.deepStrictEqual(finding.evidence.signers, ["CN=Vendor"]);
  });
});

describe("firmware-security content rules", () => {
  it("FWS-006 is for images that hold software", async () => {
    const without = image({ embeddedSbomCount: 0 });
    const kernel = part("0.1", "linux", { kind: "kernel" });
    const microcode = part("0.1", "microcode", { kind: "microcode" });
    assert.deepStrictEqual(await ids(bomOf(without, [kernel])), ["FWS-006"]);
    assert.deepStrictEqual(await ids(bomOf(without, [microcode])), []);
    assert.deepStrictEqual(
      await ids(bomOf(image({ embeddedSbomCount: 3 }), [kernel])),
      [],
    );
  });

  it("FWS-007 gives the reasons, or says that there are none", async () => {
    const limited = image({
      complete: false,
      diagnostic: [
        "depth-limit: 32 levels",
        "identity-conflict: two names",
        "helper-missing: romi",
      ],
    });
    const [finding] = (await audit(bomOf(limited))).get("FWS-007");
    assert.match(finding.message, /depth-limit: 32 levels/);
    const [bare] = (await audit(bomOf(image({ complete: false })))).get(
      "FWS-007",
    );
    assert.match(bare.message, /no reason is recorded$/);
  });

  it("FWS-008 names both services", async () => {
    const rootfs = part("0.1", "rootfs", {
      kind: "filesystem",
      "runtime:telnetd": true,
      "runtime:networkShell": true,
    });
    const [finding] = (await audit(bomOf(image(), [rootfs]))).get("FWS-008");
    assert.match(finding.message, /a telnet server and a network shell/);
    const closed = part("0.1", "rootfs", {
      kind: "filesystem",
      "runtime:telnetd": false,
      rootWorldWritable: false,
    });
    assert.deepStrictEqual(await ids(bomOf(image(), [closed])), []);
  });
});

describe("firmware-security Secure Boot rules", () => {
  it("FWS-010 knows test keys by fingerprint and by subject", async () => {
    for (const [name, facts] of [
      ["Renamed key", { "cdx:crypto:fingerprint": SNAKEOIL }],
      ["DO NOT TRUST - AMI Test PK", {}],
    ]) {
      const [finding] = (
        await audit(bomOf(image(), [certificate("0.1", "PK", name, facts)]))
      ).get("FWS-010");
      assert.strictEqual(finding.severity, "critical", name);
      assert.deepStrictEqual(finding.evidence.variables, ["PK"]);
    }
    assert.deepStrictEqual(
      await ids(
        bomOf(image(), [
          certificate("0.1", "PK", "Vendor Platform Key"),
          certificate("0.2", "dbx", "DO NOT TRUST - AMI Test PK"),
        ]),
      ),
      [],
    );
  });

  it("FWS-010 leaves no internal property in the BOM", async () => {
    const bom = bomOf(image(), [
      certificate("0.1", "PK", "DO NOT TRUST - AMI Test PK"),
    ]);
    const before = JSON.stringify(bom);
    await audit(bom);
    assert.strictEqual(JSON.stringify(bom), before);
  });

  it("FWS-011 pairs each 2011 certificate with its replacement", async () => {
    const old = certificate("0.1", "db", "Microsoft Corporation UEFI CA 2011");
    const kek = certificate("0.2", "KEK", "Microsoft Corporation KEK CA 2011");
    const replacement = certificate("0.3", "db", "Microsoft UEFI CA 2023");
    const [finding] = (
      await audit(bomOf(image(), [old, kek, replacement]))
    ).get("FWS-011");
    assert.deepStrictEqual(finding.evidence.missing, [
      "Microsoft Corporation KEK 2K CA 2023",
    ]);
    assert.deepStrictEqual(await ids(bomOf(image(), [old, replacement])), []);
    assert.deepStrictEqual(await ids(bomOf(image(), [replacement])), []);
  });

  it("FWS-012 reports short keys and SHA-1, and leaves dbx out", async () => {
    const short = { "cdx:crypto:keyStrength": 1024 };
    const sha1 = {
      "cdx:crypto:signatureAlgorithmOid": "1.2.840.113549.1.1.5",
    };
    const [finding] = (
      await audit(
        bomOf(image(), [
          certificate("0.1", "PK", "Short", short),
          certificate("0.2", "db", "Old", sha1),
          certificate("0.3", "db", "Good"),
        ]),
      )
    ).get("FWS-012");
    assert.strictEqual(finding.evidence.shortKeyCount, 1);
    assert.strictEqual(finding.evidence.sha1SignatureCount, 1);
    assert.strictEqual(finding.evidence.affectedCount, 2);
    assert.deepStrictEqual(
      await ids(
        bomOf(image(), [
          certificate("0.1", "dbx", "Refused", { ...short, ...sha1 }),
          certificate("0.2", "db", "EC", {
            "cdx:crypto:algorithm": "EC",
            "cdx:crypto:keyStrength": 256,
          }),
        ]),
      ),
      [],
    );
  });
});
