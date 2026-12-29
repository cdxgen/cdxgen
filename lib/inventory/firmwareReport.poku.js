import { readFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { flattenComponents } from "./componentTree.js";
import { firmwarePropertyValue } from "./firmwareModel.js";
import { firmwareComponentsFromReport } from "./firmwareReport.js";
import { romiReportProblem } from "./firmwareReportShape.js";

const qemuEfi = () =>
  JSON.parse(
    readFileSync(
      join(
        import.meta.dirname,
        "../../test/data/firmware/core/qemu-efi-aarch64.romi.json",
      ),
      "utf-8",
    ),
  );

const SHA = "a".repeat(64);

/** A small valid report with the given nodes below the root. */
function reportOf(root, nodes = [], more = {}) {
  const report = {
    schema: "romi/1",
    romi: { version: "4.8.0", databases: {} },
    input: { name: "image.bin", size: 100, sha256: SHA },
    nodes: [
      { id: "0", kind: "image", size: 100, sha256: SHA, ...root },
      ...nodes.map((node) => ({
        parent: node.id.slice(0, node.id.lastIndexOf(".")),
        kind: "blob",
        size: 10,
        sha256: "b".repeat(64),
        ...node,
      })),
    ],
    identities: [],
    sboms: [],
    diagnostics: [],
    stats: {
      complete: true,
      nodes: nodes.length + 1,
      decodedBytes: 0,
      entryBytes: 0,
      formats: {},
      diagnostics: {},
    },
    ...more,
  };
  assert.strictEqual(romiReportProblem(report), undefined);
  return report;
}

const named = (result, name) =>
  flattenComponents(result.components).filter(
    (component) => component.name === name,
  );
const value = firmwarePropertyValue;

describe("firmwareComponentsFromReport", () => {
  it("describes UefiPxeBcDxe of Ubuntu's QEMU_EFI.fd", () => {
    const result = firmwareComponentsFromReport(qemuEfi());
    const [module] = named(result, "UefiPxeBcDxe");
    assert.strictEqual(module.type, "device-driver");
    assert.strictEqual(module.version, "edk2-2024.02");
    assert.strictEqual(
      module.purl,
      "pkg:github/tianocore/edk2@edk2-stable202402#NetworkPkg/UefiPxeBcDxe",
    );
    assert.strictEqual(
      module.cpe,
      "cpe:2.3:a:tianocore:edk2:202402:*:*:*:*:*:*:*",
    );
    assert.strictEqual(
      module["bom-ref"],
      "firmware:d2d1228a664adbaed2148c2661e30c930af9bf09f03b6d5aa2a8bbc9cb5cab43#0.1.18.0.1.0.64",
    );
    assert.deepStrictEqual(module.hashes, [
      {
        alg: "SHA-256",
        content:
          "cba3b40958520f61ef0cc352e3785098ea25516f0175d07d62d491f5d2e60817",
      },
    ]);
    for (const [name, expected] of [
      ["guid", "B95E9FDA-26DE-48D2-8807-1F9107AC5E3A"],
      ["fileType", "driver"],
      ["kind", "module"],
      ["edk2:package", "NetworkPkg"],
      ["edk2:release", "edk2-2024.02"],
      ["edk2:buildTarget", "RELEASE"],
      ["offset", "7040128"],
      ["path", "0.1.18.0.1.0.64"],
      ["signature:status", "unsigned"],
      [
        "debugPath",
        "Build/ArmVirtQemu-AARCH64/RELEASE_GCC5/AARCH64/NetworkPkg/UefiPxeBcDxe/UefiPxeBcDxe/DEBUG/UefiPxeBcDxe.dll",
      ],
    ]) {
      assert.strictEqual(value(module, name), expected, name);
    }
    assert.match(value(module, "depex"), /^E11FACA0-[^,]+ AND 665E3FF6-/);
    assert.strictEqual(
      module.evidence.identity[0].methods[0].value,
      "debug-path: .../NetworkPkg/UefiPxeBcDxe/UefiPxeBcDxe/DEBUG/UefiPxeBcDxe.dll",
    );
    assert.strictEqual(named(result, "Shell")[0].type, "application");
  });

  it("folds sections and pad files and names no build machine", () => {
    const report = qemuEfi();
    const result = firmwareComponentsFromReport(report);
    const all = flattenComponents(result.components);
    assert.deepStrictEqual(
      all.map((component) => value(component, "path")),
      ["0.1", "0.1.18.0.1.0", "0.1.18.0.1.0.39", "0.1.18.0.1.0.64"],
    );
    assert.strictEqual(value(all[1], "compression"), "lzma");
    assert.strictEqual(value(all[3], "compression"), undefined);
    assert.strictEqual(value(result.image, "moduleCount"), "2");
    assert.strictEqual(value(result.image, "complete"), "true");
    assert.strictEqual(result.byPath.size, report.nodes.length);
    assert.strictEqual(result.byPath.get("0.1.18.0.1.0.64.1.0"), all[3]);
    assert.strictEqual(result.byPath.get("0"), result.image);
    assert.ok(!JSON.stringify(result.components).includes("/build/edk2"));
  });

  it("is incomplete when a part was not read", () => {
    const withDiagnostic = (code, category) =>
      firmwareComponentsFromReport(
        reportOf(
          { format: "composite" },
          [{ id: "0.0", format: "squashfs", kind: "filesystem" }],
          {
            diagnostics: [
              { code, category, node: "0.0", count: 3, message: "a\u0007b" },
            ],
          },
        ),
      );
    for (const [code, category] of [
      ["depth-limit", "limit-reached"],
      ["malformed", "parse-failed"],
      ["encrypted", "unsupported"],
    ]) {
      const { image, components } = withDiagnostic(code, category);
      assert.strictEqual(value(image, "complete"), "false", category);
      assert.strictEqual(
        value(components[0], "diagnostic"),
        `${code}: a b (3 times)`,
      );
    }
    for (const [code, category] of [
      ["digest-mismatch", "finding"],
      ["special-file", "skipped-for-safety"],
    ]) {
      const { image, components } = withDiagnostic(code, category);
      assert.strictEqual(value(image, "complete"), "true", category);
      assert.ok(value(components[0], "diagnostic").startsWith(code));
    }
  });

  it("is incomplete when it holds data of an unknown format", () => {
    const facts = ({ image }) => [
      firmwarePropertyValue(image, "complete"),
      firmwarePropertyValue(image, "diagnostic"),
    ];
    assert.deepStrictEqual(
      facts(firmwareComponentsFromReport(reportOf({ format: "unknown" }))),
      [
        "false",
        "unknown-format: one part of 100 bytes has a format that is not known",
      ],
    );
    const part = (id, size) => ({ id, format: "unknown", size });
    assert.deepStrictEqual(
      facts(
        firmwareComponentsFromReport(
          reportOf({ format: "composite" }, [
            part("0.1", 16384),
            part("0.2", 20000),
            part("0.3", 100),
          ]),
        ),
      ),
      [
        "false",
        "unknown-format: 2 parts of 36384 bytes have a format that is not known",
      ],
    );
    assert.deepStrictEqual(
      facts(
        firmwareComponentsFromReport(
          reportOf({ format: "composite" }, [part("0.1", 100)]),
        ),
      ),
      ["true", undefined],
    );
  });

  it("bounds the diagnostics", () => {
    const { image } = firmwareComponentsFromReport(
      reportOf({ format: "composite" }, [], {
        diagnostics: Array.from({ length: 50 }, (_item, index) => ({
          code: "malformed",
          category: "parse-failed",
          node: "0",
          count: 1,
          message: `${index}${"x".repeat(5000)}`,
        })),
      }),
    );
    const diagnostics = image.properties.filter(({ name }) =>
      name.endsWith(":diagnostic"),
    );
    assert.strictEqual(diagnostics.length, 21);
    assert.strictEqual(
      diagnostics.at(-1).value,
      "diagnostics-omitted: 30 more diagnostics are not listed",
    );
    assert.ok(diagnostics.every((item) => item.value.length <= 240));
  });

  it("describes a microcode file as an image that holds the update", () => {
    const { image, components, byPath } = firmwareComponentsFromReport(
      reportOf({
        format: "amd-microcode-patch",
        attributes: { cpuid: "0x00a40f41", patchLevel: "0x0a404108" },
      }),
    );
    assert.strictEqual(components[0]["bom-ref"], `firmware:${SHA}#0`);
    assert.strictEqual(components[0].version, "0x0a404108");
    assert.strictEqual(
      components[0].supplier.name.startsWith("Advanced"),
      true,
    );
    assert.strictEqual(value(components[0], "cpu"), "19-44-01");
    assert.strictEqual(components[0].cpe, undefined);
    assert.strictEqual(byPath.get("0"), image);
  });

  it("states the update version and the signature of a capsule", () => {
    const signature = {
      certificates: [
        { serialNumber: "1", issuer: "CN=Root", subject: "CN=Root" },
        { serialNumber: "2", issuer: "CN=Root", subject: "CN=Vendor" },
      ],
      signers: [{ serialNumber: "2", issuer: "CN=Root" }],
    };
    const { image, components } = firmwareComponentsFromReport(
      reportOf({ format: "uefi-capsule" }, [
        {
          id: "0.0",
          format: "fmp-payload",
          kind: "region",
          attributes: {
            imageTypeId: "6b7a3a2c-1e2f-4b0e-9c3a-2f3d4c5b6a79",
            firmwareVersion: "0x00010002",
            signature,
          },
        },
      ]),
    );
    for (const component of [image, components[0]]) {
      assert.strictEqual(value(component, "esrtVersion"), "65538");
      assert.strictEqual(
        value(component, "esrtGuid"),
        "6B7A3A2C-1E2F-4B0E-9C3A-2F3D4C5B6A79",
      );
      assert.strictEqual(value(component, "signature:status"), "signed");
      assert.strictEqual(value(component, "signature:signer"), "CN=Vendor");
    }
  });

  it("gives the kernel and U-Boot a CPE without the vendor's suffix", () => {
    const { components } = firmwareComponentsFromReport(
      reportOf({ format: "composite" }, [
        {
          id: "0.0",
          format: "linux-kernel",
          attributes: { release: "6.8.0-31-generic" },
        },
        { id: "0.0.0", format: "linux-kernel" },
        { id: "0.1", format: "u-boot", attributes: { version: "2024.01" } },
      ]),
    );
    assert.strictEqual(components.length, 2);
    const [kernel, uBoot] = components;
    assert.strictEqual(kernel.type, "operating-system");
    assert.strictEqual(kernel.version, "6.8.0-31-generic");
    assert.strictEqual(
      kernel.cpe,
      "cpe:2.3:o:linux:linux_kernel:6.8.0:*:*:*:*:*:*:*",
    );
    assert.strictEqual(kernel.components, undefined);
    assert.strictEqual(
      uBoot.cpe,
      "cpe:2.3:a:denx:u-boot:2024.01:*:*:*:*:*:*:*",
    );
  });

  it("splits the version of AGESA from its package", () => {
    const { components } = firmwareComponentsFromReport(
      reportOf(
        { format: "composite" },
        [{ id: "0.0", format: "amd-psp", kind: "region" }],
        {
          identities: [
            {
              node: "0.0",
              subject: "library",
              name: "AGESA",
              version: "ComboAm4v2PI 1.2.0.A",
              confidence: 0.9,
              evidence: [
                {
                  source: "version-string",
                  technique: "binary-analysis",
                  confidence: 0.9,
                  value: "AGESA!V9 ComboAm4v2PI 1.2.0.A",
                },
              ],
            },
          ],
        },
      ),
    );
    const [psp] = components;
    assert.strictEqual(psp.name, "AMD PSP");
    assert.strictEqual(psp.components[0].name, "AGESA ComboAm4v2PI");
    assert.strictEqual(psp.components[0].version, "1.2.0.A");
  });
});

describe("romiReportProblem", () => {
  const broken = (change) => {
    const report = qemuEfi();
    change(report);
    return romiReportProblem(report);
  };

  it("accepts a real report", () => {
    assert.strictEqual(romiReportProblem(qemuEfi()), undefined);
  });

  it("names what is wrong without quoting the report", () => {
    for (const [change, expected] of [
      [(r) => (r.schema = "romi/2"), /does not have the schema romi\/1/],
      [(r) => delete r.stats, /has no stats/],
      [(r) => (r.extra = 1), /a member that the schema does not define/],
      [(r) => (r.nodes = []), /nodes that is empty/],
      [(r) => (r.nodes[1].kind = "evil"), /kind that is not a known value/],
      [(r) => (r.nodes[1].sha256 = "xyz"), /does not have the expected form/],
      [(r) => (r.nodes[2].parent = "0.9"), /not below its parent/],
      [(r) => r.nodes.push({ ...r.nodes.at(-1) }), /two nodes with the id/],
      [(r) => (r.identities[0].node = "0.77"), /refers to the missing node/],
      [(r) => (r.identities[0].confidence = 2), /not a number from 0 to 1/],
    ]) {
      assert.match(broken(change), expected);
    }
    assert.match(romiReportProblem(null), /is not an object/);
    assert.match(romiReportProblem([]), /is not an object/);
  });
});
