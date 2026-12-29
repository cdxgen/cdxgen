import { readFileSync } from "node:fs";

import { assert, describe, it } from "poku";

import { linkFirmwareImages } from "../../inventory/firmwareHostLink.js";
import { auditBom } from "./auditBom.js";

const fixture = (name) =>
  JSON.parse(
    readFileSync(
      new URL(`../../../test/data/firmware/hostlink/${name}`, import.meta.url),
      "utf8",
    ),
  );

/** The host of the fixture, with some of its boot properties replaced. */
function hostWith(changes = {}) {
  const host = fixture("host.hbom.json");
  const [firmware] = host.components;
  for (const [name, value] of Object.entries(changes)) {
    const fullName = `cdx:hbom:${name}`;
    firmware.properties = firmware.properties.filter(
      (property) => property.name !== fullName,
    );
    for (const entry of [value].flat()) {
      if (entry !== undefined) {
        firmware.properties.push({
          name: fullName,
          value: typeof entry === "string" ? entry : JSON.stringify(entry),
        });
      }
    }
  }
  return host;
}

const disk = (order, number = "0000") => ({
  number,
  description: "debian",
  active: true,
  order,
  class: "disk",
});
const pxe = (order, changes = {}) => ({
  number: "0001",
  description: "UEFI: PXE IPv4",
  active: true,
  order,
  class: "network-pxe",
  ipVersions: ["IPv4"],
  ...changes,
});

const LATER = {
  networkBootBeforeCurrent: "false",
  networkBootIpVersions: "IPv4",
  bootOrder: "0000, 0001",
  bootEntry: [disk(1), pxe(2)],
};

const audit = async (bom) =>
  (await auditBom(bom, { bomAuditCategories: "hbom-security" })).filter(
    ({ ruleId }) => ["HBS-007", "HBS-008"].includes(ruleId),
  );

describe("network boot rules for HBOMs", () => {
  it("warns when a network entry comes before the booted one", async () => {
    const findings = await audit(hostWith());
    assert.strictEqual(findings.length, 1);
    const [finding] = findings;
    assert.strictEqual(finding.ruleId, "HBS-007");
    assert.strictEqual(finding.severity, "medium");
    assert.strictEqual(
      finding.message,
      "The firmware tries network boot before the entry that this host booted from: 'UEFI: PXE IPv4 Example Ethernet' (Boot0001, IPv4), 'UEFI: PXE IPv6 Example Ethernet' (Boot0002, IPv6). Firmware: American Megatrends International, LLC. Example BIOS V029, ESRT GUID 52bbf6bf-735d-4281-83ed-9f6848060100, ESRT version 29.",
    );
    assert.strictEqual(finding.location.bomRef, "hbom:firmware:example-bios");
    assert.deepStrictEqual(finding.evidence.activeNetworkEntries, [
      "0001",
      "0002",
      "0003",
    ]);
  });

  it("warns when the host itself booted from the network", async () => {
    const [finding, ...rest] = await audit(
      hostWith({
        networkBootBeforeCurrent: "false",
        networkBootCurrent: "true",
        bootCurrent: "0001",
        bootOrder: "0001, 0000",
        bootEntry: [pxe(1), disk(2)],
      }),
    );
    assert.deepStrictEqual(rest, []);
    assert.strictEqual(finding.ruleId, "HBS-007");
    assert.match(finding.message, /^This host booted from the network: /);
    assert.match(finding.message, /\(Boot0001, IPv4\)/);
  });

  it("informs when the network entry comes later", async () => {
    const findings = await audit(hostWith(LATER));
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, "HBS-008");
    assert.strictEqual(findings[0].severity, "low");
    assert.match(
      findings[0].message,
      /^Network boot is active later in the boot order .*: 'UEFI: PXE IPv4' \(Boot0001, IPv4\)\. Firmware: /,
    );
  });

  it("does not guess the place of an entry that is not known", async () => {
    const [finding] = await audit(
      hostWith({
        networkBootBeforeCurrent: undefined,
        bootOrder: undefined,
        bootCurrent: undefined,
        bootEntry: [disk(), pxe()],
      }),
    );
    assert.strictEqual(finding.ruleId, "HBS-008");
    assert.match(finding.message, /its place .* is not known/);
  });

  it("names the IP versions when the entries are not listed", async () => {
    const [finding] = await audit(hostWith({ bootEntry: undefined }));
    assert.match(
      finding.message,
      /entries not listed in the HBOM, IP versions: IPv4, IPv6\./,
    );
  });

  it("stays quiet without an active network entry in the boot order", async () => {
    const quiet = {
      "disk only": {
        networkBootPresent: "false",
        networkBootActive: "false",
        networkBootBeforeCurrent: "false",
        networkBootIpVersions: undefined,
        bootOrder: "0000",
        bootEntry: disk(1),
      },
      "inactive entry": {
        networkBootActive: "false",
        networkBootBeforeCurrent: "false",
        bootEntry: [disk(2), pxe(1, { active: false })],
      },
      "active entry outside the boot order": {
        ...LATER,
        bootOrder: "0000",
        bootEntry: [disk(1), pxe()],
      },
    };
    for (const [name, changes] of Object.entries(quiet)) {
      assert.deepStrictEqual(await audit(hostWith(changes)), [], name);
    }
  });

  it("stays quiet without UEFI data", async () => {
    const legacy = fixture("host.hbom.json");
    legacy.components[0].properties = [
      { name: "cdx:hbom:hardwareClass", value: "firmware" },
      { name: "cdx:hbom:uefiBootStatus", value: "unavailable" },
      { name: "cdx:hbom:uefiBootStatusReason", value: "no-uefi" },
    ];
    assert.deepStrictEqual(await audit(legacy), []);
    // An HBOM of a cdx-hbom release that does not write the properties.
    legacy.components[0].properties.length = 1;
    assert.deepStrictEqual(await audit(legacy), []);
  });

  it("is not misled by the text of an entry", async () => {
    const [finding] = await audit(
      hostWith({
        ...LATER,
        bootEntry: [
          { ...disk(1), description: '"class":"network-pxe","number":"FFFF"' },
          pxe(2, { description: 'a "quoted" \\ name{{ 1 + 1 }}' }),
        ],
      }),
    );
    assert.ok(!finding.message.includes("FFFF"));
    assert.ok(
      finding.message.includes(
        String.raw`'a \"quoted\" \\ name{{ 1 + 1 }}' (Boot0001, IPv4)`,
      ),
    );
  });

  it("names the network modules of the linked image", async () => {
    const image = fixture("capsule-29.cdx.json");
    const newer = structuredClone(image);
    newer.serialNumber = "urn:uuid:11111111-2222-4333-8444-555555555530";
    newer.metadata.component.properties.find(
      ({ name }) => name === "cdx:firmware:esrtVersion",
    ).value = "30";
    for (const changes of [{}, LATER]) {
      const { bomJson } = linkFirmwareImages(hostWith(changes), [newer, image]);
      const [finding] = await audit(bomJson);
      // The image that the host runs is named first.
      assert.match(
        finding.message,
        /runs the same version, 29\. Network stack modules in the image: Dhcp6Dxe, Ip4Dxe, UefiPxeBcDxe\. Firmware image .* older than version 30 /,
      );
      assert.strictEqual(finding.evidence.firmwareImages.length, 2);
      assert.ok(!/is vulnerable|affected by/i.test(finding.message));
    }
  });
});
