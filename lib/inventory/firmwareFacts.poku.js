import { readFileSync } from "node:fs";

import { assert, describe, it } from "poku";

import {
  isUnreadDiagnostic,
  recordFirmwareNetworkStack,
} from "./firmwareFacts.js";
import {
  firmwareTestKeyReason,
  withFirmwareTestKey,
} from "./firmwareTestKeys.js";

const component = (name, facts) => ({
  name,
  properties: Object.entries(facts).map(([key, value]) => ({
    name: `cdx:firmware:${key}`,
    value,
  })),
});
const module = (name, facts = {}) => ({
  ...component(name, { kind: "module", ...facts }),
  evidence: { identity: [{ field: "name", concludedValue: name }] },
});
const image = (facts = {}) =>
  component("image.fd", { kind: "image", complete: "true", ...facts });
const stateOf = (target) =>
  target.properties.find(({ name }) => name === "cdx:firmware:networkStack")
    ?.value;

describe("recordFirmwareNetworkStack()", () => {
  it("records a stack that is present, also below other parts", () => {
    const volume = component("volume", { kind: "volume" });
    volume.components = [module("DxeCore"), module("Tcpdxe")];
    const target = image({ complete: "false" });
    assert.strictEqual(recordFirmwareNetworkStack(target, [volume]), "present");
    assert.strictEqual(stateOf(target), "present");
    for (const part of [
      component("genroms/pxe.rom", { kind: "data" }),
      module("Renamed", { "edk2:package": "NetworkPkg" }),
    ]) {
      assert.strictEqual(
        recordFirmwareNetworkStack(image(), [module("DxeCore"), part]),
        "present",
      );
    }
  });

  it("records absence for an image that was read completely", () => {
    const target = image();
    const parts = [
      module("DxeCore"),
      module("TftpDynamicCommand"),
      module("VirtioNetDxe", { "edk2:package": "OvmfPkg" }),
      module("UiApp", { diagnostic: "identity-conflict: two names" }),
    ];
    assert.strictEqual(recordFirmwareNetworkStack(target, parts), "absent");
    assert.strictEqual(stateOf(target), "absent");
  });

  it("leaves the question open in every other case", () => {
    const core = module("DxeCore");
    for (const [why, target, parts] of [
      ["no modules", image(), [component("linux", { kind: "kernel" })]],
      ["incomplete", image({ complete: "false" }), [core]],
      ["image diagnostic", image({ diagnostic: "size-limit: 1" }), [core]],
      [
        "unread part",
        image(),
        [core, component("v", { kind: "volume", diagnostic: "encrypted: x" })],
      ],
      [
        "module without a name",
        image(),
        [core, module("1B2C3D4E-0001-4002-8003-0123456789AB")],
      ],
      [
        "module that nothing identified",
        image(),
        [core, component("Unknown", { kind: "module" })],
      ],
      ["vendor driver", image(), [core, module("VendorNetDriver")]],
      [
        "older place of the stack",
        image(),
        [core, module("Tcp4Dxe", { "edk2:package": "MdeModulePkg" })],
      ],
    ]) {
      assert.strictEqual(
        recordFirmwareNetworkStack(target, parts),
        undefined,
        why,
      );
      assert.strictEqual(stateOf(target), undefined, why);
    }
  });

  it("tells unread content from contradictions", () => {
    assert.strictEqual(isUnreadDiagnostic("encrypted: x"), true);
    assert.strictEqual(isUnreadDiagnostic("helper-missing"), true);
    assert.strictEqual(isUnreadDiagnostic("extract-failed: x"), true);
    assert.strictEqual(isUnreadDiagnostic("digest-mismatch: x"), false);
  });
});

describe("firmware test keys", () => {
  const data = JSON.parse(
    readFileSync(
      new URL("../../data/firmware-test-keys.json", import.meta.url),
      "utf-8",
    ),
  );

  it("has a public source for each marker and fingerprint", () => {
    const entries = [
      ...Object.values(data.markers),
      ...Object.values(data.certificates),
    ];
    assert.ok(entries.length >= 9);
    for (const { reason, source } of entries) {
      assert.ok(reason);
      assert.match(source, /^https:\/\//);
    }
    for (const fingerprint of Object.keys(data.certificates)) {
      assert.match(fingerprint, /^[0-9a-f]{64}$/);
    }
  });

  it("marks a copy and never the component itself", () => {
    const [fingerprint] = Object.keys(data.certificates);
    const key = {
      name: "key",
      properties: [
        { name: "cdx:firmware:variable", value: "PK" },
        { name: "cdx:crypto:fingerprint", value: fingerprint },
      ],
    };
    assert.ok(firmwareTestKeyReason(key));
    assert.strictEqual(withFirmwareTestKey(key).properties.length, 3);
    assert.strictEqual(key.properties.length, 2);
    const other = { name: "Vendor key" };
    assert.strictEqual(firmwareTestKeyReason(other), undefined);
    assert.strictEqual(withFirmwareTestKey(other), other);
  });
});
