import { assert, describe, it } from "poku";

import {
  edk2ModuleIdentifiers,
  edk2UpstreamRelease,
  readableDepex,
  readDebugPath,
} from "./firmwareEdk2.js";

const A = "11111111-1111-1111-1111-111111111111";
const B = "22222222-2222-2222-2222-222222222222";
const C = "33333333-3333-3333-3333-333333333333";

describe("EDK II releases", () => {
  it("maps the spellings of a release to the upstream tag", () => {
    for (const [stated, tag] of [
      ["edk2-2024.02", "edk2-stable202402"],
      ["edk2-stable202402", "edk2-stable202402"],
      ["edk2-edk2-stable202402", "edk2-stable202402"],
      ["edk2-2024.08.01", "edk2-stable202408.01"],
      ["edk2-2024.02-2ubuntu0.1", "edk2-stable202402"],
    ]) {
      assert.strictEqual(edk2UpstreamRelease(stated)?.tag, tag, stated);
    }
  });

  it("does not map a release without a tag", () => {
    for (const stated of [
      undefined,
      "1.0",
      "2024.02",
      "edk2-2024.03",
      "edk2-vUDK2018",
      "edk2-",
    ]) {
      assert.strictEqual(edk2UpstreamRelease(stated), undefined, `${stated}`);
    }
  });

  it("gives identifiers to upstream packages only", () => {
    const module = {
      name: "TlsDxe",
      packageName: "NetworkPkg",
      release: "edk2-2024.02",
    };
    assert.deepStrictEqual(edk2ModuleIdentifiers(module), {
      purl: "pkg:github/tianocore/edk2@edk2-stable202402#NetworkPkg/TlsDxe",
      cpe: "cpe:2.3:a:tianocore:edk2:202402:*:*:*:*:*:*:*",
    });
    assert.deepStrictEqual(
      edk2ModuleIdentifiers({ ...module, packageName: "AcmePkg" }),
      {},
    );
    assert.strictEqual(
      edk2ModuleIdentifiers({ ...module, name: "../x y" }).purl,
      undefined,
    );
  });
});

describe("EDK II debug paths", () => {
  it("drops the directories of the build machine", () => {
    assert.deepStrictEqual(
      readDebugPath(
        "/home/alice/edk2-2024.02/Build/OvmfX64/DEBUG_GCC5/X64/NetworkPkg/TlsDxe/TlsDxe/DEBUG/TlsDxe.dll",
      ),
      {
        path: "Build/OvmfX64/DEBUG_GCC5/X64/NetworkPkg/TlsDxe/TlsDxe/DEBUG/TlsDxe.dll",
        packagePath: ".../NetworkPkg/TlsDxe/TlsDxe/DEBUG/TlsDxe.dll",
        buildTarget: "DEBUG",
        release: "edk2-2024.02",
      },
    );
  });

  it("reads Windows paths and keeps only the name without a known tree", () => {
    const windows = readDebugPath(
      "C:\\Users\\bob\\src\\RELEASE_VS2019\\X64\\AcmePkg\\Boot\\Boot.pdb",
    );
    assert.strictEqual(
      windows.path,
      "RELEASE_VS2019/X64/AcmePkg/Boot/Boot.pdb",
    );
    assert.strictEqual(windows.buildTarget, "RELEASE");
    assert.strictEqual(readDebugPath("C:\\Users\\bob\\x.pdb").path, "x.pdb");
    assert.deepStrictEqual(readDebugPath(undefined), {});
  });
});

describe("dependency expressions", () => {
  it("writes the postfix form in the usual order", () => {
    assert.strictEqual(
      readableDepex([
        `PUSH ${A}`,
        `PUSH ${B}`,
        "OR",
        `PUSH ${C}`,
        "NOT",
        "AND",
        "END",
      ]),
      `(${A} OR ${B}) AND (NOT ${C})`,
    );
    assert.strictEqual(readableDepex(["TRUE", "END"]), "TRUE");
    assert.strictEqual(readableDepex([`AFTER ${A}`, "END"]), `AFTER ${A}`);
  });

  it("keeps the stored order of an expression that does not add up", () => {
    assert.strictEqual(readableDepex(["AND", "END"]), "AND, END");
    assert.strictEqual(
      readableDepex([`PUSH ${A}`, "BOGUS"]),
      `PUSH ${A}, BOGUS`,
    );
    assert.strictEqual(readableDepex(undefined), "");
  });
});
