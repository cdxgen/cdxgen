import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import process from "node:process";
import { gzipSync } from "node:zlib";

import { assert, describe, it } from "poku";

import { linuxFirmwareComponents, nestLinuxFirmware } from "./linuxFirmware.js";
import { parseWhence } from "./linuxFirmwareWhence.js";

const WHENCE = readFileSync(
  join("test", "data", "firmware", "linux", "WHENCE"),
  "utf8",
);

function withRoot(files, fn) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-linux-firmware-"));
  try {
    for (const [file, content] of Object.entries(files)) {
      const target = join(root, file);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, content);
    }
    return fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const valuesOf = (component, name) =>
  (component.properties || [])
    .filter((property) => property.name === `cdx:firmware:${name}`)
    .map(({ value }) => value);
const locations = (component) =>
  component.evidence.occurrences.map(({ location }) => location);

describe("parseWhence()", () => {
  it("reads drivers, versions and licences", () => {
    const entries = parseWhence(WHENCE.replaceAll("\r\n", "\n"));
    assert.deepStrictEqual(
      entries.map(({ driver }) => driver),
      [
        "advansys",
        "emi26",
        "cxgb3",
        "cxgb3",
        "iwlwifi",
        "brcmfmac",
        "microcode_amd",
      ],
    );
    const iwlwifi = entries[4];
    assert.strictEqual(iwlwifi.description, "Intel Wireless Wifi");
    assert.strictEqual(
      iwlwifi.files.get("intel/iwlwifi/iwlwifi-3945-2.ucode"),
      "15.32.2.9",
    );
    assert.strictEqual(
      iwlwifi.files.get("intel/iwlwifi/iwlwifi-5000-5.ucode"),
      undefined,
    );
    assert.deepStrictEqual(entries[5].licenses, ["GPL-2.0-only"]);
  });

  it("reads quoted names and refuses paths that climb", () => {
    const [entry] = parseWhence(
      'Driver: x -- y\nFile: "brcm/a b.txt"\nFile: c\\ d\nFile: ../../etc/passwd\nVersion: 9\nLicence:\n\n Unknown\n',
    );
    assert.strictEqual(entry.description, "y");
    assert.deepStrictEqual(
      [...entry.files],
      [
        ["brcm/a b.txt", undefined],
        ["c d", undefined],
      ],
    );
    assert.deepStrictEqual(entry.licenses, ["Unknown"]);
  });
});

describe("linuxFirmwareComponents()", () => {
  it("groups the files that are present by driver", () =>
    withRoot(
      {
        "usr/lib/firmware/WHENCE": WHENCE,
        "usr/lib/firmware/LICENCE.emi26": "text",
        "usr/lib/firmware/emi26/bitstream.fw": "a",
        "usr/lib/firmware/emi26/firmware.fw.xz": "bb",
        "usr/lib/firmware/brcm/brcmfmac43143.bin.zst": "ccc",
      },
      (root) => {
        const { components, nested } = linuxFirmwareComponents(root);
        assert.strictEqual(nested.size, 0);
        assert.deepStrictEqual(
          components.map(({ name }) => name),
          ["emi26", "brcmfmac"],
        );
        const [emi26, brcmfmac] = components;
        assert.strictEqual(emi26.type, "firmware");
        assert.strictEqual(emi26.purl, undefined);
        assert.strictEqual(emi26.version, undefined);
        assert.deepStrictEqual(valuesOf(emi26, "kind"), ["platform-blob"]);
        assert.deepStrictEqual(valuesOf(emi26, "fileCount"), ["2"]);
        assert.deepStrictEqual(valuesOf(emi26, "size"), ["3"]);
        assert.deepStrictEqual(locations(emi26), [
          "/usr/lib/firmware/emi26/bitstream.fw",
          "/usr/lib/firmware/emi26/firmware.fw.xz",
        ]);
        assert.match(
          emi26.evidence.occurrences[0].additionalContext,
          /^version 1\.1\.1\.131, sha256 [0-9a-f]{64}$/,
        );
        assert.deepStrictEqual(brcmfmac.licenses, [
          { license: { id: "GPL-2.0-only" } },
        ]);
        assert.strictEqual(brcmfmac.hashes[0].alg, "SHA-256");
      },
    ));

  it("reads a compressed WHENCE from the documents of a package", () =>
    withRoot(
      {
        "usr/share/doc/amd64-microcode/WHENCE.amd.gz": gzipSync(WHENCE),
        "lib/firmware/amd-ucode/microcode_amd_fam17h.bin": "x",
      },
      (root) => {
        const { components } = linuxFirmwareComponents(root);
        assert.strictEqual(components.length, 1);
        assert.strictEqual(components[0].name, "microcode_amd");
        assert.strictEqual(components[0].version, "2024-11-21");
      },
    ));

  it("nests firmware below its package and keeps the rest to a number", () => {
    const owner = "pkg:deb/debian/firmware@1";
    const files = { "usr/lib/firmware/WHENCE": WHENCE };
    for (let i = 0; i < 20; i++) {
      files[`usr/lib/firmware/other/${i}.bin`] = `${i}`;
    }
    files["usr/lib/firmware/emi26/loader.fw"] = "a";
    withRoot(files, (root) => {
      const ownerOf = () => owner;
      const packages = [{ name: "firmware", "bom-ref": owner }];
      const firmware = linuxFirmwareComponents(root, { ownerOf });
      assert.deepStrictEqual(firmware.components, []);
      assert.deepStrictEqual(nestLinuxFirmware(packages, firmware), []);
      assert.deepStrictEqual(
        packages[0].components.map(({ name }) => name),
        ["emi26"],
      );
      assert.deepStrictEqual(valuesOf(packages[0], "diagnostic"), [
        "whence-missing: 20 firmware files are in no entry of WHENCE",
      ]);
      const deep = linuxFirmwareComponents(root, { ownerOf, deep: true });
      assert.strictEqual(deep.nested.get(owner).length, 21);
      assert.strictEqual(deep.diagnostics.size, 0);
    });
  });

  it("describes a file that no package owns, with a hash and a diagnostic", () =>
    withRoot({ "lib/firmware/ath10k/board.bin": "abc" }, (root) => {
      const { components } = linuxFirmwareComponents(root);
      assert.strictEqual(components.length, 1);
      assert.strictEqual(components[0].name, "ath10k/board.bin");
      assert.strictEqual(
        components[0].hashes[0].content,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
      );
      assert.match(
        valuesOf(components[0], "diagnostic")[0],
        /^whence-missing:/,
      );
    }));

  it("limits the components of files that no package owns", () => {
    const files = {};
    for (let i = 0; i < 510; i++) {
      files[`lib/firmware/f${i}`] = "x";
    }
    withRoot(files, (root) => {
      const { components } = linuxFirmwareComponents(root);
      assert.strictEqual(components.length, 501);
      assert.deepStrictEqual(valuesOf(components.at(-1), "fileCount"), ["10"]);
      const refs = components.map((component) => component["bom-ref"]);
      assert.strictEqual(new Set(refs).size, refs.length);
    });
  });

  it("describes microcode updates by processor signature", () => {
    const update = {
      kind: "blob",
      format: "intel-microcode",
      offset: 0,
      size: 4,
      sha256: "a".repeat(64),
      attributes: {
        revision: "0x2b000690",
        processorSignature: "0x000806f8",
        familyModelStepping: "06-8f-08",
        platformFlags: "0x87",
        extendedSignatures: [
          {
            processorSignature: "0x000806f7",
            familyModelStepping: "06-8f-07",
            platformFlags: "0x87",
          },
        ],
      },
    };
    const reports = {
      "06-8f-08": { nodes: [{ format: "intel-microcode" }, update] },
      "06-8f-07": { nodes: [update] },
      "microcode_amd_fam17h.bin": {
        nodes: [
          {
            format: "amd-microcode-patch",
            size: 8,
            offset: 148,
            sha256: "b".repeat(64),
            attributes: { patchLevel: "0x08701034", cpuid: "0x00870f10" },
          },
        ],
      },
    };
    withRoot(
      {
        "lib/firmware/intel-ucode/06-8f-08": "a",
        "lib/firmware/intel-ucode/06-8f-07": "b",
        "lib/firmware/intel-ucode/06-55-03": "c",
        "lib/firmware/amd-ucode/microcode_amd_fam17h.bin": "d",
        "lib/firmware/other.bin": "e",
      },
      (root) => {
        const scanned = [];
        const { components } = linuxFirmwareComponents(root, {
          romiScan: (file) => {
            scanned.push(basename(file));
            return reports[basename(file)];
          },
        });
        assert.deepStrictEqual(scanned.sort(), [
          "06-55-03",
          "06-8f-07",
          "06-8f-08",
          "microcode_amd_fam17h.bin",
        ]);
        const intel = components.filter((c) => c.name === "Intel microcode");
        assert.strictEqual(intel.length, 1);
        assert.strictEqual(intel[0].version, "0x2b000690");
        assert.deepStrictEqual(valuesOf(intel[0], "processorSignature"), [
          "0x000806f8",
          "0x000806f7",
        ]);
        assert.deepStrictEqual(locations(intel[0]).sort(), [
          "/lib/firmware/intel-ucode/06-8f-07",
          "/lib/firmware/intel-ucode/06-8f-08",
        ]);
        const amd = components.find((c) => c.name === "AMD microcode");
        assert.deepStrictEqual(valuesOf(amd, "cpu"), ["17-71-00"]);
        // The file romi could not read is named like any other file.
        assert.ok(components.some((c) => c.name === "intel-ucode/06-55-03"));
      },
    );
  });

  it("does not follow links out of the root", () => {
    if (process.platform === "win32") {
      return;
    }
    withRoot({ "host.bin": "host", "dir/x.bin": "host" }, (outside) =>
      withRoot({ "usr/lib/firmware/real.bin": "x" }, (root) => {
        const directory = join(root, "usr/lib/firmware");
        symlinkSync(join(outside, "host.bin"), join(directory, "file.bin"));
        symlinkSync(join(outside, "dir"), join(directory, "linked"));
        symlinkSync("usr/lib", join(root, "lib"));
        const { components } = linuxFirmwareComponents(root);
        assert.deepStrictEqual(
          components.map(({ name }) => name),
          ["real.bin"],
        );
      }),
    );
  });

  it("passes over a link that leads through a file, and a root that is one", () => {
    if (process.platform === "win32") {
      return;
    }
    withRoot({ "lib/firmware/a.bin": "x" }, (root) => {
      symlinkSync("a.bin/b", join(root, "lib/firmware/broken.bin"));
      assert.strictEqual(linuxFirmwareComponents(root).components.length, 1);
      assert.deepStrictEqual(
        linuxFirmwareComponents(join(root, "lib/firmware/a.bin")).components,
        [],
      );
    });
  });

  it("gives nothing for a root without firmware", () =>
    withRoot({ "etc/passwd": "x" }, (root) => {
      const result = linuxFirmwareComponents(root);
      assert.deepStrictEqual(result.components, []);
      assert.strictEqual(result.nested.size, 0);
    }));
});
