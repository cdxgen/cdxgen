import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { shouldRunPredictiveBomAudit } from "../core/env.js";
import { flattenComponents } from "../inventory/componentTree.js";
import { firmwarePropertyValue } from "../inventory/firmwareModel.js";
import { postProcess } from "../stages/postgen/postgen.js";
import { validateBom } from "../validator/bomValidator.js";
import { nestPackagedFirmware } from "./firmwareInPackages.js";
import { addFilesystemPackages, nestInFilesystem } from "./firmwarePackages.js";
import { createBom, createFirmwareBom } from "./index.js";

const REPORT = join(
  import.meta.dirname,
  "../../test/data/firmware/core/qemu-efi-aarch64.romi.json",
);
const value = firmwarePropertyValue;
const isWindows = process.platform === "win32";

function optionRom(device) {
  const data = Buffer.alloc(512);
  data.writeUInt16LE(0xaa55, 0);
  data.writeUInt16LE(64, 24);
  data.write("PCIR", 64, "latin1");
  data.writeUInt16LE(device, 70);
  return data;
}

/** A ZIP archive with one stored file. */
function storedZip(name, data, crc) {
  const file = Buffer.from(name);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt32LE(crc, 14);
  local.writeUInt32LE(data.length, 18);
  local.writeUInt32LE(data.length, 22);
  local.writeUInt16LE(file.length, 26);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  local.copy(central, 6, 4, 30);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(46 + file.length, 12);
  end.writeUInt32LE(30 + file.length + data.length, 16);
  return Buffer.concat([local, file, data, central, file, end]);
}

function crc32(data) {
  let crc = 0xffffffff;
  for (const byte of data) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Run a check in a directory with the given files. Without `report`, romi is
 * missing. With it, a stand-in copies that report for every image.
 */
async function withImages(files, check, { report } = {}) {
  const base = mkdtempSync(join(tmpdir(), "firmware-bom-"));
  const saved = {
    ROMI_CMD: process.env.ROMI_CMD,
    CDXGEN_TEMP_DIR: process.env.CDXGEN_TEMP_DIR,
  };
  const directory = join(base, "images");
  const temp = join(base, "temp");
  mkdirSync(directory);
  mkdirSync(temp);
  process.env.ROMI_CMD = join(base, "romi");
  process.env.CDXGEN_TEMP_DIR = temp;
  try {
    if (report) {
      writeFileSync(join(base, "report.json"), JSON.stringify(report));
      writeFileSync(
        process.env.ROMI_CMD,
        `#!${process.execPath}
const args = process.argv.slice(2);
if (args[0] === "--version") { console.log("romi 4.8.0"); process.exit(0); }
require("node:fs").copyFileSync(${JSON.stringify(join(base, "report.json"))}, args[args.indexOf("--output") + 1]);
`,
      );
      chmodSync(process.env.ROMI_CMD, 0o755);
    }
    for (const [name, data] of Object.entries(files)) {
      const file = join(directory, ...name.split("/"));
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, data);
    }
    await check(directory);
    assert.deepStrictEqual(
      readdirSync(temp).filter((name) => /firmware|romi/.test(name)),
      [],
    );
  } finally {
    for (const [name, before] of Object.entries(saved)) {
      if (before === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = before;
      }
    }
    rmSync(base, { recursive: true, force: true });
  }
}

const options = (more = {}) => ({
  projectType: ["firmware"],
  specVersion: 1.7,
  installDeps: false,
  ...more,
});

await describe("createFirmwareBom without romi", async () => {
  await it("describes the image and says that it was not opened", async () => {
    // The name would send another type of scan to the container code.
    await withImages({ "fw.tar.gz": optionRom(1) }, async (directory) => {
      const { bomJson } = await createBom(
        join(directory, "fw.tar.gz"),
        options({ projectType: ["uefi"] }),
      );
      const image = bomJson.metadata.component;
      assert.strictEqual(image.type, "firmware");
      assert.strictEqual(image.name, "fw.tar.gz");
      assert.strictEqual(
        image["bom-ref"],
        `firmware:${image.hashes[0].content}`,
      );
      assert.strictEqual(value(image, "format"), "option-rom");
      assert.strictEqual(value(image, "complete"), "false");
      assert.match(value(image, "diagnostic"), /^helper-missing: /);
      assert.deepStrictEqual(bomJson.components, []);
      assert.ok(!JSON.stringify(bomJson).includes("firmware-bom-"));
      assert.ok(validateBom(bomJson));
    });
  });

  await it("lists the images of a directory in a fixed order", async () => {
    const zipped = optionRom(3);
    await withImages(
      {
        "z.rom": optionRom(1),
        "a/b.rom": optionRom(2),
        "a/copy.rom": optionRom(1),
        "update.zip": storedZip("inner.rom", zipped, crc32(zipped)),
        "lvfs.cab": Buffer.from("MSCF\0\0\0\0 and more"),
        "setup.exe": Buffer.concat([
          Buffer.from("MZ"),
          Buffer.alloc(64),
          Buffer.from("7z\xbc\xaf\x27\x1c", "latin1"),
        ]),
        "readme.txt": "text",
      },
      async (directory) => {
        try {
          symlinkSync(join(directory, "z.rom"), join(directory, "link.rom"));
        } catch {
          // Windows allows links to some users only.
        }
        const { bomJson } = await createFirmwareBom(directory, options());
        const locations = bomJson.components.map((image) =>
          image.evidence.occurrences.map(({ location }) => location),
        );
        assert.deepStrictEqual(locations, [
          ["a/b.rom"],
          ["a/copy.rom", "z.rom"],
          ["update.zip!/inner.rom"],
        ]);
        assert.ok(bomJson.components.every(({ type }) => type === "firmware"));
        const subject = bomJson.metadata.component;
        assert.strictEqual(subject.name, "images");
        const diagnostics = subject.properties
          .filter(({ name }) => name === "cdx:firmware:diagnostic")
          .map((property) => property.value);
        assert.strictEqual(diagnostics.length, 2);
        assert.match(diagnostics[0], /^archive-unsupported: lvfs\.cab: /);
        assert.match(diagnostics[1], /^archive-unsupported: setup\.exe: /);
      },
    );
  });

  await it("names images above the size limit without opening them", async () => {
    await withImages({ "big.rom": optionRom(1) }, async (directory) => {
      const { bomJson } = await createFirmwareBom(
        directory,
        options({ firmwareMaxBytes: 100 }),
      );
      assert.deepStrictEqual(bomJson.components, []);
      assert.match(
        value(bomJson.metadata.component, "diagnostic"),
        /^input-budget: big\.rom: /,
      );
    });
  });

  await it("leaves firmware out of a scan that did not ask for it", async () => {
    await withImages({ "z.rom": optionRom(1) }, async (directory) => {
      const bomData = await createBom(directory, {
        specVersion: 1.7,
        installDeps: false,
      });
      assert.ok(
        !(bomData?.bomJson?.components || []).some(
          ({ type }) => type === "firmware",
        ),
      );
    });
  });
});

/** The report of the fixture with a second, different copy of the module. */
function reportWithTwin() {
  const report = JSON.parse(readFileSync(REPORT, "utf-8"));
  const from = "0.1.18.0.1.0.64";
  const to = "0.1.18.0.1.0.65";
  const moved = (id) => id.replace(from, to);
  const twins = report.nodes
    .filter(({ id }) => id === from || id.startsWith(`${from}.`))
    .map((node) => ({
      ...node,
      id: moved(node.id),
      parent: moved(node.parent),
      sha256: "c".repeat(64),
    }));
  report.nodes.push(...twins);
  report.identities.push(
    ...report.identities
      .filter(({ node }) => node === from)
      .map((identity) => ({ ...identity, node: to })),
  );
  return report;
}

await describe("createFirmwareBom with a report", async () => {
  if (isWindows) {
    // The stand-in for romi is a script that Windows cannot start.
    return;
  }

  await it("keeps two modules with one package URL to the end", async () => {
    await withImages(
      { "QEMU_EFI.fd": optionRom(1) },
      async (directory) => {
        for (const specVersion of [1.6, 1.7]) {
          const scan = options({ specVersion });
          const { bomJson } = await postProcess(
            await createBom(join(directory, "QEMU_EFI.fd"), scan),
            scan,
            directory,
          );
          const twins = flattenComponents(bomJson.components).filter(
            ({ name }) => name === "UefiPxeBcDxe",
          );
          assert.strictEqual(twins.length, 2);
          assert.strictEqual(twins[0].purl, twins[1].purl);
          assert.notStrictEqual(twins[0]["bom-ref"], twins[1]["bom-ref"]);
          assert.strictEqual(
            twins[0].evidence.identity[0].methods[0].value,
            "debug-path: .../NetworkPkg/UefiPxeBcDxe/UefiPxeBcDxe/DEBUG/UefiPxeBcDxe.dll",
          );
          const romi = bomJson.metadata.tools.components.find(
            ({ name }) => name === "romi",
          );
          assert.strictEqual(romi.version, "4.8.0");
          assert.match(value(romi, "database:edk2Guids"), /^edk2-stable201903/);
          assert.ok(validateBom(bomJson));
        }
      },
      { report: reportWithTwin() },
    );
  });

  await it("uses nothing of a report that is not valid", async () => {
    const report = reportWithTwin();
    delete report.stats;
    await withImages(
      { "a.rom": optionRom(1) },
      async (directory) => {
        const { bomJson } = await createFirmwareBom(
          join(directory, "a.rom"),
          options(),
        );
        assert.deepStrictEqual(bomJson.components, []);
        assert.strictEqual(
          value(bomJson.metadata.component, "complete"),
          "false",
        );
        assert.match(
          value(bomJson.metadata.component, "diagnostic"),
          /^report-invalid: /,
        );
      },
      { report },
    );
  });

  await it("nests an image in the package that installed it", async () => {
    await withImages(
      {
        "usr/share/OVMF/OVMF_CODE.fd": optionRom(1),
        "usr/share/OVMF/notes.txt": "text",
      },
      async (rootDir) => {
        const ref = "pkg:deb/ubuntu/ovmf@2024.02-2";
        const components = [{ name: "ovmf", purl: ref, "bom-ref": ref }];
        const found = await nestPackagedFirmware(
          components,
          {
            rootDir,
            ownerByPath: new Map([["usr/share/OVMF/OVMF_CODE.fd", ref]]),
          },
          options(),
        );
        assert.strictEqual(found.count, 1);
        assert.strictEqual(components.length, 1);
        const [image] = components[0].components;
        assert.strictEqual(image.name, "OVMF_CODE.fd");
        assert.strictEqual(value(image, "container"), ref);
        assert.deepStrictEqual(image.evidence.occurrences, [
          { location: "/usr/share/OVMF/OVMF_CODE.fd" },
        ]);
        assert.ok(
          flattenComponents([image]).some(
            ({ name }) => name === "UefiPxeBcDxe",
          ),
        );
      },
      { report: reportWithTwin() },
    );
  });
});

await describe("packages of a filesystem", async () => {
  const found = (directory) => ({
    components: [
      {
        name: "busybox",
        purl: "pkg:opkg/openwrt/busybox@1.36.1",
        "bom-ref": "pkg:opkg/openwrt/busybox@1.36.1",
        properties: [{ name: "SrcFile", value: `${directory}/usr/lib/x` }],
      },
      {
        name: "libc",
        purl: "pkg:opkg/openwrt/libc@1.2.5",
        "bom-ref": "pkg:opkg/openwrt/libc@1.2.5",
        cryptoProperties: { ref: "pkg:opkg/openwrt/busybox@1.36.1" },
      },
    ],
    dependencies: [
      {
        ref: "pkg:opkg/openwrt/busybox@1.36.1",
        dependsOn: ["pkg:opkg/openwrt/libc@1.2.5", "file:/etc/x"],
      },
      { ref: "file:/etc/x", dependsOn: [] },
    ],
  });

  await it("keeps the same package of two filesystems apart", () => {
    const filesystems = ["0.1", "0.2"].map((path) => ({
      name: "squashfs",
      "bom-ref": `firmware:abc#${path}`,
    }));
    const dependencies = filesystems.flatMap((filesystem) =>
      nestInFilesystem(filesystem, found("/tmp/tree"), ["/tmp/tree"]),
    );
    const refs = filesystems.flatMap(({ components }) =>
      components.map((component) => component["bom-ref"]),
    );
    assert.strictEqual(new Set(refs).size, 4);
    const [busybox, libc] = filesystems[0].components;
    assert.strictEqual(busybox.purl, "pkg:opkg/openwrt/busybox@1.36.1");
    assert.strictEqual(value(busybox, "container"), "firmware:abc#0.1");
    assert.strictEqual(busybox.properties[0].value, "/usr/lib/x");
    assert.strictEqual(libc.cryptoProperties.ref, busybox["bom-ref"]);
    assert.deepStrictEqual(dependencies[0], {
      ref: busybox["bom-ref"],
      dependsOn: [libc["bom-ref"]],
    });
    assert.strictEqual(dependencies.length, 2);
  });

  await it("reads packages from root filesystems inside the tree only", async () => {
    const extractedDir = mkdtempSync(join(tmpdir(), "firmware-tree-"));
    try {
      for (const id of ["0.1", "0.4"]) {
        mkdirSync(join(extractedDir, "filesystems", id), { recursive: true });
      }
      const ext4 = { "bom-ref": "firmware:abc#0.4", properties: [] };
      const filesystem = { "bom-ref": "firmware:abc#0.1", properties: [] };
      const node = (id, extractedTo, path = "/") => ({
        id,
        parent: id.slice(0, id.lastIndexOf(".")),
        extractedTo,
        attributes: { path },
      });
      const report = {
        nodes: [
          node("0.1.0", "filesystems/0.1"),
          node("0.2.0", "../.."),
          node("0.3.0", undefined),
          // The entries of an ext4 filesystem do not begin with its root.
          node("0.4.0", "filesystems/0.4/bin", "bin"),
          node("0.4.1", "filesystems/0.4/bin/sh", "bin/sh"),
        ],
      };
      const byPath = new Map([
        ["0", { properties: [] }],
        ["0.1.0", filesystem],
        ["0.2.0", filesystem],
        ["0.4.0", ext4],
      ]);
      const read = [];
      await addFilesystemPackages(
        report,
        { byPath, extractedDir, options: {} },
        {
          describe: () => ({
            isRootfs: true,
            properties: [{ name: "cdx:firmware:os:id", value: "openwrt" }],
          }),
          packages: async (directory) => {
            read.push(directory);
            const inventory = found(directory);
            return {
              osPackages: inventory.components,
              dependenciesList: inventory.dependencies,
            };
          },
        },
      );
      assert.strictEqual(read.length, 2);
      assert.strictEqual(filesystem.components.length, 2);
      assert.strictEqual(ext4.components.length, 2);
      assert.strictEqual(value(filesystem, "os:id"), "openwrt");
      assert.ok(!JSON.stringify(filesystem).includes("firmware-tree-"));
    } finally {
      rmSync(extractedDir, { recursive: true, force: true });
    }
  });
});

await describe("firmware project type", async () => {
  await it("asks no registry about the parts of an image", () => {
    assert.strictEqual(
      shouldRunPredictiveBomAudit({ projectType: ["bios"] }, "cdxgen"),
      false,
    );
    assert.strictEqual(
      shouldRunPredictiveBomAudit({ projectType: ["fw", "js"] }, "cdxgen"),
      true,
    );
  });
});
