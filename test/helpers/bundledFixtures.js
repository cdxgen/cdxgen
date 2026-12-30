// Builders of the files that npm packages ship: zip archives, and stand-ins for
// programs. A stand-in starts like a program and goes on with the BOM that blint
// is to write for it, so that no test needs blint or a real program.

import { readFileSync } from "node:fs";
import { crc32 } from "node:zlib";

const PROGRAM_HEADERS = {
  ELF: Buffer.from("\x7fELF\x02\x01\x01\x00", "latin1"),
  MachO: Buffer.from("cffaedfe0c000001", "hex"),
  PE: Buffer.from("MZ\x90\x00\x03\x00\x00\x00", "latin1"),
};

const property = (name, value) => ({ name: `internal:${name}`, value });

/**
 * Component as blint writes it for something a program is built from.
 *
 * @param {string} purl Purl with a version
 * @param {Object} [extra] More fields
 * @returns {Object}
 */
export function blintComponent(purl, extra = {}) {
  const [name, version] = purl.replace(/^pkg:[^/]+\//, "").split(/[@?]/);
  return {
    type: "library",
    "bom-ref": purl,
    name,
    version,
    purl,
    scope: "required",
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [{ technique: "binary-analysis", confidence: 1, value: name }],
      },
    },
    ...extra,
  };
}

/**
 * Build a stand-in for a program.
 *
 * @param {Object[]} components Components that blint lists for it
 * @param {Object<string, string>} [facts] What blint notes about the program
 *   itself, such as `go_version`
 * @returns {Buffer}
 */
export function buildProgram(components, { binary_type = "ELF", ...facts } = {}) {
  return Buffer.concat([
    PROGRAM_HEADERS[binary_type],
    Buffer.from(
      JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        metadata: {
          component: {
            type: "application",
            name: "program",
            "bom-ref": "pkg:generic/program",
            purl: "pkg:generic/program",
            properties: Object.entries({ binary_type, ...facts }).map(
              ([name, value]) => property(name, value),
            ),
          },
        },
        components,
        dependencies: [],
      }),
    ),
  ]);
}

/**
 * Build a stand-in for a Go program.
 *
 * @param {string} goVersion Version of the toolchain, such as `go1.25.11`
 * @param {...string} modules Modules as `path@version`
 * @returns {Buffer}
 */
export function buildGoProgram(goVersion, ...modules) {
  return buildProgram(
    modules.map((module) => blintComponent(`pkg:golang/${module}`)),
    { go_version: goVersion, module: "x.org/main" },
  );
}

/**
 * Read the BOM out of a stand-in, as blint would write it for the program.
 *
 * @param {string} file Path of the stand-in
 * @returns {Object|undefined} undefined for a file that holds no BOM
 */
export function readStandInProgram(file) {
  try {
    return JSON.parse(readFileSync(file).subarray(8).toString("utf8"));
  } catch {
    return undefined;
  }
}

/**
 * Build a zip archive of stored entries.
 *
 * @param {Object<string, string|Buffer>} files Content of each entry by name
 * @returns {Buffer}
 */
export function buildZip(files) {
  const locals = [];
  const directory = [];
  let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const data = Buffer.from(content);
    const fields = Buffer.alloc(26);
    fields.writeUInt16LE(20, 0);
    fields.writeUInt32LE(crc32(data), 10);
    fields.writeUInt32LE(data.length, 14);
    fields.writeUInt32LE(data.length, 18);
    fields.writeUInt16LE(Buffer.byteLength(name), 22);
    const local = Buffer.concat([
      Buffer.from("PK\x03\x04", "latin1"),
      fields,
      Buffer.from(name),
      data,
    ]);
    const tail = Buffer.alloc(14);
    tail.writeUInt32LE(offset, 10);
    directory.push(
      Buffer.from("PK\x01\x02\x14\x00", "latin1"),
      fields,
      tail,
      Buffer.from(name),
    );
    locals.push(local);
    offset += local.length;
  }
  const index = Buffer.concat(directory);
  const end = Buffer.alloc(22);
  end.write("PK\x05\x06", 0, "latin1");
  end.writeUInt16LE(locals.length, 8);
  end.writeUInt16LE(locals.length, 10);
  end.writeUInt32LE(index.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, index, end]);
}
