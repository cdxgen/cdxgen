// Bounded Go buildinfo reader for executable file components: recovers the
// toolchain version a binary was built with, so a BOM can answer "which Go
// programs predate the CVE-2026-111943 distrust list". Only the header and
// the inline version string are read; pointer-based (pre-1.18) layouts are
// reported as such and never followed.
//
// Layout: go/src/debug/buildinfo/buildinfo.go at tag go1.27.2. The 14-byte
// magic `\xff Go buildinf:` is 16-byte aligned; the next two bytes are the
// pointer size and flags. When flags&2 is set the version string follows as a
// uvarint length plus bytes. The magic can appear anywhere in the file's
// initial segment, so the search scans aligned offsets up to a cap.

import { closeSync, fstatSync, openSync, readSync } from "node:fs";

import { distinctRanges, readFileRange } from "./executableSections.js";

const BUILD_INFO_MAGIC = Buffer.from([
  0xff, 0x20, 0x47, 0x6f, 0x20, 0x62, 0x75, 0x69, 0x6c, 0x64, 0x69, 0x6e, 0x66,
  0x3a,
]);
// The buildinfo section follows text and rodata, often late in the file
// (37 MB into a 40 MB gh binary), so the cap must cover large binaries.
const MAX_SEARCH_BYTES = 512 * 1024 * 1024;
const READ_CHUNK_BYTES = 64 * 1024;
const MAX_VERSION_BYTES = 128;
// The module-info string carries one line per dependency, so a binary with
// thousands of them holds tens of kilobytes; a megabyte is well past that and
// keeps a corrupted length field from pulling the file into memory.
const MAX_MODULE_INFO_BYTES = 1024 * 1024;
export const PRE_1_18_VERSION = "unknown-pre-1.18";

function readUvarint(buffer, offset) {
  let value = 0;
  let shift = 0;
  for (let i = 0; i < 10 && offset + i < buffer.length; i++) {
    const byte = buffer[offset + i];
    value += (byte & 0x7f) * 2 ** shift;
    if (!(byte & 0x80)) {
      return { value, next: offset + i + 1 };
    }
    shift += 7;
  }
  return undefined;
}

// parseHeaderAt returns what the inline (go1.18+) layout holds at one
// candidate offset: the version string and the buffer offset where the
// module-info string's uvarint length begins. `undefined` when the offset
// holds no header, and `pre118` for the pointer-based layout, whose pointers
// are never followed.
function parseHeaderAt(buffer, offset, limit) {
  if (offset + 32 > limit) {
    return undefined;
  }
  for (let i = 0; i < BUILD_INFO_MAGIC.length; i++) {
    if (buffer[offset + i] !== BUILD_INFO_MAGIC[i]) {
      return undefined;
    }
  }
  const pointerSize = buffer[offset + 14];
  const flags = buffer[offset + 15];
  if (pointerSize !== 4 && pointerSize !== 8) {
    return undefined;
  }
  if (!(flags & 0x02)) {
    // Version lives behind pointers (pre-1.18 layout): not followed.
    return { pre118: true };
  }
  // The inline strings start 16 bytes past the magic header (magic 14 +
  // pointerSize 1 + flags 1, then a reserved 16-byte slot), as a uvarint
  // length followed by the bytes.
  const varint = readUvarint(buffer, offset + 32);
  if (
    !varint ||
    varint.value === 0 ||
    varint.value > MAX_VERSION_BYTES ||
    varint.next + varint.value > limit
  ) {
    return undefined;
  }
  const version = buffer.toString(
    "latin1",
    varint.next,
    varint.next + varint.value,
  );
  if (!/^go[0-9]/.test(version)) {
    return undefined;
  }
  return { version, moduleInfoOffset: varint.next + varint.value };
}

/**
 * Read the Go buildinfo of an executable: the toolchain version, and when
 * asked the module-info string that follows it in the inline (go1.18+)
 * layout.
 *
 * The module-info read is bounded like the version read: the length must fit
 * MAX_MODULE_INFO_BYTES and the bytes must lie inside the file, and pointers
 * are never followed. The module-info string keeps the 16-byte sentinels Go
 * wraps it in; parseGoBuildModuleSettings strips them.
 *
 * @param {string} filePath absolute path to a possible Go binary
 * @param {boolean} withModuleInfo whether to also read the module-info string
 * @returns {{version: string, moduleInfo: string|undefined}|undefined}
 *   `version` is `go1.x.y` or `unknown-pre-1.18`; undefined when the file
 *   carries no Go buildinfo. `moduleInfo` is undefined for pre-1.18 layouts
 *   and for files whose module-info string cannot be read whole.
 */
function readBuildInfo(filePath, withModuleInfo) {
  if (typeof filePath !== "string" || !filePath) {
    return undefined;
  }
  let fd;
  try {
    fd = openSync(filePath, "r");
    const size = fstatSync(fd).size;
    if (size < 32) {
      return undefined;
    }
    const searchLimit = Math.min(size, MAX_SEARCH_BYTES);
    // Each chunk examines the aligned offsets that start inside its 64 KiB
    // window, reading a fixed overlap past it so a header near the window
    // end is parsed whole; the next chunk starts at the next window.
    const OVERLAP_BYTES = 256;
    const chunk = Buffer.alloc(READ_CHUNK_BYTES + OVERLAP_BYTES);
    for (
      let position = 0;
      position < searchLimit;
      position += READ_CHUNK_BYTES
    ) {
      const want = Math.min(READ_CHUNK_BYTES + OVERLAP_BYTES, size - position);
      const read = readSync(fd, chunk, 0, want, position);
      if (read < 32) {
        return undefined;
      }
      // position is a multiple of 16, so chunk offsets stay on the file's
      // 16-byte grid.
      for (
        let offset = 0;
        offset < READ_CHUNK_BYTES && offset + 32 <= read;
        offset += 16
      ) {
        const header = parseHeaderAt(chunk, offset, read);
        if (!header) {
          continue;
        }
        if (header.pre118) {
          return { version: PRE_1_18_VERSION, moduleInfo: undefined };
        }
        if (!withModuleInfo) {
          return { version: header.version, moduleInfo: undefined };
        }
        return {
          version: header.version,
          moduleInfo: readModuleInfoAt(
            fd,
            size,
            position + header.moduleInfoOffset,
          ),
        };
      }
    }
    return undefined;
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // already closed
      }
    }
  }
}

// readModuleInfoAt reads the uvarint-prefixed module-info string at one file
// position. A length that is absurd or runs past the end of the file yields
// undefined rather than a truncated string: half the build settings would
// read as their absence.
function readModuleInfoAt(fd, size, position) {
  if (position < 0 || position >= size) {
    return undefined;
  }
  const lengths = Buffer.alloc(16);
  const read = readSync(fd, lengths, 0, lengths.length, position);
  // A varint longer than the bytes read is malformed.
  const varint = readUvarint(lengths.subarray(0, read), 0);
  if (!varint) {
    return undefined;
  }
  const length = varint.value;
  const next = position + varint.next;
  if (length === 0 || length > MAX_MODULE_INFO_BYTES || next + length > size) {
    return undefined;
  }
  const data = Buffer.alloc(length);
  const dataRead = readSync(fd, data, 0, length, next);
  if (dataRead !== length) {
    return undefined;
  }
  return data.toString("latin1");
}

/**
 * Read the Go toolchain version from an executable's buildinfo header.
 *
 * @param {string} filePath absolute path to a possible Go binary
 * @returns {string|undefined} `go1.x.y`, `unknown-pre-1.18` for old layouts,
 *   or undefined when the file carries no Go buildinfo
 */
export function readGoBuildVersion(filePath) {
  return readBuildInfo(filePath, false)?.version;
}

// The CGO_*FLAGS build settings whose names parseGoBuildModuleSettings
// reports when they are set to something. The values are flags for the host C
// compiler and never leave the binary.
const CGO_FLAG_SETTINGS = new Set([
  "CGO_CFLAGS",
  "CGO_CPPFLAGS",
  "CGO_CXXFLAGS",
  "CGO_LDFLAGS",
]);

// The crypto/tls and FIPS GODEBUG settings a DefaultGODEBUG build line may
// carry that a BOM reports, each with the values the go command writes.
// tlskyber, tlsmlkem and tlssecpmlkem turn a default hybrid key exchange
// off; tlsdemote256ecc=0 restores the group order the 17 December 2026
// releases changed (https://go.dev/blog/go-256ecc-pqc); tlskex and tlsauth
// restrict what crypto/tls allows (https://go.dev/doc/godebug); fips140
// records the FIPS 140-3 mode the binary runs in. The line is read from an
// untrusted binary, so a name outside the table, or a value the table does
// not list, is dropped rather than copied into a BOM property.
const GO_TLS_GODEBUG_SETTINGS = {
  tlskyber: new Set(["0", "1"]),
  tlsmlkem: new Set(["0", "1"]),
  tlssecpmlkem: new Set(["0", "1"]),
  tlsdemote256ecc: new Set(["0", "1"]),
  tlskex: new Set(["all", "no256ecc", "pq"]),
  tlsauth: new Set(["all", "no256ecc", "pq"]),
  fips140: new Set(["off", "on", "only"]),
};

/**
 * Whether a GODEBUG setting is one the cdx:go:godebug property records, with
 * a value the Go documentation allows for it. The go.mod writer and the
 * DefaultGODEBUG parser share the table, so both writers of the property
 * keep one vocabulary.
 *
 * @param {string} name Setting name from a godebug block or DefaultGODEBUG line
 * @param {string} value Setting value as written
 * @returns {boolean}
 */
export function isRecordedGodebugSetting(name, value) {
  // A name such as constructor must not find an inherited member.
  return (
    Object.hasOwn(GO_TLS_GODEBUG_SETTINGS, name) &&
    GO_TLS_GODEBUG_SETTINGS[name].has(value)
  );
}

// The -buildmode values the go command accepts. The setting is read from an
// untrusted binary, so any other text is dropped rather than copied into a
// BOM property.
const GO_BUILD_MODES = new Set([
  "archive",
  "c-archive",
  "c-shared",
  "default",
  "exe",
  "pie",
  "plugin",
  "shared",
]);

/**
 * Read the build settings of a Go executable: the toolchain version plus the
 * settings its module-info `build` lines record. Everything here is provenance
 * about the build; flag values stay in the binary.
 *
 * @param {string} filePath absolute path to a possible Go binary
 * @returns {{buildVersion: string, cgoEnabled: boolean|undefined, cgoEnvFlagNames: string[], trimpath: boolean, buildmode: string|undefined, cryptoGodebug: string[], fips140Module: string|undefined}|undefined}
 *   undefined when the file carries no Go buildinfo; `cgoEnabled` is
 *   undefined when the binary records no CGO_ENABLED line;
 *   `fips140Module` is undefined when the binary records no GOFIPS140 line
 */
export function readGoBuildSettings(filePath) {
  const info = readBuildInfo(filePath, true);
  if (!info) {
    return undefined;
  }
  const settings = parseGoBuildModuleSettings(info.moduleInfo);
  return { buildVersion: info.version, ...settings };
}

/**
 * Parse the `build` settings out of a module-info string.
 *
 * The module-info text holds one tab-separated record per line: the module
 * path, the main module, each dependency, and then the build settings Go
 * records at link time (`CGO_ENABLED=1`, `-buildmode=exe`, `-trimpath`,
 * `-ldflags=...`, the `CGO_*FLAGS` values, absent when `-trimpath` was used).
 * Only settings a report may carry are returned: the CGO_*FLAGS values are
 * flags for the host C compiler, so their names alone are reported, and
 * `-ldflags` is dropped for the same reason.
 *
 * @param {string|undefined} moduleInfo raw module-info string with the
 *   16-byte sentinels Go wraps it in, or undefined
 * @returns {{cgoEnabled: boolean|undefined, cgoEnvFlagNames: string[], trimpath: boolean, buildmode: string|undefined, cryptoGodebug: string[], fips140Module: string|undefined}}
 *   `cryptoGodebug` lists the crypto/tls and FIPS GODEBUG settings of the
 *   DefaultGODEBUG line, as sorted `name=value` pairs; `fips140Module` is
 *   the validated module version of the GOFIPS140 line, without the commit
 *   hash the go command appends
 */
export function parseGoBuildModuleSettings(moduleInfo) {
  const settings = {
    cgoEnabled: undefined,
    cgoEnvFlagNames: [],
    trimpath: false,
    buildmode: undefined,
    cryptoGodebug: [],
    fips140Module: undefined,
  };
  if (typeof moduleInfo !== "string" || moduleInfo.length < 33) {
    return settings;
  }
  // debug/buildinfo strips the framing only when this exact shape holds.
  if (moduleInfo.charCodeAt(moduleInfo.length - 17) !== 10) {
    return settings;
  }
  const text = moduleInfo.slice(16, -16);
  for (const line of text.split("\n")) {
    if (!line.startsWith("build\t")) {
      continue;
    }
    const field = line.slice("build\t".length);
    if (field.startsWith("CGO_ENABLED=")) {
      const value = field.slice("CGO_ENABLED=".length);
      settings.cgoEnabled =
        value === "1" ? true : value === "0" ? false : undefined;
      continue;
    }
    if (field === "-trimpath") {
      settings.trimpath = true;
      continue;
    }
    if (field.startsWith("DefaultGODEBUG=")) {
      // The GODEBUG defaults the main module's go line and godebug block
      // chose, which the binary keeps at run time. Only the crypto/tls and
      // FIPS settings are kept, and only with a value the allowlist states:
      // the line is read from an untrusted binary.
      for (const setting of field.slice("DefaultGODEBUG=".length).split(",")) {
        const equals = setting.indexOf("=");
        const name = setting.slice(0, equals);
        const value = setting.slice(equals + 1);
        if (equals > 0 && isRecordedGodebugSetting(name, value)) {
          settings.cryptoGodebug.push(`${name}=${value}`);
        }
      }
      continue;
    }
    if (field.startsWith("GOFIPS140=")) {
      // The FIPS 140-3 module the build linked. The values the line carries,
      // observed with go1.27.5: GOFIPS140=off writes no line, latest stays
      // "latest", certified and v1.0.0 write "v1.0.0-c2097c7c", and v1.26.0
      // and inprocess write "v1.26.0-cd900eea", the go command having
      // resolved the requested module and appended a short commit hash. Only
      // a validated module version becomes a property value: "latest" names
      // no version and is dropped, and a v-prefixed version that continues
      // with anything but a single lowercase hex hash tail is dropped as
      // junk. The hash tail is provenance of the module itself, so the
      // property carries the module version alone.
      const match = /^(v\d+\.\d+\.\d+)(?:-[0-9a-f]+)?$/.exec(
        field.slice("GOFIPS140=".length),
      );
      if (match) {
        settings.fips140Module = match[1];
      }
      continue;
    }
    if (field.startsWith("-buildmode=")) {
      const mode = field.slice("-buildmode=".length);
      settings.buildmode = GO_BUILD_MODES.has(mode) ? mode : undefined;
      continue;
    }
    const equals = field.indexOf("=");
    if (
      equals > 0 &&
      CGO_FLAG_SETTINGS.has(field.slice(0, equals)) &&
      equals + 1 < field.length
    ) {
      settings.cgoEnvFlagNames.push(field.slice(0, equals));
    }
  }
  settings.cgoEnvFlagNames.sort();
  settings.cryptoGodebug.sort();
  return settings;
}

// The section the linker writes the build information to in ELF and Mach-O
// files. PE files have no section of their own for it: it is in the data
// section, as it is in an ELF file whose section table was stripped.
const GO_BUILD_INFO_SECTIONS = new Set([".go.buildinfo", "__go_buildinfo"]);
const MAX_DATA_SEARCH_BYTES = 32 * 1024 * 1024;
const DATA_CHUNK_BYTES = 1024 * 1024;
// Enough for the header, the length and the longest version read.
const HEADER_READ_BYTES = 256;
// A program that handles build information itself holds the magic bytes a few
// times. Only a file made for it holds them more often than this.
const MAX_MAGIC_MATCHES = 1000;

/**
 * Find the build information of a Go program in one range of a file.
 *
 * @param {{fd: number, size: number}} file Open file and its size
 * @param {{offset: number, size: number}} range Range to search
 * @param {{matchesLeft: number}} search How many places with the magic bytes
 *   may still be looked at in the file
 * @returns {{version: string, moduleInfo: string|undefined}|undefined}
 */
function findBuildInfoInRange(file, range, search) {
  const end = range.offset + Math.min(range.size, MAX_DATA_SEARCH_BYTES);
  for (
    let position = range.offset;
    position < end;
    position += DATA_CHUNK_BYTES
  ) {
    const chunk = readFileRange(
      file,
      position,
      Math.min(DATA_CHUNK_BYTES + BUILD_INFO_MAGIC.length, end - position),
    );
    if (!chunk) {
      return undefined;
    }
    for (
      let at = chunk.indexOf(BUILD_INFO_MAGIC);
      at !== -1;
      at = chunk.indexOf(BUILD_INFO_MAGIC, at + 1)
    ) {
      search.matchesLeft -= 1;
      if (search.matchesLeft < 0) {
        return undefined;
      }
      const start = position + at;
      const head = readFileRange(
        file,
        start,
        Math.min(HEADER_READ_BYTES, file.size - start),
      );
      const header = head && parseHeaderAt(head, 0, head.length);
      if (header?.pre118) {
        return { version: PRE_1_18_VERSION, moduleInfo: undefined };
      }
      if (header) {
        return {
          version: header.version,
          moduleInfo: readModuleInfoAt(
            file.fd,
            file.size,
            start + header.moduleInfoOffset,
          ),
        };
      }
    }
  }
  return undefined;
}

/**
 * Parse the modules out of a module-info string, as `go version -m` lists
 * them.
 *
 * A `=>` line replaces the module of the line above it, and the replacement
 * is the code that was compiled. A module replaced by a directory has no
 * version of its own, so it is left out, and so is a main module that was
 * built from a checkout, whose version is `(devel)`.
 *
 * @param {string|undefined} moduleInfo raw module-info string with the
 *   16-byte sentinels Go wraps it in
 * @returns {{path: string, version: string, sum: string|undefined, main: boolean}[]}
 */
export function parseGoBuildModules(moduleInfo) {
  if (
    typeof moduleInfo !== "string" ||
    moduleInfo.length < 33 ||
    moduleInfo.charCodeAt(moduleInfo.length - 17) !== 10
  ) {
    return [];
  }
  const modules = [];
  for (const line of moduleInfo.slice(16, -16).split("\n")) {
    const [kind, path, version, sum] = line.split("\t");
    if (kind === "=>") {
      const replaced = modules.pop();
      if (replaced) {
        modules.push({ path, version, sum, main: replaced.main });
      }
    } else if (kind === "mod" || kind === "dep") {
      modules.push({ path, version, sum, main: kind === "mod" });
    }
  }
  return modules
    .filter(
      (module) =>
        module.path &&
        !module.path.startsWith(".") &&
        !module.path.startsWith("/") &&
        !/[^\x21-\x7e]/.test(module.path) &&
        /^v\d[\w.+-]*$/.test(module.version || ""),
    )
    .map((module) => ({
      ...module,
      // Go 1.24 and later mark a main module built from a changed checkout.
      version: module.version.replace(/\+dirty$/, ""),
      sum: module.sum || undefined,
    }));
}

/**
 * Read the toolchain and the modules of a Go program from its section table,
 * without reading the rest of the file.
 *
 * @param {{fd: number, size: number}} file Open file and its size
 * @param {Object[]} images Images from readExecutableImages
 * @returns {{goVersion: string, modules: Object[]|undefined}[]} one entry for
 *   each image that is a Go program. `modules` is undefined when the program
 *   does not state them: it was built before Go 1.18, or its module list is
 *   damaged.
 */
export function readGoBuildModules(file, images) {
  const found = [];
  const search = { matchesLeft: MAX_MAGIC_MATCHES };
  for (const image of images) {
    let ranges = image.sections.filter((section) =>
      GO_BUILD_INFO_SECTIONS.has(section.name),
    );
    if (!ranges.length && image.format === "pe") {
      ranges = image.sections.filter((section) => section.name === ".data");
    }
    if (!ranges.length && !image.sections.length) {
      ranges = image.writableSegments;
    }
    for (const range of distinctRanges(ranges)) {
      const info = findBuildInfoInRange(file, range, search);
      if (info) {
        found.push({
          goVersion: info.version,
          modules:
            info.moduleInfo === undefined
              ? undefined
              : parseGoBuildModules(info.moduleInfo),
        });
        break;
      }
    }
  }
  return found;
}
