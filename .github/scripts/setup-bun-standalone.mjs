#!/usr/bin/env node
// Downloads the Bun release that .bun-version names, checks it against the
// SHA-256 pinned in bun-standalone.json and prints the path of the executable.
// A new version in .bun-version needs new checksums, from the SHASUMS256.txt of
// that release.
//
// Usage: node .github/scripts/setup-bun-standalone.mjs <directory>

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";

const version = readFileSync(
  new URL("../../.bun-version", import.meta.url),
  "utf8",
).trim();
const checksums = JSON.parse(
  readFileSync(new URL("./bun-standalone.json", import.meta.url), "utf8"),
);

const directory = process.argv[2];
if (!directory) {
  console.error("Usage: setup-bun-standalone.mjs <directory>");
  process.exit(2);
}

const os = { darwin: "darwin", linux: "linux", win32: "windows" }[
  process.platform
];
const arch = { arm64: "aarch64", x64: "x64" }[process.arch];
const isMusl =
  process.platform === "linux" &&
  !process.report.getReport().header.glibcVersionRuntime;
const asset = `bun-${os}-${arch}${isMusl ? "-musl" : ""}`;
const expected = checksums[asset];
if (!expected) {
  console.error(`No pinned Bun checksum for ${asset}.`);
  process.exit(1);
}

const url = `https://github.com/oven-sh/bun/releases/download/bun-v${version}/${asset}.zip`;
const response = await fetch(url);
if (!response.ok) {
  console.error(`Download of ${url} failed with status ${response.status}.`);
  process.exit(1);
}
const archive = Buffer.from(await response.arrayBuffer());
const actual = createHash("sha256").update(archive).digest("hex");
if (actual !== expected) {
  console.error(
    `Checksum mismatch for ${asset}.zip: expected ${expected}, got ${actual}.`,
  );
  process.exit(1);
}

mkdirSync(directory, { recursive: true });
const zip = path.resolve(directory, `${asset}.zip`);
writeFileSync(zip, archive);
// Windows has bsdtar, which reads zip files; the Linux images have unzip.
const [command, args] =
  process.platform === "win32"
    ? [
        path.join(process.env.SystemRoot, "System32", "tar.exe"),
        ["-xf", zip, "-C", path.resolve(directory)],
      ]
    : ["unzip", ["-q", "-o", zip, "-d", path.resolve(directory)]];
const extracted = spawnSync(command, args, { stdio: "inherit" });
if (extracted.status !== 0) {
  console.error(`Could not extract ${zip}.`);
  process.exit(1);
}

console.log(
  path.resolve(
    directory,
    asset,
    process.platform === "win32" ? "bun.exe" : "bun",
  ),
);
