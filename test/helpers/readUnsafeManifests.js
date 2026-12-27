// Reads the manifests of a project that may hold a FIFO or a link to a device.
// The containment tests run this in a child process, so that a read that never
// ends fails the test instead of stalling it. It is a file in the repository
// because Deno neither evaluates -e as a module nor finds the dependencies of
// a script outside the project.
//
// Usage: readUnsafeManifests.js cargo <manifest> [scanRoot]
//        readUnsafeManifests.js js <root>
import process from "node:process";

import { findDenoJson } from "../../lib/ecosystems/denoutils.js";
import { loadNpmrcConfig } from "../../lib/ecosystems/npmutils.js";
import {
  parsePkgLock,
  parsePnpmWorkspace,
} from "../../lib/ecosystems/parsers-js.js";
import {
  parseCargoManifestDependencyData,
  parseCargoTomlData,
} from "../../lib/ecosystems/parsers-rust.js";

const [kind, target, scanRoot] = process.argv.slice(2);
if (kind === "cargo") {
  await parseCargoTomlData(target, true, {}, { scanRoot });
  parseCargoManifestDependencyData(target, { scanRoot });
} else if (kind === "js") {
  parsePnpmWorkspace(`${target}/pnpm-workspace.yaml`, target);
  findDenoJson(target, target);
  loadNpmrcConfig(target);
  for (const deep of [false, true]) {
    const { pkgList } = await parsePkgLock(`${target}/package-lock.json`, {
      deep,
      scanRoot: target,
    });
    console.log(`FOUND ${pkgList.map((c) => c.purl).join(" ")}`);
  }
} else {
  throw new Error(`Unknown kind of project: ${kind}`);
}
