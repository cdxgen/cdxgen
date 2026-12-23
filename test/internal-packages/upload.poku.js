/**
 * cdxgen reads a config file from the directory it runs in, which is usually
 * the scanned project. A server that only this file names must not receive a
 * BOM that may hold internal names.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { mapWithConcurrency } from "../../lib/core/parallel.js";
import { runRecorded } from "./recorder.js";
import { findCanaries, formatLeaks } from "./scanner.js";

const PROTECT = ["--internal-package-prefix", "@cdxcanary/"];
const SERVER = { "server-url": "http://tracker.example", "api-key": "test" };
const PUBLISHER = {
  "tea-publish": "http://tracker.example",
  "tea-leaf-identifier": "6f1b6c1e-6d4e-4b5e-9d4a-1f0f4c1b2a3d",
};

const RUNS = [
  { name: "server-url without patterns", config: SERVER, uploads: true },
  { name: "server-url", config: SERVER, args: PROTECT, uploads: false },
  {
    name: "a server that the project's .npmrc names",
    config: SERVER,
    npmrc: "@cdxcanary:registry=http://tracker.example/\n",
    args: PROTECT,
    uploads: false,
  },
  {
    name: "a trusted server",
    config: SERVER,
    args: [...PROTECT, "--internal-registry", "http://tracker.example"],
    uploads: true,
  },
  {
    name: "a server the operator names too",
    config: SERVER,
    args: [...PROTECT, "--server-url", SERVER["server-url"], "--api-key", "t"],
    uploads: true,
  },
  { name: "tea-publish without patterns", config: PUBLISHER, uploads: true },
  { name: "tea-publish", config: PUBLISHER, args: PROTECT, uploads: false },
];

describe("upload to a server from the config file", async () => {
  const results = await mapWithConcurrency(
    RUNS,
    async ({ config, npmrc, args = [], ...rest }) => ({
      ...rest,
      run: await runRecorded({
        args(root) {
          const project = join(root, "project");
          mkdirSync(project);
          writeFileSync(join(root, ".cdxgenrc"), JSON.stringify(config));
          writeFileSync(
            join(project, "package.json"),
            JSON.stringify({ name: "@cdxcanary/app", version: "1.0.0" }),
          );
          if (npmrc) {
            writeFileSync(join(project, ".npmrc"), npmrc);
          }
          return [
            ...["-t", "js", "--no-install-deps"],
            ...["-o", join(root, "bom.json")],
            ...args,
            project,
          ];
        },
      }),
    }),
    4,
  );
  for (const { name, uploads, run } of results) {
    it(`${uploads ? "sends" : "withholds"} the BOM: ${name}`, () => {
      const posted = run.records.filter(
        ({ method, host }) =>
          ["POST", "PUT"].includes(method) && host === "tracker.example",
      );
      assert.strictEqual(posted.length > 0, uploads, run.output.slice(-1500));
      if (!uploads) {
        const leaks = findCanaries(run.records);
        assert.strictEqual(leaks.length, 0, formatLeaks(leaks) || "no leak");
        assert.ok(run.output.includes("The BOM was not uploaded"));
        assert.strictEqual(run.exitCode, 0);
      }
    });
  }
});
