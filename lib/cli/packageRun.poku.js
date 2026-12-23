import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, it } from "poku";

import {
  createPackagePolicy,
  withPackagePolicy,
} from "../core/packagePolicy.js";
import { findInternalRequest } from "../core/registryUrlDecoders.js";
import { createBom } from "./index.js";
import { detectRoutesForRun, registerScanTargets } from "./packageRun.js";

const PATTERNS = [
  "pkg:docker/cdxcanary/",
  "pkg:oci/cdxcanary/",
  "pkg:huggingface/cdxcanary/",
  "pkg:github/cdxcanary/",
];

const policyWith = (internalPackagePrefix = PATTERNS) =>
  createPackagePolicy({ options: { internalPackagePrefix }, env: {} });

const tokenUrl = (name) =>
  `https://auth.docker.io/token?service=registry.docker.io&scope=repository:${name}:pull`;

it("lets the hosts of a typed image be asked about that image only", () => {
  const before = policyWith();
  assert.ok(findInternalRequest(before, tokenUrl("cdxcanary/app")));
  const policy = policyWith();
  registerScanTargets("cdxcanary/app:latest", {}, policy);
  assert.strictEqual(
    findInternalRequest(policy, tokenUrl("cdxcanary/app")),
    undefined,
  );
  assert.strictEqual(
    findInternalRequest(
      policy,
      "https://registry-1.docker.io/v2/cdxcanary/app/manifests/latest",
    ),
    undefined,
  );
  assert.ok(findInternalRequest(policy, tokenUrl("cdxcanary/other")));
  assert.ok(
    findInternalRequest(
      policy,
      "https://ghcr.io/v2/cdxcanary/app/manifests/latest",
    ),
  );
});

it("registers typed git URLs, forge purls and Hugging Face assets", () => {
  const api = "https://api.github.com/repos/cdxcanary/billing";
  const hub = "https://huggingface.co/api/models/cdxcanary/model/revision/main";
  for (const source of [
    "https://github.com/cdxcanary/billing.git",
    "git@github.com:cdxcanary/billing.git",
    "https://github.com//cdxcanary/billing.git//",
    "pkg:github/cdxcanary/billing@1.0.0",
    "pkg:generic/x@1?vcs_url=git%2Bhttps://github.com/cdxcanary/billing.git",
  ]) {
    const policy = policyWith();
    assert.ok(findInternalRequest(policy, api), source);
    registerScanTargets(source, {}, policy);
    assert.strictEqual(findInternalRequest(policy, api), undefined, source);
  }
  const policy = policyWith();
  assert.ok(findInternalRequest(policy, hub));
  registerScanTargets("pkg:huggingface/cdxcanary/model", {}, policy);
  assert.strictEqual(findInternalRequest(policy, hub), undefined);
});

it("does not make a registry purl or a local path a scan target", () => {
  const policy = policyWith(["pkg:npm/@cdxcanary/", ...PATTERNS]);
  registerScanTargets("pkg:npm/%40cdxcanary/billing@1.0.0", {}, policy);
  assert.ok(
    findInternalRequest(
      policy,
      "https://registry.npmjs.org/@cdxcanary%2fbilling",
    ),
  );
  registerScanTargets("./cdxcanary/app", {}, policy);
  assert.ok(findInternalRequest(policy, tokenUrl("cdxcanary/app")));
});

function fixture(files) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-routes-"));
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(join(root, name, ".."), { recursive: true });
    writeFileSync(join(root, name), content);
  }
  return root;
}

const NPMRC = "@cdxcanary:registry=https://npm.corp.invalid/\n";

it("reads each path once, survives a failure and drops untrusted hosts", () => {
  const root = fixture({ ".npmrc": NPMRC });
  const calls = [];
  const fake = {
    detect: true,
    addDetected: (_patterns, kind, details) =>
      calls.push([kind, details.trustedHosts.length]),
  };
  detectRoutesForRun(root, { policy: fake });
  const first = calls.length;
  assert.ok(first > 0);
  detectRoutesForRun([root, root], { policy: fake });
  assert.strictEqual(calls.length, first);
  const untrusting = { ...fake };
  calls.length = 0;
  detectRoutesForRun(root, { policy: untrusting, untrustedProject: true });
  assert.deepStrictEqual(
    calls.filter(([kind]) => kind === "npmrc-scope"),
    [["npmrc-scope", 0]],
  );
  detectRoutesForRun(root, {
    policy: {
      detect: true,
      addDetected() {
        throw new Error("broken");
      },
    },
  });
  rmSync(root, { recursive: true, force: true });
});

it("createBom reads the routes of each root and of an image root", async () => {
  const home = fixture({});
  const saved = process.env.HOME;
  process.env.HOME = home;
  const project = fixture({
    "package.json": '{"name":"a","version":"1.0.0"}',
    ".npmrc": NPMRC,
  });
  const second = fixture({
    "package.json": '{"name":"b","version":"1.0.0"}',
    ".npmrc": "@cdxcanaryb:registry=https://npm.corp.invalid/\n",
  });
  const image = fixture({ "app/.npmrc": NPMRC });
  const options = () => ({
    installDeps: false,
    multiProject: true,
    specVersion: 1.6,
  });
  try {
    for (const [path, extra, expected] of [
      [project, { projectType: ["js"] }, 1],
      [[project, second], { projectType: ["js"] }, 2],
      [image, { projectType: ["oci-dir"] }, 1],
    ]) {
      const policy = createPackagePolicy({ env: {} });
      assert.strictEqual(policy.active, false);
      await withPackagePolicy(policy, () =>
        createBom(path, { ...options(), ...extra }),
      );
      assert.strictEqual(
        policy.summary().patternCounts["npmrc-scope"],
        expected,
      );
    }
  } finally {
    process.env.HOME = saved;
    for (const dir of [home, project, second, image]) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

it("reads a git URL with a long run of slashes in linear time", () => {
  const url = `git@github.com:cdxcanary/${"/".repeat(300_000)}x`;
  const start = Date.now();
  registerScanTargets(url, {}, policyWith());
  // The square of the length would take most of a minute.
  assert.ok(Date.now() - start < 5_000);
});
