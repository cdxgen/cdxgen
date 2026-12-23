import { assert, it } from "poku";

import { matchesGoPrivateGlob } from "./goGlobs.js";
import { createPackagePolicy } from "./packagePolicy.js";
import { findInternalRequest } from "./registryUrlDecoders.js";

it("matches leading path elements only", () => {
  for (const [glob, module, expected] of [
    ["git.corp.invalid/org", "git.corp.invalid/org", true],
    ["git.corp.invalid/org/", "git.corp.invalid/org/tool", true],
    ["git.corp.invalid/org", "git.corp.invalid/orgx/tool", false],
    ["*.corp.invalid", "git.corp.invalid/a/b", true],
    ["*.corp.invalid", "corp.invalid/a", false],
    ["git.corp.invalid/[a-c]*", "git.corp.invalid/beta", true],
    ["git.corp.invalid/[a-c]*", "git.corp.invalid/zeta", false],
    ["", "git.corp.invalid", false],
  ]) {
    assert.strictEqual(
      matchesGoPrivateGlob(glob, module),
      expected,
      `${glob} ${module}`,
    );
  }
});

const goModule = (path) => `pkg:golang/${path}@v1.0.0`;

it("keeps the policy to what GOPRIVATE covers", () => {
  const policy = createPackagePolicy({
    env: { GOPRIVATE: "git.corp.invalid/org,*.cdxcanary.invalid" },
  });
  assert.strictEqual(
    policy.isInternal(goModule("git.corp.invalid/org/tool")),
    "goprivate",
  );
  assert.strictEqual(
    policy.isInternal(goModule("x.cdxcanary.invalid/tool")),
    "goprivate",
  );
  assert.strictEqual(
    policy.isInternal(goModule("git.corp.invalid/orgx/tool")),
    undefined,
  );
  assert.strictEqual(policy.isInternal("pkg:npm/git.corp.invalid"), undefined);
  const env = { GOPRIVATE: "git.corp.invalid/org,*.cdxcanary.invalid" };
  assert.deepStrictEqual(policy.childEnv(env, "go"), env);
});

it("passes detected globs to Go as they were written", () => {
  const policy = createPackagePolicy({ env: {} });
  policy.addDetected(["pkg:golang/*.cdxcanary.invalid*"], "goprivate", {
    goGlobs: ["*.cdxcanary.invalid"],
  });
  assert.strictEqual(
    policy.childEnv({}, "go").GOPRIVATE,
    "*.cdxcanary.invalid",
  );
});

it("tells the host of a scan target about that target only", () => {
  const policy = createPackagePolicy({
    options: { internalPackagePrefix: ["cdxcanary/", "pkg:docker/cdxcanary/"] },
    env: {},
  });
  const manifest = (host, name) =>
    `https://${host}/v2/${name}/manifests/latest`;
  const hub = "registry-1.docker.io";
  const own = "images.example.org";
  for (const host of [hub, own]) {
    assert.ok(findInternalRequest(policy, manifest(host, "cdxcanary/app")));
  }
  policy.addScanTarget("cdxcanary/app", [hub, own]);
  for (const host of [hub, own]) {
    assert.strictEqual(
      findInternalRequest(policy, manifest(host, "cdxcanary/app")),
      undefined,
    );
    assert.ok(findInternalRequest(policy, manifest(host, "cdxcanary/other")));
    assert.ok(findInternalRequest(policy, manifest(host, "cdxcanary/app2")));
  }
  assert.ok(findInternalRequest(policy, manifest("ghcr.io", "cdxcanary/app")));
});
