import os from "node:os";
import process from "node:process";

import esmock from "esmock";
import { assert, it } from "poku";
import sinon from "sinon";

import { collectAuditTargets } from "../audit/targets.js";
import {
  clearHttpInterceptor,
  setHttpInterceptor,
} from "../core/httpClient.js";
import { currentPackagePolicy } from "../core/packagePolicy.js";
import { resetRunState } from "../core/runState.js";
import { mayRequest } from "./lookupGate.js";
import { resolveGitUrlFromPurl, validatePurlSource } from "./source.js";

// Purl sources, audit targets, release notes and forge lookups. Each case runs
// without patterns first, which must show the request. The environment is
// process-wide, so the cases run one after the other.

// The native fetcher would reach the network without passing the stub.
process.env.CDXGEN_NO_RUST = "true";

const PATTERNS = "CDXGEN_INTERNAL_PACKAGE_PREFIX";
const TRUSTED = "CDXGEN_INTERNAL_REGISTRY";

async function run(env, action, answer = () => ({})) {
  delete process.env[PATTERNS];
  delete process.env[TRUSTED];
  Object.assign(process.env, env);
  resetRunState();
  const requests = [];
  setHttpInterceptor(({ url }) => {
    requests.push(`${url}`);
    return { statusCode: 200, headers: {}, body: answer(`${url}`) };
  });
  try {
    const result = await action();
    return {
      requests,
      result,
      suppressed: currentPackagePolicy().summary().suppressed,
    };
  } finally {
    clearHttpInterceptor();
    delete process.env[PATTERNS];
    delete process.env[TRUSTED];
  }
}

const npmAnswer = (repository) => () => ({ repository: { url: repository } });

await it("an internal purl is refused with the option to use", async () => {
  const purl = "pkg:npm/%40cdxcanary/billing@1.0.0";
  const action = async () => ({
    error: validatePurlSource(purl),
    resolution: await resolveGitUrlFromPurl(purl),
  });
  const answer = npmAnswer("https://github.com/org/public-repo");

  const control = await run({}, action, answer);
  assert.strictEqual(control.requests.length, 1);
  assert.strictEqual(control.result.error, null);
  assert.ok(control.result.resolution.repoUrl);

  const internal = await run({ [PATTERNS]: "@cdxcanary/*" }, action, answer);
  assert.strictEqual(internal.requests.length, 0);
  assert.strictEqual(internal.result.resolution, undefined);
  assert.match(internal.result.error.details, /--internal-registry/);
  assert.ok(!internal.result.error.details.includes("cdxcanary"));

  const trusted = await run(
    {
      [PATTERNS]: "@cdxcanary/*",
      [TRUSTED]: "registry.npmjs.org,github.com",
    },
    action,
    answer,
  );
  assert.strictEqual(trusted.requests.length, 1);
  assert.ok(trusted.result.resolution.repoUrl);

  // The registry is trusted and the host of the repository is not.
  const untrustedRepository = await run(
    { [PATTERNS]: "@cdxcanary/*", [TRUSTED]: "registry.npmjs.org" },
    action,
    answer,
  );
  assert.strictEqual(untrustedRepository.requests.length, 1);
  assert.strictEqual(untrustedRepository.result.resolution, undefined);
});

await it("a repository URL that names an internal package is not used", async () => {
  const action = () => resolveGitUrlFromPurl("pkg:npm/public@1.0.0");
  const answer = npmAnswer("https://github.com/org/cdxcanary-repo");

  const control = await run({}, action, answer);
  assert.ok(control.result.repoUrl);

  const internal = await run(
    { [PATTERNS]: "pkg:github/org/cdxcanary*" },
    action,
    answer,
  );
  assert.strictEqual(internal.requests.length, 1);
  assert.strictEqual(internal.result, undefined);
});

await it("a repository address the operator typed stays usable", async () => {
  const typed = await run({ [PATTERNS]: "cdxcanary*" }, async () =>
    validatePurlSource("pkg:github/cdxcanary-org/repo@v1"),
  );
  assert.strictEqual(typed.result, null);
});

await it("an internal golang module reaches neither its host nor the proxy", async () => {
  const action = () =>
    resolveGitUrlFromPurl("pkg:golang/go.example.org/cdxcanary/lib@v1.0.0");

  const control = await run({}, action, () => "");
  assert.ok(control.requests.length >= 1);

  const internal = await run(
    { [PATTERNS]: "pkg:golang/go.example.org/cdxcanary/*" },
    action,
  );
  assert.strictEqual(internal.requests.length, 0);
});

await it("audit targets leave internal components out", async () => {
  const bom = {
    bomJson: {
      components: [
        { name: "cdxcanary-lib", purl: "pkg:npm/cdxcanary-lib@1.0.0" },
        {
          name: "marked",
          purl: "pkg:npm/marked-cdxcanary@1.0.0",
          properties: [{ name: "cdx:pkg:internal", value: "true" }],
        },
        { name: "public", purl: "pkg:npm/public@1.0.0" },
      ],
    },
    source: "bom.json",
  };
  const action = async () => collectAuditTargets([bom], { trusted: "include" });
  const purls = (run_) => run_.result.targets.map((target) => target.purl);

  const control = await run({}, action);
  assert.deepStrictEqual(purls(control).sort(), [
    "pkg:npm/cdxcanary-lib@1.0.0",
    "pkg:npm/public@1.0.0",
  ]);

  const internal = await run({ [PATTERNS]: "cdxcanary*" }, action);
  assert.deepStrictEqual(purls(internal), ["pkg:npm/public@1.0.0"]);
  assert.ok(!JSON.stringify(internal.result.skipped).includes("cdxcanary"));

  const trusted = await run(
    { [PATTERNS]: "cdxcanary*", [TRUSTED]: "registry.npmjs.org" },
    action,
  );
  assert.strictEqual(trusted.result.targets.length, 3);
});

await it("release notes do not list the tags of an internal origin", async () => {
  let origin = "https://github.com/cdxcanary-org/app.git";
  const safeSpawnSync = sinon.stub().callsFake((_cmd, args) => {
    if (args.includes("rev-parse")) {
      return { status: 0, stdout: "true\n", stderr: "" };
    }
    if (args.includes("config")) {
      return { status: 0, stdout: `${origin}\n`, stderr: "" };
    }
    return { status: 0, stdout: "", stderr: "" };
  });
  const { buildReleaseNotesFromGit } = await esmock("./source.js", {
    "../core/fs.js": {
      getTmpDir: () => os.tmpdir(),
      safeSpawnSync,
    },
    "./envcontext.js": { isOwnGitRepository: () => true },
  });
  const listed = () =>
    safeSpawnSync.getCalls().some((call) => call.args[1].includes("ls-remote"));
  const action = async () => buildReleaseNotesFromGit(os.tmpdir(), {});

  await run({}, action);
  assert.ok(listed());

  safeSpawnSync.resetHistory();
  await run({ [PATTERNS]: "cdxcanary*" }, action);
  assert.ok(!listed());

  safeSpawnSync.resetHistory();
  await run({ [PATTERNS]: "cdxcanary*", [TRUSTED]: "github.com" }, action);
  assert.ok(listed());

  // Other spellings of an address name the same repository.
  for (origin of [
    "git@github.com:cdxcanary-org/app.git",
    "https://github.com:443/cdxcanary-org/app.git",
    "https://user@github.com/cdxcanary-org//app.git//",
    "https://github.com/x/../cdxcanary-org/app",
    "https://github.com/%63dxcanary-org/app",
    "https://github.com/cdxcanary-org%2Fapp",
    "https://github.com/cdxcanary-org/app?x",
  ]) {
    safeSpawnSync.resetHistory();
    await run({ [PATTERNS]: "cdxcanary*" }, action);
    assert.ok(!listed(), origin);
  }

  for (origin of [
    "https://github.com/acme/app",
    "https://github.com:443/acme/app.git/",
    "git@github.com:acme/app.git",
  ]) {
    safeSpawnSync.resetHistory();
    await run({ [PATTERNS]: "cdxcanary*" }, action);
    assert.ok(listed(), origin);
  }

  // An address that is not a repository's is not asked for.
  origin = `https://github.com/${"::".repeat(200_000)}`;
  safeSpawnSync.resetHistory();
  await run({ [PATTERNS]: "cdxcanary*" }, action);
  assert.ok(!listed());
});

await it("the forge is not asked about an internal repository", async () => {
  const { enrichFromForge } = await esmock("./forgeEnricher.js", {
    "./envcontext.js": {
      getOriginUrl: () => "https://github.com/cdxcanary-org/app.git",
    },
  });
  const action = () =>
    enrichFromForge(".", [{ hash: "abc123" }], { forgeToken: "test-token" });

  const control = await run({}, action, () => []);
  assert.strictEqual(control.requests.length, 1);

  const internal = await run({ [PATTERNS]: "cdxcanary*" }, action, () => []);
  assert.strictEqual(internal.requests.length, 0);
  assert.deepStrictEqual(internal.result.dataSources, []);
  assert.strictEqual(internal.suppressed.total, 1);

  const trusted = await run(
    { [PATTERNS]: "cdxcanary*", [TRUSTED]: "api.github.com" },
    action,
    () => [],
  );
  assert.strictEqual(trusted.requests.length, 1);
});

await it("a request without patterns is always allowed", async () => {
  const outcome = await run({}, async () =>
    mayRequest(["https://registry.npmjs.org/cdxcanary"]),
  );
  assert.strictEqual(outcome.result, true);
  assert.strictEqual(outcome.suppressed.total, 0);
});
