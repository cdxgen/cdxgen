import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, it } from "poku";

import {
  clearHttpInterceptor,
  setHttpInterceptor,
} from "../core/httpClient.js";
import { currentPackagePolicy } from "../core/packagePolicy.js";
import { resetRunState } from "../core/runState.js";
import { isFollowableManifestImage } from "../managers/docker.js";
import { getJsrMetadata } from "./denoutils.js";
import { getElmMetadata } from "./parsers-elm.js";
import {
  buildObjectForCocoaPod,
  prefetchCocoaPodspecs,
} from "./parsers-misc.js";
import { getPyModules } from "./pythonutils.js";
import { fetchHuggingFaceAssetInventory } from "./remote/huggingface.js";
import { getRubyGemsMetadata } from "./rubyutils.js";
import { testUrlExists } from "./sbtutils.js";
import { getTerraformRegistryMetadata } from "./terraformRegistry.js";

// Each case runs a lookup without patterns, which must show the requests, and
// again with a pattern that names one package of the list. The environment is
// process-wide, so the cases run one after the other.

// The native fetcher would reach the network without passing the stub.
process.env.CDXGEN_NO_RUST = "true";

const PATTERNS = "CDXGEN_INTERNAL_PACKAGE_PREFIX";
const TRUSTED = "CDXGEN_INTERNAL_REGISTRY";
const LEVEL = "CDXGEN_INTERNAL_PACKAGE_POLICY";

/**
 * Run a lookup with a stubbed network.
 *
 * @param {Object} env Variables of the run
 * @param {Function} lookup The lookup to run
 * @param {Function} [answer] Body answered for a URL
 */
async function run(env, lookup, answer = () => ({})) {
  const previous = {};
  for (const name of [PATTERNS, TRUSTED, LEVEL]) {
    previous[name] = process.env[name];
    delete process.env[name];
  }
  Object.assign(process.env, env);
  resetRunState();
  const requests = [];
  setHttpInterceptor(({ url }) => {
    requests.push(`${url}`);
    return { statusCode: 200, headers: {}, body: answer(`${url}`) };
  });
  try {
    const result = await lookup();
    const policy = currentPackagePolicy();
    return { requests, result, suppressed: policy.summary().suppressed };
  } finally {
    clearHttpInterceptor();
    for (const [name, value] of Object.entries(previous)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  }
}

const about = (requests, text) => requests.filter((url) => url.includes(text));

await it("jsr: an internal package is not asked about", async () => {
  const components = () =>
    ["cdxcanary-a", "public"].map((name) => ({
      name,
      version: "1.0.0",
      properties: [{ name: "cdx:deno:jsrKey", value: `@scope/${name}@1.0.0` }],
    }));
  const lookup = () => getJsrMetadata(components());
  const answer = () => ({ license: "MIT", description: "public data" });

  const control = await run({}, lookup, answer);
  assert.strictEqual(about(control.requests, "cdxcanary-a").length, 2);

  const internal = await run(
    { [PATTERNS]: "@scope/cdxcanary*" },
    lookup,
    answer,
  );
  assert.strictEqual(about(internal.requests, "cdxcanary").length, 0);
  assert.strictEqual(about(internal.requests, "/public").length, 2);
  assert.strictEqual(internal.result[0].license, undefined);
  assert.strictEqual(internal.result[1].license, "MIT");
  assert.strictEqual(internal.suppressed.total, 1);

  const trusted = await run(
    { [PATTERNS]: "@scope/cdxcanary*", [TRUSTED]: "api.jsr.io" },
    lookup,
    answer,
  );
  assert.strictEqual(about(trusted.requests, "cdxcanary-a").length, 2);
});

await it("gems: an internal gem keeps its place and gets no metadata", async () => {
  const gems = () => [
    { name: "cdxcanary-gem", version: "1.0.0" },
    { name: "cdxcanary-multi", version: "1.0.0" },
    { name: "cdxcanary-multi", version: "2.0.0" },
    { name: "rake", version: "13.0.0" },
  ];
  const lookup = () => getRubyGemsMetadata(gems());
  const answer = (url) =>
    url.includes("/versions/cdxcanary-multi.json") ? [] : { summary: "public" };

  const control = await run({}, lookup, answer);
  assert.ok(about(control.requests, "cdxcanary").length >= 3);

  const internal = await run({ [PATTERNS]: "cdxcanary*" }, lookup, answer);
  assert.strictEqual(about(internal.requests, "cdxcanary").length, 0);
  assert.strictEqual(about(internal.requests, "/rake/").length, 1);
  assert.deepStrictEqual(
    internal.result.map((gem) => gem.name),
    control.result.map((gem) => gem.name),
  );
  assert.strictEqual(internal.result[0].description, undefined);
  assert.strictEqual(internal.result.at(-1).description, "public");
  assert.strictEqual(internal.suppressed.total, 3);

  const trusted = await run(
    { [PATTERNS]: "cdxcanary*", [TRUSTED]: "rubygems.org" },
    lookup,
    answer,
  );
  assert.ok(about(trusted.requests, "cdxcanary").length >= 3);
});

await it("elm: an internal package is not asked about", async () => {
  const packages = () =>
    ["cdxcanary", "elm"].map((group) => ({
      group,
      name: "thing",
      version: "1.0.0",
      "bom-ref": `pkg:generic/${group}/thing@1.0.0`,
      purl: `pkg:generic/${group}/thing@1.0.0`,
    }));
  const lookup = () => getElmMetadata(packages());
  const answer = () => ({ license: "BSD-3-Clause" });

  const control = await run({}, lookup, answer);
  assert.strictEqual(about(control.requests, "cdxcanary").length, 2);

  const internal = await run({ [PATTERNS]: "cdxcanary*" }, lookup, answer);
  assert.strictEqual(about(internal.requests, "cdxcanary").length, 0);
  assert.strictEqual(about(internal.requests, "/elm/thing/").length, 2);
  assert.strictEqual(internal.result[0].license, undefined);
  assert.strictEqual(internal.result[1].license, "BSD-3-Clause");
  assert.strictEqual(internal.suppressed.total, 1);

  const trusted = await run(
    { [PATTERNS]: "cdxcanary*", [TRUSTED]: "package.elm-lang.org" },
    lookup,
    answer,
  );
  assert.strictEqual(about(trusted.requests, "cdxcanary").length, 2);
});

await it("terraform: an internal namespace is not asked about", async () => {
  const providers = () =>
    ["cdxcanary", "hashicorp"].map((namespace) => ({
      group: namespace,
      name: "thing",
      version: "1.0.0",
      repository: { url: `https://github.com/${namespace}/terraform-thing` },
      properties: [
        {
          name: "cdx:tf:address",
          value: `registry.terraform.io/${namespace}/thing`,
        },
        { name: "cdx:tf:kind", value: "provider" },
      ],
    }));
  const lookup = () => getTerraformRegistryMetadata(providers());

  const control = await run({}, lookup);
  assert.ok(about(control.requests, "cdxcanary").length >= 3);

  const internal = await run({ [PATTERNS]: "cdxcanary*" }, lookup);
  assert.strictEqual(about(internal.requests, "cdxcanary").length, 0);
  assert.ok(about(internal.requests, "hashicorp").length >= 3);
  assert.strictEqual(internal.suppressed.total, 1);

  const trusted = await run(
    {
      [PATTERNS]: "cdxcanary*",
      [TRUSTED]: "registry.terraform.io,api.opentofu.org,api.github.com",
    },
    lookup,
  );
  assert.ok(about(trusted.requests, "cdxcanary").length >= 3);
});

await it("cocoapods: an internal pod's podspec is not fetched", async () => {
  const pods = () =>
    ["cdxcanaryPod", "PublicPod"].map((name) => ({
      name,
      version: "1.0.0",
      properties: [
        {
          name: "cdx:pods:podspecLocation",
          value: `https://raw.githubusercontent.com/org/repo-${name}/<DEFAULT>/${name}.podspec`,
        },
      ],
    }));
  const location = (pod) => pod.properties[0].value;
  const fetchPod = async () => {
    await prefetchCocoaPodspecs(pods());
    return pods().map(location);
  };
  const answer = () => "{}";

  const control = await run({}, fetchPod, answer);
  const internal = await run({ [PATTERNS]: "cdxcanary*" }, fetchPod, answer);
  assert.strictEqual(about(internal.requests, "cdxcanary").length, 0);
  assert.strictEqual(
    about(internal.requests, "PublicPod").length,
    about(control.requests, "PublicPod").length,
  );

  // The serial scan, without permission to run `pod`.
  const scan = async () => {
    const components = [];
    for (const pod of pods()) {
      components.push(
        await buildObjectForCocoaPod(pod, { installDeps: false }),
      );
    }
    return components;
  };
  const scanControl = await run({}, scan, answer);
  assert.ok(about(scanControl.requests, "cdxcanary").length);
  const scanned = await run({ [PATTERNS]: "cdxcanary*" }, scan, answer);
  assert.strictEqual(about(scanned.requests, "cdxcanary").length, 0);
  assert.ok(about(scanned.requests, "PublicPod").length);
  assert.strictEqual(scanned.result[0].name, "cdxcanaryPod");
  assert.strictEqual(scanned.suppressed.total, 1);
});

await it("hugging face: an internal repository is not asked about", async () => {
  const lookup = () =>
    fetchHuggingFaceAssetInventory("model", "cdxcanary/model", {
      huggingFaceAnonymous: true,
    });
  const answer = () => ({ sha: "abc123" });

  const control = await run({}, lookup, answer);
  assert.strictEqual(about(control.requests, "cdxcanary").length, 1);
  assert.ok(control.result);

  const internal = await run(
    { [PATTERNS]: "pkg:huggingface/cdxcanary/*" },
    lookup,
    answer,
  );
  assert.strictEqual(internal.requests.length, 0);
  assert.strictEqual(internal.result, undefined);
  assert.strictEqual(internal.suppressed.total, 1);

  const trusted = await run(
    {
      [PATTERNS]: "pkg:huggingface/cdxcanary/*",
      [TRUSTED]: "huggingface.co",
    },
    lookup,
    answer,
  );
  assert.strictEqual(about(trusted.requests, "cdxcanary").length, 1);

  const base = await run(
    { [PATTERNS]: "pkg:huggingface/cdxcanary/*" },
    () => fetchHuggingFaceAssetInventory("model", "org/public", {}),
    (url) =>
      url.includes("/org/public/")
        ? { sha: "abc", cardData: { base_model: "cdxcanary/base" } }
        : {},
  );
  assert.strictEqual(about(base.requests, "org/public").length, 1);
  assert.strictEqual(about(base.requests, "cdxcanary").length, 0);
});

await it("sbt: a URL naming an internal artifact is not probed", async () => {
  const url =
    "https://repo1.maven.org/maven2/com/cdxcanary/lib/1.0/lib-1.0.jar";
  const lookup = () => testUrlExists(url);

  const control = await run({}, lookup);
  assert.strictEqual(control.requests.length, 1);

  const internal = await run({ [PATTERNS]: "com.cdxcanary*" }, lookup);
  assert.strictEqual(internal.requests.length, 0);
  assert.strictEqual(internal.result, false);
});

await it("manifest images: an internal image is not followed to a public registry", async () => {
  const images = [
    "cdxcanary/api:1.0",
    "ghcr.io/cdxcanary/api:1.0",
    "registry.corp.invalid/cdxcanary/api:1.0",
    "library/nginx:latest",
  ];
  const lookup = async () => images.map(isFollowableManifestImage);

  const control = await run({}, lookup);
  assert.deepStrictEqual(control.result, [true, true, true, true]);

  const internal = await run({ [PATTERNS]: "cdxcanary*" }, lookup);
  assert.deepStrictEqual(internal.result, [false, false, true, true]);
  assert.strictEqual(internal.suppressed.total, 2);

  const trusted = await run(
    { [PATTERNS]: "cdxcanary*", [TRUSTED]: "ghcr.io" },
    lookup,
  );
  assert.deepStrictEqual(trusted.result, [false, true, true, true]);
});

await it("python: a guessed internal name is neither renamed nor looked up", async () => {
  const directory = mkdtempSync(join(tmpdir(), "cdxgen-pyguess-"));
  try {
    const source = join(directory, "src");
    mkdirSync(source);
    const slices = join(source, "slices.json");
    // `yaml` is in the alias table, which names PyYAML for it.
    writeFileSync(
      slices,
      JSON.stringify({ modules: [{ name: "yaml" }, { name: "requests" }] }),
    );
    const lookup = () =>
      getPyModules(source, [], { depsSlicesFile: slices }, []);
    const answer = () => ({
      info: { name: "public", version: "9.9.9", license: "MIT" },
      releases: {},
      urls: [],
    });
    const names = (run_) => run_.result.pkgList.map((pkg) => pkg.name);

    const control = await run({}, lookup, answer);
    assert.ok(about(control.requests, "/pyyaml/").length);

    const internal = await run({ [PATTERNS]: "yaml" }, lookup, answer);
    assert.strictEqual(about(internal.requests, "yaml").length, 0);
    assert.strictEqual(about(internal.requests, "pyyaml").length, 0);
    assert.strictEqual(about(internal.requests, "/requests/").length, 1);
    assert.ok(names(internal).includes("yaml"));

    const strict = await run(
      { [PATTERNS]: "cdxcanary*", [LEVEL]: "strict" },
      lookup,
      answer,
    );
    assert.strictEqual(strict.requests.length, 0);
    assert.strictEqual(strict.result.pkgList.length, 2);
    assert.strictEqual(strict.suppressed.total, 2);

    const strictWithoutPatterns = await run(
      { [LEVEL]: "strict" },
      lookup,
      answer,
    );
    assert.strictEqual(
      strictWithoutPatterns.requests.length,
      control.requests.length,
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
