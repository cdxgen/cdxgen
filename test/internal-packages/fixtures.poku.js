/**
 * The fixtures name no real internal package and no real host, and cover every
 * row of the fixture matrix.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

const FIXTURES = fileURLToPath(
  new URL("../data/internal-packages/", import.meta.url),
);
const repository = new URL("../../", import.meta.url);
const readRepository = (path) =>
  JSON.parse(readFileSync(new URL(path, repository), "utf-8"));

/** The matrix rows of the corpus plan, and the fixtures of each. */
const MATRIX = {
  "npm, pnpm, yarn, bun": [
    "npm/scopes-and-aliases",
    "npm/resolved-trusted",
    "npm/npmrc-scope",
    "npm/yarnrc-scope",
    "npm/bunfig-scope",
    "npm/pnpm-lock",
  ],
  "Deno and JSR": ["deno/jsr-specifier"],
  PyPI: [
    "pypi/requirements",
    "pypi/requirements-extra-index",
    "pypi/uv-index",
    "pypi/poetry-source",
    "pypi/pdm-include",
    "pypi/pipfile-index",
    "pypi/import-only",
  ],
  "Maven and Gradle": [
    "maven/parent-and-bom",
    "maven/gradle-plugin",
    "maven/unidentified-jar",
  ],
  "sbt, mill, Clojure": [
    "jvm-other/sbt",
    "jvm-other/mill",
    "jvm-other/clojure",
  ],
  Go: ["go/private-module", "go/goprivate", "go/gonoproxy", "go/gonosumdb"],
  Cargo: ["cargo/registry-and-plain"],
  NuGet: ["nuget/source-mapping", "nuget/no-mapping"],
  RubyGems: ["gem/source-block", "gem/two-global-sources"],
  Composer: ["composer/canonical-repository", "composer/packagist-disabled"],
  "Dart, Elm, Terraform, CocoaPods, Swift": [
    "dart/hosted",
    "elm/package",
    "terraform/module-and-provider",
    "cocoapods/private-pod",
    "swift/resolved",
  ],
  "GitHub, Hugging Face, containers": [
    "github/git-dependency",
    "huggingface/model",
    "containers/manifest-image",
  ],
  "Look-alikes": ["lookalike/left-pad", "lookalike/acme-client"],
  "Mixed monorepo": ["monorepo/mixed"],
};

/** The public names that fixtures declare internal. */
const LOOKALIKES = ["left-pad", "acme-client"];

/** Hosts a fixture may name besides corp.invalid and the public registries. */
const DOCUMENT_HOSTS = ["maven.apache.org"];

const PUBLIC_HOSTS = new Set([
  ...readRepository("data/public-registry-hosts.json").map(({ host }) => host),
  ...DOCUMENT_HOSTS,
]);

function filesOf(dir) {
  return readdirSync(dir, { recursive: true })
    .map((file) => join(dir, file))
    .filter((file) => statSync(file).isFile());
}

const cases = readdirSync(FIXTURES).flatMap((ecosystem) =>
  readdirSync(join(FIXTURES, ecosystem)).map(
    (name) => `${ecosystem}/${name}`,
  ),
);

describe("internal package fixtures", () => {
  it("cover every row of the matrix", () => {
    assert.deepStrictEqual(
      cases.slice().sort(),
      Object.values(MATRIX).flat().sort(),
    );
  });

  for (const id of cases) {
    it(`${id} is well formed and names nothing real`, () => {
      const dir = join(FIXTURES, id);
      const readme = readFileSync(join(dir, "README.md"), "utf-8").trim();
      const sentences = readme.split(/\.(?:\s|$)/).filter(Boolean);
      assert.ok(sentences.length <= 3, "the README is two or three sentences");

      const expected = JSON.parse(
        readFileSync(join(dir, "expect.json"), "utf-8"),
      );
      for (const key of [
        "projectType",
        "internal",
        "patterns",
        "trustedHosts",
        "lookalikes",
      ]) {
        assert.ok(Array.isArray(expected[key]), key);
      }
      assert.ok(expected.projectType.length, "a project type");
      assert.ok(expected.internal.length, "an internal name");
      assert.ok(
        expected.patterns.length ||
          expected.detection ||
          (expected.env && Object.keys(expected.env).length),
        "a pattern or a detection source",
      );
      for (const name of expected.internal) {
        assert.ok(
          name.toLowerCase().includes("cdxcanary") || LOOKALIKES.includes(name),
          `internal name ${name}`,
        );
      }
      for (const name of expected.lookalikes) {
        assert.ok(LOOKALIKES.includes(name), `look-alike ${name}`);
      }
      for (const host of expected.trustedHosts) {
        assert.ok(host.endsWith(".corp.invalid"), `trusted host ${host}`);
      }
      for (const verdict of Object.values(expected.tools)) {
        assert.ok(["safe", "made-safe", "unsafe"].includes(verdict), verdict);
      }

      for (const file of filesOf(dir)) {
        const label = relative(dir, file).split(sep).join("/");
        const content = readFileSync(file, "utf-8");
        assert.ok(content.length < 16384, `${label} is small`);
        assert.ok(!content.includes("\0"), `${label} is text`);
        assert.ok(!/BEGIN [A-Z ]*PRIVATE KEY/.test(content), `${label} key`);
        // Recorded public answers name the hosts of their publishers.
        if (label === "responses.json") {
          continue;
        }
        for (const [, host] of content.matchAll(
          /(?:https?|git\+https|sparse\+https|registry\+https):\/\/([A-Za-z0-9.-]+)/g,
        )) {
          assert.ok(
            host.endsWith(".invalid") || PUBLIC_HOSTS.has(host),
            `${label} names ${host}`,
          );
        }
      }
    });
  }

  it("record the source of every look-alike answer", () => {
    for (const name of LOOKALIKES) {
      const file = join(FIXTURES, "lookalike", name, "responses.json");
      const content = readFileSync(file, "utf-8");
      assert.ok(!content.includes("@users.") && !content.includes('"email"'));
      for (const response of JSON.parse(content)) {
        assert.strictEqual(
          response.source,
          `https://registry.npmjs.org/${name}`,
        );
        assert.match(response.recorded, /^\d{4}-\d{2}-\d{2}$/);
        assert.strictEqual(response.body.name, name);
      }
    }
  });

  it("stay out of the npm package", () => {
    for (const entry of readRepository("package.json").files) {
      assert.ok(!/^(test\b|\*\*)/.test(entry), entry);
    }
  });
});
