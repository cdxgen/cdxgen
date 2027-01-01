import process from "node:process";

import { assert, describe, it } from "poku";

import {
  commonImagePlatforms,
  formatImagePlatform,
  hostImageArchitecture,
  imagePlatformQuery,
  isRequestedPlatform,
  listImagePlatforms,
  parseImagePlatform,
  pickImagePlatform,
  toImagePlatform,
} from "./imagePlatform.js";

const names = (platforms) => platforms.map(formatImagePlatform);
const platforms = (...texts) => texts.map(parseImagePlatform);

describe("image platforms", () => {
  it("reads the forms that docker pull --platform takes", () => {
    for (const [text, expected] of [
      ["linux/amd64", "linux/amd64"],
      [" Linux/ARM/v7 ", "linux/arm/v7"],
      ["linux/x86_64", "linux/amd64"],
      ["linux/aarch64", "linux/arm64"],
      ["linux/armhf", "linux/arm/v7"],
      ["amd64", "linux/amd64"],
      ["linux", `linux/${hostImageArchitecture()}`],
      ["windows/amd64", "windows/amd64"],
    ]) {
      assert.strictEqual(
        formatImagePlatform(parseImagePlatform(text)),
        expected,
        text,
      );
    }
  });

  it("refuses what is not a platform", () => {
    for (const value of [
      "",
      "/",
      "linux/",
      "linux/amd64/v1/x",
      "-o/file",
      "linux/../etc",
      "linux/amd64 x",
      "linux/amd64&force=1",
      "unknown/unknown",
      `linux/${"a".repeat(64)}`,
      ["linux/amd64"],
      42,
      undefined,
    ]) {
      assert.strictEqual(parseImagePlatform(value), undefined, `${value}`);
    }
    assert.strictEqual(toImagePlatform("linux", undefined), undefined);
    assert.strictEqual(toImagePlatform({}, []), undefined);
    assert.ok(parseImagePlatform("linux/constructor"));
  });

  it("chooses the same platform whatever the order of the list", () => {
    const list = platforms(
      "linux/s390x",
      "windows/amd64",
      "linux/arm/v6",
      "linux/arm/v7",
      "linux/386",
    );
    for (const candidates of [list, list.toReversed()]) {
      assert.strictEqual(
        formatImagePlatform(pickImagePlatform(candidates)),
        "linux/386",
      );
      assert.strictEqual(
        formatImagePlatform(
          pickImagePlatform(candidates, parseImagePlatform("linux/arm")),
        ),
        "linux/arm/v7",
      );
    }
    assert.strictEqual(
      formatImagePlatform(
        pickImagePlatform(platforms("linux/s390x", "linux/amd64")),
      ),
      process.arch === "s390x" ? "linux/s390x" : "linux/amd64",
    );
    assert.strictEqual(pickImagePlatform([]), undefined);
    assert.strictEqual(
      names(commonImagePlatforms())[0],
      `linux/${hostImageArchitecture()}`,
    );
  });

  it("compares variants with the default of the architecture", () => {
    const fits = (platform, requested) =>
      isRequestedPlatform(...platforms(platform, requested));
    assert.ok(fits("linux/arm64/v8", "linux/arm64"));
    assert.ok(fits("linux/arm64", "linux/arm64/v8"));
    assert.ok(!fits("linux/arm/v6", "linux/arm/v7"));
    assert.ok(!fits("linux/amd64", "linux/386"));
    assert.ok(!fits("windows/amd64", "linux/amd64"));
  });

  it("encodes the platform as the JSON object the engine expects", () => {
    const query = new URLSearchParams(
      imagePlatformQuery(parseImagePlatform("linux/arm/v7")),
    );
    assert.deepStrictEqual(JSON.parse(query.get("platform")), {
      os: "linux",
      architecture: "arm",
      variant: "v7",
    });
  });

  it("lists images only, and tells local content from the rest", () => {
    const manifest = (architecture, Available, fields) => ({
      Available,
      Kind: "image",
      Descriptor: { platform: { os: "linux", architecture } },
      ...fields,
    });
    const listed = listImagePlatforms({
      Manifests: [
        manifest("unknown", true, { Kind: "attestation" }),
        manifest("unknown", true, { Kind: undefined }),
        manifest("amd64/../x", true),
        manifest("arm64", false),
        manifest("amd64", true),
        manifest("s390x", "yes"),
        null,
        {},
      ],
    });
    assert.deepStrictEqual(names(listed.available), ["linux/amd64"]);
    assert.deepStrictEqual(names(listed.known), [
      "linux/arm64",
      "linux/amd64",
      "linux/s390x",
    ]);
    for (const answer of [
      undefined,
      {},
      { Manifests: null },
      { Manifests: {} },
      { Manifests: [] },
      { Manifests: [manifest("unknown", true)] },
    ]) {
      assert.strictEqual(listImagePlatforms(answer), undefined);
    }
  });
});
