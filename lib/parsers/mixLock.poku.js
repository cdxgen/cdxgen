import { assert, describe, it } from "poku";

import { mixLockComponents, mixLockDependencies } from "./mixLock.js";

const CASTORE =
  "1b0b7ea14d889d9ea21202c43a4fa015eb913021cb535e8ed91946f4b77a8848";
const MIX_LOCK = `%{
  "castore": {:hex, :castore, "1.0.10", "43bbeeac820f16c89f79721af1b3e092399b3a1ecc8df1a472738fd853574911", [:mix], [], "hexpm", "${CASTORE}"},
  "heroicons": {:git, "https://user:secret@github.com/tailwindlabs/heroicons.git", "88ab3a0d790e6a47404cba02800a6b25d2afae50", [tag: "v2.1.1", sparse: "optimized"]},
  "local": {:git, "../local", "99ab3a0d790e6a47404cba02800a6b25d2afae50", []},
  "mint": {:hex, :mint, "1.6.2", "af6d97a4051eee4f05b5500671d47c3a67dac7386045d87a904126fd4bbcea2e", [:mix], [{:castore, "~> 0.1.0 or ~> 1.0", [hex: :castore, repo: "hexpm", optional: true]}, {:hpax, "~> 1.0", [hex: :hpax, repo: "hexpm", optional: false]}], "hexpm"},
}
`;
const HEROICONS =
  "pkg:hex/heroicons@88ab3a0d790e6a47404cba02800a6b25d2afae50?vcs_url=git+https://github.com/tailwindlabs/heroicons@88ab3a0d790e6a47404cba02800a6b25d2afae50";

describe("mix.lock", () => {
  it("lists hex packages with the checksum of their tarball", () => {
    const components = mixLockComponents(MIX_LOCK);
    assert.deepStrictEqual(components[0], {
      name: "castore",
      version: "1.0.10",
      _integrity: `sha256-${CASTORE}`,
    });
    // The inner checksum does not cover the tarball
    assert.deepStrictEqual(components[3], { name: "mint", version: "1.6.2" });
  });

  it("lists git checkouts at their commit", () => {
    const [, heroicons, local] = mixLockComponents(MIX_LOCK);
    assert.strictEqual(heroicons["bom-ref"], HEROICONS);
    assert.deepStrictEqual(heroicons.externalReferences, [
      { type: "vcs", url: "https://github.com/tailwindlabs/heroicons" },
    ]);
    assert.strictEqual(
      local.purl,
      "pkg:generic/local@99ab3a0d790e6a47404cba02800a6b25d2afae50",
    );
    assert.strictEqual(local.externalReferences, undefined);
  });

  it("links the packages that are locked", () => {
    const dependencies = mixLockDependencies(MIX_LOCK);
    assert.deepStrictEqual(dependencies.at(-1), {
      ref: "pkg:hex/mint@1.6.2",
      dependsOn: ["pkg:hex/castore@1.0.10"],
    });
    assert.deepStrictEqual(dependencies[1], { ref: HEROICONS, dependsOn: [] });
  });

  it("reads the entries around a line that is cut short", () => {
    assert.deepStrictEqual(
      mixLockComponents(
        '<<<<<<< HEAD\n"a": {:hex, :a\n"b": {:hex, :b, "1.0", "aa", [:mix\n"c": {:git, "u\\"',
      ),
      [{ name: "b", version: "1.0" }],
    );
    assert.deepStrictEqual(mixLockComponents(undefined), []);
  });
});
