import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { isInsideInstalledPackage } from "./installedPackagePath.js";

describe("isInsideInstalledPackage()", () => {
  const inRoot = (root, path) =>
    isInsideInstalledPackage(join(root, ...path.split("/")), root);

  it("knows the directories that package managers install to", () => {
    for (const path of [
      "app/node_modules/nan/CMakeLists.txt",
      "opt/venv/lib/python3.12/site-packages/sklearn/meson.build",
      "usr/lib/python3/dist-packages/x/CMakeLists.txt",
      "root/go/pkg/mod/example.com/x@v1.0.0/CMakeLists.txt",
      "usr/local/cargo/registry/src/index.crates.io-1/x-1.0.0/CMakeLists.txt",
      "usr/share/cmake-3.25/Modules/FindX.cmake",
      "usr/lib/x86_64-linux-gnu/cmake/fmt/fmt-config.cmake",
      "usr/local/lib/cmake/fmt/fmt-config.cmake",
    ]) {
      assert.ok(inRoot("/rootfs", path), path);
    }
  });

  it("leaves the files of a project alone", () => {
    for (const path of [
      "app/CMakeLists.txt",
      "app/cmake/deps.cmake",
      "app/vendor/zlib/CMakeLists.txt",
      "usr/src/app/lib/CMakeLists.txt",
      "app/registry/src/CMakeLists.txt",
      "app/node_modules",
    ]) {
      assert.ok(!inRoot("/rootfs", path), path);
    }
    // Directories above the root file system belong to the scanning machine.
    assert.ok(!inRoot("/home/me/node_modules/rootfs", "app/CMakeLists.txt"));
  });

  it("asks for the records of Composer and RubyGems", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-installed-"));
    try {
      for (const dir of [
        "app/vendor/composer",
        "usr/lib/ruby/gems/3.4.0/specifications",
        "usr/lib/ruby/gems/3.4.0/gems/rugged-1.9.0/vendor/libgit2",
      ]) {
        mkdirSync(join(root, dir), { recursive: true });
      }
      writeFileSync(join(root, "app/vendor/composer/installed.json"), "{}");
      writeFileSync(
        join(
          root,
          "usr/lib/ruby/gems/3.4.0/specifications/rugged-1.9.0.gemspec",
        ),
        "",
      );
      assert.ok(inRoot(root, "app/vendor/acme/ext/CMakeLists.txt"));
      assert.ok(
        inRoot(
          root,
          "usr/lib/ruby/gems/3.4.0/gems/rugged-1.9.0/vendor/libgit2/CMakeLists.txt",
        ),
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
