import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { findLastRelease } from "../workflows/determine-rebuild-tags.js";

const script = fileURLToPath(
  new URL("../workflows/determine-rebuild-tags.js", import.meta.url),
);

const release = (tagName, extra = {}) => ({
  tagName,
  isDraft: false,
  isPrerelease: false,
  ...extra,
});

function run(content) {
  const dir = mkdtempSync(path.join(tmpdir(), "rebuild-tags-"));
  try {
    const file = path.join(dir, "releases.json");
    writeFileSync(file, content);
    return spawnSync(process.execPath, [script, file], { encoding: "utf8" });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("findLastRelease", () => {
  it("ignores the order, so a later patch of an older series does not win", () => {
    const releases = ["v12.9.6", "v13.12.1", "v12.10.0", "v13.9.0"];
    assert.equal(findLastRelease(releases.map((t) => release(t))), "v13.12.1");
  });

  it("moves to a new major version", () => {
    const releases = ["v13.12.2", "v14.0.0", "v13.12.1"];
    assert.equal(findLastRelease(releases.map((t) => release(t))), "v14.0.0");
  });

  it("skips drafts, prereleases and tags that are not stable versions", () => {
    const releases = [
      release("v14.0.0", { isDraft: true }),
      release("v14.0.1", { isPrerelease: true }),
      release("v14.0.0-rc.1"),
      release("v15"),
      release("nightly"),
      release("v13.12.1"),
    ];
    assert.equal(findLastRelease(releases), "v13.12.1");
  });

  it("finds nothing in an empty list", () => {
    assert.equal(findLastRelease([]), undefined);
  });
});

describe("determine-rebuild-tags.js", () => {
  it("prints only the tag", () => {
    const releases = [release("v12.9.5"), release("v13.12.1")];
    const result = run(JSON.stringify(releases));
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, "v13.12.1\n");
  });

  it("fails and prints no tag when there is none to rebuild", () => {
    for (const content of ["[]", "[{}]", '{"message":"Not Found"}', "", "{"]) {
      const result = run(content);
      assert.notEqual(result.status, 0, content);
      assert.equal(result.stdout, "", content);
    }
  });
});
