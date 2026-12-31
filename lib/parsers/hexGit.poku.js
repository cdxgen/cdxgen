import { assert, describe, it } from "poku";

import { hexGitComponent, lockedRepositoryUrl } from "./hexGit.js";

const COMMIT = "0123456789abcdef0123456789abcdef01234567";

describe("lockedRepositoryUrl", () => {
  it("removes what must not be published", () => {
    for (const [url, expected] of [
      [
        "https://user:secret@example.com/o/r.git?t=1",
        "https://example.com/o/r",
      ],
      ["git@github.com:o/r.git", "https://github.com/o/r"],
      ["git://github.com/o/r.git", "git://github.com/o/r"],
      [
        "git://user:secret@example.com:9418/o/r#x",
        "git://example.com:9418/o/r",
      ],
    ]) {
      assert.strictEqual(lockedRepositoryUrl(url), expected, url);
    }
  });

  it("gives nothing for local paths and malformed values", () => {
    for (const url of [
      "../r",
      "/srv/r",
      "file:///srv/r",
      "git://",
      "",
      1,
      {},
    ]) {
      assert.strictEqual(lockedRepositoryUrl(url), undefined, String(url));
    }
    assert.strictEqual(lockedRepositoryUrl(undefined), undefined);
  });
});

describe("hexGitComponent", () => {
  const url = "https://github.com/o/r.git";

  it("names the repository, the commit and the directory", () => {
    const vcsUrl = `git+https://github.com/o/r@${COMMIT}`;
    assert.deepStrictEqual(
      hexGitComponent({ name: "r", commit: COMMIT, url, subpath: "./a//b/" }),
      {
        name: "r",
        version: COMMIT,
        purl: `pkg:hex/r@${COMMIT}?vcs_url=${encodeURIComponent(vcsUrl).replaceAll("%3A", ":")}#a/b`,
        "bom-ref": `pkg:hex/r@${COMMIT}?vcs_url=${vcsUrl}#a/b`,
        externalReferences: [{ type: "vcs", url: "https://github.com/o/r" }],
      },
    );
  });

  it("states no version when the commit is unknown", () => {
    const component = hexGitComponent({ name: "r", url });
    assert.ok(!("version" in component));
    assert.strictEqual(
      component["bom-ref"],
      "pkg:hex/r?vcs_url=git+https://github.com/o/r",
    );
  });

  it("leaves out a directory that is not inside the repository", () => {
    for (const subpath of ["/a", "../a", "a/../../b", "C:\\a", ".", "", 1]) {
      const { purl } = hexGitComponent({ name: "r", url, subpath });
      assert.ok(!purl.includes("#"), String(subpath));
    }
  });

  it("does not claim a Hex package when the repository is unknown", () => {
    assert.deepStrictEqual(
      hexGitComponent({ name: "r", commit: COMMIT, url: "../r", subpath: "a" }),
      {
        name: "r",
        version: COMMIT,
        purl: `pkg:generic/r@${COMMIT}`,
        "bom-ref": `pkg:generic/r@${COMMIT}`,
      },
    );
  });
});
