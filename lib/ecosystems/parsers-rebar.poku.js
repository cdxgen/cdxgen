import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { assert, describe, it } from "poku";

import { createErlangBom } from "../cli/nativeBom.js";
import { mixLockComponents } from "../parsers/mixLock.js";
import { parseErlangTerms, parseRebarLock } from "./parsers-rebar.js";

const SHA = "0123456789abcdef0123456789abcdef01234567";

/**
 * Parse lock text through a temporary file.
 *
 * @param {string} text Contents of a rebar.lock
 * @returns {object[]} Packages
 */
function parseText(text) {
  const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-rebar-"));
  try {
    const file = path.join(dir, "rebar.lock");
    writeFileSync(file, text);
    return parseRebarLock(file).pkgList;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Parse a lock that holds one dependency with the given source tuple.
 *
 * @param {string} source Erlang text of the source tuple
 * @returns {object} The package
 */
function parseSource(source) {
  const pkgList = parseText(`{"1.2.0",[{<<"dep">>,${source},0}]}.\n`);
  assert.strictEqual(pkgList.length, 1);
  return pkgList[0];
}

const byName = (pkgList, name) => pkgList.find((p) => p.name === name);
const origin = (pkg) =>
  pkg.properties.find((p) => p.name === "cdx:rebar:dependency").value;

describe("parseRebarLock", () => {
  // The lock is what rebar3 3.27.0 writes for the rebar.config next to it.
  const { pkgList } = parseRebarLock("./test/data/rebar-smoke/rebar.lock");

  it("reads Hex packages with the checksum of their tarball", () => {
    assert.deepStrictEqual(
      pkgList.map((p) => [p.name, p.version, origin(p)]),
      [
        ["cowboy", "2.10.0", "direct"],
        ["cowlib", "2.12.1", "transitive"],
        [
          "opentelemetry_api",
          "c1be48a790e9033a5bee678859523ebe1a69f8f5",
          "direct",
        ],
        ["quickrand", "2.0.7", "transitive"],
        ["ranch", "1.8.0", "transitive"],
        ["recon", "c2a76855be3a226a3148c0dfc21ce000b6186ef8", "direct"],
        ["uuid_erl", "2.0.7", "direct"],
      ],
    );
    const cowboy = byName(pkgList, "cowboy");
    assert.strictEqual(cowboy.purl, "pkg:hex/cowboy@2.10.0");
    assert.strictEqual(
      cowboy._integrity,
      "sha256-3afdccb7183cc6f143cb14d3cf51fa00e53db9ec80cdcd525482f5e99bc41d6b",
    );
  });

  it("reports the checksum that mix.lock parsing reports", () => {
    const [fromMix] = mixLockComponents(
      '  "cowboy": {:hex, :cowboy, "2.10.0", "ff9ffeff91dae4ae270dd975642997afe2a1179d94b1887863e43f681a203e26", [:make, :rebar3], [], "hexpm", "3afdccb7183cc6f143cb14d3cf51fa00e53db9ec80cdcd525482f5e99bc41d6b"},',
    );
    const fromRebar = byName(pkgList, "cowboy");
    assert.ok(fromMix._integrity);
    assert.strictEqual(fromRebar._integrity, fromMix._integrity);
  });

  it("names an aliased dependency after its Hex package", () => {
    const uuid = byName(pkgList, "uuid_erl");
    assert.strictEqual(uuid.purl, "pkg:hex/uuid_erl@2.0.7");
    assert.strictEqual(
      uuid._integrity,
      "sha256-4e4c5ca3461dc47c5e157ed42aa3981a053b7a186792af972a27b14a9489324e",
    );
  });

  it("looks checksums up by application name only", () => {
    const outer = "a".repeat(64);
    const [uuid] = parseText(
      `{"1.2.0",[{<<"uuid">>,{pkg,<<"uuid_erl">>,<<"2.0.7">>},0}]}.\n` +
        `[{pkg_hash_ext,[{<<"uuid_erl">>,<<"${outer}">>}]}].`,
    );
    assert.strictEqual(uuid._integrity, undefined);
  });

  it("names the repository of git and git_subdir dependencies", () => {
    const recon = byName(pkgList, "recon");
    assert.strictEqual(
      recon["bom-ref"],
      "pkg:hex/recon@c2a76855be3a226a3148c0dfc21ce000b6186ef8?vcs_url=git+https://github.com/ferd/recon@c2a76855be3a226a3148c0dfc21ce000b6186ef8",
    );
    assert.deepStrictEqual(recon.externalReferences, [
      { type: "vcs", url: "https://github.com/ferd/recon" },
    ]);
    const api = byName(pkgList, "opentelemetry_api");
    assert.strictEqual(
      api["bom-ref"],
      "pkg:hex/opentelemetry_api@c1be48a790e9033a5bee678859523ebe1a69f8f5?vcs_url=git+https://github.com/open-telemetry/opentelemetry-erlang@c1be48a790e9033a5bee678859523ebe1a69f8f5#apps/opentelemetry_api",
    );
    assert.strictEqual(recon._integrity, undefined);
  });

  it("reports no checksum when the lock has only the inner one", () => {
    const { pkgList } = parseRebarLock("./test/data/rebar-1.1.0/rebar.lock");
    assert.strictEqual(pkgList.length, 5);
    for (const pkg of pkgList) {
      assert.ok(pkg.purl.startsWith("pkg:hex/"));
      assert.strictEqual(pkg._integrity, undefined);
      assert.strictEqual(pkg.hashes, undefined);
    }
  });

  it("reads the bare dependency list of locks without checksums", () => {
    const { pkgList } = parseRebarLock(
      "./test/data/rebar-smoke/legacy/rebar.lock",
    );
    assert.strictEqual(pkgList.length, 2);
    assert.strictEqual(pkgList[0].purl, "pkg:hex/goldrush@0.1.9");
    assert.strictEqual(origin(pkgList[0]), "transitive");
    assert.ok(pkgList[1].purl.includes("vcs_url="));
    assert.deepStrictEqual(parseText("[].\n"), []);
    assert.deepStrictEqual(parseText(""), []);
  });

  it("reads a lock of a newer format version", () => {
    const [pkg] = parseText(
      '{"9.0.0",[{<<"a">>,{pkg,<<"a">>,<<"1.0.0">>,<<"new">>},0}]}.\n[{new,[]}].',
    );
    assert.strictEqual(pkg.purl, "pkg:hex/a@1.0.0");
  });

  it("does not present other checkouts as Hex packages", () => {
    // The shape rebar3 3.27.0 locks for a Mercurial dependency.
    const hg = parseSource(
      `{hg,"https://user:secret@hg.example.com/team/dep",{ref,"${SHA}"}}`,
    );
    assert.strictEqual(
      hg["bom-ref"],
      `pkg:generic/dep@${SHA}?vcs_url=hg+https://hg.example.com/team/dep@${SHA}`,
    );
    assert.deepStrictEqual(hg.externalReferences, [
      { type: "vcs", url: "https://hg.example.com/team/dep" },
    ]);
    const raw = parseSource(
      `{raw,"https://github.com/dzaima/CBQN.git",{mod_ref,git,{ref,"${SHA}"},[]}}`,
    );
    assert.strictEqual(
      raw["bom-ref"],
      `pkg:generic/dep@${SHA}?vcs_url=git+https://github.com/dzaima/CBQN@${SHA}`,
    );
    for (const source of [
      '{ex,<<"elixir">>,tag,<<"v1.18.1">>}',
      `{custom,{git,"https://example.com/a.git",{ref,"${SHA}"}}}`,
      '{git,"https://example.com/a.git",{branch,"main"}}',
      "undefined",
    ]) {
      const other = parseSource(source);
      assert.strictEqual(other.purl, "pkg:generic/dep");
      assert.strictEqual(other.version, undefined);
    }
  });

  it("leaves credentials and local paths out of the components", () => {
    for (const url of [
      "https://user:secret@example.com/team/dep.git?token=secret",
      "/home/secret/dep",
      "file:///home/secret/dep",
    ]) {
      for (const source of [
        `{git,"${url}",{ref,"${SHA}"}}`,
        `{git_subdir,"${url}",{ref,"${SHA}"},"apps/dep"}`,
        `{hg,"${url}",{ref,"${SHA}"}}`,
      ]) {
        const pkg = parseSource(source);
        assert.strictEqual(pkg.version, SHA);
        assert.ok(!JSON.stringify(pkg).includes("secret"), source);
      }
    }
  });

  it("keeps the directory of git_subdir inside the repository", () => {
    const subpath = (dir) =>
      parseSource(
        `{git_subdir,"https://example.com/a.git",{ref,"${SHA}"},"${dir}"}`,
      ).purl.split("#")[1];
    assert.strictEqual(subpath("apps/dep"), "apps/dep");
    assert.strictEqual(subpath("./apps//dep/"), "apps/dep");
    for (const dir of [".", "/apps/dep", "apps/../../dep"]) {
      assert.strictEqual(subpath(dir), undefined, dir);
    }
  });

  it("keeps two versions of one Hex package under different applications", () => {
    const pkgList = parseText(
      '[{<<"a">>,{pkg,<<"lib">>,<<"1.0.0">>},0},\n' +
        ' {<<"b">>,{pkg,<<"lib">>,<<"2.0.0">>},1},\n' +
        ' {<<"c">>,{pkg,<<"lib">>,<<"2.0.0">>},1}].',
    );
    assert.deepStrictEqual(
      pkgList.map((p) => p.purl),
      ["pkg:hex/lib@1.0.0", "pkg:hex/lib@2.0.0"],
    );
  });

  it("skips entries that are not dependencies", () => {
    const pkgList = parseText(
      '{"1.2.0",[{},[],7,{<<>>,{pkg,<<"x">>,<<"1">>},0},{<<"a">>,{pkg,<<"a">>,<<"1.0.0">>},0}]}.\n' +
        '[{pkg_hash_ext,[{},{<<"a">>,<<"short">>},7]},oops].',
    );
    assert.deepStrictEqual(
      pkgList.map((p) => [p.purl, p._integrity]),
      [["pkg:hex/a@1.0.0", undefined]],
    );
  });

  it("keeps the dependencies when the checksum term is cut short", () => {
    const pkgList = parseText(
      '{"1.2.0",[{<<"a">>,{pkg,<<"a">>,<<"1.0.0">>},0}]}.\n[{pkg_hash,[{<<"a',
    );
    assert.deepStrictEqual(
      pkgList.map((p) => p.purl),
      ["pkg:hex/a@1.0.0"],
    );
  });

  it("returns no packages for unreadable input", () => {
    const { pkgList } = parseRebarLock("./test/data/rebar-smoke/missing.lock");
    assert.deepStrictEqual(pkgList, []);
    assert.deepStrictEqual(parseText('{"1.2.0",[{<<"a">>,{pkg'), []);
    assert.deepStrictEqual(parseText("<<<<<<< HEAD\n[].\n"), []);
  });
});

describe("parseErlangTerms", () => {
  /**
   * Parse text and keep the message of the error that stops the reader.
   *
   * @param {string} text Erlang text
   * @returns {{terms: Array, error: string|undefined}} Outcome
   */
  const parse = (text) => {
    let error;
    const terms = parseErlangTerms(text, (e) => {
      error = e.message;
    });
    return { terms, error };
  };

  it("reads terms with comments and Windows line ends", () => {
    assert.deepStrictEqual(
      parse(
        "%% comment\r\n{\"1.2.0\", % more\r\n [a, 'b c', -1, 2]}.\r\n[].\r\n",
      ),
      { terms: [["1.2.0", ["a", "b c", -1, 2]], []], error: undefined },
    );
  });

  it("decodes escapes and every form of a binary", () => {
    assert.deepStrictEqual(
      parse(
        String.raw`["a\"b\\c\n\x{4e2d}\xe9\351", <<"é"/utf8>>, << "x" >>, <<195, 169>>, <<>>].`,
      ),
      { terms: [['a"b\\c\n中éé', "é", "x", "é", ""]], error: undefined },
    );
  });

  it("reports where a malformed text stops", () => {
    for (const text of [
      "[a",
      "[a b].",
      "{a}",
      '"open',
      "<<1:8>>.",
      "<<1,2",
      '<<"a">.',
      String.raw`"\x{ffffff}".`,
      "#{a => 1}.",
    ]) {
      assert.ok(parse(text).error, text);
    }
    assert.strictEqual(parse("{a}. [b").terms.length, 1);
  });

  it("stops at deep nesting", () => {
    assert.match(parse("[".repeat(1_000_000)).error, /nested too deeply/);
    const siblings = `[${Array(1000).fill("[[a]]").join(",")}].`;
    assert.strictEqual(parse(siblings).error, undefined);
  });
});

await describe("createErlangBom", async () => {
  await it("skips the locks of the dependencies that rebar3 fetches", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-rebar-"));
    const lock = (name) =>
      `[{<<"${name}">>,{pkg,<<"${name}">>,<<"1.0.0">>},0}].`;
    try {
      const fetched = path.join(dir, "_build", "default", "lib", "dep");
      mkdirSync(fetched, { recursive: true });
      writeFileSync(path.join(dir, "rebar.lock"), lock("dep"));
      writeFileSync(path.join(fetched, "rebar.lock"), lock("unused"));
      const { bomJson } = await createErlangBom(dir, { multiProject: true });
      assert.deepStrictEqual(
        bomJson.components.map((component) => component.purl),
        ["pkg:hex/dep@1.0.0"],
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
