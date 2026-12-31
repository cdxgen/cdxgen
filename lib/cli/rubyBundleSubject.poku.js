/**
 * How a scan names a project that keeps a Ruby bundle below its root. Every
 * test scans a small tree written to a temporary directory.
 */
import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { createBom } from "./index.js";

const APP = "pkg:npm/@acme/acme@1.2.3";
const GEM = "pkg:gem/ruby_ast_gen@2.1.2";

const BUNDLE = "node_modules/tool/plugins/rubyastgen/Gemfile.lock";
const COPY = "node_modules/.store/tool/plugins/rubyastgen/Gemfile.lock";

const npmFiles = {
  "package.json": JSON.stringify({
    name: "@acme/acme",
    version: "1.2.3",
    dependencies: { ms: "2.1.3" },
  }),
  "package-lock.json": JSON.stringify({
    name: "@acme/acme",
    version: "1.2.3",
    lockfileVersion: 3,
    packages: {
      "": {
        name: "@acme/acme",
        version: "1.2.3",
        dependencies: { ms: "2.1.3" },
      },
      "node_modules/ms": { version: "2.1.3" },
    },
  }),
};

const gemLock = `GIT
  remote: https://github.com/appthreat/ruby_ast_gen.git
  revision: 610f4987c29151e8be751e4dcddc557d18f3e1fd
  specs:
    ruby_ast_gen (2.1.2)

GEM
  remote: https://rubygems.org/
  specs:
    ast (2.4.3)
    parser (3.3.14.0)
      ast (~> 2.4.1)

PLATFORMS
  ruby

DEPENDENCIES
  parser (~> 3.3.14.0)
  ruby_ast_gen!
`;

/** Scans a tree of the given files in a directory with the given name. */
const scan = async (directory, files, projectType, options = {}) => {
  const top = mkdtempSync(join(realpathSync(tmpdir()), "cdxgen-bundle-"));
  const root = join(top, directory);
  try {
    for (const [file, content] of Object.entries(files)) {
      const target = join(root, ...file.split("/"));
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, content);
    }
    const { bomJson } = await createBom(root, {
      projectType,
      // the command line always names the project after its directory
      projectName: directory,
      multiProject: true,
      installDeps: false,
      specVersion: 1.7,
      ...options,
    });
    const subject = bomJson.metadata.component;
    const children = subject.components || [];
    const edges = Object.fromEntries(
      bomJson.dependencies.map((d) => [d.ref, d.dependsOn || []]),
    );
    const known = new Set(
      [subject, ...children, ...bomJson.components].map((c) => c["bom-ref"]),
    );
    // A project named by the options can leave refs that only the
    // post-processing of the command line removes.
    if (!options.projectGroup && !options.projectVersion) {
      for (const ref of Object.entries(edges).flat(2)) {
        assert.ok(known.has(ref), `${ref} is not in the BOM`);
      }
    }
    return {
      subject: subject["bom-ref"],
      children,
      childRefs: children.map((c) => c["bom-ref"]),
      refs: bomJson.components.map((c) => c["bom-ref"]),
      edges,
    };
  } finally {
    rmSync(top, { recursive: true, force: true });
  }
};

await describe("a Ruby bundle below the root of an npm project", async () => {
  await it("is named after the gem its directory is called after", async () => {
    for (const directory of ["acme", "other"]) {
      const { subject, children, childRefs, refs, edges } = await scan(
        directory,
        {
          ...npmFiles,
          [BUNDLE]: gemLock,
          [COPY]: gemLock,
        },
        ["js", "ruby"],
      );
      assert.strictEqual(subject, APP);
      assert.deepStrictEqual(childRefs, [GEM]);
      assert.ok(
        children[0].properties.some((p) => p.name === "cdx:gem:remoteRevision"),
      );
      assert.ok(edges[APP].includes(GEM));
      assert.ok(edges[GEM].includes("pkg:gem/parser@3.3.14.0"));
      assert.ok(refs.includes("pkg:gem/ast@2.4.3"));
    }
  });

  await it("does not take the name of a git gem it only depends on", async () => {
    const transitive = gemLock.replace("  ruby_ast_gen!\n", "");
    const registry = gemLock
      .replace(/GIT[\s\S]*?\n\n/, "")
      .replace(
        "    ast (2.4.3)\n",
        "    ast (2.4.3)\n    ruby_ast_gen (2.1.2)\n",
      )
      .replace("ruby_ast_gen!", "ruby_ast_gen");
    const cases = {
      "another directory name": {
        "node_modules/tool/web/Gemfile.lock": gemLock,
      },
      "outside node_modules": { "examples/rubyastgen/Gemfile.lock": gemLock },
      "a second bundle": {
        [BUNDLE]: gemLock,
        "node_modules/tool/web/Gemfile.lock": gemLock,
      },
      "a bundle of the project": {
        [BUNDLE]: gemLock,
        "rubyastgen/Gemfile.lock": gemLock,
      },
      "not a direct dependency": { [BUNDLE]: transitive },
      "from the registry": { [BUNDLE]: registry },
      "a Gemfile at the root": {
        [BUNDLE]: gemLock,
        Gemfile: 'source "https://rubygems.org"\n',
      },
    };
    for (const [name, files] of Object.entries(cases)) {
      // The directory is called like the npm package, so the Ruby builder and
      // package.json give the same name.
      const { subject, childRefs, refs } = await scan(
        "acme",
        { ...npmFiles, ...files },
        ["js", "ruby"],
      );
      assert.strictEqual(subject, APP, name);
      assert.deepStrictEqual(childRefs, ["pkg:gem/acme@latest"], name);
      assert.ok(refs.includes(GEM), name);
    }
  });

  await it("does not choose between two versions of the bundle", async () => {
    const { childRefs, refs } = await scan(
      "acme",
      {
        ...npmFiles,
        [BUNDLE]: gemLock,
        [COPY]: gemLock.replace("(2.1.2)", "(2.0.0)"),
      },
      ["js", "ruby"],
    );
    assert.deepStrictEqual(childRefs, ["pkg:gem/acme@latest"]);
    assert.ok(refs.includes(GEM));
    assert.ok(refs.includes("pkg:gem/ruby_ast_gen@2.0.0"));
  });

  await it("keeps the gem's own version when project options are given", async () => {
    for (const options of [
      { projectGroup: "@org" },
      { projectVersion: "14.0.0" },
      { projectName: "named", projectVersion: "9" },
    ]) {
      const { refs } = await scan(
        "acme",
        { ...npmFiles, [BUNDLE]: gemLock },
        ["js", "ruby"],
        options,
      );
      assert.ok(refs.includes(GEM), JSON.stringify(options));
    }
  });

  await it("does not replace an npm project of the same name", async () => {
    const files = Object.fromEntries(
      Object.entries(npmFiles).map(([file, content]) => [
        file,
        content.replaceAll("@acme/acme", "ruby_ast_gen"),
      ]),
    );
    const { subject, childRefs } = await scan(
      "work",
      { ...files, [BUNDLE]: gemLock },
      ["js", "ruby"],
    );
    assert.strictEqual(subject, "pkg:npm/ruby_ast_gen@1.2.3");
    assert.deepStrictEqual(childRefs, [GEM]);
  });

  await it("gives way when the parent is only named by the options", async () => {
    const { subject } = await scan(
      "acme",
      { ...npmFiles, "web/Gemfile.lock": gemLock },
      ["js", "ruby"],
      { projectGroup: "@acme", projectName: "acme", projectVersion: "1.2.3" },
    );
    assert.strictEqual(subject, APP);
  });

  await it("names the subject of a scan for Ruby alone", async () => {
    const { subject, edges } = await scan("work", { [BUNDLE]: gemLock }, [
      "ruby",
    ]);
    assert.strictEqual(subject, GEM);
    assert.ok(edges[GEM].includes("pkg:gem/parser@3.3.14.0"));
  });
});
