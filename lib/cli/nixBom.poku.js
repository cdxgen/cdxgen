import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { validateBom } from "../validator/bomValidator.js";
import { createNixBom } from "./nativeBom.js";

const rev = "0123456789abcdef0123456789abcdef01234567";

const lockNode = (owner, repo, original = {}) => ({
  locked: {
    type: "github",
    owner,
    repo,
    rev,
    narHash: `sha256-${repo.padEnd(43, "A")}=`,
  },
  original: { type: "github", owner, repo, ...original },
});

const scanFlake = async (flakeNix, flakeLock) => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-nix-bom-"));
  try {
    if (flakeNix) {
      writeFileSync(join(dir, "flake.nix"), flakeNix);
    }
    if (flakeLock) {
      writeFileSync(join(dir, "flake.lock"), JSON.stringify(flakeLock));
    }
    const bomNSData = await createNixBom(dir, {
      multiProject: false,
      installDeps: false,
      specVersion: 1.7,
    });
    return bomNSData.bomJson;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

const scanProjects = async (files, specVersion = 1.7) => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-nix-projects-"));
  try {
    for (const [name, content] of Object.entries(files)) {
      const file = join(dir, name);
      mkdirSync(join(file, ".."), { recursive: true });
      writeFileSync(
        file,
        typeof content === "string" ? content : JSON.stringify(content),
      );
    }
    const bomNSData = await createNixBom(dir, {
      multiProject: true,
      installDeps: false,
      specVersion,
    });
    return bomNSData.bomJson;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

const danglingRefs = (bomJson) => {
  const known = new Set([
    bomJson.metadata?.component?.["bom-ref"],
    ...(bomJson.components || []).map((c) => c["bom-ref"]),
  ]);
  return (bomJson.dependencies || []).flatMap((dep) =>
    [dep.ref, ...(dep.dependsOn || [])].filter((ref) => !known.has(ref)),
  );
};

describe("createNixBom() with flake.nix and flake.lock", () => {
  const flakeNix = `{
  inputs = {
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";
    flake-utils = { flake = false; url = "github:numtide/flake-utils"; };
    local.url = "path:./local";
    unlocked.url = "github:o/unlocked/v2";
  };
  outputs = { self, ... }: {};
}`;
  const flakeLock = {
    nodes: {
      "flake-utils": lockNode("numtide", "flake-utils"),
      nixpkgs: lockNode("NixOS", "nixpkgs", { ref: "nixos-24.11" }),
      "rust-overlay": lockNode("oxalica", "rust-overlay"),
      local: { locked: { type: "path", path: "./local" } },
      root: {
        inputs: {
          "flake-utils": "flake-utils",
          nixpkgs: "nixpkgs",
          "rust-overlay": "rust-overlay",
          local: "local",
        },
      },
    },
    root: "root",
    version: 7,
  };

  it("makes one component per input, from the locked node", async () => {
    const bom = await scanFlake(flakeNix, flakeLock);
    const names = bom.components.map((c) => c.name).sort();
    assert.deepStrictEqual(names, [
      "flake-utils",
      "local",
      "nixpkgs",
      "rust-overlay",
      "unlocked",
    ]);
    const byName = Object.fromEntries(bom.components.map((c) => [c.name, c]));
    assert.deepStrictEqual(
      byName.nixpkgs.purl,
      `pkg:github/nixos/nixpkgs@${rev}`,
    );
    assert.deepStrictEqual(byName.nixpkgs["bom-ref"], byName.nixpkgs.purl);
    const props = (component, name) =>
      (component.properties || [])
        .filter((p) => p.name === name)
        .map((p) => p.value);
    // what flake.nix says rides on the locked component
    assert.deepStrictEqual(props(byName.nixpkgs, "cdx:nix:input_url"), [
      "github:NixOS/nixpkgs/nixos-24.11",
    ]);
    assert.deepStrictEqual(props(byName.nixpkgs, "cdx:nix:nar_hash"), [
      `sha256-${"nixpkgs".padEnd(43, "A")}=`,
    ]);
    assert.deepStrictEqual(props(byName.nixpkgs, "cdx:nix:followedBy"), []);
    assert.deepStrictEqual(props(byName["flake-utils"], "cdx:nix:flake"), [
      "false",
    ]);
    assert.deepStrictEqual(
      props(byName["rust-overlay"], "cdx:nix:inputFollows"),
      ["nixpkgs=nixpkgs"],
    );
    // an input that only flake.nix knows keeps its own purl
    assert.deepStrictEqual(byName.unlocked.purl, "pkg:github/o/unlocked@v2");
    assert.deepStrictEqual(byName.local.purl, "pkg:generic/local@latest");
  });

  it("links the parent to every input once, without dangling refs", async () => {
    const bom = await scanFlake(flakeNix, flakeLock);
    assert.deepStrictEqual(danglingRefs(bom), []);
    const rootEdges = bom.dependencies.filter(
      (dep) => dep.ref === bom.metadata.component["bom-ref"],
    );
    assert.deepStrictEqual(rootEdges.length, 1);
    assert.deepStrictEqual(
      rootEdges[0].dependsOn.length,
      bom.components.length,
    );
  });

  it("works from flake.nix alone and from flake.lock alone", async () => {
    const nixOnly = await scanFlake(flakeNix, undefined);
    assert.deepStrictEqual(danglingRefs(nixOnly), []);
    assert.ok(
      nixOnly.components.some(
        (c) => c.purl === "pkg:github/nixos/nixpkgs@nixos-24.11",
      ),
    );
    assert.deepStrictEqual(
      nixOnly.dependencies.find(
        (d) => d.ref === nixOnly.metadata.component["bom-ref"],
      ).dependsOn.length,
      5,
    );
    const lockOnly = await scanFlake(undefined, flakeLock);
    assert.deepStrictEqual(danglingRefs(lockOnly), []);
    assert.deepStrictEqual(lockOnly.components.length, 4);
  });

  it("matches an input to its lock node through the lock mapping", async () => {
    const renamed = {
      nodes: {
        nixpkgs_2: lockNode("NixOS", "nixpkgs"),
        root: { inputs: { nixpkgs: "nixpkgs_2" } },
      },
      root: "root",
      version: 7,
    };
    const bom = await scanFlake(
      `{ inputs.nixpkgs.url = "github:NixOS/nixpkgs"; }`,
      renamed,
    );
    assert.deepStrictEqual(bom.components.length, 1);
    assert.deepStrictEqual(
      bom.components[0].purl,
      `pkg:github/nixos/nixpkgs@${rev}`,
    );
    assert.deepStrictEqual(danglingRefs(bom), []);
  });
});

const sha = (character) => character.repeat(40);
const ghNode = (owner, repo, character, extra = {}) => ({
  locked: { type: "github", owner, repo, rev: sha(character), ...extra },
  original: { type: "github", owner, repo },
});
const propValues = (component, name) =>
  (component.properties || [])
    .filter((p) => p.name === name)
    .map((p) => p.value);

describe("createNixBom() with a stale flake.lock", () => {
  const staleLock = {
    nodes: {
      nixpkgs: ghNode("NixOS", "nixpkgs", "a"),
      systems: ghNode("nix-systems", "default", "b"),
      fu: {
        inputs: { systems: "systems" },
        ...ghNode("numtide", "flake-utils", "c"),
      },
      root: { inputs: { nixpkgs: "nixpkgs", fu: "fu" } },
    },
    root: "root",
    version: 7,
  };
  const staleNix = `{ inputs = {
    systems.url = "github:o/mysystems/v2";
    nixpkgs.url = "github:NixOS/nixpkgs";
    newone.url = "github:o/new";
  }; outputs = _: {}; }`;

  it("never takes a transitive node for an input the lock does not name", async () => {
    const bom = await scanFlake(staleNix, staleLock);
    const purls = bom.components.map((c) => c.purl).sort();
    assert.ok(purls.includes("pkg:github/o/mysystems@v2"));
    assert.ok(purls.includes(`pkg:github/nix-systems/default@${sha("b")}`));
    assert.ok(purls.includes("pkg:github/o/new"));
    // the transitive node is a component of its own, reached through fu
    const transitive = bom.components.find(
      (c) => c.purl === `pkg:github/nix-systems/default@${sha("b")}`,
    );
    assert.deepStrictEqual(propValues(transitive, "cdx:nix:inputName"), []);
    assert.deepStrictEqual(danglingRefs(bom), []);
  });

  it("links the transitive node from the node that uses it", async () => {
    const bom = await scanFlake(staleNix, staleLock);
    const fu = bom.components.find((c) => c.name === "fu");
    const edge = bom.dependencies.find((d) => d.ref === fu["bom-ref"]);
    assert.deepStrictEqual(edge.dependsOn, [
      `pkg:github/nix-systems/default@${sha("b")}`,
    ]);
  });
});

describe("createNixBom() with several projects", () => {
  const files = {
    "p1/flake.nix": `{ inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11"; }`,
    "p1/flake.lock": {
      nodes: {
        nixpkgs: ghNode("NixOS", "nixpkgs", "a"),
        root: { inputs: { nixpkgs: "nixpkgs" } },
      },
      root: "root",
      version: 7,
    },
    "p2/flake.nix": `{ inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11"; }`,
    "p2/flake.lock": {
      nodes: {
        nixpkgs: ghNode("NixOS", "nixpkgs", "b"),
        root: { inputs: { nixpkgs: "nixpkgs" } },
      },
      root: "root",
      version: 7,
    },
    "p3/flake.nix": `{ inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11"; }`,
  };

  it("matches each flake.nix only with the flake.lock of its own directory", async () => {
    const bom = await scanProjects(files);
    const purls = bom.components.map((c) => c.purl).sort();
    assert.deepStrictEqual(purls, [
      `pkg:github/nixos/nixpkgs@${sha("a")}`,
      `pkg:github/nixos/nixpkgs@${sha("b")}`,
      "pkg:github/nixos/nixpkgs@nixos-24.11",
    ]);
    assert.deepStrictEqual(danglingRefs(bom), []);
    const rootEdge = bom.dependencies.find(
      (d) => d.ref === bom.metadata.component["bom-ref"],
    );
    assert.deepStrictEqual([...rootEdge.dependsOn].sort(), purls);
  });
});

describe("createNixBom() with inputs that share a repository", () => {
  const nix = `{ inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";
    nixpkgs-stable.url = "github:NixOS/nixpkgs/nixos-24.11";
    other.url = "github:o/other";
    other2.url = "git+https://github.com/o/other.git";
  }; }`;

  it("records the name of every input that became the component", async () => {
    const bom = await scanFlake(nix, undefined);
    const nixpkgs = bom.components.find(
      (c) => c.purl === "pkg:github/nixos/nixpkgs@nixos-24.11",
    );
    assert.deepStrictEqual(propValues(nixpkgs, "cdx:nix:inputName").sort(), [
      "nixpkgs",
      "nixpkgs-stable",
    ]);
    const other = bom.components.find((c) => c.purl === "pkg:github/o/other");
    assert.deepStrictEqual(propValues(other, "cdx:nix:inputName").sort(), [
      "other",
      "other2",
    ]);
  });

  it("carries the input names over to the locked component", async () => {
    const bom = await scanFlake(nix, {
      nodes: {
        nixpkgs: ghNode("NixOS", "nixpkgs", "a"),
        nixpkgs_2: ghNode("NixOS", "nixpkgs", "a"),
        other: ghNode("o", "other", "d"),
        root: {
          inputs: {
            nixpkgs: "nixpkgs",
            "nixpkgs-stable": "nixpkgs_2",
            other: "other",
            other2: "other",
          },
        },
      },
      root: "root",
      version: 7,
    });
    const nixpkgs = bom.components.find(
      (c) => c.purl === `pkg:github/nixos/nixpkgs@${sha("a")}`,
    );
    assert.deepStrictEqual(propValues(nixpkgs, "cdx:nix:inputName").sort(), [
      "nixpkgs",
      "nixpkgs-stable",
    ]);
    const other = bom.components.find(
      (c) => c.purl === `pkg:github/o/other@${sha("d")}`,
    );
    assert.deepStrictEqual(propValues(other, "cdx:nix:inputName").sort(), [
      "other",
      "other2",
    ]);
    assert.deepStrictEqual(danglingRefs(bom), []);
  });
});

describe("createNixBom() makes a valid BOM", () => {
  const files = {
    "flake.nix": `{ inputs = {
      nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";
      rust-overlay = { url = "github:oxalica/rust-overlay"; inputs.nixpkgs.follows = "nixpkgs"; };
      gl.url = "gitlab:foo/bar";
      ghe.url = "github:o/ent?host=ghe.example.com";
      local.url = "path:./local";
    }; }`,
    "flake.lock": {
      nodes: {
        nixpkgs: ghNode("NixOS", "nixpkgs", "a"),
        "rust-overlay": {
          inputs: { nixpkgs: ["nixpkgs"] },
          ...ghNode("oxalica", "rust-overlay", "b"),
        },
        gl: {
          locked: { type: "gitlab", owner: "foo", repo: "bar", rev: sha("c") },
        },
        ghe: ghNode("o", "ent", "d", { host: "ghe.example.com" }),
        local: { locked: { type: "path", path: "./local" } },
        root: {
          inputs: {
            nixpkgs: "nixpkgs",
            "rust-overlay": "rust-overlay",
            gl: "gl",
            ghe: "ghe",
            local: "local",
          },
        },
      },
      root: "root",
      version: 7,
    },
  };

  for (const specVersion of [1.6, 1.7]) {
    it(`has no dangling refs and validates against ${specVersion}`, async () => {
      const bom = await scanProjects(files, specVersion);
      assert.deepStrictEqual(danglingRefs(bom), []);
      assert.ok(await validateBom(bom));
      const ref = (name) =>
        bom.components.find((c) => c.name === name)["bom-ref"];
      const edge = bom.dependencies.find((d) => d.ref === ref("rust-overlay"));
      assert.deepStrictEqual(edge.dependsOn, [ref("nixpkgs")]);
      // every locked node the root reaches has an incoming edge
      const targets = new Set(
        bom.dependencies.flatMap((d) => d.dependsOn || []),
      );
      for (const component of bom.components) {
        assert.ok(targets.has(component["bom-ref"]), component.name);
      }
    });
  }
});

const uniqueRefs = (bom) => {
  const refs = bom.components.map((c) => c["bom-ref"]);
  return new Set(refs).size === refs.length;
};
const uniqueDependencyRefs = (bom) => {
  const refs = bom.dependencies.map((d) => d.ref);
  return new Set(refs).size === refs.length;
};

describe("createNixBom() with lock nodes that share a repository and revision", () => {
  const shared = {
    nodes: {
      fu: {
        inputs: { systems: "systems" },
        ...ghNode("numtide", "flake-utils", "1"),
      },
      fu_2: {
        inputs: { systems: "systems_2" },
        ...ghNode("numtide", "flake-utils", "1"),
      },
      systems: ghNode("nix-systems", "default", "2"),
      systems_2: ghNode("nix-systems", "default", "2"),
      root: { inputs: { fu: "fu", other: "fu_2" } },
    },
    root: "root",
    version: 7,
  };

  for (const specVersion of [1.6, 1.7]) {
    it(`has one component and one dependency entry per ref (${specVersion})`, async () => {
      const bom = await scanProjects({ "flake.lock": shared }, specVersion);
      assert.deepStrictEqual(bom.components.length, 2);
      assert.ok(uniqueRefs(bom));
      assert.ok(uniqueDependencyRefs(bom));
      assert.deepStrictEqual(danglingRefs(bom), []);
      assert.ok(await validateBom(bom));
      const fu = bom.components.find((c) => c.name === "fu");
      assert.deepStrictEqual(propValues(fu, "cdx:nix:inputName").sort(), [
        "fu",
        "other",
      ]);
      const edge = bom.dependencies.find((d) => d.ref === fu["bom-ref"]);
      assert.deepStrictEqual(edge.dependsOn, [
        `pkg:github/nix-systems/default@${sha("2")}`,
      ]);
    });
  }

  it("merges the entries of nodes that share a ref and have different inputs", async () => {
    const bom = await scanProjects({
      "flake.lock": {
        nodes: {
          a: { inputs: { x: "x" }, ...ghNode("o", "r", "1") },
          a_2: { inputs: { y: "y" }, ...ghNode("o", "r", "1") },
          x: ghNode("o", "x", "2"),
          y: ghNode("o", "y", "3"),
          root: { inputs: { a: "a", b: "a_2" } },
        },
        root: "root",
        version: 7,
      },
    });
    const a = bom.components.find((c) => c.name === "a");
    const edge = bom.dependencies.find((d) => d.ref === a["bom-ref"]);
    assert.deepStrictEqual(
      [...edge.dependsOn].sort(),
      [`pkg:github/o/x@${sha("2")}`, `pkg:github/o/y@${sha("3")}`].sort(),
    );
    assert.ok(uniqueDependencyRefs(bom));
  });

  it("makes a valid BOM from a scan of two directories with the same lock", async () => {
    const bom = await scanProjects({
      "one/flake.lock": shared,
      "two/flake.lock": shared,
    });
    assert.deepStrictEqual(bom.components.length, 2);
    assert.ok(uniqueRefs(bom));
    assert.ok(uniqueDependencyRefs(bom));
    assert.ok(await validateBom(bom));
  });
});

describe("createNixBom() with an input that names no repository", () => {
  it("merges a registry id with the node the lock names for it", async () => {
    const bom = await scanFlake(
      `{ inputs.nixpkgs.url = "nixpkgs/nixos-unstable"; inputs.local.url = "path:./local"; }`,
      {
        nodes: {
          nixpkgs: ghNode("NixOS", "nixpkgs", "a"),
          local: { locked: { type: "path", path: "./local" } },
          root: { inputs: { nixpkgs: "nixpkgs", local: "local" } },
        },
        root: "root",
        version: 7,
      },
    );
    assert.deepStrictEqual(bom.components.map((c) => c.purl).sort(), [
      "pkg:generic/local@latest",
      `pkg:github/nixos/nixpkgs@${sha("a")}`,
    ]);
    const nixpkgs = bom.components.find((c) => c.name === "nixpkgs");
    assert.deepStrictEqual(propValues(nixpkgs, "cdx:nix:input_url"), [
      "nixpkgs/nixos-unstable",
    ]);
    assert.deepStrictEqual(propValues(nixpkgs, "cdx:nix:inputName"), [
      "nixpkgs",
    ]);
  });
});

describe("createNixBom() with inputs that name a repository by its locator", () => {
  const flakeNix = `{
  inputs.foo.url = "gitlab:o/foo";
  inputs.bar.url = "git+https://git.example.com/o/bar?ref=main";
  inputs.baz.url = "path:./baz";
  inputs.tb.url = "https://example.com/tb.tar.gz";
  inputs.sh.url = "sourcehut:~me/sh";
  outputs = _: {};
}`;
  const flakeLock = {
    nodes: {
      foo_2: { locked: { type: "gitlab", owner: "o", repo: "foo", rev } },
      bar_2: {
        locked: {
          type: "git",
          url: "https://git.example.com/o/bar",
          rev,
          ref: "main",
        },
      },
      baz_3: { locked: { type: "path", path: "./baz" } },
      tb_2: {
        locked: {
          type: "tarball",
          url: "https://example.com/tb.tar.gz",
          narHash: `sha256-${"a".padEnd(43, "A")}=`,
        },
      },
      sh_2: {
        locked: { type: "sourcehut", owner: "~me", repo: "sh", rev },
      },
      root: {
        inputs: {
          foo: "foo_2",
          bar: "bar_2",
          baz: "baz_3",
          tb: "tb_2",
          sh: "sh_2",
        },
      },
    },
    root: "root",
    version: 7,
  };

  for (const specVersion of [1.6, 1.7]) {
    it(`merges an input with the lock node of another name (${specVersion})`, async () => {
      const bom = await scanProjects(
        { "flake.nix": flakeNix, "flake.lock": flakeLock },
        specVersion,
      );
      assert.deepStrictEqual(bom.components.length, 5);
      const names = bom.components.flatMap((c) =>
        propValues(c, "cdx:nix:inputName"),
      );
      assert.deepStrictEqual(names.sort(), ["bar", "baz", "foo", "sh", "tb"]);
      assert.ok(uniqueRefs(bom));
      assert.ok(uniqueDependencyRefs(bom));
      assert.deepStrictEqual(danglingRefs(bom), []);
      assert.ok(await validateBom(bom));
    });
  }

  it("gives every component a dependency entry, empty for a leaf", async () => {
    const bom = await scanProjects({
      "flake.nix": flakeNix,
      "flake.lock": flakeLock,
    });
    const entries = new Map(bom.dependencies.map((d) => [d.ref, d.dependsOn]));
    for (const component of bom.components) {
      assert.ok(entries.has(component["bom-ref"]), component["bom-ref"]);
    }
    const foo = bom.components.find((c) =>
      propValues(c, "cdx:nix:inputName").includes("foo"),
    );
    assert.deepStrictEqual(entries.get(foo["bom-ref"]), []);
  });
});

describe("createNixBom() compares the sources of inputs and lock nodes", () => {
  const lockOf = (nodes, inputs) => ({
    nodes: { ...nodes, root: { inputs } },
    root: "root",
    version: 7,
  });
  const names = (bom) =>
    bom.components.flatMap((c) => propValues(c, "cdx:nix:inputName")).sort();

  it("merges inputs whose ref holds an @", async () => {
    const bom = await scanProjects({
      "flake.nix": `{
  inputs.a.url = "git+https://git.example.com/o/r?ref=pkg@1.0.0";
  inputs.b.url = "gitlab:o/g?ref=rel@2";
  inputs.c.url = "git+https://git.example.com/o/plain?ref=main";
  outputs = _: {};
}`,
      "flake.lock": lockOf(
        {
          a_2: {
            locked: {
              type: "git",
              url: "https://git.example.com/o/r",
              rev,
              ref: "pkg@1.0.0",
            },
          },
          b_2: {
            locked: {
              type: "gitlab",
              owner: "o",
              repo: "g",
              rev,
              ref: "rel@2",
            },
          },
          c_2: {
            locked: {
              type: "git",
              url: "https://git.example.com/o/plain",
              rev,
              ref: "main",
            },
          },
        },
        { a: "a_2", b: "b_2", c: "c_2" },
      ),
    });
    assert.deepStrictEqual(bom.components.length, 3);
    assert.deepStrictEqual(names(bom), ["a", "b", "c"]);
    assert.ok(await validateBom(bom));
  });

  it("keeps an input apart from a lock node that holds another archive, file or directory", async () => {
    const bom = await scanProjects({
      "flake.nix": `{
  inputs.tb.url = "https://releases.example.com/proj-b/2.0/proj-b.tar.gz";
  inputs.fl.url = "file+https://releases.example.com/schema-new.json";
  inputs.d.url = "git+https://git.example.com/o/mono?dir=pkg-b";
  inputs.same.url = "https://releases.example.com/same.tar.gz";
  outputs = _: {};
}`,
      "flake.lock": lockOf(
        {
          tb: {
            locked: {
              type: "tarball",
              url: "https://releases.example.com/proj-a/1.0/proj-a.tar.gz",
              narHash: `sha256-${"a".padEnd(43, "A")}=`,
            },
          },
          fl: {
            locked: {
              type: "file",
              url: "https://releases.example.com/schema-old.json",
              narHash: `sha256-${"a".padEnd(43, "A")}=`,
            },
          },
          d: {
            locked: {
              type: "git",
              url: "https://git.example.com/o/mono",
              dir: "pkg-a",
              rev,
            },
          },
          same: {
            locked: {
              type: "tarball",
              url: "https://releases.example.com/same.tar.gz",
              narHash: `sha256-${"a".padEnd(43, "A")}=`,
            },
          },
        },
        { tb: "tb", fl: "fl", d: "d", same: "same" },
      ),
    });
    // Three stale inputs and their nodes are two components each, and the
    // input that the lock file still holds is one.
    assert.deepStrictEqual(bom.components.length, 7);
    assert.deepStrictEqual(
      propValues(
        bom.components.find((c) => c.name === "same"),
        "cdx:nix:inputName",
      ),
      ["same"],
    );
    assert.ok(await validateBom(bom));
  });
});

describe("cdxgen -t nix keeps the documented parameters of an input reference", () => {
  it("writes dir, host, narHash and ref whole and drops the rest", () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-nix-cli-"));
    try {
      writeFileSync(
        join(dir, "flake.nix"),
        `{
  inputs.a.url = "git+https://h.example.com/o/a?ref=pkg%401.0.0&dir=sub&host=x.example.com&narHash=sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=&pass=SECRETP&access_token=SECRETT";
  inputs.b.url = "github:o/b?dir=x/y&user=SECRETU&pw=SECRETW";
  inputs.c.url = "path:./c?user=SECRETQ8&pw=SECRETQ9";
  inputs.d.url = "https://example.com/m.tar.gz?narHash=sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=&dir=x#SECRETF";
  inputs.e.url = "github:o/e?host=user:SECRETH@ghe.example.com&ref=v1.0+build";
  outputs = _: {};
}`,
      );
      const out = join(dir, "bom.json");
      const result = spawnSync(
        process.execPath,
        [
          join(process.cwd(), "bin", "cdxgen.js"),
          "-t",
          "nix",
          "--spec-version",
          "1.7",
          "-o",
          out,
          dir,
        ],
        { encoding: "utf-8", cwd: dir },
      );
      assert.strictEqual(result.status, 0, result.stderr || result.stdout);
      const text = readFileSync(out, "utf-8");
      assert.ok(!/SECRET[A-Z]/.test(text));
      const bom = JSON.parse(text);
      const reference = (name) =>
        bom.components
          .find((c) => propValues(c, "cdx:nix:inputName").includes(name))
          .properties.find((p) => p.name === "cdx:nix:input_url").value;
      assert.deepStrictEqual(
        reference("a"),
        "git+https://h.example.com/o/a?ref=pkg%401.0.0&dir=sub&host=x.example.com&narHash=sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D",
      );
      assert.deepStrictEqual(reference("b"), "github:o/b?dir=x%2Fy");
      assert.deepStrictEqual(reference("c"), "path:./c");
      assert.deepStrictEqual(
        reference("d"),
        "https://example.com/m.tar.gz?narHash=sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D&dir=x",
      );
      assert.deepStrictEqual(reference("e"), "github:o/e?ref=v1.0%2Bbuild");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("createNixBom() with locks that resolved an input through a redirect", () => {
  const lockOf = (nodes, inputs) => ({
    nodes: { ...nodes, root: { inputs } },
    root: "root",
    version: 7,
  });
  const names = (bom) =>
    bom.components.flatMap((c) => propValues(c, "cdx:nix:inputName")).sort();

  it("merges a tarball input with the node whose original is that input", async () => {
    const bom = await scanProjects({
      "flake.nix": `{
  inputs.nx.url = "https://channels.nixos.org/nixos-24.11/nixexprs.tar.xz";
  inputs.hub.url = "https://flakehub.com/f/NixOS/nixpkgs/0.2411.*.tar.gz";
  inputs.stale.url = "https://channels.nixos.org/nixos-25.05/nixexprs.tar.xz";
  outputs = _: {};
}`,
      "flake.lock": lockOf(
        {
          nx: {
            locked: {
              type: "tarball",
              url: "https://releases.nixos.org/nixos/24.11/nixos-24.11.1/nixexprs.tar.xz",
              narHash: `sha256-${"aaa".padEnd(43, "A")}=`,
              lastModified: 1,
            },
            original: {
              type: "tarball",
              url: "https://channels.nixos.org/nixos-24.11/nixexprs.tar.xz",
            },
          },
          hub: {
            locked: {
              type: "tarball",
              url: "https://api.flakehub.com/f/pinned/NixOS/nixpkgs/0.2411.717068%2Brev-abc/0193-xyz/source.tar.gz",
              narHash: `sha256-${"bbb".padEnd(43, "A")}=`,
            },
            original: {
              type: "tarball",
              url: "https://flakehub.com/f/NixOS/nixpkgs/0.2411.*.tar.gz",
            },
          },
          stale: {
            locked: {
              type: "tarball",
              url: "https://releases.nixos.org/nixos/24.11/nixos-24.11.1/nixexprs.tar.xz",
              narHash: `sha256-${"aaa".padEnd(43, "A")}=`,
            },
            original: {
              type: "tarball",
              url: "https://channels.nixos.org/nixos-24.11/nixexprs.tar.xz",
            },
          },
        },
        { nx: "nx", hub: "hub", stale: "stale" },
      ),
    });
    // nx and hub are one component each. The third input changed after the
    // lock was written, so it stays apart from its node.
    assert.deepStrictEqual(names(bom), ["hub", "nx", "stale", "stale"]);
    assert.ok(await validateBom(bom));
  });

  it("treats a default port as no port and folds case only on known hosts", async () => {
    const bom = await scanProjects({
      "flake.nix": `{
  inputs.a.url = "git+ssh://git@h.example.com:22/o/r";
  inputs.b.url = "git://h.example.com:9418/o/q";
  inputs.c.url = "git+https://h.example.com/o/Mixed";
  inputs.d.url = "git+https://github.com.example.net/o/Same";
  outputs = _: {};
}`,
      "flake.lock": lockOf(
        {
          a: {
            locked: { type: "git", url: "ssh://git@h.example.com/o/r", rev },
          },
          b: { locked: { type: "git", url: "git://h.example.com/o/q", rev } },
          c: {
            locked: { type: "git", url: "https://h.example.com/o/mixed", rev },
          },
          d: {
            locked: {
              type: "git",
              url: "https://github.com.example.net/o/Same",
              rev,
            },
          },
        },
        { a: "a", b: "b", c: "c", d: "d" },
      ),
    });
    // a, b and d are merged, c is another repository on a host that keeps case.
    assert.deepStrictEqual(names(bom), ["a", "b", "c", "c", "d"]);
  });

  it("makes a valid BOM from a ref that holds the text %40", async () => {
    const bom = await scanProjects({
      "flake.nix": `{
  inputs.v1.url = "git+https://h.example.com/o/r?ref=a%2540b";
  outputs = _: {};
}`,
    });
    assert.ok(await validateBom(bom));
    assert.deepStrictEqual(bom.components[0].version, "a%40b");
  });

  it("keeps a token out of the input_url, download_url, purl, bom-ref and version", async () => {
    const token = `ghp_${"a".repeat(36)}`;
    const bom = await scanProjects({
      "flake.nix": `{
  inputs.a.url = "https://h.example.com/${token}.tar.gz";
  inputs.b.url = "github:o/r?ref=v-${token}-x";
  inputs.c.url = "https://h.example.com/AKIAABCDEFGHIJKLMNOP.zip";
  outputs = _: {};
}`,
    });
    const text = JSON.stringify(bom);
    assert.ok(!text.includes(token));
    assert.ok(!text.includes("AKIAABCDEFGHIJKLMNOP"));
    assert.ok(await validateBom(bom));
    assert.strictEqual(bom.components.length, 3);
  });
});
