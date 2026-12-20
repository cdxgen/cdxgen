import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { assert, describe, it } from "poku";

import { azurePipelinesParser } from "./azurePipelines.js";
import { circleCiParser } from "./circleCi.js";
import {
  appendCiParseFailureProperties,
  getCiParseFailures,
  recordCiParseFailure,
  resetCiParseFailures,
} from "./common.js";
import { githubActionsParser } from "./githubActions.js";
import { gitlabCiParser } from "./gitlabCi.js";
import { jenkinsParser } from "./jenkins.js";

const FILES = {
  jenkins: [
    "Jenkinsfile",
    "pipeline {\n  agent any\n  stages {\n    stage('Build') { steps { sh 'make' } }\n  }\n}\n",
  ],
  github: [
    ".github/workflows/ci.yml",
    "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
  ],
  gitlab: [".gitlab-ci.yml", "build:\n  script:\n    - make\n"],
  circle: [
    ".circleci/config.yml",
    "version: 2.1\njobs:\n  build:\n    docker:\n      - image: cimg/base:stable\n    steps:\n      - checkout\nworkflows:\n  main:\n    jobs:\n      - build\n",
  ],
  azure: [
    "azure-pipelines.yml",
    "trigger:\n  - main\npool:\n  vmImage: ubuntu-latest\nsteps:\n  - script: make\n",
  ],
};

const PARSERS = {
  jenkins: jenkinsParser,
  github: githubActionsParser,
  gitlab: gitlabCiParser,
  circle: circleCiParser,
  azure: azurePipelinesParser,
};

describe("CI parsers and links out of the scanned tree", () => {
  it("reads a link that stays inside the tree and skips one that leaves it", () => {
    if (process.platform === "win32") {
      return;
    }
    const work = mkdtempSync(path.join(tmpdir(), "cdxgen-ci-links-"));
    try {
      const outside = path.join(work, "outside");
      const repo = path.join(work, "repo");
      const inside = path.join(repo, "real");
      for (const [key, [name, text]] of Object.entries(FILES)) {
        for (const dir of [outside, inside, repo]) {
          mkdirSync(path.join(dir, key, path.dirname(name)), {
            recursive: true,
          });
        }
        writeFileSync(path.join(outside, key, name), text);
        writeFileSync(path.join(inside, key, name), text);
        const linkOut = path.join(repo, key, name);
        symlinkSync(path.join(outside, key, name), linkOut);
        const parser = PARSERS[key];
        const left = parser.parse([linkOut], {}, { rootDir: repo });
        assert.strictEqual(
          left.workflows.length,
          0,
          `${key}: a link out of the tree must not be read`,
        );
        const linkIn = path.join(repo, `${key}-in`, name);
        mkdirSync(path.dirname(linkIn), { recursive: true });
        symlinkSync(path.join(inside, key, name), linkIn);
        const stayed = parser.parse([linkIn], {}, { rootDir: repo });
        assert.ok(
          stayed.workflows.length > 0,
          `${key}: a link inside the tree is read`,
        );
      }
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});

describe("appendCiParseFailureProperties()", () => {
  function valuesFor(files) {
    resetCiParseFailures();
    try {
      for (const file of files) {
        recordCiParseFailure("github-actions", file, new Error("bad"));
      }
      const bom = appendCiParseFailureProperties(
        { metadata: {} },
        path.resolve("scan-root"),
      );
      return bom.metadata.properties.map((p) => p.value);
    } finally {
      resetCiParseFailures();
    }
  }

  it("names a failed file relative to the scan root", () => {
    assert.deepStrictEqual(
      valuesFor([path.resolve("scan-root", ".github", "workflows", "ci.yml")]),
      ["github-actions: .github/workflows/ci.yml"],
    );
    assert.strictEqual(getCiParseFailures().length, 0);
  });

  it("replaces control and bidirectional characters with U+FFFD", () => {
    const root = path.resolve("scan-root");
    const [value] = valuesFor([
      `${root}${path.sep}a\u001b[31mb\u202Ec\u2066d\u2028e.yml`,
    ]);
    assert.strictEqual(
      value,
      "github-actions: a\uFFFD[31mb\uFFFDc\uFFFDd\uFFFDe.yml",
    );
  });

  it("does not turn written-out escapes into anything else", () => {
    // A backslash is a separator on Windows, and a name with an escape
    // character cannot be a file name there.
    if (path.sep === "\\") {
      return;
    }
    const root = path.resolve("scan-root");
    const [spelled, real] = valuesFor([
      `${root}${path.sep}a\\u001bb.yml`,
      `${root}${path.sep}a\u001bb.yml`,
    ]);
    const values = [spelled, real].sort();
    assert.deepStrictEqual(values, [
      "github-actions: a\\u001bb.yml",
      "github-actions: a\uFFFDb.yml",
    ]);
  });

  it("redacts a token-shaped file name", () => {
    const root = path.resolve("scan-root");
    const [value] = valuesFor([
      `${root}${path.sep}tok-ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.yml`,
    ]);
    assert.ok(!value.includes("ghp_ABCDEFGHIJ"), value);
  });

  it("gives one name to the absolute, working-directory-relative and root-relative spellings", () => {
    const root = path.resolve("scan-root");
    const values = valuesFor([
      path.join(root, ".github", "workflows", "ci.yml"),
      path.join("scan-root", ".github", "workflows", "ci.yml"),
      path.join(".github", "workflows", "ci.yml"),
    ]);
    assert.deepStrictEqual(values, [
      "github-actions: .github/workflows/ci.yml",
    ]);
  });

  it("names each file relative to the root that holds it, and keeps same-named files of two roots apart", () => {
    resetCiParseFailures();
    try {
      const rootA = path.resolve("scan-a");
      const rootB = path.resolve("scan-b");
      for (const root of [rootA, rootB]) {
        recordCiParseFailure(
          "github-actions",
          path.join(root, ".github", "workflows", "ci.yml"),
          new Error("bad"),
        );
      }
      const bom = appendCiParseFailureProperties({ metadata: {} }, [
        rootA,
        rootB,
      ]);
      assert.deepStrictEqual(
        bom.metadata.properties.map((p) => p.value),
        [
          "github-actions: scan-a/.github/workflows/ci.yml",
          "github-actions: scan-b/.github/workflows/ci.yml",
        ],
      );
    } finally {
      resetCiParseFailures();
    }
  });

  it("writes only the base name of a root outside the working directory, and tells equal base names apart", () => {
    resetCiParseFailures();
    try {
      const top = path.parse(process.cwd()).root;
      const outside1 = path.join(top, "first", "scan-out");
      const outside2 = path.join(top, "second", "scan-out");
      const inside = path.resolve("scan-in");
      for (const root of [outside1, outside2, inside]) {
        recordCiParseFailure(
          "github-actions",
          path.join(root, "ci.yml"),
          new Error("bad"),
        );
      }
      const bom = appendCiParseFailureProperties({ metadata: {} }, [
        outside1,
        outside2,
        inside,
      ]);
      const values = bom.metadata.properties.map((p) => p.value);
      assert.deepStrictEqual(
        values,
        [
          "github-actions: scan-in/ci.yml",
          "github-actions: scan-out#2/ci.yml",
          "github-actions: scan-out/ci.yml",
        ].sort(),
      );
      for (const value of values) {
        assert.ok(!value.includes(`${top}first`), value);
        assert.ok(!value.includes(`${top}second`), value);
      }
    } finally {
      resetCiParseFailures();
    }
  });

  it("takes a directory called ..foo in the working directory for one in it", () => {
    resetCiParseFailures();
    try {
      const odd = path.resolve("..foo");
      const plain = path.resolve("plain");
      for (const root of [odd, plain]) {
        recordCiParseFailure(
          "github-actions",
          path.join(root, "ci.yml"),
          new Error("bad"),
        );
      }
      const bom = appendCiParseFailureProperties({ metadata: {} }, [
        odd,
        plain,
      ]);
      assert.deepStrictEqual(
        bom.metadata.properties.map((p) => p.value),
        ["github-actions: ..foo/ci.yml", "github-actions: plain/ci.yml"],
      );
    } finally {
      resetCiParseFailures();
    }
  });

  it("gives the same labels whatever order the roots are given in, even for a directory called scan#2", () => {
    const top = path.parse(process.cwd()).root;
    const roots = [
      path.join(top, "first", "scan"),
      path.join(top, "second", "scan"),
      path.resolve("scan#2"),
    ];
    const valuesFor = (order) => {
      resetCiParseFailures();
      try {
        for (const root of roots) {
          recordCiParseFailure(
            "github-actions",
            path.join(root, "ci.yml"),
            new Error("bad"),
          );
        }
        return appendCiParseFailureProperties(
          { metadata: {} },
          order,
        ).metadata.properties.map((p) => p.value);
      } finally {
        resetCiParseFailures();
      }
    };
    const expected = valuesFor(roots);
    assert.strictEqual(new Set(expected).size, 3);
    const permutations = [
      [0, 1, 2],
      [0, 2, 1],
      [1, 0, 2],
      [1, 2, 0],
      [2, 0, 1],
      [2, 1, 0],
    ];
    for (const permutation of permutations) {
      assert.deepStrictEqual(
        valuesFor(permutation.map((i) => roots[i])),
        expected,
        permutation.join(),
      );
    }
  });

  it("gives the same labels whatever order the roots are given in", () => {
    const top = path.parse(process.cwd()).root;
    const one = path.join(top, "first", "scan-out");
    const two = path.join(top, "second", "scan-out");
    const labelsFor = (roots) => {
      resetCiParseFailures();
      try {
        recordCiParseFailure(
          "github-actions",
          path.join(one, "ci.yml"),
          new Error("bad"),
        );
        recordCiParseFailure(
          "github-actions",
          path.join(two, "ci.yml"),
          new Error("bad"),
        );
        return appendCiParseFailureProperties(
          { metadata: {} },
          roots,
        ).metadata.properties.map((p) => p.value);
      } finally {
        resetCiParseFailures();
      }
    };
    assert.deepStrictEqual(labelsFor([one, two]), labelsFor([two, one]));
  });

  it("names a file of the second root by its own root and a file outside every root by its base name", () => {
    resetCiParseFailures();
    try {
      const rootA = path.resolve("scan-a");
      const rootB = path.resolve("scan-b");
      recordCiParseFailure(
        "github-actions",
        path.join(rootB, "ci", "pipeline.yml"),
        new Error("bad"),
      );
      recordCiParseFailure(
        "github-actions",
        path.join(path.resolve("elsewhere"), "other.yml"),
        new Error("bad"),
      );
      const bom = appendCiParseFailureProperties({ metadata: {} }, [
        rootA,
        rootB,
      ]);
      assert.deepStrictEqual(
        bom.metadata.properties.map((p) => p.value),
        ["github-actions: other.yml", "github-actions: scan-b/ci/pipeline.yml"],
      );
    } finally {
      resetCiParseFailures();
    }
  });

  it("leaves a BOM that already names the files alone when no root is given", () => {
    resetCiParseFailures();
    try {
      recordCiParseFailure(
        "github-actions",
        path.resolve("scan-root", ".github", "workflows", "ci.yml"),
        new Error("bad"),
      );
      const bom = {
        metadata: {
          properties: [
            {
              name: "cdx:ci:unparsedFile",
              value: "github-actions: .github/workflows/ci.yml",
            },
          ],
        },
      };
      appendCiParseFailureProperties(bom);
      assert.strictEqual(bom.metadata.properties.length, 1);
    } finally {
      resetCiParseFailures();
    }
  });
});
