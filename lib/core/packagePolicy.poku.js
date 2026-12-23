import { readFileSync } from "node:fs";
import process from "node:process";
import { isDeepStrictEqual } from "node:util";

import { assert, describe, it } from "poku";

import {
  createPackagePolicy,
  currentPackagePolicy,
  INTERNAL_PATTERN_ERROR_CODE,
  PUBLIC_REGISTRY_HOSTS,
  withPackagePolicy,
} from "./packagePolicy.js";

const vectors = JSON.parse(
  readFileSync(
    new URL(
      "../../node_modules/@cdxgen/cdx-purl/vectors/purl-patterns.json",
      import.meta.url,
    ),
    "utf-8",
  ),
);

const policyOf = (patterns, extra = {}) =>
  createPackagePolicy({
    options: { internalPackagePrefix: patterns, ...extra },
    env: {},
  });

/** Run `fn` and return the console warnings it printed. */
function warningsOf(fn) {
  const original = console.warn;
  const warnings = [];
  console.warn = (message) => warnings.push(String(message));
  try {
    fn();
  } finally {
    console.warn = original;
  }
  return warnings;
}

describe("cdx-purl vectors through the policy", () => {
  it("matches as the vectors say", () => {
    warningsOf(() => {
      for (const vector of vectors.matches) {
        assert.strictEqual(
          policyOf(vector.patterns).isInternal(vector.identifier) !== undefined,
          vector.matches,
          vector.description,
        );
      }
    });
  });

  it("refuses invalid patterns with their codes and no text", () => {
    for (const vector of vectors.invalid) {
      assert.throws(
        () => policyOf(vector.patterns),
        (err) => {
          assert.strictEqual(err.code, INTERNAL_PATTERN_ERROR_CODE);
          assert.deepStrictEqual(
            err.problems.map((problem) => problem.code),
            vector.problems.map((problem) => problem.code),
            vector.description,
          );
          return true;
        },
      );
    }
  });
});

describe("pattern sources", () => {
  it("combines options, environment and files", () => {
    const file =
      "\uFEFF# comment\r\nfromfile-\r\n\r\n  pkg:npm/@cdxcanary/  \r\n";
    const policy = createPackagePolicy({
      options: {
        internalPackagePrefix: ["fromoption-"],
        internalPackagePrefixFile: ["patterns.txt"],
        projectInternalPackagePrefix: "fromproject-",
      },
      env: {
        CDXGEN_INTERNAL_PACKAGE_PREFIX: "fromenv-, envtwo-\nenvthree-\n",
      },
      extraPatterns: [
        { patterns: ["fromrequest-"], sourceKind: "server-request" },
      ],
      readFile: () => file,
    });
    for (const [name, kind] of [
      ["fromoption-a", "operator"],
      ["fromenv-a", "operator"],
      ["envtwo-a", "operator"],
      ["envthree-a", "operator"],
      ["fromfile-a", "operator"],
      ["fromproject-a", "project-config"],
      ["fromrequest-a", "server-request"],
    ]) {
      assert.strictEqual(policy.isInternal({ type: "gem", name }), kind, name);
    }
    assert.strictEqual(
      policy.isInternal("pkg:npm/%40cdxcanary/billing@1.0.0"),
      "operator",
    );
    assert.strictEqual(policy.isInternal("pkg:gem/rails@7"), undefined);
  });

  it("reports a file line number and never the content", () => {
    assert.throws(
      () =>
        createPackagePolicy({
          options: { internalPackagePrefixFile: "secrets.txt" },
          env: {},
          readFile: () => "good-\n# x\ncdxcanarysecret@1.0\n",
        }),
      (err) => {
        assert.match(err.message, /line 3: E_PATTERN_EXTRA_PARTS/);
        assert.ok(!err.message.includes("cdxcanarysecret"));
        return true;
      },
    );
  });

  it("refuses an empty pattern and an unreadable file", () => {
    assert.throws(() => policyOf([""]), /E_PATTERN_EMPTY/);
    assert.throws(() => policyOf(["acme-,"]), /E_PATTERN_EMPTY/);
    assert.throws(
      () =>
        createPackagePolicy({
          options: { internalPackagePrefixFile: "/nonexistent/cdxcanary" },
          env: {},
        }),
      /Unable to read/,
    );
    assert.strictEqual(
      createPackagePolicy({ env: { CDXGEN_INTERNAL_PACKAGE_PREFIX: "" } })
        .active,
      false,
    );
  });

  it("warns about short patterns and * without naming them", () => {
    const warnings = warningsOf(() => policyOf(["qz", "*"]));
    assert.strictEqual(warnings.length, 2);
    assert.match(warnings[0], /entry 1.*fewer than three/);
    assert.match(warnings[1], /entry 2.*every package/);
    assert.ok(!warnings.join().includes("qz"));
  });

  it("bounds project and request patterns", () => {
    assert.throws(
      () =>
        createPackagePolicy({
          env: {},
          options: {
            projectInternalPackagePrefix: Array.from(
              { length: 201 },
              (_, i) => `p${i}-`,
            ),
          },
        }),
      /E_PATTERN_TOO_MANY/,
    );
    assert.throws(
      () =>
        createPackagePolicy({
          env: {},
          extraPatterns: [
            { patterns: "a".repeat(300), sourceKind: "server-request" },
          ],
        }),
      /E_PATTERN_TOO_LONG/,
    );
  });

  it("imports the Go privacy variables as golang patterns", () => {
    const policy = createPackagePolicy({
      env: {
        GOPRIVATE: "git.cdxcanary.invalid,*.corp.invalid/team",
        GONOSUMDB: "sum.cdxcanary.invalid/x",
      },
    });
    for (const name of [
      "git.cdxcanary.invalid/a/b",
      "eu.corp.invalid/team/lib",
      "sum.cdxcanary.invalid/x",
    ]) {
      assert.strictEqual(
        policy.isInternal({ type: "golang", name }),
        "goprivate",
        name,
      );
    }
    assert.strictEqual(
      policy.isInternal({ type: "npm", name: "git.cdxcanary.invalid" }),
      undefined,
    );
    assert.deepStrictEqual(policy.internalPatternsFor("npm"), []);
  });
});

describe("levels", () => {
  const levelOf = (options, env = {}) =>
    createPackagePolicy({ options, env }).level;

  it("defaults to safe and merges to the stricter value", () => {
    assert.strictEqual(levelOf({}), "safe");
    assert.strictEqual(
      levelOf({ internalPackagePolicy: "metadata-only" }),
      "metadata-only",
    );
    assert.strictEqual(
      levelOf(
        { internalPackagePolicy: "metadata-only" },
        { CDXGEN_INTERNAL_PACKAGE_POLICY: "strict" },
      ),
      "strict",
    );
    assert.strictEqual(
      levelOf({ projectInternalPackagePolicy: "strict" }),
      "strict",
    );
    assert.strictEqual(
      levelOf({ projectInternalPackagePolicy: "metadata-only" }),
      "safe",
    );
    assert.strictEqual(
      createPackagePolicy({
        env: {},
        extraPatterns: [
          { patterns: [], sourceKind: "server-request", level: "strict" },
        ],
      }).level,
      "strict",
    );
  });

  it("refuses an unknown operator level and ignores a project one", () => {
    assert.throws(() => levelOf({ internalPackagePolicy: "off" }));
    const warnings = warningsOf(() =>
      assert.strictEqual(
        levelOf({ projectInternalPackagePolicy: "off" }),
        "safe",
      ),
    );
    assert.strictEqual(warnings.length, 1);
  });
});

describe("trusted hosts and lookups", () => {
  it("trusts explicit registries and private base URL overrides only", () => {
    const policy = createPackagePolicy({
      options: {
        internalPackagePrefix: "cdxcanary",
        internalRegistry: ["https://npm.corp.invalid/api/", "github.com"],
      },
      env: {
        NPM_URL: "https://registry.npmjs.org/",
        PYPI_URL: "https://pypi.corp.invalid/pypi/",
        MAVEN_CENTRAL_MIRROR: "true",
        CDXGEN_INTERNAL_REGISTRY: "go.corp.invalid:8443",
      },
    });
    assert.ok(policy.isTrustedHost("https://npm.corp.invalid/x"));
    assert.ok(policy.isTrustedHost("github.com"));
    assert.ok(policy.isTrustedHost("pypi.corp.invalid"));
    assert.ok(policy.isTrustedHost("https://go.corp.invalid:8443/x"));
    assert.ok(!policy.isTrustedHost("https://go.corp.invalid/x"));
    assert.ok(!policy.isTrustedHost("registry.npmjs.org"));
    assert.ok(!policy.isTrustedHost("true"));
    assert.strictEqual(policy.summary().trustedHostCount, 4);
  });

  it("does not trust project hosts in secure or server mode", () => {
    for (const [options, trusted] of [
      [{}, true],
      [{ serverMode: true }, false],
      [{ secureMode: true }, false],
    ]) {
      const policy = createPackagePolicy({ options, env: {} });
      policy.addDetected(["pkg:npm/@cdxcanary/"], "npmrc-scope", {
        trustedHosts: ["proj.corp.invalid", "registry.npmjs.org"],
        fromProject: true,
      });
      if (!process.permission) {
        assert.strictEqual(policy.isTrustedHost("proj.corp.invalid"), trusted);
      }
      assert.ok(!policy.isTrustedHost("registry.npmjs.org"));
    }
  });

  it("adds detected patterns, skipping and counting invalid ones", () => {
    const policy = createPackagePolicy({ env: {} });
    assert.strictEqual(policy.active, false);
    policy.addDetected(["pkg:npm/@cdxcanary/", "", "a@1"], "npmrc-scope");
    assert.strictEqual(
      policy.isInternal({
        type: "library",
        group: "@cdxcanary",
        name: "billing",
        purl: "pkg:npm/%40cdxcanary/billing@1",
      }),
      "npmrc-scope",
    );
    assert.strictEqual(policy.summary().invalidDetectedPatterns, 2);

    const off = createPackagePolicy({
      env: { CDXGEN_INTERNAL_PACKAGE_DETECT: "false" },
    });
    assert.strictEqual(off.detect, false);
    off.addDetected(["cdxcanary"], "npmrc-scope", {
      trustedHosts: ["npm.corp.invalid"],
    });
    assert.strictEqual(off.active, false);
    assert.ok(off.isTrustedHost("npm.corp.invalid"));
  });

  it("decides lookups and records the suppressed ones", () => {
    const policy = createPackagePolicy({
      options: {
        internalPackagePrefix: "cdxcanary",
        internalRegistry: "npm.corp.invalid",
      },
      env: {},
    });
    const id = { type: "npm", name: "cdxcanary-x" };
    assert.strictEqual(policy.mayLookup(id), false);
    assert.strictEqual(
      policy.mayLookup(id, "https://registry.npmjs.org/"),
      false,
    );
    assert.strictEqual(policy.mayLookup(id, "https://npm.corp.invalid/"), true);
    assert.strictEqual(policy.mayLookup({ type: "npm", name: "lodash" }), true);
    assert.deepStrictEqual(policy.summary().suppressed.byEcosystem, { npm: 2 });
    assert.ok(!JSON.stringify(policy.summary()).includes("cdxcanary"));
  });

  it("honours the internal marker of an input BOM", () => {
    const policy = createPackagePolicy({ env: {} });
    assert.strictEqual(
      policy.isInternal({
        name: "x",
        properties: [{ name: "cdx:pkg:internal", value: "true" }],
      }),
      "bom-input",
    );
  });

  it("treats an identifier it cannot read as internal", () => {
    const policy = policyOf(["cdxcanary"]);
    const broken = {
      get purl() {
        throw new Error("broken");
      },
    };
    assert.strictEqual(policy.isInternal(broken), "operator");
  });

  it("never lists a public host as trustworthy by default", () => {
    assert.ok(PUBLIC_REGISTRY_HOSTS.length > 50);
    for (const { host, ecosystem, decoder } of PUBLIC_REGISTRY_HOSTS) {
      assert.ok(host && ecosystem && decoder);
      assert.ok(!createPackagePolicy({ env: {} }).isTrustedHost(host));
    }
  });
});

describe("childEnv and fetchPolicy", () => {
  it("appends Go globs without changing the base environment", () => {
    const policy = createPackagePolicy({
      options: { internalPackagePrefix: "pkg:golang/git.cdxcanary.invalid/" },
      env: {},
    });
    const base = { GOPRIVATE: "git.old.invalid", PATH: "/bin" };
    const env = policy.childEnv(base, "go");
    assert.deepStrictEqual(base, {
      GOPRIVATE: "git.old.invalid",
      PATH: "/bin",
    });
    for (const name of ["GOPRIVATE", "GONOPROXY", "GONOSUMDB"]) {
      assert.strictEqual(
        env[name],
        "git.old.invalid,git.cdxcanary.invalid",
        name,
      );
    }
    assert.deepStrictEqual(policy.childEnv(base, "npm"), base);
    assert.notStrictEqual(policy.childEnv(base, "npm"), base);
  });

  it("builds cdxrs tokens only for patterns it can express", () => {
    assert.strictEqual(
      createPackagePolicy({ env: {} }).fetchPolicy(),
      undefined,
    );
    const fetchPolicy = createPackagePolicy({
      options: {
        internalPackagePrefix: [
          "pkg:maven/com.cdxcanary",
          "pkg:npm/*cdxcanary*",
          "pkg:pypi/CdxCanary_*",
          "pkg:gem/*-cdxcanary",
        ],
        internalRegistry: "npm.corp.invalid",
      },
      env: {},
    }).fetchPolicy();
    assert.strictEqual(fetchPolicy.complete, false);
    assert.deepStrictEqual(fetchPolicy.trustedHosts, ["npm.corp.invalid"]);
    const byText = new Map(
      fetchPolicy.internalTokens.map((token) => [token.text, token]),
    );
    assert.deepStrictEqual([...byText.keys()].sort(), [
      "cdxcanary",
      "cdxcanary-",
      "cdxcanary.",
      "cdxcanary_",
      "com/cdxcanary",
    ]);
    assert.strictEqual(byText.get("com/cdxcanary").anchored, true);
    assert.strictEqual(byText.get("cdxcanary").anchored, false);
    assert.ok(byText.get("cdxcanary-").hosts.includes("pypi.org"));
    assert.ok(!byText.get("cdxcanary-").hosts.includes("registry.npmjs.org"));
    for (const token of fetchPolicy.internalTokens) {
      assert.ok(token.text);
    }
  });

  it("describes the patterns of a type", () => {
    assert.deepStrictEqual(
      policyOf(["pkg:npm/@CdxCanary/"]).internalPatternsFor("npm"),
      [
        {
          kind: "operator",
          scope: "@cdxcanary",
          literalPrefix: "@cdxcanary/",
          wildcard: false,
        },
      ],
    );
  });
});

describe("withPackagePolicy", () => {
  it("keeps concurrent runs apart and leaves process.env alone", async () => {
    const before = { ...process.env };
    const run = (mine, other) =>
      withPackagePolicy(policyOf([mine]), async () => {
        await new Promise((resolve) => setTimeout(resolve, 5));
        const policy = currentPackagePolicy();
        assert.ok(policy.isInternal({ type: "gem", name: `${mine}x` }));
        assert.ok(!policy.isInternal({ type: "gem", name: `${other}x` }));
        policy.childEnv(process.env, "go");
      });
    await Promise.all([run("one-", "two-"), run("two-", "one-")]);
    // Not a deep comparison by assert, which would print every variable.
    assert.ok(
      isDeepStrictEqual({ ...process.env }, before),
      "process.env has changed",
    );
  });

  it("rebuilds the environment policy when the variables change", () => {
    const previous = process.env.CDXGEN_INTERNAL_PACKAGE_PREFIX;
    try {
      process.env.CDXGEN_INTERNAL_PACKAGE_PREFIX = "first-";
      assert.ok(currentPackagePolicy().isInternal("first-x"));
      process.env.CDXGEN_INTERNAL_PACKAGE_PREFIX = "bad@1";
      assert.throws(() => currentPackagePolicy(), /E_PATTERN_EXTRA_PARTS/);
      assert.throws(() => currentPackagePolicy());
    } finally {
      if (previous === undefined) {
        delete process.env.CDXGEN_INTERNAL_PACKAGE_PREFIX;
      } else {
        process.env.CDXGEN_INTERNAL_PACKAGE_PREFIX = previous;
      }
    }
  });
});

describe("cdxrs tokens of names with interchangeable separators", () => {
  const tokensOf = (pattern) =>
    createPackagePolicy({
      options: { internalPackagePrefix: pattern },
      env: {},
    }).fetchPolicy().internalTokens;
  const texts = (tokens) => tokens.map((token) => token.text).sort();

  for (const [type, host, expected] of [
    ["pypi", "pypi.org", ["a-b-", "a.b.", "a_b_"]],
    ["cargo", "crates.io", ["a-b-", "a_b_"]],
    ["pub", "pub.dev", ["a-b-", "a.b.", "a_b_"]],
    // Hackage drops the separators at the ends of a pattern.
    ["hackage", "hackage.haskell.org", ["a-b", "a.b", "a_b"]],
  ]) {
    it(`sends each uniform spelling for ${type}`, () => {
      const tokens = tokensOf(`pkg:${type}/a-b-`);
      assert.deepStrictEqual(texts(tokens), expected);
      for (const token of tokens) {
        assert.ok(token.hosts.includes(host));
      }
    });

    it(`adds the ${type} spellings of an untyped pattern`, () => {
      const tokens = tokensOf("cdx-canary-");
      const forHost = tokens.filter(
        (token) => !token.hosts || token.hosts.includes(host),
      );
      for (const spelling of expected) {
        const want = spelling.replace(/^a(.)b/, "cdx$1canary");
        assert.ok(
          forHost.some((token) => want.startsWith(token.text)),
          want,
        );
      }
    });
  }
});

await it("limits a trusted host to the port it was given with", () => {
  const policy = createPackagePolicy({
    options: {
      internalPackagePrefix: ["cdxcanary"],
      internalRegistry: ["a.corp.invalid:443", "http://b.corp.invalid:80/npm/"],
    },
    env: {},
  });
  for (const [url, expected] of [
    ["https://a.corp.invalid/x", true],
    ["https://a.corp.invalid:8443/x", false],
    ["http://a.corp.invalid/x", false],
    ["http://b.corp.invalid/x", true],
    ["https://b.corp.invalid/x", false],
  ]) {
    assert.strictEqual(policy.isTrustedHost(url), expected, url);
  }
  assert.deepStrictEqual(policy.fetchPolicy().trustedHosts, [
    "a.corp.invalid:443",
    "b.corp.invalid:80",
  ]);
});
