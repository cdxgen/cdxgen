/**
 * The registry lookups of ecosystems.js keep internal names from untrusted
 * hosts. An interceptor stands for the network, so every request the module
 * attempts is seen. Every "no request" case runs the same input without
 * patterns first and requires the request there.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import {
  clearHttpCache,
  clearHttpInterceptor,
  setHttpInterceptor,
} from "../core/httpClient.js";
import {
  createPackagePolicy,
  withPackagePolicy,
} from "../core/packagePolicy.js";
import { resetRunState } from "../core/runState.js";
import {
  extractJarArchive,
  fetchPomXmlAsJson,
  getCratesMetadata,
  getDartMetadata,
  getGoPkgLicense,
  getGoPkgVCSUrl,
  getMvnMetadata,
  getNpmMetadata,
  getNugetMetadata,
  getPyMetadata,
  getRepoLicense,
  getSwiftPackageMetadata,
  prefetchGoPkgMetadata,
  prefetchRepoLicenses,
} from "./ecosystems.js";

const sandbox = mkdtempSync(join(tmpdir(), "cdxgen-ecosystems-internal-"));
Object.assign(process.env, {
  CARGO_HOME: join(sandbox, "cargo"),
  CDXGEN_FETCH_PKG_METADATA: "true",
  CDXGEN_NO_CACHE: "true",
  CDXGEN_RS_DISABLE: "fetch",
  FETCH_LICENSE: "true",
  GO_FETCH_VCS: "true",
  NUGET_PACKAGES: join(sandbox, "nuget"),
});
for (const name of [
  "GITHUB_TOKEN",
  "GITHUB_API_URL",
  "GOPRIVATE",
  "GONOPROXY",
  "GONOSUMDB",
  "MAVEN_CENTRAL_MIRROR",
  "MAVEN_CENTRAL_URL",
  "NPM_URL",
  "NUGET_URL",
  "PYPI_URL",
  "PUB_DEV_URL",
  "RUST_CRATES_URL",
  "GO_PKG_URL",
]) {
  delete process.env[name];
}
process.on("exit", () => rmSync(sandbox, { force: true, recursive: true }));

const PREFIXES = [
  "@cdxcanary/",
  "cdxcanary",
  "com.cdxcanary",
  "pkg:golang/git.cdxcanary.example/",
  "pkg:golang/github.com/cdxcanary-org/",
  "pkg:github/cdxcanary-org/",
];

const policyWith = (options = {}) =>
  createPackagePolicy({
    options: { internalPackagePrefix: PREFIXES, ...options },
    env: {},
  });

/**
 * Run a function against a stub network and report what it asked for.
 *
 * @param {Object|undefined} policy Policy, or undefined for none
 * @param {(url: string) => *} respond Body of a URL, undefined for a 404
 * @param {Function} fn Code under test
 */
async function observe(policy, respond, fn) {
  const seen = [];
  setHttpInterceptor(async ({ url }) => {
    seen.push(String(url));
    const body = respond(String(url));
    if (body === undefined) {
      throw Object.assign(new Error("Response code 404"), {
        response: { statusCode: 404, headers: {} },
        statusCode: 404,
      });
    }
    return { statusCode: 200, headers: {}, body };
  });
  clearHttpCache();
  resetRunState();
  try {
    const active = policy ?? createPackagePolicy({ env: {} });
    const result = await withPackagePolicy(active, fn);
    return { seen, result, summary: active.summary() };
  } finally {
    clearHttpInterceptor();
    clearHttpCache();
  }
}

const about = (seen, text) =>
  seen.filter((url) => decodeURIComponent(url).includes(text));

const githubLicense = {
  html_url: "https://github.com/o/r/blob/main/LICENSE",
  license: { spdx_id: "MIT", name: "MIT License" },
};

const npmRespond = (url) => {
  if (url.includes("api.github.com")) {
    return githubLicense;
  }
  const name = decodeURIComponent(new URL(url).pathname.slice(1));
  return {
    name,
    license: "Apache-2.0",
    description: `public ${name}`,
    repository: { url: "https://github.com/public-org/repo" },
    versions: {},
  };
};

const npmPackages = () => [
  { group: "@cdxcanary", name: "billing", version: "1.0.0" },
  { group: "", name: "lodash", version: "4.0.0" },
  {
    group: "",
    name: "left-pad",
    version: "1.0.0",
    properties: [{ name: "cdx:pnpm:alias", value: "@cdxcanary/pad" }],
  },
  {
    group: "",
    name: "marked-internal",
    version: "1.0.0",
    properties: [{ name: "cdx:pkg:internal", value: "true" }],
  },
];

await describe("ecosystems.js and internal packages", async () => {
  await it("npm: internal names and aliases are not asked about", async () => {
    const control = await observe(undefined, npmRespond, () =>
      getNpmMetadata(npmPackages().slice(0, 3)),
    );
    assert.strictEqual(about(control.seen, "cdxcanary").length, 1);
    assert.strictEqual(about(control.seen, "left-pad").length, 1);

    const { seen, result, summary } = await observe(
      policyWith(),
      npmRespond,
      () => getNpmMetadata(npmPackages()),
    );
    assert.deepStrictEqual(about(seen, "registry.npmjs.org"), [
      "https://registry.npmjs.org/lodash",
    ]);
    assert.deepStrictEqual(
      result.map((p) => p.name),
      ["billing", "lodash", "left-pad", "marked-internal"],
    );
    assert.strictEqual(result[1].license, "Apache-2.0");
    for (const p of [result[0], result[2], result[3]]) {
      assert.strictEqual(p.license, undefined);
      assert.strictEqual(p.description, undefined);
      assert.strictEqual(p.repository, undefined);
    }
    assert.strictEqual(summary.suppressed.total, 3);
  });

  await it("npm: a same-named answer held for the run is not reused", async () => {
    const { result } = await observe(policyWith(), npmRespond, async () => {
      await getNpmMetadata([{ group: "", name: "shared", version: "1.0.0" }]);
      return getNpmMetadata([
        {
          group: "",
          name: "shared",
          version: "1.0.0",
          properties: [{ name: "cdx:pkg:internal", value: "true" }],
        },
      ]);
    });
    assert.strictEqual(result[0].license, undefined);
  });

  await it("npm: a trusted registry is asked, its GitHub repository is not", async () => {
    const respond = (url) =>
      url.includes("api.github.com")
        ? githubLicense
        : {
            name: "@cdxcanary/billing",
            description: "from the trusted registry",
            repository: { url: "https://github.com/public-org/billing" },
            versions: {},
          };
    const { seen, result } = await observe(
      policyWith({ internalRegistry: "npm.corp.invalid" }),
      respond,
      () =>
        getNpmMetadata(
          [{ group: "@cdxcanary", name: "billing", version: "1.0.0" }],
          "https://npm.corp.invalid/",
        ),
    );
    assert.strictEqual(about(seen, "npm.corp.invalid").length, 1);
    assert.strictEqual(seen.length, 1);
    assert.strictEqual(result[0].description, "from the trusted registry");
    assert.strictEqual(result[0].license, undefined);
  });

  const pypiRespond = (url) => {
    const name = url.split("/pypi/")[1].split("/")[0];
    return name.startsWith("django-") || name === "onlydjango"
      ? undefined
      : {
          info: { name, version: "1.0.0", license: "MIT", summary: "public" },
          releases: {},
          urls: [],
        };
  };
  const pyPackages = () => [
    { name: "cdxcanary-core[extra]", version: "1.0.0" },
    { name: "requests", version: "1.0.0" },
    { name: "cdxcanary_guess" },
  ];

  await it("pypi: internal names are not asked about", async () => {
    const control = await observe(undefined, pypiRespond, () =>
      getPyMetadata(pyPackages(), false, { fetchReleaseHistory: true }),
    );
    assert.ok(about(control.seen, "cdxcanary-core").length);
    assert.ok(about(control.seen, "cdxcanary_guess").length);

    const { seen, result, summary } = await observe(
      policyWith(),
      pypiRespond,
      () => getPyMetadata(pyPackages(), false, { fetchReleaseHistory: true }),
    );
    assert.deepStrictEqual(about(seen, "cdxcanary"), []);
    assert.ok(about(seen, "requests").length);
    assert.strictEqual(result.length, 3);
    assert.strictEqual(result[0].name, "cdxcanary-core[extra]");
    assert.strictEqual(result[0].license, undefined);
    assert.strictEqual(result[0].description, undefined);
    assert.strictEqual(result[2].version, undefined);
    assert.strictEqual(result[2].purl, "pkg:pypi/cdxcanary-guess");
    assert.strictEqual(summary.suppressed.total, 2);
  });

  await it("pypi: the django- retry is skipped for an internal spelling", async () => {
    const input = () => [{ name: "onlydjango", version: "1.0.0" }];
    const control = await observe(undefined, pypiRespond, () =>
      getPyMetadata(input(), false),
    );
    assert.ok(about(control.seen, "django-onlydjango").length);
    const { seen } = await observe(
      policyWith({ internalPackagePrefix: ["django-only"] }),
      pypiRespond,
      () => getPyMetadata(input(), false),
    );
    assert.ok(about(seen, "/onlydjango/").length);
    assert.deepStrictEqual(about(seen, "django-"), []);
  });

  await it("pypi: a trusted index is asked", async () => {
    const { seen, result } = await observe(
      policyWith({ internalRegistry: "pypi.org" }),
      pypiRespond,
      () =>
        getPyMetadata([{ name: "cdxcanary-core", version: "1.0.0" }], false),
    );
    assert.ok(about(seen, "cdxcanary-core").length);
    assert.strictEqual(result[0].description, "public");
  });

  const pom = (url) => {
    if (url.includes("api.github.com")) {
      return githubLicense;
    }
    if (url.includes("child")) {
      const parentGroup = url.includes("/org/cdxpublic/")
        ? "com.cdxcanary"
        : "org.cdxpublic";
      return `<project><parent><groupId>${parentGroup}</groupId><artifactId>cdx-parent</artifactId><version>1</version></parent></project>`;
    }
    return "<project><description>parent</description><licenses><license><name>MIT</name></license></licenses></project>";
  };
  const mvnPackage = (group, extra = {}) => ({
    group,
    name: "cdx-child",
    version: "1.0",
    purl: `pkg:maven/${group}/cdx-child@1.0?type=jar`,
    ...extra,
  });
  const mvnPackages = () => [
    mvnPackage("com.cdxcanary.app"),
    mvnPackage("org.cdxpublic"),
  ];

  await it("maven: internal artifacts and internal parents are not asked about", async () => {
    const control = await observe(undefined, pom, () =>
      getMvnMetadata(mvnPackages()),
    );
    assert.ok(about(control.seen, "com/cdxcanary/app").length);
    assert.ok(about(control.seen, "com/cdxcanary/cdx-parent").length);

    const { seen, result, summary } = await observe(policyWith(), pom, () =>
      getMvnMetadata(mvnPackages()),
    );
    assert.deepStrictEqual(about(seen, "cdxcanary"), []);
    assert.ok(about(seen, "org/cdxpublic/cdx-child").length);
    assert.strictEqual(result[0].license, undefined);
    assert.strictEqual(result[0].description, undefined);
    assert.strictEqual(summary.suppressed.total, 2);
  });

  await it("maven: an internal artifact is asked at its trusted repository", async () => {
    const input = () => [
      mvnPackage("com.cdxcanary.app", {
        purl: "pkg:maven/com.cdxcanary.app/cdx-child@1.0?repository_url=https%3A%2F%2Fnexus.corp.invalid%2Frepo",
      }),
    ];
    const control = await observe(undefined, pom, () =>
      getMvnMetadata(input()),
    );
    assert.strictEqual(about(control.seen, "nexus.corp.invalid").length, 0);
    assert.ok(about(control.seen, "repo1.maven.org").length);

    const { seen } = await observe(
      policyWith({ internalRegistry: "nexus.corp.invalid" }),
      pom,
      () => getMvnMetadata(input()),
    );
    assert.ok(seen.length);
    assert.ok(
      seen.every((url) => url.startsWith("https://nexus.corp.invalid/repo/")),
    );
  });

  await it("maven: the exported POM reader keeps internal coordinates in", async () => {
    const read = () =>
      fetchPomXmlAsJson({
        urlPrefix: "https://repo1.maven.org/maven2/",
        group: "com.cdxcanary.app",
        name: "cdx-child",
        version: "1.0",
      });
    const control = await observe(undefined, pom, read);
    assert.ok(control.seen.length);
    const { seen, result } = await observe(policyWith(), pom, read);
    assert.deepStrictEqual(seen, []);
    assert.strictEqual(result, undefined);
  });

  const goRespond = () =>
    `<div id="#lic-0">MIT</div><div class="UnitMeta-repo"><a href="https://example.com/r">r</a></div>`;
  const goModules = () => [
    { group: "git.cdxcanary.example/team", name: "tool" },
    { group: "github.com/cdxcanary-org", name: "tool" },
    { group: "go.cdxpublic.example", name: "tool" },
  ];
  const goRun = async () => {
    const modules = goModules();
    await prefetchGoPkgMetadata(modules);
    const vcs = [];
    for (const module of modules) {
      await getGoPkgLicense(module);
      vcs.push(await getGoPkgVCSUrl(module.group, module.name));
    }
    return vcs;
  };

  await it("go: internal modules are not asked about", async () => {
    const control = await observe(undefined, goRespond, goRun);
    assert.ok(about(control.seen, "git.cdxcanary.example").length);
    assert.ok(about(control.seen, "cdxcanary-org").length);

    const { seen, result } = await observe(policyWith(), goRespond, goRun);
    assert.deepStrictEqual(about(seen, "cdxcanary"), []);
    assert.ok(about(seen, "go.cdxpublic.example").length);
    // The repository of a github.com path follows without a request.
    assert.strictEqual(result[0], undefined);
    assert.strictEqual(result[1], "https://github.com/cdxcanary-org/tool");

    const trusted = await observe(
      policyWith({ internalRegistry: "pkg.go.dev" }),
      goRespond,
      goRun,
    );
    assert.ok(about(trusted.seen, "git.cdxcanary.example").length);
  });

  const crate = (url) => ({
    crate: { name: url.split("/").at(-1), description: "public" },
    versions: [{ num: "1.0.0", license: "MIT", dl_path: "/dl" }],
  });
  const crates = () => [
    { name: "cdxcanary-core", version: "1.0.0" },
    { name: "serde", version: "1.0.0" },
  ];

  await it("cargo: internal crates are not asked about", async () => {
    const options = { preferLocalCache: false };
    const control = await observe(undefined, crate, () =>
      getCratesMetadata(crates(), options),
    );
    assert.strictEqual(about(control.seen, "cdxcanary").length, 2);

    const { seen, result, summary } = await observe(policyWith(), crate, () =>
      getCratesMetadata(crates(), options),
    );
    assert.deepStrictEqual(about(seen, "cdxcanary"), []);
    assert.ok(about(seen, "serde").length);
    assert.deepStrictEqual(result[0], {
      name: "cdxcanary-core",
      version: "1.0.0",
    });
    assert.strictEqual(result[1].license, "MIT");
    assert.strictEqual(summary.suppressed.total, 1);

    const trusted = await observe(
      policyWith({ internalRegistry: "crates.io" }),
      crate,
      () => getCratesMetadata(crates(), options),
    );
    assert.ok(about(trusted.seen, "cdxcanary").length);
  });

  const pub = (url) =>
    url.endsWith("/score")
      ? { tags: ["license:mit"] }
      : { pubspec: { description: "public" } };
  const dartPackages = () => [
    { name: "cdxcanary_ui", version: "1.0.0" },
    { name: "http", version: "1.0.0" },
  ];

  await it("dart: internal packages are not asked about", async () => {
    const control = await observe(undefined, pub, () =>
      getDartMetadata(dartPackages()),
    );
    assert.ok(about(control.seen, "cdxcanary").length);
    const { seen, result, summary } = await observe(policyWith(), pub, () =>
      getDartMetadata(dartPackages()),
    );
    assert.deepStrictEqual(about(seen, "cdxcanary"), []);
    assert.ok(about(seen, "/http/").length);
    assert.deepStrictEqual(result[0], {
      name: "cdxcanary_ui",
      version: "1.0.0",
    });
    assert.strictEqual(result.length, 2);
    assert.strictEqual(summary.suppressed.total, 1);

    const trusted = await observe(
      policyWith({ internalRegistry: "pub.dev" }),
      pub,
      () => getDartMetadata(dartPackages()),
    );
    assert.ok(about(trusted.seen, "cdxcanary").length);
  });

  const nuget = (url) => {
    if (url.endsWith("/v3/index.json")) {
      return { resources: [] };
    }
    if (url.includes("api.github.com")) {
      return githubLicense;
    }
    return {
      items: [
        {
          lower: "1.0.0",
          upper: "1.0.0",
          items: [
            {
              catalogEntry: {
                version: "1.0.0",
                description: "public",
                projectUrl: "https://github.com/public-org/repo",
              },
            },
          ],
        },
      ],
    };
  };
  const nugetPackage = (name, extra = {}) => ({
    name,
    version: "1.0.0",
    ...extra,
  });

  await it("nuget: internal packages are not asked about", async () => {
    const input = () => [
      nugetPackage("cdxcanary.Core"),
      nugetPackage("Newtonsoft.Json"),
    ];
    const control = await observe(undefined, nuget, () =>
      getNugetMetadata(input(), []),
    );
    assert.ok(
      about(
        control.seen.map((u) => u.toLowerCase()),
        "cdxcanary",
      ).length,
    );
    const { seen, result, summary } = await observe(policyWith(), nuget, () =>
      getNugetMetadata(input(), []),
    );
    assert.deepStrictEqual(
      about(
        seen.map((u) => u.toLowerCase()),
        "cdxcanary",
      ),
      [],
    );
    assert.ok(about(seen, "newtonsoft").length);
    assert.deepStrictEqual(result.pkgList[0], nugetPackage("cdxcanary.Core"));
    assert.strictEqual(result.pkgList[1].description, "public");
    assert.strictEqual(summary.suppressed.total, 1);

    const only = await observe(policyWith(), nuget, () =>
      getNugetMetadata([nugetPackage("cdxcanary.Core")], []),
    );
    assert.deepStrictEqual(only.seen, []);
  });

  await it("nuget: a same-named answer held for the run is not reused", async () => {
    const { result } = await observe(policyWith(), nuget, async () => {
      await getNugetMetadata([nugetPackage("Shared")], []);
      return getNugetMetadata(
        [
          nugetPackage("Shared", {
            properties: [{ name: "cdx:pkg:internal", value: "true" }],
          }),
        ],
        [],
      );
    });
    assert.strictEqual(result.pkgList[0].description, undefined);
  });

  const repo = (org) => `https://github.com/${org}/thing`;

  await it("github: repositories of internal packages are not asked about", async () => {
    const input = () => [
      { name: "cdxcanarylib", repository: { url: repo("public-org") } },
      { name: "open", repository: { url: repo("cdxcanary-org") } },
      { name: "other", repository: { url: repo("public-org2") } },
    ];
    const control = await observe(
      undefined,
      () => githubLicense,
      () => getSwiftPackageMetadata(input()),
    );
    assert.strictEqual(control.seen.length, 3);
    const { seen, result, summary } = await observe(
      policyWith(),
      () => githubLicense,
      () => getSwiftPackageMetadata(input()),
    );
    assert.deepStrictEqual(seen, [
      "https://api.github.com/repos/public-org2/thing/license",
    ]);
    assert.strictEqual(result[0].license, undefined);
    assert.strictEqual(result[1].license, undefined);
    assert.strictEqual(result[2].license.id, "MIT");
    assert.strictEqual(summary.suppressed.total, 2);

    const direct = await observe(
      policyWith(),
      () => githubLicense,
      async () => {
        await prefetchRepoLicenses([repo("cdxcanary-org")]);
        return getRepoLicense(repo("cdxcanary-org"));
      },
    );
    assert.deepStrictEqual(direct.seen, []);
    assert.strictEqual(direct.summary.suppressed.total, 1);
  });

  const jarWith = (name, manifest) => {
    const jar = join(sandbox, name);
    writeZip(jar, { "META-INF/MANIFEST.MF": manifest });
    return jar;
  };
  const searchAnswer = {
    response: {
      numFound: 1,
      docs: [{ g: "org.cdxpublic", a: "found", v: "1.0" }],
    },
  };
  const scan = (jar) => () =>
    extractJarArchive(jar, mkdtempSync(join(sandbox, "extract-")));

  await it("jar search: a hash that hints at an internal jar is not sent", async () => {
    const jars = [
      jarWith("cdxcanary-billing-1.0.jar", "Manifest-Version: 1.0\n"),
      jarWith(
        "symbolic-1.0.jar",
        "Manifest-Version: 1.0\nBundle-SymbolicName: com.cdxcanary.api;singleton:=true\n",
      ),
      jarWith(
        "vendor-1.0.jar",
        "Manifest-Version: 1.0\nImplementation-Vendor-Id: com.cdxcanary\n",
      ),
    ];
    for (const jar of jars) {
      const control = await observe(undefined, () => searchAnswer, scan(jar));
      assert.strictEqual(control.seen.length, 1);
      assert.strictEqual(control.result[0].name, "found");
      const { seen, result, summary } = await observe(
        policyWith(),
        () => searchAnswer,
        scan(jar),
      );
      assert.deepStrictEqual(seen, []);
      assert.notStrictEqual(result[0].name, "found");
      assert.strictEqual(summary.suppressed.total, 1);
    }
  });

  /** An archive whose only hint is where its classes are. */
  const classJar = (name, ...entries) => {
    const jar = join(sandbox, name);
    writeZip(jar, Object.fromEntries(entries.map((entry) => [entry, "x"])));
    return jar;
  };
  const INTERNAL_CLASS = "com/cdxcanary/billing/Ledger.class";

  await it("jar search: the packages of the classes are judged", async () => {
    const inner = readFileSync(classJar("inner.zip", INTERNAL_CLASS));
    const carrying = (name, entry) => {
      const archive = join(sandbox, name);
      writeZip(archive, { [entry]: inner });
      return archive;
    };
    // The number is how many searches the run makes without patterns.
    const archives = [
      [classJar("ledger-core-1.0.jar", INTERNAL_CLASS), 1],
      [classJar("boot-1.0.jar", `BOOT-INF/classes/${INTERNAL_CLASS}`), 1],
      [classJar("web-1.0.jar", `WEB-INF/classes/${INTERNAL_CLASS}`), 1],
      [classJar("multi-1.0.jar", `META-INF/versions/17/${INTERNAL_CLASS}`), 1],
      [classJar("native-1.0.jmod", `classes/${INTERNAL_CLASS}`), 1],
      [carrying("android-1.0.aar", "classes.jar"), 1],
      [carrying("shared-1.0.aar", "libs/vendor.jar"), 1],
      [carrying("plugin-1.0.hpi", "WEB-INF/lib/plugin.jar"), 2],
      [carrying("site-1.0.war", "WEB-INF/lib/site.jar"), 1],
    ];
    const patterns = policyWith({
      internalPackagePrefix: ["pkg:maven/com.cdxcanary*"],
    });
    for (const [archive, searches] of archives) {
      const control = await observe(
        undefined,
        () => searchAnswer,
        scan(archive),
      );
      assert.strictEqual(
        control.seen.filter((url) =>
          `${url?.url ?? url}`.includes("solrsearch"),
        ).length,
        searches,
        archive,
      );
      const { seen, summary } = await observe(
        patterns,
        () => searchAnswer,
        scan(archive),
      );
      assert.deepStrictEqual(seen, [], archive);
      assert.ok(summary.suppressed.total > 0, archive);
    }
  });

  await it("jar search: a public jar is still identified", async () => {
    for (const jar of [
      classJar("open-1.0.jar", "org/cdxpublic/util/Strings.class"),
      classJar("modular-1.0.jar", "module-info.class"),
      classJar("notes-1.0.jar", "com/cdxcanary/billing/readme.txt"),
    ]) {
      const { seen, result } = await observe(
        policyWith(),
        () => searchAnswer,
        scan(jar),
      );
      assert.strictEqual(seen.length, 1, jar);
      assert.strictEqual(result[0].name, "found", jar);
    }
  });

  await it("jar search: public jars, strict, trust and internal answers", async () => {
    const jar = jarWith("plain-1.0.jar", "Manifest-Version: 1.0\n");
    const open = await observe(policyWith(), () => searchAnswer, scan(jar));
    assert.strictEqual(open.seen.length, 1);
    assert.strictEqual(open.result[0].name, "found");

    const strict = await observe(
      policyWith({ internalPackagePolicy: "strict" }),
      () => searchAnswer,
      scan(jar),
    );
    assert.deepStrictEqual(strict.seen, []);

    const internalAnswer = {
      response: {
        numFound: 1,
        docs: [{ g: "com.cdxcanary", a: "secret", v: "9" }],
      },
    };
    const answered = await observe(
      policyWith(),
      () => internalAnswer,
      scan(jar),
    );
    assert.notStrictEqual(answered.result[0].name, "secret");

    const hinted = jarWith(
      "cdxcanary-trusted-1.0.jar",
      "Manifest-Version: 1.0\n",
    );
    const trusted = await observe(
      policyWith({ internalRegistry: "central.sonatype.com" }),
      () => searchAnswer,
      scan(hinted),
    );
    assert.strictEqual(trusted.seen.length, 1);
  });
});

/** A stored zip holding the given text files. */
function writeZip(out, files) {
  const chunks = [];
  const central = [];
  let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const nameBuf = Buffer.from(name, "utf-8");
    const data = Buffer.from(content, "utf-8");
    let crc = -1;
    for (const byte of data) {
      crc ^= byte;
      for (let k = 0; k < 8; k++) {
        crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
      }
    }
    crc = (crc ^ -1) >>> 0;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    chunks.push(local, nameBuf, data);
    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(20, 4);
    entry.writeUInt16LE(20, 6);
    entry.writeUInt32LE(crc, 16);
    entry.writeUInt32LE(data.length, 20);
    entry.writeUInt32LE(data.length, 24);
    entry.writeUInt16LE(nameBuf.length, 28);
    entry.writeUInt32LE(offset, 42);
    central.push(Buffer.concat([entry, nameBuf]));
    offset += 30 + nameBuf.length + data.length;
  }
  const centralBuf = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(central.length, 8);
  end.writeUInt16LE(central.length, 10);
  end.writeUInt32LE(centralBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  writeFileSync(out, Buffer.concat([...chunks, centralBuf, end]));
}
