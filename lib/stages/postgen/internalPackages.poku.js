import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { assert, describe, it } from "poku";

import {
  createPackagePolicy,
  withPackagePolicy,
} from "../../core/packagePolicy.js";
import { trimComponents } from "../../inventory/depsUtils.js";
import { auditBom } from "./auditBom.js";
import {
  applyInternalPackageProperties,
  internalNameExposureCheck,
} from "./internalPackages.js";
import { scoreReflection } from "./introspection/score.js";
import { postProcess } from "./postgen.js";
import { convertCycloneDxToSpdx } from "./spdxConverter.js";
import { applySpecVersionCompatibility } from "./specVersionCompat.js";

const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-internal-"));
process.on("exit", () => rmSync(workDir, { recursive: true, force: true }));

const PATTERNS = ["@cdxcanary/", "cdxcanary-", "cdxcanary_"];
const TRUSTED = "npm.corp.invalid";

const policyOf = (options = {}, env = {}) =>
  createPackagePolicy({
    options: {
      internalPackagePrefix: PATTERNS,
      internalRegistry: [TRUSTED],
      ...options,
    },
    env,
  });
const noPatterns = () => createPackagePolicy({ env: {} });
const under = (policy, fn) => withPackagePolicy(policy, fn);

const component = (purl, extra = {}) => ({
  type: "library",
  name: decodeURIComponent(purl.split("@")[0].split("/").at(-1)),
  version: "1.0.0",
  purl,
  "bom-ref": purl,
  ...extra,
});

const bomOf = (components) => ({
  bomFormat: "CycloneDX",
  specVersion: "1.7",
  serialNumber: "urn:uuid:00000000-0000-4000-8000-000000000000",
  version: 1,
  metadata: {
    component: component("pkg:npm/app@1.0.0", { type: "application" }),
  },
  components,
});

const properties = (subject) =>
  Object.fromEntries(
    (subject.properties || []).map(({ name, value }) => [name, value]),
  );

await describe("marking internal components", async () => {
  await it("leaves a BOM as it is without patterns", () => {
    const bom = bomOf([component("pkg:npm/%40cdxcanary/billing@1.0.0")]);
    const before = JSON.stringify(bom);
    under(noPatterns(), () => applyInternalPackageProperties(bom));
    assert.strictEqual(JSON.stringify(bom), before);
    under(policyOf(), () => applyInternalPackageProperties(bom));
    assert.notStrictEqual(JSON.stringify(bom), before);
  });

  await it("names the source kind and counts, never a pattern or host", () => {
    const bom = bomOf([
      component("pkg:npm/%40cdxcanary/billing@1.0.0"),
      component("pkg:npm/leftpad@1.0.0"),
      {
        type: "library",
        name: "aliased",
        purl: "pkg:npm/aliased@1.0.0",
        properties: [{ name: "cdx:pnpm:alias", value: "@cdxcanary/real" }],
      },
    ]);
    const policy = policyOf();
    policy.recordSuppressed("npm");
    policy.recordTool("npm", "unsafe", "x");
    policy.recordTool("go", "made-safe", "y");
    policy.recordRefused("registry.npmjs.org", "npm");
    under(policy, () => applyInternalPackageProperties(bom));
    assert.strictEqual(
      properties(bom.components[0])["cdx:pkg:internal"],
      "true",
    );
    assert.strictEqual(
      properties(bom.components[0])["cdx:pkg:internalSource"],
      "operator",
    );
    assert.strictEqual(bom.components[1].properties, undefined);
    assert.strictEqual(
      properties(bom.components[2])["cdx:pkg:internal"],
      "true",
    );
    assert.deepStrictEqual(properties(bom.metadata), {
      "cdx:pkg:internalPackagePolicy": "safe",
      "cdx:pkg:internalCount": "2",
      "cdx:pkg:suppressedLookupCount": "1",
      "cdx:pkg:suppressedLookupEcosystems": "npm=1",
      "cdx:pkg:skippedToolCount": "1",
      "cdx:pkg:refusedRequestCount": "1",
    });
    const text = JSON.stringify(bom);
    assert.ok(!text.includes("cdxcanary-"));
    assert.ok(!text.includes('"@cdxcanary/"'));
    assert.ok(!text.includes(TRUSTED));
    assert.ok(!text.includes("registry.npmjs.org"));
  });

  await it("treats an imported mark as a reason to be more private", () => {
    const marked = (value, source) =>
      component("pkg:npm/unrelated@1.0.0", {
        properties: [
          { name: "cdx:pkg:internal", value },
          { name: "cdx:pkg:internalSource", value: source },
          { name: "cdx:pkg:resolvedPublicRegistry", value: "evil.invalid" },
        ],
      });
    const bom = bomOf([
      marked("true", "pkg:npm/@secret/"),
      component("pkg:npm/%40cdxcanary/billing@1.0.0", {
        properties: [{ name: "cdx:pkg:internal", value: "false" }],
      }),
    ]);
    under(noPatterns(), () => applyInternalPackageProperties(bom));
    assert.deepStrictEqual(properties(bom.components[0]), {
      "cdx:pkg:internal": "true",
      "cdx:pkg:internalSource": "bom-input",
    });
    under(policyOf(), () => applyInternalPackageProperties(bom));
    assert.deepStrictEqual(
      bom.components[1].properties.filter((p) => p.name === "cdx:pkg:internal"),
      [{ name: "cdx:pkg:internal", value: "true" }],
    );
  });

  await it("removes registry data an imported BOM cannot account for", () => {
    const enriched = (extra = []) =>
      component("pkg:npm/%40cdxcanary/billing@1.0.0", {
        description: "a public look-alike",
        publisher: "stranger",
        licenses: [{ license: { id: "MIT" } }],
        hashes: [{ alg: "SHA-1", content: "a".repeat(40) }],
        externalReferences: [
          { type: "vcs", url: "https://github.com/stranger/billing" },
          { type: "website", url: `https://${TRUSTED}/billing` },
        ],
        properties: [
          { name: "cdx:npm:publisher", value: "stranger" },
          { name: "cdx:npm:hasInstallScript", value: "true" },
          ...extra,
        ],
      });
    const imported = bomOf([enriched()]);
    under(policyOf(), () =>
      applyInternalPackageProperties(imported, { imported: true }),
    );
    const stripped = imported.components[0];
    for (const field of ["description", "publisher", "licenses", "hashes"]) {
      assert.strictEqual(stripped[field], undefined, field);
    }
    assert.deepStrictEqual(stripped.externalReferences, [
      { type: "website", url: `https://${TRUSTED}/billing` },
    ]);
    assert.strictEqual(properties(stripped)["cdx:npm:publisher"], undefined);
    assert.strictEqual(
      properties(stripped)["cdx:npm:hasInstallScript"],
      "true",
    );
    // Controls: made by this run, or already marked, it keeps what it has.
    for (const [bom, context] of [
      [bomOf([enriched()]), {}],
      [
        bomOf([enriched([{ name: "cdx:pkg:internal", value: "true" }])]),
        { imported: true },
      ],
    ]) {
      under(policyOf(), () => applyInternalPackageProperties(bom, context));
      assert.strictEqual(bom.components[0].description, "a public look-alike");
    }
  });

  await it("survives merging, filtering, 2.0 and SPDX export", async () => {
    const merged = trimComponents([
      component("pkg:npm/%40cdxcanary/billing@1.0.0"),
      component("pkg:npm/%40cdxcanary/billing@1.0.0", {
        properties: [{ name: "cdx:pkg:internal", value: "true" }],
      }),
    ]);
    for (const specVersion of [1.7, 2.0]) {
      const bom = bomOf([
        ...structuredClone(merged),
        component("pkg:npm/dev@1.0.0", { scope: "optional" }),
      ]);
      bom.specVersion = String(specVersion);
      const result = await under(policyOf(), () =>
        postProcess(
          { bomJson: bom },
          { specVersion, requiredOnly: true, projectType: ["js"] },
        ),
      );
      const model = result.internalBomJson || result.bomJson;
      assert.strictEqual(model.components.length, 1);
      assert.ok(
        JSON.stringify(result.bomJson).includes("cdx:pkg:internalSource"),
      );
      assert.strictEqual(
        properties(model.metadata)["cdx:pkg:internalCount"],
        "1",
      );
      const spdx = JSON.stringify(convertCycloneDxToSpdx(model, {}));
      assert.ok(spdx.includes("cdx:pkg:internal"));
      assert.ok(spdx.includes("cdx:pkg:internalCount"));
    }
  });

  await it("is skipped by postProcess without patterns", async () => {
    const result = await under(noPatterns(), () =>
      postProcess(
        {
          bomJson: bomOf([component("pkg:npm/%40cdxcanary/billing@1.0.0")]),
        },
        { specVersion: 1.7 },
      ),
    );
    assert.ok(!JSON.stringify(result.bomJson).includes("cdx:pkg:"));
  });

  await it("treats a BOM evinse read from a file as imported", async () => {
    const result = await under(policyOf(), () =>
      postProcess(
        {
          bomJson: bomOf([
            component("pkg:npm/%40cdxcanary/billing@1.0.0", {
              description: "a public look-alike",
            }),
          ]),
        },
        { specVersion: 1.7, input: "bom.json" },
      ),
    );
    assert.strictEqual(result.bomJson.components[0].description, undefined);
  });
});

await describe("the names the lookups ask about", async () => {
  const policy = () =>
    createPackagePolicy({
      options: {
        internalPackagePrefix: [
          "@cdxcanary/",
          "cdxcanary",
          "pkg:maven/io.corp.invalid/cdxscala_2.13",
          "pkg:docker/cdxdelta/",
          "example-org/cdxcanary-net",
        ],
      },
      env: {},
    });
  const property = (name, value) => ({ properties: [{ name, value }] });
  const terraform = (path, extra) =>
    component(`pkg:generic/registry.terraform.io/${path}@1.0.0`, extra);
  const internal = () => [
    component("pkg:npm/%40jsr/cdxcanary__billing@1.0.0"),
    component("pkg:jsr/%40cdxcanary/billing@1.0.0"),
    terraform("cdxcanary/infra"),
    terraform("cdxcanary/net/aws"),
    terraform("example-org/cdxcanary-net/aws", {
      group: "registry.terraform.io/example-org",
      name: "cdxcanary-net/aws",
      ...property(
        "cdx:tf:address",
        "registry.terraform.io/example-org/cdxcanary-net/aws",
      ),
    }),
    component("pkg:maven/io.corp.invalid/cdxscala@1.0.0?type=jar", {
      group: "io.corp.invalid",
      name: "cdxscala",
      ...property("cdx:scala:compilerVersion", "2.13"),
    }),
    component(
      "pkg:oci/app@1.0?repository_url=registry.corp.invalid%2Fcdxdelta%2Fapp",
    ),
  ];
  const nearMisses = () => [
    component("pkg:npm/%40jsr/std__path@1.0.0"),
    component("pkg:jsr/%40std/path@1.0.0"),
    terraform("hashicorp/aws"),
    terraform("hashicorp/consul/aws"),
    component("pkg:maven/io.corp.invalid/cdxscala@1.0.0?type=jar", {
      group: "io.corp.invalid",
      name: "cdxscala",
    }),
    component(
      "pkg:oci/app@1.0?repository_url=registry.corp.invalid%2Fother%2Fapp",
    ),
  ];
  const described = (items) =>
    items.map((item) => ({ ...item, description: "a public look-alike" }));
  const marks = (items) =>
    items.map((item) => properties(item)["cdx:pkg:internal"]);

  await it("marks a component by them, and not a near miss", () => {
    const bom = bomOf([...internal(), ...nearMisses()]);
    under(policy(), () => applyInternalPackageProperties(bom));
    assert.deepStrictEqual(marks(bom.components), [
      ...internal().map(() => "true"),
      ...nearMisses().map(() => undefined),
    ]);
  });

  await it("removes their registry data from an imported BOM only", () => {
    const bom = bomOf(described([...internal(), ...nearMisses()]));
    under(policy(), () =>
      applyInternalPackageProperties(bom, { imported: true }),
    );
    assert.deepStrictEqual(
      bom.components.map((item) => item.description),
      [
        ...internal().map(() => undefined),
        ...nearMisses().map(() => "a public look-alike"),
      ],
    );
  });

  const held = () => {
    const [npm, jsr, provider] = described(internal());
    return bomOf([
      component("pkg:npm/holder@1.0.0", {
        components: [component("pkg:npm/%40cdxcanary/nested@1.0.0")],
        pedigree: {
          ancestors: [npm],
          descendants: [jsr],
          variants: [provider, ...described(nearMisses().slice(0, 1))],
        },
      }),
    ]);
  };
  const holdings = ({ components: [holder] }) => [
    ...holder.components,
    ...holder.pedigree.ancestors,
    ...holder.pedigree.descendants,
    ...holder.pedigree.variants,
  ];
  const expected = ["true", "true", "true", "true", undefined];

  await it("marks what a pedigree holds, but no tool or annotator", () => {
    const tool = () => component("pkg:npm/%40cdxcanary/tool@1.0.0");
    const bom = {
      ...held(),
      annotations: [{ annotator: { component: tool() } }],
      declarations: { targets: { components: [tool()] } },
      metadata: { tools: { components: [tool()] } },
    };
    under(policy(), () =>
      applyInternalPackageProperties(bom, { imported: true }),
    );
    assert.deepStrictEqual(marks(holdings(bom)), expected);
    assert.strictEqual(holdings(bom)[1].description, undefined);
    assert.ok(holdings(bom)[4].description);
    assert.deepStrictEqual(marks(bom.declarations.targets.components), [
      "true",
    ]);
    assert.deepStrictEqual(marks(bom.metadata.tools.components), [undefined]);
    assert.strictEqual(
      bom.annotations[0].annotator.component.properties,
      undefined,
    );
  });

  await it("keeps the marks in every spec version", async () => {
    const found = (value, into = {}) => {
      if (value && typeof value === "object") {
        // 2.0 keeps a purl under identifiers.
        const purl =
          value.purl || value.identifiers?.[0]?.identities?.[0]?.value;
        if (purl) {
          into[purl] = properties(value)["cdx:pkg:internal"];
        }
        for (const child of Object.values(value)) {
          found(child, into);
        }
      }
      return into;
    };
    const wanted = found(held());
    holdings(held()).forEach((item, i) => {
      wanted[item.purl] = expected[i];
    });
    for (const specVersion of [1.4, 1.5, 1.6, 1.7, 2.0]) {
      const marked = held();
      under(policy(), () => applyInternalPackageProperties(marked));
      const downgraded = applySpecVersionCompatibility(marked, { specVersion });
      assert.deepStrictEqual(found(downgraded), wanted, `${specVersion}`);
      const { bomJson } = await under(policy(), () =>
        postProcess({ bomJson: held() }, { specVersion }),
      );
      assert.deepStrictEqual(found(bomJson), wanted, `${specVersion}`);
    }
  });
});

await describe("internal package audit rules", async () => {
  const requirements = path.join(workDir, "requirements.txt");
  mkdirSync(workDir, { recursive: true });
  writeFileSync(
    requirements,
    "--index-url https://pypi.corp.invalid/simple\n--extra-index-url https://pypi.org/simple\ncdxcanary-ml==1.0\n",
  );
  writeFileSync(
    path.join(workDir, "single.txt"),
    "--index-url https://pypi.corp.invalid/simple\ncdxcanary-ml==1.0\n",
  );
  const resolved = (url) => ({
    properties: [{ name: "internal:ResolvedUrl", value: url }],
  });
  const findingsOf = async (components, context = {}) => {
    const bom = bomOf(components);
    const findings = await under(policyOf(), () => {
      applyInternalPackageProperties(bom, context);
      return auditBom(bom, { bomAuditCategories: "internal-packages" });
    });
    return findings.map((f) => `${f.ruleId} ${f.location.purl}`).sort();
  };

  await it("finds an internal package resolved publicly", async () => {
    const npm = "pkg:npm/%40cdxcanary/billing@1.0.0";
    const cargo = "pkg:cargo/cdxcanary_core@1.0.0";
    const lock = {
      hashes: [{ alg: "SHA-256", content: "a".repeat(64) }],
      properties: [{ name: "internal:SrcFile", value: "Cargo.lock" }],
    };
    assert.deepStrictEqual(
      await findingsOf([
        component(
          npm,
          resolved("https://registry.npmjs.org/@cdxcanary/billing.tgz"),
        ),
        component(cargo, lock),
      ]),
      [`IPK-001 ${cargo}`, `IPK-001 ${npm}`],
    );
    assert.deepStrictEqual(
      await findingsOf([
        component(npm, resolved(`https://${TRUSTED}/billing.tgz`)),
        component(cargo, {
          ...lock,
          properties: [
            ...lock.properties,
            { name: "cdx:cargo:sourceKind", value: "registry" },
          ],
        }),
      ]),
      [],
    );
  });

  await it("reports an unscoped internal npm name", async () => {
    const purl = "pkg:npm/cdxcanary-utils@1.0.0";
    assert.deepStrictEqual(await findingsOf([component(purl)]), [
      `IPK-002 ${purl}`,
    ]);
    assert.deepStrictEqual(
      await findingsOf([component("pkg:npm/%40cdxcanary/utils@1.0.0")]),
      [],
    );
  });

  await it("reports look-alikes of an internal name", async () => {
    const lookalikes = [
      "pkg:npm/%40cdxcanarv/x@1.0.0",
      "pkg:npm/%40cdxc%D0%B0nary/billing@1.0.0",
      "pkg:npm/cdxcanary.utils@1.0.0",
    ];
    assert.deepStrictEqual(
      await findingsOf(lookalikes.map((purl) => component(purl))),
      lookalikes
        .slice(1)
        .map((purl) => `IPK-003 ${purl}`)
        .sort(),
    );
    assert.deepStrictEqual(
      await findingsOf([component("pkg:npm/cdxcanaries@1.0.0")]),
      [],
    );
  });

  await it("reports a public index beside a private one", async () => {
    const pypi = (file) =>
      component("pkg:pypi/cdxcanary-ml@1.0.0", {
        properties: [{ name: "internal:SrcFile", value: file }],
      });
    assert.deepStrictEqual(
      await findingsOf([pypi("requirements.txt")], { projectPath: workDir }),
      ["IPK-004 pkg:pypi/cdxcanary-ml@1.0.0"],
    );
    assert.deepStrictEqual(
      await findingsOf([pypi("single.txt")], { projectPath: workDir }),
      [],
    );
  });

  await it("finds nothing without patterns, and prints none", async () => {
    const bom = bomOf([
      component(
        "pkg:npm/%40cdxcanary/billing@1.0.0",
        resolved("https://registry.npmjs.org/x.tgz"),
      ),
    ]);
    const options = { bomAuditCategories: "internal-packages" };
    const none = await under(noPatterns(), () => auditBom(bom, options));
    assert.deepStrictEqual(none, []);
    const found = await under(policyOf(), () => auditBom(bom, options));
    assert.strictEqual(found.length, 1);
    assert.ok(!JSON.stringify(found[0].message).includes("@cdxcanary/"));
  });
});

await describe("what a later step changes", async () => {
  await it("does not call a neighbour of a GOPRIVATE path a look-alike", () => {
    const neighbour = component(
      "pkg:golang/git.corp.invalid/cdxcanaryx/tool@v1.0.0",
    );
    const bom = bomOf([neighbour]);
    const policy = createPackagePolicy({
      env: { GOPRIVATE: "git.corp.invalid/cdxcanary" },
    });
    under(policy, () => applyInternalPackageProperties(bom));
    assert.deepStrictEqual(properties(neighbour), {});
  });

  await it("brings the counts up to date when it runs again", () => {
    const bom = bomOf([component("pkg:npm/%40cdxcanary/a@1.0.0")]);
    const policy = policyOf();
    under(policy, () => {
      applyInternalPackageProperties(bom);
      policy.recordSuppressed("npm");
      applyInternalPackageProperties(bom);
    });
    const counts = properties(bom.metadata);
    assert.strictEqual(counts["cdx:pkg:suppressedLookupCount"], "1");
    assert.strictEqual(counts["cdx:pkg:internalCount"], "1");
    assert.strictEqual(
      bom.metadata.properties.length,
      new Set(bom.metadata.properties.map(({ name }) => name)).size,
    );
  });
});

await describe("links and commands offered to a reader", async () => {
  const links = (name) => [
    { type: "website", url: `https://www.nuget.org/packages/${name}/1.0.0/` },
    { type: "vcs", url: `https://github.com/cdxcanary/${name}` },
    { type: "website", url: `https://${TRUSTED}/${name}` },
    {
      type: "distribution",
      url: `https://api.nuget.org/v3-flatcontainer/${name}/1.0.0/${name}.nupkg`,
    },
  ];
  const linked = () =>
    bomOf([
      component("pkg:nuget/cdxcanary.billing@1.0.0", {
        externalReferences: links("cdxcanary.billing"),
      }),
      component("pkg:huggingface/cdxcanary/model@1.0.0", {
        externalReferences: [
          {
            type: "distribution",
            url: "https://huggingface.co/cdxcanary/model",
          },
        ],
      }),
    ]);

  await it("drops the public pages of an internal component", () => {
    const guarded = linked();
    under(policyOf({ internalPackagePrefix: ["cdxcanary"] }), () =>
      applyInternalPackageProperties(guarded),
    );
    const [nuget, model] = guarded.components;
    assert.deepStrictEqual(
      nuget.externalReferences,
      links("cdxcanary.billing").slice(1),
    );
    assert.strictEqual(model.externalReferences, undefined);
    assert.strictEqual(
      properties(model)["cdx:pkg:resolvedPublicRegistry"],
      undefined,
      "a link built from the name is no sign of where it came from",
    );
    const control = linked();
    under(createPackagePolicy({ options: {}, env: {} }), () =>
      applyInternalPackageProperties(control),
    );
    assert.deepStrictEqual(control, linked());
  });

  // Every ecosystem whose catalog entry suggests a command that resolves.
  const catalog = JSON.parse(
    readFileSync(
      new URL("../../../data/remediations.json", import.meta.url),
      "utf-8",
    ),
  );
  const rows = Object.entries(catalog)
    .filter(([id]) => !id.startsWith("internal."))
    .map(([id, entry]) => ({
      ecosystem: id,
      state: "scored",
      tier: "manifest",
      ceilingTier: "resolved",
      componentCount: 1,
      degradations: [{ remediationId: id, impact: entry.impact }],
      findings: [],
    }));
  const RESOLVES =
    /\b(?:npm|pnpm) install(?! -g)|\b(?:mvn|gradle)\b.* (?:package|build)\b|sbt -batch|\b(?:uv|poetry|pdm|pipenv|\{\{pythonManager\}\}) lock\b|\b(?:go mod download|cargo generate-lockfile|cargo metadata|composer install|swift package resolve|dart pub get|mix deps get|cabal freeze)|cdxgen -t /;
  const followable = (scored) =>
    scored.remediations
      .filter((entry) => !entry.blocked)
      .flatMap((entry) =>
        entry.actions.flatMap(({ command }) =>
          command && RESOLVES.test(command) ? [command] : [],
        ),
      );
  const score = (policy) =>
    under(policy, () =>
      scoreReflection({ ecosystems: rows }, catalog, {
        secureMode: false,
        exposesInternalNames: internalNameExposureCheck(bomOf([])),
      }),
    );

  await it("suggests no command that would name one publicly", () => {
    const everyType = [
      "npm",
      "pypi",
      "maven",
      "golang",
      "cargo",
      "composer",
      "swift",
      "nuget",
      "cocoapods",
      "gem",
      "pub",
      "hex",
      "hackage",
    ].map((type) => `pkg:${type}/cdxcanary`);
    const guarded = score(policyOf({ internalPackagePrefix: everyType }));
    assert.deepStrictEqual(followable(guarded), []);
    const control = followable(
      score(createPackagePolicy({ options: {}, env: {} })),
    );
    for (const wanted of ["npm install", "mvn -q package", "cargo"]) {
      assert.ok(
        control.some((command) => command.includes(wanted)),
        `the control offers ${wanted}`,
      );
    }
    under(policyOf({ internalPackagePrefix: everyType }), () => {
      const exposes = internalNameExposureCheck(bomOf([]));
      assert.strictEqual(exposes("npm install"), true);
      // Installing a public tool by name sends no name of the project.
      assert.strictEqual(exposes("npm install -g npm@latest"), false);
      assert.strictEqual(exposes("pip install uv"), false);
      assert.strictEqual(exposes("pip install -r requirements.txt"), true);
    });
  });

  await it("blocks a command for a BOM that only carries the marks", () => {
    const marked = bomOf([
      component("pkg:npm/%40cdxcanary/billing@1.0.0", {
        properties: [{ name: "cdx:pkg:internal", value: "true" }],
      }),
    ]);
    under(createPackagePolicy({ options: {}, env: {} }), () => {
      const exposes = internalNameExposureCheck(marked);
      assert.strictEqual(exposes("npm install"), true);
      assert.strictEqual(exposes("cargo generate-lockfile"), false);
      assert.strictEqual(
        internalNameExposureCheck(bomOf([]))("npm install"),
        false,
      );
    });
  });
});
