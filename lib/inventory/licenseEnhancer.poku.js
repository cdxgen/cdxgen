import { mkdtempSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, test } from "poku";

import { loadSpdxLicenseList } from "./licenseData.js";
import {
  collectPolicyViolations,
  enhanceBom,
  enhanceComponentLicenses,
  enrichLicenseMetadata,
  loadPolicy,
  normalizeLicense,
  parseSpdxExpression,
  resolveLicenseId,
  upgradeDeprecated,
} from "./licenseEnhancer.js";

test("licenseEnhancer resolveLicenseId", () => {
  // Simple ID resolution
  assert.deepStrictEqual(resolveLicenseId("mit"), {
    id: "MIT",
    url: "https://opensource.org/licenses/MIT",
  });
  assert.deepStrictEqual(resolveLicenseId("apache-2.0"), {
    id: "Apache-2.0",
    url: "https://opensource.org/licenses/Apache-2.0",
  });

  // Deprecated ID resolution
  assert.deepStrictEqual(resolveLicenseId("GPL-3.0"), {
    id: "GPL-3.0-only",
    url: "https://opensource.org/licenses/GPL-3.0-only",
  });
  assert.deepStrictEqual(resolveLicenseId("GPL-3.0+"), {
    id: "GPL-3.0-or-later",
    url: "https://opensource.org/licenses/GPL-3.0-or-later",
  });

  // Custom LicenseRef resolution (if licenseRef is true).
  // LicenseRef ids are not valid SPDX ids, so they must be emitted as an
  // `expression`, never in the `id` field (would fail CycloneDX validation).
  assert.deepStrictEqual(
    resolveLicenseId("My custom non-existent license", { licenseRef: true }),
    {
      expression: "LicenseRef-cdxgen-my-custom-non-existent-license",
    },
  );
  assert.strictEqual(
    resolveLicenseId("My custom non-existent license", { licenseRef: false }),
    null,
  );

  // A non-SPDX license from the bundled database resolves to a LicenseRef-*
  // identifier. Without --license-ref it must be left unresolved (null) so the
  // original name is preserved; with it, emitted as an expression (not id).
  assert.strictEqual(resolveLicenseId("Commons Clause"), null);
  assert.deepStrictEqual(
    resolveLicenseId("Commons Clause", { licenseRef: true }),
    { expression: "LicenseRef-scancode-commons-clause" },
  );
});

test("licenseEnhancer upgradeDeprecated", () => {
  assert.strictEqual(upgradeDeprecated("GPL-3.0"), "GPL-3.0-only");
  assert.strictEqual(upgradeDeprecated("GPL-3.0+"), "GPL-3.0-or-later");
  // replaced_by deprecation rule from the bundled database
  assert.strictEqual(upgradeDeprecated("aladdin-md5"), "Zlib");
  // A replacement that leads back to its own table entry is applied once,
  // inside an expression as well as for a bare id
  assert.strictEqual(
    upgradeDeprecated("libtool-exception"),
    "Libtool-exception",
  );
  assert.strictEqual(
    upgradeDeprecated("libtool-exception OR MIT"),
    "LicenseRef-scancode-libtool-exception OR MIT",
  );
  assert.deepStrictEqual(resolveLicenseId("(libtool-exception)"), {
    expression: "LicenseRef-scancode-libtool-exception",
  });
});

test("licenseEnhancer normalizeLicense", () => {
  // String input
  assert.deepStrictEqual(normalizeLicense("mit"), {
    id: "MIT",
    url: "https://opensource.org/licenses/MIT",
  });

  // Object input with id
  assert.deepStrictEqual(normalizeLicense({ id: "mit" }), {
    id: "MIT",
    url: "https://opensource.org/licenses/MIT",
  });

  // Object input with name
  assert.deepStrictEqual(normalizeLicense({ name: "mit" }), {
    id: "MIT",
    url: "https://opensource.org/licenses/MIT",
  });

  // Object input with expression
  assert.deepStrictEqual(
    normalizeLicense({ expression: "mit or apache-2.0" }),
    {
      expression: "MIT OR Apache-2.0",
    },
  );

  // A non-SPDX named license must be preserved as-is by default (never coerced
  // into an invalid {id:"LicenseRef-..."}).
  assert.deepStrictEqual(normalizeLicense({ name: "Commons Clause" }), {
    name: "Commons Clause",
  });

  // With licenseRef enabled it becomes a valid expression, not an id.
  assert.deepStrictEqual(
    normalizeLicense({ name: "Commons Clause" }, { licenseRef: true }),
    { expression: "LicenseRef-scancode-commons-clause" },
  );

  // Idempotency: enhancing an already-normalized license is stable.
  const once = normalizeLicense("Apache 2.0");
  assert.deepStrictEqual(normalizeLicense(once), once);

  // An expression nested inside a `license` wrapper must be hoisted to the
  // license-choice level ({ expression }), never left as { license: { expression } }
  // which is invalid per the CycloneDX schema.
  assert.deepStrictEqual(
    normalizeLicense({
      license: { name: "GPL-2.0-or-later OR Classpath-exception-2.0" },
    }),
    { expression: "GPL-2.0-or-later OR Classpath-exception-2.0" },
  );
  assert.deepStrictEqual(
    normalizeLicense({ license: { expression: "mit or apache-2.0" } }),
    { expression: "MIT OR Apache-2.0" },
  );
  // acknowledgement is preserved when hoisting.
  assert.deepStrictEqual(
    normalizeLicense({
      license: { expression: "MIT OR Apache-2.0" },
      acknowledgement: "declared",
    }),
    { expression: "MIT OR Apache-2.0", acknowledgement: "declared" },
  );
});

test("licenseEnhancer enhanceComponentLicenses", () => {
  const component = {
    name: "test-pkg",
    licenses: [
      { id: "mit" },
      { name: "Apache 2.0" },
      "MIT", // Duplicate
    ],
  };

  enhanceComponentLicenses(component);
  assert.deepStrictEqual(component.licenses, [
    { id: "MIT", url: "https://opensource.org/licenses/MIT" },
    { id: "Apache-2.0", url: "https://opensource.org/licenses/Apache-2.0" },
  ]);
});

test("licenseEnhancer license-choice collapse is spec-version aware", () => {
  // A license object alongside an expression is invalid pre-1.7 (must be a
  // single SPDX-expression tuple) but valid in 1.7 (mixed list permitted).
  const mkComponent = () => ({
    name: "dep",
    purl: "pkg:maven/x/y@1",
    licenses: [
      { license: { id: "Apache-2.0" } },
      { license: { name: "mit or isc" } },
    ],
  });

  // Pre-1.7: collapse into a single combined expression.
  const pre = { components: [mkComponent()] };
  enhanceBom(pre, { specVersion: 1.6 });
  assert.deepStrictEqual(pre.components[0].licenses, [
    { expression: "Apache-2.0 AND (MIT OR ISC)" },
  ]);

  // 1.7: keep the mixed list (license object + hoisted expression).
  const v17 = { components: [mkComponent()] };
  enhanceBom(v17, { specVersion: 1.7 });
  assert.deepStrictEqual(v17.components[0].licenses, [
    {
      license: {
        id: "Apache-2.0",
        url: "https://opensource.org/licenses/Apache-2.0",
      },
    },
    { expression: "MIT OR ISC" },
  ]);
});

test("licenseEnhancer enrichLicenseMetadata and policy", () => {
  // Create a temporary policy file
  const policyFile = join(process.cwd(), "temp-policy.yaml");
  writeFileSync(
    policyFile,
    `
license_policies:
  - license_key: MIT
    label: Approved
  - category: Copyleft
    label: Prohibited
`,
  );

  try {
    const opts = {
      licenseEnrich: true,
      licensePolicy: policyFile,
    };

    // Test permissive license enrichment
    const lic1 = { id: "MIT" };
    const bom = {
      components: [
        {
          name: "pkg1",
          licenses: [lic1],
        },
      ],
    };

    enhanceBom(bom, opts);

    const enrichedLic1 =
      bom.components[0].licenses[0].license || bom.components[0].licenses[0];
    assert.ok(enrichedLic1.properties);

    const category = enrichedLic1.properties.find(
      (p) => p.name === "cdx:license:category",
    );
    assert.strictEqual(category.value, "Permissive");

    const alert = enrichedLic1.properties.find(
      (p) => p.name === "cdx:license:complianceAlert",
    );
    assert.strictEqual(alert.value, "pass");

    // Component level properties validation
    const comp1 = bom.components[0];
    const compAlert = comp1.properties.find(
      (p) => p.name === "cdx:license:complianceAlert",
    );
    assert.strictEqual(compAlert.value, "pass");
  } finally {
    try {
      unlinkSync(policyFile);
    } catch (_e) {
      // ignore
    }
  }
});

test("licenseEnhancer collectPolicyViolations", () => {
  const policy = {
    license_policies: [
      { license_key: "GPL-3.0-only", label: "prohibited" },
      { license_key: "BSD-2-Clause", label: "warning" },
      { category: "Copyleft", label: "prohibited" },
    ],
  };
  const bom = {
    metadata: {
      component: {
        name: "root",
        purl: "pkg:npm/root@1.0.0",
        version: "1.0.0",
        licenses: [{ license: { id: "MIT" } }],
      },
    },
    components: [
      {
        name: "gpllib",
        purl: "pkg:npm/gpllib@1.0.0",
        version: "1.0.0",
        licenses: [{ license: { id: "GPL-3.0-only" } }],
      },
      {
        name: "bsdlib",
        purl: "pkg:npm/bsdlib@2.0.0",
        version: "2.0.0",
        licenses: [{ license: { id: "BSD-2-Clause" } }],
      },
      {
        name: "exprlib",
        purl: "pkg:npm/exprlib@3.0.0",
        version: "3.0.0",
        // Every license joined by AND applies.
        licenses: [{ expression: "MIT AND GPL-3.0-only" }],
      },
      {
        name: "choicelib",
        purl: "pkg:npm/choicelib@4.0.0",
        version: "4.0.0",
        // MIT can be picked, so the prohibited option does not matter.
        licenses: [{ expression: "MIT OR GPL-3.0-only" }],
      },
      {
        name: "permissive",
        purl: "pkg:npm/permissive@1.0.0",
        licenses: [{ license: { id: "MIT" } }],
      },
    ],
  };

  // Default: prohibited only (no warnings).
  const errorsOnly = collectPolicyViolations(bom, policy);
  assert.deepStrictEqual(errorsOnly.map((v) => v.ref).sort(), [
    "pkg:npm/exprlib@3.0.0",
    "pkg:npm/gpllib@1.0.0",
  ]);
  assert.ok(errorsOnly.every((v) => v.alert === "error"));

  // With warnings included.
  const withWarnings = collectPolicyViolations(bom, policy, {
    includeWarnings: true,
  });
  const bsd = withWarnings.find((v) => v.ref === "pkg:npm/bsdlib@2.0.0");
  assert.strictEqual(bsd.alert, "warning");
  assert.strictEqual(bsd.license, "BSD-2-Clause");
  // The permissive MIT component is never flagged.
  assert.ok(!withWarnings.some((v) => v.ref === "pkg:npm/permissive@1.0.0"));

  // No policy / no bom => no violations.
  assert.deepStrictEqual(collectPolicyViolations(bom, null), []);
  assert.deepStrictEqual(collectPolicyViolations(null, policy), []);
});

test("licenseEnhancer collectPolicyViolations bounds the component identity copied into each violation", () => {
  const policy = {
    license_policies: [{ license_key: "GPL-3.0-only", label: "prohibited" }],
  };
  const licenses = [
    { expression: "GPL-3.0-only AND MIT" },
    { expression: "GPL-3.0-only AND ISC" },
  ];
  const oversized = "r".repeat(100000);
  for (const field of ["purl", "bom-ref"]) {
    const violations = collectPolicyViolations(
      {
        components: [
          { [field]: oversized, name: oversized, version: oversized, licenses },
        ],
      },
      policy,
    );
    assert.strictEqual(violations.length, 2);
    for (const violation of violations) {
      for (const value of [violation.ref, violation.name, violation.version]) {
        assert.strictEqual(value.length, 1024);
        assert.ok(value.endsWith("…"));
        assert.ok(oversized.startsWith(value.slice(0, -1)));
      }
    }
  }

  // An identity of ordinary length is reported unchanged.
  const purl = `pkg:npm/lib@1.0.0?download_url=https://example.com/${"a".repeat(900)}`;
  const [intact] = collectPolicyViolations(
    { components: [{ purl, name: "lib", version: "1.0.0", licenses }] },
    policy,
  );
  assert.strictEqual(intact.ref, purl);
  assert.strictEqual(intact.name, "lib");
  assert.strictEqual(intact.version, "1.0.0");

  // Objects and arrays in place of the identity strings are not copied.
  const [malformed] = collectPolicyViolations(
    {
      components: [
        {
          purl: [oversized],
          "bom-ref": { ref: oversized },
          name: "lib",
          version: [oversized],
          licenses,
        },
      ],
    },
    policy,
  );
  assert.strictEqual(malformed.ref, "lib");
  assert.strictEqual(malformed.name, "lib");
  assert.strictEqual(malformed.version, undefined);
});

test("licenseEnhancer keeps an existing LicenseRef unchanged", () => {
  const ref = "LicenseRef-HMMH-Internal-Use";
  assert.deepStrictEqual(resolveLicenseId(ref, { licenseRef: true }), {
    expression: ref,
  });
  // A second pass over the output must not add another prefix.
  const once = normalizeLicense({ name: ref }, { licenseRef: true });
  assert.deepStrictEqual(once, { expression: ref });
  assert.deepStrictEqual(normalizeLicense(once, { licenseRef: true }), once);
  assert.deepStrictEqual(
    normalizeLicense({ expression: ref }, { licenseRef: true }),
    { expression: ref },
  );
});

test("licenseEnhancer bounds an unrecognized compliance label", () => {
  const alertOf = (label) =>
    enrichLicenseMetadata(
      { license: { name: "some-unknown-license" } },
      { license_policies: [{ category: "Unstated License", label }] },
    ).license.properties?.find((p) => p.name === "cdx:license:complianceAlert")
      ?.value;
  assert.strictEqual(alertOf("denied"), "denied");
  assert.strictEqual(alertOf("prohibited"), "error");
  assert.strictEqual(alertOf("z".repeat(100000)), "z".repeat(64));
  assert.strictEqual(alertOf(42), undefined);
});

test("licenseEnhancer policy lookup keeps first entry and ignores junk", () => {
  const bom = {
    components: [
      {
        name: "gpllib",
        purl: "pkg:npm/gpllib@1.0.0",
        licenses: [{ license: { id: "GPL-3.0-only" } }],
      },
    ],
  };
  // The first entry for a key wins, as with a top-down scan.
  const duplicated = {
    license_policies: [
      { license_key: "gpl-3.0-only", label: "warning" },
      { license_key: "GPL-3.0-only", label: "prohibited" },
    ],
  };
  assert.deepStrictEqual(collectPolicyViolations(bom, duplicated), []);
  assert.strictEqual(
    collectPolicyViolations(bom, duplicated, { includeWarnings: true })[0]
      .alert,
    "warning",
  );
  // Entries and keys that are not of the expected shape are skipped, and a
  // license_policies value that is not a list yields no alerts.
  const junk = {
    license_policies: [
      null,
      "GPL-3.0-only",
      { license_key: 42, label: "prohibited" },
      { category: ["Copyleft"], label: "prohibited" },
      { license_key: "GPL-3.0-only", label: "prohibited" },
    ],
  };
  assert.strictEqual(collectPolicyViolations(bom, junk).length, 1);
  assert.deepStrictEqual(
    collectPolicyViolations(bom, { license_policies: "GPL-3.0-only" }),
    [],
  );
});

test("licenseEnhancer looks up a large policy in time proportional to the BOM", () => {
  const policy = {
    license_policies: [
      ...Array.from({ length: 40000 }, (_, index) => ({
        license_key: `LicenseRef-unused-${index}`,
        label: "prohibited",
      })),
      { license_key: "GPL-3.0-only", label: "prohibited" },
    ],
  };
  const bom = {
    components: Array.from({ length: 10000 }, (_, index) => ({
      name: `lib${index}`,
      purl: `pkg:npm/lib${index}@1.0.0`,
      licenses: [{ expression: "MIT OR GPL-3.0-only OR Apache-2.0" }],
    })),
  };
  const violations = collectPolicyViolations(bom, policy);
  assert.ok(Array.isArray(violations));
});

test("licenseEnhancer loadPolicy escapes control characters in its error", () => {
  const messages = [];
  const originalError = console.error;
  console.error = (...args) => messages.push(args.join(" "));
  try {
    assert.strictEqual(
      loadPolicy(join("missing-dir", "policy\u001b[2K.yaml")),
      null,
    );
  } finally {
    console.error = originalError;
  }
  assert.strictEqual(messages.length, 1);
  assert.ok(!messages[0].includes("\u001b"), "no raw escape character");
  assert.ok(messages[0].includes("policy\\u001b[2K.yaml"));
});

// Runs one component through both evaluation paths: the alert written into the
// BOM at generation time and the violations cdx-audit reports.
function evaluateBothPaths(policy, component) {
  const violations = collectPolicyViolations(
    { components: [structuredClone(component)] },
    policy,
    { includeWarnings: true },
  );
  const policyFile = join(
    mkdtempSync(join(tmpdir(), "cdxgen-policy-")),
    "policy.yml",
  );
  // JSON is valid YAML.
  writeFileSync(policyFile, JSON.stringify(policy));
  try {
    const bom = { components: [structuredClone(component)] };
    enhanceBom(bom, {
      licenseEnrich: true,
      licensePolicy: policyFile,
      specVersion: 1.7,
    });
    const generated = bom.components[0].properties?.find(
      (p) => p.name === "cdx:license:complianceAlert",
    )?.value;
    return { generated, reported: violations.map((v) => v.alert) };
  } finally {
    rmSync(dirname(policyFile), { recursive: true, force: true });
  }
}

test("licenseEnhancer judges OR by its best option and AND by its worst", () => {
  const policy = {
    license_policies: [
      { license_key: "MIT", label: "approved" },
      { license_key: "MPL-2.0", label: "warning" },
      { license_key: "GPL-2.0-only", label: "prohibited" },
      { license_key: "GPL-3.0-only", label: "prohibited" },
    ],
  };
  // Apache-2.0 and ISC are not mentioned by the policy.
  for (const [expression, alert] of [
    ["Apache-2.0 OR GPL-2.0-only", undefined],
    ["GPL-2.0-only OR Apache-2.0", undefined],
    ["GPL-2.0-only OR MIT", "pass"],
    ["Apache-2.0 OR MIT", "pass"],
    ["GPL-2.0-only OR MPL-2.0", "warning"],
    ["GPL-2.0-only OR GPL-3.0-only", "error"],
    ["Apache-2.0 AND GPL-2.0-only", "error"],
    ["GPL-2.0-only AND (MIT OR Apache-2.0)", "error"],
    ["(GPL-2.0-only OR MIT) AND ISC", "pass"],
    ["(GPL-2.0-only AND MIT) OR GPL-3.0-only", "error"],
    ["(GPL-2.0-only AND MIT) OR ISC", undefined],
    ["GPL-2.0-only WITH Classpath-exception-2.0", "error"],
    ["GPL-2.0-only WITH Classpath-exception-2.0 OR ISC", undefined],
  ]) {
    const { generated, reported } = evaluateBothPaths(policy, {
      name: "lib",
      purl: "pkg:npm/lib@1.0.0",
      licenses: [{ expression }],
    });
    assert.strictEqual(generated, alert, expression);
    assert.deepStrictEqual(
      reported,
      alert && alert !== "pass" ? [alert] : [],
      expression,
    );
  }
});

test("licenseEnhancer evaluates an expression listed next to an approved license", () => {
  const { generated, reported } = evaluateBothPaths(
    {
      license_policies: [
        { license_key: "MIT", label: "approved" },
        { license_key: "GPL-2.0-only", label: "prohibited" },
      ],
    },
    {
      name: "lib",
      purl: "pkg:npm/lib@1.0.0",
      licenses: [
        { license: { id: "MIT" } },
        { expression: "ISC AND GPL-2.0-only" },
      ],
    },
  );
  assert.strictEqual(generated, "error");
  assert.deepStrictEqual(reported, ["error"]);
});

test("licenseEnhancer package exceptions cover only the named package and license", () => {
  const exception = {
    purl: "pkg:maven/org.example/lib@1.0.0",
    license_key: "lgpl-2.1-only",
    reason: "Reviewed.",
  };
  const evaluate = (entry, purl, licenses) =>
    evaluateBothPaths(
      {
        license_policies: [
          { license_key: "LGPL-2.1-only", label: "prohibited" },
          { license_key: "GPL-3.0-only", label: "prohibited" },
        ],
        package_exceptions: [null, "junk", entry],
      },
      { name: "lib", purl, licenses },
    );
  const lgpl = [{ license: { id: "LGPL-2.1-only" } }];
  const accepted = { generated: "pass", reported: [] };
  const flagged = { generated: "error", reported: ["error"] };
  const anyVersion = { ...exception, purl: "pkg:maven/org.example/lib" };

  for (const [label, entry, purl, licenses, expected] of [
    ["exact", exception, exception.purl, lgpl, accepted],
    ["qualifiers", exception, `${exception.purl}?type=jar`, lgpl, accepted],
    [
      "inside an expression",
      exception,
      exception.purl,
      [{ expression: "LGPL-2.1-only AND MIT" }],
      accepted,
    ],
    [
      "every version",
      anyVersion,
      "pkg:maven/org.example/lib@9.0.0",
      lgpl,
      accepted,
    ],
    [
      "other version",
      exception,
      "pkg:maven/org.example/lib@1.0.1",
      lgpl,
      flagged,
    ],
    [
      "other name",
      exception,
      "pkg:maven/org.example/lib2@1.0.0",
      lgpl,
      flagged,
    ],
    [
      "other namespace",
      exception,
      "pkg:maven/org.other/lib@1.0.0",
      lgpl,
      flagged,
    ],
    ["other type", exception, "pkg:npm/org.example/lib@1.0.0", lgpl, flagged],
    ["no purl", exception, undefined, lgpl, flagged],
    [
      "other license",
      exception,
      exception.purl,
      [{ license: { id: "GPL-3.0-only" } }],
      flagged,
    ],
    [
      "additional license",
      exception,
      exception.purl,
      [...lgpl, { expression: "MIT AND GPL-3.0-only" }],
      flagged,
    ],
    ["no reason", { ...exception, reason: " " }, exception.purl, lgpl, flagged],
    [
      "no license",
      { ...exception, license_key: undefined },
      exception.purl,
      lgpl,
      flagged,
    ],
    [
      "unreadable purl",
      { ...exception, purl: "org.example/lib" },
      exception.purl,
      lgpl,
      flagged,
    ],
  ]) {
    assert.deepStrictEqual(evaluate(entry, purl, licenses), expected, label);
  }
});

// The equivalents of the deprecated identifiers of SPDX. Those of the GNU
// licenses get `-only` or `-or-later`, and any other is kept.
const DEPRECATED_MEANING = {
  "BSD-2-Clause-FreeBSD": "BSD-2-Clause-Views",
  "BSD-2-Clause-NetBSD": "BSD-2-Clause",
  "GPL-2.0-with-GCC-exception": "GPL-2.0-only WITH GCC-exception-2.0",
  "GPL-2.0-with-autoconf-exception": "GPL-2.0-only WITH Autoconf-exception-2.0",
  "GPL-2.0-with-bison-exception": "GPL-2.0-only WITH Bison-exception-2.2",
  "GPL-2.0-with-classpath-exception":
    "GPL-2.0-only WITH Classpath-exception-2.0",
  "GPL-2.0-with-font-exception": "GPL-2.0-only WITH Font-exception-2.0",
  "GPL-3.0-with-GCC-exception": "GPL-3.0-only WITH GCC-exception-3.1",
  "GPL-3.0-with-autoconf-exception": "GPL-3.0-only WITH Autoconf-exception-3.0",
  "Nokia-Qt-exception-1.1": "Qt-LGPL-exception-1.1",
  Nunit: "zlib-acknowledgement",
  "StandardML-NJ": "SMLNJ",
  "bzip2-1.0.5": "bzip2-1.0.6",
  "eCos-2.0": "GPL-2.0-or-later WITH eCos-exception-2.0",
  wxWindows: "LGPL-2.0-or-later WITH WxWindows-exception-3.1",
};

test("no SPDX identifier is changed into another license", () => {
  const { licenses, exceptions } = loadSpdxLicenseList();
  const resolve = (text) => {
    const license = resolveLicenseId(text);
    return license?.id || license?.expression;
  };
  const expectedFor = (id, { isDeprecated }) => {
    if (isDeprecated && /^(?:A|L)?GPL-[\d.]+\+?$|^GFDL-[\d.]+$/.test(id)) {
      return id.endsWith("+") ? `${id.slice(0, -1)}-or-later` : `${id}-only`;
    }
    return (isDeprecated && DEPRECATED_MEANING[id]) || id;
  };
  const wrong = [];
  const check = (text, expected) => {
    const found = resolve(text);
    if (found !== expected) {
      wrong.push(`${text}: ${found} instead of ${expected}`);
    }
  };
  for (const [id, entry] of Object.entries(licenses)) {
    const expected = expectedFor(id, entry);
    check(id, expected);
    check(id.toLowerCase(), expected);
    check(`${id} AND MIT`, `${expected} AND MIT`);
  }
  for (const [id, entry] of Object.entries(exceptions)) {
    check(id, expectedFor(id, entry));
    check(`GPL-2.0-only WITH ${id}`, `GPL-2.0-only WITH ${id}`);
  }
  assert.deepStrictEqual(wrong, []);
});

test("the short name of an exception becomes the listed one", () => {
  for (const [deprecatedId, expected] of Object.entries(DEPRECATED_MEANING)) {
    const [family, exception] = deprecatedId.split("-with-");
    if (!exception) {
      continue;
    }
    const listedName = expected.split(" WITH ")[1];
    for (const suffix of ["", "-only", "-or-later"]) {
      const license = {
        license: { name: `${family}${suffix} WITH ${exception}` },
      };
      const expression = `${family}${suffix || "-only"} WITH ${listedName}`;
      assert.deepStrictEqual(
        enhanceComponentLicenses({ licenses: [license] }).licenses,
        [{ expression }],
      );
      assert.ok(parseSpdxExpression(expression).valid);
    }
  }
  // Only the exceptions of a deprecated id have a known version.
  const unknown = "GPL-3.0-only WITH font-exception";
  assert.strictEqual(resolveLicenseId(unknown).expression, unknown);
});
