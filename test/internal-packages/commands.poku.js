/**
 * The lookups that start from a purl and not from a project: a purl given as
 * the thing to scan, and cdx-audit enriching the components of a BOM.
 */
import { writeFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { readFixture, runRecorded, runScan } from "./recorder.js";
import { findCanaries, formatLeaks } from "./scanner.js";

const PURL = "pkg:npm/%40cdxcanary/billing@1.0.0";

function auditedBom(marked) {
  const component = (purl, name, group, properties) => ({
    type: "library",
    "bom-ref": purl,
    purl,
    name,
    group,
    version: purl.split("@").at(-1),
    ...(properties ? { properties } : {}),
  });
  return JSON.stringify({
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,
    components: [
      component(
        PURL,
        "billing",
        "@cdxcanary",
        marked && [{ name: "cdx:pkg:internal", value: "true" }],
      ),
      component("pkg:npm/left-pad@1.3.0", "left-pad", ""),
    ],
  });
}

const audit = (marked) =>
  runRecorded({
    script: "audit.js",
    args: (root) => {
      const bom = join(root, "bom.json");
      writeFileSync(bom, auditedBom(marked));
      return ["--bom", bom, "--report", "json"];
    },
  });

const asksFor = (run, text) =>
  run.records.some((each) =>
    decodeURIComponent(each.path ?? "").includes(text),
  );

describe("internal package names given as purls", async () => {
  const fixture = readFixture("npm/pnpm-lock");
  const [refused, fetched, marked, unmarked] = await Promise.all([
    runScan(fixture, { guarded: true, target: PURL }),
    runScan(fixture, { target: PURL }),
    audit(true),
    audit(false),
  ]);

  it("refuses to fetch the source of an internal purl", () => {
    assert.notStrictEqual(refused.exitCode, 0, "the run fails");
    assert.match(refused.output, /names an internal package/);
    const leaks = findCanaries(refused.records);
    assert.strictEqual(leaks.length, 0, formatLeaks(leaks) || "no leak");
    assert.ok(findCanaries(fetched.records).length, "the control is blind");
  });

  it("asks nothing about a component that a BOM marks internal", () => {
    const leaks = findCanaries(marked.records);
    assert.strictEqual(leaks.length, 0, formatLeaks(leaks) || "no leak");
    assert.ok(asksFor(marked, "left-pad"), "the public one is looked up");
    assert.ok(findCanaries(unmarked.records).length, "the control is blind");
  });
});

/** The pages on jsr.io that a BOM links the fixture's internal package to. */
const jsrLinks = (run) =>
  (run.bom?.components ?? [])
    .flatMap((component) => component.externalReferences ?? [])
    .map((reference) => reference.url)
    .filter((url) => url.startsWith("https://jsr.io/@cdxcanary/"));

describe("links a BOM offers for internal packages", async () => {
  const fixture = readFixture("deno/jsr-specifier");
  const [guarded, open] = await Promise.all([
    runScan(fixture, { guarded: true }),
    runScan(fixture),
  ]);

  it("offers no public registry page that names one", () => {
    assert.strictEqual(guarded.exitCode, 0, guarded.output);
    assert.ok(
      guarded.bom.components.some((component) =>
        component.externalReferences?.some((reference) =>
          reference.url.startsWith("https://jsr.io/@std/"),
        ),
      ),
      "a public package keeps its page",
    );
    assert.deepStrictEqual(jsrLinks(guarded), []);
    assert.ok(jsrLinks(open).length, "the control is blind");
  });
});
