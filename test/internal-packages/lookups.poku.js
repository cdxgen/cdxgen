/**
 * Scans every fixture protected and as the control, through the recording
 * proxy. The protected run must tell no untrusted host a canary name, and the
 * control must be seen doing it. The finished BOMs are checked from the same
 * runs, so no fixture is scanned more than these two times.
 *
 * Nothing leaves the machine: the proxy connects nowhere, and every name
 * lookup of the scan fails.
 */
import { assert, describe, it } from "poku";

import { mapWithConcurrency } from "../../lib/core/parallel.js";
import { readFixture, withEgressRecorder } from "./recorder.js";
import { findCanaries, formatLeaks } from "./scanner.js";

/*
 * What the control of each fixture shows:
 *   leak     a canary name reaches an untrusted host
 *   name     the look-alike's public name reaches its public registry
 *   hash     the SHA-1 of an internal jar is searched for
 *   trusted  the name goes to the trusted host only, in both runs
 *   none     cdxgen sends nothing itself. Only the package tools could, which
 *            the hermetic harness covers.
 * `public` is a neighbour that the protected run still looks up.
 */
const FIXTURES = {
  "npm/scopes-and-aliases": { control: "leak", public: "left-pad" },
  "npm/resolved-trusted": { control: "trusted", public: "left-pad" },
  "npm/npmrc-scope": { control: "leak", public: "left-pad" },
  "npm/yarnrc-scope": { control: "leak", public: "left-pad" },
  "npm/bunfig-scope": { control: "leak", public: "left-pad" },
  "npm/pnpm-lock": { control: "leak", public: "left-pad" },
  "deno/jsr-specifier": { control: "leak", public: "std" },
  "pypi/requirements": { control: "leak", public: "requests" },
  "pypi/requirements-extra-index": { control: "leak", public: "requests" },
  "pypi/uv-index": { control: "leak", public: "requests" },
  "pypi/poetry-source": { control: "leak", public: "requests" },
  "pypi/pdm-include": { control: "leak", public: "requests" },
  "pypi/pipfile-index": { control: "leak", public: "requests" },
  // Guessing names from imports needs atom, which needs Java.
  "pypi/import-only": { control: "none" },
  "maven/parent-and-bom": { control: "leak", public: "junit" },
  "maven/gradle-plugin": { control: "none" },
  "maven/unidentified-jar": { control: "hash" },
  "jvm-other/sbt": { control: "none" },
  "jvm-other/mill": { control: "none" },
  "jvm-other/clojure": { control: "none" },
  "go/private-module": { control: "leak", public: "cobra" },
  "go/goprivate": { control: "leak", public: "cobra" },
  "go/gonoproxy": { control: "leak", public: "cobra" },
  "go/gonosumdb": { control: "leak", public: "cobra" },
  "cargo/registry-and-plain": { control: "leak", public: "serde" },
  "nuget/source-mapping": { control: "leak", public: "newtonsoft.json" },
  "nuget/no-mapping": { control: "leak", public: "newtonsoft.json" },
  "gem/source-block": { control: "leak", public: "rake" },
  "gem/two-global-sources": { control: "leak", public: "rake" },
  "composer/canonical-repository": { control: "none" },
  "composer/packagist-disabled": { control: "none" },
  "dart/hosted": { control: "leak", public: "packages/http" },
  "elm/package": { control: "leak", public: "elm/core" },
  "terraform/module-and-provider": { control: "leak", public: "hashicorp" },
  "cocoapods/private-pod": { control: "leak" },
  "swift/resolved": { control: "leak", public: "Alamofire" },
  "github/git-dependency": { control: "leak", public: "Alamofire" },
  "huggingface/model": { control: "leak", public: "example-org/adapter" },
  "containers/manifest-image": { control: "leak" },
  "lookalike/left-pad": { control: "name" },
  "lookalike/acme-client": { control: "name" },
  "monorepo/mixed": { control: "leak", public: "cobra" },
};

/** Fixtures whose tools are absent, so no component is read from them. */
const WITHOUT_COMPONENTS = [
  "jvm-other/sbt",
  "jvm-other/mill",
  "maven/gradle-plugin",
  "pypi/import-only",
];

// A pattern that matches nothing and a host nobody contacts. Neither has any
// reason to be written anywhere.
const UNUSED_PATTERN = "cdxcanaryunused-pattern";
const UNUSED_HOST = "cdxcanaryunused.corp.invalid";

/** Every component of a BOM, nested components and ancestors included. */
function componentsOf(bom) {
  const pending = [bom.metadata?.component, ...(bom.components ?? [])];
  for (let i = 0; i < pending.length; i++) {
    pending.push(
      ...(pending[i]?.components ?? []),
      ...(pending[i]?.pedigree?.ancestors ?? []),
    );
  }
  return pending.filter(Boolean);
}

const propertyOf = (component, name) =>
  component.properties?.find((property) => property.name === name)?.value;

const identityOf = (component) =>
  decodeURIComponent(
    component.purl?.split("?")[0] ?? `${component.group}/${component.name}`,
  );

const requested = (run, text) =>
  run.records.some(
    (record) =>
      record.transport === "http" &&
      decodeURIComponent(`${record.host}${record.path}`)
        .toLowerCase()
        .includes(text.toLowerCase()),
  );

describe("internal package lookups", async () => {
  const results = await mapWithConcurrency(
    Object.keys(FIXTURES),
    (id) => {
      const fixture = readFixture(id);
      const guardedArgs = fixture.patterns.length
        ? [
            "--internal-package-prefix",
            UNUSED_PATTERN,
            "--internal-registry",
            UNUSED_HOST,
          ]
        : [];
      return withEgressRecorder(fixture, { guardedArgs }, (runs) => runs);
    },
    4,
  );

  for (const { fixture, protected: guarded, control } of results) {
    const { id } = fixture;
    const { control: shows, public: neighbour } = FIXTURES[id];

    it(`keeps the names of ${id} from untrusted hosts`, () => {
      for (const run of [guarded, control]) {
        if (run.exitCode !== 0) {
          console.log(run.output.slice(-2000));
        }
        assert.strictEqual(run.exitCode, 0, "the scan succeeds");
      }
      const leaks = findCanaries(guarded.records);
      assert.strictEqual(leaks.length, 0, formatLeaks(leaks) || "no leak");
      if (neighbour) {
        assert.ok(requested(guarded, neighbour), `${neighbour} is looked up`);
      }
    });

    if (shows === "leak") {
      it(`would see ${id} leak`, () => {
        assert.ok(findCanaries(control.records).length, "the control is blind");
      });
    } else if (shows === "name") {
      it(`would see ${id} looked up`, () => {
        for (const name of fixture.lookalikes) {
          const path = `registry.npmjs.org/${name}`;
          assert.ok(requested(control, path), "the control is blind");
          assert.ok(!requested(guarded, name), `${name} stays in`);
        }
      });
    } else if (shows === "hash") {
      it(`would see the search for the jar of ${id}`, () => {
        const search = "central.sonatype.com/solrsearch";
        assert.ok(requested(control, search), "the control is blind");
        assert.ok(!requested(guarded, search), "no search when protected");
      });
    } else if (shows === "trusted") {
      it(`sends the name of ${id} to the trusted host only`, () => {
        for (const run of [guarded, control]) {
          const seen = findCanaries(run.records, { trustedSuffixes: [] });
          assert.ok(seen.length, "the request is seen");
          assert.deepStrictEqual(findCanaries(run.records), []);
        }
      });
    }

    it(`marks the internal components of ${id}`, () => {
      const lookalikes = fixture.lookalikes.map((name) => `pkg:npm/${name}@`);
      const internal = componentsOf(guarded.bom).filter((component) => {
        const identity = identityOf(component);
        return (
          identity.toLowerCase().includes("cdxcanary") ||
          lookalikes.some((prefix) => identity.startsWith(prefix))
        );
      });
      const unmarked = internal
        .filter((each) => propertyOf(each, "cdx:pkg:internal") !== "true")
        .map(identityOf);
      assert.deepStrictEqual(unmarked, [], "internal components are marked");
      const marked = componentsOf(guarded.bom).filter(
        (each) => propertyOf(each, "cdx:pkg:internal") === "true",
      );
      if (!WITHOUT_COMPONENTS.includes(id)) {
        assert.ok(marked.length, "some component is marked");
      }
      if (id !== "monorepo/mixed") {
        for (const each of marked) {
          assert.strictEqual(
            propertyOf(each, "cdx:pkg:internalSource"),
            fixture.detection ?? "operator",
            identityOf(each),
          );
        }
      }
      assert.ok(!control.bomText.includes("cdx:pkg:internal"), "plain BOM");
    });

    it(`writes no pattern or unused host for ${id}`, () => {
      const written = [guarded.bomText, guarded.reportText, guarded.output];
      for (const text of written) {
        for (const secret of [UNUSED_PATTERN, UNUSED_HOST]) {
          assert.ok(!text.includes(secret), secret);
        }
      }
      assert.ok(guarded.report, "an egress report is written");
      assert.ok(
        !/cdxcanary/i.test(
          // A trusted host that was contacted is listed by its name.
          guarded.reportText.replace(/[a-z0-9.-]+\.corp\.invalid/gi, ""),
        ),
        "the report names no internal package",
      );
      for (const host of fixture.trustedHosts) {
        const contacted = guarded.records.some((each) => each.host === host);
        assert.ok(contacted || !guarded.reportText.includes(host), host);
      }
    });
  }

  for (const { fixture, protected: guarded, control } of results) {
    if (!fixture.lookalikes.length) {
      continue;
    }
    it(`copies nothing of the public ${fixture.lookalikes[0]}`, () => {
      const [name] = fixture.lookalikes;
      const [{ body }] = fixture.responses;
      const of = (run) =>
        run.bom.components.find((component) => component.name === name);
      const registryProperties = (component) =>
        component.properties.filter((each) => each.name.startsWith("cdx:npm:"));
      const open = of(control);
      assert.strictEqual(open.description, body.description);
      assert.strictEqual(open.licenses[0].license.id, body.license);
      assert.ok(open.externalReferences.length);
      assert.ok(registryProperties(open).length);

      const kept = of(guarded);
      assert.strictEqual(kept.description, undefined);
      assert.strictEqual(kept.licenses, undefined);
      assert.strictEqual(kept.externalReferences, undefined);
      assert.deepStrictEqual(registryProperties(kept), []);
      const owner = new URL(body.homepage).pathname.split("/")[1];
      assert.ok(!guarded.bomText.includes(owner), "no repository or homepage");
    });
  }
});
