/**
 * The cdxrs fetch helper makes its own connections, so it is recorded on its
 * own. The registries are named with `http:` here, because a cdxrs that cannot
 * be told about the recorder's authority trusts only the platform's on macOS
 * and Windows.
 */
import { existsSync } from "node:fs";
import process from "node:process";

import { assert, describe, it, skip } from "poku";

import { mapWithConcurrency } from "../../lib/core/parallel.js";
import {
  cdxrsBinaryPath,
  cdxrsSupportsFetchPolicy,
} from "../../lib/inventory/cdxrs.js";
import { readFixture, withEgressRecorder } from "./recorder.js";
import { findCanaries, formatLeaks } from "./scanner.js";

const binary = cdxrsBinaryPath();
// Poku's compact reporter counts a skipped file as passed, so a job that must
// cover cdxrs sets CDXGEN_REQUIRE_CDXRS to have its absence fail.
if (!binary || !existsSync(binary)) {
  if (process.env.CDXGEN_REQUIRE_CDXRS) {
    throw new Error("cdxrs is not installed, so its transport was NOT RUN");
  }
  skip("cdxrs is not installed, so its transport was NOT RUN");
}

const CASES = [
  {
    id: "npm/pnpm-lock",
    env: { NPM_URL: "http://registry.npmjs.org/" },
    public: "/left-pad",
  },
  {
    id: "pypi/requirements",
    env: { PYPI_URL: "http://pypi.org/pypi/" },
    public: "/pypi/requests/",
  },
  {
    id: "dart/hosted",
    env: { PUB_DEV_URL: "http://pub.dev" },
    public: "/api/packages/http/",
  },
];

describe("internal package names and cdxrs", async () => {
  const results = await mapWithConcurrency(
    CASES,
    (each) =>
      withEgressRecorder(
        readFixture(each.id),
        { transport: "cdxrs", env: each.env },
        (runs) => ({ ...each, ...runs }),
      ),
    3,
  );
  const clientsOf = (records) => [
    ...new Set(records.filter((each) => each.path).map((each) => each.client)),
  ];

  for (const run of results) {
    it(`sees cdxrs leak ${run.id} without the protection`, () => {
      const leaks = findCanaries(run.control.records);
      assert.ok(
        leaks.length &&
          run.control.records.some((each) => each.client === "cdxrs"),
        "the control is blind",
      );
    });

    it(`keeps the names of ${run.id} in with cdxrs installed`, () => {
      assert.strictEqual(run.protected.exitCode, 0, "the scan succeeds");
      const leaks = findCanaries(run.protected.records);
      assert.strictEqual(leaks.length, 0, formatLeaks(leaks) || "no leak");
      const served = run.protected.records.filter((each) =>
        each.path?.includes(run.public),
      );
      assert.ok(served.length, "public packages are still looked up");
      // A cdxrs that cannot apply the policy is not given such a run.
      const expected = cdxrsSupportsFetchPolicy() ? "cdxrs" : "undici";
      assert.deepStrictEqual(clientsOf(served), [expected]);
    });
  }
});
