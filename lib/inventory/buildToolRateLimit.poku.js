import { readFileSync } from "node:fs";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { getLedgerEvents, resetLedgerEvents } from "../core/buildLedger.js";
import { resetRunState } from "../core/runState.js";
import {
  detectBuildToolRateLimit,
  isBuildToolRateLimited,
  noteBuildToolRateLimit,
  runWithBuildToolRateLimits,
} from "./buildToolRateLimit.js";

const FIXTURES = join(
  import.meta.dirname,
  "..",
  "..",
  "test",
  "data",
  "jvm-rate-limits",
);

const recording = (name) => readFileSync(join(FIXTURES, name), "utf-8");

describe("detectBuildToolRateLimit()", () => {
  it("detects the recorded origin 429 of each tool", () => {
    assert.ok(detectBuildToolRateLimit(recording("maven-429.txt"), "maven"));
    assert.ok(detectBuildToolRateLimit(recording("gradle-429.txt"), "gradle"));
    assert.ok(
      detectBuildToolRateLimit(
        recording("gradle-429-dependencies.txt"),
        "gradle",
      ),
      "the dependencies task reports the rate limit only in its --info lines",
    );
    for (const [tool, fixture] of [
      ["sbt", "sbt-coursier-429.txt"],
      ["sbt", "sbt2-coursier-429.txt"],
      ["mill", "mill-429.txt"],
      ["scala-cli", "scala-cli-429.txt"],
    ]) {
      assert.ok(
        detectBuildToolRateLimit(recording(fixture), tool),
        `${tool} on ${fixture}`,
      );
    }
  });

  it("detects the wording of Maven 3.10", () => {
    const line = (status) =>
      `[WARNING] Could not transfer metadata org.codehaus.mojo/maven-metadata.xml from/to m (http://127.0.0.1:18430/): HTTP Status: ${status}`;
    assert.ok(detectBuildToolRateLimit(line(429), "maven"));
    assert.ok(!detectBuildToolRateLimit(line(404), "maven"));
    // Maven repeats such a request, which can still succeed
    assert.ok(
      !detectBuildToolRateLimit(
        "[WARNING] GET request to http://127.0.0.1:18430/a.pom failed (attempt 1 of 4) due to status 429. Retrying in 5000 ms",
        "maven",
      ),
    );
  });

  it("never reads a missing artifact as a rate limit", () => {
    for (const fixture of [
      "maven-404.txt",
      "gradle-404.txt",
      "sbt-coursier-404.txt",
      "sbt2-coursier-404.txt",
      "mill-404.txt",
      "scala-cli-404.txt",
    ]) {
      for (const tool of ["maven", "gradle", "sbt", "mill", "scala-cli"]) {
        assert.ok(
          !detectBuildToolRateLimit(recording(fixture), tool),
          `${fixture} matched ${tool}`,
        );
      }
    }
  });

  it("ignores absent output and unknown tools", () => {
    assert.ok(!detectBuildToolRateLimit(undefined, "maven"));
    assert.ok(!detectBuildToolRateLimit("", "gradle"));
    assert.ok(!detectBuildToolRateLimit("status code: 429", "cargo"));
  });
});

describe("noteBuildToolRateLimit()", () => {
  it("prints one hint per tool and scan and records the remediation once", async () => {
    const previousIntrospect = process.env.CDXGEN_INTROSPECT;
    const printed = [];
    const originalWarn = console.warn;
    process.env.CDXGEN_INTROSPECT = "true";
    console.warn = (...args) => printed.push(args.join(" "));
    try {
      resetRunState();
      resetLedgerEvents();
      const output = recording("maven-429.txt");
      assert.ok(
        noteBuildToolRateLimit("maven", output, {
          command: "mvn dependency:tree",
        }),
      );
      assert.ok(noteBuildToolRateLimit("maven", output));
      assert.ok(isBuildToolRateLimited("maven"));
      assert.ok(!isBuildToolRateLimited("gradle"));
      const events = getLedgerEvents().filter(
        (event) => event.remediationId === "build.rate-limited",
      );
      assert.equal(printed.length, 1, "the hint printed more than once");
      assert.match(printed[0], /<mirror>/);
      assert.match(printed[0], /MVNW_REPOURL/);
      assert.match(printed[0], /MAVEN_CENTRAL_URL/);
      assert.equal(events.length, 1, "the degradation recorded more than once");
      assert.equal(events[0].tool, "maven");
      assert.equal(events[0].ecosystem, "java");
      // A new scan starts with no remembered rate limit.
      resetRunState();
      assert.ok(!isBuildToolRateLimited("maven"));
    } finally {
      console.warn = originalWarn;
      resetRunState();
      resetLedgerEvents();
      if (previousIntrospect === undefined) {
        delete process.env.CDXGEN_INTROSPECT;
      } else {
        process.env.CDXGEN_INTROSPECT = previousIntrospect;
      }
    }
  });

  it("keeps the excerpt the caller names instead of the output it read", async () => {
    const previousIntrospect = process.env.CDXGEN_INTROSPECT;
    const printed = [];
    const originalWarn = console.warn;
    process.env.CDXGEN_INTROSPECT = "true";
    console.warn = (...args) => printed.push(args.join(" "));
    try {
      resetRunState();
      resetLedgerEvents();
      assert.ok(
        noteBuildToolRateLimit(
          "gradle",
          `signingInMemoryKey: lQdGBF4jUfwBEACblZV4uBViHcYLOb2280tE\n${recording("gradle-429.txt")}`,
          { command: "gradle properties", outputExcerpt: "only stderr" },
        ),
      );
      const events = getLedgerEvents().filter(
        (event) => event.remediationId === "build.rate-limited",
      );
      assert.equal(events.length, 1);
      assert.equal(events[0].outputExcerpt, "only stderr");
    } finally {
      console.warn = originalWarn;
      resetRunState();
      resetLedgerEvents();
      if (previousIntrospect === undefined) {
        delete process.env.CDXGEN_INTROSPECT;
      } else {
        process.env.CDXGEN_INTROSPECT = previousIntrospect;
      }
    }
  });

  it("names each tool's own mirror setting", async () => {
    const previousIntrospect = process.env.CDXGEN_INTROSPECT;
    const printed = [];
    const originalWarn = console.warn;
    process.env.CDXGEN_INTROSPECT = "true";
    console.warn = (...args) => printed.push(args.join(" "));
    try {
      resetRunState();
      resetLedgerEvents();
      assert.ok(
        noteBuildToolRateLimit("sbt", recording("sbt-coursier-429.txt")),
      );
      assert.ok(noteBuildToolRateLimit("mill", recording("mill-429.txt")));
      assert.equal(printed.length, 2);
      // sbt reads its own repositories file, not Coursier's mirror file.
      assert.match(printed[0], /\.sbt\/repositories/);
      assert.match(printed[0], /sbt\.override\.build\.repos=true/);
      assert.match(printed[0], /no further sbt resolution/);
      assert.match(printed[1], /mirror\.properties/);
      assert.match(printed[1], /semicolons/);
      // Mill resolves in one run, so the hint promises no skipped runs.
      assert.doesNotMatch(printed[1], /no further/);
    } finally {
      console.warn = originalWarn;
      resetRunState();
      resetLedgerEvents();
      if (previousIntrospect === undefined) {
        delete process.env.CDXGEN_INTROSPECT;
      } else {
        process.env.CDXGEN_INTROSPECT = previousIntrospect;
      }
    }
  });

  it("keeps the rate limits of overlapping scans apart", async () => {
    const printed = [];
    const originalWarn = console.warn;
    console.warn = (...args) => printed.push(args.join(" "));
    try {
      resetRunState();
      let limitedScanNoted;
      const limitedScanWaiting = new Promise((resolve) => {
        limitedScanNoted = resolve;
      });
      let finishLimitedScan;
      const otherScanDone = new Promise((resolve) => {
        finishLimitedScan = resolve;
      });
      // One scan meets a rate limit, then waits on I/O while another scan of
      // the same process starts and completes.
      const limitedScan = runWithBuildToolRateLimits(async () => {
        noteBuildToolRateLimit("gradle", recording("gradle-429.txt"));
        limitedScanNoted();
        await otherScanDone;
        return isBuildToolRateLimited("gradle");
      });
      const otherScan = runWithBuildToolRateLimits(async () => {
        await limitedScanWaiting;
        const atStart = isBuildToolRateLimited("gradle");
        noteBuildToolRateLimit("maven", recording("maven-429.txt"));
        // A reset inside one scan leaves the scan alongside it alone.
        resetRunState();
        return atStart;
      });
      assert.equal(await otherScan, false, "another scan's rate limit leaked");
      finishLimitedScan();
      assert.equal(await limitedScan, true, "the scan lost its own rate limit");
      // Outside a scan of its own the process-wide set is untouched.
      assert.ok(!isBuildToolRateLimited("gradle"));
      assert.ok(!isBuildToolRateLimited("maven"));
      assert.equal(printed.length, 2, "each scan prints its own hint");
    } finally {
      console.warn = originalWarn;
      resetRunState();
      resetLedgerEvents();
    }
  });
});
