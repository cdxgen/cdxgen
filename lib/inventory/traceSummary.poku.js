import { assert, describe, it } from "poku";

import {
  describeCommand,
  describeDenials,
  describeSandbox,
  incompleteReasons,
  traceFacts,
} from "./traceSummary.js";

await describe("describeCommand()", async () => {
  await it("repeats no argument value", () => {
    assert.strictEqual(
      describeCommand("/usr/bin/curl -H 'Authorization: Bearer abc' url"),
      "curl (+3 arguments)",
    );
    assert.strictEqual(
      describeCommand("npm install --token=abc"),
      "npm install (+1 argument)",
    );
    assert.strictEqual(describeCommand("uname"), "uname");
  });
});

await describe("describeSandbox()", async () => {
  await it("names the limits and what is allowed", () => {
    const line = describeSandbox({
      traceCmd: "node app.js",
      traceDefaultLimits: {
        maxMemoryMB: 512,
        maxProcesses: 64,
        timeoutMs: 60000,
      },
      traceDisableNetwork: true,
    });
    assert.strictEqual(
      line,
      "Tracing node (+1 argument). Limits: 512 MB of memory, 64 processes, timeout 60 s. The sandbox allows no network and writes to the temporary directory.",
    );
  });
});

await describe("describeDenials()", async () => {
  await it("names the option that would allow each refusal", () => {
    const sentences = describeDenials(
      [
        { operation: "file-write-create", path: "/srv/a" },
        { operation: "network-outbound", host: "example.com", port: 443 },
      ],
      {},
    );
    assert.deepStrictEqual(sentences, [
      "The sandbox refused /srv/a. Allow it with --write-paths.",
      "The sandbox refused example.com:443. Allow it with --allow-host.",
    ]);
  });
});

await describe("traceFacts()", async () => {
  const bomJson = {
    components: [
      { type: "library", name: "libc" },
      {
        type: "cryptographic-asset",
        name: "TLS",
        cryptoProperties: {
          assetType: "protocol",
          protocolProperties: { version: "1.3" },
        },
      },
    ],
    services: [{ endpoints: ["https://example.com/a"] }],
  };

  await it("sums up a finished trace", () => {
    const facts = traceFacts({
      bomJson,
      report: { exitCode: 0, timedOut: false, programsRun: 2, denials: [] },
      options: { traceCmd: "node app.js" },
      elapsedMs: 10,
    });
    assert.strictEqual(facts.outcome, "ok");
    assert.strictEqual(
      facts.headline,
      "node (+1 argument) exited with code 0: 1 library, 2 programs run, hosts example.com, TLS 1.3",
    );
    assert.deepStrictEqual(facts.gaps, []);
  });

  await it("says when the trace is incomplete", () => {
    const report = { exitCode: 1, timedOut: false, denials: null };
    const facts = traceFacts({
      bomJson: {},
      report,
      options: { traceCmd: "false" },
      elapsedMs: 10,
    });
    assert.strictEqual(facts.outcome, "partial");
    assert.match(facts.gaps[0], /^The trace is incomplete: .*code 1/);
    assert.deepStrictEqual(incompleteReasons(undefined, {}), []);
  });
});
