import esmock from "esmock";
import { assert, describe, it } from "poku";

import {
  createPackagePolicy,
  withPackagePolicy,
} from "../core/packagePolicy.js";

let started = 0;
const chain = new Proxy(
  {},
  {
    get: (_target, prop) =>
      prop === "runPipe"
        ? async () => {
            started++;
            return { exitCode: 0, messages: [], auditLog: [] };
          }
        : () => chain,
  },
);
const { executeAndTrace } = await esmock.p("./traceRunner.js", {
  "@cdxgen/safer-exec": {
    SaferExec: function SaferExec() {
      return chain;
    },
  },
});

function policyWith(options = {}) {
  return createPackagePolicy({
    options: {
      internalPackagePrefix: ["@cdxcanary/"],
      internalRegistry: ["npm.corp.invalid"],
      ...options,
    },
    env: {},
  });
}

async function trace(policy, command, options) {
  started = 0;
  let error;
  await withPackagePolicy(policy, async () => {
    try {
      await executeAndTrace(command, undefined, options);
    } catch (err) {
      error = err;
    }
  });
  return { started, error };
}

const open = { disableNetwork: false };

await describe("a traced package tool", async () => {
  await it("runs without patterns", async () => {
    const policy = createPackagePolicy({ env: {} });
    assert.strictEqual((await trace(policy, "npm install", open)).started, 1);
  });

  await it("is refused when it could reach any host", async () => {
    for (const options of [
      open,
      { traceHTTPURLs: true },
      { proxyEgress: true, allowHosts: ["registry.npmjs.org"] },
      { proxyEgress: true, policy: "npm" },
    ]) {
      const policy = policyWith();
      const result = await trace(policy, "npm install", options);
      assert.strictEqual(result.started, 0, JSON.stringify(options));
      assert.match(result.error.message, /npm was not traced/);
      assert.ok(!result.error.message.includes("cdxcanary"));
    }
  });

  await it("runs when no untrusted host can be reached", async () => {
    for (const options of [
      {},
      { proxyEgress: true, allowHosts: ["npm.corp.invalid"] },
    ]) {
      const result = await trace(policyWith(), "npm install", options);
      assert.strictEqual(result.started, 1, JSON.stringify(options));
    }
  });

  await it("runs with a warning at the metadata-only level", async () => {
    const policy = policyWith({ internalPackagePolicy: "metadata-only" });
    assert.strictEqual((await trace(policy, "npm install", open)).started, 1);
  });

  await it("leaves other commands alone", async () => {
    assert.strictEqual(
      (await trace(policyWith(), "node --version", open)).started,
      1,
    );
  });

  await it("is held to the trusted hosts under --internal-registry-only", async () => {
    const policy = createPackagePolicy({
      options: {
        internalRegistryOnly: true,
        internalRegistry: ["npm.corp.invalid"],
      },
      env: {},
    });
    const refused = await trace(policy, "npm install", open);
    assert.strictEqual(refused.started, 0);
    assert.strictEqual(policy.summary().tools[0].verdict, "unsafe");
    const allowed = await trace(policy, "npm install", {
      proxyEgress: true,
      allowHosts: ["npm.corp.invalid"],
    });
    assert.strictEqual(allowed.started, 1);
  });
});
