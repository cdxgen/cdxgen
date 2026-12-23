import { readFileSync } from "node:fs";

import { globSync } from "glob";
import { assert, describe, it } from "poku";

/*
 * The package policy sees a request only when it goes through one of a few
 * modules. These lists name every module that may send requests or start
 * programs, and why. A new entry needs an answer to the question which package
 * names it can send and what keeps internal ones in.
 */

/** Modules that import a networking library. */
const NETWORK_MODULES = {
  "bin/cdxgen.js": "gives Node.js its proxy settings",
  "lib/core/httpClient.js":
    "the client behind cdxgenAgent, which has the guard",
  "lib/inventory/confinedRunner.js":
    "tests its sandbox with a loopback port and a name under .invalid",
  "lib/managers/dockerConnection.js": "talks to the local container daemon",
  "lib/server/server.js": "the server itself",
};

/** Modules that send requests with cdxgenAgent, all seen by its guard. */
const AGENT_MODULES = [
  "lib/cli/index.js",
  "lib/core/activity.js",
  "lib/ecosystems/ecosystems.js",
  "lib/ecosystems/remote/huggingface.js",
  "lib/ecosystems/sbtutils.js",
  "lib/ecosystems/tea.js",
  "lib/inventory/fetchBatch.js",
  "lib/inventory/forgeEnricher.js",
  "lib/managers/oci.js",
];

/** Modules that start programs without the pre-flight of `fs.js`. */
const SPAWN_MODULES = {
  "lib/core/fs.js": "holds the pre-flight",
  "lib/core/toolConfinement.js":
    "starts confinedRunner.js for a tool that fs.js has checked",
  "lib/inventory/cdxrs.js": "hands the policy to cdxrs with each batch",
  "lib/inventory/confinedRunner.js":
    "runs that tool in a sandbox that reaches the trusted hosts only",
  "lib/inventory/traceRunner.js":
    "refuses package tools when the sandbox lets them reach other hosts",
};

const NETWORK_IMPORT =
  /(?:from\s+|import\(\s*|require\(\s*)"(?:node:)?(?:https?|http2|tls|dgram|dns|dns\/promises|net|undici|got|ws|axios|node-fetch)"/u;

const sources = globSync("{lib,bin}/**/*.js", {
  ignore: ["**/*.poku.js"],
  posix: true,
})
  .sort()
  .map((file) => ({
    file,
    // Comments may show what code must not do.
    text: readFileSync(file, "utf8").replace(/^\s*(?:\/\/|\/?\*).*$/gmu, ""),
  }));

const filesWith = (test) =>
  sources.filter(({ text }) => test(text)).map(({ file }) => file);

describe("outbound requests", () => {
  it("are sent only by modules the package policy sees", () => {
    const found = filesWith((text) =>
      text.split("\n").some(
        (line) =>
          NETWORK_IMPORT.test(line) &&
          // Address checks and the list of CA certificates send nothing.
          !/\{\s*isIP[^}]*\}|import tls from/u.test(line),
      ),
    );
    assert.deepStrictEqual(found, Object.keys(NETWORK_MODULES).sort());
  });

  it("are never sent with the global fetch", () => {
    assert.deepStrictEqual(
      filesWith((text) =>
        /(?<![\w.$"'`])fetch\(\s*[^)\s]|globalThis\.fetch|new (?:WebSocket|EventSource|XMLHttpRequest)\(/u.test(
          text,
        ),
      ).filter((file) => file !== "lib/inventory/analyzer.js"),
      [],
    );
  });

  it("use cdxgenAgent only in the modules that were reviewed", () => {
    assert.deepStrictEqual(
      filesWith((text) =>
        /\bcdxgenAgent(?:\.\w+)?\(|\bcdxgenAgent =/u.test(text),
      ),
      AGENT_MODULES,
    );
  });
});

describe("programs", () => {
  it("are started only where the package tools are checked", () => {
    assert.deepStrictEqual(
      filesWith((text) =>
        /(?:from\s+|import\(\s*|require\(\s*)"(?:(?:node:)?child_process|@cdxgen\/safer-exec)"/u.test(
          text,
        ),
      ),
      Object.keys(SPAWN_MODULES).sort(),
    );
  });
});
