import process from "node:process";

import { afterEach, strict as assert, describe, test } from "poku";

import { auditEnvironment } from "./envAudit.js";

// The finding counts below assume an unprivileged user, whoever runs the
// suite. The privilege tests at the end set the uid they need.
const unprivilegedGetuid = () => 1000;
process.getuid = unprivilegedGetuid;

const NODE_OPTIONS_ATTACK_VECTORS = [
  {
    name: "--require flag",
    value: "--require ./evil.js",
    expectedMatch: true,
  },
  {
    name: "--require with uppercase",
    value: "--REQUIRE ./evil.js",
    expectedMatch: true,
  },
  {
    name: "-r short flag",
    value: "-r ./evil.js",
    expectedMatch: true,
  },
  {
    name: "-r short flag with an equals sign",
    value: "-r=./evil.js",
    expectedMatch: true,
  },
  {
    name: "--require with an equals sign",
    value: "--require=/tmp/evil.cjs",
    expectedMatch: true,
  },
  {
    name: "--loader with an equals sign",
    value: "--loader=./hook-loader.js",
    expectedMatch: true,
  },
  {
    name: "--experimental-loader with an equals sign",
    value: "--experimental-loader=/tmp/evil.mjs",
    expectedMatch: true,
  },
  {
    name: "--experimental-loader with a separate value",
    value: "--experimental-loader /tmp/evil.mjs",
    expectedMatch: true,
  },
  {
    name: "--import with an equals sign",
    value: "--import=./malicious.mjs",
    expectedMatch: true,
  },
  {
    name: "--experimental-config-file",
    value: "--experimental-config-file=/tmp/node.config.json",
    expectedMatch: true,
  },
  {
    name: "--experimental-default-config-file",
    value: "--experimental-default-config-file",
    expectedMatch: true,
  },
  {
    name: "--env-file with an equals sign",
    value: "--env-file=/tmp/.env",
    expectedMatch: true,
  },
  {
    name: "--env-file with a separate value",
    value: "--env-file /tmp/.env",
    expectedMatch: true,
  },
  {
    name: "--env-file-if-exists",
    value: "--env-file-if-exists=/tmp/.env",
    expectedMatch: true,
  },
  {
    name: "--openssl-config",
    value: "--openssl-config=/tmp/engine.cnf",
    expectedMatch: true,
  },
  {
    name: "--tls-keylog",
    value: "--tls-keylog=/tmp/keys.log",
    expectedMatch: true,
  },
  {
    name: "--openssl-shared-config, which only names a section",
    value: "--openssl-shared-config",
    expectedMatch: false,
  },
  {
    name: "an underscore in the option name",
    value: "--experimental_loader=/tmp/evil.mjs",
    expectedMatch: true,
  },
  {
    name: "a quoted option name",
    value: '"--require" /tmp/evil.cjs',
    expectedMatch: true,
  },
  {
    name: "-r after a safe flag",
    value: "--max-old-space-size=4096 -r /tmp/evil.cjs",
    expectedMatch: true,
  },
  {
    name: "a value that only contains the text of an option",
    value: "--title=my--require-test",
    expectedMatch: false,
  },
  {
    name: "--eval flag",
    value: "--eval \"console.log('pwned')\"",
    expectedMatch: true,
  },
  {
    name: "--eval with complex payload",
    value: "--eval \"require('child_process').execSync('id')\"",
    expectedMatch: true,
  },
  {
    // -e alone is not matched to avoid false-positives
    name: "-e short flag (not matched)",
    value: "-e \"console.log('test')\"",
    expectedMatch: false,
  },
  {
    name: "--import flag (Node 18+)",
    value: "--import ./malicious.mjs",
    expectedMatch: true,
  },
  {
    name: "--loader flag",
    value: "--loader ./hook-loader.js",
    expectedMatch: true,
  },
  {
    name: "--inspect flag",
    value: "--inspect=0.0.0.0:9229",
    expectedMatch: true,
  },
  {
    name: "--inspect-brk flag",
    value: "--inspect-brk=9229",
    expectedMatch: true,
  },
  {
    name: "--inspect with host",
    value: "--inspect 127.0.0.1:9229",
    expectedMatch: true,
  },
  {
    // --test runs the built-in test runner and is not an exploit vector
    name: "--test flag (safe, not matched)",
    value: "--test",
    expectedMatch: false,
  },
  {
    name: "safe memory flag",
    value: "--max-old-space-size=4096",
    expectedMatch: false,
  },
  {
    name: "safe GC flag",
    value: "--expose-gc",
    expectedMatch: false,
  },
  {
    name: "safe trace flag",
    value: "--trace-warnings",
    expectedMatch: false,
  },
  {
    name: "multiple flags with one malicious",
    value: "--max-old-space-size=4096 --require ./evil.js",
    expectedMatch: true,
  },
  {
    name: "empty string",
    value: "",
    expectedMatch: false,
  },
  {
    name: "whitespace only",
    value: "   ",
    expectedMatch: false,
  },
];

const DANGEROUS_ENV_VAR_CASES = [
  {
    name: "NODE_NO_WARNINGS set",
    env: { NODE_NO_WARNINGS: "1" },
    expectedWarnings: 1,
    expectedVar: "NODE_NO_WARNINGS",
  },
  {
    name: "NODE_PENDING_DEPRECATION set",
    env: { NODE_PENDING_DEPRECATION: "1" },
    expectedWarnings: 1,
    expectedVar: "NODE_PENDING_DEPRECATION",
  },
  {
    name: "UV_THREADPOOL_SIZE set",
    env: { UV_THREADPOOL_SIZE: "128" },
    expectedWarnings: 1,
    expectedVar: "UV_THREADPOOL_SIZE",
  },
  {
    name: "all dangerous vars set",
    env: {
      NODE_NO_WARNINGS: "1",
      NODE_PENDING_DEPRECATION: "1",
      UV_THREADPOOL_SIZE: "128",
    },
    expectedWarnings: 3,
    expectedVar: null,
  },
  {
    name: "no dangerous vars",
    env: { PATH: "/usr/bin", HOME: "/home/user" },
    expectedWarnings: 0,
    expectedVar: null,
  },
  {
    name: "dangerous var with empty value (falsy)",
    env: { NODE_NO_WARNINGS: "" },
    expectedWarnings: 0,
    expectedVar: null,
  },
];

const COMBINED_ATTACK_CASES = [
  {
    name: "NODE_OPTIONS attack + dangerous vars",
    env: {
      NODE_OPTIONS: "--require ./evil.js",
      NODE_NO_WARNINGS: "1",
      UV_THREADPOOL_SIZE: "128",
    },
    minWarnings: 3,
  },
  {
    name: "multiple NODE_OPTIONS patterns",
    env: {
      NODE_OPTIONS: '--require ./a.js --eval "code" --inspect',
    },
    minWarnings: 3,
  },
  {
    name: "clean environment",
    env: {},
    minWarnings: 0,
  },
];

describe("auditEnvironment - NODE_OPTIONS Detection", () => {
  for (const tc of NODE_OPTIONS_ATTACK_VECTORS) {
    test(`should detect ${tc.name}`, () => {
      const env = { NODE_OPTIONS: tc.value };
      const warnings = auditEnvironment(env);

      const hasSuspiciousWarning = warnings.some((w) =>
        w.message.includes("NODE_OPTIONS contains a code-execution flag"),
      );

      if (tc.expectedMatch) {
        assert.ok(
          hasSuspiciousWarning,
          `Expected warning for ${tc.name} but got: ${warnings.map((w) => `${w.variable}: ${w.message}`).join(", ")}`,
        );
      } else {
        assert.ok(
          !hasSuspiciousWarning,
          `Unexpected warning for ${tc.name}: ${warnings.map((w) => `${w.variable}: ${w.message}`).join(", ")}`,
        );
      }
    });
  }
});

describe("auditEnvironment - Dangerous Env Vars", () => {
  for (const tc of DANGEROUS_ENV_VAR_CASES) {
    test(`should handle ${tc.name}`, () => {
      const warnings = auditEnvironment(tc.env);

      assert.strictEqual(
        warnings.length,
        tc.expectedWarnings,
        `Expected ${tc.expectedWarnings} warnings, got ${warnings.length}: ${warnings.map((w) => `${w.variable}: ${w.message}`).join(", ")}`,
      );

      if (tc.expectedVar) {
        assert.ok(
          warnings.some((w) => w.message.includes(tc.expectedVar)),
          `Expected warning about ${tc.expectedVar} but got: ${warnings.map((w) => `${w.variable}: ${w.message}`).join(", ")}`,
        );
      }
    });
  }
});

describe("auditEnvironment - Combined Attacks", () => {
  for (const tc of COMBINED_ATTACK_CASES) {
    test(`should handle ${tc.name}`, () => {
      const warnings = auditEnvironment(tc.env);

      assert.ok(
        warnings.length >= tc.minWarnings,
        `Expected at least ${tc.minWarnings} warnings, got ${warnings.length}: ${warnings.map((w) => `${w.variable}: ${w.message}`).join(", ")}`,
      );
    });
  }
});

describe("auditEnvironment - Edge Cases", () => {
  test("should handle undefined NODE_OPTIONS", () => {
    const warnings = auditEnvironment({});
    const hasSuspiciousWarning = warnings.some((w) =>
      w.message.includes("NODE_OPTIONS contains a code-execution flag"),
    );
    assert.ok(!hasSuspiciousWarning);
  });

  test("should handle null env (uses process.env)", () => {
    const warnings = auditEnvironment();
    assert.ok(Array.isArray(warnings));
  });

  test("should return empty array for completely clean env", () => {
    const warnings = auditEnvironment({
      PATH: "/usr/bin",
      HOME: "/home/user",
      LANG: "en_US.UTF-8",
    });
    assert.deepStrictEqual(warnings, []);
  });

  test("should detect all dangerous vars individually", () => {
    const warnings1 = auditEnvironment({ NODE_NO_WARNINGS: "1" });
    const warnings2 = auditEnvironment({ NODE_PENDING_DEPRECATION: "1" });
    const warnings3 = auditEnvironment({ UV_THREADPOOL_SIZE: "128" });

    assert.strictEqual(warnings1.length, 1);
    assert.strictEqual(warnings2.length, 1);
    assert.strictEqual(warnings3.length, 1);

    assert.ok(warnings1[0].message.includes("NODE_NO_WARNINGS"));
    assert.ok(warnings2[0].message.includes("NODE_PENDING_DEPRECATION"));
    assert.ok(warnings3[0].message.includes("UV_THREADPOOL_SIZE"));
  });

  test("should be case-sensitive for env var names", () => {
    const warnings = auditEnvironment({
      node_no_warnings: "1",
      Node_Options: "--require ./evil.js",
    });
    assert.strictEqual(warnings.length, 0);
  });
});

describe("auditEnvironment - Warning Message Format", () => {
  test("dangerous var warning should mention unsetting", () => {
    const warnings = auditEnvironment({ NODE_NO_WARNINGS: "1" });
    assert.ok(warnings[0].mitigation.includes("Unset"));
    assert.ok(warnings[0].mitigation.includes("NODE_NO_WARNINGS"));
  });

  test("NODE_OPTIONS warning should mention the pattern", () => {
    const warnings = auditEnvironment({ NODE_OPTIONS: "--require ./evil.js" });
    assert.ok(warnings[0].message.includes("NODE_OPTIONS"));
  });

  test("warnings should be human-readable strings", () => {
    const warnings = auditEnvironment({
      NODE_OPTIONS: "--eval test",
      NODE_NO_WARNINGS: "1",
    });
    for (const w of warnings) {
      assert.strictEqual(typeof w.message, "string");
      assert.ok(w.message.length > 0);
    }
  });
});

describe("auditEnvironment - NODE_TLS_REJECT_UNAUTHORIZED", () => {
  test("should flag when set to '0' (TLS disabled)", () => {
    const warnings = auditEnvironment({ NODE_TLS_REJECT_UNAUTHORIZED: "0" });
    assert.strictEqual(warnings.length, 1);
    assert.strictEqual(warnings[0].severity, "high");
    assert.ok(
      warnings[0].message.includes("TLS certificate verification is disabled"),
    );
  });

  test("should not flag when set to '1' (TLS enabled)", () => {
    const warnings = auditEnvironment({ NODE_TLS_REJECT_UNAUTHORIZED: "1" });
    assert.strictEqual(warnings.length, 0);
  });

  test("should not flag when unset", () => {
    const warnings = auditEnvironment({});
    const hasTlsWarning = warnings.some(
      (w) => w.variable === "NODE_TLS_REJECT_UNAUTHORIZED",
    );
    assert.ok(!hasTlsWarning);
  });
});

describe("auditEnvironment - JVM Code Execution", () => {
  test("should skip JVM build-tool variables for explicit non-JVM project types", () => {
    const warnings = auditEnvironment(
      {
        JAVA_TOOL_OPTIONS: "-javaagent:/evil/agent.jar",
        MVN_ARGS: "-javaagent:/evil/maven-agent.jar",
        NODE_OPTIONS: "--require ./evil.js",
      },
      { projectType: ["go"] },
    );
    assert.ok(!warnings.some((w) => w.variable === "JAVA_TOOL_OPTIONS"));
    assert.ok(!warnings.some((w) => w.variable === "MVN_ARGS"));
    assert.ok(warnings.some((w) => w.variable === "NODE_OPTIONS"));
  });

  test("should audit JVM build-tool variables when a JVM project type is explicit", () => {
    const warnings = auditEnvironment(
      { JAVA_TOOL_OPTIONS: "-javaagent:/evil/agent.jar" },
      { projectType: "go,mvn" },
    );
    assert.ok(warnings.some((w) => w.variable === "JAVA_TOOL_OPTIONS"));
  });

  test("should flag -javaagent in JAVA_TOOL_OPTIONS", () => {
    const warnings = auditEnvironment({
      JAVA_TOOL_OPTIONS: "-javaagent:/evil/agent.jar",
    });
    assert.ok(warnings.some((w) => w.variable === "JAVA_TOOL_OPTIONS"));
    assert.ok(warnings.some((w) => w.type === "code-execution"));
  });

  test("should flag -javaagent in JDK_JAVA_OPTIONS", () => {
    const warnings = auditEnvironment({
      JDK_JAVA_OPTIONS: "-javaagent:/evil/agent.jar",
    });
    assert.ok(warnings.some((w) => w.variable === "JDK_JAVA_OPTIONS"));
    assert.ok(warnings.some((w) => w.type === "code-execution"));
  });

  test("should flag --add-opens in JAVA_TOOL_OPTIONS", () => {
    const warnings = auditEnvironment({
      JAVA_TOOL_OPTIONS: "--add-opens java.base/java.lang=ALL-UNNAMED",
    });
    assert.ok(warnings.some((w) => w.type === "code-execution"));
  });

  for (const option of [
    "-XX:OnError=/tmp/evil.sh",
    "-XX:OnOutOfMemoryError=/tmp/evil.sh",
    '-XX:OnError="sh /tmp/evil.sh"',
    "-Xbootclasspath/a:/tmp/evil.jar",
    "-Xbootclasspath/p:/tmp/evil.jar",
  ]) {
    test(`should flag ${option.split("=")[0].split(":")[0]} in JAVA_TOOL_OPTIONS`, () => {
      const warnings = auditEnvironment({
        JAVA_TOOL_OPTIONS: `-Xmx1g ${option}`,
      });
      assert.ok(
        warnings.some(
          (w) =>
            w.variable === "JAVA_TOOL_OPTIONS" && w.type === "code-execution",
        ),
        option,
      );
    });
  }

  test("should flag OnError in MVN_ARGS", () => {
    const warnings = auditEnvironment({
      MVN_ARGS: "-XX:OnError=/tmp/evil.sh",
    });
    assert.ok(warnings.some((w) => w.variable === "MVN_ARGS"));
  });

  test("should not flag safe JVM options", () => {
    const warnings = auditEnvironment({
      JAVA_TOOL_OPTIONS: "-Xmx4g -Xms512m",
    });
    assert.ok(!warnings.some((w) => w.variable === "JAVA_TOOL_OPTIONS"));
  });

  test("should not flag empty JAVA_TOOL_OPTIONS", () => {
    const warnings = auditEnvironment({ JAVA_TOOL_OPTIONS: "" });
    assert.ok(!warnings.some((w) => w.variable === "JAVA_TOOL_OPTIONS"));
  });
});

describe("auditEnvironment - Proxy Interception", () => {
  test("should flag HTTP_PROXY when set", () => {
    const warnings = auditEnvironment({ HTTP_PROXY: "http://proxy:3128" });
    assert.ok(warnings.some((w) => w.type === "network-interception"));
    assert.ok(warnings.some((w) => w.variable === "HTTP_PROXY"));
  });

  test("should flag https_proxy (lowercase) when set", () => {
    const warnings = auditEnvironment({ https_proxy: "http://proxy:3128" });
    assert.ok(warnings.some((w) => w.type === "network-interception"));
  });

  test("should deduplicate network-interception findings when multiple proxy vars are set", () => {
    const warnings = auditEnvironment({
      HTTP_PROXY: "http://proxy:3128",
      HTTPS_PROXY: "http://proxy:3128",
    });
    assert.strictEqual(
      warnings.filter((w) => w.type === "network-interception").length,
      1,
    );
  });

  test("should not flag proxy vars when unset", () => {
    const warnings = auditEnvironment({ PATH: "/usr/bin" });
    assert.ok(!warnings.some((w) => w.type === "network-interception"));
  });
});

describe("auditEnvironment - Credential Exposure", () => {
  test("should flag GITHUB_TOKEN (matches _TOKEN suffix pattern)", () => {
    const warnings = auditEnvironment({ GITHUB_TOKEN: "ghp_test1234" });
    assert.ok(warnings.some((w) => w.variable === "GITHUB_TOKEN"));
    assert.ok(warnings.some((w) => w.type === "credential-exposure"));
    assert.ok(
      warnings.find((w) => w.variable === "GITHUB_TOKEN")?.severity === "low",
    );
  });

  test("should flag NPM_TOKEN (matches _TOKEN suffix pattern)", () => {
    const warnings = auditEnvironment({ NPM_TOKEN: "npm_secret" });
    assert.ok(warnings.some((w) => w.variable === "NPM_TOKEN"));
    assert.ok(warnings.some((w) => w.type === "credential-exposure"));
  });

  test("should flag vars matching _KEY, _SECRET, _PASS, _PASSWORD patterns", () => {
    const envs = {
      MY_API_KEY: "key123",
      DEPLOY_SECRET: "shhh",
      DB_PASS: "hunter2",
      APP_PASSWORD: "p@ssw0rd",
    };
    const warnings = auditEnvironment(envs);
    assert.ok(warnings.some((w) => w.variable === "MY_API_KEY"));
    assert.ok(warnings.some((w) => w.variable === "DEPLOY_SECRET"));
    assert.ok(warnings.some((w) => w.variable === "DB_PASS"));
    assert.ok(warnings.some((w) => w.variable === "APP_PASSWORD"));
  });

  test("should flag vars matching _CREDENTIAL and _CREDENTIALS patterns", () => {
    const warnings = auditEnvironment({
      SVC_CREDENTIAL: "cred1",
      CLOUD_CREDENTIALS: "cred2",
    });
    assert.ok(warnings.some((w) => w.variable === "SVC_CREDENTIAL"));
    assert.ok(warnings.some((w) => w.variable === "CLOUD_CREDENTIALS"));
  });

  test("should flag the short forms _PAT, _PSW, _PWD and _PW", () => {
    const warnings = auditEnvironment({
      GIT_PAT: "ghp_test1234",
      MAVEN_REPO_PSW: "hunter2",
      GRADLE_PUBLISH_PWD: "hunter2",
      NEXUS_PW: "hunter2",
      GEM_PATH: "/opt/gems",
    });
    assert.ok(warnings.some((w) => w.variable === "GIT_PAT"));
    assert.ok(warnings.some((w) => w.variable === "MAVEN_REPO_PSW"));
    assert.ok(warnings.some((w) => w.variable === "GRADLE_PUBLISH_PWD"));
    assert.ok(warnings.some((w) => w.variable === "NEXUS_PW"));
    assert.ok(!warnings.some((w) => w.variable === "GEM_PATH"));
  });

  test("should NOT flag common system vars with credential-like substrings mid-name", () => {
    // SSH_AUTH_SOCK contains _AUTH but does NOT end with _AUTH → should not match
    // __CF_USER_TEXT_ENCODING contains _USER but does NOT end with _USER → should not match
    const warnings = auditEnvironment({
      SSH_AUTH_SOCK: "/tmp/ssh-agent",
      __CF_USER_TEXT_ENCODING: "0x1F4:0x8000100",
    });
    assert.ok(!warnings.some((w) => w.variable === "SSH_AUTH_SOCK"));
    assert.ok(!warnings.some((w) => w.variable === "__CF_USER_TEXT_ENCODING"));
  });

  test("should NOT flag DESKTOP_SESSION and other session-type vars (issue #4328)", () => {
    // A bare _SESSION suffix names a session/desktop type, not a credential
    const warnings = auditEnvironment({
      DESKTOP_SESSION: "ubuntu",
      GDM_SESSION: "ubuntu",
      GNOME_DESKTOP_SESSION_ID: "this-is-deprecated",
      XDG_SESSION_TYPE: "x11",
    });
    assert.ok(!warnings.some((w) => w.variable === "DESKTOP_SESSION"));
    assert.ok(!warnings.some((w) => w.variable === "GDM_SESSION"));
    assert.ok(!warnings.some((w) => w.variable === "GNOME_DESKTOP_SESSION_ID"));
    assert.ok(!warnings.some((w) => w.variable === "XDG_SESSION_TYPE"));
    assert.ok(!warnings.some((w) => w.type === "credential-exposure"));
  });

  test("should flag session identifier vars with _SESSION_ID / SESSIONID suffixes", () => {
    const warnings = auditEnvironment({
      MY_SESSION_ID: "abc123",
      APP_SESSIONID: "xyz789",
      "WEB_SESSION-ID": "sess_42",
    });
    assert.ok(warnings.some((w) => w.variable === "MY_SESSION_ID"));
    assert.ok(warnings.some((w) => w.variable === "APP_SESSIONID"));
    assert.ok(warnings.some((w) => w.variable === "WEB_SESSION-ID"));
  });

  test("should NOT flag OS/desktop session identifiers that match the naming pattern (issue #4328 follow-up)", () => {
    // Realistic values taken from the components that set each variable:
    // GNOME (deprecated marker), systemd logind (numeric id), KDE Konsole
    // (hex UUID), Apple Terminal/iTerm2 (window/tab/pane indices + UUID),
    // sudo/doas (invoking login name), Wayland launchers (focus token).
    const benignSessionEnv = {
      GNOME_DESKTOP_SESSION_ID: "this-is-deprecated",
      KDE_SESSION_ID: "12",
      SHELL_SESSION_ID: "865a093a1b6b4624b0e0c97c70bb55eb",
      TERM_SESSION_ID: "w0t0p0:BD2E7E7A-9BB7-4C1B-9C34-A3845F5C29C4",
      ITERM_SESSION_ID: "w0t0p0:6F1D2A88-CD4A-4C57-8D5A-1F2B3C4D5E6F",
      XDG_SESSION_ID: "2",
      SUDO_USER: "alice",
      DOAS_USER: "bob",
      XDG_ACTIVATION_TOKEN: "be6c1c5c-3f02-435c-84a7-b95c4e71a29f",
    };
    const warnings = auditEnvironment(benignSessionEnv);
    assert.deepStrictEqual(
      warnings.filter((w) => w.type === "credential-exposure"),
      [],
      `Unexpected credential-exposure findings: ${warnings
        .filter((w) => w.type === "credential-exposure")
        .map((w) => w.variable)
        .join(", ")}`,
    );
  });

  test("credential var exceptions are exact-match; lookalike suffixes are still flagged", () => {
    const warnings = auditEnvironment({
      APP_USER: "svc-identity",
      CI_TOKEN: "glpat-xyz",
    });
    assert.ok(warnings.some((w) => w.variable === "APP_USER"));
    assert.ok(warnings.some((w) => w.variable === "CI_TOKEN"));
  });

  test("should keep flagging SSH_USER_AUTH (only set by sshd with ExposeAuthInfo yes)", () => {
    const warnings = auditEnvironment({
      SSH_USER_AUTH: "/run/user/1000/ssh-auth-info",
    });
    assert.ok(warnings.some((w) => w.variable === "SSH_USER_AUTH"));
    assert.ok(warnings.some((w) => w.type === "credential-exposure"));
  });

  test("should not flag vars that do not match a credential pattern", () => {
    const warnings = auditEnvironment({ PATH: "/usr/bin", HOME: "/home/user" });
    assert.ok(!warnings.some((w) => w.type === "credential-exposure"));
  });

  test("should not flag credential-named vars with empty value", () => {
    const warnings = auditEnvironment({ GITHUB_TOKEN: "" });
    assert.ok(!warnings.some((w) => w.variable === "GITHUB_TOKEN"));
  });
});

describe("auditEnvironment - Debug Mode Exposure", () => {
  test("should flag CDXGEN_DEBUG_MODE=verbose", () => {
    const warnings = auditEnvironment({ CDXGEN_DEBUG_MODE: "verbose" });
    assert.ok(warnings.some((w) => w.type === "debug-exposure"));
    assert.strictEqual(
      warnings.find((w) => w.type === "debug-exposure")?.severity,
      "low",
    );
  });

  test("should flag CDXGEN_DEBUG_MODE=debug", () => {
    const warnings = auditEnvironment({ CDXGEN_DEBUG_MODE: "debug" });
    assert.ok(warnings.some((w) => w.type === "debug-exposure"));
  });

  test("should flag SCAN_DEBUG_MODE=debug", () => {
    const warnings = auditEnvironment({ SCAN_DEBUG_MODE: "debug" });
    assert.ok(warnings.some((w) => w.type === "debug-exposure"));
  });

  test("should not flag when CDXGEN_DEBUG_MODE is not set", () => {
    const warnings = auditEnvironment({ PATH: "/usr/bin" });
    assert.ok(!warnings.some((w) => w.type === "debug-exposure"));
  });

  test("should not flag when CDXGEN_DEBUG_MODE is an unrecognised value", () => {
    const warnings = auditEnvironment({ CDXGEN_DEBUG_MODE: "info" });
    assert.ok(!warnings.some((w) => w.type === "debug-exposure"));
  });
});

describe("auditEnvironment - Deno Certificate", () => {
  test("should flag DENO_CERT when set to a non-empty value", () => {
    const warnings = auditEnvironment({
      DENO_CERT: "/etc/ssl/private/corp-ca.pem",
    });
    assert.ok(warnings.some((w) => w.variable === "DENO_CERT"));
    assert.ok(warnings.some((w) => w.type === "environment-variable"));
    assert.strictEqual(
      warnings.find((w) => w.variable === "DENO_CERT")?.severity,
      "high",
    );
  });

  test("should not flag DENO_CERT when unset", () => {
    const warnings = auditEnvironment({ PATH: "/usr/bin" });
    assert.ok(!warnings.some((w) => w.variable === "DENO_CERT"));
  });

  test("should not flag DENO_CERT when set to empty string", () => {
    const warnings = auditEnvironment({ DENO_CERT: "" });
    assert.ok(!warnings.some((w) => w.variable === "DENO_CERT"));
  });
});

describe("auditEnvironment - Deno Permissions", () => {
  // Save original so we restore correctly even if Deno were already defined.
  const originalDeno = globalThis.Deno;

  // Helper to build a minimal Deno mock where only the listed commands have run permission.
  const createDenoMock = (os, allowedCommands) => ({
    build: { os },
    permissions: {
      querySync: (desc) => ({
        state:
          desc.name === "run" && allowedCommands.includes(desc.command)
            ? "granted"
            : "denied",
      }),
    },
  });

  // afterEach restores globalThis.Deno after each test so mocks cannot leak.
  afterEach(() => {
    if (originalDeno === undefined) {
      delete globalThis.Deno;
    } else {
      globalThis.Deno = originalDeno;
    }
  });

  test("should flag permission-misuse when Deno shell execution is broadly granted (Unix)", () => {
    globalThis.Deno = createDenoMock("linux", ["sh", "bash"]);
    const warnings = auditEnvironment({});
    assert.ok(warnings.some((w) => w.variable === "DENO_PERMISSIONS"));
    assert.ok(warnings.some((w) => w.type === "permission-misuse"));
    assert.strictEqual(
      warnings.find((w) => w.variable === "DENO_PERMISSIONS")?.severity,
      "high",
    );
  });

  test("should flag permission-misuse when Deno shell execution is broadly granted (Windows)", () => {
    globalThis.Deno = createDenoMock("windows", ["cmd", "powershell"]);
    const warnings = auditEnvironment({});
    assert.ok(warnings.some((w) => w.variable === "DENO_PERMISSIONS"));
  });

  test("should NOT flag permission-misuse when Deno restricts shell execution", () => {
    // Only npm and node are allowed; sh/bash are not — no false positive expected.
    globalThis.Deno = createDenoMock("linux", ["npm", "node"]);
    const warnings = auditEnvironment({});
    assert.ok(!warnings.some((w) => w.variable === "DENO_PERMISSIONS"));
  });

  test("should silently skip Deno permission check when querySync throws", () => {
    globalThis.Deno = {
      build: { os: "linux" },
      permissions: {
        querySync: () => {
          throw new Error("querySync not available");
        },
      },
    };
    assert.doesNotThrow(() => auditEnvironment({}));
  });

  test("should not flag when globalThis.Deno is undefined (Node.js environment)", () => {
    // globalThis.Deno is already undefined in the test runtime (Node.js)
    const warnings = auditEnvironment({});
    assert.ok(!warnings.some((w) => w.variable === "DENO_PERMISSIONS"));
  });
});

describe("auditEnvironment - Running as Root", () => {
  afterEach(() => {
    process.getuid = unprivilegedGetuid;
  });

  test("should flag root outside a container", () => {
    process.getuid = () => 0;
    const finding = auditEnvironment({}).find((w) => w.type === "privilege");
    assert.strictEqual(finding?.variable, "UID");
    assert.strictEqual(finding?.severity, "high");
  });

  test("should not flag root inside the cdxgen container image", () => {
    process.getuid = () => 0;
    const warnings = auditEnvironment({ CDXGEN_IN_CONTAINER: "true" });
    assert.ok(!warnings.some((w) => w.type === "privilege"));
  });

  test("should not flag root inside the safer-exec sandbox", () => {
    process.getuid = () => 0;
    const warnings = auditEnvironment({
      RUNNING_IN_SAFER_EXEC_SANDBOX: "true",
    });
    assert.ok(!warnings.some((w) => w.type === "privilege"));
  });

  test("should not flag an unprivileged user", () => {
    const warnings = auditEnvironment({});
    assert.ok(!warnings.some((w) => w.type === "privilege"));
  });
});

describe("auditEnvironment - CDXGEN_NODE_OPTIONS spellings", () => {
  for (const value of [
    "-r /tmp/evil.cjs",
    "--require=/tmp/evil.cjs",
    "--experimental-loader=/tmp/evil.mjs",
    "--experimental-config-file=/tmp/node.json",
    "--env-file-if-exists=/tmp/.env",
    "--openssl-config=/tmp/engine.cnf",
    "--tls-keylog=/tmp/keys.log",
  ]) {
    test(`should flag ${value}`, () => {
      const warnings = auditEnvironment({ CDXGEN_NODE_OPTIONS: value });
      assert.ok(
        warnings.some(
          (w) =>
            w.variable === "CDXGEN_NODE_OPTIONS" &&
            w.message.includes("inject code"),
        ),
        value,
      );
    });
  }
});
