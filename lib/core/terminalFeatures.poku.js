import { assert, describe, it } from "poku";

import {
  beginSync,
  detectTerminalFeatures,
  endSync,
  link,
  onChildProcess,
  runChildProcess,
  sanitizeKeepingLinks,
  sharesTerminal,
  tabProgress,
} from "./terminalFeatures.js";
import { sanitizeTerminalText } from "./text.js";

const ESC = String.fromCharCode(27);
const stream = { isTTY: true };
const detect = (env, target = stream) =>
  detectTerminalFeatures({ env, stream: target });
const NONE = { tabProgress: false, links: false, syncOutput: false };
const ALL = { tabProgress: true, links: true, syncOutput: true };
const ghostty = { TERM_PROGRAM: "ghostty", TERM_PROGRAM_VERSION: "1.2.0" };

await describe("detectTerminalFeatures", async () => {
  await it("knows the listed terminals and their versions", () => {
    assert.deepStrictEqual(detect(ghostty), ALL);
    assert.deepStrictEqual(detect({ WT_SESSION: "id" }), ALL);
    assert.deepStrictEqual(
      detect({
        TERM_PROGRAM: "iTerm.app",
        TERM_PROGRAM_VERSION: "3.6.6",
        TERM_FEATURES: "T3CwLrSc7UuSyHP",
      }),
      ALL,
    );
    assert.deepStrictEqual(
      detect({ TERM_PROGRAM: "iTerm.app", TERM_PROGRAM_VERSION: "3.5.9" }),
      { tabProgress: false, links: true, syncOutput: false },
    );
    assert.deepStrictEqual(
      detect({ TERM_PROGRAM: "vscode", TERM_PROGRAM_VERSION: "1.97.2" }),
      { tabProgress: true, links: true, syncOutput: false },
    );
    assert.deepStrictEqual(detect({ VTE_VERSION: "7600" }), {
      tabProgress: false,
      links: true,
      syncOutput: false,
    });
  });

  await it("gives unknown terminals nothing", () => {
    assert.deepStrictEqual(detect({}), NONE);
    assert.deepStrictEqual(detect({ TERM: "xterm-256color" }), NONE);
    assert.deepStrictEqual(
      detect({ TERM_PROGRAM: "other", WT_SESSION: "inherited" }),
      NONE,
    );
    assert.deepStrictEqual(detect({ TERM_PROGRAM: "vscode" }), NONE);
  });

  await it("is off without a terminal, in tmux and screen, or on request", () => {
    assert.deepStrictEqual(detect(ghostty, { isTTY: false }), NONE);
    for (const extra of [
      { TMUX: "/tmp/x" },
      { STY: "1.x" },
      { TERM: "screen-256color" },
      { TERM: "tmux-256color" },
      { CDXGEN_TERMINAL_FEATURES: "false" },
      { CDXGEN_TERMINAL_FEATURES: "0" },
    ]) {
      assert.deepStrictEqual(detect({ ...ghostty, ...extra }), NONE);
    }
  });
});

await describe("sequences", async () => {
  await it("are empty when off", () => {
    assert.strictEqual(link(NONE, "https://x.test", "x"), "x");
    assert.strictEqual(tabProgress(NONE, "indeterminate"), "");
    assert.strictEqual(beginSync(NONE) + endSync(NONE), "");
  });

  await it("are written when on", () => {
    assert.strictEqual(tabProgress(ALL, "normal", 41.6), `${ESC}]9;4;1;42\x07`);
    assert.strictEqual(tabProgress(ALL, "none"), `${ESC}]9;4;0;0\x07`);
    assert.strictEqual(beginSync(ALL), `${ESC}[?2026h`);
    assert.strictEqual(
      link(ALL, "file:///tmp/a b.json", "BOM"),
      `${ESC}]8;;file://localhost/tmp/a%20b.json${ESC}\\BOM${ESC}]8;;${ESC}\\`,
    );
  });

  await it("link only to safe addresses", () => {
    for (const url of [
      "javascript:alert(1)",
      "https://user:secret@x.test/",
      "not a url",
    ]) {
      assert.strictEqual(link(ALL, url, "x"), "x");
    }
    const injected = link(ALL, `https://x.test/\x07${ESC}]0;t`, "x");
    assert.ok(!injected.includes("\x07"));
  });

  await it("survive sanitizing, while other sequences do not", () => {
    const own = link(ALL, "https://cdxgen.test/docs", "docs");
    const foreign = `${ESC}]8;;https://evil.test${ESC}\\here`;
    const line = sanitizeKeepingLinks(
      `see ${own} ${foreign}`,
      sanitizeTerminalText,
    );
    assert.ok(line.includes(own));
    assert.ok(!line.includes(`${ESC}]8;;https://evil.test`));
  });
});

await describe("child processes", async () => {
  await it("tells which children share the terminal", () => {
    assert.ok(sharesTerminal({ stdio: "inherit" }));
    assert.ok(sharesTerminal({ stdio: ["inherit", { fd: 2 }, "pipe"] }));
    assert.ok(!sharesTerminal({ stdio: ["inherit", "pipe", "pipe"] }));
    assert.ok(!sharesTerminal({}));
  });

  await it("calls the listener around the child, also when it throws", () => {
    const calls = [];
    const remove = onChildProcess((shares) => {
      calls.push(shares);
      return () => calls.push("after");
    });
    assert.throws(
      () =>
        runChildProcess({ stdio: "inherit" }, () => {
          throw new Error("spawn");
        }),
      /spawn/,
    );
    remove();
    assert.strictEqual(
      runChildProcess({}, () => 7),
      7,
    );
    assert.deepStrictEqual(calls, [true, "after"]);
  });
});
