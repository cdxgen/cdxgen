import { EventEmitter } from "node:events";
import { constants } from "node:os";
import process from "node:process";

import { assert, describe, it } from "poku";

import { runChildProcess } from "./terminalFeatures.js";
import {
  INTERRUPT_SIGNALS,
  PROMPT_SIGNALS,
  passOnSignal,
  SUSPEND_SIGNAL,
  wasInterrupted,
} from "./terminalSignals.js";
import { createUi } from "./ui.js";

const isWindows = process.platform === "win32";
const HIDE_CURSOR = "\x1b[?25l";
const SHOW_CURSOR = "\x1b[?25h";
const ALL_SIGNALS = [...INTERRUPT_SIGNALS, ...PROMPT_SIGNALS];
const ENDING_SIGNALS = ALL_SIGNALS.filter(
  (signal) => signal !== SUSPEND_SIGNAL,
);

const listeners = (signals) =>
  signals.map((signal) => process.listenerCount(signal));
const each = (signals, count) => signals.map(() => count);
const nextTurn = () => new Promise((resolve) => setImmediate(resolve));

// The test runner listens for Ctrl-C in this process too, and would count as the
// program that embeds cdxgen.
for (const signal of ALL_SIGNALS) {
  process.removeAllListeners(signal);
}

/**
 * Replace members of process, so that no test signals or ends the process it
 * runs in.
 *
 * @param {object} members Replacements
 * @returns {() => void} Puts the originals back
 */
function replaceInProcess(members) {
  const saved = Object.keys(members).map((name) => [
    name,
    Object.getOwnPropertyDescriptor(process, name),
  ]);
  const restore = () => {
    for (const [name, descriptor] of saved) {
      if (descriptor) {
        Object.defineProperty(process, name, descriptor);
      } else {
        delete process[name];
      }
    }
  };
  for (const [name, value] of Object.entries(members)) {
    Object.defineProperty(process, name, {
      value,
      configurable: true,
      writable: true,
    });
  }
  return restore;
}

/**
 * Record what would have been sent to this process or ended it.
 *
 * @param {() => void} run Function to run
 * @param {object} [members] Further replacements in process
 * @returns {Array[]} The calls
 */
function recordingCalls(run, members = {}) {
  const calls = [];
  const restore = replaceInProcess({
    kill: (...args) => calls.push(["kill", ...args]),
    exit: (...args) => calls.push(["exit", ...args]),
    ...members,
  });
  try {
    run();
  } finally {
    restore();
  }
  return calls;
}

// Deno does not let a test replace the process ID.
const canReplacePid =
  Object.getOwnPropertyDescriptor(process, "pid")?.configurable !== false;

let lastUi;

function liveUi() {
  // A test that failed has not stopped its own.
  lastUi?.stop();
  const stream = Object.assign(new EventEmitter(), {
    isTTY: true,
    columns: 80,
    rows: 25,
    text: "",
    write(chunk) {
      stream.text += chunk;
    },
  });
  const ui = createUi({
    stream,
    interactive: true,
    color: false,
    unicode: true,
    level: 1,
    now: () => 1_000,
  });
  lastUi = ui;
  return { ui, stream };
}

await describe("signal lists", async () => {
  await it("cover the signals of the platform once each", () => {
    assert.deepStrictEqual(
      [...ALL_SIGNALS].sort(),
      isWindows
        ? ["SIGBREAK", "SIGINT", "SIGTERM"]
        : [
            "SIGHUP",
            "SIGINT",
            "SIGQUIT",
            "SIGTERM",
            // Deno cannot stop itself at a known moment.
            ...(globalThis.Deno ? [] : ["SIGTSTP"]),
          ],
    );
  });

  await it("wait for the child on Ctrl-C only where it reaches the child", () => {
    assert.deepStrictEqual(
      [...INTERRUPT_SIGNALS],
      globalThis.Deno ? [] : ["SIGINT"],
    );
  });
});

await describe("wasInterrupted()", async () => {
  await it("recognises a child that Ctrl-C ended", () => {
    assert.strictEqual(
      wasInterrupted({ signal: "SIGINT", status: null }),
      true,
    );
    const status = isWindows ? 0xc000013a : 130;
    assert.strictEqual(wasInterrupted({ signal: null, status }), true);
    // The same status as a signed number.
    assert.strictEqual(
      wasInterrupted({ signal: null, status: -1073741510 }),
      isWindows,
    );
  });

  await it("is false for any other end", () => {
    for (const result of [
      undefined,
      null,
      {},
      { signal: null, status: 0 },
      { signal: null, status: 1 },
      { signal: "SIGTERM", status: null },
      { signal: null, status: isWindows ? 130 : 0xc000013a },
    ]) {
      assert.strictEqual(wasInterrupted(result), false);
    }
  });
});

await describe("passOnSignal()", async () => {
  await it("raises the signal again", () => {
    const calls = recordingCalls(() => passOnSignal("SIGTERM"));
    assert.deepStrictEqual(calls, [["kill", process.pid, "SIGTERM"]]);
  });

  if (canReplacePid) {
    await it("exits when it is the first process of a container", () => {
      const first = { pid: 1 };
      assert.deepStrictEqual(
        recordingCalls(() => passOnSignal("SIGTERM"), first),
        [["exit", 128 + constants.signals.SIGTERM]],
      );
      // It cannot be stopped either, and goes on.
      assert.deepStrictEqual(
        recordingCalls(() => passOnSignal(SUSPEND_SIGNAL), first),
        [],
      );
    });
  }

  if (isWindows) {
    await it("exits on Ctrl-Break, which cannot be raised", () => {
      assert.deepStrictEqual(
        recordingCalls(() => passOnSignal("SIGBREAK")),
        [["exit", 128 + constants.signals.SIGBREAK]],
      );
    });
  }
});

await describe("signal listeners of the live region", async () => {
  await it("listens for all but Ctrl-C only while no child runs", async () => {
    const { ui } = liveUi();
    ui.phase("Building");
    assert.deepStrictEqual(listeners(ALL_SIGNALS), each(ALL_SIGNALS, 1));
    // The listeners stay away between two children of one synchronous chain.
    for (const stdio of ["pipe", "inherit"]) {
      runChildProcess({ stdio }, () => {
        assert.deepStrictEqual(
          listeners(INTERRUPT_SIGNALS),
          each(INTERRUPT_SIGNALS, 1),
        );
        assert.deepStrictEqual(
          listeners(PROMPT_SIGNALS),
          each(PROMPT_SIGNALS, 0),
        );
        return { signal: null, status: 0 };
      });
      assert.deepStrictEqual(
        listeners(PROMPT_SIGNALS),
        each(PROMPT_SIGNALS, 0),
      );
    }
    await nextTurn();
    assert.deepStrictEqual(listeners(ALL_SIGNALS), each(ALL_SIGNALS, 1));
    ui.stop();
    assert.deepStrictEqual(listeners(ALL_SIGNALS), each(ALL_SIGNALS, 0));
  });

  if (canReplacePid) {
    await it("keeps listening as the first process of a container", async () => {
      const { ui } = liveUi();
      ui.phase("Building");
      const during = [];
      recordingCalls(
        () =>
          runChildProcess({}, () => {
            during.push(...listeners(ALL_SIGNALS));
          }),
        { pid: 1 },
      );
      assert.deepStrictEqual(during, each(ALL_SIGNALS, 1));
      await nextTurn();
      assert.deepStrictEqual(listeners(ALL_SIGNALS), each(ALL_SIGNALS, 1));
      ui.stop();
    });
  }

  await it("listens again after a child that could not be started", async () => {
    const { ui } = liveUi();
    ui.phase("Building");
    assert.throws(
      () =>
        runChildProcess({}, () => {
          throw new Error("no such command");
        }),
      /no such command/,
    );
    await nextTurn();
    assert.deepStrictEqual(listeners(ALL_SIGNALS), each(ALL_SIGNALS, 1));
    ui.stop();
  });

  for (const [name, end] of [
    ["stop()", (ui) => ui.stop()],
    ["a change to plain mode", (ui) => ui.configure({ plain: true })],
  ]) {
    await it(`removes every listener on ${name}, also right after a child`, async () => {
      const { ui } = liveUi();
      ui.phase("Building");
      runChildProcess({}, () => ({ signal: null, status: 0 }));
      end(ui);
      assert.deepStrictEqual(listeners(ALL_SIGNALS), each(ALL_SIGNALS, 0));
      await nextTurn();
      assert.deepStrictEqual(listeners(ALL_SIGNALS), each(ALL_SIGNALS, 0));
      ui.stop();
    });
  }

  await it("restores the terminal before it raises the signal again", () => {
    for (const signal of ENDING_SIGNALS) {
      const { ui, stream } = liveUi();
      ui.phase("Building");
      stream.text = "";
      const calls = recordingCalls(() => process.emit(signal, signal), {
        kill(pid, raised) {
          assert.strictEqual(pid, process.pid);
          assert.strictEqual(raised, signal);
          assert.ok(stream.text.endsWith(SHOW_CURSOR));
          assert.deepStrictEqual(listeners(ALL_SIGNALS), each(ALL_SIGNALS, 0));
          stream.text += "raised";
        },
      });
      if (signal === "SIGBREAK") {
        assert.deepStrictEqual(calls, [
          ["exit", 128 + constants.signals.SIGBREAK],
        ]);
      } else {
        assert.ok(stream.text.endsWith("raised"));
      }
      ui.stop();
    }
  });

  for (const add of ["on", "once"]) {
    await it(`leaves the rest to a host that listens with ${add}()`, () => {
      for (const signal of ALL_SIGNALS) {
        const { ui, stream } = liveUi();
        let received = 0;
        const host = () => {
          received += 1;
        };
        process[add](signal, host);
        try {
          ui.phase("Building");
          stream.text = "";
          const calls = recordingCalls(() => process.emit(signal, signal));
          assert.deepStrictEqual(calls, []);
          assert.strictEqual(received, 1);
          assert.ok(stream.text.endsWith(SHOW_CURSOR));
          process.off(signal, host);
          assert.deepStrictEqual(listeners(ALL_SIGNALS), each(ALL_SIGNALS, 1));
        } finally {
          process.off(signal, host);
          ui.stop();
        }
      }
    });
  }

  await it("does not take another live region for a host", () => {
    for (const signal of ENDING_SIGNALS) {
      const first = liveUi();
      lastUi = undefined;
      const second = liveUi();
      first.ui.phase("Building");
      second.ui.phase("Scanning");
      const calls = recordingCalls(() => process.emit(signal, signal));
      assert.ok(calls.length > 0, "the signal was not raised again");
      assert.deepStrictEqual(listeners(ALL_SIGNALS), each(ALL_SIGNALS, 0));
      for (const { ui, stream } of [first, second]) {
        assert.ok(stream.text.endsWith(SHOW_CURSOR));
        ui.stop();
      }
    }
  });

  await it("ends before the next child when Ctrl-C ended this one", () => {
    for (const stdio of ["pipe", "inherit"]) {
      const { ui, stream } = liveUi();
      ui.phase("Building");
      const calls = recordingCalls(() => {
        runChildProcess({ stdio }, () => ({ signal: "SIGINT", status: null }));
      });
      assert.deepStrictEqual(calls, [["kill", process.pid, "SIGINT"]]);
      assert.ok(stream.text.includes(SHOW_CURSOR));
      ui.stop();
    }
  });

  if (PROMPT_SIGNALS.includes(SUSPEND_SIGNAL)) {
    await it("hands the terminal over on Ctrl-Z and takes it back after", async () => {
      const { ui, stream } = liveUi();
      ui.phase("Building");
      stream.text = "";
      let raised = 0;
      const restore = replaceInProcess({
        kill(pid, signal) {
          raised += 1;
          assert.deepStrictEqual([pid, signal], [process.pid, SUSPEND_SIGNAL]);
          assert.ok(stream.text.includes(SHOW_CURSOR));
          assert.ok(!stream.text.includes("Building"));
          assert.strictEqual(process.listenerCount(SUSPEND_SIGNAL), 0);
          stream.text = "";
        },
      });
      try {
        process.emit(SUSPEND_SIGNAL, SUSPEND_SIGNAL);
        await nextTurn();
      } finally {
        restore();
      }
      assert.strictEqual(raised, 1);
      assert.ok(stream.text.includes(HIDE_CURSOR));
      assert.ok(stream.text.includes("Building"));
      assert.deepStrictEqual(listeners(ALL_SIGNALS), each(ALL_SIGNALS, 1));
      ui.stop();
    });
  }

  await it("goes on without the terminal but reports other write errors", async () => {
    const failure = (code) => Object.assign(new Error(code), { code });
    for (const end of [
      (ui) => ui.stop(),
      (ui) => ui.configure({ plain: true }),
    ]) {
      const { ui, stream } = liveUi();
      ui.phase("Building");
      for (const code of ["EIO", "ENXIO", "EPIPE"]) {
        assert.doesNotThrow(() => stream.emit("error", failure(code)));
      }
      assert.throws(() => stream.emit("error", failure("ENOSPC")), /ENOSPC/);
      // Someone else who handles the errors of the stream gets them alone.
      const seen = [];
      const other = (error) => seen.push(error.code);
      stream.on("error", other);
      assert.doesNotThrow(() => stream.emit("error", failure("ENOSPC")));
      assert.deepStrictEqual(seen, ["ENOSPC"]);
      stream.off("error", other);
      end(ui);
      await nextTurn();
      assert.strictEqual(stream.listenerCount("error"), 0);
      ui.stop();
    }
  });
});
