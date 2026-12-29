import { assert, describe, it } from "poku";

import {
  describeEvent,
  emitProgress,
  getStepTotals,
  onProgress,
  resetProgress,
  toolDisplayName,
  withStep,
  writeEventRecord,
} from "./progress.js";
import { resetRunState } from "./runState.js";

async function collect(fn) {
  const events = [];
  const off = onProgress((event) => events.push(event));
  try {
    await fn();
  } finally {
    off();
  }
  return events;
}

await describe("emitProgress()", async () => {
  await it("keeps only allowed fields and adds a timestamp", async () => {
    const [event] = await collect(() => {
      emitProgress({
        type: "step.started",
        id: "js",
        name: "JavaScript",
        env: { TOKEN: "x" },
      });
    });
    assert.deepStrictEqual(Object.keys(event), ["type", "ts", "id", "name"]);
    assert.ok(Number.isFinite(Date.parse(event.ts)));
    assert.ok(Object.isFrozen(event));
  });

  await it("drops unknown types and incomplete events", async () => {
    const dropped = [
      { type: "unknown" },
      { type: "constructor" },
      { type: "step.finished", id: "js", outcome: "great" },
      { type: "note", kind: "k", severity: "fatal", message: "m" },
      { type: "scan.updated", done: -1, total: 3 },
      undefined,
    ];
    const events = await collect(() => {
      for (const event of dropped) {
        assert.strictEqual(emitProgress(event), null);
      }
    });
    assert.deepStrictEqual(events, []);
  });

  await it("redacts credentials, control characters and long text", () => {
    const event = emitProgress({
      type: "note",
      kind: "k",
      severity: "error",
      message: `mvn -Dpassword=hunter2\u001b[2J failed at https://u:p@host/x?token=abc ${"y".repeat(2000)}`,
      subject: "/a/b\nc",
    });
    assert.ok(!/hunter2|u:p|token=abc|\p{Cc}/u.test(event.message));
    assert.strictEqual(event.message.length, 500);
    assert.strictEqual(event.subject, "/a/b c");
  });

  await it("survives listeners that throw or reject", async () => {
    const offs = [
      onProgress(() => {
        throw new Error("listener");
      }),
      onProgress(async () => {
        throw new Error("async listener");
      }),
    ];
    const events = await collect(() => {
      emitProgress({ type: "scan.updated", done: 1, total: 2 });
    });
    for (const off of offs) {
      off();
    }
    assert.strictEqual(events.length, 1);
  });

  await it("adds up repeated step ids until the run is reset", () => {
    resetProgress();
    for (const [components, outcome] of [
      [3, "ok"],
      [0, "failed"],
      [2, "ok"],
    ]) {
      emitProgress({
        type: "step.finished",
        id: "js",
        outcome,
        components,
        elapsedMs: 10,
      });
    }
    assert.deepStrictEqual(getStepTotals(), [
      { id: "js", name: "js", components: 5, elapsedMs: 30, failed: true },
    ]);
    resetRunState();
    assert.deepStrictEqual(getStepTotals(), []);
  });
});

await describe("withStep()", async () => {
  const cases = [
    { title: "an array", result: [1, 2], outcome: "ok", components: 2 },
    { title: "nothing found", result: [], outcome: "empty", components: 0 },
    {
      title: "a BOM result",
      result: { bomJson: { components: [1] } },
      outcome: "ok",
      components: 1,
    },
    {
      title: "a counter",
      result: { n: 4 },
      count: (value) => value.n,
      outcome: "ok",
      components: 4,
    },
    { title: "no known count", result: true, outcome: "ok", components: 0 },
  ];
  for (const { title, result, count, outcome, components } of cases) {
    await it(`reports ${title}`, async () => {
      let returned;
      const events = await collect(async () => {
        returned = await withStep(
          { id: "js", name: "JavaScript", count },
          () => result,
        );
      });
      assert.strictEqual(returned, result);
      assert.deepStrictEqual(
        events.map((event) => event.type),
        ["step.started", "step.finished"],
      );
      assert.strictEqual(events[1].outcome, outcome);
      assert.strictEqual(events[1].components, components);
    });
  }

  await it("fails and rethrows when the work throws", async () => {
    const events = await collect(async () => {
      let caught;
      try {
        await withStep({ id: "go" }, () => {
          throw new Error("boom");
        });
      } catch (err) {
        caught = err.message;
      }
      assert.strictEqual(caught, "boom");
    });
    assert.strictEqual(events[1].outcome, "failed");
    assert.strictEqual(events[1].reason, "boom");
  });

  await it("fails on an error note of the same ecosystem only", async () => {
    const note = (ecosystem, severity) => () => {
      emitProgress({
        type: "note",
        kind: "k",
        severity,
        ecosystem,
        message: "broke",
      });
      return [1];
    };
    const events = await collect(async () => {
      await withStep({ id: "go" }, note("go", "error"));
      await withStep({ id: "go" }, note("java", "error"));
      await withStep({ id: "go" }, note("go", "warning"));
    });
    assert.deepStrictEqual(
      events
        .filter((event) => event.type === "step.finished")
        .map((event) => event.outcome),
      ["failed", "ok", "ok"],
    );
  });
});

await describe("toolDisplayName()", async () => {
  const cases = [
    [
      "gradle",
      ["-q", "--console", "plain", "dependencies"],
      "gradle dependencies",
    ],
    ["/opt/gradle/bin/gradlew", [":app:dependencies"], "gradlew dependencies"],
    [
      "C:\\tools\\mvn.cmd",
      ["-Dpassword=hunter2", "dependency:tree"],
      "mvn dependency:tree",
    ],
    ["go", ["mod", "graph"], "go mod"],
    ["npm", ["--token", "s3cretvalue"], "npm"],
    ["dotnet", ["/home/u/secret.sln"], "dotnet"],
    ["", ["list"], ""],
    ["cargo", undefined, "cargo"],
  ];
  for (const [command, args, expected] of cases) {
    await it(`names ${command || "no command"} as "${expected}"`, () => {
      assert.strictEqual(toolDisplayName(command, args), expected);
    });
  }
});

await describe("JSON log records", async () => {
  const event = {
    type: "step.finished",
    ts: "2027-01-01T00:00:00.000Z",
    id: "go",
    name: "Go",
    outcome: "failed",
    components: 2,
    elapsedMs: 1500,
  };
  const fake = (overrides) => {
    const lines = [];
    return {
      lines,
      format: "json",
      level: 1,
      stream: { write: (chunk) => lines.push(chunk) },
      ...overrides,
    };
  };

  await it("writes one NDJSON line per event", () => {
    const controller = fake();
    writeEventRecord(event, controller);
    assert.strictEqual(controller.lines.length, 1);
    assert.ok(controller.lines[0].endsWith("\n"));
    assert.deepStrictEqual(JSON.parse(controller.lines[0]), {
      ts: event.ts,
      level: "warn",
      msg: "Finished Go: failed, 2 components in 1.5s",
      event: "step.finished",
      id: "go",
      name: "Go",
      outcome: "failed",
      components: 2,
      elapsedMs: 1500,
    });
  });

  await it("uses writeRecord when the controller has it", () => {
    const calls = [];
    const controller = fake({ writeRecord: (...args) => calls.push(args) });
    writeEventRecord(event, controller);
    assert.strictEqual(controller.lines.length, 0);
    assert.strictEqual(calls[0][0], "warn");
    assert.strictEqual(calls[0][2].event, "step.finished");
  });

  await it("writes nothing for text output or quiet runs", () => {
    for (const controller of [fake({ format: "text" }), fake({ level: 0 })]) {
      writeEventRecord(event, controller);
      assert.strictEqual(controller.lines.length, 0);
    }
  });

  await it("has a sentence for every event type", () => {
    for (const type of [
      "scan.planned",
      "step.started",
      "step.updated",
      "step.finished",
      "scan.updated",
      "bom.written",
    ]) {
      assert.ok(describeEvent({ type, steps: [] }).length > 0);
    }
  });
});
