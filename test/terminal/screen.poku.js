import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import {
  animatedSvg,
  animationFrames,
  escapeXml,
  neutralise,
  screenToSvg,
  writeFrames,
  writeSvg,
} from "./render.js";
import {
  cursorHiddenAtEnd,
  finalScreen,
  frames,
  longestPause,
  Screen,
  screenAt,
  tabProgressLeftOn,
} from "./screen.js";

const size = { columns: 10, rows: 3 };
const feed = (data) => new Screen(size).write(data);
const chunks = (...entries) => entries.map(([at, data]) => ({ at, data }));

await describe("Screen", async () => {
  await it("places text and follows CR and LF", () => {
    const screen = feed("abc\r\ndef\rD");
    assert.deepStrictEqual(screen.rows(), ["abc", "Def", ""]);
    assert.deepStrictEqual(screen.cursor(), {
      row: 1,
      column: 1,
      visible: true,
    });
  });

  await it("wraps only when a character follows the last column", () => {
    const full = feed("0123456789");
    assert.strictEqual(full.cursor().row, 0);
    full.write("x");
    assert.deepStrictEqual(full.rows(), ["0123456789", "x", ""]);
  });

  await it("moves a wide character that does not fit to the next row", () => {
    const screen = feed("123456789漢字");
    assert.deepStrictEqual(screen.rows(), ["123456789", "漢字", ""]);
    assert.strictEqual(screen.cursor().column, 4);
    screen.write("\r\x1b[1CX");
    assert.strictEqual(screen.rows()[1], " X字");
  });

  await it("keeps combining marks in the cell before them", () => {
    assert.strictEqual(feed("e\u0301x").cursor().column, 2);
  });

  await it("scrolls into the scrollback", () => {
    const screen = feed("1\r\n2\r\n3\r\n4");
    assert.deepStrictEqual(screen.scrollback(), ["1"]);
    assert.deepStrictEqual(screen.rows(), ["2", "3", "4"]);
    assert.strictEqual(screen.text(), "1\n2\n3\n4");
  });

  await it("moves the cursor and erases", () => {
    const screen = feed("aaaa\r\nbbbb\r\ncccc");
    screen.write("\x1b[2A\x1b[2G\x1b[K");
    assert.deepStrictEqual(screen.rows(), ["a", "bbbb", "cccc"]);
    screen.write("\x1b[B\x1b[1K");
    assert.strictEqual(screen.rows()[1], "  bb");
    screen.write("\x1b[1;3H\x1b[J");
    assert.deepStrictEqual(screen.rows(), ["a", "", ""]);
    screen.write("\x1b[3Cz\x1b[9Dq\x1b[2J");
    assert.deepStrictEqual(screen.rows(), ["", "", ""]);
    assert.deepStrictEqual(screen.unknown, []);
  });

  await it("tracks the cursor, colours, links and tab progress", () => {
    const screen = feed("\x1b[?25l\x1b[31mred\x1b[39m\x07");
    screen.write("\x1b]8;;https://example.com/a\x1b\\go\x1b]8;;\x07");
    screen.write("\x1b]9;4;1;40\x1b\\");
    assert.strictEqual(screen.cursorVisible, false);
    assert.strictEqual(screen.grid[0][0].style.color, 1);
    assert.strictEqual(screen.grid[0][3].style.color, undefined);
    assert.strictEqual(screen.bells, 1);
    assert.deepStrictEqual(screen.links, ["https://example.com/a"]);
    assert.deepStrictEqual(screen.progress, [{ state: 1, percent: 40 }]);
    assert.deepStrictEqual(screen.unknown, []);
  });

  await it("shows the old screen during a synchronized update", () => {
    const screen = feed("old");
    screen.write("\x1b[?2026h\rnew");
    assert.strictEqual(screen.syncing, true);
    assert.strictEqual(screen.rows()[0], "old");
    screen.write("\x1b[?2026l");
    assert.strictEqual(screen.rows()[0], "new");
  });

  await it("keeps the colours of SGR", () => {
    const styleOf = (sgr) => feed(`\x1b[${sgr}mx`).grid[0][0].style;
    assert.deepStrictEqual(styleOf("91;44;1"), {
      color: 9,
      background: 4,
      bold: true,
    });
    assert.deepStrictEqual(styleOf("38;5;208;48;2;1;2;3"), {
      color: 208,
      background: "#010203",
    });
    assert.deepStrictEqual(styleOf("7;4;31;27;24;39"), {});
  });

  await it("collects unknown sequences", () => {
    const screen = feed("\x1b7\x1b[5n\x1b]0;title\x07\x1b[?1049h\x00");
    assert.strictEqual(screen.unknown.length, 5);
  });

  await it("joins characters and sequences split between chunks", () => {
    const bytes = Buffer.from("✔\x1b[32m漢\x1b]9;4;0\x1b\\ok", "utf8");
    const screen = new Screen(size);
    for (const byte of bytes) {
      screen.write(Buffer.from([byte]));
    }
    assert.strictEqual(screen.rows()[0], "✔漢ok");
    assert.deepStrictEqual(screen.unknown, []);
    assert.strictEqual(screen.progress.length, 1);
  });
});

await describe("recording helpers", async () => {
  const recording = chunks(
    [10, "\x1b[?25la"],
    [12, "b"],
    [100, "\x1b[?2026h"],
    [400, "c\x1b[?2026l"],
    [1000, "\x1b]9;4;3\x07\x1b[?25h"],
  );

  await it("groups writes and synchronized updates into frames", () => {
    assert.deepStrictEqual(
      frames(recording).map((frame) => [frame.at, frame.end]),
      [
        [10, 12],
        [100, 400],
        [1000, 1000],
      ],
    );
  });

  await it("measures the longest pause inside a window", () => {
    assert.strictEqual(longestPause(recording), 600);
    assert.strictEqual(longestPause(recording, { from: 10, to: 400 }), 300);
    assert.strictEqual(longestPause(recording, { from: 0, to: 2000 }), 1000);
    assert.strictEqual(longestPause([], { from: 5, to: 25 }), 20);
  });

  await it("reads the screen at a moment and at the end", () => {
    assert.strictEqual(screenAt(recording, 11, size).rows()[0], "a");
    assert.strictEqual(finalScreen(recording, size).rows()[0], "abc");
    assert.strictEqual(cursorHiddenAtEnd(recording), false);
    assert.strictEqual(cursorHiddenAtEnd(recording.slice(0, 2)), true);
    assert.strictEqual(tabProgressLeftOn(recording), true);
    assert.strictEqual(tabProgressLeftOn(recording.slice(0, 2)), false);
  });
});

await describe("SVG rendering", async () => {
  await it("escapes recorded text", () => {
    assert.strictEqual(escapeXml(`<a b='c'>&"`).includes("<"), false);
    const svg = screenToSvg(feed("\x1b[32m<&>\x1b[0m"));
    assert.ok(svg.includes("&lt;&amp;&gt;</text>"));
    assert.ok(svg.includes('fill="#a6e3a1"'));
    assert.ok(svg.startsWith("<svg "));
  });
});

const identity = { home: "/Users/jane", user: "jane", host: "janes-mac.local" };

await describe("neutral values in pictures", async () => {
  await it("replaces names, also when split between writes", () => {
    const clean = neutralise(
      chunks(
        [1, "/Users/ja"],
        [2, "ne/src jane@janes"],
        [3, "-mac janes-mac.local janet ja"],
        [4, "ne"],
      ),
      identity,
    );
    assert.strictEqual(
      clean.map((chunk) => chunk.data).join(""),
      "/home/user/src user@host host janet user",
    );
    assert.deepStrictEqual(
      clean.map((chunk) => chunk.at),
      [1, 2, 3, 4],
    );
  });

  await it("applies them to every kind of picture", () => {
    const directory = mkdtempSync(join(tmpdir(), "cdxgen-svg-"));
    try {
      const recording = chunks([1, "/Users/jane jane@janes-mac"]);
      writeSvg(join(directory, "still.svg"), recording, { identity });
      writeSvg(join(directory, "animated.svg"), recording, {
        animate: true,
        identity,
      });
      writeFrames(directory, recording, { identity });
      for (const name of ["still", "animated", "frame-00000"]) {
        const svg = readFileSync(
          join(directory, `${name}.svg`),
          "utf8",
        ).replaceAll("\u00a0", " ");
        assert.ok(svg.includes("/home/user user@host"), name);
        assert.strictEqual(svg.includes("jane"), false, name);
      }
      assert.strictEqual(
        readFileSync(join(directory, "frames.txt"), "utf8"),
        "ffconcat version 1.0\nfile frame-00000.png\nduration 3.000\nfile frame-00000.png\n",
      );
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});

await describe("animation", async () => {
  await it("caps the frame rate and drops identical frames", () => {
    const { frames: pictures, durationMs } = animationFrames(
      chunks([0, "a"], [30, "\rb"], [60, "\rc"], [500, "\rc"], [900, "\rd"]),
      size,
    );
    assert.deepStrictEqual(
      pictures.map((frame) => frame.at),
      [0, 900],
    );
    assert.strictEqual(durationMs, 3900);
  });

  await it("applies the speed factor and the longest pause", () => {
    const recording = chunks([0, "a"], [1000, "b"], [61_000, "c"]);
    const { frames: pictures } = animationFrames(recording, {
      speed: 2,
      maxPauseMs: 1000,
    });
    assert.deepStrictEqual(
      pictures.map((frame) => frame.at),
      [0, 500, 1500],
    );
  });

  await it("is self-contained and small for a long recording", () => {
    // Twenty seconds of a spinner below a list that grows.
    const recording = [];
    for (let i = 0; i < 250; i += 1) {
      const line =
        i % 10 === 0
          ? `\r\x1b[2K  \x1b[32m✔\x1b[39m ecosystem ${i} ${"█".repeat(40)} ${i * 37}\r\n`
          : "";
      recording.push({
        at: i * 80,
        data: `${line}\r\x1b[2K${"⠋⠙⠹⠸"[i % 4]} Scanning ${"path/".repeat(10)} ${(i * 0.08).toFixed(1)}s`,
      });
    }
    const svg = animatedSvg(recording, { columns: 100, rows: 30 });
    assert.ok(svg.length < 1_000_000, `${svg.length} characters`);
    assert.ok(svg.includes("@keyframes play{"));
    assert.ok(svg.includes("step-end infinite"));
    assert.strictEqual(/<script|url\(|@import|href="(?!#)/.test(svg), false);
  });
});
