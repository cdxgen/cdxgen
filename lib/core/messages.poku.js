import { readFileSync } from "node:fs";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import {
  DOC_PATH,
  renderMessagesDoc,
} from "../../contrib/gen-messages-doc.mjs";
import {
  containerImage,
  formatMessage,
  MESSAGE_AREAS,
  MESSAGES,
  messageDocUrl,
} from "./messages.js";

// Codes that have been released. Add new codes at the end and never remove one.
const PUBLISHED_CODES = [
  "CDX1001",
  "CDX1002",
  "CDX1003",
  "CDX1004",
  "CDX1005",
  "CDX1006",
  "CDX1007",
  "CDX1008",
  "CDX1009",
  "CDX1010",
  "CDX1011",
  "CDX1012",
  "CDX1013",
  "CDX1014",
  "CDX1015",
  "CDX1016",
  "CDX1017",
  "CDX1018",
  "CDX1019",
  "CDX1020",
  "CDX1021",
  "CDX1022",
  "CDX1101",
  "CDX1102",
  "CDX1103",
  "CDX1104",
  "CDX1105",
  "CDX1106",
  "CDX1107",
  "CDX1108",
  "CDX1109",
  "CDX1110",
  "CDX1111",
  "CDX1112",
  "CDX1113",
  "CDX1150",
  "CDX1151",
  "CDX1152",
  "CDX1153",
  "CDX1170",
  "CDX1171",
  "CDX1172",
  "CDX1201",
  "CDX1202",
  "CDX1203",
  "CDX1204",
  "CDX1205",
  "CDX1206",
  "CDX1207",
  "CDX1208",
  "CDX1209",
  "CDX1210",
  "CDX1211",
  "CDX1212",
  "CDX1213",
  "CDX1214",
  "CDX1215",
  "CDX1216",
  "CDX1301",
  "CDX1302",
  "CDX1303",
  "CDX1304",
  "CDX1305",
  "CDX1306",
  "CDX1307",
  "CDX1308",
  "CDX1309",
  "CDX1310",
  "CDX1311",
  "CDX1312",
  "CDX1313",
  "CDX1314",
  "CDX1315",
  "CDX1316",
  "CDX1317",
  "CDX1318",
  "CDX1319",
  "CDX1320",
  "CDX1321",
  "CDX1401",
  "CDX1402",
  "CDX1403",
  "CDX1404",
  "CDX1405",
  "CDX1406",
  "CDX1407",
  "CDX1408",
  "CDX1409",
  "CDX1410",
  "CDX1411",
  "CDX1412",
  "CDX1501",
  "CDX1502",
  "CDX1503",
  "CDX1504",
  "CDX1505",
  "CDX1506",
  "CDX1507",
  "CDX1531",
  "CDX1532",
  "CDX1533",
  "CDX1534",
  "CDX1561",
  "CDX1562",
  "CDX1563",
  "CDX1564",
  "CDX1565",
  "CDX1566",
  "CDX1601",
  "CDX1602",
  "CDX1603",
  "CDX1604",
  "CDX1605",
  "CDX1606",
  "CDX1631",
  "CDX1632",
  "CDX1633",
  "CDX1661",
  "CDX1662",
  "CDX1663",
  "CDX1664",
  "CDX1681",
  "CDX1682",
  "CDX1701",
  "CDX1702",
  "CDX1703",
  "CDX1704",
  "CDX1705",
  "CDX1706",
  "CDX1707",
  "CDX1708",
  "CDX1709",
  "CDX1710",
  "CDX1711",
  "CDX1712",
  "CDX1713",
  "CDX1714",
  "CDX1715",
  "CDX1731",
  "CDX1732",
  "CDX1733",
  "CDX1734",
  "CDX1735",
  "CDX1801",
  "CDX1802",
  "CDX1803",
  "CDX1804",
  "CDX1805",
  "CDX1806",
  "CDX1807",
  "CDX1808",
  "CDX1809",
  "CDX1810",
  "CDX1811",
  "CDX1812",
  "CDX1813",
  "CDX1814",
  "CDX1815",
  "CDX1816",
  "CDX1817",
  "CDX1818",
  "CDX1819",
  "CDX1820",
  "CDX1821",
  "CDX1901",
  "CDX1902",
  "CDX1903",
  "CDX1904",
  "CDX1905",
  "CDX1906",
  "CDX1907",
  "CDX1908",
  "CDX1909",
  "CDX1910",
  "CDX1911",
  "CDX1912",
  "CDX1913",
  "CDX1914",
  "CDX1915",
  "CDX1916",
  "CDX1917",
  "CDX1918",
  "CDX1919",
  "CDX1920",
  "CDX1950",
];

const entries = Object.values(MESSAGES);
const placeholders = (entry) =>
  [...`${entry.what} ${entry.action}`.matchAll(/\{([A-Za-z]+)\}/g)].map(
    (match) => match[1],
  );

await describe("message catalogue", async () => {
  await it("keeps every published code and lists every new one", () => {
    assert.deepStrictEqual(
      Object.keys(MESSAGES).sort(),
      [...new Set(PUBLISHED_CODES)].sort(),
    );
    assert.strictEqual(new Set(PUBLISHED_CODES).size, PUBLISHED_CODES.length);
  });

  await it("gives each code a place in the range of its area", () => {
    for (const entry of entries) {
      assert.match(entry.code, /^CDX\d{4}$/);
      const { from, to } = MESSAGE_AREAS[entry.area];
      const number = Number(entry.code.slice(3));
      assert.ok(number >= from && number <= to, entry.code);
      assert.strictEqual(entry.doc, messageDocUrl(entry.code));
    }
  });

  await it("gives each entry a severity, what happened and an action", () => {
    for (const entry of entries) {
      assert.ok(
        ["info", "warning", "error", "security"].includes(entry.severity),
        entry.code,
      );
      for (const sentence of [entry.what, entry.action]) {
        assert.ok(sentence?.trim().length > 10, entry.code);
      }
    }
  });

  await it("types no tool version and no image tag into a text", () => {
    const version =
      /\d+\.\d+(?!x)|:v\d|\b(?:java|jdk|node|python|ruby|dotnet|gradle|maven|go|golang)[ -]?\d|ghcr\.io/i;
    for (const entry of entries) {
      assert.doesNotMatch(`${entry.what} ${entry.action}`, version, entry.code);
    }
  });

  await it("names only container images that the project documents", () => {
    const readme = readFileSync(
      new URL("../../ci/images/README.md", import.meta.url),
      "utf8",
    );
    for (const entry of entries) {
      if (entry.image) {
        assert.ok(readme.includes(`cdxgen-${entry.image}`), entry.code);
      }
    }
  });

  await it("resolves every placeholder that is given a value", () => {
    for (const entry of entries) {
      const values = Object.fromEntries(
        placeholders(entry).map((name) => [name, "value"]),
      );
      const message = formatMessage(entry.code, values);
      assert.deepStrictEqual(message.missing, [], entry.code);
      assert.doesNotMatch(message.text, /\{[A-Za-z]+\}/, entry.code);
    }
  });

  await it("uses a neutral word for a missing value and reports it", () => {
    const message = formatMessage("CDX1001");
    assert.deepStrictEqual(message.missing, ["path"]);
    assert.strictEqual(message.what, "The path given does not exist.");
  });

  await it("fills the image of an entry from this release", () => {
    const message = formatMessage("CDX1203");
    assert.deepStrictEqual(message.missing, []);
    assert.ok(message.action.includes(containerImage("temurin-java21")));
    assert.match(containerImage(), /^ghcr\.io\/cdxgen\/cdxgen:v\d+$/);
  });

  await it("puts the code first and the action on its own line", () => {
    const message = formatMessage("CDX1501", { path: "app" });
    assert.strictEqual(
      message.text,
      `CDX1501 ${message.what}\n        ${message.action}`,
    );
  });

  await it("cleans and bounds the values", () => {
    const message = formatMessage("CDX1001", {
      path: `https://user:hunter2@example.com/\u001B[2J\n${"a".repeat(500)}`,
    });
    assert.ok(!message.what.includes("hunter2"));
    assert.ok(!message.what.includes("\u001B"));
    assert.ok(!message.what.includes("\n"));
    assert.ok(message.what.length < 260);
  });

  await it("rejects an unknown code", () => {
    assert.throws(() => formatMessage("CDX0000"), /Unknown message code/);
    assert.throws(() => formatMessage("toString"), /Unknown message code/);
  });

  await it("records a note of the code's kind", async () => {
    const notes = [];
    const { reportMessage } = await esmock("./messages.js", {
      "./notes.js": { recordNote: (note) => notes.push(note) },
    });
    reportMessage(
      "CDX1501",
      { path: "app" },
      { ecosystem: "golang", subject: "app" },
    );
    assert.strictEqual(notes.length, 1);
    assert.strictEqual(notes[0].kind, "CDX1501");
    assert.strictEqual(notes[0].code, "CDX1501");
    assert.strictEqual(notes[0].severity, "warning");
    assert.strictEqual(notes[0].ecosystem, "golang");
    assert.strictEqual(notes[0].subject, "app");
    assert.strictEqual(
      notes[0].message,
      "go mod graph failed for app, so the dependency tree of the module is incomplete.",
    );
  });

  await it("matches the generated documentation page", () => {
    const page = readFileSync(DOC_PATH, "utf8").replace(/\r\n/g, "\n");
    assert.strictEqual(page, renderMessagesDoc());
    for (const entry of entries) {
      assert.ok(page.includes(`\n## ${entry.code}\n`), entry.code);
    }
  });
});
