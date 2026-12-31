import { execFileSync } from "node:child_process";

import { assert, describe, it } from "poku";

import { parseCertificateEndMillis } from "./certificateTime.js";

describe("parseCertificateEndMillis()", () => {
  it("reads a date alone as the end of that day in UTC", () => {
    assert.strictEqual(
      parseCertificateEndMillis("2027-12-31"),
      Date.UTC(2028, 0, 1) - 1,
    );
    assert.strictEqual(
      parseCertificateEndMillis("2027-12-31T23:30:00-05:00"),
      Date.UTC(2028, 0, 1, 4, 30),
    );
  });

  it("reads nothing else", () => {
    for (const value of [
      undefined,
      null,
      5,
      [],
      "",
      "2027-02-30",
      "2027-12-31T23:30:00",
      "Jun  1 00:00:00 2028 GMT",
      "271231235959Z",
    ]) {
      assert.strictEqual(parseCertificateEndMillis(value), undefined);
    }
  });

  it("gives the same moment in every time zone", () => {
    const script = `
      import { parseCertificateEndMillis } from "./lib/core/certificateTime.js";
      console.log(["2027-12-31", "2027-12-31T23:30:00", "2028-01-01T00:00:00Z"]
        .map(parseCertificateEndMillis).join());`;
    const [tokyo, newYork] = ["Asia/Tokyo", "America/New_York"].map((TZ) =>
      execFileSync(
        process.execPath,
        ["--input-type=module", "--eval", script],
        { env: { ...process.env, TZ }, encoding: "utf-8" },
      ).trim(),
    );
    assert.strictEqual(tokyo, newYork);
    assert.strictEqual(tokyo, "1830297599999,,1830297600000");
  });
});
