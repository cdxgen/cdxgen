import process from "node:process";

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
    const { TZ } = process.env;
    try {
      // Node.js and Bun apply an assignment to TZ at once. Deno may keep the
      // zone it started in, and the expected values hold there too.
      for (const zone of ["Asia/Tokyo", "America/New_York"]) {
        process.env.TZ = zone;
        assert.deepStrictEqual(
          ["2027-12-31", "2027-12-31T23:30:00", "2028-01-01T00:00:00Z"].map(
            (value) => parseCertificateEndMillis(value),
          ),
          [1830297599999, undefined, 1830297600000],
          zone,
        );
      }
    } finally {
      if (TZ === undefined) {
        delete process.env.TZ;
      } else {
        process.env.TZ = TZ;
      }
    }
  });
});
