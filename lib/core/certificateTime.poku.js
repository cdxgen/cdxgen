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
});
