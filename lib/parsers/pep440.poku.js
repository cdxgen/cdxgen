import { assert, describe, it } from "poku";

import {
  comparePep440Versions,
  parsePep440Version,
  satisfiesPep440Constraint,
} from "./pep440.js";

const compare = (left, right) =>
  Math.sign(
    comparePep440Versions(parsePep440Version(left), parsePep440Version(right)),
  );

describe("PEP 440 versions", () => {
  it("orders releases the way pip does", () => {
    const ordered = [
      "1.0.dev1",
      "1.0a1.dev1",
      "1.0a1",
      "1.0b2",
      "1.0rc1",
      "1.0",
      "1.0+local.1",
      "1.0.post1",
      "1.1",
      "1.10",
      "1!0.1",
    ];
    for (let index = 1; index < ordered.length; index++) {
      assert.strictEqual(
        compare(ordered[index - 1], ordered[index]),
        -1,
        `${ordered[index - 1]} < ${ordered[index]}`,
      );
    }
    assert.strictEqual(compare("1.0", "1.0.0"), 0);
    assert.strictEqual(parsePep440Version("not a version"), undefined);
  });

  it("tells whether a version satisfies a constraint", () => {
    for (const [version, constraint, expected] of [
      ["2.2.6", ">=1.25,<2.3", true],
      ["2.4.6", ">=1.25,<2.3", false],
      ["1.5", "!=1.5", false],
      ["1.5.2", "==1.5.*", true],
      ["1.5.2", "~=1.5.1", true],
      ["1.6", "~=1.5.1", false],
      ["2.0rc1", "<2.0", false],
      ["2.0.post1", ">2.0", false],
      ["1.9", "^1.2", true],
      ["2.0", "^1.2", false],
      ["0.3", "^0.2", false],
      ["1.2.9", "~1.2", true],
      ["1.3", "~1.2", false],
      ["3.0", "<1 || >=3", true],
      ["2.0", "<1 || >=3", false],
      ["2.0", "*", true],
      ["2.0", "2.0", true],
      ["2.0", "not a constraint", undefined],
      ["not a version", ">=1", undefined],
    ]) {
      assert.strictEqual(
        satisfiesPep440Constraint(version, constraint),
        expected,
        `${version} ${constraint}`,
      );
    }
  });
});
