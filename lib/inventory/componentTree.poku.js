import { assert, describe, it } from "poku";

import { flattenComponents, walkComponents } from "./componentTree.js";

describe("walkComponents()", () => {
  it("lists a component before what it holds, with its place", () => {
    const components = [
      { name: "a", components: [{ name: "a1", components: [{ name: "a2" }] }] },
      null,
      "text",
      { name: "b", components: { name: "not a list" } },
    ];
    assert.deepStrictEqual(
      walkComponents(components).map(({ component, path }) => [
        component.name,
        path,
      ]),
      [
        ["a", "[0]"],
        ["a1", "[0].components[0]"],
        ["a2", "[0].components[0].components[0]"],
        ["b", "[3]"],
      ],
    );
    assert.deepStrictEqual(flattenComponents(undefined), []);
    assert.deepStrictEqual(flattenComponents({ name: "a" }), []);
  });

  it("walks lists too deep for recursion and too long to spread", () => {
    let deep = { name: "leaf" };
    for (let depth = 0; depth < 20000; depth++) {
      deep = { name: "holder", components: [deep] };
    }
    const wide = Array.from({ length: 200000 }, () => ({ name: "x" }));
    const names = flattenComponents([deep, { name: "wide", components: wide }]);
    assert.strictEqual(names.length, 220002);
  });
});
