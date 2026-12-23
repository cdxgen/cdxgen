import { assert, describe, it } from "poku";

import { preflight } from "./nativeTestKit.poku.js";
import "./other.js";

const chart = { "chart/Chart.yaml": "name: a\n" };

const CASES = [
  [
    "helm",
    ["template", "cdxgen", "chart", "--namespace", "default", "-f", "v.yaml"],
    {},
    "safe",
  ],
  ["helm", ["template", "x", "chart", "--dependency-update"], {}, "unsafe"],
  ["helm", ["template", "x", "oci://registry.example/c"], {}, "unsafe"],
  [
    "helm",
    ["template", "x", "c", "--repo", "https://charts.example"],
    {},
    "unsafe",
  ],
  ["helm", ["dependency", "build", "chart"], {}, "unsafe"],
  ["terraform", ["validate"], {}, "safe"],
  ["terraform", ["init"], {}, "unsafe"],
  ["tofu", ["init"], {}, "unsafe"],
  ["dart", ["pub", "get", "--offline"], {}, "safe"],
  ["dart", ["pub", "get"], {}, "unsafe"],
  ["flutter", ["pub", "get"], {}, "unsafe"],
  ["dart", ["run", "tool", "--offline"], {}, "unsafe"],
  ["conan", ["install", ".", "--no-remote"], {}, "safe"],
  ["conan", ["install", "."], {}, "unsafe"],
  ["dart", ["run", "tool", "--", "--offline"], {}, "unsafe"],
  ["mix", ["deps.get"], {}, "unsafe"],
  ["mix", ["deps.get"], { HEX_OFFLINE: "1" }, "safe"],
  ["rebar3", ["get-deps"], {}, "unsafe"],
  ["cabal", ["build"], {}, "unsafe"],
  ["stack", ["build"], {}, "unsafe"],
  ["elm", ["make"], {}, "unsafe"],
];

describe("pre-flight of the other tools", () => {
  for (const [command, args, env, expected] of CASES) {
    it(`${command} ${args.join(" ")} is ${expected}`, () => {
      assert.strictEqual(
        preflight(command, args, { project: chart, env }).verdict,
        expected,
      );
    });
  }
});
