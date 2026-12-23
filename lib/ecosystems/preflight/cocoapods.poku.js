import { createHash } from "node:crypto";

import { assert, describe, it } from "poku";

import "./cocoapods.js";
import { preflight } from "./nativeTestKit.poku.js";

const CORP = "https://registry.corp.invalid/specs.git";
const source = (url) => `source '${url}'\n`;
const TRUNK = "https://cdn.cocoapods.org/";
const LOCK = "PODS:\n  - CdxcanaryKit/Core (1.0.0)\n  - Alamofire (5.0.0)\n";
const shard = createHash("md5").update("CdxcanaryKit").digest("hex");
const repository = {
  ".cocoapods/repos/corp/.git/config": `[core]\n[remote "origin"]\n\turl = ${CORP}\n`,
  [`.cocoapods/repos/corp/Specs/${shard[0]}/${shard[1]}/${shard[2]}/CdxcanaryKit/1.0.0/x`]:
    "",
};
const BOTH = `${source(CORP)}${source(TRUNK)}target 'A' do\n  pod 'CdxcanaryKit'\nend\n`;

const CASES = [
  ["public pods from the trunk", { Podfile: "pod 'Alamofire'\n" }, {}, "safe"],
  [
    "an internal pod with the trunk and no lock file",
    { Podfile: "pod 'CdxcanaryKit'\n" },
    {},
    "unsafe",
  ],
  [
    "trusted sources only",
    { Podfile: `${source(CORP)}pod 'CdxcanaryKit'\n` },
    {},
    "safe",
  ],
  [
    "a private pod in the trusted repository, first",
    { Podfile: BOTH, "Podfile.lock": LOCK },
    repository,
    "safe",
  ],
  [
    "the trunk listed first",
    {
      Podfile: `${source(TRUNK)}${source(CORP)}pod 'CdxcanaryKit'\n`,
      "Podfile.lock": LOCK,
    },
    repository,
    "unsafe",
  ],
  [
    "no local copy of the trusted repository",
    { Podfile: BOTH, "Podfile.lock": LOCK },
    {},
    "unsafe",
  ],
  [
    "a private source without a lock file",
    { Podfile: BOTH },
    repository,
    "unsafe",
  ],
  ["a pod named in code", { Podfile: "name = 'x'\npod name\n" }, {}, "unsafe"],
  ["a plugin", { Podfile: "plugin 'cocoapods-art'\n" }, {}, "unsafe"],
  ["a helper file", { Podfile: "require_relative 'x'\n" }, {}, "unsafe"],
  ["no Podfile", {}, {}, "unsafe"],
];

describe("pod pre-flight", () => {
  for (const [label, project, home, expected] of CASES) {
    it(label, () => {
      assert.strictEqual(
        preflight("pod", ["install"], { project, home }).verdict,
        expected,
      );
    });
  }

  it("allows the commands that read local files", () => {
    for (const args of [
      ["ipc", "podfile-json"],
      ["spec", "which", "x"],
    ]) {
      assert.strictEqual(preflight("pod", args).verdict, "safe");
    }
  });

  it("counts the source a pod names, also on a continued line", () => {
    const podfile = `source "https://registry.corp.invalid/specs"\npod "cdxcanaryKit",\n  :source => "https://github.com/CocoaPods/Specs.git"\n`;
    assert.strictEqual(
      preflight("pod", ["install"], { project: { Podfile: podfile } }).verdict,
      "unsafe",
    );
    assert.strictEqual(
      preflight("pod", ["install"], {
        project: {
          Podfile: `pod "cdxcanaryKit", source: "https://registry.corp.invalid/specs"\n`,
        },
      }).verdict,
      "safe",
    );
  });

  it("reads the Podfile that CocoaPods reads", () => {
    const trusted = `source "https://registry.corp.invalid/specs"\npod "cdxcanaryKit"\n`;
    for (const name of ["CocoaPods.podfile", "CocoaPods.podfile.yaml"]) {
      assert.strictEqual(
        preflight("pod", ["install"], {
          project: { Podfile: trusted, [name]: 'pod "cdxcanaryKit"\n' },
        }).verdict,
        "unsafe",
      );
    }
  });
});
