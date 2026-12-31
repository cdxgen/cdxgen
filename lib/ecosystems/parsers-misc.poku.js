import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path, { join } from "node:path";
import process from "node:process";

import { parse } from "@cdxgen/cdx-purl";
import esmock from "esmock";
import { assert, describe, it } from "poku";

import {
  classifySwiftDependencyScopes,
  collectCargoDepInfoFiles,
  collectSwiftProductionTargets,
  flakeReferencePurl,
  isSwiftTestTarget,
  parseContainerWorkloads,
  parseFlakeReference,
  parseSwiftJsonTreeObject,
  parseXmakeRequiresLock,
  readMesonWraps,
  resetMesonWrapsCache,
} from "./parsers-misc.js";
import {
  parseBitbucketPipelinesFile,
  parseCabalData,
  parseCloudBuildData,
  parseCmakeDotFile,
  parseCmakeLikeFile,
  parseColliderLockData,
  parseComposerJson,
  parseComposerLock,
  parseConanData,
  parseConanLockData,
  parseContainerFile,
  parseContainerSpecData,
  parseCUsageSlice,
  parseFlakeLock,
  parseFlakeNix,
  parseGitHubWorkflowData,
  parseHelmYamlData,
  parseMakeDFile,
  parseMixLockData,
  parseOpenapiSpecData,
  parsePrivadoFile,
  parsePubLockData,
  parsePubYamlData,
  parseSwiftJsonTree,
  parseSwiftResolved,
} from "./utils.js";

it("parse pub lock", async () => {
  assert.deepStrictEqual(await parsePubLockData(null), []);
  const ret_val = await parsePubLockData(
    readFileSync("./test/data/pubspec.lock", { encoding: "utf-8" }),
  );
  const root_list = ret_val.rootList;
  let dep_list = ret_val.pkgList;
  assert.deepStrictEqual(dep_list.length, 28);
  assert.deepStrictEqual(dep_list[0], {
    name: "async",
    version: "2.11.0",
    _integrity:
      "sha256-947bfcf187f74dbc5e146c9eb9c0f10c9f8b30743e341481c1e2ed3ecc18c20c",
    "bom-ref": "pkg:pub/async@2.11.0",
    scope: "required",
    properties: [],
  });
  assert.deepStrictEqual(root_list.length, 3);
  assert.deepStrictEqual(root_list[0], {
    name: "flare_flutter",
    version: "3.0.2",
    _integrity:
      "sha256-99d63c60f00fac81249ce6410ee015d7b125c63d8278a30da81edf3317a1f6a0",
    "bom-ref": "pkg:pub/flare_flutter@3.0.2",
    scope: "required",
    properties: [],
  });
  dep_list = parsePubYamlData(
    readFileSync("./test/data/pubspec.yaml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 1);
  assert.deepStrictEqual(dep_list[0], {
    name: "awesome_dialog",
    version: "2.2.1",
    description:
      "Flutter package to show beautiful dialogs(INFO,QUESTION,WARNING,SUCCESS,ERROR) with animations as simply as possible.",
    homepage: {
      url: "https://github.com/marcos930807/awesomeDialogs",
    },
    "bom-ref": "pkg:pub/awesome_dialog@2.2.1",
    purl: "pkg:pub/awesome_dialog@2.2.1",
  });
});

it("parse cabal freeze", () => {
  assert.deepStrictEqual(parseCabalData(null), []);
  let dep_list = parseCabalData(
    readFileSync("./test/data/cabal.project.freeze", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 24);
  // Continuation lines are indented, so every entry must have lost its
  // "any." qualifier, not only the first one.
  for (const dep of dep_list) {
    assert.ok(!dep.name.startsWith("any."), `${dep.name} keeps any. prefix`);
    assert.ok(!dep.name.includes("."), `${dep.name} keeps a qualifier dot`);
  }
  assert.deepStrictEqual(dep_list[0], {
    name: "ansi-terminal",
    version: "0.11.3",
  });
  assert.deepStrictEqual(
    dep_list.find((d) => d.name === "transformers-compat"),
    {
      name: "transformers-compat",
      version: "0.7.1",
    },
  );
  assert.deepStrictEqual(
    dep_list.find((d) => d.name === "unix"),
    {
      name: "unix",
      version: "2.7.2.2",
    },
  );
  dep_list = parseCabalData(
    readFileSync("./test/data/cabal-2.project.freeze", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 366);
  assert.deepStrictEqual(dep_list[0], {
    name: "Cabal",
    version: "3.2.1.0",
  });
  for (const dep of dep_list) {
    assert.ok(!dep.name.startsWith("any."), `${dep.name} keeps any. prefix`);
  }
});

it("parse cabal freeze continuation lines from issue 4897", () => {
  const freezeData = [
    "active-repositories: hackage.haskell.org:merge",
    "constraints: any.array ==0.5.8.0,",
    "             any.base ==4.20.2.0,",
    "             any.bytestring ==0.12.2.0,",
    "             any.text ==2.1.3",
    "",
  ].join("\n");
  const dep_list = parseCabalData(freezeData);
  assert.deepStrictEqual(dep_list, [
    { name: "array", version: "0.5.8.0" },
    { name: "base", version: "4.20.2.0" },
    { name: "bytestring", version: "0.12.2.0" },
    { name: "text", version: "2.1.3" },
  ]);
});

it("parse cabal freeze unqualified and qualifier forms", () => {
  // Unqualified entries and CRLF line endings still parse.
  const dep_list = parseCabalData(
    ["constraints: base ==4.20.2.0,", "any.text ==2.1.3\r", ""].join("\r\n"),
  );
  assert.deepStrictEqual(dep_list, [
    { name: "base", version: "4.20.2.0" },
    { name: "text", version: "2.1.3" },
  ]);
  // Other qualifier forms (setup., version-qualified pkg:) are not written by
  // cabal freeze and must not produce garbage names. Flag-only constraints
  // carry no "==" and stay ignored.
  const skipped = parseCabalData(
    [
      "constraints: setup.bytestring ==0.11.3.0,",
      "             foo-1.2:bar ==1.0,",
      "             any.foo +myflag,",
      "             any.array ==0.5.8.0,",
      "",
    ].join("\n"),
  );
  assert.deepStrictEqual(skipped, [{ name: "array", version: "0.5.8.0" }]);
});

it("parse conan data", () => {
  let conanLockData = parseConanLockData(null);
  assert.deepStrictEqual(conanLockData.pkgList.length, 0);
  assert.deepStrictEqual(Object.keys(conanLockData.dependencies).length, 0);
  assert.deepStrictEqual(conanLockData.parentComponentDependencies.length, 0);
  conanLockData = parseConanLockData(
    readFileSync("./test/data/conan-v1.lock", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(conanLockData.pkgList.length, 3);
  assert.deepStrictEqual(conanLockData.pkgList[0], {
    name: "zstd",
    version: "1.4.4",
    "bom-ref": "pkg:conan/zstd@1.4.4",
    purl: "pkg:conan/zstd@1.4.4",
  });
  assert.deepStrictEqual(Object.keys(conanLockData.dependencies).length, 0);
  assert.deepStrictEqual(conanLockData.parentComponentDependencies, [
    "pkg:conan/zstd@1.4.4",
    "pkg:conan/jerryscript@2.2.0",
    "pkg:conan/wolfssl@4.4.0",
  ]);

  conanLockData = parseConanLockData(
    readFileSync("./test/data/conan-v1-for-reference.lock", {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(Object.keys(conanLockData.pkgList).length, 7);
  assert.deepStrictEqual(conanLockData.pkgList[0], {
    name: "grpc",
    version: "1.50.1",
    "bom-ref": "pkg:conan/grpc@1.50.1",
    purl: "pkg:conan/grpc@1.50.1",
  });
  assert.deepStrictEqual(Object.keys(conanLockData.dependencies).length, 3);
  assert.deepStrictEqual(conanLockData.dependencies["pkg:conan/grpc@1.50.1"], [
    "pkg:conan/abseil@20230802.1",
    "pkg:conan/protobuf@3.21.12",
    "pkg:conan/c-ares@1.34.1",
    "pkg:conan/openssl@3.3.2",
    "pkg:conan/re2@20230301",
    "pkg:conan/zlib@1.3.1",
  ]);
  assert.deepStrictEqual(
    conanLockData.dependencies["pkg:conan/protobuf@3.21.12"],
    ["pkg:conan/zlib@1.3.1"],
  );
  assert.deepStrictEqual(
    conanLockData.dependencies["pkg:conan/openssl@3.3.2"],
    ["pkg:conan/zlib@1.3.1"],
  );
  assert.deepStrictEqual(conanLockData.parentComponentDependencies.length, 0);

  conanLockData = parseConanLockData(
    readFileSync("./test/data/conan-v1-with-nested-deps.lock", {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(conanLockData.pkgList.length, 9);
  assert.deepStrictEqual(conanLockData.pkgList[0], {
    name: "grpc",
    version: "1.50.1",
    "bom-ref": "pkg:conan/grpc@1.50.1",
    purl: "pkg:conan/grpc@1.50.1",
  });
  assert.deepStrictEqual(conanLockData.pkgList[1], {
    name: "abseil",
    version: "20230802.1",
    "bom-ref": "pkg:conan/abseil@20230802.1",
    purl: "pkg:conan/abseil@20230802.1",
  });
  assert.deepStrictEqual(conanLockData.pkgList[2], {
    name: "protobuf",
    version: "3.21.12",
    "bom-ref": "pkg:conan/protobuf@3.21.12",
    purl: "pkg:conan/protobuf@3.21.12",
  });
  assert.deepStrictEqual(conanLockData.pkgList[3], {
    name: "zlib",
    version: "1.3.1",
    "bom-ref": "pkg:conan/zlib@1.3.1",
    purl: "pkg:conan/zlib@1.3.1",
  });
  assert.deepStrictEqual(conanLockData.pkgList[5], {
    name: "openssl",
    version: "3.3.2",
    "bom-ref": "pkg:conan/openssl@3.3.2",
    purl: "pkg:conan/openssl@3.3.2",
  });
  assert.deepStrictEqual(conanLockData.pkgList[8], {
    name: "gtest",
    version: "1.13.0",
    "bom-ref": "pkg:conan/gtest@1.13.0",
    purl: "pkg:conan/gtest@1.13.0",
    // The root reaches gtest through its build_requires alone
    scope: "optional",
  });
  assert.deepStrictEqual(Object.keys(conanLockData.dependencies).length, 3);
  assert.deepStrictEqual(conanLockData.dependencies["pkg:conan/grpc@1.50.1"], [
    "pkg:conan/abseil@20230802.1",
    "pkg:conan/protobuf@3.21.12",
    "pkg:conan/c-ares@1.34.1",
    "pkg:conan/openssl@3.3.2",
    "pkg:conan/re2@20230301",
    "pkg:conan/zlib@1.3.1",
  ]);
  assert.deepStrictEqual(
    conanLockData.dependencies["pkg:conan/protobuf@3.21.12"],
    ["pkg:conan/zlib@1.3.1"],
  );
  assert.deepStrictEqual(
    conanLockData.dependencies["pkg:conan/openssl@3.3.2"],
    ["pkg:conan/zlib@1.3.1"],
  );
  assert.deepStrictEqual(conanLockData.parentComponentDependencies.length, 3);
  assert.deepStrictEqual(
    conanLockData.parentComponentDependencies[0],
    "pkg:conan/grpc@1.50.1",
  );
  assert.deepStrictEqual(
    conanLockData.parentComponentDependencies[1],
    "pkg:conan/rapidjson@1.1.0",
  );
  assert.deepStrictEqual(
    conanLockData.parentComponentDependencies[2],
    "pkg:conan/gtest@1.13.0",
  );

  conanLockData = parseConanLockData(
    readFileSync("./test/data/conan-v2.lock", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(conanLockData.pkgList.length, 5);
  assert.deepStrictEqual(conanLockData.pkgList[0], {
    name: "opensta",
    version: "4.0.0",
    "bom-ref": "pkg:conan/opensta@4.0.0?rrev=765a7eed989e624c762a73291d712b14",
    purl: "pkg:conan/opensta@4.0.0?rrev=765a7eed989e624c762a73291d712b14",
    scope: "required",
  });
  // The build, Python and configuration requirements of a Conan 2 lock are
  // optional, since only the host requirements ship.
  assert.deepStrictEqual(
    conanLockData.pkgList
      .filter((pkg) => pkg.scope === "optional")
      .map((pkg) => pkg.name),
    ["cmake", "conan-tools", "config-helper"],
  );
  assert.deepStrictEqual(Object.keys(conanLockData.dependencies).length, 0);
  assert.deepStrictEqual(conanLockData.parentComponentDependencies.length, 0);
  let dep_list = parseConanData(
    readFileSync("./test/data/conanfile.txt", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 3);
  assert.deepStrictEqual(dep_list[0], {
    name: "zstd",
    version: "1.4.4",
    "bom-ref": "pkg:conan/zstd@1.4.4",
    purl: "pkg:conan/zstd@1.4.4",
    scope: "required",
  });
  dep_list = parseConanData(
    readFileSync("./test/data/cmakes/conanfile.txt", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 1);
  assert.deepStrictEqual(dep_list[0], {
    name: "qr-code-generator",
    version: "1.8.0",
    "bom-ref": "pkg:conan/qr-code-generator@1.8.0",
    purl: "pkg:conan/qr-code-generator@1.8.0",
    scope: "required",
  });
  dep_list = parseConanData(
    readFileSync("./test/data/cmakes/conanfile1.txt", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 43);
  assert.deepStrictEqual(dep_list[0], {
    "bom-ref":
      "pkg:conan/7-Zip@19.00?channel=stable&rrev=bb67aa9bc0da3feddc68ca9f334f4c8b&user=iw",
    name: "7-Zip",
    purl: "pkg:conan/7-Zip@19.00?channel=stable&rrev=bb67aa9bc0da3feddc68ca9f334f4c8b&user=iw",
    scope: "required",
    version: "19.00",
  });
});

it("parse conan data of the manifest the reporter filed", () => {
  const conanData = [
    "[requires]",
    "zlib/1.3.1",
    "",
    "[tool_requires]",
    "cmake/3.28.1",
    "",
    "[test_requires]",
    "gtest/1.14.0",
    "",
    "[generators]",
    "CMakeDeps",
    "CMakeToolchain",
    "",
    "[options]",
    "zlib/*:shared=True",
    "",
    "[conf]",
    "tools.cmake.cmaketoolchain:generator=Ninja",
    "",
    "[layout]",
    "cmake_layout",
    "",
  ].join("\n");
  const dep_list = parseConanData(conanData);
  assert.deepStrictEqual(
    dep_list.map((pkg) => [pkg.name, pkg.version, pkg.scope]),
    [
      ["zlib", "1.3.1", "required"],
      ["cmake", "3.28.1", "optional"],
      ["gtest", "1.14.0", "optional"],
    ],
  );
});

it("parse conan data strips a comment and keeps a range out of the version", () => {
  const dep_list = parseConanData(
    [
      "[requires]",
      "boost/1.83.0@user/stable # pinned for the reporting tests",
      "fmt/[>=10 <11]",
      "",
      "[generators]",
      "cmake",
    ].join("\n"),
  );
  assert.deepStrictEqual(dep_list.length, 2);
  assert.deepStrictEqual(dep_list[0], {
    name: "boost",
    version: "1.83.0",
    "bom-ref": "pkg:conan/boost@1.83.0?channel=stable&user=user",
    purl: "pkg:conan/boost@1.83.0?channel=stable&user=user",
    scope: "required",
  });
  // The range constrains the install, it is not a version
  assert.deepStrictEqual(dep_list[1], {
    name: "fmt",
    "bom-ref": "pkg:conan/fmt",
    purl: "pkg:conan/fmt",
    scope: "required",
    properties: [
      { name: "cdx:conan:declaredVersionRange", value: "[>=10 <11]" },
    ],
  });
});

it("parse collider lock data", () => {
  let colliderLockData = parseColliderLockData(null);
  assert.deepStrictEqual(colliderLockData.pkgList.length, 0);
  assert.deepStrictEqual(Object.keys(colliderLockData.dependencies).length, 0);
  assert.deepStrictEqual(
    colliderLockData.parentComponentDependencies.length,
    0,
  );

  colliderLockData = parseColliderLockData(
    readFileSync("./test/data/collider.lock", { encoding: "utf-8" }),
    "./test/data/collider.lock",
  );
  assert.deepStrictEqual(colliderLockData.pkgList.length, 3);
  assert.deepStrictEqual(colliderLockData.pkgList[0], {
    name: "fmt",
    version: "11.0.2",
    "bom-ref": "pkg:generic/fmt@11.0.2",
    externalReferences: [
      {
        type: "distribution",
        url: "https://packages.example.com/collider/v2/",
      },
    ],
    hashes: [
      {
        alg: "SHA-256",
        content:
          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      },
    ],
    properties: [
      { name: "internal:SrcFile", value: "./test/data/collider.lock" },
      { name: "cdx:collider:dependencyKind", value: "direct" },
      {
        name: "cdx:collider:wrapHash",
        value:
          "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      },
      { name: "cdx:collider:hasWrapHash", value: "true" },
      {
        name: "cdx:collider:origin",
        value: "https://packages.example.com/collider/v2/",
      },
      { name: "cdx:collider:originScheme", value: "https" },
      { name: "cdx:collider:originHost", value: "packages.example.com" },
    ],
    purl: "pkg:generic/fmt@11.0.2",
    scope: "required",
  });
  assert.deepStrictEqual(colliderLockData.pkgList[1], {
    name: "spdlog",
    version: "1.15.0",
    "bom-ref": "pkg:generic/spdlog@1.15.0",
    externalReferences: [
      {
        type: "distribution",
        url: "https://packages.example.com/collider/v2/",
      },
    ],
    hashes: [
      {
        alg: "SHA-256",
        content:
          "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      },
    ],
    properties: [
      { name: "internal:SrcFile", value: "./test/data/collider.lock" },
      { name: "cdx:collider:dependencyKind", value: "direct" },
      {
        name: "cdx:collider:wrapHash",
        value:
          "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      },
      { name: "cdx:collider:hasWrapHash", value: "true" },
      {
        name: "cdx:collider:origin",
        value: "https://packages.example.com/collider/v2/",
      },
      { name: "cdx:collider:originScheme", value: "https" },
      { name: "cdx:collider:originHost", value: "packages.example.com" },
    ],
    purl: "pkg:generic/spdlog@1.15.0",
    scope: "required",
  });
  assert.deepStrictEqual(colliderLockData.pkgList[2], {
    name: "fast_float",
    version: "8.0.2",
    "bom-ref": "pkg:generic/fast_float@8.0.2",
    externalReferences: [
      {
        type: "distribution",
        url: "https://wrapdb.mesonbuild.com/v2/",
      },
    ],
    hashes: [
      {
        alg: "SHA-256",
        content:
          "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      },
    ],
    properties: [
      { name: "internal:SrcFile", value: "./test/data/collider.lock" },
      { name: "cdx:collider:dependencyKind", value: "transitive" },
      {
        name: "cdx:collider:wrapHash",
        value:
          "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      },
      { name: "cdx:collider:hasWrapHash", value: "true" },
      {
        name: "cdx:collider:origin",
        value: "https://wrapdb.mesonbuild.com/v2/",
      },
      { name: "cdx:collider:originScheme", value: "https" },
      { name: "cdx:collider:originHost", value: "wrapdb.mesonbuild.com" },
    ],
    purl: "pkg:generic/fast_float@8.0.2",
  });
  assert.deepStrictEqual(colliderLockData.dependencies, {
    "pkg:generic/fmt@11.0.2": [],
    "pkg:generic/spdlog@1.15.0": [],
    "pkg:generic/fast_float@8.0.2": [],
  });
  assert.deepStrictEqual(colliderLockData.parentComponentDependencies, [
    "pkg:generic/fmt@11.0.2",
    "pkg:generic/spdlog@1.15.0",
  ]);
});

it("parse collider lock data sanitizes origin metadata and tracks invalid wrap hashes", () => {
  const colliderLockData = parseColliderLockData(
    JSON.stringify({
      version: 1,
      dependencies: {
        "unsafe-origin": {
          version: "1.0.0",
          wrap_hash:
            "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
          origin: "https://user:pass@example.com/private/v2/?token=secret#frag",
        },
      },
      packages: {
        malformed: {
          version: "2.0.0",
          wrap_hash: "not-a-sha256",
          origin: "http://mirror.example.com/collider/v2/?sig=123",
        },
        "bad-origin": {
          version: "3.0.0",
          wrap_hash:
            "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
          origin: "://not a url",
        },
      },
    }),
    "/repo/collider.lock",
  );
  assert.strictEqual(colliderLockData.pkgList.length, 3);
  const unsafeOrigin = colliderLockData.pkgList.find(
    (pkg) => pkg.name === "unsafe-origin",
  );
  const malformed = colliderLockData.pkgList.find(
    (pkg) => pkg.name === "malformed",
  );
  const badOrigin = colliderLockData.pkgList.find(
    (pkg) => pkg.name === "bad-origin",
  );
  assert.deepStrictEqual(
    unsafeOrigin.properties.find(
      (property) => property.name === "cdx:collider:origin",
    )?.value,
    "https://example.com/private/v2/",
  );
  assert.deepStrictEqual(
    unsafeOrigin.properties.find(
      (property) => property.name === "cdx:collider:originSanitized",
    )?.value,
    "true",
  );
  assert.deepStrictEqual(unsafeOrigin.externalReferences, [
    {
      type: "distribution",
      url: "https://example.com/private/v2/",
    },
  ]);
  assert.deepStrictEqual(
    malformed.properties.find(
      (property) => property.name === "cdx:collider:hasWrapHash",
    )?.value,
    "false",
  );
  assert.deepStrictEqual(
    malformed.properties.find(
      (property) => property.name === "cdx:collider:wrapHashInvalid",
    )?.value,
    "true",
  );
  assert.deepStrictEqual(
    malformed.properties.find(
      (property) => property.name === "cdx:collider:origin",
    )?.value,
    "http://mirror.example.com/collider/v2/",
  );
  assert.ok(!malformed.hashes);
  assert.ok(
    !badOrigin.properties.some(
      (property) => property.name === "cdx:collider:origin",
    ),
  );
  assert.ok(!badOrigin.externalReferences);
});

it("parse conan data where packages use custom user/channel", () => {
  const conanLockData = parseConanLockData(
    readFileSync("./test/data/conan.with_custom_pkg_user_channel.lock", {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(conanLockData.pkgList.length, 4);
  assert.deepStrictEqual(conanLockData.pkgList[0], {
    name: "libcurl",
    version: "8.1.2",
    "bom-ref":
      "pkg:conan/libcurl@8.1.2?channel=stable&rrev=25215c550633ef0224152bc2c0556698&user=internal",
    purl: "pkg:conan/libcurl@8.1.2?channel=stable&rrev=25215c550633ef0224152bc2c0556698&user=internal",
  });
  assert.deepStrictEqual(conanLockData.pkgList[1], {
    name: "openssl",
    version: "3.1.0",
    "bom-ref":
      "pkg:conan/openssl@3.1.0?channel=stable&rrev=c9c6ab43aa40bafacf8b37c5948cdb1f&user=internal",
    purl: "pkg:conan/openssl@3.1.0?channel=stable&rrev=c9c6ab43aa40bafacf8b37c5948cdb1f&user=internal",
  });
  assert.deepStrictEqual(conanLockData.pkgList[2], {
    name: "zlib",
    version: "1.2.13",
    "bom-ref":
      "pkg:conan/zlib@1.2.13?channel=stable&rrev=aee6a56ff7927dc7261c55eb2db4fc5b&user=internal",
    purl: "pkg:conan/zlib@1.2.13?channel=stable&rrev=aee6a56ff7927dc7261c55eb2db4fc5b&user=internal",
  });
  assert.deepStrictEqual(conanLockData.pkgList[3], {
    name: "fmt",
    version: "10.0.0",
    purl: "pkg:conan/fmt@10.0.0?channel=stable&rrev=79e7cc169695bc058fb606f20df6bb10&user=internal",
    "bom-ref":
      "pkg:conan/fmt@10.0.0?channel=stable&rrev=79e7cc169695bc058fb606f20df6bb10&user=internal",
    // The root reaches fmt through its build_requires alone
    scope: "optional",
  });

  const dep_list = parseConanData(
    readFileSync("./test/data/conanfile.with_custom_pkg_user_channel.txt", {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(dep_list.length, 2);
  assert.deepStrictEqual(dep_list[0], {
    name: "libcurl",
    version: "8.1.2",
    "bom-ref": "pkg:conan/libcurl@8.1.2?channel=stable&user=internal",
    purl: "pkg:conan/libcurl@8.1.2?channel=stable&user=internal",
    scope: "required",
  });
  assert.deepStrictEqual(dep_list[1], {
    name: "fmt",
    version: "10.0.0",
    purl: "pkg:conan/fmt@10.0.0?channel=stable&user=internal",
    "bom-ref": "pkg:conan/fmt@10.0.0?channel=stable&user=internal",
    scope: "optional",
  });
});

it("parse mix lock data", () => {
  assert.deepStrictEqual(parseMixLockData(null), []);
  let dep_list = parseMixLockData(
    readFileSync("./test/data/mix.lock", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 16);
  assert.deepStrictEqual(dep_list[0], {
    name: "absinthe",
    version: "1.7.0",
    _integrity:
      "sha256-566a5b5519afc9b29c4d367f0c6768162de3ec03e9bf9916f9dc2bcbe7c09643",
  });
  dep_list = parseMixLockData(
    readFileSync("./test/data/mix.lock.1", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 23);
  assert.deepStrictEqual(dep_list[0], {
    name: "bunt",
    version: "0.2.0",
    _integrity:
      "sha256-7af5c7e09fe1d40f76c8e4f9dd2be7cebd83909f31fee7cd0e9eadc567da8353",
  });
});

// biome-ignore-start lint/suspicious/noTemplateCurlyInString: fp
it("parse github actions workflow data", () => {
  assert.deepStrictEqual(parseGitHubWorkflowData(null), []);
  let dep_list = parseGitHubWorkflowData("./.github/workflows/nodejs.yml");
  assert.ok(dep_list.length);
  const firstAction = dep_list[0];
  assert.deepStrictEqual(firstAction["bom-ref"], firstAction.purl);
  assert.deepStrictEqual(firstAction.type, "application");
  assert.deepStrictEqual(firstAction.group, "actions");
  assert.deepStrictEqual(firstAction.name, "checkout");
  assert.ok(firstAction.version);
  assert.ok(firstAction.purl);
  assert.deepStrictEqual(firstAction.scope, "required");
  assert.deepStrictEqual(firstAction.evidence?.identity?.[0]?.field, "purl");
  assert.deepStrictEqual(
    firstAction.evidence?.identity?.[0]?.methods?.[0]?.value,
    "./.github/workflows/nodejs.yml",
  );
  const firstActionProps = Object.fromEntries(
    firstAction.properties.map((prop) => [prop.name, prop.value]),
  );
  assert.deepStrictEqual(
    firstActionProps["internal:SrcFile"],
    "./.github/workflows/nodejs.yml",
  );
  assert.deepStrictEqual(
    firstActionProps["cdx:github:workflow:name"],
    "Node CI",
  );
  assert.deepStrictEqual(
    firstActionProps["cdx:github:workflow:file"],
    "./.github/workflows/nodejs.yml",
  );
  assert.deepStrictEqual(
    firstActionProps["cdx:github:job:name"],
    "read-node-versions",
  );
  assert.deepStrictEqual(
    firstActionProps["cdx:github:job:runner"],
    "ubuntu-latest",
  );
  assert.deepStrictEqual(
    firstActionProps["cdx:github:action:versionPinningType"],
    "sha",
  );
  assert.deepStrictEqual(
    firstActionProps["cdx:github:action:isShaPinned"],
    "true",
  );
  assert.deepStrictEqual(firstActionProps["cdx:actions:isOfficial"], "true");
  assert.deepStrictEqual(firstActionProps["cdx:actions:isVerified"], "false");
  assert.deepStrictEqual(
    firstActionProps["cdx:github:checkout:persistCredentials"],
    "false",
  );
  assert.deepStrictEqual(
    firstActionProps["cdx:github:workflow:triggers"],
    "pull_request,merge_group,push,workflow_dispatch",
  );
  assert.deepStrictEqual(
    firstActionProps["cdx:github:workflow:hasPullRequestTrigger"],
    "true",
  );
  assert.deepStrictEqual(
    firstActionProps["cdx:github:workflow:hasWorkflowDispatchTrigger"],
    "true",
  );
  dep_list = parseGitHubWorkflowData("./test/data/github-actions-tj.yaml");
  assert.deepStrictEqual(dep_list.length, 4);
  dep_list = parseGitHubWorkflowData("./.github/workflows/repotests.yml");
  assert.ok(dep_list.length > 0);
  assert.ok(
    dep_list.every((component) =>
      component.properties?.some(
        (property) =>
          property.name === "cdx:github:workflow:file" &&
          property.value === "./.github/workflows/repotests.yml",
      ),
    ),
  );
  assert.ok(
    dep_list.some((component) =>
      component.properties?.some(
        (property) =>
          property.name === "cdx:github:checkout:repository" &&
          property.value === "AppThreat/vulnerability-db",
      ),
    ),
  );
});

// biome-ignore-end lint/suspicious/noTemplateCurlyInString: fp

it("parse github actions workflow data preserves cargo run steps for audit correlation", () => {
  const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-gha-utils-"));
  const workflowFile = path.join(tmpDir, "cargo.yml");
  writeFileSync(
    workflowFile,
    [
      "name: Cargo CI",
      "on: push",
      "jobs:",
      "  build:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: dtolnay/rust-toolchain@stable",
      "      - run: cargo build --workspace && cargo test --workspace",
    ].join("\n"),
  );
  try {
    const depList = parseGitHubWorkflowData(workflowFile);
    assert.ok(
      depList.some((component) =>
        component.properties?.some(
          (property) =>
            property.name === "cdx:github:step:usesCargo" &&
            property.value === "true",
        ),
      ),
    );
  } finally {
    rmSync(tmpDir, { force: true, recursive: true });
  }
});

it("parseGitHubWorkflowData skips a workflow it cannot analyse", () => {
  const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-gha-bad-"));
  const workflowFile = join(tmpDir, "bad.yml");
  writeFileSync(
    workflowFile,
    [
      "on: push",
      "jobs:",
      "  a:",
      "    runs-on: &r",
      "      labels: *r",
      "    steps:",
      "      - uses: actions/checkout@v4",
    ].join("\n"),
  );
  const originalWarn = console.warn;
  const warnings = [];
  console.warn = (...args) => warnings.push(args.join(" "));
  try {
    // The YAML wrapper refuses the self-referencing alias when it loads the
    // file, so the workflow is skipped and recorded as a parse failure.
    assert.deepStrictEqual(parseGitHubWorkflowData(workflowFile), []);
  } finally {
    console.warn = originalWarn;
    rmSync(tmpDir, { force: true, recursive: true });
  }
});

it("parseComposerLock keeps only valid author emails", () => {
  const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-composer-authors-"));
  try {
    const lockFile = join(tmpDir, "composer.lock");
    writeFileSync(
      lockFile,
      JSON.stringify({
        packages: [
          {
            name: "acme/demo",
            version: "1.0.0",
            authors: [
              { name: "Alice", email: "alice@example.com" },
              { name: "Bob", email: "bob at example dot com" },
              { email: "nobody@" },
              { homepage: "https://example.com" },
              { name: "Carol", email: " carol@例え.テスト " },
            ],
          },
        ],
        "packages-dev": [],
      }),
    );
    const retMap = parseComposerLock(lockFile);
    // organizationalContact.email is an idn-email: an invalid address is
    // dropped, and an author left with nothing is dropped too.
    assert.deepStrictEqual(retMap.pkgList[0].authors, [
      { name: "Alice", email: "alice@example.com" },
      { name: "Bob" },
      { name: "Carol", email: "carol@例え.テスト" },
    ]);
  } finally {
    rmSync(tmpDir, { force: true, recursive: true });
  }
});

it("parseComposerLock reads a license array as a choice between listed ids", () => {
  const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-composer-licenses-"));
  try {
    const lockFile = join(tmpDir, "composer.lock");
    writeFileSync(
      lockFile,
      JSON.stringify({
        packages: [
          {
            name: "acme/dual",
            version: "1.0.0",
            license: ["LGPL-2.1-only", "GPL-3.0-or-later"],
          },
          { name: "acme/single", version: "1.0.0", license: ["MIT"] },
          {
            name: "acme/mixed",
            version: "1.0.0",
            license: ["MIT", "proprietary"],
          },
        ],
        "packages-dev": [],
      }),
    );
    const licenses = parseComposerLock(lockFile).pkgList.map((p) => p.license);
    assert.deepStrictEqual(licenses, [
      "LGPL-2.1-only OR GPL-3.0-or-later",
      ["MIT"],
      ["MIT", "proprietary"],
    ]);
  } finally {
    rmSync(tmpDir, { force: true, recursive: true });
  }
});

it("parseComposerLock inserts the version into dist.url literally and once", () => {
  const tmpDir = mkdtempSync(path.join(tmpdir(), "cdxgen-composer-dist-"));
  try {
    const lockFile = join(tmpDir, "composer.lock");
    const url = "https://dist.example.com/%prettyVersion%/%version%.zip";
    writeFileSync(
      lockFile,
      JSON.stringify({
        packages: [
          { name: "acme/plain", version: "1.2.3", dist: { url } },
          // `$'` in a replacement string stands for the text after the match
          { name: "acme/dollar", version: "1.0$'$&$`", dist: { url } },
          { name: "acme/long", version: "1".repeat(257), dist: { url } },
          {
            name: "acme/longurl",
            version: "1.2.3",
            dist: { url: `${url}#${"x".repeat(4096)}` },
          },
          { name: "acme/nourl", version: "1.2.3", dist: { url: 42 } },
        ],
        "packages-dev": [],
      }),
    );
    const urls = parseComposerLock(lockFile).pkgList.map(
      (p) => p.distribution?.url,
    );
    assert.deepStrictEqual(urls, [
      "https://dist.example.com/1.2.3/1.2.3.zip",
      "https://dist.example.com/1.0$'$&$`/1.0$'$&$`.zip",
      url,
      `${url}#${"x".repeat(4096)}`,
      undefined,
    ]);
  } finally {
    rmSync(tmpDir, { force: true, recursive: true });
  }
});

it("parseComposerLock", () => {
  let retMap = parseComposerLock("./test/data/composer.lock");
  assert.deepStrictEqual(retMap.pkgList.length, 1);
  assert.deepStrictEqual(retMap.dependenciesList.length, 1);
  assert.deepStrictEqual(retMap.pkgList[0], {
    group: "quickbooks",
    name: "v3-php-sdk",
    scope: "required",
    tags: ["api", "http", "quickbooks", "rest", "smallbusiness"],
    version: "v4.0.6.1",
    authors: [
      {
        email: "Hao_Lu@intuit.com",
        name: "hlu2",
      },
    ],
    distribution: {
      url: "https://api.github.com/repos/intuit/QuickBooks-V3-PHP-SDK/zipball/fe42e409bcdc431614f1cfc80cfc4191b926f3ed",
    },
    purl: "pkg:composer/quickbooks/v3-php-sdk@v4.0.6.1",
    "bom-ref": "pkg:composer/quickbooks/v3-php-sdk@v4.0.6.1",
    repository: {
      type: "git",
      url: "https://github.com/intuit/QuickBooks-V3-PHP-SDK.git",
      reference: "fe42e409bcdc431614f1cfc80cfc4191b926f3ed",
    },
    license: ["Apache-2.0"],
    description: "The Official PHP SDK for QuickBooks Online Accounting API",
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/composer.lock",
      },
      {
        name: "internal:Namespaces",
        value: "QuickBooksOnline\\API\\",
      },
      { name: "cdx:composer:require:php", value: ">=5.6.0" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/composer.lock",
          },
        ],
      },
    },
  });

  retMap = parseComposerLock("./test/data/composer-2.lock");
  assert.deepStrictEqual(retMap.pkgList.length, 73);
  assert.deepStrictEqual(retMap.dependenciesList.length, 73);
  assert.deepStrictEqual(retMap.pkgList[0], {
    group: "amphp",
    name: "amp",
    scope: "required",
    version: "v2.4.4",
    purl: "pkg:composer/amphp/amp@v2.4.4",
    "bom-ref": "pkg:composer/amphp/amp@v2.4.4",
    authors: [
      {
        email: "rdlowrey@php.net",
        name: "Daniel Lowrey",
      },
      {
        email: "aaron@trowski.com",
        name: "Aaron Piotrowski",
      },
      {
        email: "bobwei9@hotmail.com",
        name: "Bob Weinand",
      },
      {
        email: "me@kelunik.com",
        name: "Niklas Keller",
      },
    ],
    repository: {
      type: "git",
      url: "https://github.com/amphp/amp.git",
      reference: "1e58d53e4af390efc7813e36cd215bd82cba4b06",
    },
    distribution: {
      url: "https://api.github.com/repos/amphp/amp/zipball/1e58d53e4af390efc7813e36cd215bd82cba4b06",
    },
    license: ["MIT"],
    description: "A non-blocking concurrency framework for PHP applications.",
    tags: [
      "async",
      "asynchronous",
      "awaitable",
      "concurrency",
      "event",
      "event-loop",
      "future",
      "non-blocking",
      "promise",
    ],
    properties: [
      {
        name: "internal:SrcFile",
        value: "./test/data/composer-2.lock",
      },
      {
        name: "internal:Namespaces",
        value: "Amp\\",
      },
      { name: "cdx:composer:require:php", value: ">=7" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/composer-2.lock",
          },
        ],
      },
    },
  });

  retMap = parseComposerLock("./test/data/composer-3.lock");
  assert.deepStrictEqual(retMap.pkgList.length, 62);
  assert.deepStrictEqual(retMap.dependenciesList.length, 62);
  assert.deepStrictEqual(retMap.pkgList[0], {
    group: "amphp",
    name: "amp",
    version: "v2.6.2",
    purl: "pkg:composer/amphp/amp@v2.6.2",
    "bom-ref": "pkg:composer/amphp/amp@v2.6.2",
    authors: [
      {
        email: "rdlowrey@php.net",
        name: "Daniel Lowrey",
      },
      {
        email: "aaron@trowski.com",
        name: "Aaron Piotrowski",
      },
      {
        email: "bobwei9@hotmail.com",
        name: "Bob Weinand",
      },
      {
        email: "me@kelunik.com",
        name: "Niklas Keller",
      },
    ],
    repository: {
      type: "git",
      url: "https://github.com/amphp/amp.git",
      reference: "9d5100cebffa729aaffecd3ad25dc5aeea4f13bb",
    },
    license: ["MIT"],
    description: "A non-blocking concurrency framework for PHP applications.",
    distribution: {
      url: "https://api.github.com/repos/amphp/amp/zipball/9d5100cebffa729aaffecd3ad25dc5aeea4f13bb",
    },
    tags: [
      "async",
      "asynchronous",
      "awaitable",
      "concurrency",
      "event",
      "event-loop",
      "future",
      "non-blocking",
      "promise",
    ],
    scope: "required",
    properties: [
      { name: "internal:SrcFile", value: "./test/data/composer-3.lock" },
      {
        name: "internal:Namespaces",
        value: "Amp\\",
      },
      { name: "cdx:composer:require:php", value: ">=7.1" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/composer-3.lock",
          },
        ],
      },
    },
  });
  retMap = parseComposerLock("./test/data/composer-4.lock");
  assert.deepStrictEqual(retMap.pkgList.length, 50);
  assert.deepStrictEqual(retMap.dependenciesList.length, 50);
  assert.deepStrictEqual(retMap.pkgList[0], {
    group: "apache",
    name: "log4php",
    purl: "pkg:composer/apache/log4php@2.3.0",
    "bom-ref": "pkg:composer/apache/log4php@2.3.0",
    version: "2.3.0",
    repository: {
      type: "git",
      url: "https://git-wip-us.apache.org/repos/asf/logging-log4php.git",
      reference: "8c6df2481cd68d0d211d38f700406c5f0a9de0c2",
    },
    license: ["Apache-2.0"],
    description: "A versatile logging framework for PHP",
    scope: "required",
    tags: ["log", "logging", "php"],
    properties: [
      { name: "internal:SrcFile", value: "./test/data/composer-4.lock" },
      { name: "cdx:composer:require:php", value: ">=5.2.7" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            confidence: 1,
            technique: "manifest-analysis",
            value: "./test/data/composer-4.lock",
          },
        ],
      },
    },
  });
  assert.deepStrictEqual(retMap.dependenciesList[1], {
    ref: "pkg:composer/doctrine/annotations@v1.2.1",
    dependsOn: ["pkg:composer/doctrine/lexer@v1.0"],
  });

  // Platform requirements (php, ext-*) must not appear in rootList
  const platformRootRequires = {
    php: "^7.1.3|^8",
    "ext-SimpleXML": "*",
    "ext-dom": "*",
    "amphp/amp": "^2.1",
    "amphp/byte-stream": "^1.5",
  };
  retMap = parseComposerLock(
    "./test/data/composer-2.lock",
    platformRootRequires,
  );
  assert.ok(
    !retMap.rootList.some((p) => p.name === "php"),
    "php must not be in rootList",
  );
  assert.ok(
    !retMap.rootList.some((p) => p.name?.startsWith("ext-")),
    "ext-* must not be in rootList",
  );
  // Regular packages that are in rootRequires should still be in rootList
  // Note: apkg.name is basename(pkg.name), so "amphp/amp" → name "amp"
  assert.ok(
    retMap.rootList.some((p) => p.name === "amp"),
    "amphp/amp should be in rootList",
  );
});

it("reads a composer.json that cannot be used as naming no project", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-composer-bad-"));
  const file = join(tmpDir, "composer.json");
  try {
    for (const manifest of ['{"name": "a/b",', "null", '{"name": 5}']) {
      writeFileSync(file, manifest);
      assert.deepStrictEqual(parseComposerJson(file).moduleParent, {});
    }
    writeFileSync(file, '{"name":"a/b","version":7}');
    assert.strictEqual(
      parseComposerJson(file).moduleParent.purl,
      "pkg:composer/a/b",
    );
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

it("parseComposerJson", () => {
  let retMap = parseComposerJson("./test/data/composer.json");
  assert.deepStrictEqual(Object.keys(retMap.rootRequires).length, 1);

  retMap = parseComposerJson("./test/data/composer-2.json");
  assert.deepStrictEqual(Object.keys(retMap.rootRequires).length, 31);
});

const composerProps = (pkg) =>
  pkg.properties.filter((prop) => prop.name.startsWith("cdx:composer:"));
const findComposerPkg = (retMap, fullName) =>
  retMap.pkgList.find((pkg) => `${pkg.group}/${pkg.name}` === fullName);

it("parseComposerLock keeps the platform data of the lock as properties", () => {
  const { rootRequires } = parseComposerJson(
    "./test/data/composer-platform.json",
  );
  const retMap = parseComposerLock(
    "./test/data/composer-platform.lock",
    rootRequires,
  );
  // None of these are versions of anything: they are what the project asks
  // of PHP, and what Composer was told to assume.
  assert.deepStrictEqual(retMap.platformProperties, [
    { name: "cdx:composer:platform:ext-zip", value: "*" },
    { name: "cdx:composer:platform:php", value: "^8.1" },
    { name: "cdx:composer:platformDev:ext-xdebug", value: "*" },
    { name: "cdx:composer:platformOverride:php", value: "8.1.27" },
  ]);
  assert.deepStrictEqual(composerProps(findComposerPkg(retMap, "psr/log")), [
    { name: "cdx:composer:require:php", value: ">=8.0.0" },
  ]);
  assert.deepStrictEqual(
    composerProps(findComposerPkg(retMap, "acme/archive")),
    [
      { name: "cdx:composer:require:ext-zip", value: "*" },
      { name: "cdx:composer:require:hhvm", value: ">=4.0" },
      { name: "cdx:composer:require:lib-libxml", value: ">=2.7.0" },
      { name: "cdx:composer:require:php", value: "^8.1" },
    ],
  );
  // packages-dev are locked packages too.
  assert.deepStrictEqual(
    composerProps(findComposerPkg(retMap, "acme/test-kit")),
    [
      { name: "cdx:composer:require:ext-dom", value: "*" },
      { name: "cdx:composer:require:ext-json", value: "*" },
      { name: "cdx:composer:require:php", value: "^8.1" },
    ],
  );
});

it("parseComposerLock turns no platform requirement into a component or an edge", () => {
  const { rootRequires } = parseComposerJson(
    "./test/data/composer-platform.json",
  );
  const retMap = parseComposerLock(
    "./test/data/composer-platform.lock",
    rootRequires,
  );
  assert.deepStrictEqual(
    retMap.pkgList.map((pkg) => pkg.purl),
    [
      "pkg:composer/acme/archive@2.1.0",
      "pkg:composer/psr/log@3.0.2",
      "pkg:composer/acme/test-kit@1.0.0",
    ],
  );
  // psr/log requires nothing but PHP; that requirement is a property now and
  // the graph still shows no edge for it.
  assert.deepStrictEqual(retMap.dependenciesList, [
    {
      ref: "pkg:composer/acme/archive@2.1.0",
      dependsOn: ["pkg:composer/psr/log@3.0.2"],
    },
    { ref: "pkg:composer/psr/log@3.0.2", dependsOn: [] },
    {
      ref: "pkg:composer/acme/test-kit@1.0.0",
      dependsOn: ["pkg:composer/psr/log@3.0.2"],
    },
  ]);
  assert.deepStrictEqual(
    retMap.rootList.map((pkg) => pkg["bom-ref"]),
    [
      "pkg:composer/acme/archive@2.1.0",
      "pkg:composer/psr/log@3.0.2",
      "pkg:composer/acme/test-kit@1.0.0",
    ],
  );
});

it("parseComposerLock leaves the components and dependencies of the existing locks as they were", () => {
  // Digests of the pre-change output, with the cdx:composer: properties left
  // out: the new properties are the only difference an existing lock may show.
  const digest = (retMap) =>
    createHash("sha256")
      .update(
        JSON.stringify({
          pkgList: retMap.pkgList.map((pkg) => ({
            ...pkg,
            properties: pkg.properties.filter(
              (prop) => !prop.name.startsWith("cdx:composer:"),
            ),
          })),
          dependenciesList: retMap.dependenciesList,
          rootList: retMap.rootList.map((pkg) => pkg["bom-ref"]),
        }),
      )
      .digest("hex");
  const expected = [
    [
      "composer.lock",
      "composer.json",
      "c4ed34ea104dad6627ca923f2fa966db4e6b9e2baf19a2c9f37ccedef5456092",
    ],
    [
      "composer-2.lock",
      "composer-2.json",
      "3b3ea4bf1dbb9beeaa6c950a9d968cad75784c3471264a6a513c30e4b9f4f7f2",
    ],
    [
      "composer-3.lock",
      undefined,
      "7f43511658a71f6c72546ff728b9a4144e73651015235f0a62fde2f4dc25b61a",
    ],
    [
      "composer-4.lock",
      undefined,
      "05bca570181a6946000ddb745e09b4a1677058dce573e0e31f0208bdbb8eafdf",
    ],
  ];
  for (const [lock, json, sha256] of expected) {
    const rootRequires = json
      ? parseComposerJson(`./test/data/${json}`).rootRequires
      : undefined;
    assert.strictEqual(
      digest(parseComposerLock(`./test/data/${lock}`, rootRequires)),
      sha256,
      lock,
    );
  }
});

it("parseComposerLock records the platform requirements of the existing locks", () => {
  let retMap = parseComposerLock("./test/data/composer-2.lock");
  assert.deepStrictEqual(retMap.platformProperties, [
    { name: "cdx:composer:platform:ext-dom", value: "*" },
    { name: "cdx:composer:platform:ext-json", value: "*" },
    { name: "cdx:composer:platform:ext-libxml", value: "*" },
    { name: "cdx:composer:platform:ext-simplexml", value: "*" },
    { name: "cdx:composer:platform:ext-tokenizer", value: "*" },
    { name: "cdx:composer:platform:php", value: "^7.1.3|^8" },
    { name: "cdx:composer:platformDev:ext-curl", value: "*" },
  ]);
  assert.deepStrictEqual(composerProps(retMap.pkgList[0]), [
    { name: "cdx:composer:require:php", value: ">=7" },
  ]);
  // Older Composer writes an empty section as [] rather than {}.
  retMap = parseComposerLock("./test/data/composer.lock");
  assert.deepStrictEqual(retMap.platformProperties, []);
  assert.deepStrictEqual(composerProps(retMap.pkgList[0]), [
    { name: "cdx:composer:require:php", value: ">=5.6.0" },
  ]);
});

it("parseComposerLock keeps platform values as plain strings and skips what is not one", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-composer-platform-"));
  try {
    const lockFile = join(tmpDir, "composer.lock");
    writeFileSync(
      lockFile,
      JSON.stringify({
        packages: [
          {
            name: "acme/demo",
            version: "1.0.0",
            require: {
              php: ">=8.0",
              "php-64bit": "*",
              "ext-json": "*",
              "lib-curl": ">=7.0",
              // not platform requirements, so not properties
              "acme/other": "^1.0",
              "composer-plugin-api": "^2.0",
              // not a name Composer allows
              "ext-bad name": "*",
              "ext-newline": "8.0\n9.0",
              "ext-long": `>=${"1".repeat(300)}`,
              "ext-object": { nested: true },
              "ext-empty": " ",
            },
          },
          { name: "acme/none", version: "1.0.0", require: [] },
          { name: "acme/odd", version: "1.0.0", require: "php" },
        ],
        "packages-dev": [],
        platform: [],
        "platform-dev": {
          "ext-curl": "*",
          "bad key": "x",
          "ext-x": { nested: true },
          "ext-y": "",
        },
        "platform-overrides": {
          "ext-foo": false,
          php: "8.1.27",
          "lib-bar": null,
          "ext-baz": 7,
        },
      }),
    );
    const retMap = parseComposerLock(lockFile);
    assert.deepStrictEqual(retMap.platformProperties, [
      { name: "cdx:composer:platformDev:ext-curl", value: "*" },
      { name: "cdx:composer:platformOverride:ext-foo", value: "false" },
      { name: "cdx:composer:platformOverride:php", value: "8.1.27" },
    ]);
    assert.deepStrictEqual(
      composerProps(findComposerPkg(retMap, "acme/demo")),
      [
        { name: "cdx:composer:require:ext-json", value: "*" },
        { name: "cdx:composer:require:lib-curl", value: ">=7.0" },
        { name: "cdx:composer:require:php", value: ">=8.0" },
        { name: "cdx:composer:require:php-64bit", value: "*" },
      ],
    );
    assert.deepStrictEqual(
      composerProps(findComposerPkg(retMap, "acme/none")),
      [],
    );
    assert.deepStrictEqual(
      composerProps(findComposerPkg(retMap, "acme/odd")),
      [],
    );
    assert.deepStrictEqual(retMap.dependenciesList, [
      { ref: "pkg:composer/acme/demo@1.0.0", dependsOn: [] },
      { ref: "pkg:composer/acme/none@1.0.0", dependsOn: [] },
      { ref: "pkg:composer/acme/odd@1.0.0", dependsOn: [] },
    ]);
  } finally {
    rmSync(tmpDir, { force: true, recursive: true });
  }
});

it("parseComposerLock keeps at most 128 platform entries per map", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-composer-platform-"));
  try {
    const many = (prefix) =>
      Object.fromEntries(
        Array.from({ length: 5000 }, (_, index) => [
          `ext-${prefix}${String(index).padStart(4, "0")}`,
          "*",
        ]),
      );
    const lockFile = join(tmpDir, "composer.lock");
    writeFileSync(
      lockFile,
      JSON.stringify({
        packages: [
          {
            name: "acme/demo",
            version: "1.0.0",
            require: { php: ">=8.0", ...many("r") },
          },
        ],
        "packages-dev": [],
        platform: many("p"),
        "platform-dev": many("d"),
        "platform-overrides": { php: "8.1.27" },
      }),
    );
    const retMap = parseComposerLock(lockFile);
    const named = (prefix) =>
      retMap.platformProperties.filter((prop) => prop.name.startsWith(prefix));
    assert.strictEqual(named("cdx:composer:platform:").length, 128);
    assert.strictEqual(named("cdx:composer:platformDev:").length, 128);
    // A map under the cap is whole, and the cap keeps the first names in order.
    assert.deepStrictEqual(named("cdx:composer:platformOverride:"), [
      { name: "cdx:composer:platformOverride:php", value: "8.1.27" },
    ]);
    assert.strictEqual(
      named("cdx:composer:platform:")[0].name,
      "cdx:composer:platform:ext-p0000",
    );
    // ext-* sorts before php, but the cap never costs a package its PHP
    // requirement, and what is kept stays in name order.
    const demo = composerProps(findComposerPkg(retMap, "acme/demo"));
    assert.strictEqual(demo.length, 128);
    assert.deepStrictEqual(demo.at(-1), {
      name: "cdx:composer:require:php",
      value: ">=8.0",
    });
    assert.strictEqual(demo[0].name, "cdx:composer:require:ext-r0000");
    assert.strictEqual(demo.at(-2).name, "cdx:composer:require:ext-r0126");
  } finally {
    rmSync(tmpDir, { force: true, recursive: true });
  }
});

it("parse helm charts", () => {
  let dep_list = parseHelmYamlData(
    readFileSync("./test/data/Chart.yaml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 3);
  assert.deepStrictEqual(dep_list[0], {
    name: "prometheus",
    version: "16.0.0",
    description: "Prometheus is a monitoring system and time series database.",
    homepage: {
      url: "https://prometheus.io/",
    },
  });
  dep_list = parseHelmYamlData(
    readFileSync("./test/data/prometheus-community-index.yaml", {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(dep_list.length, 1836);
  assert.deepStrictEqual(dep_list[0], {
    name: "alertmanager",
    version: "0.22.0",
    description:
      "The Alertmanager handles alerts sent by client applications such as the Prometheus server.",
    homepage: { url: "https://prometheus.io/" },
    _integrity:
      "sha256-c8ece226669d90fa56a3424fa789b80a10de2cd458cd93141b8e445e26c6054d",
    repository: { url: "https://github.com/prometheus/alertmanager" },
  });
});

it("parse container spec like files", () => {
  let dep_list = parseContainerSpecData(
    readFileSync("./test/data/docker-compose.yml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 4);
  dep_list = parseContainerSpecData(
    readFileSync("./test/data/docker-compose-ng.yml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 8);
  assert.deepStrictEqual(dep_list[0], {
    service: "frontend",
  });
  dep_list = parseContainerSpecData(
    readFileSync("./test/data/docker-compose-cr.yml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 14);
  assert.deepStrictEqual(dep_list[0], {
    service: "crapi-identity",
  });
  dep_list = parseContainerSpecData(
    readFileSync("./test/data/tekton-task.yml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 2);
  assert.deepStrictEqual(dep_list[0], {
    image:
      "docker.io/amazon/aws-cli:2.0.52@sha256:1506cec98a7101c935176d440a14302ea528b8f92fcaf4a6f1ea2d7ecef7edc4",
  });
  dep_list = parseContainerSpecData(
    readFileSync("./test/data/postgrescluster.yaml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 6);
  assert.deepStrictEqual(dep_list[0], {
    image:
      "registry.developers.crunchydata.com/crunchydata/crunchy-postgres:ubi8-14.5-1",
  });
  dep_list = parseContainerSpecData(
    readFileSync("./test/data/deployment.yaml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 2);
  assert.deepStrictEqual(dep_list[0], {
    image: "node-typescript-example",
  });
  dep_list = parseContainerSpecData(
    readFileSync("./test/data/skaffold.yaml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 6);
  assert.deepStrictEqual(dep_list[0], {
    image: "leeroy-web",
  });
  dep_list = parseContainerSpecData(
    readFileSync("./test/data/skaffold-ms.yaml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 22);
  assert.deepStrictEqual(dep_list[0], {
    image: "emailservice",
  });
  dep_list = parseContainerSpecData(
    readFileSync("./test/data/emailservice.yaml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 2);
  assert.deepStrictEqual(dep_list[0], {
    image: "emailservice",
  });
  dep_list = parseContainerSpecData(
    readFileSync("./test/data/redis.yaml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 2);
  assert.deepStrictEqual(dep_list[0], {
    image: "redis:alpine",
  });
  dep_list = parseContainerSpecData(
    readFileSync("./test/data/adservice.yaml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 2);
  assert.deepStrictEqual(dep_list[0], {
    image: "gcr.io/google-samples/microservices-demo/adservice:v0.4.1",
  });
  dep_list = parseContainerSpecData(
    readFileSync("./test/data/kustomization.yaml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 22);
  assert.deepStrictEqual(dep_list[0], {
    image: "gcr.io/google-samples/microservices-demo/adservice",
  });
  dep_list = parseContainerSpecData(
    readFileSync("./test/data/service.yaml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 0);
});

it("walks nodes shared through yaml aliases in container spec like files only once", () => {
  // Every level holds the one below twice. The tree stays within the size the
  // YAML wrapper allows, and the walk must still visit each node only once
  const lines = ["kind: Deployment", "l0: &l0 []"];
  for (let i = 1; i <= 14; i++) {
    lines.push(`l${i}: &l${i} [*l${i - 1}, *l${i - 1}]`);
  }
  lines.push('spec: [*l14, {image: "app:1.0"}]');
  let dep_list = parseContainerSpecData(lines.join("\n"));
  assert.deepStrictEqual(dep_list, [
    { image: "app:1.0" },
    { service: "app:1.0" },
  ]);
  dep_list = parseContainerSpecData(
    `kind: Pod\nc: &c {name: app, image: "app:\${VERSION:-1.0}"}\nspec: {containers: [*c], initContainers: [*c]}\n`,
  );
  assert.deepStrictEqual(dep_list, [{ image: "app:1.0" }, { service: "app" }]);
  // Lists that are mapping values are walked once, not once per nesting level
  let nested = { image: "deep:1.0" };
  for (let i = 0; i < 40; i++) {
    nested = { a: [nested] };
  }
  dep_list = parseContainerSpecData(
    `kind: Deployment\nspec: ${JSON.stringify(nested)}\n`,
  );
  assert.deepStrictEqual(dep_list, [
    { image: "deep:1.0" },
    { service: "deep:1.0" },
  ]);
});

function workloadPropertyMap(descriptor) {
  return Object.fromEntries(
    descriptor.properties.map((property) => [property.name, property.value]),
  );
}

function workloadByContainerName(workloads, containerName) {
  return workloads.find((entry) => entry.containerName === containerName);
}

it("records baseline PSS facts from a Pod manifest", () => {
  const text = readFileSync("./test/data/workload-pss-baseline.yaml", {
    encoding: "utf-8",
  });
  const { workloads } = parseContainerWorkloads(text);
  assert.strictEqual(workloads.length, 1);
  const bad = workloads[0];
  assert.strictEqual(
    bad.bomRef,
    "urn:cdxgen:k8s:Pod/security/baseline-bad#container:bad#0",
  );
  const props = workloadPropertyMap(bad);
  assert.strictEqual(props["cdx:k8s:workload:kind"], "Pod");
  assert.strictEqual(props["cdx:k8s:workload:name"], "baseline-bad");
  assert.strictEqual(props["cdx:k8s:workload:namespace"], "security");
  assert.strictEqual(props["cdx:k8s:workload:line"], "2");
  assert.strictEqual(props["cdx:k8s:container:line"], "24");
  assert.strictEqual(props["cdx:k8s:workload:hostNetwork"], "true");
  assert.strictEqual(props["cdx:k8s:workload:hostPID"], "true");
  assert.strictEqual(props["cdx:k8s:workload:hostIPC"], "true");
  assert.strictEqual(props["cdx:k8s:workload:hostUsers"], "false");
  assert.strictEqual(props["cdx:k8s:workload:runtimeClassName"], "main");
  assert.strictEqual(
    props["cdx:k8s:workload:automountServiceAccountToken"],
    "true",
  );
  assert.strictEqual(props["cdx:k8s:container:privileged"], "true");
  assert.strictEqual(
    props["cdx:k8s:container:allowPrivilegeEscalation"],
    "true",
  );
  assert.strictEqual(props["cdx:k8s:container:runAsUser"], "0");
  assert.strictEqual(props["cdx:k8s:container:runAsNonRoot"], "false");
  assert.strictEqual(
    props["cdx:k8s:container:readOnlyRootFilesystem"],
    "false",
  );
  assert.strictEqual(
    props["cdx:k8s:container:capabilitiesAdd"],
    "NET_RAW,SYS_ADMIN",
  );
  assert.strictEqual(
    props["cdx:k8s:container:seccompProfileType"],
    "Unconfined",
  );
  assert.strictEqual(
    props["cdx:k8s:container:apparmorProfileType"],
    "Unconfined",
  );
  assert.strictEqual(props["cdx:k8s:container:procMount"], "Unmasked");
  assert.strictEqual(props["cdx:k8s:container:hostProcess"], "true");
  assert.strictEqual(props["cdx:k8s:container:selinuxType"], "spc_t");
  assert.strictEqual(props["cdx:k8s:container:selinuxUser"], "system_u");
  assert.strictEqual(props["cdx:k8s:container:selinuxRole"], "system_r");
  assert.strictEqual(props["cdx:k8s:container:hostPortCount"], "1");
  // The bad container mounts only the sock volume, so the unmounted
  // hostdata path is not attributed to it.
  assert.strictEqual(props["cdx:k8s:volumeHostPaths"], "/var/run/docker.sock");
  assert.strictEqual(props["cdx:k8s:volumeTypes"], "hostPath");
  assert.strictEqual(props["cdx:k8s:hostSocketMounts"], "/var/run/docker.sock");
  assert.strictEqual(
    props["cdx:k8s:sysctls"],
    "kernel.shm_rmid_forced,net.ipv4.ip_local_port_range",
  );
  const serialized = JSON.stringify(workloads);
  assert.ok(
    !serialized.includes("s0:c123"),
    "SELinux level must not be emitted",
  );
  assert.ok(
    !serialized.includes("1024 65000"),
    "sysctl values must not be emitted",
  );
});

it("records restricted PSS facts and effective defaults", () => {
  const text = readFileSync("./test/data/workload-pss-restricted.yaml", {
    encoding: "utf-8",
  });
  const { workloads } = parseContainerWorkloads(text);
  assert.strictEqual(workloads.length, 2);
  const primary = workloadPropertyMap(
    workloadByContainerName(workloads, "primary"),
  );
  assert.strictEqual(
    primary["cdx:k8s:container:allowPrivilegeEscalation"],
    "true",
  );
  assert.strictEqual(primary["cdx:k8s:container:runAsUser"], "0");
  assert.strictEqual(primary["cdx:k8s:container:capabilitiesAdd"], "SYS_ADMIN");
  assert.strictEqual(primary["cdx:k8s:container:capabilitiesDrop"], "NET_RAW");
  assert.strictEqual(primary["cdx:k8s:volumeTypes"], "emptyDir");
  const sidecar = workloadPropertyMap(
    workloadByContainerName(workloads, "sidecar"),
  );
  assert.ok(!("cdx:k8s:container:allowPrivilegeEscalation" in sidecar));
  assert.ok(!("cdx:k8s:container:runAsUser" in sidecar));
  assert.ok(
    !("cdx:k8s:container:seccompProfileType" in sidecar),
    "an unset seccomp profile must be omitted, not read as Unconfined",
  );
  assert.strictEqual(sidecar["cdx:k8s:container:capabilitiesDrop"], "ALL");
});

it("resolves pod level security context for a compliant restricted container", () => {
  const text = readFileSync("./test/data/workload-pss-compliant.yaml", {
    encoding: "utf-8",
  });
  const { workloads } = parseContainerWorkloads(text);
  assert.strictEqual(workloads.length, 1);
  const props = workloadPropertyMap(workloads[0]);
  assert.strictEqual(
    workloads[0].bomRef,
    "urn:cdxgen:k8s:Deployment/prod/compliant#container:web#0",
  );
  assert.strictEqual(props["cdx:k8s:workload:runAsNonRoot"], "true");
  assert.strictEqual(props["cdx:k8s:workload:runAsUser"], "1000");
  assert.strictEqual(
    props["cdx:k8s:workload:seccompProfileType"],
    "RuntimeDefault",
  );
  assert.strictEqual(props["cdx:k8s:container:runAsNonRoot"], "true");
  assert.strictEqual(props["cdx:k8s:container:runAsUser"], "1000");
  assert.strictEqual(
    props["cdx:k8s:container:seccompProfileType"],
    "RuntimeDefault",
  );
  assert.strictEqual(
    props["cdx:k8s:container:allowPrivilegeEscalation"],
    "false",
  );
  assert.strictEqual(props["cdx:k8s:container:readOnlyRootFilesystem"], "true");
  assert.strictEqual(props["cdx:k8s:container:capabilitiesDrop"], "ALL");
  assert.strictEqual(
    props["cdx:k8s:container:capabilitiesAdd"],
    "NET_BIND_SERVICE",
  );
  assert.strictEqual(
    props["cdx:k8s:container:apparmorProfileType"],
    "Localhost",
  );
  assert.strictEqual(
    props["cdx:k8s:container:apparmorProfileName"],
    "audit-profile",
  );
  assert.strictEqual(props["cdx:k8s:volumeTypes"], "configMap");
  assert.ok(!("cdx:k8s:hostSocketMounts" in props));
  assert.ok(!("cdx:k8s:gpuResources" in props));
});

it("omits defaulted security facts for a templated securityContext", () => {
  const text = readFileSync("./test/data/workload-templated-security.yaml", {
    encoding: "utf-8",
  });
  const { workloads } = parseContainerWorkloads(text);
  assert.strictEqual(workloads.length, 1);
  const props = workloadPropertyMap(workloads[0]);
  assert.strictEqual(props["cdx:k8s:imageRef"], "example.com/worker:1.0");
  for (const key of [
    "cdx:k8s:container:privileged",
    "cdx:k8s:container:readOnlyRootFilesystem",
    "cdx:k8s:container:seccompProfileType",
  ]) {
    assert.ok(
      !(key in props),
      `${key} must not appear for a templated context`,
    );
  }
});

it("walks a PodTemplate through template.spec", () => {
  const text = readFileSync("./test/data/workload-podtemplate.yaml", {
    encoding: "utf-8",
  });
  const { workloads } = parseContainerWorkloads(text);
  assert.strictEqual(workloads.length, 1);
  assert.strictEqual(
    workloads[0].bomRef,
    "urn:cdxgen:k8s:PodTemplate/apps/pod-template-app#container:worker#0",
  );
  const props = workloadPropertyMap(workloads[0]);
  assert.strictEqual(props["cdx:k8s:workload:kind"], "PodTemplate");
  assert.strictEqual(props["cdx:k8s:imageRef"], "example.com/worker:1.0");
  assert.ok(!("cdx:k8s:container:seccompProfileType" in props));
  assert.deepStrictEqual(parseContainerSpecData(text), [
    { image: "example.com/worker:1.0" },
    { service: "worker" },
  ]);
});

it("records host socket mounts only on containers that mount them", () => {
  const text = readFileSync("./test/data/workload-socket-mounts.yaml", {
    encoding: "utf-8",
  });
  const { workloads } = parseContainerWorkloads(text);
  const byName = (name) =>
    workloadPropertyMap(workloadByContainerName(workloads, name));
  assert.strictEqual(
    byName("mounts-sock")["cdx:k8s:hostSocketMounts"],
    "/var/run/docker.sock",
  );
  assert.ok(
    !("cdx:k8s:hostSocketMounts" in byName("mounts-data")),
    "a container that mounts no socket volume carries no socket mounts",
  );
  assert.strictEqual(
    byName("mounts-sock-custom-path")["cdx:k8s:hostSocketMounts"],
    "/var/run/docker.sock",
  );
  assert.strictEqual(
    byName("mounts-sock-mount-path")["cdx:k8s:hostSocketMounts"],
    "/run/containerd/containerd.sock",
  );
});

it("scopes pod volume facts to the containers that mount each volume", () => {
  const text = [
    "apiVersion: v1",
    "kind: Pod",
    "metadata: {name: p}",
    "spec:",
    "  volumes:",
    "    - name: dockersock",
    "      hostPath: {path: /var/run/docker.sock}",
    "  containers:",
    "    - name: mounts",
    "      image: a:1",
    "      volumeMounts: [{name: dockersock, mountPath: /var/run/docker.sock}]",
    "    - name: clean",
    "      image: b:1",
    "",
  ].join("\n");
  const { workloads } = parseContainerWorkloads(text);
  const mounts = workloadPropertyMap(
    workloadByContainerName(workloads, "mounts"),
  );
  assert.strictEqual(mounts["cdx:k8s:volumeHostPaths"], "/var/run/docker.sock");
  assert.strictEqual(mounts["cdx:k8s:volumeTypes"], "hostPath");
  assert.strictEqual(
    mounts["cdx:k8s:hostSocketMounts"],
    "/var/run/docker.sock",
  );
  const clean = workloadPropertyMap(
    workloadByContainerName(workloads, "clean"),
  );
  assert.ok(!("cdx:k8s:volumeHostPaths" in clean));
  assert.ok(!("cdx:k8s:volumeTypes" in clean));
  assert.ok(!("cdx:k8s:hostSocketMounts" in clean));
});

it("records a hostPath parent directory of a known socket as a socket mount", () => {
  const text = [
    "apiVersion: v1",
    "kind: Pod",
    "metadata: {name: p}",
    "spec:",
    "  volumes:",
    "    - name: run",
    "      hostPath: {path: /var/run}",
    "  containers:",
    "    - name: c",
    "      image: a:1",
    "      volumeMounts: [{name: run, mountPath: /hostrun}]",
    "",
  ].join("\n");
  const { workloads } = parseContainerWorkloads(text);
  const props = workloadPropertyMap(workloads[0]);
  assert.strictEqual(props["cdx:k8s:hostSocketMounts"], "/var/run");
  assert.strictEqual(props["cdx:k8s:volumeHostPaths"], "/var/run");
  // The same parent directory as a Compose volume source counts too.
  const compose = parseContainerWorkloads(
    "services:\n  svc:\n    image: a:1\n    volumes: ['/run:/hostrun']\n",
  ).composeServices;
  assert.strictEqual(
    workloadPropertyMap(compose[0])["cdx:compose:service:hostSocketMounts"],
    "/run",
  );
});

it("walks CronJob, List, init, ephemeral, and duplicate container names", () => {
  const text = readFileSync("./test/data/workload-kinds.yaml", {
    encoding: "utf-8",
  });
  const { workloads } = parseContainerWorkloads(text);
  const refs = workloads.map((entry) => entry.bomRef);
  assert.ok(
    refs.includes("urn:cdxgen:k8s:CronJob/jobs/nightly#container:worker#0"),
  );
  assert.ok(
    refs.includes("urn:cdxgen:k8s:CronJob/jobs/nightly#initContainer:init#0"),
  );
  assert.ok(
    refs.includes("urn:cdxgen:k8s:Pod/listns/listed#container:listed#0"),
  );
  assert.ok(
    refs.includes(
      "urn:cdxgen:k8s:Deployment/listns/listed-app#container:app#0",
    ),
  );
  assert.ok(
    refs.includes("urn:cdxgen:k8s:Pod/dupns/duplicates#container:same#0"),
  );
  assert.ok(
    refs.includes("urn:cdxgen:k8s:Pod/dupns/duplicates#container:same#1"),
  );
  assert.ok(
    refs.includes("urn:cdxgen:k8s:Pod/dupns/duplicates#initContainer:same#0"),
  );
  assert.ok(
    refs.includes(
      "urn:cdxgen:k8s:Pod/dupns/duplicates#ephemeralContainer:debug#0",
    ),
  );
  const ephemeral = workloadPropertyMap(
    workloads.find((entry) => entry.containerKind === "ephemeralContainer"),
  );
  assert.strictEqual(
    ephemeral["cdx:k8s:container:containerKind"],
    "ephemeralContainer",
  );
  const deployment = parseContainerWorkloads(
    readFileSync("./test/data/deployment.yaml", { encoding: "utf-8" }),
  ).workloads[0];
  assert.strictEqual(
    deployment.bomRef,
    "urn:cdxgen:k8s:Deployment//node#container:node#0",
  );
  const deploymentProps = workloadPropertyMap(deployment);
  assert.strictEqual(deploymentProps["cdx:k8s:workload:line"], "13");
  assert.strictEqual(deploymentProps["cdx:k8s:container:line"], "26");
});

it("records GPU resources by exact key and leaves a plain container without GPU properties", () => {
  const text = readFileSync("./test/data/workload-gpu-resources.yaml", {
    encoding: "utf-8",
  });
  const { workloads } = parseContainerWorkloads(text);
  const byName = (name) =>
    workloadPropertyMap(workloadByContainerName(workloads, name));
  assert.strictEqual(byName("gpu")["cdx:k8s:gpuResources"], "nvidia.com/gpu=1");
  assert.strictEqual(
    byName("shared")["cdx:k8s:gpuResources"],
    "nvidia.com/gpu.shared=2",
  );
  assert.strictEqual(
    byName("mig")["cdx:k8s:gpuResources"],
    "nvidia.com/mig-2g.10gb=1",
  );
  assert.strictEqual(byName("amd")["cdx:k8s:gpuResources"], "amd.com/gpu=1");
  const plain = byName("plain");
  for (const key of [
    "cdx:k8s:gpuResources",
    "cdx:k8s:gpuSharing",
    "cdx:k8s:resourceClaims",
    "cdx:k8s:deviceClassNames",
    "cdx:k8s:deviceClassDrivers",
  ]) {
    assert.ok(!(key in plain), `${key} must not appear on a plain container`);
  }
});

it("resolves DRA claims to device class and driver from the same stream", () => {
  const text = readFileSync("./test/data/workload-gpu-dra.yaml", {
    encoding: "utf-8",
  });
  const parsed = parseContainerWorkloads(text);
  const props = workloadPropertyMap(parsed.workloads[0]);
  assert.strictEqual(
    props["cdx:k8s:resourceClaims"],
    "gpu-claim:gpu.nvidia.com",
  );
  assert.strictEqual(props["cdx:k8s:deviceClassNames"], "gpu.nvidia.com");
  assert.strictEqual(
    props["cdx:k8s:deviceClassDrivers"],
    "gpu.nvidia.com=gpu.nvidia.com",
  );
  assert.ok(
    !JSON.stringify(parsed).includes("sharing"),
    "no sharing strategy field may be invented for a DRA claim",
  );
});

it("resolves a DRA claim whose class and driver names carry a slash", () => {
  const text = readFileSync("./test/data/workload-gpu-dra-nvidia.yaml", {
    encoding: "utf-8",
  });
  const { workloads } = parseContainerWorkloads(text);
  const props = workloadPropertyMap(workloads[0]);
  assert.strictEqual(
    props["cdx:k8s:resourceClaims"],
    "gpu-claim:nvidia.com/gpu",
  );
  assert.strictEqual(props["cdx:k8s:deviceClassNames"], "nvidia.com/gpu");
  assert.strictEqual(
    props["cdx:k8s:deviceClassDrivers"],
    "nvidia.com/gpu=nvidia.com/gpu",
  );
});

it("does not resolve a claim from another namespace", () => {
  const text = readFileSync("./test/data/workload-gpu-dra-wrong-ns.yaml", {
    encoding: "utf-8",
  });
  const { workloads } = parseContainerWorkloads(text);
  const props = workloadPropertyMap(workloads[0]);
  assert.strictEqual(props["cdx:k8s:resourceClaims"], "gpu-claim");
  assert.ok(!("cdx:k8s:deviceClassNames" in props));
  assert.ok(!("cdx:k8s:deviceClassDrivers" in props));
});

it("records NVIDIA sharing tokens from ConfigMap, ClusterPolicy, and Node label", () => {
  const text = readFileSync("./test/data/workload-gpu-sharing.yaml", {
    encoding: "utf-8",
  });
  const { workloads } = parseContainerWorkloads(text);
  const props = workloadPropertyMap(workloads[0]);
  assert.strictEqual(props["cdx:k8s:gpuResources"], "nvidia.com/gpu=2");
  const tokens = props["cdx:k8s:gpuSharing"].split(",");
  for (const token of [
    "timeSlicing",
    "timeSlicingReplicas=4",
    "timeSlicingRenameByDefault=true",
    "timeSlicingFailRequestsGreaterThanOne=false",
    "mps",
    "mpsReplicas=2",
    "clusterPolicy",
    "mig",
  ]) {
    assert.ok(tokens.includes(token), `gpuSharing must include ${token}`);
  }
});

it("does not read GPU sharing from an arbitrary ConfigMap value", () => {
  const text = readFileSync("./test/data/workload-gpu-sharing-arbitrary.yaml", {
    encoding: "utf-8",
  });
  const { workloads } = parseContainerWorkloads(text);
  const props = workloadPropertyMap(workloads[0]);
  assert.strictEqual(props["cdx:k8s:gpuResources"], "nvidia.com/gpu=1");
  assert.ok(
    !("cdx:k8s:gpuSharing" in props),
    "an application config with only a timeSlicing key is not device plugin configuration",
  );
});

it("adds an mps token only when the recognised config states mps as an object", () => {
  const text = [
    "apiVersion: v1",
    "kind: ConfigMap",
    "metadata: {name: nvidia-device-plugin-config, namespace: gpu}",
    "data:",
    "  config.yaml: |",
    "    sharing:",
    "      timeSlicing:",
    "        resources:",
    "          - replicas: 4",
    "---",
    "apiVersion: v1",
    "kind: Pod",
    "metadata: {name: gpu-pod, namespace: gpu}",
    "spec:",
    "  containers:",
    "    - name: worker",
    '      image: "example.com/worker:1.0"',
    "      resources:",
    "        limits:",
    '          nvidia.com/gpu: "1"',
    "",
  ].join("\n");
  const { workloads } = parseContainerWorkloads(text);
  const props = workloadPropertyMap(workloads[0]);
  const tokens = props["cdx:k8s:gpuSharing"].split(",");
  assert.ok(tokens.includes("timeSlicing"));
  assert.ok(!tokens.includes("mps"), "an absent mps object adds no mps token");
});

it("does not attach GPU sharing from a ConfigMap without a replicas list", () => {
  const text = [
    "apiVersion: v1",
    "kind: ConfigMap",
    "metadata: {name: shareapp-config}",
    "data:",
    "  config.yaml: |",
    "    sharing:",
    "      timeSlicing:",
    "        renameByDefault: true",
    "---",
    "apiVersion: apps/v1",
    "kind: Deployment",
    "metadata: {name: app}",
    "spec:",
    "  template:",
    "    spec:",
    "      containers:",
    "        - name: web",
    "          image: nginx:1",
    "          resources:",
    '            limits: {nvidia.com/gpu: "1"}',
    "",
  ].join("\n");
  const { workloads } = parseContainerWorkloads(text);
  const props = workloadPropertyMap(workloads[0]);
  assert.strictEqual(props["cdx:k8s:gpuResources"], "nvidia.com/gpu=1");
  assert.ok(
    !("cdx:k8s:gpuSharing" in props),
    "a sharing mention without replicas is not device plugin configuration",
  );
  // A bare migStrategy mention without a replicas list adds no tokens either.
  const migOnly = parseContainerWorkloads(
    text.replace(
      "timeSlicing:\n        renameByDefault: true",
      "migStrategy: single",
    ),
  ).workloads;
  assert.ok(
    !("cdx:k8s:gpuSharing" in workloadPropertyMap(migOnly[0])),
    "migStrategy alone is not device plugin configuration",
  );
});

it("emits zero GPU properties for a manifest without GPU requests", () => {
  const text = readFileSync("./test/data/workload-no-gpu.yaml", {
    encoding: "utf-8",
  });
  for (const descriptor of parseContainerWorkloads(text).workloads) {
    const props = workloadPropertyMap(descriptor);
    for (const key of Object.keys(props)) {
      assert.ok(
        !key.includes("gpu"),
        `${key} must not appear without a GPU request`,
      );
      assert.ok(
        !key.includes("deviceClass"),
        `${key} must not appear without a claim`,
      );
    }
  }
});

it("records Compose service facts in short and long forms", () => {
  const text = readFileSync("./test/data/compose-workload.yml", {
    encoding: "utf-8",
  });
  const { composeServices } = parseContainerWorkloads(text);
  const byName = (name) =>
    workloadPropertyMap(
      composeServices.find((entry) => entry.serviceName === name),
    );
  const sockshort = byName("sockshort");
  assert.strictEqual(sockshort["cdx:compose:service:privileged"], "true");
  assert.strictEqual(
    sockshort["cdx:compose:service:capAdd"],
    "NET_RAW,SYS_ADMIN",
  );
  assert.strictEqual(sockshort["cdx:compose:service:capDrop"], "CHOWN");
  assert.strictEqual(sockshort["cdx:compose:service:pid"], "host");
  assert.strictEqual(sockshort["cdx:compose:service:ipc"], "host");
  assert.strictEqual(sockshort["cdx:compose:service:networkMode"], "host");
  assert.strictEqual(
    sockshort["cdx:compose:service:securityOpt"],
    "apparmor:myprofile,label=disable,no-new-privileges,seccomp:unconfined",
  );
  assert.strictEqual(sockshort["cdx:compose:service:devices"], "/dev/dri");
  assert.strictEqual(sockshort["cdx:compose:service:readOnly"], "true");
  assert.strictEqual(sockshort["cdx:compose:service:user"], "1000:1000");
  assert.strictEqual(
    sockshort["cdx:compose:service:hostSocketMounts"],
    "/var/run/docker.sock",
  );
  const socklong = byName("socklong");
  assert.strictEqual(
    socklong["cdx:compose:service:hostSocketMounts"],
    "/run/containerd/containerd.sock",
  );
  assert.strictEqual(socklong["cdx:compose:service:devices"], "/dev/nvidia0");
  assert.strictEqual(
    byName("gpudeploy")["cdx:compose:service:gpuDevices"],
    "nvidia=2",
  );
  assert.strictEqual(
    byName("legacygpu")["cdx:compose:service:gpuDevices"],
    "gpu=all",
  );
  assert.strictEqual(
    byName("legacyobj")["cdx:compose:service:gpuDevices"],
    "amd=1",
  );
  const serialized = JSON.stringify(composeServices);
  assert.ok(!serialized.includes("topsecret-value"));
  assert.ok(!serialized.includes("hunter2"));
});

it("gives a repeated Compose service name a rising ordinal across documents", () => {
  const text = [
    "services:",
    "  web:",
    "    image: nginx:1",
    "---",
    "services:",
    "  web:",
    "    image: httpd:2",
    "  api:",
    "    image: app:3",
    "",
  ].join("\n");
  const { composeServices } = parseContainerWorkloads(text);
  assert.deepStrictEqual(
    composeServices.map((service) => service.bomRef),
    [
      "urn:cdxgen:compose:web#0",
      "urn:cdxgen:compose:web#1",
      "urn:cdxgen:compose:api#0",
    ],
  );
});

it("removes whole variable expressions from a workload image ref", () => {
  // biome-ignore-start lint/suspicious/noTemplateCurlyInString: literal variable references in image refs
  const imageRefOf = (image) => {
    const { composeServices } = parseContainerWorkloads(
      `services:\n  web:\n    image: ${image}\n`,
    );
    return workloadPropertyMap(composeServices[0])[
      "cdx:compose:service:imageRef"
    ];
  };
  assert.strictEqual(
    imageRefOf("ghcr.io/org/app:${VERSION:-1}${SUFFIX}"),
    "ghcr.io/org/app:1",
  );
  assert.strictEqual(imageRefOf("app:${VERSION:-1.0}"), "app:1.0");
  assert.strictEqual(
    imageRefOf("app:${VERSION:-latest}${SUFFIX:-x}"),
    "app:latest",
  );
  assert.strictEqual(imageRefOf("app:%VERSION%"), "app:latest");
  assert.ok(
    !imageRefOf("ghcr.io/org/app:${VERSION:-1}${SUFFIX}").includes("{"),
  );
  // biome-ignore-end lint/suspicious/noTemplateCurlyInString: literal variable references in image refs
});

it("removes whole variable expressions from a nested image lookup", () => {
  // biome-ignore-start lint/suspicious/noTemplateCurlyInString: literal variable references in image refs
  const depList = parseContainerSpecData(
    `spec:\n  steps:\n    - image: "ghcr.io/org/app:\${VERSION:-1}\${SUFFIX}"\n`,
  );
  assert.deepStrictEqual(depList[0], { image: "ghcr.io/org/app:1" });
  // biome-ignore-end lint/suspicious/noTemplateCurlyInString: literal variable references in image refs
});

it("keeps a Windows drive prefix in a short Compose volume source", () => {
  const text = readFileSync("./test/data/compose-windows-volume.yml", {
    encoding: "utf-8",
  });
  const { composeServices } = parseContainerWorkloads(text);
  const props = workloadPropertyMap(composeServices[0]);
  assert.strictEqual(
    props["cdx:compose:service:volumeSources"],
    "C:/host/podman.sock,C:\\host\\docker.sock",
  );
  assert.strictEqual(
    props["cdx:compose:service:hostSocketMounts"],
    "/run/podman/podman.sock,/var/run/docker.sock",
  );
});

it("does not copy env, args, command, or ConfigMap literal data into workload facts", () => {
  const text = readFileSync("./test/data/workload-adversarial.yaml", {
    encoding: "utf-8",
  });
  const parsed = parseContainerWorkloads(text);
  assert.strictEqual(parsed.workloads.length, 2);
  const init = workloadPropertyMap(
    workloadByContainerName(parsed.workloads, "web-init"),
  );
  assert.strictEqual(init["cdx:k8s:imageRef"], "example.com/web:1.0");
  assert.strictEqual(init["cdx:k8s:container:privileged"], "true");
  assert.strictEqual(init["cdx:k8s:container:line"], "35");
  const serialized = JSON.stringify(parsed);
  assert.ok(!serialized.includes("topsecret-value"));
  assert.ok(!serialized.includes("hunter2"));
  assert.ok(!serialized.includes("topsecret-literal-value"));
  assert.deepStrictEqual(parseContainerSpecData(text), [
    { image: "example.com/web:1.0" },
    { service: "web" },
  ]);
});

it("degrades cleanly on oversized container spec text and keeps walking alias shared containers", () => {
  const oversized = "x".repeat(4 * 1024 * 1024 + 1);
  assert.deepStrictEqual(parseContainerWorkloads(oversized), {
    workloads: [],
    composeServices: [],
  });
  assert.deepStrictEqual(parseContainerSpecData(oversized), []);
  const aliased = parseContainerWorkloads(
    'kind: Pod\nc: &c {name: app, image: "app:1.0"}\nspec: {containers: [*c], initContainers: [*c]}\n',
  );
  assert.strictEqual(aliased.workloads.length, 2);
  assert.strictEqual(
    aliased.workloads[0].bomRef,
    "urn:cdxgen:k8s:Pod//#container:app#0",
  );
  assert.strictEqual(
    workloadPropertyMap(aliased.workloads[0])["cdx:k8s:container:line"],
    "2",
  );
  const templateText = readFileSync(
    "./test/data/helm-workload-chart/templates/deployment.yaml",
    { encoding: "utf-8" },
  );
  assert.deepStrictEqual(parseContainerWorkloads(templateText).workloads, []);
});

it("parse containerfiles / dockerfiles", () => {
  const dep_list = parseContainerFile(
    readFileSync("./test/data/Dockerfile", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 7);
  assert.deepStrictEqual(dep_list[0], {
    image: "hello-world",
  });
  assert.deepStrictEqual(dep_list[1], {
    image: "hello-world:latest",
  });
  assert.deepStrictEqual(dep_list[2], {
    image: "hello-world@sha256:1234567890abcdef",
  });
  assert.deepStrictEqual(dep_list[3], {
    image: "hello-world:latest@sha256:1234567890abcdef",
  });
  assert.deepStrictEqual(dep_list[4], {
    image: "docker.io/hello-world@sha256:1234567890abcdef",
  });
  assert.deepStrictEqual(dep_list[5], {
    image: "docker.io/hello-world:latest@sha256:1234567890abcdef",
  });
  assert.deepStrictEqual(dep_list[6], {
    image: "docker.io/hello-world:latest",
  });
});

function dockerfileFactProperties(file) {
  const list = parseContainerFile(
    readFileSync(`./test/data/dockerfile-facts/${file}`, {
      encoding: "utf-8",
    }),
  );
  const entry = list.find((candidate) => candidate.properties?.length);
  return {
    list,
    properties: Object.fromEntries(
      (entry?.properties || []).map((property) => [
        property.name,
        property.value,
      ]),
    ),
  };
}

it("reports the final stage USER and grants in a multi-stage dockerfile", () => {
  const { list, properties } = dockerfileFactProperties(
    "multistage.dockerfile",
  );
  assert.deepStrictEqual(list, [
    {
      image: "alpine:3.20",
      properties: [
        { name: "cdx:dockerfile:finalUser", value: "1000" },
        { name: "cdx:dockerfile:finalUserLine", value: "5" },
        { name: "cdx:dockerfile:grantsSetuid", value: "true" },
        { name: "cdx:dockerfile:grantsSetuidLine", value: "6" },
      ],
    },
  ]);
  assert.deepStrictEqual(properties["cdx:dockerfile:finalUser"], "1000");
});

it("inherits the USER of a previous stage and leaves finalUser absent when unset", () => {
  const inherited = dockerfileFactProperties("inherit.dockerfile");
  assert.deepStrictEqual(inherited.properties, {
    "cdx:dockerfile:finalUser": "root",
    "cdx:dockerfile:finalUserLine": "2",
  });
  const noUser = dockerfileFactProperties("no-user.dockerfile");
  assert.deepStrictEqual(noUser.list, [{ image: "alpine:3.20" }]);
  assert.deepStrictEqual(noUser.properties, {});
});

it("resolves USER build arguments and reports unresolved values as unknown", () => {
  assert.deepStrictEqual(
    dockerfileFactProperties("arg-user.dockerfile").properties,
    {
      "cdx:dockerfile:finalUser": "appuser",
      "cdx:dockerfile:finalUserLine": "4",
    },
  );
  assert.deepStrictEqual(
    dockerfileFactProperties("arg-default-user.dockerfile").properties,
    {
      "cdx:dockerfile:finalUser": "app",
      "cdx:dockerfile:finalUserLine": "2",
    },
  );
  assert.deepStrictEqual(
    dockerfileFactProperties("arg-unresolved-user.dockerfile").properties,
    {
      "cdx:dockerfile:finalUser": "unknown",
      "cdx:dockerfile:finalUserLine": "2",
    },
  );
});

it("keeps global build arguments out of a stage that does not redeclare them", () => {
  assert.deepStrictEqual(
    dockerfileFactProperties("arg-scope-user.dockerfile").properties,
    {
      "cdx:dockerfile:finalUser": "unknown",
      "cdx:dockerfile:finalUserLine": "3",
    },
  );
  assert.deepStrictEqual(
    dockerfileFactProperties("arg-scope-from.dockerfile").list,
    [
      {
        image: "alpine:1.0",
        properties: [
          { name: "cdx:dockerfile:finalUser", value: "app" },
          { name: "cdx:dockerfile:finalUserLine", value: "5" },
        ],
      },
    ],
  );
});

it("collects RUN mount, security, network, and device flags across continuations", () => {
  const { properties } = dockerfileFactProperties("run-flags.dockerfile");
  assert.deepStrictEqual(properties, {
    "cdx:dockerfile:finalUser": "app",
    "cdx:dockerfile:finalUserLine": "2",
    "cdx:dockerfile:insecureRun": "true",
    "cdx:dockerfile:insecureRunLine": "3",
    "cdx:dockerfile:mountTypes": "bind,cache",
    "cdx:dockerfile:mountTypesLine": "3",
    "cdx:dockerfile:networkModes": "host,none",
    "cdx:dockerfile:networkModesLine": "3",
    "cdx:dockerfile:devices": "/dev/fuse",
    "cdx:dockerfile:devicesLine": "3",
  });
});

it("detects setuid grants from setcap, chmod, install, and the JSON exec form", () => {
  for (const file of [
    "grant-setcap.dockerfile",
    "grant-chmod.dockerfile",
    "grant-install.dockerfile",
    "grant-json.dockerfile",
    "grant-shell-sh-c.dockerfile",
    "grant-busybox.dockerfile",
    "grant-pipe-sh.dockerfile",
  ]) {
    const { properties } = dockerfileFactProperties(file);
    assert.deepStrictEqual(
      properties["cdx:dockerfile:grantsSetuid"],
      "true",
      file,
    );
    assert.deepStrictEqual(
      properties["cdx:dockerfile:grantsSetuidLine"],
      "3",
      file,
    );
    assert.deepStrictEqual(properties["cdx:dockerfile:finalUser"], "app", file);
  }
});

it("detects grants in an executed RUN heredoc but not in a COPY heredoc", () => {
  assert.deepStrictEqual(
    dockerfileFactProperties("grant-run-heredoc.dockerfile").properties,
    {
      "cdx:dockerfile:finalUser": "app",
      "cdx:dockerfile:finalUserLine": "5",
      "cdx:dockerfile:grantsSetuid": "true",
      "cdx:dockerfile:grantsSetuidLine": "2",
    },
  );
  assert.deepStrictEqual(
    dockerfileFactProperties("negative-copy-heredoc.dockerfile").properties,
    {
      "cdx:dockerfile:finalUser": "app",
      "cdx:dockerfile:finalUserLine": "2",
    },
  );
  assert.deepStrictEqual(
    parseContainerFile(
      [
        "FROM alpine:3.20",
        "USER app",
        "RUN sh <<EOF",
        "chmod u+s /usr/bin/app",
        "EOF",
      ].join("\n"),
    ),
    [
      {
        image: "alpine:3.20",
        properties: [
          { name: "cdx:dockerfile:finalUser", value: "app" },
          { name: "cdx:dockerfile:finalUserLine", value: "2" },
          { name: "cdx:dockerfile:grantsSetuid", value: "true" },
          { name: "cdx:dockerfile:grantsSetuidLine", value: "3" },
        ],
      },
    ],
  );
});

it("does not treat quoted, commented, non-executed heredoc, or package-install text as grants", () => {
  const { properties } = dockerfileFactProperties("negative-grants.dockerfile");
  assert.deepStrictEqual(properties, {
    "cdx:dockerfile:finalUser": "app",
    "cdx:dockerfile:finalUserLine": "2",
  });
  const heredocList = parseContainerFile(
    [
      "FROM alpine:3.20",
      "RUN cat > /tmp/notes.txt <<EOF",
      "chmod u+s /usr/bin/app",
      "USER root",
      "EOF",
      "USER app",
    ].join("\n"),
  );
  assert.deepStrictEqual(heredocList, [
    {
      image: "alpine:3.20",
      properties: [
        { name: "cdx:dockerfile:finalUser", value: "app" },
        { name: "cdx:dockerfile:finalUserLine", value: "6" },
      ],
    },
  ]);
  assert.deepStrictEqual(
    parseContainerFile(
      "FROM alpine:3.20\nRUN chmod --reference=/etc/passwd u+s /usr/bin/app\n",
    ),
    [{ image: "alpine:3.20" }],
  );
  // The continuation joins the lines before the shell runs, so the comment
  // swallows the chmod text and the shell never executes it.
  assert.deepStrictEqual(
    parseContainerFile(
      [
        "FROM alpine:3.20",
        "USER app",
        "RUN echo hi # comment \\",
        "    && chmod u+s /usr/bin/app",
      ].join("\n"),
    ),
    [
      {
        image: "alpine:3.20",
        properties: [
          { name: "cdx:dockerfile:finalUser", value: "app" },
          { name: "cdx:dockerfile:finalUserLine", value: "2" },
        ],
      },
    ],
  );
});

it("handles FROM --platform and the backtick escape directive", () => {
  const platform = dockerfileFactProperties("platform.dockerfile");
  assert.deepStrictEqual(platform.list[0].image, "alpine:3.20");
  assert.deepStrictEqual(platform.properties, {
    "cdx:dockerfile:finalUser": "app",
    "cdx:dockerfile:finalUserLine": "2",
  });
  const backtick = dockerfileFactProperties("backtick-escape.dockerfile");
  assert.deepStrictEqual(backtick.properties, {
    "cdx:dockerfile:finalUser": "app",
    "cdx:dockerfile:finalUserLine": "3",
    "cdx:dockerfile:grantsSetuid": "true",
    "cdx:dockerfile:grantsSetuidLine": "4",
  });
});

it("does not continue a line on a doubled escape character", () => {
  const propertiesOf = (lines) => {
    const [entry] = parseContainerFile(lines.join("\n"));
    return Object.fromEntries(
      (entry.properties || []).map((property) => [
        property.name,
        property.value,
      ]),
    );
  };
  // A doubled trailing backslash is a literal, so USER stands alone.
  assert.deepStrictEqual(
    propertiesOf(["FROM alpine:3.20", "RUN echo a\\\\", "USER nobody"]),
    {
      "cdx:dockerfile:finalUser": "nobody",
      "cdx:dockerfile:finalUserLine": "3",
    },
  );
  // The following RUN is a real instruction and its grant is recorded.
  assert.deepStrictEqual(
    propertiesOf([
      "FROM alpine:3.20",
      "RUN echo ok \\\\",
      "RUN chmod u+s /bin/sh",
    ]),
    {
      "cdx:dockerfile:grantsSetuid": "true",
      "cdx:dockerfile:grantsSetuidLine": "3",
    },
  );
  // The same parity rule applies to a backtick escape directive.
  assert.deepStrictEqual(
    propertiesOf([
      "# escape=`",
      "FROM alpine:3.20",
      "RUN echo ok ``",
      "USER nobody",
    ]),
    {
      "cdx:dockerfile:finalUser": "nobody",
      "cdx:dockerfile:finalUserLine": "4",
    },
  );
  // A single trailing escape still continues the line, skipping comments.
  assert.deepStrictEqual(
    propertiesOf([
      "FROM alpine:3.20",
      "USER svc",
      "RUN echo a \\",
      "# a comment inside a continuation",
      "  && chmod u+s /bin/sh",
    ]),
    {
      "cdx:dockerfile:finalUser": "svc",
      "cdx:dockerfile:finalUserLine": "2",
      "cdx:dockerfile:grantsSetuid": "true",
      "cdx:dockerfile:grantsSetuidLine": "3",
    },
  );
});

it("lets ENV override an ARG of the same name when expanding USER", () => {
  // biome-ignore-start lint/suspicious/noTemplateCurlyInString: literal variable references in USER lines
  const propertiesOf = (lines) => {
    const [entry] = parseContainerFile(lines.join("\n"));
    return Object.fromEntries(
      (entry.properties || []).map((property) => [
        property.name,
        property.value,
      ]),
    );
  };
  assert.strictEqual(
    propertiesOf([
      "FROM alpine:3.20",
      "ARG U=builduser",
      "ENV U=appuser",
      "USER ${U}",
    ])["cdx:dockerfile:finalUser"],
    "appuser",
  );
  assert.strictEqual(
    propertiesOf([
      "FROM alpine:3.20",
      "ARG U=nobody",
      "ENV U=root",
      "USER ${U}",
    ])["cdx:dockerfile:finalUser"],
    "root",
  );
  // biome-ignore-end lint/suspicious/noTemplateCurlyInString: literal variable references in USER lines
});

it("detects grants in condition slots and in shell here-strings", () => {
  const grantsOf = (runLine) => {
    const [entry] = parseContainerFile(
      ["FROM alpine:3.20", runLine].join("\n"),
    );
    const properties = Object.fromEntries(
      (entry.properties || []).map((property) => [
        property.name,
        property.value,
      ]),
    );
    return properties["cdx:dockerfile:grantsSetuid"];
  };
  for (const runLine of [
    "RUN if chmod u+s /bin/sh; then echo ok; fi",
    "RUN while chmod u+s /bin/sh; do break; done",
    "RUN until chmod u+s /bin/sh; do break; done",
    "RUN bash <<< 'chmod u+s /bin/sh'",
    "RUN sh -s <<< 'setcap cap_net_raw+ep /usr/bin/app'",
  ]) {
    assert.strictEqual(grantsOf(runLine), "true", runLine);
  }
  // A here-string into a non-shell command is only printed, not executed.
  assert.strictEqual(grantsOf("RUN cat <<< 'chmod u+s /bin/sh'"), undefined);
});

it("bounds chained ARG substitution in containerfiles / dockerfiles", () => {
  const chain = (levels) => {
    const lines = ["ARG a0=0123456789abcdef"];
    for (let i = 1; i <= levels; i++) {
      lines.push(`ARG a${i}=\${a${i - 1}}\${a${i - 1}}`);
    }
    lines.push(`FROM app:\${a${levels}}`, "FROM hello-world");
    return lines.join("\n");
  };
  // A short chain still resolves
  assert.deepStrictEqual(parseContainerFile(chain(2)), [
    { image: `app:${"0123456789abcdef".repeat(4)}` },
    { image: "hello-world" },
  ]);
  // Each level doubles the value. The image is skipped as unresolved
  assert.deepStrictEqual(parseContainerFile(chain(40)), [
    { image: "hello-world" },
  ]);
});

it("logs a Dockerfile statement and an OpenAPI server URL that were dropped for their length", async () => {
  const messages = [];
  const { parseContainerFile: parseContainer, parseOpenapiSpecData: parseApi } =
    await esmock("./parsers-misc.js", {
      "../core/logger.js": {
        thoughtLog: (message) => messages.push(String(message)),
      },
    });
  const lines = ["ARG a0=0123456789abcdef"];
  for (let i = 1; i <= 40; i++) {
    lines.push(`ARG a${i}=\${a${i - 1}}\${a${i - 1}}`);
  }
  lines.push("FROM app:$" + "{a40}", "FROM hello-world");
  parseContainer(lines.join("\n"));
  assert.ok(
    messages.some((message) => message.includes("Dockerfile statement")),
    messages.join("\n"),
  );
  parseApi(
    JSON.stringify({
      openapi: "3.0.0",
      info: { title: "Billing API", version: "1.0" },
      servers: [{ url: `https://example.com/${"a".repeat(3000)}` }],
      paths: { "/invoices": {} },
    }),
  );
  assert.ok(
    messages.some((message) => message.includes("OpenAPI server URL")),
    messages.join("\n"),
  );
});

it("parse bitbucket-pipelines", () => {
  const dep_list = parseBitbucketPipelinesFile(
    readFileSync("./test/data/bitbucket-pipelines.yml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 5);
  assert.deepStrictEqual(dep_list[0], {
    image: "node:16",
  });
  assert.deepStrictEqual(dep_list[1], {
    image: "node:18",
  });
  assert.deepStrictEqual(dep_list[2], {
    image: "some.private.org/docker/library/node:20",
  });
  assert.deepStrictEqual(dep_list[3], {
    image: "atlassian/aws/s3-deploy:0.2.2",
  });
  assert.deepStrictEqual(dep_list[4], {
    image: "some.private.org/docker/library/some-pipe:1.0.0",
  });
});

it("parse cloudbuild data", () => {
  assert.deepStrictEqual(parseCloudBuildData(null), []);
  const dep_list = parseCloudBuildData(
    readFileSync("./test/data/cloudbuild.yaml", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 1);
  assert.deepStrictEqual(dep_list[0], {
    group: "gcr.io/k8s-skaffold",
    name: "skaffold",
    version: "v2.0.1",
  });
});

it("parse privado files", () => {
  const servList = parsePrivadoFile("./test/data/privado.json");
  assert.deepStrictEqual(servList.length, 1);
  assert.deepStrictEqual(servList[0].data.length, 11);
  assert.deepStrictEqual(servList[0].endpoints.length, 17);
  assert.deepStrictEqual(servList[0].properties.length, 5);
});

it("parse openapi spec files", () => {
  let aservice = parseOpenapiSpecData(
    readFileSync("./test/data/openapi/openapi-spec.json", {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(aservice.length, 1);
  assert.deepStrictEqual(aservice[0], {
    "bom-ref": "urn:service:OWASP-crAPI-API:1-oas3",
    name: "OWASP-crAPI-API",
    description: "",
    version: "1-oas3",
    endpoints: [
      "http://localhost:8888/identity/api/auth/signup",
      "http://localhost:8888/identity/api/auth/login",
      "http://localhost:8888/identity/api/auth/forget-password",
      "http://localhost:8888/identity/api/auth/v3/check-otp",
      "http://localhost:8888/identity/api/auth/v2/check-otp",
      "http://localhost:8888/identity/api/auth/v4.0/user/login-with-token",
      "http://localhost:8888/identity/api/auth/v2.7/user/login-with-token",
      "http://localhost:8888/identity/api/v2/user/reset-password",
      "http://localhost:8888/identity/api/v2/user/change-email",
      "http://localhost:8888/identity/api/v2/user/verify-email-token",
      "http://localhost:8888/identity/api/v2/user/dashboard",
      "http://localhost:8888/identity/api/v2/user/pictures",
      "http://localhost:8888/identity/api/v2/user/videos",
      "http://localhost:8888/identity/api/v2/user/videos/{video_id}",
      "http://localhost:8888/identity/api/v2/user/videos/convert_video",
      "http://localhost:8888/identity/api/v2/admin/videos/{video_id}",
      "http://localhost:8888/identity/api/v2/vehicle/vehicles",
      "http://localhost:8888/identity/api/v2/vehicle/add_vehicle",
      "http://localhost:8888/identity/api/v2/vehicle/{vehicleId}/location",
      "http://localhost:8888/identity/api/v2/vehicle/resend_email",
      "http://localhost:8888/community/api/v2/community/posts/{postId}",
      "http://localhost:8888/community/api/v2/community/posts",
      "http://localhost:8888/community/api/v2/community/posts/{postId}/comment",
      "http://localhost:8888/community/api/v2/community/posts/recent",
      "http://localhost:8888/community/api/v2/coupon/new-coupon",
      "http://localhost:8888/community/api/v2/coupon/validate-coupon",
      "http://localhost:8888/workshop/api/shop/products",
      "http://localhost:8888/workshop/api/shop/orders",
      "http://localhost:8888/workshop/api/shop/orders/{order_id}",
      "http://localhost:8888/workshop/api/shop/orders/all",
      "http://localhost:8888/workshop/api/shop/orders/return_order",
      "http://localhost:8888/workshop/api/shop/apply_coupon",
      "http://localhost:8888/workshop/api/shop/return_qr_code",
      "http://localhost:8888/workshop/api/mechanic/",
      "http://localhost:8888/workshop/api/merchant/contact_mechanic",
      "http://localhost:8888/workshop/api/mechanic/receive_report",
      "http://localhost:8888/workshop/api/mechanic/mechanic_report",
      "http://localhost:8888/workshop/api/mechanic/service_requests",
      "http://localhost:8888/workshop/api/mechanic/signup",
    ],
    authenticated: true,
  });
  aservice = parseOpenapiSpecData(
    readFileSync("./test/data/openapi/openapi-oai.yaml", {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(aservice.length, 1);
  assert.deepStrictEqual(aservice[0], {
    "bom-ref": "urn:service:OpenAI-API:1.1.0",
    name: "OpenAI-API",
    description: "",
    version: "1.1.0",
    endpoints: [
      "https://api.openai.com/v1/engines",
      "https://api.openai.com/v1/engines/{engine_id}",
      "https://api.openai.com/v1/completions",
      "https://api.openai.com/v1/edits",
      "https://api.openai.com/v1/images/generations",
      "https://api.openai.com/v1/images/edits",
      "https://api.openai.com/v1/images/variations",
      "https://api.openai.com/v1/embeddings",
      "https://api.openai.com/v1/engines/{engine_id}/search",
      "https://api.openai.com/v1/files",
      "https://api.openai.com/v1/files/{file_id}",
      "https://api.openai.com/v1/files/{file_id}/content",
      "https://api.openai.com/v1/answers",
      "https://api.openai.com/v1/classifications",
      "https://api.openai.com/v1/fine-tunes",
      "https://api.openai.com/v1/fine-tunes/{fine_tune_id}",
      "https://api.openai.com/v1/fine-tunes/{fine_tune_id}/cancel",
      "https://api.openai.com/v1/fine-tunes/{fine_tune_id}/events",
      "https://api.openai.com/v1/models",
      "https://api.openai.com/v1/models/{model}",
      "https://api.openai.com/v1/moderations",
    ],
    authenticated: false,
  });
});

it("openapi endpoints do not repeat an oversized or non-string server URL", () => {
  const endpointsFor = (url) =>
    parseOpenapiSpecData(
      JSON.stringify({
        openapi: "3.0.0",
        info: { title: "Billing API", version: "1.0" },
        servers: [{ url }],
        paths: { "/invoices": {}, "/payments": {} },
      }),
    )[0].endpoints;
  const longestUrl = `https://example.com/${"a".repeat(2028)}`;
  assert.deepStrictEqual(endpointsFor(longestUrl), [
    `${longestUrl}/invoices`,
    `${longestUrl}/payments`,
  ]);
  for (const url of [`${longestUrl}a`, 42, { href: "https://example.com" }]) {
    assert.deepStrictEqual(endpointsFor(url), ["/invoices", "/payments"]);
  }
});

it("parse swift deps files", () => {
  assert.deepStrictEqual(
    parseSwiftJsonTree(null, "./test/data/swift-deps.json"),
    {},
  );
  let retData = parseSwiftJsonTree(
    readFileSync("./test/data/swift-deps.json", { encoding: "utf-8" }),
    "./test/data/swift-deps.json",
  );
  assert.deepStrictEqual(retData.rootList.length, 1);
  assert.deepStrictEqual(retData.pkgList.length, 5);
  // A local swift package has no remote URL and therefore no swift namespace,
  // so no valid purl can be built. The `purl` field must be absent rather than
  // holding the bare name — CycloneDX requires it to be a real Package URL.
  assert.deepStrictEqual("purl" in retData.rootList[0], false);
  assert.deepStrictEqual(retData.rootList[0], {
    name: "swift-markdown",
    group: "",
    type: "application",
    version: "unspecified",
    properties: [
      {
        name: "internal:SrcPath",
        value: "/Volumes/Work/sandbox/swift-markdown",
      },
      { name: "internal:SrcFile", value: "./test/data/swift-deps.json" },
    ],
    "bom-ref": "swift-markdown",
  });
  assert.deepStrictEqual(retData.pkgList[1], {
    "bom-ref": "pkg:swift/github.com/apple/swift-cmark@unspecified",
    group: "github.com/apple",
    name: "swift-cmark",
    properties: [
      {
        name: "cdx:swift:packageName",
        value: "cmark-gfm",
      },
    ],
    purl: "pkg:swift/github.com/apple/swift-cmark@unspecified",
    repository: {
      url: "https://github.com/apple/swift-cmark.git",
    },
    version: "unspecified",
  });
  assert.deepStrictEqual(retData.dependenciesList.length, 5);
  assert.deepStrictEqual(retData.dependenciesList[0], {
    ref: "pkg:swift/github.com/apple/swift-cmark@unspecified",
    dependsOn: [],
  });
  assert.deepStrictEqual(
    retData.dependenciesList[retData.dependenciesList.length - 1],
    {
      ref: "swift-markdown",
      dependsOn: [
        "pkg:swift/github.com/apple/swift-argument-parser@1.0.3",
        "pkg:swift/github.com/apple/swift-cmark@unspecified",
        "pkg:swift/github.com/apple/swift-docc-plugin@1.1.0",
      ],
    },
  );
  retData = parseSwiftJsonTree(
    readFileSync("./test/data/swift-deps1.json", { encoding: "utf-8" }),
    "./test/data/swift-deps.json",
  );
  assert.deepStrictEqual(retData.rootList.length, 1);
  assert.deepStrictEqual(retData.pkgList.length, 5);
  // Local swift package: no namespace, so no purl. See the swift-markdown case.
  assert.deepStrictEqual("purl" in retData.rootList[0], false);
  assert.deepStrictEqual(retData.rootList[0], {
    name: "swift-certificates",
    group: "",
    version: "unspecified",
    type: "application",
    properties: [
      {
        name: "internal:SrcPath",
        value: "/Volumes/Work/sandbox/swift-certificates",
      },
      { name: "internal:SrcFile", value: "./test/data/swift-deps.json" },
    ],
    "bom-ref": "swift-certificates",
  });
  assert.deepStrictEqual(retData.pkgList[1], {
    "bom-ref": "pkg:swift/github.com/apple/swift-crypto@2.4.0",
    group: "github.com/apple",
    name: "swift-crypto",
    purl: "pkg:swift/github.com/apple/swift-crypto@2.4.0",
    repository: {
      url: "https://github.com/apple/swift-crypto.git",
    },
    version: "2.4.0",
  });
  assert.deepStrictEqual(retData.dependenciesList, [
    {
      ref: "pkg:swift/github.com/apple/swift-docc-symbolkit@1.0.0",
      dependsOn: [],
    },
    {
      ref: "pkg:swift/github.com/apple/swift-docc-plugin@1.1.0",
      dependsOn: ["pkg:swift/github.com/apple/swift-docc-symbolkit@1.0.0"],
    },
    {
      ref: "pkg:swift/github.com/apple/swift-asn1@0.7.0",
      dependsOn: ["pkg:swift/github.com/apple/swift-docc-plugin@1.1.0"],
    },
    {
      ref: "pkg:swift/github.com/apple/swift-crypto@2.4.0",
      dependsOn: ["pkg:swift/github.com/apple/swift-asn1@0.7.0"],
    },
    {
      ref: "swift-certificates",
      dependsOn: ["pkg:swift/github.com/apple/swift-crypto@2.4.0"],
    },
  ]);
  let pkgList = parseSwiftResolved("./test/data/Package.resolved");
  assert.deepStrictEqual(pkgList.length, 6);
  assert.deepStrictEqual(pkgList[0], {
    name: "swift-argument-parser",
    group: "github.com/apple",
    version: "1.0.3",
    purl: "pkg:swift/github.com/apple/swift-argument-parser@1.0.3",
    properties: [
      { name: "internal:SrcFile", value: "./test/data/Package.resolved" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/Package.resolved",
          },
        ],
      },
    },
    "bom-ref": "pkg:swift/github.com/apple/swift-argument-parser@1.0.3",
    repository: { url: "https://github.com/apple/swift-argument-parser" },
  });
  pkgList = parseSwiftResolved("./test/data/Package2.resolved");
  assert.deepStrictEqual(pkgList.length, 7);
  assert.deepStrictEqual(pkgList[0], {
    name: "swift-argument-parser",
    group: "github.com/apple",
    version: "1.2.2",
    purl: "pkg:swift/github.com/apple/swift-argument-parser@1.2.2",
    properties: [
      { name: "internal:SrcFile", value: "./test/data/Package2.resolved" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/Package2.resolved",
          },
        ],
      },
    },
    "bom-ref": "pkg:swift/github.com/apple/swift-argument-parser@1.2.2",
    repository: { url: "https://github.com/apple/swift-argument-parser.git" },
  });
  assert.deepStrictEqual(pkgList[4], {
    name: "swift-http-server",
    group: "github.com/swift",
    version: "0.7.4",
    purl: "pkg:swift/github.com/swift/swift-http-server@0.7.4",
    properties: [
      { name: "internal:SrcFile", value: "./test/data/Package2.resolved" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/Package2.resolved",
          },
        ],
      },
    },
    "bom-ref": "pkg:swift/github.com/swift/swift-http-server@0.7.4",
    repository: {
      url: "git@github.com:swift/swift-http-server.git",
    },
  });
  assert.deepStrictEqual(pkgList[5], {
    name: "swift-http-server",
    group: "bitbucket.org/swift",
    version: "0.7.4",
    purl: "pkg:swift/bitbucket.org/swift/swift-http-server@0.7.4",
    properties: [
      { name: "internal:SrcFile", value: "./test/data/Package2.resolved" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/Package2.resolved",
          },
        ],
      },
    },
    "bom-ref": "pkg:swift/bitbucket.org/swift/swift-http-server@0.7.4",
    repository: {
      url: "ssh://git@bitbucket.org:7999/swift/swift-http-server.git",
    },
  });
});

const readSwiftScopeFixture = (name) =>
  JSON.parse(
    readFileSync(`./test/data/swift-scope/${name}.json`, { encoding: "utf-8" }),
  );

it("classifySwiftDependencyScopes follows targets and the package graph", () => {
  // scope-lab: swift-collections reaches production only through the local
  // Core target, LocalKit is a path dependency, and swift-snapshot-testing is
  // used by a test-support library target (TestSupport) and the tests
  const scopes = classifySwiftDependencyScopes(
    readSwiftScopeFixture("dump-scope-lab"),
    readSwiftScopeFixture("tree-scope-lab"),
  );
  // The snapshot-testing packages, including what it pulls in, are test-only
  assert.deepStrictEqual(Array.from(scopes.optionalRefs).sort(), [
    "pkg:swift/github.com/pointfreeco/swift-custom-dump@1.7.3",
    "pkg:swift/github.com/pointfreeco/swift-snapshot-testing@1.19.6",
    "pkg:swift/github.com/pointfreeco/xctest-dynamic-overlay@1.13.1",
    "pkg:swift/github.com/swiftlang/swift-syntax@604.0.0",
  ]);
  assert.deepStrictEqual(Array.from(scopes.requiredRefs).sort(), [
    "LocalKit",
    "pkg:swift/github.com/apple/swift-argument-parser@1.8.2",
    "pkg:swift/github.com/apple/swift-collections@1.7.1",
  ]);
  // Names cover components whose Package.resolved purl differs from the graph
  assert.ok(scopes.optionalNames.has("swift-snapshot-testing"));
  assert.ok(scopes.requiredNames.has("swift-collections"));
  assert.ok(!scopes.optionalNames.has("swift-collections"));
});

it("collectSwiftProductionTargets follows products and target dependencies", () => {
  assert.deepStrictEqual(
    Array.from(
      collectSwiftProductionTargets(readSwiftScopeFixture("dump-scope-lab")),
    ).sort(),
    ["app", "core"],
  );
  // Library products, the executable, and what they depend on
  assert.deepStrictEqual(
    Array.from(
      collectSwiftProductionTargets(readSwiftScopeFixture("dump-Carthage")),
    ).sort(),
    ["carthage", "carthagekit", "xcdbld"],
  );
  assert.strictEqual(collectSwiftProductionTargets(undefined).size, 0);
});

it("classifySwiftDependencyScopes handles byName products of old manifests", () => {
  // Carthage (tools-version 4.2) references every product by name; only its
  // test targets use Quick and Nimble
  const dumpJson = readSwiftScopeFixture("dump-Carthage");
  // Without the dependency graph, the direct test-only packages are known
  const direct = classifySwiftDependencyScopes(dumpJson);
  assert.strictEqual(direct.optionalRefs.size, 0);
  assert.deepStrictEqual(Array.from(direct.optionalNames).sort(), [
    "nimble",
    "quick",
  ]);
  assert.ok(direct.requiredNames.has("reactiveswift"));
  // With the graph they stay required: ReactiveSwift, ReactiveTask, and
  // Commandant declare Quick and Nimble as package dependencies (manifests
  // older than 5.2 have no target-based resolution), so nothing proves that
  // the production packages do not need them
  const scopes = classifySwiftDependencyScopes(
    dumpJson,
    readSwiftScopeFixture("tree-Carthage"),
  );
  assert.strictEqual(scopes.optionalRefs.size, 0);
  assert.ok(scopes.requiredRefs.has("pkg:swift/github.com/Quick/Quick@2.2.1"));
  assert.ok(scopes.requiredNames.has("nimble"));
});

it("classifySwiftDependencyScopes stays conservative", () => {
  const tree = {
    name: "app",
    dependencies: [
      {
        identity: "swift-argument-parser",
        name: "swift-argument-parser",
        url: "https://github.com/apple/swift-argument-parser",
        version: "1.5.0",
        dependencies: [],
      },
      {
        identity: "yams",
        name: "Yams",
        url: "https://github.com/jpsim/Yams",
        version: "5.1.0",
        dependencies: [],
      },
    ],
  };
  // A production byName reference that names no local target and no package
  // cannot be attributed, so nothing is scoped optional
  let scopes = classifySwiftDependencyScopes(
    {
      name: "app",
      targets: [
        {
          name: "app",
          type: "executable",
          dependencies: [{ byName: ["SomeProduct", null] }],
        },
        {
          name: "appTests",
          type: "test",
          dependencies: [
            {
              product: ["ArgumentParser", "swift-argument-parser", null, null],
            },
          ],
        },
      ],
    },
    tree,
  );
  assert.strictEqual(scopes.optionalRefs.size, 0);
  // A package used by production and tests stays required, and a declared
  // package no target uses is not scoped optional
  scopes = classifySwiftDependencyScopes(
    {
      name: "app",
      targets: [
        {
          name: "app",
          type: "executable",
          dependencies: [
            {
              product: ["ArgumentParser", "swift-argument-parser", null, null],
            },
          ],
        },
        {
          name: "appTests",
          type: "test",
          dependencies: [
            { target: ["app", null] },
            {
              product: ["ArgumentParser", "swift-argument-parser", null, null],
            },
          ],
        },
      ],
    },
    tree,
  );
  assert.strictEqual(scopes.optionalRefs.size, 0);
  assert.deepStrictEqual(Array.from(scopes.requiredRefs).sort(), [
    "pkg:swift/github.com/apple/swift-argument-parser@1.5.0",
    "pkg:swift/github.com/jpsim/Yams@5.1.0",
  ]);
  // A package reachable from a production dependency stays required even when
  // the tests use it directly
  scopes = classifySwiftDependencyScopes(
    {
      name: "app",
      targets: [
        {
          name: "app",
          type: "executable",
          dependencies: [
            {
              product: ["ArgumentParser", "swift-argument-parser", null, null],
            },
          ],
        },
        {
          name: "appTests",
          type: "test",
          dependencies: [{ product: ["Yams", "yams", null, null] }],
        },
      ],
    },
    {
      name: "app",
      dependencies: [
        {
          ...tree.dependencies[0],
          dependencies: [tree.dependencies[1]],
        },
        tree.dependencies[1],
      ],
    },
  );
  assert.strictEqual(scopes.optionalRefs.size, 0);
  assert.deepStrictEqual(
    classifySwiftDependencyScopes(undefined, undefined).optionalRefs.size,
    0,
  );
  // The object form of the target type is accepted as well
  assert.strictEqual(isSwiftTestTarget({ type: "test" }), true);
  assert.strictEqual(isSwiftTestTarget({ type: "executable" }), false);
  assert.strictEqual(isSwiftTestTarget({ type: { test: true } }), true);
  assert.strictEqual(isSwiftTestTarget(undefined), false);
});

it("classifySwiftDependencyScopes scopes test-only plugins optional", () => {
  const dumpJson = {
    name: "app",
    targets: [
      {
        name: "app",
        type: "executable",
        dependencies: [
          { product: ["ArgumentParser", "swift-argument-parser", null, null] },
        ],
        pluginUsages: [{ plugin: ["SwiftLintBuildToolPlugin", "swiftlint"] }],
      },
      {
        name: "appTests",
        type: "test",
        dependencies: [{ target: ["app", null] }],
        pluginUsages: [
          { plugin: ["SnapshotPlugin", "snapshot-plugin"] },
          // A plugin of the root package itself names no package
          { plugin: ["LocalPlugin", null] },
        ],
      },
    ],
  };
  const tree = {
    name: "app",
    dependencies: [
      {
        identity: "swift-argument-parser",
        name: "swift-argument-parser",
        url: "https://github.com/apple/swift-argument-parser",
        version: "1.5.0",
        dependencies: [],
      },
      {
        identity: "swiftlint",
        name: "SwiftLint",
        url: "https://github.com/realm/SwiftLint",
        version: "0.57.0",
        dependencies: [],
      },
      {
        identity: "snapshot-plugin",
        name: "snapshot-plugin",
        url: "https://github.com/example/snapshot-plugin",
        version: "1.0.0",
        dependencies: [],
      },
    ],
  };
  const scopes = classifySwiftDependencyScopes(dumpJson, tree);
  assert.deepStrictEqual(Array.from(scopes.optionalRefs), [
    "pkg:swift/github.com/example/snapshot-plugin@1.0.0",
  ]);
  assert.deepStrictEqual(Array.from(scopes.requiredRefs).sort(), [
    "pkg:swift/github.com/apple/swift-argument-parser@1.5.0",
    "pkg:swift/github.com/realm/SwiftLint@0.57.0",
  ]);
  // Command output handed over as text is parsed
  const fromText = classifySwiftDependencyScopes(
    JSON.stringify(dumpJson),
    JSON.stringify(tree),
  );
  assert.deepStrictEqual(
    Array.from(fromText.optionalRefs),
    Array.from(scopes.optionalRefs),
  );
  assert.strictEqual(
    classifySwiftDependencyScopes("not json", "{").optionalRefs.size,
    0,
  );
});

it("parseDot tests", () => {
  const retMap = parseCmakeDotFile("./test/data/tslite.dot", "conan");
  assert.deepStrictEqual(retMap.parentComponent, {
    "bom-ref": "pkg:conan/tensorflow-lite",
    group: "",
    name: "tensorflow-lite",
    purl: "pkg:conan/tensorflow-lite",
    type: "application",
    version: "",
  });
  assert.deepStrictEqual(retMap.pkgList.length, 283);
  assert.deepStrictEqual(retMap.dependenciesList.length, 247);
});

it("parseCmakeLikeFile tests", () => {
  let retMap = parseCmakeLikeFile("./test/data/CMakeLists.txt", "conan");
  assert.deepStrictEqual(retMap.parentComponent, {
    "bom-ref": "pkg:conan/tensorflow-lite",
    group: "",
    name: "tensorflow-lite",
    purl: "pkg:conan/tensorflow-lite",
    type: "application",
    version: "",
  });
  retMap = parseCmakeLikeFile("./test/data/cmakes/CMakeLists.txt", "conan");
  assert.deepStrictEqual(retMap.parentComponent, {
    "bom-ref": "pkg:conan/mongo-c-driver",
    group: "",
    name: "mongo-c-driver",
    purl: "pkg:conan/mongo-c-driver",
    type: "application",
    version: "",
  });
  retMap = parseCmakeLikeFile(
    "./test/data/cmakes/CMakeLists-version.txt",
    "generic",
  );
  assert.deepStrictEqual(retMap.parentComponent, {
    "bom-ref": "pkg:generic/MyProject@2.1.3",
    group: "",
    name: "MyProject",
    purl: "pkg:generic/MyProject@2.1.3",
    type: "application",
    version: "2.1.3",
  });
  retMap = parseCmakeLikeFile(
    "./test/data/cmakes/CMakeLists-tpl.txt",
    "generic",
  );
  assert.deepStrictEqual(retMap.parentComponent, {
    "bom-ref": "pkg:generic/aurora-examples",
    group: "",
    name: "aurora-examples",
    purl: "pkg:generic/aurora-examples",
    type: "application",
    version: "",
  });
  retMap = parseCmakeLikeFile(
    "./test/data/cmakes/mongoc-config.cmake",
    "conan",
  );
  assert.deepStrictEqual(retMap.pkgList.length, 2);
  retMap = parseCmakeLikeFile("./test/data/meson.build", "conan");
  assert.deepStrictEqual(retMap.parentComponent, {
    "bom-ref": "pkg:conan/mtxclient@0.9.2",
    group: "",
    name: "mtxclient",
    purl: "pkg:conan/mtxclient@0.9.2",
    type: "application",
    version: "0.9.2",
  });
  assert.deepStrictEqual(retMap.pkgList.length, 7);
  retMap = parseCmakeLikeFile("./test/data/meson-1.build", "conan");
  assert.deepStrictEqual(retMap.parentComponent, {
    "bom-ref": "pkg:conan/abseil-cpp@20230125.1",
    group: "",
    name: "abseil-cpp",
    purl: "pkg:conan/abseil-cpp@20230125.1",
    type: "application",
    version: "20230125.1",
  });
  assert.deepStrictEqual(retMap.pkgList.length, 2);

  retMap = parseCmakeLikeFile(
    "./test/data/meson-empty-dependency.build",
    "conan",
  );
  assert.deepStrictEqual(retMap.parentComponent, {
    "bom-ref": "pkg:conan/empty-dep-test",
    group: "",
    name: "empty-dep-test",
    purl: "pkg:conan/empty-dep-test",
    type: "application",
    version: "",
  });
  assert.deepStrictEqual(retMap.pkgList.length, 1);
  assert.deepStrictEqual(retMap.pkgList[0].name, "threads");
});

it("parseCmakeLikeFile reads the parent name and version from a project() call", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-cmake-project-"));
  const parseContents = (contents) => {
    const cmakeListFile = join(dir, "CMakeLists.txt");
    writeFileSync(cmakeListFile, `${contents}\n`);
    return parseCmakeLikeFile(cmakeListFile, "generic");
  };
  try {
    // The project() call spans several lines.
    let retMap = parseContents(
      [
        "cmake_minimum_required(VERSION 3.15)",
        "project(MyProject",
        "    VERSION 2.1.3)",
      ].join("\n"),
    );
    assert.deepStrictEqual(retMap.parentComponent, {
      "bom-ref": "pkg:generic/MyProject@2.1.3",
      group: "",
      name: "MyProject",
      purl: "pkg:generic/MyProject@2.1.3",
      type: "application",
      version: "2.1.3",
    });
    // The same call on one line.
    retMap = parseContents("project(MyProject VERSION 2.1.3 LANGUAGES C CXX)");
    assert.deepStrictEqual(retMap.parentComponent, {
      "bom-ref": "pkg:generic/MyProject@2.1.3",
      group: "",
      name: "MyProject",
      purl: "pkg:generic/MyProject@2.1.3",
      type: "application",
      version: "2.1.3",
    });
    // Command names and keywords are case-insensitive.
    retMap = parseContents(
      ["PROJECT(Upper", "  version 1.0", "  LANGUAGES CXX", ")"].join("\n"),
    );
    assert.deepStrictEqual(retMap.parentComponent, {
      "bom-ref": "pkg:generic/Upper@1.0",
      group: "",
      name: "Upper",
      purl: "pkg:generic/Upper@1.0",
      type: "application",
      version: "1.0",
    });
    // A set() value is substituted into the version.
    retMap = parseContents(
      [
        "set(MY_VERSION 3.4.5)",
        "project(P",
        // biome-ignore lint/suspicious/noTemplateCurlyInString: CMake variable reference
        " VERSION ${MY_VERSION})",
      ].join("\n"),
    );
    assert.deepStrictEqual(retMap.parentComponent, {
      "bom-ref": "pkg:generic/P@3.4.5",
      group: "",
      name: "P",
      purl: "pkg:generic/P@3.4.5",
      type: "application",
      version: "3.4.5",
    });
    // A ${VAR} that no set() defines is left empty rather than emitted.
    retMap = parseContents(
      [
        "project(Q",
        // biome-ignore lint/suspicious/noTemplateCurlyInString: CMake variable reference
        " VERSION ${X})",
      ].join("\n"),
    );
    assert.deepStrictEqual(retMap.parentComponent, {
      "bom-ref": "pkg:generic/Q",
      group: "",
      name: "Q",
      purl: "pkg:generic/Q",
      type: "application",
      version: "",
    });
    // A comment between the arguments does not break the parse.
    retMap = parseContents(
      [
        "project(Commented",
        "  # the version follows the VERSION keyword",
        "  VERSION 5.6.7)",
      ].join("\n"),
    );
    assert.deepStrictEqual(retMap.parentComponent, {
      "bom-ref": "pkg:generic/Commented@5.6.7",
      group: "",
      name: "Commented",
      purl: "pkg:generic/Commented@5.6.7",
      type: "application",
      version: "5.6.7",
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("parseCmakeLikeFile find_package name tests", () => {
  const retMap = parseCmakeLikeFile(
    "./test/data/cmakes/find-package-names.cmake",
    "generic",
  );
  // ZLIB is a package name, PTHREADPOOL_LIB is the cache variable that
  // find_library writes to, and `${SOME_VARIABLE}` never resolves to a name.
  assert.deepStrictEqual(
    retMap.pkgList.map((pkg) => [pkg.name, pkg.version]),
    [
      ["zlib", ""],
      ["Boost", "1.54"],
      ["pthreadpool", ""],
    ],
  );
});

it("parseCmakeLikeFile parses find_dependency like find_package", () => {
  const retMap = parseCmakeLikeFile(
    "./test/data/cmakes/sundials-config.cmake",
    "generic",
  );
  // find_dependency forwards its arguments to find_package, so the first
  // argument is the package, a numeric second argument is the version, and no
  // version, component, search path or option after them becomes a component.
  assert.deepStrictEqual(
    retMap.pkgList.map((pkg) => [pkg.name, pkg.version]),
    [
      ["Kokkos", "4.1"],
      ["KokkosKernels", "4.1"],
      ["Caliper", ""],
      ["Adiak", ""],
      ["MPI", ""],
      ["PkgConfig", ""],
      ["SuiteSparse", ""],
    ],
  );
  assert.ok(!retMap.pkgList.some((pkg) => pkg.name === "kk_dir"));
  assert.ok(!retMap.pkgList.some((pkg) => pkg.name === "CXX"));
  assert.ok(!retMap.pkgList.some((pkg) => pkg.name === "some/dir"));
});

it("parseCmakeLikeFile survives empty quoted find arguments", () => {
  // An empty quoted PATHS value is not a package name.
  const retMap = parseCmakeLikeFile(
    "./test/data/cmakes/find-dependency-mwe.cmake",
    "generic",
  );
  assert.deepStrictEqual(
    retMap.pkgList.map((pkg) => pkg.purl),
    ["pkg:generic/KokkosKernels"],
  );
  // find_library and find_file judge their NAMES values on their content, so
  // a quoted empty name is skipped and the name after it is kept.
  const libMap = parseCmakeLikeFile(
    "./test/data/cmakes/find-library-empty-names.cmake",
    "generic",
  );
  assert.deepStrictEqual(
    libMap.pkgList.map((pkg) => pkg.purl),
    ["pkg:generic/foo"],
  );
  for (const pkg of [...retMap.pkgList, ...libMap.pkgList]) {
    assert.ok(pkg.purl.length);
    assert.doesNotThrow(() => parse(pkg.purl));
  }
});

it("parseCmakeLikeFile reads mixed-case commands and configure-time downloads", () => {
  const retMap = parseCmakeLikeFile(
    "./test/data/cmakes/fetch-deps/CMakeLists.txt",
    "generic",
  );
  assert.deepStrictEqual(
    retMap.parentComponent.purl,
    "pkg:generic/fetchdemo@0.3.0",
  );
  const byName = Object.fromEntries(retMap.pkgList.map((p) => [p.name, p]));
  // find_package(fmt) names the package CPMAddPackage fetches: one component
  assert.deepStrictEqual(
    retMap.pkgList.map((p) => [p.name, p.purl]),
    [
      ["googletest", "pkg:github/google/googletest@v1.14.0"],
      ["json", "pkg:github/nlohmann/json@v3.11.3"],
      [
        "libfoo",
        "pkg:generic/libfoo?download_url=https:%2F%2Fdownloads.example.org%2Flibfoo-2.1.tar.gz",
      ],
      ["fmt", "pkg:github/fmtlib/fmt@10.2.1"],
      ["zlib", "pkg:generic/zlib"],
      ["foo", "pkg:generic/foo"],
    ],
  );
  assert.deepStrictEqual(byName.json.hashes, [
    {
      alg: "SHA-256",
      content:
        "0d8ef5af7f9794e3263480193c491549b2ba6cc74bb018906202ada498a79406",
    },
  ]);
  // the query string (a token here) never reaches the BOM
  assert.ok(!JSON.stringify(byName.libfoo).includes("SECRET"));
  // a SHA512 that is not 128 hex digits is not a hash
  assert.strictEqual(byName.libfoo.hashes, undefined);
  assert.deepStrictEqual(byName.googletest.properties, [
    { name: "cdx:cmake:depKind", value: "fetch" },
    { name: "cdx:cmake:resolvedVia", value: "cmake-lists" },
  ]);
  assert.deepStrictEqual(byName.libfoo.properties[0], {
    name: "cdx:cmake:depKind",
    value: "external-project",
  });
  assert.deepStrictEqual(byName.fmt.properties[0], {
    name: "cdx:cmake:depKind",
    value: "cpm",
  });
});

it("parseCmakeLikeFile keeps a CPM download URL query string out of an inferred name", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-cmake-cpm-"));
  try {
    const file = join(dir, "CMakeLists.txt");
    writeFileSync(
      file,
      [
        'CPMAddPackage(URL "https://packages.example.com/acme/gadget-2.0.0.tar.gz?private_token=SECRET" VERSION 2.0.0)',
        'CPMAddPackage("https://packages.example.com/acme/sprocket-3.0.0.tar.gz?private_token=SECRET")',
      ].join("\n"),
    );
    const retMap = parseCmakeLikeFile(file, "generic");
    assert.deepStrictEqual(
      retMap.pkgList.map((p) => [p.name, p.purl]),
      [
        [
          "gadget-2.0.0.tar.gz",
          "pkg:generic/gadget-2.0.0.tar.gz@2.0.0?download_url=https:%2F%2Fpackages.example.com%2Facme%2Fgadget-2.0.0.tar.gz",
        ],
        [
          "sprocket-3.0.0.tar.gz",
          "pkg:generic/packages.example.com/acme/sprocket-3.0.0.tar.gz?vcs_url=https:%2F%2Fpackages.example.com%2Facme%2Fsprocket-3.0.0.tar.gz",
        ],
      ],
    );
    assert.ok(!JSON.stringify(retMap.pkgList).includes("SECRET"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("parseCmakeLikeFile records a WrapDB match under namespaced properties", () => {
  const retMap = parseCmakeLikeFile(
    "./test/data/cmakes/fetch-deps/CMakeLists.txt",
    "generic",
  );
  const zlib = retMap.pkgList.find((p) => p.name === "zlib");
  assert.deepStrictEqual(
    zlib.properties.map((p) => p.name),
    [
      "cdx:meson:wrapdb:wrap",
      "cdx:meson:wrapdb:latestVersion",
      "internal:PkgProvides",
    ],
  );
  // the release archive and its hash describe the wrap, not the component
  assert.strictEqual(zlib.hashes, undefined);
  assert.strictEqual(zlib.externalReferences[0].type, "distribution");
  assert.strictEqual(zlib.externalReferences[0].hashes[0].alg, "SHA-256");
});

it("parseCmakeLikeFile reads an ExternalProject archive and an upper-case project", () => {
  const retMap = parseCmakeLikeFile(
    "./test/data/cmakes/DownloadPThreadPool.cmake",
    "generic",
  );
  assert.deepStrictEqual(retMap.parentComponent.name, "pthreadpool-download");
  assert.deepStrictEqual(retMap.pkgList.length, 1);
  assert.deepStrictEqual(
    retMap.pkgList[0].purl,
    "pkg:github/maratyszcza/pthreadpool@4fe0e1e183925bf8cfa6aae24237e724a96479b8",
  );
  assert.deepStrictEqual(retMap.pkgList[0].hashes[0].alg, "SHA-256");
});

it("parseCmakeLikeFile expands the set() values a later project() line refers to", () => {
  const cmakeDir = mkdtempSync(join(tmpdir(), "cdxgen-cmake-project-"));
  const cmakeFile = join(cmakeDir, "CMakeLists.txt");
  try {
    writeFileSync(
      cmakeFile,
      [
        "set(APP_NAME demo)",
        "set(APP_MAJOR 1)",
        // biome-ignore lint/suspicious/noTemplateCurlyInString: CMake variable references
        "set(APP_VERSION ${APP_MAJOR}.2)",
        // biome-ignore lint/suspicious/noTemplateCurlyInString: CMake variable references
        "project(${UNKNOWN_NAME})",
        // biome-ignore lint/suspicious/noTemplateCurlyInString: CMake variable references
        "project(${APP_NAME} VERSION ${APP_VERSION})",
        "project(later VERSION 9.9)",
        "",
      ].join("\n"),
    );
    const retMap = parseCmakeLikeFile(cmakeFile, "generic");
    assert.deepStrictEqual(retMap.parentComponent.purl, "pkg:generic/demo@1.2");
  } finally {
    rmSync(cmakeDir, { recursive: true, force: true });
  }
});

it("parseCmakeLikeFile rejects project() lines without a name in linear time", () => {
  const count = 8000;
  const projects = (line) => `${line}\n`.repeat(count);
  const cmakeDir = mkdtempSync(join(tmpdir(), "cdxgen-cmake-redos-"));
  // meson.build takes the same path without the configure-time download scan
  const cmakeFile = join(cmakeDir, "meson.build");
  try {
    for (const pathological of [
      // Every set() variable used to be tried on every project() line
      // (~10 s for these 200 KB).
      // biome-ignore lint/suspicious/noTemplateCurlyInString: CMake variable references
      `${Array.from({ length: count }, (_, i) => `set(v${i} x)`).join("\n")}\n${projects("project(${})")}`,
      // A long value that holds no name is not copied into every line either.
      // biome-ignore lint/suspicious/noTemplateCurlyInString: CMake variable references
      `set(A ${"a,".repeat(count * 6)})\n${projects("project(${A}")}`,
    ]) {
      writeFileSync(cmakeFile, pathological);
      const retMap = parseCmakeLikeFile(cmakeFile, "generic");
      assert.deepStrictEqual(retMap.parentComponent, {});
    }
  } finally {
    rmSync(cmakeDir, { recursive: true, force: true });
  }
});

it("parseCUsageSlice reads every well-formed slice around malformed ones", () => {
  const usageData = parseCUsageSlice({
    objectSlices: [
      { fileName: "src/a.c", fullName: "process_record", code: "", usages: [] },
      // an include slice without a file name used to throw and end the walk
      { fullName: "zlib.h", code: "#include <zlib.h>", usages: [] },
      { fullName: "nocode", usages: [] },
      null,
      {
        fileName: "zlib.h",
        fullName: "zlib_user",
        code: "",
        usages: [
          {
            invokedCalls: [
              { resolvedMethod: "deflate" },
              { resolvedMethod: undefined },
              { resolvedMethod: "s->field" },
            ],
          },
        ],
      },
      { fileName: "src/b.c", fullName: "later_function", code: "" },
    ],
  });
  assert.deepStrictEqual(
    Object.fromEntries(
      Object.entries(usageData).map(([k, v]) => [k, Array.from(v)]),
    ),
    {
      "src/a.c": ["process_record"],
      "zlib.h": ["zlib_user", "deflate"],
      "src/b.c": ["later_function"],
    },
  );
});

it("parseMakeDFile derives the crate name and keeps foreign cargo home paths as recorded", () => {
  // The fixture records `/home/user/.cargo/...` sources from another
  // machine. Sources are recognised by the resolved cargo home, never by a
  // literal `.cargo` path segment, so with CARGO_HOME pointed elsewhere the
  // recorded spelling is kept. The package the crate belongs to is
  // `zstd-sys`, which collectCargoDepInfoFiles asserts below; this pure
  // function keys by the crate name the file name carries, with the `.d`
  // extension and the trailing sixteen-hex-digit build hash stripped.
  const previousCargoHome = process.env.CARGO_HOME;
  const neutralHome = mkdtempSync(path.join(tmpdir(), "cdxgen-cargo-home-"));
  process.env.CARGO_HOME = neutralHome;
  try {
    const pkgFilesMap = parseMakeDFile("test/data/zstd_sys-dc50c4de2e4e7df8.d");
    assert.deepStrictEqual(pkgFilesMap, {
      zstd_sys: [
        "/home/user/.cargo/registry/src/index.crates.io-hash/zstd-sys-2.0.10+zstd.1.5.6/src/lib.rs",
        "/home/user/.cargo/registry/src/index.crates.io-hash/zstd-sys-2.0.10+zstd.1.5.6/src/bindings_zstd.rs",
        "/home/user/.cargo/registry/src/index.crates.io-hash/zstd-sys-2.0.10+zstd.1.5.6/src/bindings_zdict.rs",
      ],
    });
  } finally {
    restoreCargoHome(previousCargoHome);
    rmSync(neutralHome, { force: true, recursive: true });
  }
});

/**
 * A path in the form parseMakeDFile records it, which uses `/` separators on
 * every platform because the dep-info lines are normalized before matching.
 *
 * @param {string} p A path built with path.join
 * @returns {string} The same path with `/` separators
 */
function recordedPath(p) {
  return p.split(path.sep).join("/");
}

/**
 * Put CARGO_HOME back the way a test found it. Assigning the saved value
 * when it was unset would leave the literal string "undefined" behind for
 * the rest of this process, so unset is restored by deleting.
 *
 * @param {string|undefined} previous The value read before the test changed it
 */
function restoreCargoHome(previous) {
  if (previous === undefined) {
    delete process.env.CARGO_HOME;
  } else {
    process.env.CARGO_HOME = previous;
  }
}

/**
 * Write a dep-info file in the shape rustc writes it and return its path.
 * The bare prerequisite rules carry the paths the assertions read, so the
 * space-separated target rules can stay unparsed. `options.crlf` and
 * `options.backslashes` reproduce Windows output on any platform, because
 * the parser normalizes both before matching.
 *
 * @param {string} rootDir Directory the fixture tree is built under
 * @param {string} relativeDFile Dep-info path below rootDir
 * @param {string[]} sourcePaths Source paths the file records
 * @param {Object} [options] Fixture options
 * @param {boolean} [options.crlf] End lines with CRLF
 * @param {boolean} [options.backslashes] Separate paths with backslashes
 * @returns {string} The dep-info file path
 */
function writeCargoDepInfoFixture(
  rootDir,
  relativeDFile,
  sourcePaths,
  options = {},
) {
  const dfile = path.join(rootDir, relativeDFile);
  mkdirSync(path.dirname(dfile), { recursive: true });
  const separator = options.backslashes ? "\\" : "/";
  const write = (p) => p.split("/").join(separator);
  const target = write(path.join(rootDir, relativeDFile).replace(/[.]d$/, ""));
  const rules = [
    `${target}.rmeta: ${sourcePaths.map(write).join(" ")}`,
    `${target}.d: ${sourcePaths.map(write).join(" ")}`,
    ...sourcePaths.map((sourcePath) => `${write(sourcePath)}:`),
  ];
  const newline = options.crlf ? "\r\n" : "\n";
  writeFileSync(dfile, rules.join(newline) + newline);
  return dfile;
}

it("parseMakeDFile normalizes windows separators and CRLF against a custom CARGO_HOME", () => {
  const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-depinfo-win-"));
  const previousCargoHome = process.env.CARGO_HOME;
  try {
    const cargoHome = path.join(workDir, "cargo-home");
    const crateDir = path.join(
      cargoHome,
      "registry",
      "src",
      "index.crates.io-hash",
      "demo-crate-1.0.0",
      "src",
    );
    mkdirSync(crateDir, { recursive: true });
    process.env.CARGO_HOME = cargoHome;
    const dfile = writeCargoDepInfoFixture(
      workDir,
      path.join("target", "debug", "deps", "demo_crate-0123456789abcdef.d"),
      [path.join(crateDir, "lib.rs"), path.join(crateDir, "extra.rs")],
      { crlf: true, backslashes: true },
    );
    const pkgFilesMap = parseMakeDFile(dfile);
    assert.deepStrictEqual(pkgFilesMap, {
      demo_crate: [
        ".cargo/registry/src/index.crates.io-hash/demo-crate-1.0.0/src/lib.rs",
        ".cargo/registry/src/index.crates.io-hash/demo-crate-1.0.0/src/extra.rs",
      ],
    });
  } finally {
    restoreCargoHome(previousCargoHome);
    rmSync(workDir, { force: true, recursive: true });
  }
});

it("parseMakeDFile records workspace sources relative to the crate root", () => {
  const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-depinfo-ws-"));
  const previousCargoHome = process.env.CARGO_HOME;
  try {
    process.env.CARGO_HOME = path.join(workDir, "cargo-home");
    const crateRoot = path.join(workDir, "crates", "demo-app");
    const dfile = writeCargoDepInfoFixture(
      workDir,
      path.join("target", "debug", "deps", "demo_app-0102030405060708.d"),
      [
        path.join(crateRoot, "src", "main.rs"),
        // rustc writes the root crate's own sources relative to the workspace
        "src/lib.rs",
      ],
    );
    const pkgFilesMap = parseMakeDFile(dfile, { crateRoot });
    assert.deepStrictEqual(pkgFilesMap, {
      demo_app: ["src/main.rs", "src/lib.rs"],
    });
  } finally {
    restoreCargoHome(previousCargoHome);
    rmSync(workDir, { force: true, recursive: true });
  }
});

it("collectCargoDepInfoFiles records a file once when two workspaces compile it", () => {
  const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-depinfo-two-ws-"));
  const previousCargoHome = process.env.CARGO_HOME;
  try {
    process.env.CARGO_HOME = path.join(workDir, "cargo-home");
    const demo = path.join(workDir, "demo");
    const fuzz = path.join(demo, "fuzz");
    for (const file of [
      path.join(demo, "src", "lib.rs"),
      path.join(fuzz, "src", "main.rs"),
    ]) {
      mkdirSync(path.dirname(file), { recursive: true });
      writeFileSync(file, "");
    }
    const context = {
      crateToPackage: new Map([["demo_fuzz", "demo-fuzz"]]),
      crateRoot: [demo],
    };
    const expected = {
      demo: ["src/lib.rs"],
      "demo-fuzz": ["fuzz/src/main.rs"],
    };
    // Each workspace builds in a target directory of its own, or both share
    // the one CARGO_TARGET_DIR names.
    for (const [demoTarget, fuzzTarget] of [
      ["demo/target", "demo/fuzz/target"],
      ["shared-target", "shared-target"],
    ]) {
      // cargo gives rustc the sources of the workspace it builds as relative
      // paths and those of a path dependency outside of it as absolute ones.
      const dfiles = [
        [`${demoTarget}/debug/deps/demo-0123456789abcdef.d`, "src/lib.rs"],
        [
          `${fuzzTarget}/debug/deps/demo-1123456789abcdef.d`,
          path.join(demo, "src", "lib.rs"),
        ],
        [
          `${fuzzTarget}/debug/deps/demo_fuzz-2123456789abcdef.d`,
          "src/main.rs",
        ],
      ].map(([dfile, source]) =>
        writeCargoDepInfoFixture(workDir, dfile, [source]),
      );
      assert.deepStrictEqual(
        collectCargoDepInfoFiles(dfiles, {
          ...context,
          workspaces: [
            {
              root: demo,
              buildDirectories: [path.join(workDir, demoTarget)],
              members: new Set(["demo"]),
            },
            {
              root: fuzz,
              buildDirectories: [path.join(workDir, fuzzTarget)],
              members: new Set(["demo-fuzz"]),
            },
          ],
        }),
        expected,
      );
    }
  } finally {
    restoreCargoHome(previousCargoHome);
    rmSync(workDir, { force: true, recursive: true });
  }
});

it("collectCargoDepInfoFiles unions a file recorded through src/../build with its build spelling (#5045)", () => {
  const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-depinfo-clangsys-"));
  const previousCargoHome = process.env.CARGO_HOME;
  try {
    process.env.CARGO_HOME = path.join(workDir, "cargo-home");
    const crateDir = path.join(workDir, "sources", "clang-sys-1.9.1");
    // clang-sys shape: the library include!s build/macros.rs through
    // src/../build (recorded with the `..`), the build script compiles the
    // same files by their plain path. Before #5045 both spellings survived
    // into the formulation file list and failed uniqueItems validation.
    const libDFile = writeCargoDepInfoFixture(
      workDir,
      path.join("target", "debug", "deps", "clang_sys-0123456789abcdef.d"),
      [
        `${crateDir}/src/lib.rs`,
        `${crateDir}/src/../build/macros.rs`,
        `${crateDir}/src/../build/common.rs`,
        `${crateDir}/src/./link.rs`,
      ],
    );
    const scriptDFile = writeCargoDepInfoFixture(
      workDir,
      path.join(
        "target",
        "debug",
        "build",
        "clang-sys-9988776655443322",
        "build_script_build-9988776655443322.d",
      ),
      [
        `${crateDir}/build.rs`,
        `${crateDir}/build/macros.rs`,
        `${crateDir}/build/common.rs`,
      ],
    );
    const pkgFilesMap = collectCargoDepInfoFiles([libDFile, scriptDFile], {
      knownPackages: new Set(["clang-sys"]),
    });
    assert.deepStrictEqual(pkgFilesMap, {
      "clang-sys": [
        recordedPath(path.join(crateDir, "src", "lib.rs")),
        recordedPath(path.join(crateDir, "build", "macros.rs")),
        recordedPath(path.join(crateDir, "build", "common.rs")),
        recordedPath(path.join(crateDir, "src", "link.rs")),
        recordedPath(path.join(crateDir, "build.rs")),
      ],
    });
    // No duplicate file may survive into a formulation file list.
    const files = pkgFilesMap["clang-sys"];
    assert.strictEqual(new Set(files).size, files.length);
  } finally {
    restoreCargoHome(previousCargoHome);
    rmSync(workDir, { force: true, recursive: true });
  }
});

it("collectCargoDepInfoFiles gathers the files of a package spread over many dep-info files in linear time", () => {
  const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-depinfo-many-"));
  const previousCargoHome = process.env.CARGO_HOME;
  try {
    process.env.CARGO_HOME = path.join(workDir, "cargo-home");
    const dFiles = [];
    const count = 25000;
    for (let i = 0; i < count; i++) {
      dFiles.push(
        writeCargoDepInfoFixture(
          workDir,
          path.join(
            "target",
            "debug",
            "deps",
            `serde-${i.toString(16).padStart(16, "0")}.d`,
          ),
          [path.join(workDir, "sources", "serde", `file${i}.rs`)],
        ),
      );
    }
    const pkgFilesMap = collectCargoDepInfoFiles(dFiles, {
      knownPackages: new Set(["serde"]),
    });
    assert.deepStrictEqual(Object.keys(pkgFilesMap), ["serde"]);
    assert.strictEqual(pkgFilesMap.serde.length, count);
  } finally {
    restoreCargoHome(previousCargoHome);
    rmSync(workDir, { force: true, recursive: true });
  }
});

it("collectCargoDepInfoFiles keys old-layout dep-info by package name and unions a package's files", () => {
  const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-depinfo-old-"));
  const previousCargoHome = process.env.CARGO_HOME;
  try {
    process.env.CARGO_HOME = path.join(workDir, "cargo-home");
    // Pre-1.100 toolchains write the library dep-info under deps/ and the
    // build script one under build/<package>-<hash16>/, keyed by a hyphenated
    // package directory that must not be cut at its first hyphen.
    const libDFile = writeCargoDepInfoFixture(
      workDir,
      path.join("target", "debug", "deps", "proc_macro2-0011223344556677.d"),
      [
        path.join(workDir, "sources", "proc_macro2", "src", "lib.rs"),
        path.join(workDir, "sources", "proc_macro2", "src", "fallback.rs"),
      ],
    );
    const scriptDFile = writeCargoDepInfoFixture(
      workDir,
      path.join(
        "target",
        "debug",
        "build",
        "proc-macro2-9988776655443322",
        "build_script_build-9988776655443322.d",
      ),
      [path.join(workDir, "sources", "proc_macro2", "build.rs")],
    );
    const pkgFilesMap = collectCargoDepInfoFiles([libDFile, scriptDFile], {
      crateToPackage: new Map([["proc_macro2", "proc-macro2"]]),
      knownPackages: new Set(["proc-macro2"]),
    });
    assert.deepStrictEqual(pkgFilesMap, {
      "proc-macro2": [
        recordedPath(
          path.join(workDir, "sources", "proc_macro2", "src", "lib.rs"),
        ),
        recordedPath(
          path.join(workDir, "sources", "proc_macro2", "src", "fallback.rs"),
        ),
        recordedPath(path.join(workDir, "sources", "proc_macro2", "build.rs")),
      ],
    });
  } finally {
    restoreCargoHome(previousCargoHome);
    rmSync(workDir, { force: true, recursive: true });
  }
});

it("collectCargoDepInfoFiles reads the package from the 1.100 build directory", () => {
  const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-depinfo-new-"));
  const previousCargoHome = process.env.CARGO_HOME;
  try {
    process.env.CARGO_HOME = path.join(workDir, "cargo-home");
    // Rust 1.100 groups every dep-info file under build/<package>/<hash16>/out/
    // and moves the hash out of the file name, also at a custom profile. The
    // package directory carries the Cargo.lock name, hyphens included, and a
    // package owns one directory per build step, here a library and a build
    // script under different hashes whose sources must union.
    const libDFile = writeCargoDepInfoFixture(
      workDir,
      path.join(
        "target",
        "myprof",
        "build",
        "proc-macro2",
        "1fcd2735824eae72",
        "out",
        "proc_macro2-1fcd2735824eae72.d",
      ),
      [path.join(workDir, "sources", "proc_macro2", "src", "lib.rs")],
    );
    const scriptDFile = writeCargoDepInfoFixture(
      workDir,
      path.join(
        "target",
        "myprof",
        "build",
        "proc-macro2",
        "9585ca918fbb7f79",
        "out",
        "build_script_build.d",
      ),
      [path.join(workDir, "sources", "proc_macro2", "build.rs")],
    );
    const identDFile = writeCargoDepInfoFixture(
      workDir,
      path.join(
        "target",
        "myprof",
        "build",
        "unicode-ident",
        "48f6b0cff4e40796",
        "out",
        "unicode_ident-48f6b0cff4e40796.d",
      ),
      [path.join(workDir, "sources", "unicode_ident", "src", "lib.rs")],
    );
    const pkgFilesMap = collectCargoDepInfoFiles(
      [libDFile, scriptDFile, identDFile],
      // No metadata and no known names: the directory alone attributes both
      // packages.
      {},
    );
    assert.deepStrictEqual(pkgFilesMap, {
      "proc-macro2": [
        recordedPath(
          path.join(workDir, "sources", "proc_macro2", "src", "lib.rs"),
        ),
        recordedPath(path.join(workDir, "sources", "proc_macro2", "build.rs")),
      ],
      "unicode-ident": [
        recordedPath(
          path.join(workDir, "sources", "unicode_ident", "src", "lib.rs"),
        ),
      ],
    });
  } finally {
    restoreCargoHome(previousCargoHome);
    rmSync(workDir, { force: true, recursive: true });
  }
});

it("collectCargoDepInfoFiles maps crates to packages without metadata and drops stale dep-info", () => {
  const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-depinfo-nometa-"));
  const previousCargoHome = process.env.CARGO_HOME;
  try {
    process.env.CARGO_HOME = path.join(workDir, "cargo-home");
    const staleDFile = writeCargoDepInfoFixture(
      workDir,
      path.join("target", "debug", "deps", "leftover-abcdef0123456789.d"),
      [path.join(workDir, "sources", "leftover", "src", "lib.rs")],
    );
    // Without `cargo metadata`, the lock file's package names are the only
    // mapping source: rustc writes `zstd_sys` for the package `zstd-sys`.
    // Dep-info that resolves to no known package is a stale artefact of an
    // earlier build in the same directory and is dropped.
    const pkgFilesMap = collectCargoDepInfoFiles(
      ["test/data/zstd_sys-dc50c4de2e4e7df8.d", staleDFile],
      { knownPackages: new Set(["zstd-sys", "demo-app"]) },
    );
    assert.deepStrictEqual(pkgFilesMap, {
      "zstd-sys": [
        "/home/user/.cargo/registry/src/index.crates.io-hash/zstd-sys-2.0.10+zstd.1.5.6/src/lib.rs",
        "/home/user/.cargo/registry/src/index.crates.io-hash/zstd-sys-2.0.10+zstd.1.5.6/src/bindings_zstd.rs",
        "/home/user/.cargo/registry/src/index.crates.io-hash/zstd-sys-2.0.10+zstd.1.5.6/src/bindings_zdict.rs",
      ],
    });
    assert.deepStrictEqual(collectCargoDepInfoFiles([]), {});
    assert.deepStrictEqual(collectCargoDepInfoFiles(undefined), {});
  } finally {
    restoreCargoHome(previousCargoHome);
    rmSync(workDir, { force: true, recursive: true });
  }
});

it("parse flake.nix file", () => {
  const result = parseFlakeNix("./test/data/test-flake.nix");
  assert.ok(result.pkgList);
  assert.ok(result.dependencies);
  assert.deepStrictEqual(result.pkgList.length, 3);

  // Check nixpkgs input
  const nixpkgs = result.pkgList.find((pkg) => pkg.name === "nixpkgs");
  assert.ok(nixpkgs);
  assert.deepStrictEqual(nixpkgs.version, "release-23.11");
  assert.deepStrictEqual(
    nixpkgs.purl,
    "pkg:github/nixos/nixpkgs@release-23.11",
  );
  assert.deepStrictEqual(
    nixpkgs["bom-ref"],
    "pkg:github/nixos/nixpkgs@release-23.11",
  );
  assert.deepStrictEqual(nixpkgs.scope, "required");
  assert.deepStrictEqual(nixpkgs.description, "Nix flake input: nixpkgs");
  assert.ok(nixpkgs.properties);

  // Check properties
  const srcFileProperty = nixpkgs.properties.find(
    (p) => p.name === "internal:SrcFile",
  );
  assert.deepStrictEqual(srcFileProperty.value, "./test/data/test-flake.nix");

  const urlProperty = nixpkgs.properties.find(
    (p) => p.name === "cdx:nix:input_url",
  );
  assert.deepStrictEqual(
    urlProperty.value,
    "github:NixOS/nixpkgs/release-23.11",
  );

  // pkg:github is a registered type, so the proposed type is not needed.
  assert.ok(
    !nixpkgs.properties.some((p) => p.name === "cdx:purl:proposedType"),
  );

  // Check flake-utils input
  const flakeUtils = result.pkgList.find((pkg) => pkg.name === "flake-utils");
  assert.ok(flakeUtils);
  assert.deepStrictEqual(flakeUtils.version, "");
  assert.deepStrictEqual(flakeUtils.purl, "pkg:github/numtide/flake-utils");

  // Check rust-overlay input
  const rustOverlay = result.pkgList.find((pkg) => pkg.name === "rust-overlay");
  assert.ok(rustOverlay);
  assert.deepStrictEqual(rustOverlay.version, "");
  assert.deepStrictEqual(rustOverlay.purl, "pkg:github/oxalica/rust-overlay");
  assert.deepStrictEqual(
    rustOverlay.properties
      .filter((p) => p.name === "cdx:nix:inputFollows")
      .map((p) => p.value),
    ["nixpkgs=nixpkgs"],
  );

  const rustOverlayUrlProperty = rustOverlay.properties.find(
    (p) => p.name === "cdx:nix:input_url",
  );
  assert.deepStrictEqual(
    rustOverlayUrlProperty.value,
    "github:oxalica/rust-overlay",
  );

  // Check evidence
  assert.ok(nixpkgs.evidence);
  assert.deepStrictEqual(nixpkgs.evidence.identity.field, "purl");
  assert.deepStrictEqual(nixpkgs.evidence.identity.confidence, 0.8);
  assert.deepStrictEqual(
    nixpkgs.evidence.identity.methods[0].technique,
    "manifest-analysis",
  );
});

it("parse flake.lock file", () => {
  const result = parseFlakeLock("./test/data/test-flake.lock");
  assert.ok(result.pkgList);
  assert.ok(result.dependencies);
  assert.deepStrictEqual(result.pkgList.length, 4);

  // Check nixpkgs package. nix is not a registered purl type, so deps are
  // identified as generic packages with a vcs_url qualifier and a
  // cdx:purl:proposedType=nix property.
  const nixpkgs = result.pkgList.find((pkg) => pkg.name === "nixpkgs");
  assert.ok(nixpkgs);
  assert.deepStrictEqual(
    nixpkgs.version,
    "bd645e8668ec6612439a9ee7e71f7eac4099d4f6",
  );
  assert.deepStrictEqual(
    nixpkgs.purl,
    "pkg:github/nixos/nixpkgs@bd645e8668ec6612439a9ee7e71f7eac4099d4f6",
  );
  assert.deepStrictEqual(nixpkgs["bom-ref"], nixpkgs.purl);
  assert.deepStrictEqual(nixpkgs.scope, "required");
  assert.deepStrictEqual(nixpkgs.description, "Nix flake dependency: nixpkgs");

  // Check properties for nixpkgs
  const nixpkgsProperties = nixpkgs.properties;
  assert.ok(nixpkgsProperties);

  const srcFileProperty = nixpkgsProperties.find(
    (p) => p.name === "internal:SrcFile",
  );
  assert.deepStrictEqual(srcFileProperty.value, "./test/data/test-flake.lock");

  const narHashProperty = nixpkgsProperties.find(
    (p) => p.name === "cdx:nix:nar_hash",
  );
  assert.deepStrictEqual(
    narHashProperty.value,
    "sha256-RtDKd8Mynhe5CFnVT8s0/0yqtWFMM9LmCzXv/YKxnq4=",
  );

  const lastModifiedProperty = nixpkgsProperties.find(
    (p) => p.name === "cdx:nix:last_modified",
  );
  assert.deepStrictEqual(lastModifiedProperty.value, "1704194953");

  const revisionProperty = nixpkgsProperties.find(
    (p) => p.name === "cdx:nix:revision",
  );
  assert.deepStrictEqual(
    revisionProperty.value,
    "bd645e8668ec6612439a9ee7e71f7eac4099d4f6",
  );

  const vcsUrlProperty = nixpkgsProperties.find(
    (p) => p.name === "cdx:nix:vcs_url",
  );
  assert.deepStrictEqual(
    vcsUrlProperty.value,
    "git+https://github.com/NixOS/nixpkgs@bd645e8668ec6612439a9ee7e71f7eac4099d4f6",
  );

  const downloadUrlProperty = nixpkgsProperties.find(
    (p) => p.name === "cdx:nix:download_url",
  );
  assert.deepStrictEqual(
    downloadUrlProperty.value,
    "https://github.com/NixOS/nixpkgs/archive/bd645e8668ec6612439a9ee7e71f7eac4099d4f6.tar.gz",
  );

  assert.ok(!nixpkgsProperties.some((p) => p.name === "cdx:purl:proposedType"));

  // Check flake-utils package
  const flakeUtils = result.pkgList.find((pkg) => pkg.name === "flake-utils");
  assert.ok(flakeUtils);
  assert.deepStrictEqual(
    flakeUtils.version,
    "1ef2e671c3b0c19053962c07dbda38332dcebf26",
  );

  // Check rust-overlay package
  const rustOverlay = result.pkgList.find((pkg) => pkg.name === "rust-overlay");
  assert.ok(rustOverlay);
  assert.deepStrictEqual(
    rustOverlay.version,
    "9a8a835d4e50d668d5de2ee9f3e45945c20b70e3",
  );

  // Check systems package
  const systems = result.pkgList.find((pkg) => pkg.name === "systems");
  assert.ok(systems);
  assert.deepStrictEqual(
    systems.version,
    "da67096a3b9bf56a91d16901293e51ba5b49a27e",
  );

  // The parser does not synthesise a root dependency edge; it returns the
  // root's direct inputs as bom-refs for createNixBom to attach to the real
  // parent component. The edges between locked nodes follow their `inputs`,
  // with the `follows` paths of rust-overlay resolved.
  const edge = (name) =>
    result.dependencies.find(
      (d) => d.ref === result.pkgList.find((p) => p.name === name)["bom-ref"],
    );
  const refOf = (name) =>
    result.pkgList.find((p) => p.name === name)["bom-ref"];
  assert.deepStrictEqual(result.dependencies.length, 2);
  assert.deepStrictEqual(edge("flake-utils").dependsOn, [refOf("systems")]);
  assert.deepStrictEqual(
    [...edge("rust-overlay").dependsOn].sort(),
    [refOf("flake-utils"), refOf("nixpkgs")].sort(),
  );
  assert.ok(result.rootInputs);
  assert.deepStrictEqual(result.rootInputs.length, 3); // flake-utils, nixpkgs, rust-overlay

  // Every emitted purl must use a registered type, with no pkg:nix/ squatting.
  for (const pkg of result.pkgList) {
    assert.ok(
      pkg.purl.startsWith("pkg:github/"),
      `${pkg.name} purl must be a github purl, got ${pkg.purl}`,
    );
  }

  // Check evidence
  assert.ok(nixpkgs.evidence);
  assert.deepStrictEqual(nixpkgs.evidence.identity.field, "purl");
  assert.deepStrictEqual(nixpkgs.evidence.identity.confidence, 1.0);
  assert.deepStrictEqual(
    nixpkgs.evidence.identity.methods[0].technique,
    "manifest-analysis",
  );
});

it("parse flake.nix file with missing file", () => {
  const result = parseFlakeNix("./test/data/missing-flake.nix");
  assert.ok(result.pkgList);
  assert.ok(result.dependencies);
  assert.deepStrictEqual(result.pkgList.length, 0);
  assert.deepStrictEqual(result.dependencies.length, 0);
});

it("parse flake.lock file with missing file", () => {
  const result = parseFlakeLock("./test/data/missing-flake.lock");
  assert.ok(result.pkgList);
  assert.ok(result.dependencies);
  assert.deepStrictEqual(result.pkgList.length, 0);
  assert.deepStrictEqual(result.dependencies.length, 0);
  assert.deepStrictEqual(result.rootInputs.length, 0);
});

it("parse flake.lock resolves many root inputs", () => {
  // Most root inputs name no node; the two that do must resolve to the
  // matching locked nodes.
  const nodeCount = 40000;
  const nodes = {};
  const inputs = {};
  for (let i = 0; i < nodeCount; i++) {
    nodes[`n${i}`] = { locked: {} };
    inputs[`x${i}`] = "x";
  }
  inputs.n7 = "n7";
  inputs.n39999 = "n39999";
  nodes.root = { inputs };
  const flakeDir = mkdtempSync(join(tmpdir(), "cdxgen-flake-lock-inputs-"));
  const flakeFile = join(flakeDir, "flake.lock");
  try {
    writeFileSync(flakeFile, JSON.stringify({ nodes, root: "root" }));
    const result = parseFlakeLock(flakeFile);
    assert.strictEqual(result.pkgList.length, nodeCount);
    assert.deepStrictEqual(
      result.rootInputs,
      ["n7", "n39999"].map(
        (name) => result.pkgList.find((pkg) => pkg.name === name)["bom-ref"],
      ),
    );
  } finally {
    rmSync(flakeDir, { recursive: true, force: true });
  }
});

// Restored from the retired lib/helpers/core-misc-a.poku.js, which was
// deleted along with its module during the v13 layer reorganisation even though
// the functions under test only moved.

import { readFileSync as _cocoaReadFileSync } from "node:fs";
import _cocoaProcess from "node:process";

import { parse as _cocoaLoadYaml } from "yaml";

import {
  buildObjectForCocoaPod,
  parseCocoaDependency,
  parsePodfileLock,
  parsePodfileTargets,
} from "./parsers-misc.js";

it("parsePodfileLock tests", async () => {
  assert.deepStrictEqual(
    (
      await parsePodfileLock(
        _cocoaLoadYaml(_cocoaReadFileSync("./test/Podfile.lock", "utf-8")),
      )
    ).size,
    6,
  );

  _cocoaProcess.env.COCOA_MERGE_SUBSPECS = false;
  assert.deepStrictEqual(
    (
      await parsePodfileLock(
        _cocoaLoadYaml(_cocoaReadFileSync("./test/Podfile.lock", "utf-8")),
      )
    ).size,
    16,
  );
  _cocoaProcess.env.COCOA_MERGE_SUBSPECS = true;
});

it("parsePodfileLock merges subspecs into the main pod in lockfile order", async () => {
  const pods = await parsePodfileLock({
    PODS: [
      { "A (1.0)": ["A/one (= 1.0)", "B"] },
      { "A/one (1.0)": ["C/sub", "B"] },
      { "A/two (1.0)": ["D"] },
      "B (2.0)",
    ],
  });
  assert.deepStrictEqual([...pods.keys()], ["A", "B"]);
  assert.deepStrictEqual(pods.get("A"), {
    metadata: {
      name: "A",
      version: "1.0",
      properties: [
        { name: "cdx:pods:Subspec", value: "one" },
        { name: "cdx:pods:Subspec", value: "two" },
      ],
    },
    dependencies: [{ name: "B" }, { name: "C" }, { name: "D" }],
  });
});

it("parsePodfileLock merges many subspecs of one pod in linear time", async () => {
  // Merging used to copy the main pod's properties and dependencies once per
  // subspec, which took minutes for a lockfile of this shape.
  const count = 90000;
  const PODS = [];
  for (let i = 0; i < count; i++) {
    PODS.push({ [`A/s${i} ()`]: [`B${i}`] });
  }
  const pods = await parsePodfileLock({ PODS });
  assert.deepStrictEqual(pods.size, 1);
  assert.deepStrictEqual(pods.get("A").metadata.properties.length, count);
  assert.deepStrictEqual(pods.get("A").dependencies.length, count);
});

it("parsePodfileTargets tests", () => {
  const targetDependencies = new Map();
  parsePodfileTargets(
    JSON.parse(_cocoaReadFileSync("./test/Podfile.json", "utf-8"))[
      "target_definitions"
    ][0],
    targetDependencies,
  );
  assert.deepStrictEqual(targetDependencies.size, 5);
  assert.deepStrictEqual(targetDependencies.has("Pods"), true);
});

it("parseCocoaDependency tests", () => {
  let dependency = parseCocoaDependency("Alamofire (3.0.0)");
  assert.deepStrictEqual(dependency.name, "Alamofire");
  assert.deepStrictEqual(dependency.version, "3.0.0");

  dependency = parseCocoaDependency("boost/graph-includes (= 1.59.0)", false);
  assert.deepStrictEqual(dependency.name, "boost/graph-includes");
  assert.deepStrictEqual(dependency.version, undefined);
});

it("buildObjectForCocoaPod tests", async () => {
  assert.deepStrictEqual(
    await buildObjectForCocoaPod(parseCocoaDependency("Alamofire (3.0.0)")),
    {
      name: "Alamofire",
      version: "3.0.0",
      type: "library",
      purl: "pkg:cocoapods/Alamofire@3.0.0",
      "bom-ref": "pkg:cocoapods/Alamofire@3.0.0",
    },
  );

  assert.deepStrictEqual(
    await buildObjectForCocoaPod(
      parseCocoaDependency("boost/graph-includes (= 1.59.0)"),
    ),
    {
      name: "boost/graph-includes",
      version: "= 1.59.0",
      type: "library",
      properties: [
        {
          name: "cdx:pods:Subspec",
          value: "graph-includes",
        },
      ],
      purl: "pkg:cocoapods/boost@%3D%201.59.0#graph-includes",
      "bom-ref": "pkg:cocoapods/boost@= 1.59.0#graph-includes",
    },
  );
});

it("buildObjectForCocoaPod looks for the npm package of a local pod only a bounded number of directories up", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-cocoa-node-"));
  try {
    const packageDir = join(dir, "node_modules", "rn-lib");
    mkdirSync(packageDir, { recursive: true });
    writeFileSync(
      join(packageDir, "package.json"),
      JSON.stringify({ name: "rn-lib", version: "1.2.3" }),
    );
    const localPod = (projectDir) => ({
      name: "RnLib",
      version: "1.2.3",
      properties: [{ name: "cdx:pods:projectDir", value: projectDir }],
    });
    // The package.json of a real npm package is a few directories above its pod.
    const near = await buildObjectForCocoaPod(
      localPod(join(packageDir, "platforms", "ios")),
    );
    assert.ok(near.purl.startsWith("pkg:npm/rn-lib@1.2.3"));
    // The path is text from Podfile.lock and is not followed up without end.
    const far = await buildObjectForCocoaPod(
      localPod(join(packageDir, ...new Array(64).fill("a"))),
    );
    assert.deepStrictEqual(far.purl, "pkg:cocoapods/RnLib@1.2.3");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("parse xmake requires lock", () => {
  const pkgList = parseXmakeRequiresLock(
    "./test/data/xmake-smoke/xmake-requires.lock",
  );
  assert.strictEqual(pkgList.length, 3);
  // zlib is resolved for two configurations at the same version, so it is one
  // component listing both.
  const zlib = pkgList.find((p) => p.name === "zlib");
  assert.strictEqual(zlib.version, "1.3.1");
  assert.strictEqual(zlib.purl, "pkg:generic/xmake/zlib@1.3.1");
  assert.strictEqual(
    zlib.properties.find((p) => p.name === "cdx:purl:proposedType").value,
    "xmake",
  );
  assert.strictEqual(
    zlib.properties.find((p) => p.name === "cdx:xmake:configurations").value,
    "linux|x86_64, macosx|arm64",
  );
  // The requirement key carries the requested range before the config hash;
  // the resolved version is the one the entry records.
  const fmt = pkgList.find((p) => p.name === "fmt");
  assert.strictEqual(fmt.version, "11.0.2");
  // A system package xmake did not resolve is inventoried without a version.
  const opengl = pkgList.find((p) => p.name === "opengl");
  assert.strictEqual(opengl.version, undefined);
  assert.strictEqual(opengl.purl, "pkg:generic/xmake/opengl");
  assert.deepStrictEqual(
    parseXmakeRequiresLock("./test/data/xmake-smoke/missing.lock"),
    [],
  );
});

it("parseXmakeRequiresLock ignores overlong section, requirement and version strings", () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-xmake-lock-"));
  try {
    const lockFile = path.join(tempDir, "xmake-requires.lock");
    const filler = "c".repeat(20000);
    writeFileSync(
      lockFile,
      [
        "{",
        `    ["${filler}"] = {`,
        '        ["p00000#31fecfc4"] = {',
        "        },",
        "    },",
        '    ["linux|x86_64"] = {',
        `        ["${filler}#31fecfc4"] = {`,
        "        },",
        '        ["zlib#31fecfc4"] = {',
        `            version = "${filler}"`,
        "        }",
        "    }",
        "}",
      ].join("\n"),
    );
    const pkgList = parseXmakeRequiresLock(lockFile);
    assert.strictEqual(pkgList.length, 1);
    assert.strictEqual(pkgList[0].name, "zlib");
    assert.strictEqual(pkgList[0].version, undefined);
    assert.strictEqual(
      pkgList[0].properties.find((p) => p.name === "cdx:xmake:configurations")
        .value,
      "linux|x86_64",
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parseSwiftResolved escapes build metadata and keeps pins after a local one", () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-swift-resolved-"));
  try {
    const resolvedFile = path.join(tempDir, "Package.resolved");
    writeFileSync(
      resolvedFile,
      JSON.stringify({
        originHash: "0",
        version: 3,
        pins: [
          {
            identity: "meta",
            kind: "remoteSourceControl",
            location: "https://github.com/example/meta.git",
            state: { revision: "abc", version: "1.0.0+build.7" },
          },
          {
            identity: "local-kit",
            kind: "localSourceControl",
            location: "/work/local-kit",
            state: { revision: "def", version: "0.1.0" },
          },
          {
            identity: "swift-log",
            kind: "remoteSourceControl",
            location: "https://github.com/apple/swift-log.git",
            state: { revision: "123", version: "1.5.3" },
          },
        ],
      }),
    );
    const pkgList = parseSwiftResolved(resolvedFile);
    // A pin without a remote URL used to abort the loop, dropping swift-log.
    assert.deepStrictEqual(
      pkgList.map((p) => p.name),
      ["meta", "local-kit", "swift-log"],
    );
    const [meta, local] = pkgList;
    assert.strictEqual(meta.version, "1.0.0+build.7");
    assert.strictEqual(
      meta.purl,
      "pkg:swift/github.com/example/meta@1.0.0%2Bbuild.7",
    );
    assert.strictEqual(
      meta["bom-ref"],
      "pkg:swift/github.com/example/meta@1.0.0+build.7",
    );
    // A local checkout has no swift namespace, so it has no purl.
    assert.strictEqual(local.purl, undefined);
    assert.strictEqual(local.version, "0.1.0");
    assert.strictEqual(local["bom-ref"], "library:local-kit:0.1.0");
    assert.strictEqual(local.evidence.identity.field, "name");
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
});

it("parseSwiftJsonTreeObject keeps the purl escaped", () => {
  const pkgList = [];
  const dependenciesList = [];
  parseSwiftJsonTreeObject(
    pkgList,
    dependenciesList,
    {
      name: "meta",
      url: "https://github.com/example/meta.git",
      version: "1.0.0+build.7",
      path: "/tmp/meta",
      dependencies: [],
    },
    "Package.swift",
  );
  assert.strictEqual(
    pkgList[0].purl,
    "pkg:swift/github.com/example/meta@1.0.0%2Bbuild.7",
  );
  assert.strictEqual(
    pkgList[0]["bom-ref"],
    "pkg:swift/github.com/example/meta@1.0.0+build.7",
  );
});

it("parse flake.nix skips an oversized inputs block instead of backtracking", () => {
  // A 64 KB identifier run defeats every `.url` continuation, which the
  // pre-fix name-run regex rescanned quadratically (~4 s per 64 KB).
  const pathological = `{\n  inputs = {\n    ${"a".repeat(64 * 1024)}:\n  };\n  outputs = ...;\n}\n`;
  const flakeDir = mkdtempSync(join(tmpdir(), "cdxgen-flake-redos-"));
  const flakeFile = join(flakeDir, "flake.nix");
  try {
    writeFileSync(flakeFile, pathological);
    const result = parseFlakeNix(flakeFile);
    assert.ok(result.pkgList);
    assert.deepStrictEqual(result.pkgList.length, 0);
  } finally {
    rmSync(flakeDir, { recursive: true, force: true });
  }
});

it("parse flake.nix skips repeated unclosed inputs openers", () => {
  // 800 KB of `inputs={` with no closing brace yields no packages.
  const pathological = "inputs={".repeat(100_000);
  const flakeDir = mkdtempSync(join(tmpdir(), "cdxgen-flake-unclosed-"));
  const flakeFile = join(flakeDir, "flake.nix");
  try {
    writeFileSync(flakeFile, pathological);
    const result = parseFlakeNix(flakeFile);
    assert.deepStrictEqual(result.pkgList, []);
  } finally {
    rmSync(flakeDir, { recursive: true, force: true });
  }
});

it("parse flake.nix skips many inputs blocks just under the cap", () => {
  // Each block holds a long run of name characters that no `.url` follows,
  // so no block names an input.
  const block = `inputs = { .url ${"a-".repeat(7000)} }\n`;
  const flakeDir = mkdtempSync(join(tmpdir(), "cdxgen-flake-runs-"));
  const flakeFile = join(flakeDir, "flake.nix");
  try {
    writeFileSync(flakeFile, block.repeat(12));
    const result = parseFlakeNix(flakeFile);
    assert.deepStrictEqual(result.pkgList, []);
  } finally {
    rmSync(flakeDir, { recursive: true, force: true });
  }
});

it("parse flake.nix still finds url and nested inputs below the cap", () => {
  const flakeDir = mkdtempSync(join(tmpdir(), "cdxgen-flake-ok-"));
  const flakeFile = join(flakeDir, "flake.nix");
  try {
    writeFileSync(
      flakeFile,
      [
        "{",
        "  inputs = {",
        '    nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.05";',
        "    flake-utils = {",
        '      url = "github:numtide/flake-utils";',
        "    };",
        "  };",
        "  outputs = { self, nixpkgs, flake-utils }: {};",
        "}",
        "",
      ].join("\n"),
    );
    const result = parseFlakeNix(flakeFile);
    const names = result.pkgList.map((pkg) => pkg.name).sort();
    assert.deepStrictEqual(names, ["flake-utils", "nixpkgs"]);
  } finally {
    rmSync(flakeDir, { recursive: true, force: true });
  }
});

describe("parseFlakeNix reads flake.nix with a Nix parser", () => {
  const withTempFlake = (name, text, action) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-flake-parse-"));
    const file = join(dir, name);
    try {
      writeFileSync(file, text);
      return action(file);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const parseFlakeText = (text) =>
    withTempFlake("flake.nix", text, (file) => parseFlakeNix(file));
  const prop = (pkg, name) =>
    pkg.properties.filter((p) => p.name === name).map((p) => p.value);

  it("keeps the inputs that follow a nested attribute set (issue 5100)", () => {
    const result = parseFlakeText(`{
  description = "Example flake";

  inputs = {
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils, rust-overlay }: {};
}
`);
    assert.deepStrictEqual(result.pkgList.map((pkg) => pkg.purl).sort(), [
      "pkg:github/nixos/nixpkgs@nixos-24.11",
      "pkg:github/numtide/flake-utils",
      "pkg:github/oxalica/rust-overlay",
    ]);
    const nixpkgs = result.pkgList.find((pkg) => pkg.name === "nixpkgs");
    assert.deepStrictEqual(prop(nixpkgs, "cdx:nix:input_url"), [
      "github:NixOS/nixpkgs/nixos-24.11",
    ]);
    assert.deepStrictEqual(nixpkgs["bom-ref"], nixpkgs.purl);
    assert.deepStrictEqual(result.rootInputs.length, 3);
  });

  it("reads inputs written as dotted paths inside and outside the block", () => {
    const result = parseFlakeText(`{
  inputs.a.url = "github:o/a";
  inputs.b = { url = "gitlab:o/b/v1"; flake = false; };
  inputs = {
    c = { flake = false; url = "github:o/c?dir=sub"; };
    d.url = github:o/d;
    "e.f".url = "github:o/ef";
    g.follows = "a";
    h.inputs.nixpkgs.follows = "a";
  };
}`);
    const byName = Object.fromEntries(
      result.pkgList.map((pkg) => [pkg.name, pkg]),
    );
    assert.deepStrictEqual(Object.keys(byName).sort(), [
      "a",
      "b",
      "c",
      "d",
      "e.f",
    ]);
    assert.deepStrictEqual(byName.a.purl, "pkg:github/o/a");
    assert.deepStrictEqual(
      byName.b.purl,
      "pkg:generic/b@v1?vcs_url=git%2Bhttps:%2F%2Fgitlab.com%2Fo%2Fb%40v1",
    );
    assert.deepStrictEqual(prop(byName.b, "cdx:purl:proposedType"), ["gitlab"]);
    assert.deepStrictEqual(byName.b.version, "v1");
    assert.deepStrictEqual(prop(byName.b, "cdx:nix:flake"), ["false"]);
    // url is not the first attribute, and dir becomes the subpath
    assert.deepStrictEqual(byName.c.purl, "pkg:github/o/c#sub");
    assert.deepStrictEqual(prop(byName.c, "cdx:nix:flake"), ["false"]);
    // an unquoted URI literal is a url
    assert.deepStrictEqual(byName.d.purl, "pkg:github/o/d");
    assert.deepStrictEqual(prop(byName.d, "cdx:nix:input_url"), ["github:o/d"]);
    // a follows input names no source, so it is no component; the followed
    // input records it
    assert.ok(!byName.g);
    assert.ok(!byName.h);
    assert.deepStrictEqual(prop(byName.a, "cdx:nix:followedBy"), ["g"]);
  });

  it("records nested follows overrides on the input that has them", () => {
    const result = parseFlakeText(`{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs";
    ro = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.flake-utils.follows = "fu";
    };
  };
}`);
    const ro = result.pkgList.find((pkg) => pkg.name === "ro");
    assert.deepStrictEqual(prop(ro, "cdx:nix:inputFollows"), [
      "nixpkgs=nixpkgs",
      "flake-utils=fu",
    ]);
  });

  it("reads attribute style inputs", () => {
    const result = parseFlakeText(`{
  inputs = {
    a = { type = "github"; owner = "Owner"; repo = "Repo"; ref = "v1"; };
    b = { type = "github"; owner = "o"; repo = "r"; rev = "0123456789abcdef0123456789abcdef01234567"; dir = "x"; };
    c = { type = "gitlab"; owner = "grp"; repo = "proj"; };
    d = { type = "git"; url = "https://github.com/o/d.git"; ref = "main"; };
    e = { type = "tarball"; url = "https://example.com/e.tar.gz"; };
    f = { type = "path"; path = "./local"; };
    g = { type = "sourcehut"; owner = "~o"; repo = "g"; };
    h = { type = "indirect"; id = "nixpkgs"; };
  };
}`);
    const purls = Object.fromEntries(
      result.pkgList.map((pkg) => [pkg.name, pkg.purl]),
    );
    assert.deepStrictEqual(purls.a, "pkg:github/owner/repo@v1");
    assert.deepStrictEqual(
      purls.b,
      "pkg:github/o/r@0123456789abcdef0123456789abcdef01234567#x",
    );
    assert.deepStrictEqual(
      purls.c,
      "pkg:generic/c?vcs_url=git%2Bhttps:%2F%2Fgitlab.com%2Fgrp%2Fproj",
    );
    assert.deepStrictEqual(purls.d, "pkg:github/o/d@main");
    assert.deepStrictEqual(
      purls.e,
      "pkg:generic/e@latest?download_url=https:%2F%2Fexample.com%2Fe.tar.gz",
    );
    assert.deepStrictEqual(purls.f, "pkg:generic/f@latest");
    assert.deepStrictEqual(
      purls.g,
      "pkg:generic/g@latest?vcs_url=git%2Bhttps:%2F%2Fgit.sr.ht%2F~o%2Fg",
    );
    assert.deepStrictEqual(purls.h, "pkg:generic/h@latest");
    const a = result.pkgList.find((pkg) => pkg.name === "a");
    assert.deepStrictEqual(prop(a, "cdx:nix:input_url"), [
      "github:Owner/Repo/v1",
    ]);
  });

  it("skips strings, comments, interpolation, functions and let blocks", () => {
    const result = parseFlakeText(`# inputs = { bogus.url = "github:x/bogus"; };
let
  lib = { inputs = { y.url = "github:x/y"; }; };
  v = with builtins; [ 1 2 ];
in
{
  description = ''
    inputs = { z.url = "github:x/z"; }; } {
  '';
  /* inputs.w.url = "github:x/w"; } */
  inputs = {
    first = {
      url = "github:example/first"; # a } in a comment
      note = "brace } inside a string and \\" an escaped quote }";
    };
    second.url = "github:example/second";
    third.url = "github:example/\${name}";
    fourth.url = "github:example/fourth";
    inherit (lib) fifth;
    sixth = let u = "github:x/s"; in { url = u; };
  };
  outputs = { self, ... }@args: let a = with args; self; in { x = 1; };
}`);
    assert.deepStrictEqual(result.pkgList.map((pkg) => pkg.name).sort(), [
      "first",
      "fourth",
      "second",
    ]);
  });

  it("returns what it read, once, for malformed input", () => {
    for (const text of [
      `{ inputs = { a.url = "github:o/a"; `,
      `{ inputs = { a.url = "github:o/a }; }`,
      `{ inputs = { a.url = "github:o/a"; b = ; }; }`,
      "inputs = {",
      `{ inputs = { = "x"; }; }`,
      `{ inputs = { a.url = "x\${ "; }; }`,
      "",
      "\u0000\u0001{{{{",
    ]) {
      const result = parseFlakeText(text);
      assert.ok(Array.isArray(result.pkgList), text);
    }
    const partial = parseFlakeText(`{ inputs = { a.url = "github:o/a"; `);
    assert.deepStrictEqual(
      partial.pkgList.map((pkg) => pkg.name),
      ["a"],
    );
  });

  it("reads a large flake.nix in one pass", () => {
    const count = 20000;
    const inputs = Array.from(
      { length: count },
      (_, i) =>
        `    i${i} = { url = "github:o/r${i}"; inputs.nixpkgs.follows = "nixpkgs"; };`,
    ).join("\n");
    const nested = `${"{ a = ".repeat(5000)}1;${" }".repeat(5000)}`;
    const text = `{\n  inputs = {\n${inputs}\n  };\n  outputs = ${nested};\n}\n`;
    const started = Date.now();
    const result = parseFlakeText(text);
    assert.deepStrictEqual(result.pkgList.length, count);
    assert.ok(Date.now() - started < 20000, "parse took far too long");
    const hostile = parseFlakeText(`${"inputs = { ".repeat(100000)}`);
    assert.deepStrictEqual(hostile.pkgList, []);
  });
});

describe("parseFlakeReference", () => {
  const purlOf = (reference) =>
    flakeReferencePurl(parseFlakeReference(reference));
  const rev = "0123456789abcdef0123456789abcdef01234567";

  it("turns forge references into forge purls", () => {
    const cases = [
      ["github:NixOS/nixpkgs", "pkg:github/nixos/nixpkgs"],
      [
        "github:NixOS/nixpkgs/nixos-24.11",
        "pkg:github/nixos/nixpkgs@nixos-24.11",
      ],
      [`github:o/r/${rev}`, `pkg:github/o/r@${rev}`],
      ["github:o/r?ref=v1.2", "pkg:github/o/r@v1.2"],
      [`github:o/r?rev=${rev}&ref=main`, `pkg:github/o/r@${rev}`],
      ["github:o/r?dir=sub/dir", "pkg:github/o/r#sub/dir"],
      ["github:o/r/feature/x", "pkg:github/o/r@feature%2Fx"],
      ["git+https://github.com/o/r", "pkg:github/o/r"],
      ["git+https://github.com/o/r.git?ref=main", "pkg:github/o/r@main"],
      [`git+https://github.com/o/r?rev=${rev}`, `pkg:github/o/r@${rev}`],
      ["git+ssh://git@github.com/o/r.git", "pkg:github/o/r"],
      ["git+https://bitbucket.org/o/r", "pkg:bitbucket/o/r"],
      ["https://github.com/o/r/archive/v1.0.tar.gz", "pkg:github/o/r@v1.0"],
      [
        "https://github.com/o/r/archive/refs/tags/v1.0.tar.gz",
        "pkg:github/o/r@v1.0",
      ],
      [
        `tarball+https://github.com/o/r/archive/${rev}.tar.gz`,
        `pkg:github/o/r@${rev}`,
      ],
      ["https://bitbucket.org/o/r/get/v4.tar.gz", "pkg:bitbucket/o/r@v4"],
      ["https://api.github.com/repos/o/r/tarball/v5", "pkg:github/o/r@v5"],
    ];
    for (const [reference, expected] of cases) {
      assert.deepStrictEqual(purlOf(reference), expected, reference);
    }
  });

  it("recognises gitlab.com repositories without giving them a forge purl", () => {
    const cases = [
      ["gitlab:grp/proj/v2", "grp", "proj", "v2"],
      ["gitlab:Grp%2Fsub/Proj", "Grp/sub", "Proj", undefined],
      ["git+https://gitlab.com/grp/sub/proj.git", "grp/sub", "proj", undefined],
      [
        "https://gitlab.com/grp/proj/-/archive/v3/proj-v3.tar.gz",
        "grp",
        "proj",
        "v3",
      ],
    ];
    for (const [reference, owner, repo, ref] of cases) {
      const parsed = parseFlakeReference(reference);
      assert.deepStrictEqual(parsed.forge, "gitlab", reference);
      assert.deepStrictEqual(parsed.owner, owner, reference);
      assert.deepStrictEqual(parsed.repo, repo, reference);
      assert.deepStrictEqual(parsed.ref, ref, reference);
      // gitlab is not a registered purl type
      assert.deepStrictEqual(flakeReferencePurl(parsed), null, reference);
    }
  });

  it("gives no forge purl to anything that is not a forge repository", () => {
    for (const reference of [
      "sourcehut:~o/r",
      "git+https://git.example.com/o/r.git",
      "git+file:///srv/r",
      "github:o/r?host=git.example.com",
      "gitlab:o/r?host=gitlab.example.org",
      "https://example.com/x.tar.gz",
      "https://github.com/o/r/releases/download/v1/x.tar.gz",
      "tarball+https://example.com/x.tar.gz",
      "path:./local",
      "./local",
      "/abs/path",
      "nixpkgs",
      "nixpkgs/nixos-24.11",
      "flake:nixpkgs",
      "mercurial+https://hg.example.com/r",
    ]) {
      const parsed = parseFlakeReference(reference);
      assert.ok(parsed, reference);
      assert.deepStrictEqual(flakeReferencePurl(parsed), null, reference);
    }
    assert.deepStrictEqual(
      parseFlakeReference("nixpkgs/nixos-24.11").ref,
      "nixos-24.11",
    );
    assert.deepStrictEqual(parseFlakeReference("path:./local").path, "./local");
    assert.deepStrictEqual(parseFlakeReference("flake:nixpkgs").id, "nixpkgs");
  });

  it("returns undefined for text that is no flake reference", () => {
    for (const reference of [
      "",
      "github:",
      "github:onlyowner",
      "9:9",
      "ftp:x",
    ]) {
      assert.strictEqual(parseFlakeReference(reference), undefined, reference);
    }
    assert.strictEqual(parseFlakeReference(undefined), undefined);
    assert.strictEqual(parseFlakeReference({ type: "unknown" }), undefined);
  });
});

describe("parseFlakeLock forge and non-forge nodes", () => {
  const rev = "0123456789abcdef0123456789abcdef01234567";
  const lockWith = (nodes, rootInputs) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-flake-lock-forge-"));
    const file = join(dir, "flake.lock");
    try {
      writeFileSync(
        file,
        JSON.stringify({
          nodes: { ...nodes, root: { inputs: rootInputs } },
          root: "root",
          version: 7,
        }),
      );
      return parseFlakeLock(file);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  it("names github, gitlab and git remote nodes by their forge purl", () => {
    const result = lockWith(
      {
        gh: {
          locked: {
            type: "github",
            owner: "NixOS",
            repo: "nixpkgs",
            rev,
            narHash: `sha256-${"abc".padEnd(43, "A")}=`,
            lastModified: 1,
          },
        },
        gl: {
          locked: {
            type: "gitlab",
            owner: "grp",
            repo: "proj",
            rev,
            dir: "sub",
          },
        },
        gitgh: {
          locked: { type: "git", url: "https://github.com/o/r.git", rev },
        },
        tarball: {
          locked: {
            type: "tarball",
            url: `https://github.com/o/t/archive/${rev}.tar.gz`,
          },
        },
        refonly: {
          locked: { type: "github", owner: "o", repo: "x", ref: "v1" },
        },
      },
      { a: "gh", b: "gl", c: "gitgh", d: "tarball", e: "refonly" },
    );
    const purls = Object.fromEntries(
      result.pkgList.map((pkg) => [pkg.name, pkg.purl]),
    );
    assert.deepStrictEqual(purls, {
      gh: `pkg:github/nixos/nixpkgs@${rev}`,
      gl: `pkg:generic/gl@${rev}?vcs_url=git%2Bhttps:%2F%2Fgitlab.com%2Fgrp%2Fproj%40${rev}#sub`,
      gitgh: `pkg:github/o/r@${rev}`,
      tarball: `pkg:github/o/t@${rev}`,
      refonly: "pkg:github/o/x@v1",
    });
    const gh = result.pkgList.find((pkg) => pkg.name === "gh");
    assert.deepStrictEqual(gh.version, rev);
    assert.deepStrictEqual(gh["bom-ref"], gh.purl);
    for (const name of [
      "cdx:nix:nar_hash",
      "cdx:nix:last_modified",
      "cdx:nix:revision",
      "cdx:nix:vcs_url",
      "cdx:nix:download_url",
    ]) {
      assert.ok(
        gh.properties.some((p) => p.name === name),
        name,
      );
    }
    assert.ok(!gh.properties.some((p) => p.name === "cdx:purl:proposedType"));
    // The root inputs are looked up through the lock file's own mapping.
    assert.deepStrictEqual(Object.keys(result.rootInputsByName).sort(), [
      "a",
      "b",
      "c",
      "d",
      "e",
    ]);
    assert.deepStrictEqual(result.rootInputsByName.a, gh["bom-ref"]);
    assert.deepStrictEqual(result.rootInputs.length, 5);
  });

  it("keeps the generic purl of nodes that are not on a forge", () => {
    const result = lockWith(
      {
        sh: {
          locked: { type: "sourcehut", owner: "~o", repo: "r", rev },
        },
        local: { locked: { type: "path", path: "/srv/x" } },
        selfhosted: {
          locked: { type: "git", url: "https://git.example.com/o/r.git", rev },
        },
        enterprise: {
          locked: {
            type: "github",
            owner: "o",
            repo: "r",
            host: "ghe.example.com",
            rev,
          },
        },
        indirect: { locked: { type: "indirect", id: "nixpkgs" } },
      },
      {},
    );
    const byName = Object.fromEntries(
      result.pkgList.map((pkg) => [pkg.name, pkg]),
    );
    assert.deepStrictEqual(
      byName.sh.purl,
      `pkg:generic/sh@${rev}?vcs_url=git%2Bhttps:%2F%2Fgit.sr.ht%2F~o%2Fr%40${rev}`,
    );
    assert.deepStrictEqual(byName.local.purl, "pkg:generic/local@latest");
    assert.deepStrictEqual(
      byName.selfhosted.purl,
      `pkg:generic/selfhosted@${rev}?vcs_url=git%2Bhttps:%2F%2Fgit.example.com%2Fo%2Fr%40${rev}`,
    );
    assert.deepStrictEqual(
      byName.enterprise.purl.startsWith("pkg:generic/"),
      true,
    );
    assert.deepStrictEqual(byName.indirect.purl, "pkg:generic/indirect@latest");
    for (const pkg of result.pkgList) {
      assert.ok(
        pkg.properties.some(
          (p) => p.name === "cdx:purl:proposedType" && p.value === "nix",
        ),
        pkg.name,
      );
    }
  });
});

it("readMesonWraps() reads the version a wrap pins and what it provides", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-wraps-"));
  try {
    writeFileSync(
      join(dir, "google-brotli.wrap"),
      readFileSync(
        join(
          "test",
          "data",
          "brotli-exposure",
          "meson-wrap",
          "subprojects",
          "google-brotli.wrap",
        ),
      ),
    );
    writeFileSync(
      join(dir, "zstd.wrap"),
      "[wrap-file]\ndirectory = zstd-1.5.6\nsource_filename = zstd-1.5.6.tar.gz\n\n[provide]\nlibzstd = libzstd_dep\n",
    );
    writeFileSync(
      join(dir, "fmt.wrap"),
      "[wrap-git]\nurl = https://github.com/fmtlib/fmt.git\nrevision = v11.0.2\n\n[provide]\ndependency_names = fmt\n",
    );
    writeFileSync(
      join(dir, "head.wrap"),
      "[wrap-git]\nurl = https://example.com/head.git\nrevision = head\n",
    );
    // Every provided dependency would carry a copy of these.
    writeFileSync(
      join(dir, "longrev.wrap"),
      `[wrap-file]\nwrapdb_version = 1.0-${"r".repeat(32000)}\n`,
    );
    writeFileSync(
      join(dir, "longver.wrap"),
      `[wrap-git]\nrevision = 1.${"0".repeat(32000)}\n`,
    );
    writeFileSync(join(dir, "notes.txt"), "not a wrap");
    const wraps = readMesonWraps(dir);
    assert.deepStrictEqual(wraps.get("longrev"), {
      wrap: "longrev",
      version: "1.0",
      source: "wrapdb_version",
    });
    assert.strictEqual(wraps.has("longver"), false);
    assert.deepStrictEqual(wraps.get("libbrotlidec"), {
      wrap: "google-brotli",
      version: "1.1.0",
      source: "wrapdb_version",
      revision: "3",
    });
    assert.strictEqual(
      wraps.get("brotli")?.version,
      "1.1.0",
      "program names count",
    );
    assert.deepStrictEqual(wraps.get("libzstd"), {
      wrap: "zstd",
      version: "1.5.6",
      source: "directory",
    });
    assert.strictEqual(wraps.get("fmt")?.version, "11.0.2");
    assert.strictEqual(wraps.get("fmt")?.source, "revision");
    assert.strictEqual(wraps.has("head"), false, "a branch name is no version");
    assert.strictEqual(readMesonWraps(join(dir, "missing")).size, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("readMesonWraps() does not let a section name reach Object.prototype", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-wraps-"));
  try {
    writeFileSync(
      join(dir, "zlib.wrap"),
      "[wrap-file]\ndirectory = zlib-1.3.1\n\n[__proto__]\nCDXGEN_WRAP_POLLUTED = yes\n\n[constructor]\nCDXGEN_WRAP_POLLUTED = yes\n",
    );
    const wraps = readMesonWraps(dir);
    assert.strictEqual(wraps.get("zlib")?.version, "1.3.1");
    assert.strictEqual({}.CDXGEN_WRAP_POLLUTED, undefined);
    assert.strictEqual(Object.CDXGEN_WRAP_POLLUTED, undefined);
  } finally {
    delete Object.prototype.CDXGEN_WRAP_POLLUTED;
    delete Object.CDXGEN_WRAP_POLLUTED;
    rmSync(dir, { recursive: true, force: true });
  }
});

it("parseCmakeLikeFile() reads the wraps of a subprojects directory once per run", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-wraps-once-"));
  try {
    mkdirSync(join(dir, "subprojects"));
    writeFileSync(
      join(dir, "subprojects", "zstd.wrap"),
      "[wrap-file]\ndirectory = zstd-1.5.6\n\n[provide]\nlibzstd = libzstd_dep\n",
    );
    writeFileSync(
      join(dir, "meson.build"),
      "zstd_dep = dependency('libzstd')\n",
    );
    // The same wraps through a symlinked subprojects directory.
    mkdirSync(join(dir, "linked"));
    // A junction needs no extra privilege on Windows.
    symlinkSync(
      join(dir, "subprojects"),
      join(dir, "linked", "subprojects"),
      process.platform === "win32" ? "junction" : "dir",
    );
    writeFileSync(
      join(dir, "linked", "meson.build"),
      "zstd_dep = dependency('libzstd')\n",
    );
    resetMesonWrapsCache();
    let retMap = parseCmakeLikeFile(join(dir, "meson.build"), "generic");
    assert.strictEqual(retMap.pkgList[0]?.version, "1.5.6");
    // Gone from disk, still known to this run: neither the same directory nor
    // one whose subprojects link to it reads the wraps again.
    rmSync(join(dir, "subprojects", "zstd.wrap"));
    retMap = parseCmakeLikeFile(join(dir, "meson.build"), "generic");
    assert.strictEqual(retMap.pkgList[0]?.version, "1.5.6");
    retMap = parseCmakeLikeFile(join(dir, "linked", "meson.build"), "generic");
    assert.strictEqual(retMap.pkgList[0]?.version, "1.5.6");
    // The next run reads the directory afresh.
    resetMesonWrapsCache();
    retMap = parseCmakeLikeFile(join(dir, "meson.build"), "generic");
    assert.strictEqual(retMap.pkgList[0]?.version, "");
  } finally {
    resetMesonWrapsCache();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("readMesonWraps() and parseVcpkgManifest() do not block on a FIFO", async () => {
  if (process.platform === "win32") {
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-fifo-"));
  try {
    const { execFileSync } = await import("node:child_process");
    mkdirSync(join(dir, "subprojects"));
    execFileSync("mkfifo", [join(dir, "subprojects", "zlib.wrap")]);
    execFileSync("mkfifo", [join(dir, "vcpkg.json")]);
    assert.strictEqual(readMesonWraps(join(dir, "subprojects")).size, 0);
    const { parseVcpkgManifest } = await import("./cppEvidence.js");
    assert.deepStrictEqual(parseVcpkgManifest(dir), {
      parentComponent: undefined,
      pkgList: [],
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("parses a compose file whose services only build, and ignores other YAML", () => {
  const composeText = [
    "services:",
    "  web:",
    "    build:",
    "      dockerfile: ./ci/Dockerfile",
    "      context: .",
    "  worker:",
    "    build: ./worker",
    "",
  ].join("\n");
  assert.deepStrictEqual(parseContainerSpecData(composeText), [
    { service: "web" },
    { ociSpec: "./ci/Dockerfile" },
    { service: "worker" },
    { ociSpec: "./worker" },
  ]);
  assert.deepStrictEqual(
    parseContainerSpecData("name: demo\nversion: 1\n"),
    [],
  );
  assert.deepStrictEqual(parseContainerSpecData("just text: [unclosed"), []);
});

it("parseMakeDFile collapses `..` so an included file is listed once per package", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-depinfo-"));
  try {
    const crate = "/r/clang-sys-1.9.1";
    const libD = path.join(dir, "clang_sys-c53b4a9b849d5906.d");
    const buildD = path.join(dir, "build_script_build-ab5711761a4cea53.d");
    writeFileSync(
      libD,
      `${crate}/src/lib.rs:\n${crate}/src/../build/macros.rs:\n`,
    );
    writeFileSync(buildD, `${crate}/build.rs:\n${crate}/build/macros.rs:\n`);
    const uncD = path.join(dir, "unc_crate-0123456789abcdef.d");
    writeFileSync(uncD, "//server/share/c/src/../build/x.rs:\n");
    assert.deepStrictEqual(parseMakeDFile(uncD).unc_crate, [
      "//server/share/c/build/x.rs",
    ]);
    assert.deepStrictEqual(parseMakeDFile(libD).clang_sys, [
      `${crate}/src/lib.rs`,
      `${crate}/build/macros.rs`,
    ]);
    const merged = collectCargoDepInfoFiles([libD, buildD], {
      crateToPackage: new Map([
        ["clang_sys", "clang-sys"],
        ["build_script_build", "clang-sys"],
      ]),
    });
    const files = Object.values(merged).flat();
    assert.deepStrictEqual(
      files.filter((f) => f.endsWith("build/macros.rs")),
      [`${crate}/build/macros.rs`],
    );
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});

it("parseMakeDFile reads a source path whose spaces rustc escaped", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "cdxgen-depinfo-space-"));
  try {
    const dFile = path.join(dir, "spaced-0123456789abcdef.d");
    writeFileSync(
      dFile,
      "/r/my\\ crate/src/lib.rs:\n/r/my\\ crate/src/../build/x.rs:\n" +
        "C:\\r\\my\\ crate\\src\\main.rs:\n",
    );
    assert.deepStrictEqual(parseMakeDFile(dFile).spaced, [
      "/r/my crate/src/lib.rs",
      "/r/my crate/build/x.rs",
      "C:/r/my crate/src/main.rs",
    ]);
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});

describe("parseFlakeNix reads awkward inputs blocks", () => {
  const parseFlakeText = (text) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-flake-awkward-"));
    try {
      const file = join(dir, "flake.nix");
      writeFileSync(file, text);
      return parseFlakeNix(file);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const purls = (result) => result.pkgList.map((pkg) => pkg.purl).sort();
  const prop = (pkg, name) =>
    pkg.properties.filter((p) => p.name === name).map((p) => p.value);

  it("keeps the bindings that follow a with inside a let binding", () => {
    const result = parseFlakeText(
      `{ inputs = let a = with x; y; b = "github:o/b"; in { a.url = "github:o/a"; }; }`,
    );
    assert.deepStrictEqual(purls(result), ["pkg:github/o/a"]);
    const nested = parseFlakeText(
      `{ inputs = { x = let l = with pkgs; 1; in 2; a.url = "github:o/a"; }; }`,
    );
    assert.deepStrictEqual(purls(nested), ["pkg:github/o/a"]);
  });

  it("keeps the inputs of a set that is merged with another set", () => {
    const merged = parseFlakeText(
      `{ inputs = { a.url = "github:o/a"; } // extra; outputs = _: {}; }`,
    );
    assert.deepStrictEqual(purls(merged), ["pkg:github/o/a"]);
    const letIn = parseFlakeText(
      `{ inputs = let u = "github:o/c"; in { a.url = "github:o/a"; b.url = u; }; }`,
    );
    assert.deepStrictEqual(purls(letIn), ["pkg:github/o/a"]);
  });

  it("reads a deeply nested block that is not an attribute set in linear time", () => {
    const body = Array.from({ length: 50000 }, (_, i) => `x${i}.y = "v";`).join(
      "\n",
    );
    let nested = `{ ${body} }`;
    for (let level = 0; level < 60; level++) {
      nested = `{ a = ${nested}; x }`;
    }
    const started = Date.now();
    const result = parseFlakeText(
      `{ inputs.a.url = "github:o/a"; foo = ${nested}; }`,
    );
    // The bound is generous; the point is that 60 failing levels do not
    // read the body 60 times over.
    assert.ok(Date.now() - started < 10000);
    assert.deepStrictEqual(purls(result), ["pkg:github/o/a"]);
  });

  it("names the input of every component", () => {
    const result = parseFlakeText(
      `{ inputs = { a.url = "github:o/a"; b.url = "github:o/a"; }; }`,
    );
    assert.deepStrictEqual(
      result.pkgList.map((pkg) => prop(pkg, "cdx:nix:inputName")),
      [["a"], ["b"]],
    );
  });

  it("uses the same branch or tag whichever way the reference is written", () => {
    const result = parseFlakeText(`{ inputs = {
      a.url = "github:o/a?ref=refs/heads/main";
      b.url = "git+https://github.com/o/b?ref=refs/tags/v1";
      c.url = "https://codeload.github.com/o/c/tar.gz/refs/heads/dev";
      d.url = "https://github.com/o/d/archive/refs/tags/v2.tar.gz";
      e.url = "github:o/e/refs/heads/x";
    }; }`);
    assert.deepStrictEqual(purls(result), [
      "pkg:github/o/a@main",
      "pkg:github/o/b@v1",
      "pkg:github/o/c@dev",
      "pkg:github/o/d@v2",
      "pkg:github/o/e@x",
    ]);
  });

  it("keeps the forge purl and records a dir that is not inside the repository", () => {
    const result = parseFlakeText(`{ inputs = {
      a.url = "github:o/a?dir=/etc";
      b.url = "github:o/b?dir=../x";
      c.url = "github:o/c?dir=a//b";
      d.url = "github:o/d?dir=sub/dir";
      e.url = "github:o/e?dir=./sub";
    }; }`);
    assert.deepStrictEqual(purls(result), [
      "pkg:github/o/a",
      "pkg:github/o/b",
      "pkg:github/o/c",
      "pkg:github/o/d#sub/dir",
      "pkg:github/o/e#sub",
    ]);
    const byName = Object.fromEntries(result.pkgList.map((p) => [p.name, p]));
    assert.deepStrictEqual(prop(byName.a, "cdx:nix:unusableDir"), ["/etc"]);
    assert.deepStrictEqual(prop(byName.b, "cdx:nix:unusableDir"), ["../x"]);
    assert.deepStrictEqual(prop(byName.c, "cdx:nix:unusableDir"), ["a//b"]);
    assert.deepStrictEqual(prop(byName.d, "cdx:nix:unusableDir"), []);
  });

  it("gives attribute-style inputs the reference text of the URL form", () => {
    const rev40 = "a".repeat(40);
    const result = parseFlakeText(`{ inputs = {
      a = { type = "indirect"; id = "nixpkgs"; ref = "nixos-24.11"; };
      b = { type = "path"; path = "./x"; };
      c = { type = "git"; url = "https://example.com/r.git"; ref = "main"; rev = "${rev40}"; };
      d = { type = "tarball"; url = "https://example.com/x.tar.gz"; };
      e = { type = "file"; url = "https://example.com/f"; };
      f = { type = "mercurial"; url = "https://example.com/hg"; };
      g = { type = "github"; owner = "O"; repo = "R"; ref = "m"; dir = "sub"; };
    }; }`);
    const text = Object.fromEntries(
      result.pkgList.map((p) => [p.name, prop(p, "cdx:nix:input_url")]),
    );
    assert.deepStrictEqual(text, {
      a: ["flake:nixpkgs/nixos-24.11"],
      b: ["path:./x"],
      c: [`git+https://example.com/r.git?ref=main&rev=${rev40}`],
      d: ["tarball+https://example.com/x.tar.gz"],
      e: ["file+https://example.com/f"],
      f: ["hg+https://example.com/hg"],
      g: ["github:O/R/m?dir=sub"],
    });
  });

  it("names an input on another host by that host, not as github.com", () => {
    const rev64 = "b".repeat(64);
    const result = parseFlakeText(`{ inputs = {
      a.url = "github:o/a?host=ghe.example.com";
      b.url = "gitlab:o/b?host=git.example.com";
      c = { type = "github"; owner = "O"; repo = "R"; host = "ghe.example.com"; };
      d.url = "https://github.com:8443/o/d.git";
      e.url = "github:o//e";
      f.url = "github:o/f/";
      g.url = "github:o/g/${rev64}";
    }; }`);
    const byName = Object.fromEntries(result.pkgList.map((p) => [p.name, p]));
    assert.deepStrictEqual(
      decodeURIComponent(byName.a.purl),
      "pkg:generic/a@latest?vcs_url=git+https://ghe.example.com/o/a",
    );
    assert.deepStrictEqual(
      decodeURIComponent(byName.b.purl),
      "pkg:generic/b@latest?vcs_url=git+https://git.example.com/o/b",
    );
    assert.deepStrictEqual(
      decodeURIComponent(byName.c.purl),
      "pkg:generic/c@latest?vcs_url=git+https://ghe.example.com/O/R",
    );
    assert.ok(!byName.a.purl.startsWith("pkg:github/"));
    // a plain https URL is a tarball: its address is the download
    assert.deepStrictEqual(
      decodeURIComponent(byName.d.purl),
      "pkg:generic/d@latest?download_url=https://github.com:8443/o/d.git",
    );
    assert.deepStrictEqual(byName.e.purl, "pkg:github/o/e");
    assert.deepStrictEqual(byName.f.purl, "pkg:github/o/f");
    assert.deepStrictEqual(byName.g.purl, `pkg:github/o/g@${rev64}`);
  });
});

describe("parseFlakeLock reads damaged and enterprise lock files", () => {
  const parseLock = (lock) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-flake-lock-"));
    try {
      const file = join(dir, "flake.lock");
      writeFileSync(
        file,
        typeof lock === "string" ? lock : JSON.stringify(lock),
      );
      return parseFlakeLock(file);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const rev = "0123456789abcdef0123456789abcdef01234567";
  const github = (owner, repo, extra = {}) => ({
    locked: { type: "github", owner, repo, rev, ...extra },
  });
  const prop = (pkg, name) =>
    pkg.properties.filter((p) => p.name === name).map((p) => p.value);

  it("skips a malformed node with one warning and reads the rest, root included", () => {
    const warnings = [];
    const originalWarn = console.warn;
    let result;
    console.warn = (message) => warnings.push(String(message));
    try {
      result = parseLock({
        nodes: {
          a: github("o", "a"),
          nullNode: null,
          numericRev: {
            locked: { type: "github", owner: "o", repo: "n", rev: 5 },
          },
          noFields: { locked: {} },
          lockedString: { locked: "x" },
          b: github("o", "b"),
          root: { inputs: { a: "a", b: "b", n: "nullNode" } },
        },
        root: "root",
        version: 7,
      });
    } finally {
      console.warn = originalWarn;
    }
    assert.deepStrictEqual(result.pkgList.map((pkg) => pkg.name).sort(), [
      "a",
      "b",
      "noFields",
    ]);
    assert.deepStrictEqual(Object.keys(result.rootInputsByName).sort(), [
      "a",
      "b",
    ]);
    assert.deepStrictEqual(result.rootInputs.length, 2);
    const own = warnings.filter((w) => w.includes("malformed"));
    assert.deepStrictEqual(own.length, 1);
    assert.ok(own[0].includes("nullNode"));
    assert.ok(own[0].includes("numericRev"));
  });

  it("uses the host of a lock node for its URLs and does not call it github.com", () => {
    const result = parseLock({
      nodes: {
        ghe: github("o", "r", { host: "ghe.example.com" }),
        gl: {
          locked: {
            type: "gitlab",
            owner: "g",
            repo: "r",
            rev,
            host: "git.example.com",
          },
        },
        port: {
          locked: { type: "git", url: "https://github.com:8443/o/p.git", rev },
        },
        root: { inputs: { ghe: "ghe", gl: "gl", port: "port" } },
      },
      root: "root",
      version: 7,
    });
    const byName = Object.fromEntries(result.pkgList.map((p) => [p.name, p]));
    assert.ok(!byName.ghe.purl.startsWith("pkg:github/"));
    assert.deepStrictEqual(
      decodeURIComponent(byName.ghe.purl),
      `pkg:generic/ghe@${rev}?vcs_url=git+https://ghe.example.com/o/r@${rev}`,
    );
    assert.deepStrictEqual(prop(byName.ghe, "cdx:nix:vcs_url"), [
      `git+https://ghe.example.com/o/r@${rev}`,
    ]);
    assert.deepStrictEqual(prop(byName.ghe, "cdx:nix:download_url"), [
      `https://ghe.example.com/o/r/archive/${rev}.tar.gz`,
    ]);
    assert.deepStrictEqual(prop(byName.gl, "cdx:nix:vcs_url"), [
      `git+https://git.example.com/g/r@${rev}`,
    ]);
    assert.deepStrictEqual(prop(byName.gl, "cdx:nix:download_url"), [
      `https://git.example.com/g/r/-/archive/${rev}/r-${rev}.tar.gz`,
    ]);
    assert.ok(!byName.port.purl.startsWith("pkg:github/"));
  });

  it("treats a 64 character revision as a revision", () => {
    const rev64 = "c".repeat(64);
    const result = parseLock({
      nodes: {
        a: { locked: { type: "github", owner: "o", repo: "a", rev: rev64 } },
        root: { inputs: { a: "a" } },
      },
      root: "root",
      version: 7,
    });
    assert.deepStrictEqual(result.pkgList[0].purl, `pkg:github/o/a@${rev64}`);
  });

  it("records the input name of a node that the root names more than once", () => {
    const result = parseLock({
      nodes: {
        n: github("o", "n"),
        root: { inputs: { first: "n", second: ["first"] } },
      },
      root: "root",
      version: 7,
    });
    assert.deepStrictEqual(prop(result.pkgList[0], "cdx:nix:inputName"), [
      "first",
      "second",
    ]);
  });

  it("links nodes through plain, nested and passed-through inputs", () => {
    const result = parseLock({
      nodes: {
        leaf: github("o", "leaf", { rev: "1".repeat(40) }),
        mid: {
          inputs: { leaf: "leaf" },
          locked: {
            type: "github",
            owner: "o",
            repo: "mid",
            rev: "2".repeat(40),
          },
        },
        wrapper: { inputs: { leaf: "leaf" } },
        top: {
          inputs: {
            mid: "mid",
            viaWrapper: "wrapper",
            up: ["mid", "leaf"],
            self: "top",
          },
          locked: {
            type: "github",
            owner: "o",
            repo: "top",
            rev: "3".repeat(40),
          },
        },
        root: { inputs: { top: "top" } },
      },
      root: "root",
      version: 7,
    });
    const ref = (name) =>
      result.pkgList.find((p) => p.name === name)["bom-ref"];
    const dependsOn = (name) =>
      result.dependencies.find((d) => d.ref === ref(name))?.dependsOn.sort();
    assert.deepStrictEqual(dependsOn("top"), [ref("leaf"), ref("mid")].sort());
    assert.deepStrictEqual(dependsOn("mid"), [ref("leaf")]);
    assert.deepStrictEqual(dependsOn("leaf"), undefined);
    assert.deepStrictEqual(result.rootInputs, [ref("top")]);
  });
});

// The parsed packages as text, without the paths of the files they were read
// from: a temporary directory has a random name that can hold any short text.
const visibleText = (result) =>
  JSON.stringify(result, (key, value) =>
    key === "evidence" || value?.name === "internal:SrcFile"
      ? undefined
      : value,
  );

describe("parseFlakeNix names inputs on other hosts and keeps credentials out", () => {
  const parseFlakeText = (text) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-flake-hosts-"));
    try {
      const file = join(dir, "flake.nix");
      writeFileSync(file, text);
      return parseFlakeNix(file);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const decoded = (result) =>
    Object.fromEntries(
      result.pkgList.map((pkg) => [pkg.name, decodeURIComponent(pkg.purl)]),
    );
  const prop = (pkg, name) =>
    pkg.properties.filter((p) => p.name === name).map((p) => p.value);
  const commit = "0123456789abcdef0123456789abcdef01234567";

  it("gives git remotes, sourcehut and archives a locator and the pinned version", () => {
    const result = parseFlakeText(`{ inputs = {
      d.url = "git+https://gitea.example.com/o/r?ref=v1";
      c.url = "git+https://gitlab.corp.com/grp/proj.git";
      e.url = "git+https://git.example.com/x/y?ref=main&rev=${commit}";
      s.url = "git+ssh://git@git.example.com:2222/x/y.git";
      sh.url = "sourcehut:~me/proj";
      p.url = "git+https://github.com:8443/o/r";
      t.url = "https://example.com/a.tgz?token=abc";
      f.url = "file+file:///etc/x";
    }; }`);
    assert.deepStrictEqual(decoded(result), {
      d: "pkg:generic/d@v1?vcs_url=git+https://gitea.example.com/o/r@v1",
      c: "pkg:generic/c@latest?vcs_url=git+https://gitlab.corp.com/grp/proj",
      e: `pkg:generic/e@${commit}?vcs_url=git+https://git.example.com/x/y@${commit}`,
      s: "pkg:generic/s@latest?vcs_url=git+ssh://git@git.example.com:2222/x/y",
      sh: "pkg:generic/sh@latest?vcs_url=git+https://git.sr.ht/~me/proj",
      p: "pkg:generic/p@latest?vcs_url=git+https://github.com:8443/o/r",
      t: "pkg:generic/t@latest?download_url=https://example.com/a.tgz",
      f: "pkg:generic/f@latest",
    });
  });

  it("tags a self-hosted GitLab like gitlab.com", () => {
    const result = parseFlakeText(
      `{ inputs = { gl.url = "gitlab:o/r?host=git.corp.com"; gh.url = "github:o/r?host=ghe.corp.com"; }; }`,
    );
    const type = (name) =>
      prop(
        result.pkgList.find((p) => p.name === name),
        "cdx:purl:proposedType",
      );
    assert.deepStrictEqual(type("gl"), ["gitlab"]);
    assert.deepStrictEqual(type("gh"), ["nix"]);
  });

  it("drops credentials from the reference and the locators", () => {
    const result = parseFlakeText(`{ inputs = {
      a.url = "git+https://user:s3cr3t@git.example.com/o/r?ref=main";
      d.url = "tarball+https://u:p@x.org/a.tgz?access_token=zzTOKENVALUE";
      e = { type = "git"; url = "https://user:tok@git.example.com/o/e.git"; };
    }; }`);
    const serialised = visibleText(result);
    for (const secret of ["s3cr3t", "user:", "u:p@", "tok@", "zzTOKEN"]) {
      assert.ok(!serialised.includes(secret), secret);
    }
    const byName = Object.fromEntries(result.pkgList.map((p) => [p.name, p]));
    assert.deepStrictEqual(prop(byName.a, "cdx:nix:input_url"), [
      "git+https://git.example.com/o/r?ref=main",
    ]);
    assert.deepStrictEqual(prop(byName.d, "cdx:nix:input_url"), [
      "tarball+https://x.org/a.tgz",
    ]);
    assert.deepStrictEqual(
      decoded(result).e,
      "pkg:generic/e@latest?vcs_url=git+https://git.example.com/o/e",
    );
  });

  it("keeps the forge purl when dir is a Windows or UNC path", () => {
    const result = parseFlakeText(`{ inputs = {
      a.url = "github:o/a?dir=C:%5Cx";
      b.url = "github:o/b?dir=a%5Cb";
      c.url = "github:o/c?dir=%5C%5Chost%5Cshare";
    }; }`);
    assert.deepStrictEqual(decoded(result), {
      a: "pkg:github/o/a",
      b: "pkg:github/o/b",
      c: "pkg:github/o/c",
    });
    assert.deepStrictEqual(
      result.pkgList.map((p) => prop(p, "cdx:nix:unusableDir")),
      [["C:\\x"], ["a\\b"], ["\\\\host\\share"]],
    );
  });

  it("warns about inputs that name no source instead of dropping them silently", () => {
    const warnings = [];
    const original = console.warn;
    console.warn = (message) => warnings.push(String(message));
    let result;
    try {
      result = parseFlakeText(`{ inputs = {
        ok.url = "github:o/ok";
        interpolated.url = "github:o/\${rev}";
        concatenated.url = "github:o/" + "x";
        \${dyn}.url = "github:o/dyn";
        "".url = "github:o/empty";
        computed = mkInput 1;
      }; }`);
    } finally {
      console.warn = original;
    }
    assert.deepStrictEqual(
      result.pkgList.map((p) => p.name),
      ["ok"],
    );
    const own = warnings.filter((w) => w.includes("Skipped flake input"));
    assert.deepStrictEqual(own.length, 1);
    for (const text of [
      "interpolated",
      "concatenated",
      "empty name",
      "computed name",
      "computed",
    ]) {
      assert.ok(own[0].includes(text), text);
    }
  });

  it("warns about a file that does not start with an attribute set", () => {
    const warnings = [];
    const original = console.warn;
    console.warn = (message) => warnings.push(String(message));
    try {
      parseFlakeText(`) { inputs.a.url = "github:o/a"; }`);
    } finally {
      console.warn = original;
    }
    assert.ok(warnings.some((w) => w.includes("does not start with")));
  });
});

describe("parseFlakeLock reads other kinds of nodes and long chains", () => {
  const parseLock = (lock) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-flake-lock-kinds-"));
    try {
      const file = join(dir, "flake.lock");
      writeFileSync(file, JSON.stringify(lock));
      return parseFlakeLock(file);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const commit = "4123456789abcdef0123456789abcdef01234567";

  it("gives git, tarball, file, mercurial and sourcehut nodes a locator", () => {
    const result = parseLock({
      nodes: {
        git2: {
          locked: {
            type: "git",
            url: "ssh://git@git.example.com/team/proj.git",
            rev: commit,
          },
        },
        tar: {
          locked: {
            type: "tarball",
            url: "https://u:p@example.com/x/y.tar.gz?token=1",
          },
        },
        file: { locked: { type: "file", url: "https://example.com/f.txt" } },
        hg: {
          locked: {
            type: "mercurial",
            url: "https://hg.example.com/r",
            rev: commit,
          },
        },
        sh: {
          locked: {
            type: "sourcehut",
            owner: "~me",
            repo: "proj",
            rev: commit,
          },
        },
        local: { locked: { type: "path", path: "./local" } },
        root: { inputs: {} },
      },
      root: "root",
      version: 7,
    });
    const purls = Object.fromEntries(
      result.pkgList.map((p) => [p.name, decodeURIComponent(p.purl)]),
    );
    assert.deepStrictEqual(purls, {
      git2: `pkg:generic/git2@${commit}?vcs_url=git+ssh://git@git.example.com/team/proj@${commit}`,
      tar: "pkg:generic/tar@latest?download_url=https://example.com/x/y.tar.gz",
      file: "pkg:generic/file@latest?download_url=https://example.com/f.txt",
      hg: `pkg:generic/hg@${commit}?vcs_url=hg+https://hg.example.com/r@${commit}`,
      sh: `pkg:generic/sh@${commit}?vcs_url=git+https://git.sr.ht/~me/proj@${commit}`,
      local: "pkg:generic/local@latest",
    });
    assert.ok(!JSON.stringify(result).includes("u:p"));
    const git2 = result.pkgList.find((p) => p.name === "git2");
    assert.deepStrictEqual(
      git2.properties
        .filter((p) => p.name === "cdx:nix:vcs_url")
        .map((p) => p.value),
      [`git+ssh://git@git.example.com/team/proj@${commit}`],
    );
  });

  it("keeps the edges behind a long chain of nodes that lock nothing", () => {
    const length = 20000;
    const nodes = {
      end: { locked: { type: "github", owner: "o", repo: "end", rev: commit } },
      app: {
        inputs: { link: "p0" },
        locked: { type: "github", owner: "o", repo: "app", rev: commit },
      },
      root: { inputs: { app: "app" } },
    };
    for (let i = 0; i < length; i++) {
      nodes[`p${i}`] = {
        inputs: { next: i + 1 < length ? `p${i + 1}` : "end" },
      };
    }
    const started = Date.now();
    const result = parseLock({ nodes, root: "root", version: 7 });
    // The bound is generous: the point is that the walk neither overflows
    // the stack nor takes time in proportion to the square of the chain.
    assert.ok(Date.now() - started < 10000);
    assert.deepStrictEqual(result.pkgList.length, 2);
    assert.deepStrictEqual(result.dependencies, [
      {
        ref: `pkg:github/o/app@${commit}`,
        dependsOn: [`pkg:github/o/end@${commit}`],
      },
    ]);
  });
});

describe("flake.nix and flake.lock reading of credentials, usernames and escapes", () => {
  const parseFlakeText = (text) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-flake-escapes-"));
    try {
      const file = join(dir, "flake.nix");
      writeFileSync(file, text);
      return parseFlakeNix(file);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const parseLock = (lock) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-flake-lock-"));
    try {
      const file = join(dir, "flake.lock");
      writeFileSync(file, JSON.stringify(lock));
      return parseFlakeLock(file);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const decoded = (result) =>
    Object.fromEntries(
      result.pkgList.map((pkg) => [pkg.name, decodeURIComponent(pkg.purl)]),
    );
  const prop = (pkg, name) =>
    pkg.properties.filter((p) => p.name === name).map((p) => p.value);
  const hash = "0123456789abcdef0123456789abcdef01234567";

  it("drops the token like parameters and the fragment of an input reference", () => {
    const result = parseFlakeText(`{ inputs = {
      a.url = "github:o/a?host=user:PWSECRETX@evilhost.example";
      b.url = "flake:o/b?token=TOKENSECRETY";
      c.url = "path:./c?host=SECRETHOSTZ@h.com";
      d.url = "https://example.com/d.tgz#s3cr3tFRAG";
      e.url = "git+https://h.example.com/o/e?ref=main&access_token=xTOKENSECRETW";
      f.url = "github:o/f?dir=sub&password=PWSECRETV";
      g.url = "github:o/g?ref=v1&host=ghe.example.com";
    }; }`);
    const serialised = visibleText(result);
    for (const secret of [
      "PWSECRETX",
      "evilhost",
      "TOKENSECRETY",
      "SECRETHOSTZ",
      "s3cr3tFRAG",
      "TOKENSECRETW",
      "PWSECRETV",
    ]) {
      assert.ok(!serialised.includes(secret), secret);
    }
    const byName = Object.fromEntries(result.pkgList.map((p) => [p.name, p]));
    const reference = (name) => prop(byName[name], "cdx:nix:input_url");
    assert.deepStrictEqual(reference("e"), [
      "git+https://h.example.com/o/e?ref=main",
    ]);
    assert.deepStrictEqual(reference("f"), ["github:o/f?dir=sub"]);
    assert.deepStrictEqual(reference("g"), [
      "github:o/g?ref=v1&host=ghe.example.com",
    ]);
    assert.deepStrictEqual(reference("d"), ["https://example.com/d.tgz"]);
  });

  it("keeps the forge purl of a github.com remote that has a user name", () => {
    const result = parseFlakeText(`{ inputs = {
      a.url = "git+https://user@github.com/o/a";
      b.url = "git+https://tok@github.com/o/b.git";
      c.url = "git+ssh://git@github.com/o/c";
    }; }`);
    assert.deepStrictEqual(decoded(result), {
      a: "pkg:github/o/a",
      b: "pkg:github/o/b",
      c: "pkg:github/o/c",
    });
    assert.ok(!visibleText(result).includes("tok@"));
    const lock = parseLock({
      nodes: {
        ssh: {
          locked: { type: "git", url: "ssh://git@github.com/o/d", rev: hash },
        },
        root: { inputs: { ssh: "ssh" } },
      },
      root: "root",
      version: 7,
    });
    assert.deepStrictEqual(decoded(lock), { ssh: `pkg:github/o/d@${hash}` });
  });

  it("writes the version control locator of a mercurial remote", () => {
    const result = parseFlakeText(`{ inputs = {
      h.url = "hg+https://hg.example.com/repo";
    }; }`);
    assert.deepStrictEqual(
      decoded(result).h,
      "pkg:generic/h@latest?vcs_url=hg+https://hg.example.com/repo",
    );
  });

  it("makes the properties and the purl of a lock node with a bad host agree", () => {
    const result = parseLock({
      nodes: {
        bad: {
          locked: {
            type: "github",
            owner: "o",
            repo: "r",
            rev: hash,
            host: "ghe.example.com/x?y",
          },
        },
        root: { inputs: { bad: "bad" } },
      },
      root: "root",
      version: 7,
    });
    const [pkg] = result.pkgList;
    assert.deepStrictEqual(
      decodeURIComponent(pkg.purl),
      `pkg:generic/bad@${hash.slice(0, 7)}`,
    );
    assert.deepStrictEqual(prop(pkg, "cdx:nix:vcs_url"), []);
    assert.deepStrictEqual(prop(pkg, "cdx:nix:download_url"), []);
    assert.ok(!JSON.stringify(pkg).includes("github.com"));
  });

  it("reads Nix string escapes as Nix does", () => {
    const result = parseFlakeText(
      [
        "{ inputs = {",
        '  a.url = "github:o/a\\n";',
        '  b.url = "github:o/b\\"";',
        '  c.url = "github:o/c\\\\";',
        '  d.url = "github:o/d\\$' + "{x}" + '";',
        "  e.url = ''github:o/e''\\n'';",
        "  f.url = ''github:o/f''$'';",
        "  g.url = ''github:o/g''''';",
        "}; }",
      ].join("\n"),
    );
    const urls = Object.fromEntries(
      result.pkgList.map((p) => [p.name, prop(p, "cdx:nix:input_url")[0]]),
    );
    assert.deepStrictEqual(urls, {
      a: "github:o/a",
      b: 'github:o/b"',
      c: "github:o/c\\",
      d: "github:o/d$" + "{x}",
      e: "github:o/e",
      f: "github:o/f$",
      g: "github:o/g''",
    });
  });

  it("reads a plus in a query value as a plus and keeps an @ in a ref", () => {
    const result = parseFlakeText(`{ inputs = {
      a.url = "git+https://git.example.com/o/r?ref=v1.0+build";
      b.url = "git+https://git.example.com/o/s?ref=pkg@1.0.0";
      c.url = "github:o/c?ref=a%2Bb";
    }; }`);
    const byName = Object.fromEntries(result.pkgList.map((p) => [p.name, p]));
    assert.deepStrictEqual(byName.a.version, "v1.0+build");
    assert.deepStrictEqual(byName.b.version, "pkg@1.0.0");
    assert.deepStrictEqual(byName.c.version, "a+b");
    assert.deepStrictEqual(prop(byName.a, "cdx:nix:input_url"), [
      "git+https://git.example.com/o/r?ref=v1.0%2Bbuild",
    ]);
    assert.deepStrictEqual(prop(byName.b, "cdx:nix:input_url"), [
      "git+https://git.example.com/o/s?ref=pkg%401.0.0",
    ]);
  });

  it("keeps only the parameters Nix documents, as written", () => {
    const result = parseFlakeText(`{ inputs = {
      a.url = "git+https://h.example.com/o/a?ref=a&dir=sub@x&host=x.example.com&narHash=sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=&submodules=1&shallow=1&allRefs=1&lfs=1&exportIgnore=1&revCount=3&lastModified=4&keytype=ssh-ed25519&publicKey=AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&pass=SECRET-1&pw=SECRET-2&user=SECRET-3&jwt=SECRET-4&code=SECRET-5&sas=SECRET-6&foo=bar";
      b.url = "path:./f?user=U&pw=SECRET-PW";
      c.url = "github:o/c?host=user:SECRET-7@ghe.example.com";
      d.url = "github:o/d?host=SECRET-8@ghe.example.com";
    }; }`);
    const byName = Object.fromEntries(result.pkgList.map((p) => [p.name, p]));
    const reference = (name) => prop(byName[name], "cdx:nix:input_url")[0];
    assert.deepStrictEqual(
      reference("a"),
      "git+https://h.example.com/o/a?ref=a&dir=sub%40x&host=x.example.com&narHash=sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D&submodules=1&shallow=1&allRefs=1&lfs=1&exportIgnore=1&revCount=3&lastModified=4&keytype=ssh-ed25519&publicKey=AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    );
    assert.deepStrictEqual(reference("b"), "path:./f");
    assert.deepStrictEqual(reference("c"), "github:o/c");
    assert.deepStrictEqual(reference("d"), "github:o/d");
    assert.ok(!/SECRET-/.test(visibleText(result)));
  });

  it("keeps a token out of every field, wherever it sits in a segment or value", () => {
    const token = `ghp_${"a".repeat(36)}`;
    const result = parseFlakeText(`{ inputs = {
      a.url = "https://h.example.com/${token}.tar.gz";
      b.url = "github:o/r?ref=v-${token}-x";
      c.url = "https://h.example.com/AKIAABCDEFGHIJKLMNOP.zip";
      d.url = "git+https://h.example.com/o/r?ref=sk-dev-branch";
    }; }`);
    assert.ok(!visibleText(result).includes(token));
    assert.ok(!visibleText(result).includes("AKIAABCDEFGHIJKLMNOP"));
    const byName = Object.fromEntries(result.pkgList.map((p) => [p.name, p]));
    for (const name of ["a", "b", "c"]) {
      assert.ok(!byName[name].version.includes("ghp_"), name);
      assert.ok(!byName[name]["bom-ref"].includes("ghp_"), name);
    }
    // A branch that only starts like a key is not one.
    assert.strictEqual(byName.d.version, "sk-dev-branch");
  });

  it("accepts IPv6 and underscore hosts and names an input whose host or parameter is dropped", () => {
    const warnings = [];
    const originalWarn = console.warn;
    console.warn = (message) => warnings.push(String(message));
    let result;
    try {
      result = parseFlakeText(`{ inputs = {
        v6.url = "git+https://[::1]:8080/o/r";
        us.url = "github:o/r?host=ghe_1.example.com";
        bad.url = "github:o/r?ref=feat&host=bad%20host";
        nm.url = "git+https://h.example.com/o/r?name=a%3Fb&keytype=rsa";
      }; }`);
    } finally {
      console.warn = originalWarn;
    }
    const purls = decoded(result);
    const byName = Object.fromEntries(result.pkgList.map((p) => [p.name, p]));
    assert.ok(purls.v6.includes("[::1]:8080"), purls.v6);
    assert.ok(purls.us.includes("ghe_1.example.com"), purls.us);
    // The host is unusable, so there is no locator, and the ref still
    // versions the component the way input_url shows it.
    assert.ok(!purls.bad.includes("bad host"));
    assert.strictEqual(byName.bad.version, "feat");
    assert.ok(!prop(byName.bad, "cdx:nix:input_url")[0].includes("host="));
    assert.ok(warnings.some((w) => w.includes('"bad"') && w.includes("host")));
    assert.ok(warnings.some((w) => w.includes('"nm"') && w.includes("name")));
    assert.ok(
      warnings.some((w) => w.includes('"nm"') && w.includes("keytype")),
    );
    assert.ok(!warnings.some((w) => w.includes("bad host")));
    assert.ok(!prop(byName.nm, "cdx:nix:input_url")[0].includes("name="));
  });

  it("keeps the same parameters for the attribute form and the URL form of an input", () => {
    const hash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const warnings = [];
    const originalWarn = console.warn;
    console.warn = (message) => warnings.push(String(message));
    let result;
    try {
      result = parseFlakeText(`{ inputs = {
        attr = { type = "github"; owner = "o"; repo = "r"; ref = "main"; keytype = "ssh-ed25519"; narHash = "${hash}"; name = "src"; shallow = true; submodules = 1; revCount = 3; publicKey = "AAAA"; foo = "bar"; };
        url.url = "github:o/r?ref=main&keytype=ssh-ed25519&narHash=${hash}&name=src&shallow=1&submodules=1&revCount=3&publicKey=AAAA&foo=bar";
        gitattr = { type = "git"; url = "https://h.example.com/o/r?shallow=1"; allRefs = true; keytype = "rsa"; };
      }; }`);
    } finally {
      console.warn = originalWarn;
    }
    const byName = Object.fromEntries(result.pkgList.map((p) => [p.name, p]));
    const inputUrl = (name) => prop(byName[name], "cdx:nix:input_url")[0];
    const query = (name) =>
      [...new URLSearchParams(inputUrl(name).split("?")[1])]
        .map(([key, value]) => `${key}=${value}`)
        .sort();
    assert.deepStrictEqual(
      query("attr"),
      query("url").filter((p) => p !== "ref=main"),
    );
    assert.deepStrictEqual(
      query("attr").map((p) => p.split("=")[0]),
      ["keytype", "name", "narHash", "revCount", "shallow", "submodules"],
    );
    assert.strictEqual(
      inputUrl("gitattr"),
      "git+https://h.example.com/o/r?shallow=1&allRefs=1",
    );
    // The same warnings, naming the input, for the same invalid values.
    for (const input of ["attr", "url"]) {
      assert.ok(
        warnings.some(
          (w) => w.includes(`"${input}"`) && w.includes("publickey"),
        ),
        input,
      );
    }
    assert.ok(
      warnings.some((w) => w.includes('"gitattr"') && w.includes("keytype")),
    );
    assert.ok(!warnings.some((w) => w.includes("AAAA")));
  });

  it("writes the attribute form and the URL form of one input byte for byte alike", () => {
    const hash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const result = parseFlakeText(`{ inputs = {
      attr = { type = "git"; url = "https://h.example.com/o/r"; narHash = "${hash}="; name = "a+b"; };
      plain.url = "git+https://h.example.com/o/r?narHash=${hash}=&name=a+b";
      enc.url = "git+https://h.example.com/o/r?narHash=${hash}%3D&name=a%2Bb";
    }; }`);
    const values = result.pkgList.map(
      (pkg) => prop(pkg, "cdx:nix:input_url")[0],
    );
    assert.strictEqual(new Set(values).size, 1, values.join("\n"));
    assert.ok(values[0].includes(`narHash=${hash}%3D`));
  });

  it("writes only a checked rev and ref of a lock node into its URLs", () => {
    const token = `ghp_${"a1B2".repeat(9)}`;
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-flake-lock-urls-"));
    const warnings = [];
    const originalWarn = console.warn;
    console.warn = (message) => warnings.push(String(message));
    let result;
    try {
      const file = join(dir, "flake.lock");
      const node = (type, extra) => ({
        locked: { type, owner: "o", repo: "r", rev: token, ...extra },
      });
      writeFileSync(
        file,
        JSON.stringify({
          version: 7,
          root: "root",
          nodes: {
            root: {
              inputs: { gh: "gh", gl: "gl", sh: "sh", bb: "bb", rf: "rf" },
            },
            gh: node("github"),
            gl: node("gitlab"),
            sh: node("sourcehut"),
            bb: node("bitbucket"),
            rf: node("github", { rev: undefined, ref: token }),
          },
        }),
      );
      result = parseFlakeLock(file);
    } finally {
      console.warn = originalWarn;
      rmSync(dir, { recursive: true, force: true });
    }
    assert.ok(result.pkgList.length >= 4);
    assert.ok(!visibleText(result).includes(token));
    assert.ok(!warnings.join("\n").includes(token));
    assert.ok(warnings.length >= 5);
  });

  it("checks the narHash, lastModified, owner, repo and host of a lock node", () => {
    const token = `ghp_${"a1B2".repeat(9)}`;
    const commit = "0123456789abcdef0123456789abcdef01234567";
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-flake-lock-fields-"));
    const warnings = [];
    const originalWarn = console.warn;
    console.warn = (message) => warnings.push(String(message));
    let result;
    try {
      const file = join(dir, "flake.lock");
      writeFileSync(
        file,
        JSON.stringify({
          version: 7,
          root: "root",
          nodes: {
            root: { inputs: { a: "a", b: "b", c: "c", d: "d", ok: "ok" } },
            a: {
              locked: {
                type: "github",
                owner: "o",
                repo: "r",
                rev: commit,
                narHash: token,
                lastModified: token,
              },
            },
            b: {
              locked: { type: "github", owner: token, repo: "r", rev: commit },
            },
            c: {
              locked: {
                type: "gitlab",
                owner: "o",
                repo: "r",
                host: `gitlab.${token}.com`,
                rev: commit,
              },
            },
            d: {
              locked: {
                type: "github",
                owner: "o?token=x",
                repo: `r#${token}`,
                rev: commit,
              },
            },
            ok: {
              locked: {
                type: "gitlab",
                owner: "grp%2Fsub",
                repo: "r.git",
                rev: commit,
                narHash: `sha256-${"A".repeat(43)}=`,
                lastModified: 1700000000,
              },
            },
          },
        }),
      );
      result = parseFlakeLock(file);
    } finally {
      console.warn = originalWarn;
      rmSync(dir, { recursive: true, force: true });
    }
    assert.ok(!visibleText(result).includes(token));
    assert.ok(!warnings.join("\n").includes(token));
    const byName = Object.fromEntries(result.pkgList.map((p) => [p.name, p]));
    assert.ok(!prop(byName.a, "cdx:nix:nar_hash").length);
    assert.ok(!prop(byName.a, "cdx:nix:last_modified").length);
    assert.ok(warnings.some((w) => w.includes('"a"') && w.includes("narhash")));
    assert.ok(warnings.some((w) => w.includes('"b"') && w.includes("owner")));
    assert.ok(warnings.some((w) => w.includes('"d"') && w.includes("repo")));
    assert.strictEqual(prop(byName.ok, "cdx:nix:nar_hash").length, 1);
    assert.strictEqual(
      prop(byName.ok, "cdx:nix:last_modified")[0],
      "1700000000",
    );
  });

  it("drops a host that is a token from a flake.nix reference", () => {
    const token = `ghp_${"a1B2".repeat(9)}`;
    const warnings = [];
    const originalWarn = console.warn;
    console.warn = (message) => warnings.push(String(message));
    let result;
    try {
      result = parseFlakeText(`{ inputs = {
        h.url = "github:o/r?host=${token}";
      }; }`);
    } finally {
      console.warn = originalWarn;
    }
    assert.ok(!visibleText(result).includes(token));
    assert.ok(warnings.some((w) => w.includes('"h"') && w.includes("host")));
    assert.ok(!warnings.join("\n").includes(token));
  });

  it("keeps a directory with a colon and treats a trailing dot of a host as no dot", () => {
    const result = parseFlakeText(`{ inputs = {
      a.url = "github:o/r?dir=a:b";
      b.url = "git+https://git.example.com./o/r";
      c.url = "git+https://git.example.com/o/r";
      d.url = "github:o/r?host=ghe.example.com.:8443";
      e.url = "github:o/r?host=ghe.example.com:8443";
      f.url = "github:o/r?host=github.com.";
      g.url = "github:o/r?dir=C:/x";
    }; }`);
    const purls = decoded(result);
    assert.strictEqual(purls.a, "pkg:github/o/r#a:b");
    assert.strictEqual(
      purls.b.replace(/^.*vcs_url=/, ""),
      purls.c.replace(/^.*vcs_url=/, ""),
    );
    assert.ok(purls.d.includes("ghe.example.com:8443"), purls.d);
    assert.strictEqual(
      purls.d.replace(/^.*vcs_url=/, "").replace("pkg:generic/d", ""),
      purls.e.replace(/^.*vcs_url=/, ""),
    );
    assert.strictEqual(purls.f, "pkg:github/o/r");
    // A Windows drive path is not a path inside the repository.
    assert.strictEqual(purls.g, "pkg:github/o/r");
  });

  it("warns once for a lock ref or rev that both the locked and original references hold", () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-flake-lock-once-"));
    const warnings = [];
    const originalWarn = console.warn;
    console.warn = (message) => warnings.push(String(message));
    try {
      const file = join(dir, "flake.lock");
      const bad = {
        type: "github",
        owner: "o",
        repo: "r",
        ref: "a b",
        rev: "zz",
      };
      writeFileSync(
        file,
        JSON.stringify({
          version: 7,
          root: "root",
          nodes: {
            root: { inputs: { n: "n" } },
            n: { locked: bad, original: bad },
          },
        }),
      );
      parseFlakeLock(file);
    } finally {
      console.warn = originalWarn;
      rmSync(dir, { recursive: true, force: true });
    }
    assert.strictEqual(warnings.filter((w) => w.includes(" ref ")).length, 1);
    assert.strictEqual(warnings.filter((w) => w.includes(" rev ")).length, 1);
  });

  it("uses dir as the purl subpath of every kind of locator", () => {
    const result = parseFlakeText(`{ inputs = {
      a.url = "git+https://h.example.com/o/r?dir=sub/x";
      b.url = "sourcehut:~me/r?dir=sub/x";
      c.url = "github:o/r?dir=sub/x&host=ghe.example.com";
      d.url = "hg+https://h.example.com/r?dir=sub/x";
      e.url = "https://example.com/e.tar.gz?dir=sub/x";
      f.url = "gitlab:o/r?dir=sub/x";
      g.url = "github:o/r?dir=sub/x";
    }; }`);
    const purls = decoded(result);
    for (const name of ["a", "b", "c", "d", "e", "f", "g"]) {
      assert.ok(purls[name].endsWith("#sub/x"), purls[name]);
    }
    const lock = parseLock({
      nodes: {
        n: {
          locked: {
            type: "git",
            url: "https://h.example.com/o/r",
            dir: "sub/x",
            rev: hash,
          },
        },
        root: { inputs: { n: "n" } },
      },
      root: "root",
      version: 7,
    });
    assert.ok(decoded(lock).n.endsWith("#sub/x"), decoded(lock).n);
  });

  it("keeps git@ of an ssh remote, drops other users and encodes a reserved revision", () => {
    const result = parseFlakeText(`{ inputs = {
      a.url = "git+ssh://git@h.example.com/o/a";
      b.url = "git+ssh://deploy@h.example.com/o/b";
      c.url = "git+ssh://git:pw@h.example.com/o/c";
      d.url = "git+https://h.example.com/o/d?ref=a%23b%25c";
      e.url = "git+https://h.example.com/o/e?ref=feature/x@1";
    }; }`);
    const purls = decoded(result);
    assert.deepStrictEqual(
      purls.a,
      "pkg:generic/a@latest?vcs_url=git+ssh://git@h.example.com/o/a",
    );
    assert.deepStrictEqual(
      purls.b,
      "pkg:generic/b@latest?vcs_url=git+ssh://h.example.com/o/b",
    );
    assert.deepStrictEqual(
      purls.c,
      "pkg:generic/c@latest?vcs_url=git+ssh://h.example.com/o/c",
    );
    assert.ok(
      purls.d.endsWith("vcs_url=git+https://h.example.com/o/d@a%23b%25c"),
      purls.d,
    );
    assert.ok(
      purls.e.endsWith("vcs_url=git+https://h.example.com/o/e@feature/x@1"),
      purls.e,
    );
    assert.ok(!visibleText(result).includes("deploy"));
  });

  it("drops a value that is not what its parameter means and never repeats it", () => {
    const warnings = [];
    const original = console.warn;
    console.warn = (message) => warnings.push(String(message));
    let result;
    try {
      result = parseFlakeText(`{ inputs = {
        a.url = "git+https://h.example.com/o/a?ref=main?token=SECRETQ2";
        b.url = "git+https://h.example.com/o/b?ref=feat&host=h2.example.com%3Fapikey%3DSECRETQ3";
        c.url = "git+https://h.example.com/o/c.git?name=ok-name&ref=sk-dev-branch&rev=nothex";
        d.url = "github:o/d/release/pk-extract-all-things-v2";
        e.url = "git+https://h.example.com/o/e?ref=a..b&dir=x%3Ftoken%3DSECRETQ5";
      }; }`);
    } finally {
      console.warn = original;
    }
    const serialised = visibleText(result);
    assert.ok(!/SECRETQ/.test(serialised), serialised);
    assert.ok(!warnings.join("\n").includes("SECRETQ"));
    assert.ok(warnings.some((message) => message.includes("ref")));
    assert.ok(warnings.some((message) => message.includes("rev")));
    const byName = Object.fromEntries(result.pkgList.map((p) => [p.name, p]));
    assert.deepStrictEqual(byName.a.version, "latest");
    assert.deepStrictEqual(byName.c.version, "sk-dev-branch");
    assert.deepStrictEqual(prop(byName.c, "cdx:nix:input_url"), [
      "git+https://h.example.com/o/c.git?name=ok-name&ref=sk-dev-branch",
    ]);
    assert.deepStrictEqual(
      byName.d.version,
      "release/pk-extract-all-things-v2",
    );
    assert.deepStrictEqual(byName.e.version, "latest");
  });

  it("leaves a token in a URL path out of the locators and the reference", () => {
    const token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    const result = parseFlakeText(`{ inputs = {
      t1.url = "https://h.example.com/${token}/x.tar.gz";
      t2.url = "git+https://h.example.com/${token}/r";
      t3.url = "github:o/r/${token}";
    }; }`);
    assert.ok(!visibleText(result).includes(token));
    const byName = Object.fromEntries(result.pkgList.map((p) => [p.name, p]));
    assert.deepStrictEqual(decoded(result).t1, "pkg:generic/t1@latest");
    assert.deepStrictEqual(decoded(result).t2, "pkg:generic/t2@latest");
    assert.deepStrictEqual(byName.t3.version, "");
  });

  it("keeps the ref and dir of an input given as attributes whatever they hold", () => {
    const result = parseFlakeText(`{ inputs.at = {
      type = "github"; owner = "o"; repo = "r"; ref = "fix#123"; dir = "x y#z";
    }; }`);
    const [pkg] = result.pkgList;
    assert.deepStrictEqual(pkg.version, "fix#123");
    assert.deepStrictEqual(prop(pkg, "cdx:nix:input_url"), [
      "github:o/r/fix%23123?dir=x%20y%23z",
    ]);
    assert.deepStrictEqual(pkg.purl, "pkg:github/o/r@fix%23123#x%20y%23z");
  });

  it("replaces control characters in the values of the properties", () => {
    const result = parseFlakeText(`{ inputs = {
      a.url = "git+https://h.example.com/o/r?dir=%00x";
    }; }`);
    const [pkg] = result.pkgList;
    for (const property of pkg.properties) {
      assert.ok(!/\p{Cc}/u.test(String(property.value)), property.name);
    }
    assert.deepStrictEqual(prop(pkg, "cdx:nix:unusableDir"), ["\uFFFDx"]);
  });

  it("gives the same edges through a cycle of nodes that lock nothing", () => {
    const lock = (name) => ({
      type: "github",
      owner: "o",
      repo: name,
      rev: hash,
    });
    const result = parseLock({
      nodes: {
        root: { inputs: { a: "L1", b: "L2" } },
        p0: { inputs: { a: "p1", b: "leafA" } },
        p1: { inputs: { a: "p0", b: "leafB" } },
        leafA: { locked: lock("leafA") },
        leafB: { locked: lock("leafB") },
        L1: { locked: lock("L1"), inputs: { x: "p0" } },
        L2: { locked: lock("L2"), inputs: { x: "p1" } },
      },
      root: "root",
      version: 7,
    });
    const edges = Object.fromEntries(
      result.dependencies.map((d) => [
        d.ref.split("/").pop().split("@")[0],
        d.dependsOn.map((r) => r.split("/").pop().split("@")[0]).sort(),
      ]),
    );
    assert.deepStrictEqual(edges, {
      l1: ["leafa", "leafb"],
      l2: ["leafa", "leafb"],
    });
  });
});

it("expands the items of typed lists", () => {
  const pod = (name, extra = {}) => ({
    metadata: { name, namespace: "typed" },
    spec: { containers: [{ name: "app", image: `${name}:1` }] },
    ...extra,
  });
  const list = (kind, items, apiVersion = "v1") =>
    JSON.stringify({ apiVersion, kind, items });
  const text = [
    list("PodList", [pod("bare"), pod("own", { kind: "Unknown" })]),
    list("ServiceList", []),
    list("List", [pod("plain")]),
    list("PodList", [pod("unversioned")], 1),
  ].join("\n---\n");
  assert.deepStrictEqual(
    parseContainerWorkloads(text).workloads.map((entry) => entry.bomRef),
    ["urn:cdxgen:k8s:Pod/typed/bare#container:app#0"],
  );
  assert.deepStrictEqual(
    parseContainerSpecData(
      list("DeploymentList", [{ spec: { template: pod("web") } }], "apps/v1"),
    ),
    [{ image: "web:1" }, { service: "app" }],
  );
});

it("parseComposerLock survives entries of the wrong shape", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-composer-odd-"));
  const lockFile = join(dir, "composer.lock");
  writeFileSync(
    lockFile,
    JSON.stringify({
      packages: [
        null,
        { name: 5, version: "1.0.0" },
        { name: "acme/array-version", version: [1, 2] },
        {
          name: "acme/odd",
          version: "1.0.0",
          require: null,
          autoload: { "psr-4": null },
          authors: "someone",
          keywords: "one",
        },
        {
          name: "constructor/constructor",
          version: "1.0.0",
          require: { constructor: "*" },
        },
      ],
      "packages-dev": "none",
    }),
  );
  try {
    const { pkgList, dependenciesList } = parseComposerLock(lockFile, {
      constructor: "*",
    });
    assert.deepStrictEqual(
      pkgList.map((p) => p.purl),
      [
        "pkg:composer/acme/odd@1.0.0",
        "pkg:composer/constructor/constructor@1.0.0",
      ],
    );
    assert.deepStrictEqual(
      dependenciesList.map((d) => d.dependsOn),
      [[], []],
    );
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});

it("parseComposerLock follows replace and provide to the installed package", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-composer-replace-"));
  const lockFile = join(dir, "composer.lock");
  writeFileSync(
    lockFile,
    JSON.stringify({
      packages: [
        {
          name: "acme/framework",
          version: "1.0.0",
          replace: { "acme/support": "self.version" },
        },
        {
          name: "acme/logger",
          version: "2.0.0",
          provide: { "psr/log-implementation": "3.0.0", "ext-mbstring": "*" },
        },
        {
          name: "acme/app",
          version: "1.0.0",
          require: {
            "psr/log-implementation": "*",
            "ext-mbstring": "*",
          },
        },
      ],
    }),
  );
  try {
    const { dependenciesList, rootList } = parseComposerLock(lockFile, {
      "acme/support": "^1.0",
    });
    assert.deepStrictEqual(
      dependenciesList.find((d) => d.ref === "pkg:composer/acme/app@1.0.0")
        .dependsOn,
      ["pkg:composer/acme/logger@2.0.0"],
    );
    assert.deepStrictEqual(
      rootList.map((p) => p.name),
      ["framework"],
    );
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});

it("parseComposerLock names the declarations only when told where they are", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-composer-declared-"));
  try {
    const lockFile = join(dir, "composer.lock");
    writeFileSync(
      lockFile,
      JSON.stringify({
        packages: [
          {
            name: "acme/legacy",
            version: "1.0.0",
            autoload: { classmap: ["lib/"], "psr-4": { "": "src/" } },
          },
          {
            name: "acme/modern",
            version: "1.0.0",
            autoload: {
              "psr-4": { "Acme\\": "src/", "Extra\\": "extra/", "": "lib/" },
            },
          },
        ],
      }),
    );
    mkdirSync(join(dir, "vendor/acme/legacy/lib"), { recursive: true });
    writeFileSync(
      join(dir, "vendor/acme/legacy/lib/x.php"),
      "<?php class Legacy_Thing {}",
    );
    const properties = (result) =>
      Object.fromEntries(
        result.pkgList.map((pkg) => [
          pkg.name,
          pkg.properties
            .filter((p) => p.name !== "internal:SrcFile")
            .map((p) => `${p.name}=${p.value}`),
        ]),
      );
    assert.deepStrictEqual(properties(parseComposerLock(lockFile)), {
      legacy: [],
      modern: ["internal:Namespaces=Acme\\,Extra\\"],
    });
    assert.deepStrictEqual(
      properties(
        parseComposerLock(
          lockFile,
          {},
          {
            vendorDir: join(dir, "vendor"),
            scanRoot: dir,
          },
        ),
      ),
      {
        legacy: [
          "internal:DeclaredNames=Legacy_Thing",
          "cdx:composer:namesFrom=installed-files",
        ],
        modern: [
          "internal:Namespaces=Acme\\,Extra\\",
          "internal:DeclaredNames=modern",
          "cdx:composer:namesFrom=file-names",
        ],
      },
    );
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});
