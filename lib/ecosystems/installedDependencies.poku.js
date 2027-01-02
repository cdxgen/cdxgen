import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { createNodejsBom } from "../cli/jsBom.js";
import { createPythonBom } from "../cli/managedBom.js";
import {
  evaluateMarker,
  npmRuntimeDependencies,
} from "./installedDependencies.js";

const makeRoot = () => mkdtempSync(join(tmpdir(), "cdxgen-installed-deps-"));

const write = (root, file, text) => {
  mkdirSync(dirname(join(root, file)), { recursive: true });
  writeFileSync(join(root, file), text);
};
const npm = (root, directory, name, version, fields = {}) =>
  write(
    root,
    `${directory}/package.json`,
    JSON.stringify({ name, version, ...fields }),
  );
const python = (root, directory, name, version, ...requires) =>
  write(
    root,
    `${directory}/${name}-${version}.dist-info/METADATA`,
    `Metadata-Version: 2.4\nName: ${name}\nVersion: ${version}\n${requires
      .map((each) => `Requires-Dist: ${each}\n`)
      .join("")}\nRequires-Dist: not-a-header\n`,
  );
const edgesOf = (bom) =>
  (bom.bomJson.dependencies || [])
    .flatMap(({ ref, dependsOn }) =>
      (dependsOn || []).map((to) =>
        `${ref} ${to}`.replaceAll(/pkg:\w+\//g, ""),
      ),
    )
    .sort();
const scopesOf = (bom) => [
  ...new Set(bom.bomJson.components.map(({ scope }) => scope)),
];
const options = (root) => ({
  projectType: ["rootfs"],
  installDeps: false,
  multiProject: true,
  path: root,
});

describe("dependencies between installed npm packages", () => {
  const scan = (path) => createNodejsBom(path, options(path));

  it("follows each dependency to the copy that Node.js loads", async () => {
    const root = makeRoot();
    try {
      npm(root, "app/node_modules/a", "a", "1.0.0", {
        dependencies: { b: "^2.0.0", "@s/c": "1" },
        devDependencies: { dev: "1" },
      });
      npm(root, "app/node_modules/a/node_modules/b", "b", "2.0.0", {
        dependencies: { "@s/c": "1" },
      });
      npm(root, "app/node_modules/b", "b", "1.0.0");
      npm(root, "app/node_modules/dev", "dev", "1.0.0", {
        dependencies: { b: "1" },
      });
      npm(root, "app/node_modules/@s/c", "@s/c", "1.0.0", {
        optionalDependencies: { b: "*", missing: "1" },
        peerDependencies: { a: "*", "missing-peer": "1" },
      });
      npm(root, "other/node_modules/d", "d", "1.0.0", {
        dependencies: { b: "1" },
      });
      const bom = await scan(root);
      const expected = [
        "@s/c@1.0.0 a@1.0.0",
        "@s/c@1.0.0 b@1.0.0",
        "a@1.0.0 @s/c@1.0.0",
        "a@1.0.0 b@2.0.0",
        "b@2.0.0 @s/c@1.0.0",
        "dev@1.0.0 b@1.0.0",
      ];
      assert.deepStrictEqual(edgesOf(bom), expected);
      assert.deepStrictEqual(scopesOf(bom), [undefined]);
      // An image scan also starts from a node_modules directory.
      assert.deepStrictEqual(
        edgesOf(await scan(join(root, "app/node_modules"))),
        expected,
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  if (process.platform !== "win32") {
    it("follows the links of pnpm, and none that leaves the scan", async () => {
      const root = makeRoot();
      try {
        const store = "app/node_modules/.pnpm";
        npm(root, `${store}/a@1.0.0/node_modules/a`, "a", "1.0.0", {
          dependencies: { b: "1", outside: "1" },
        });
        npm(root, `${store}/b@1.0.0/node_modules/b`, "b", "1.0.0");
        symlinkSync(
          "../../b@1.0.0/node_modules/b",
          join(root, store, "a@1.0.0/node_modules/b"),
        );
        npm(root, "host/outside", "outside", "1.0.0");
        symlinkSync(
          join(root, "host/outside"),
          join(root, store, "a@1.0.0/node_modules/outside"),
        );
        assert.deepStrictEqual(edgesOf(await scan(join(root, "app"))), [
          "a@1.0.0 b@1.0.0",
        ]);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });
  }

  it("accepts names only, so that no manifest leads out of node_modules", () => {
    assert.deepStrictEqual(
      npmRuntimeDependencies({
        dependencies: { "../x": "1", "@s/../x": "1", "/etc": "1", ok: "1" },
        optionalDependencies: null,
        peerDependencies: "text",
      }),
      ["ok"],
    );
  });
});

describe("dependencies between installed Python distributions", () => {
  const scan = (path) => createPythonBom(path, options(path));

  it("links the distributions of one environment by normalised name", async () => {
    const root = makeRoot();
    try {
      const one = "usr/lib/python3.12/site-packages";
      const other = "opt/venv/lib/python3.9/site-packages";
      python(
        root,
        one,
        "Alpha_One",
        "1.0",
        'beta.two[fast]>=1,<3; python_version >= "3.8"',
        "other-only",
        'gamma; extra == "x"',
        'gamma; sys_platform == "win32"',
      );
      python(root, one, "beta-two", "2.0", "alpha-one (>=1)");
      python(root, one, "gamma", "3.0", 'beta-two; python_version < "3.10"');
      python(
        root,
        other,
        "other-only",
        "1.0",
        'gamma; python_version < "3.10"',
      );
      python(root, other, "gamma", "4.0");
      const bom = await scan(root);
      assert.deepStrictEqual(edgesOf(bom), [
        "alpha-one@1.0 beta-two@2.0",
        "beta-two@2.0 alpha-one@1.0",
        "other-only@1.0 gamma@4.0",
      ]);
      assert.deepStrictEqual(scopesOf(bom), [undefined]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("reads the metadata that setuptools leaves in directories", async () => {
    const root = makeRoot();
    try {
      const directory = "usr/lib/python3.13/dist-packages";
      const info = (name, fields = "") =>
        `Metadata-Version: 2.1\nName: ${name}\nVersion: 1.0\n${fields}`;
      write(root, `${directory}/a-1.0.egg-info/PKG-INFO`, info("a"));
      write(
        root,
        `${directory}/a-1.0.egg-info/requires.txt`,
        'b>=1\n\n[:python_version >= "3"]\nc\n\n[:python_version < "3"]\nd\n\n[x]\nd\n\n[x:python_version >= "3"]\nd\n',
      );
      write(
        root,
        `${directory}/b-1.0.egg/EGG-INFO/PKG-INFO`,
        info("b", "Requires-Dist: c\n"),
      );
      python(root, directory, "c", "1.0");
      write(root, `${directory}/d.egg-info/PKG-INFO`, info("d"));
      write(root, "src/project.egg-info/PKG-INFO", info("project"));
      const bom = await scan(root);
      assert.deepStrictEqual(edgesOf(bom), [
        "a@1.0 b@1.0",
        "a@1.0 c@1.0",
        "b@1.0 c@1.0",
      ]);
      const names = ({ bomJson }) =>
        bomJson.components.map(({ name }) => name).sort();
      assert.deepStrictEqual(names(bom), ["a", "b", "c", "d", "project"]);
      // The directory of a project that is being developed is no package.
      const source = await createPythonBom(root, {
        ...options(root),
        projectType: ["python"],
      });
      assert.deepStrictEqual(names(source), ["a", "b", "c", "d"]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("reads on after a licence text with empty lines", async () => {
    const root = makeRoot();
    try {
      const directory = "usr/lib/python3.12/site-packages";
      python(root, directory, "beta", "1.0");
      write(
        root,
        `${directory}/alpha-1.0.dist-info/METADATA`,
        [
          "Metadata-Version: 2.4",
          "Name: alpha",
          "Version: 1.0",
          "License: Copyright Example",
          "        ",
          "        Name: not-a-header",
          "        ",
          "Requires-Dist: beta",
          "",
          "Requires-Dist: alpha",
        ].join("\n"),
      );
      assert.deepStrictEqual(edgesOf(await scan(root)), ["alpha@1.0 beta@1.0"]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("gives no edge to a distribution that is there in two versions", async () => {
    const root = makeRoot();
    try {
      const directory = "usr/lib/python3.12/site-packages";
      python(root, directory, "alpha", "1.0", "beta");
      python(root, directory, "beta", "1.0");
      python(root, directory, "beta", "2.0");
      assert.deepStrictEqual(edgesOf(await scan(root)), []);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("environment markers", () => {
  const environment = {
    python: [3, 12],
    sys_platform: "linux",
    platform_python_implementation: "CPython",
  };
  for (const [marker, expected] of [
    ['python_version >= "3.8"', true],
    ['python_version < "3.9"', false],
    ['python_version < "3"', false],
    ['python_version >= "3"', true],
    ['"3.13" > python_version', true],
    ['python_version == "3.12"', true],
    ['python_full_version < "3.12.4"', undefined],
    ['python_full_version < "3.11.4"', false],
    ['python_version ~= "3.8"', undefined],
    ['platform_machine == "x86_64"', undefined],
    ['platform_machine == "x86_64" and sys_platform == "win32"', false],
    ['platform_machine == "x86_64" or sys_platform == "linux"', true],
    ['platform_machine == "x86_64" or sys_platform == "win32"', undefined],
    ['extra == "x" or sys_platform == "win32"', false],
    ['extra == "x" and python_version > "3"', false],
    ["platform_python_implementation != 'PyPy'", true],
    ['sys_platform in "linux darwin"', true],
    ['sys_platform not in "linux darwin"', false],
    [
      '(sys_platform == "win32" or extra == "x") and python_version >= "3"',
      false,
    ],
    ["not a marker", false],
    ['sys_platform == "linux" and', false],
    ['constructor == "x"', undefined],
    [`${"(".repeat(5000)}sys_platform == "linux"${")".repeat(5000)}`, false],
  ]) {
    it(`reads ${marker.slice(0, 70)}`, () => {
      assert.strictEqual(evaluateMarker(marker, environment), expected);
    });
  }
});
