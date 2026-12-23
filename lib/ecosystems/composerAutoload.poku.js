import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, it } from "poku";

import { createComposerClassResolver } from "./composerAutoload.js";

const framework = {
  name: "laravel/framework",
  "install-path": "../laravel/framework",
  autoload: { "psr-4": { "Illuminate\\": "src/Illuminate/" } },
};
const ui = {
  name: "Laravel/UI",
  "install-path": "../laravel/ui",
  autoload: { "psr-4": { "Illuminate\\Foundation\\Auth\\": "auth-backend/" } },
};
const twig = {
  name: "twig/twig",
  autoload: { "psr-0": { Twig_: ["lib/"] } },
};

function project(files) {
  const dir = mkdtempSync(join(tmpdir(), "composer-autoload-"));
  for (const [file, content] of Object.entries(files)) {
    const path = join(dir, ...file.split("/"));
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      typeof content === "string" ? content : JSON.stringify(content),
    );
  }
  return dir;
}

function resolved(files, type) {
  const dir = project(files);
  try {
    return createComposerClassResolver(dir)(type);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const classFiles = {
  "vendor/laravel/framework/src/Illuminate/Foundation/Auth/User.php": "",
  "vendor/laravel/ui/auth-backend/RegistersUsers.php": "",
  "vendor/twig/twig/lib/Twig/Environment.php": "",
};
const installed = {
  "vendor/composer/installed.json": { packages: [framework, ui, twig] },
  ...classFiles,
};

it("falls back to a shorter prefix when the longer one holds no file", () => {
  for (const [type, expected] of [
    ["Illuminate\\Foundation\\Auth\\User", ["laravel/framework"]],
    ["\\Illuminate\\Foundation\\Auth\\User.save", ["laravel/framework"]],
    ["Illuminate\\Foundation\\Auth\\User::query", ["laravel/framework"]],
    ["Illuminate\\Foundation\\Auth\\User->name", ["laravel/framework"]],
    ["Illuminate\\Foundation\\Auth\\RegistersUsers", ["laravel/ui"]],
    ["Illuminate\\Foundation\\Auth\\Missing", []],
    ["Twig_Environment", ["twig/twig"]],
  ]) {
    assert.deepStrictEqual(resolved(installed, type), expected, type);
  }
});

it("reads the composer 1 list and a configured vendor directory", () => {
  const { "install-path": _, ...bare } = framework;
  const files = {
    "composer.json": { config: { "vendor-dir": "lib/deps" } },
    "lib/deps/composer/installed.json": [bare],
    "lib/deps/laravel/framework/src/Illuminate/Support/Str.php": "",
  };
  assert.deepStrictEqual(resolved(files, "Illuminate\\Support\\Str"), [
    "laravel/framework",
  ]);
});

it("answers nothing for missing or malformed vendor metadata", () => {
  for (const content of [
    undefined,
    "{",
    { packages: "x" },
    [null, 1, { name: 2, autoload: { "psr-4": {} } }],
    [{ name: "a/b", autoload: { "psr-4": { "A\\": [1, null] } } }],
  ]) {
    const files =
      content === undefined
        ? {}
        : { "vendor/composer/installed.json": content };
    assert.deepStrictEqual(resolved(files, "A\\B"), []);
  }
});

it("does not look outside the project for a class file", () => {
  const outer = project({
    "secret/Thing.php": "",
    "app/vendor/composer/installed.json": [
      { name: "a/b", autoload: { "psr-4": { "A\\": "../../../../secret" } } },
    ],
  });
  try {
    const resolver = createComposerClassResolver(join(outer, "app"));
    assert.deepStrictEqual(resolver("A\\Thing"), []);
    assert.deepStrictEqual(resolver("A\\..\\Thing"), []);
    assert.deepStrictEqual(resolver("A/Thing"), []);
  } finally {
    rmSync(outer, { recursive: true, force: true });
  }
});
