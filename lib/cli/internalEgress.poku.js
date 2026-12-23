import { spawn } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

import { assert, describe, it } from "poku";

import { mapWithConcurrency } from "../core/parallel.js";

/*
 * Runs the cdxgen command on one small project per ecosystem and records the
 * URL of every request it tries to make. Each project uses a package that
 * counts as internal and one that does not. The proxy is a closed local port,
 * so nothing leaves the machine.
 */

const h = `sha512-${"A".repeat(86)}==`;
const s = "a".repeat(64);
const CANARY = /cdx-?_*canary/i;

const PROJECTS = {
  js: {
    "package.json": JSON.stringify({
      name: "app",
      version: "1.0.0",
      dependencies: {
        "@cdxcanary/billing": "1.0.0",
        "cdxcanary-tool": "1.0.0",
        "left-pad": "1.3.0",
      },
    }),
    "package-lock.json": JSON.stringify({
      name: "app",
      version: "1.0.0",
      lockfileVersion: 3,
      requires: true,
      packages: {
        "": {
          name: "app",
          version: "1.0.0",
          dependencies: {
            "@cdxcanary/billing": "1.0.0",
            "cdxcanary-tool": "1.0.0",
            "left-pad": "1.3.0",
            "alias-pkg": "npm:cdxcanary-tool@1.0.0",
          },
        },
        "node_modules/@cdxcanary/billing": { version: "1.0.0", integrity: h },
        "node_modules/cdxcanary-tool": { version: "1.0.0", integrity: h },
        "node_modules/alias-pkg": {
          name: "cdxcanary-tool",
          version: "1.0.0",
          integrity: h,
        },
        "node_modules/left-pad": { version: "1.3.0", integrity: h },
      },
    }),
  },
  python: {
    "requirements.txt":
      "cdxcanary-ml==1.0.0\nCdxCanary_Data==2.0\nrequests==2.31.0\n",
  },
  java: {
    "pom.xml":
      "<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.cdxcanary</groupId><artifactId>cdxcanary-parent</artifactId><version>1.0</version></parent><groupId>com.example</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>com.cdxcanary</groupId><artifactId>cdxcanary-core</artifactId><version>1.0</version></dependency><dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13</version></dependency></dependencies></project>",
  },
  rust: {
    "Cargo.toml": `[package]\nname="app"\nversion="0.1.0"\n[dependencies]\ncdxcanary-core="1"\nserde="1"\n`,
    "Cargo.lock": `version = 3\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["cdxcanary-core","serde"]\n\n[[package]]\nname = "cdxcanary-core"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "${s}"\n\n[[package]]\nname = "serde"\nversion = "1.0.190"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "${s}"\n`,
  },
  go: {
    "go.mod":
      "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/cdxcanary/lib v1.0.0\n\tgithub.com/spf13/cobra v1.8.0\n)\n",
    "go.sum": `github.com/cdxcanary/lib v1.0.0 h1:${"A".repeat(43)}=\ngithub.com/spf13/cobra v1.8.0 h1:${"A".repeat(43)}=\n`,
  },
  dotnet: {
    "app.csproj": `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="CdxCanary.Core" Version="1.0.0"/><PackageReference Include="Newtonsoft.Json" Version="13.0.1"/></ItemGroup></Project>`,
    "packages.lock.json": JSON.stringify({
      version: 1,
      dependencies: {
        "net8.0": {
          "CdxCanary.Core": {
            type: "Direct",
            requested: "[1.0.0, )",
            resolved: "1.0.0",
            contentHash: "x",
          },
          "Newtonsoft.Json": {
            type: "Direct",
            requested: "[13.0.1, )",
            resolved: "13.0.1",
            contentHash: "x",
          },
        },
      },
    }),
  },
  ruby: {
    Gemfile: `source "https://rubygems.org"\ngem "cdxcanary-auth"\ngem "rake"\n`,
    "Gemfile.lock":
      "GEM\n  remote: https://rubygems.org/\n  specs:\n    cdxcanary-auth (1.0.0)\n    rake (13.1.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  cdxcanary-auth\n  rake\n\nBUNDLED WITH\n   2.4.0\n",
  },
  dart: {
    "pubspec.yaml":
      "name: app\ndependencies:\n  cdxcanary_core: 1.0.0\n  http: 1.0.0\n",
    "pubspec.lock": `packages:\n  cdxcanary_core:\n    dependency: "direct main"\n    description:\n      name: cdxcanary_core\n      url: "https://pub.dev"\n    source: hosted\n    version: "1.0.0"\n  http:\n    dependency: "direct main"\n    description:\n      name: http\n      url: "https://pub.dev"\n    source: hosted\n    version: "1.0.0"\nsdks:\n  dart: ">=3.0.0"\n`,
  },
  elm: {
    "elm.json": JSON.stringify({
      type: "application",
      "source-directories": ["src"],
      "elm-version": "0.19.1",
      dependencies: {
        direct: { "cdxcanary/ui": "1.0.0", "elm/core": "1.0.5" },
        indirect: {},
      },
      "test-dependencies": { direct: {}, indirect: {} },
    }),
  },
  deno: {
    "deno.json": `{"imports":{"@cdxcanary/core":"jsr:@cdxcanary/core@1.0.0","@std/path":"jsr:@std/path@1.0.0"}}`,
    "deno.lock": JSON.stringify({
      version: "4",
      specifiers: {
        "jsr:@cdxcanary/core@1.0.0": "1.0.0",
        "jsr:@std/path@1.0.0": "1.0.0",
      },
      jsr: {
        "@cdxcanary/core@1.0.0": { integrity: s },
        "@std/path@1.0.0": { integrity: s },
      },
    }),
  },
  terraform: {
    "main.tf": `terraform {\n required_providers {\n  c = { source = "cdxcanary/infra"\n version = "1.0.0" }\n aws = { source = "hashicorp/aws"\n version = "5.0.0" }\n }\n}\nmodule "m" {\n source = "cdxcanary/net/aws"\n version = "1.0.0"\n}\n`,
  },
  swift: {
    "Package.resolved": JSON.stringify({
      pins: [
        {
          identity: "cdxcanary-kit",
          kind: "remoteSourceControl",
          location: "https://github.com/cdxcanary/kit.git",
          state: { revision: "a".repeat(40), version: "1.0.0" },
        },
        {
          identity: "alamofire",
          kind: "remoteSourceControl",
          location: "https://github.com/Alamofire/Alamofire.git",
          state: { revision: "b".repeat(40), version: "5.8.0" },
        },
      ],
      version: 2,
    }),
  },
};

const workDir = mkdtempSync(join(tmpdir(), "cdxgen-egress-"));
process.on("exit", () => rmSync(workDir, { recursive: true, force: true }));

const recorder = join(workDir, "recorder.mjs");
writeFileSync(
  recorder,
  `import { channel } from "node:diagnostics_channel";
import { appendFileSync } from "node:fs";
channel("undici:request:create").subscribe(({ request }) => {
  appendFileSync(process.env.REQUEST_LOG, request.origin + request.path + "\\n");
});
`,
);

async function scan(type, files, name, extraArgs) {
  const root = join(workDir, `${type}-${name}`);
  const project = join(root, "project");
  for (const [file, content] of Object.entries(files)) {
    mkdirSync(dirname(join(project, file)), { recursive: true });
    writeFileSync(join(project, file), content);
  }
  const home = join(root, "home");
  mkdirSync(home);
  const log = join(root, "requests.log");
  const bom = join(root, "bom.json");
  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(
        ([key]) =>
          !/^(CDXGEN|CDXRS|EVINSE|GO|npm_|PIP_|UV_)|_URL$|^PATH$|PROXY$/i.test(
            key,
          ),
      ),
    ),
    // Without the package tools every name comes from the files.
    PATH: dirname(process.execPath),
    HOME: home,
    USERPROFILE: home,
    FETCH_LICENSE: "true",
    CDXGEN_NO_CACHE: "true",
    CDXGEN_NO_RUST: "true",
    HTTP_PROXY: "http://127.0.0.1:9",
    HTTPS_PROXY: "http://127.0.0.1:9",
    REQUEST_LOG: log,
  };
  const child = spawn(
    process.execPath,
    [
      "--import",
      pathToFileURL(recorder).href,
      resolve("bin/cdxgen.js"),
      "-t",
      type,
      "--no-install-deps",
      "-o",
      bom,
      ...extraArgs,
      project,
    ],
    { cwd: root, env, stdio: "ignore" },
  );
  const exitCode = await new Promise((done) => child.on("close", done));
  return {
    exitCode,
    bom: readFileSync(bom, "utf8"),
    urls: existsSync(log)
      ? readFileSync(log, "utf8").trim().split("\n").map(decodeURIComponent)
      : [],
  };
}

describe("internal package names", async () => {
  const results = await mapWithConcurrency(
    Object.entries(PROJECTS),
    async ([type, files]) => {
      const report = join(workDir, `${type}-egress.json`);
      return {
        type,
        open: await scan(type, files, "open", []),
        guarded: await scan(type, files, "guarded", [
          "--internal-package-prefix",
          "*cdxcanary*",
          "--egress-report",
          report,
        ]),
        report: readFileSync(report, "utf8"),
      };
    },
    4,
  );
  for (const { type, open, guarded, report } of results) {
    it(`stay in when scanning ${type}`, () => {
      assert.ok(
        open.urls.some((url) => CANARY.test(url)),
        "without patterns the name is looked up",
      );
      assert.ok(!open.bom.includes("cdx:pkg:"), "a plain BOM has no marks");

      assert.strictEqual(guarded.exitCode, 0);
      assert.deepStrictEqual(
        guarded.urls.filter((url) => CANARY.test(url)),
        [],
      );
      assert.ok(guarded.urls.length, "public packages are still looked up");
      assert.match(guarded.bom, /"cdx:pkg:internal"/);
      assert.ok(!CANARY.test(report), "the report names no internal package");
      assert.ok(JSON.parse(report).suppressed.total > 0);
    });
  }
});
