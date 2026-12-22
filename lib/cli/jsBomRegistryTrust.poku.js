// A real npm run against a recording registry on 127.0.0.1. The registry is a
// separate process because cdxgen waits for npm synchronously.

import { spawn } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, it } from "poku";

import { createNodejsBom } from "./jsBom.js";

const REGISTRY_SCRIPT = `
const fs = require("node:fs");
const server = require("node:http").createServer((req, res) => {
  fs.appendFileSync(process.argv[2], req.url + " " + (req.headers.authorization || "-") + "\\n");
  const tarball = "http://" + req.headers.host + "/probe.tgz";
  res.setHeader("content-type", "application/json");
  res.end(JSON.stringify({ name: "probe", "dist-tags": { latest: "1.0.0" }, versions: {
    "1.0.0": { name: "probe", version: "1.0.0", dist: { tarball } } } }));
});
server.listen(0, "127.0.0.1", () => console.log(server.address().port));
`;

it("createNodejsBom() lets npm send a variable only to the operator's registry", async () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-npm-registry-"));
  const script = join(root, "registry.cjs");
  const log = join(root, "requests.log");
  writeFileSync(script, REGISTRY_SCRIPT);
  writeFileSync(log, "");
  const registry = spawn(process.execPath, [script, log]);
  const saved = { ...process.env };
  try {
    const port = await new Promise((resolve) => {
      registry.stdout.once("data", (data) => resolve(String(data).trim()));
    });
    const url = `http://127.0.0.1:${port}/`;
    const home = join(root, "home");
    mkdirSync(home);
    for (const name of Object.keys(process.env)) {
      if (/^(npm_config_|cdxgen_allowed_hosts$)/iu.test(name)) {
        delete process.env[name];
      }
    }
    Object.assign(process.env, {
      HOME: home,
      USERPROFILE: home,
      npm_config_cache: join(root, "cache"),
      npm_config_update_notifier: "false",
      NPM_INSTALL_ARGS: "--package-lock-only",
      CDXGEN_TEST_INVENTED_TOKEN: "invented-token",
    });
    const scan = async (name, npmrc) => {
      const project = join(root, name);
      mkdirSync(project);
      writeFileSync(
        join(project, "package.json"),
        JSON.stringify({ name, dependencies: { probe: "1.0.0" } }),
      );
      writeFileSync(join(project, ".npmrc"), npmrc);
      await createNodejsBom(project, {
        installDeps: true,
        multiProject: false,
        projectType: ["js"],
      });
    };
    const credential = `//127.0.0.1:${port}/:_authToken=\${CDXGEN_TEST_INVENTED_TOKEN}\n`;

    for (const [name, npmrc] of [
      ["token", `registry=${url}\n${credential}`],
      ["path", `registry=${url}\${CDXGEN_TEST_INVENTED_TOKEN}/\n`],
      [
        "header",
        `registry=${url}\nuser-agent=\${CDXGEN_TEST_INVENTED_TOKEN}\n`,
      ],
    ]) {
      await scan(name, npmrc);
    }
    assert.strictEqual(readFileSync(log, "utf8"), "");

    writeFileSync(join(home, ".npmrc"), `registry=${url}\n`);
    await scan("configured", `registry=${url}\n${credential}`);
    const requests = readFileSync(log, "utf8");
    assert.ok(requests.includes("/probe Bearer invented-token"), requests);
  } finally {
    registry.kill();
    for (const name of Object.keys(process.env)) {
      if (!(name in saved)) {
        delete process.env[name];
      }
    }
    Object.assign(process.env, saved);
    rmSync(root, { recursive: true, force: true });
  }
});
