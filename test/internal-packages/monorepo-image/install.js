/**
 * Lays out the installed form of the mixed monorepo under the directory given
 * as the first argument. Run by the Dockerfile beside this file, in a directory
 * that holds `archives.js` and the manifest and lock file of the web project.
 */

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { zip } from "./archives.js";

const app = join(process.argv[2], "app");
const write = (file, content) => {
  mkdirSync(dirname(join(app, file)), { recursive: true });
  writeFileSync(join(app, file), content);
};
const json = (value) => `${JSON.stringify(value, null, 2)}\n`;

// The lock file loses the addresses it was installed from.
const lock = JSON.parse(readFileSync("package-lock.json", "utf-8"));
for (const entry of Object.values(lock.packages)) {
  delete entry.resolved;
}
write("web/package.json", readFileSync("package.json"));
write("web/package-lock.json", json(lock));
for (const [name, version] of [
  ["@cdxcanary/billing", "1.0.0"],
  ["left-pad", "1.3.0"],
]) {
  write(
    `web/node_modules/${name}/package.json`,
    json({ name, version, main: "index.js" }),
  );
  write(`web/node_modules/${name}/index.js`, "module.exports = {};\n");
}

write(
  "api/pyproject.toml",
  `[project]
name = "api"
version = "1.0.0"
dependencies = ["cdxcanary-billing==1.0.0", "requests==2.31.0"]
`,
);
for (const [name, version] of [
  ["cdxcanary-billing", "1.0.0"],
  ["requests", "2.31.0"],
]) {
  const info = `api/.venv/lib/python3.12/site-packages/${name.replaceAll("-", "_")}-${version}.dist-info`;
  write(
    `${info}/METADATA`,
    `Metadata-Version: 2.1\nName: ${name}\nVersion: ${version}\n`,
  );
  write(`${info}/INSTALLER`, "pip\n");
  write(`${info}/RECORD`, "");
}
write(
  "api/.venv/pyvenv.cfg",
  "home = /usr/local/bin\nversion = 3.12.0\ninclude-system-site-packages = false\n",
);

const INTERNAL_MODULE = "git.corp.invalid/cdxcanary/billing";
write(
  "worker/go.mod",
  `module example.com/app

go 1.22

require ${INTERNAL_MODULE} v1.0.0
`,
);
write(
  "worker/go.sum",
  `${INTERNAL_MODULE} v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n`,
);
write(
  "worker/main.go",
  `package main

import "${INTERNAL_MODULE}"

func main() { billing.Charge() }
`,
);
write(
  `worker/vendor/${INTERNAL_MODULE}/billing.go`,
  "package billing\n\n// Charge does nothing.\nfunc Charge() {}\n",
);
write(
  "worker/vendor/modules.txt",
  `# ${INTERNAL_MODULE} v1.0.0
## explicit; go 1.22
${INTERNAL_MODULE}
`,
);

/** A jar that Maven's descriptor identifies. */
const jar = (groupId, artifactId, entries = {}) =>
  zip({
    "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
    [`META-INF/maven/${groupId}/${artifactId}/pom.properties`]: `groupId=${groupId}\nartifactId=${artifactId}\nversion=1.0.0\n`,
    ...entries,
  });
write(
  "service/service.jar",
  jar("com.example", "service", {
    "BOOT-INF/lib/billing-core-1.0.0.jar": jar(
      "io.cdxcanary.internal",
      "billing-core",
    ),
  }),
);
write(
  "service/lib/billing-core-1.0.0.jar",
  jar("io.cdxcanary.internal", "billing-core"),
);
