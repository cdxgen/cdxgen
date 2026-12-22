import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { loadRules } from "./ruleEngine.js";

const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-rules-"));
const missing = path.join(workDir, "missing");
const empty = path.join(workDir, "empty");
const notADirectory = path.join(workDir, "file");
mkdirSync(empty);
writeFileSync(notADirectory, "");

const rejects = async (promise, text) => {
  try {
    await promise;
  } catch (err) {
    assert.strictEqual(err.name, "DataFileError");
    assert.ok(err.message.includes(text), err.message);
    return;
  }
  assert.fail(`no error for ${text}`);
};

await describe("built-in audit rules", async () => {
  await it("have to be there", async () => {
    for (const rulesDir of [missing, empty, notADirectory]) {
      await rejects(loadRules(rulesDir, { builtin: true }), rulesDir);
    }
  });

  await it("leaves a directory the user names as it was", async () => {
    for (const rulesDir of [missing, empty, notADirectory]) {
      assert.deepStrictEqual(await loadRules(rulesDir), []);
    }
  });

  await it("stops an audit that would find nothing for want of rules", async () => {
    const { auditBom } = await esmock("./auditBom.js", {
      "../../core/paths.js": { dirNameStr: workDir },
    });
    await rejects(auditBom({ components: [] }, {}), "rules");
  });
});

process.on("exit", () => rmSync(workDir, { recursive: true, force: true }));
