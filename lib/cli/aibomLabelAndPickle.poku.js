import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { postProcess } from "../stages/postgen/postgen.js";
import { createBom } from "./index.js";

const fixtureDir = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "test",
  "data",
  "aibom-defects",
);

async function generateBom(directory, projectType) {
  const options = {
    failOnError: true,
    installDeps: false,
    multiProject: false,
    projectType,
    specVersion: 1.7,
  };
  const bomNSData = await createBom(directory, options);
  const processed = await postProcess(bomNSData, options, directory);
  return processed?.bomJson || {};
}

const annotationText = (bomJson) =>
  (bomJson.annotations || []).map((entry) => entry.text || "").join("\n");

describe("BOM label of AI scans", () => {
  it("reads a scan with only AI skill and agent files as an AI-BOM", async () => {
    const bomJson = await generateBom(fixtureDir, ["ai-skill"]);
    assert.ok(
      (bomJson.components || []).some((component) => component.type === "file"),
      "expected file components in the ai-skill scan",
    );
    assert.ok(
      !(bomJson.components || []).some(
        (component) => component.type === "machine-learning-model",
      ),
      "the ai-skill scan holds no model",
    );
    assert.ok(
      annotationText(bomJson).includes("AI Bill-of-Materials (AI-BOM)"),
      annotationText(bomJson),
    );
  });

  it("keeps a services-only MCP scan a SaaSBOM", async () => {
    const bomJson = await generateBom(fixtureDir, ["mcp"]);
    assert.ok((bomJson.services || []).length > 0);
    assert.ok(
      annotationText(bomJson).includes("Software-as-a-Service BOM (SaaSBOM)"),
      annotationText(bomJson),
    );
  });

  it("keeps a BOM with a patched library a plain SBOM after post-processing", async () => {
    const options = {
      failOnError: true,
      installDeps: false,
      multiProject: false,
      projectType: ["universal"],
      specVersion: 1.7,
    };
    const bomJson = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
      metadata: {
        timestamp: "2026-01-01T00:00:00Z",
        tools: { components: [{ type: "application", name: "cdxgen" }] },
        component: { type: "application", name: "app" },
      },
      components: [
        {
          type: "library",
          name: "openssl",
          version: "3.0.0",
          purl: "pkg:generic/openssl@3.0.0",
          "bom-ref": "pkg:generic/openssl@3.0.0",
          pedigree: { notes: "patched for CVE-2026-0001" },
        },
      ],
    };
    const processed = await postProcess({ bomJson }, options, fixtureDir);
    const text = annotationText(processed.bomJson);
    assert.ok(text.length > 0, "expected the BOM annotation");
    assert.ok(
      (processed.bomJson.components || []).some(
        (component) => component.pedigree?.notes,
      ),
      "the patched library must stay in the BOM",
    );
    assert.ok(
      text.includes("Software Bill-of-Materials (SBOM)") &&
        !text.includes("AI Bill-of-Materials"),
      text,
    );
  });
});

describe("pickle artifacts are classified by their content", () => {
  it("skips pickles in a virtual environment of any name and in site-packages", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-pickle-venv-"));
    const pickle = Buffer.from([0x80, 0x04, 0x95, 0x00, 0x2e]);
    try {
      mkdirSync(join(dir, "env", "lib"), { recursive: true });
      writeFileSync(join(dir, "env", "pyvenv.cfg"), "home = /usr/bin\n");
      writeFileSync(join(dir, "env", "lib", "dep.pkl"), pickle);
      mkdirSync(join(dir, "lib", "site-packages", "pkg"), { recursive: true });
      writeFileSync(
        join(dir, "lib", "site-packages", "pkg", "dep.pkl"),
        pickle,
      );
      writeFileSync(join(dir, "own.pkl"), pickle);
      const bomJson = await generateBom(dir, ["ai"]);
      const names = (bomJson.components || [])
        .filter((component) => component.type === "file")
        .map((component) => component.name)
        .sort();
      assert.deepStrictEqual(names, ["own.pkl"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("flags a pickle by its magic bytes and ignores empty and text files", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-pickle-"));
    try {
      writeFileSync(join(dir, "empty.pkl"), "");
      writeFileSync(join(dir, "notes.pkl"), "these are notes, not a pickle\n");
      writeFileSync(join(dir, "cache.pt"), "plain text\n");
      writeFileSync(join(dir, "ckpt.ckpt"), "");
      writeFileSync(join(dir, "shim.pth"), "import sys\n");
      writeFileSync(join(dir, "text.joblib"), "not joblib\n");
      writeFileSync(
        join(dir, "real.pkl"),
        Buffer.from([0x80, 0x04, 0x95, 0x00, 0x2e]),
      );
      writeFileSync(
        join(dir, "weights.pt"),
        Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00]),
      );
      writeFileSync(
        join(dir, "real.pth"),
        Buffer.from([0x80, 0x02, 0x7d, 0x71, 0x00]),
      );
      writeFileSync(
        join(dir, "packed.joblib"),
        Buffer.from([0x78, 0x9c, 0x4b, 0x00]),
      );
      const bomJson = await generateBom(dir, ["ai"]);
      const names = (bomJson.components || [])
        .filter((component) => component.type === "file")
        .map((component) => component.name)
        .sort();
      assert.deepStrictEqual(names, [
        "packed.joblib",
        "real.pkl",
        "real.pth",
        "weights.pt",
      ]);
      const models = (bomJson.components || [])
        .filter((component) => component.type === "machine-learning-model")
        .map((component) => component.name)
        .sort();
      assert.deepStrictEqual(models, ["packed", "real", "weights"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
