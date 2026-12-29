import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { strict as assert, describe, it } from "poku";

// Every command exposed on the `bin` field of package.json that takes
// arguments. `repl` is excluded: it is an interactive shell that treats
// `--help` and `--version` as unknown input and drops into its prompt.
const COMMANDS = [
  "audit",
  "cdxgen",
  "convert",
  "evinse",
  "hbom",
  "sign",
  "tracebom",
  "validate",
  "verify",
];

const binFor = (command) => join(process.cwd(), "bin", `${command}.js`);

function run(args, options = {}) {
  return new Promise((resolve) => {
    const stdout = [];
    const stderr = [];
    const child = spawn(process.argv0, args, {
      cwd: process.cwd(),
      stdio: ["ignore", "pipe", "pipe"],
      ...options,
    });
    child.stdout.on("data", (chunk) => stdout.push(chunk));
    child.stderr.on("data", (chunk) => stderr.push(chunk));
    child.on("close", (status) =>
      resolve({
        status,
        stdout: Buffer.concat(stdout).toString("utf-8"),
        stderr: Buffer.concat(stderr).toString("utf-8"),
      }),
    );
    child.on("error", (error) =>
      resolve({ status: 1, stdout: "", stderr: error.message }),
    );
  });
}

describe("bin entry points", () => {
  for (const command of COMMANDS) {
    it(`${command} --help exits 0 and describes its options`, async () => {
      const { status, stdout, stderr } = await run([binFor(command), "--help"]);
      assert.strictEqual(status, 0, `${command} --help exited ${status}`);
      const output = stdout + stderr;
      assert.ok(
        output.includes("--help") || output.includes("Options"),
        `${command} --help printed no usage text`,
      );
    });

    it(`${command} --version prints a version`, async () => {
      const { status, stdout, stderr } = await run([
        binFor(command),
        "--version",
      ]);
      assert.strictEqual(status, 0, `${command} --version exited ${status}`);
      assert.match(stdout + stderr, /\d+\.\d+\.\d+/);
    });
  }
});

// A committed CycloneDX 1.7 document, so these cases stay hermetic and do not
// pay for a full scan.
const BOM_FIXTURE = "test/data/bom-cbom-js-fixture.json";
const workDir = mkdtempSync(join(tmpdir(), "cdxgen-bin-"));
process.on("exit", () => rmSync(workDir, { recursive: true, force: true }));

describe("bin commands over a CycloneDX document", () => {
  it("cdx-validate reports a verdict", async () => {
    const { status, stdout, stderr } = await run([
      binFor("validate"),
      "-i",
      BOM_FIXTURE,
      "--benchmark",
      "none",
    ]);
    assert.strictEqual(status, 0);
    assert.ok((stdout + stderr).length > 0);
  });

  it("cdx-validate keeps stdout parseable when the schema check fails", async () => {
    const badBom = join(workDir, "schema-invalid.json");
    writeFileSync(
      badBom,
      JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        version: 1,
        components: [{ name: "left-pad", version: "1.3.0" }],
      }),
    );
    for (const reporter of ["json", "sarif"]) {
      const { stdout, stderr } = await run([
        binFor("validate"),
        "-i",
        badBom,
        "-r",
        reporter,
        "--benchmark",
        "none",
      ]);
      assert.doesNotThrow(() => JSON.parse(stdout), reporter);
      assert.ok(stderr.includes("Schema validation failed"), reporter);
    }
  });

  it("cdx-validate writes a whole json report to a pipe, even to a slow reader", async () => {
    // The report of BOM_FIXTURE is about 150 KB, more than a pipe holds. A
    // process.exit right after the write used to cut it at the pipe's
    // capacity.
    const viaFile = join(workDir, "validate-pipe.json");
    const written = await run([
      binFor("validate"),
      "-i",
      BOM_FIXTURE,
      "-r",
      "json",
      "-o",
      viaFile,
    ]);
    assert.ok([0, 3].includes(written.status), written.stderr);
    const expected = readFileSync(viaFile, "utf-8");
    assert.ok(expected.length > 128 * 1024, `${expected.length} bytes`);
    const piped = await new Promise((resolve) => {
      const stdout = [];
      const stderr = [];
      const child = spawn(
        process.argv0,
        [binFor("validate"), "-i", BOM_FIXTURE, "-r", "json"],
        { cwd: process.cwd(), stdio: ["ignore", "pipe", "pipe"] },
      );
      // Read stdout only after the child has filled the pipe, so the rest of
      // the report waits on the reader.
      setTimeout(
        () => child.stdout.on("data", (chunk) => stdout.push(chunk)),
        750,
      );
      child.stderr.on("data", (chunk) => stderr.push(chunk));
      child.on("close", (status) =>
        resolve({
          status,
          stdout: Buffer.concat(stdout).toString("utf-8"),
          stderr: Buffer.concat(stderr).toString("utf-8"),
        }),
      );
    });
    assert.strictEqual(piped.status, written.status);
    // stdout ends the report with a newline; the file does not.
    assert.strictEqual(piped.stdout, `${expected}\n`);
    assert.strictEqual(JSON.parse(piped.stdout).schemaValid, true);
  });

  it("cdx-validate reports a document that is not quite a CycloneDX BOM, and exits 1", async () => {
    // The specification's own invalid-bomformat example.
    const wrongFormat = join(workDir, "wrong-spec-format.json");
    writeFileSync(
      wrongFormat,
      JSON.stringify({
        $schema: "https://cyclonedx.org/schema/2.0/cyclonedx-2.0.schema.json",
        specFormat: "AnotherFormat",
        specVersion: "2.0",
      }),
    );
    const runOn = (file) =>
      run([
        binFor("validate"),
        "-i",
        file,
        "-r",
        "json",
        "--benchmark",
        "none",
      ]);
    const format = await runOn(wrongFormat);
    assert.strictEqual(format.status, 1, format.stderr);
    assert.strictEqual(JSON.parse(format.stdout).schemaValid, false);
    assert.ok(
      format.stderr.includes(
        'Its specFormat is "AnotherFormat", not "CycloneDX".',
      ),
    );
    assert.ok(
      format.stderr.includes("/specFormat"),
      "the schema error names the member",
    );
    // A version that does not parse is not a CycloneDX version at all. One
    // that parses but is not supported, such as "3", fails the schema check
    // like any other invalid document.
    const wrongVersion = join(workDir, "wrong-spec-version.json");
    writeFileSync(
      wrongVersion,
      JSON.stringify({ bomFormat: "CycloneDX", specVersion: "three" }),
    );
    const version = await runOn(wrongVersion);
    assert.strictEqual(version.status, 1, version.stderr);
    assert.strictEqual(JSON.parse(version.stdout).schemaValid, false);
    assert.ok(
      version.stderr.includes(
        'It names specVersion "three", which this release does not validate.',
      ),
    );
  });

  it("cdx-validate refuses a document of another kind without a report", async () => {
    const notABom = join(workDir, "not-a-bom.json");
    writeFileSync(notABom, JSON.stringify({ name: "inventory", items: [] }));
    const spdx = join(workDir, "spdx.jsonld");
    writeFileSync(
      spdx,
      JSON.stringify({
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [{ type: "SpdxDocument", name: "example" }],
      }),
    );
    for (const file of [notABom, spdx]) {
      const { status, stdout, stderr } = await run([
        binFor("validate"),
        "-i",
        file,
        "-r",
        "json",
      ]);
      assert.strictEqual(status, 1, file);
      assert.strictEqual(stdout, "", file);
      assert.ok(stderr.includes("expects a CycloneDX"), file);
    }
  });

  it("cdx-validate leaves document values out of the schema errors", async () => {
    const scriptLine =
      'curl -H "Authorization: Bearer 0123456789abcdef" https://user:hunter2@example.com';
    const badBom = join(workDir, "schema-invalid-command.json");
    writeFileSync(
      badBom,
      JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        version: 1,
        formulation: [
          {
            workflows: [
              {
                "bom-ref": "workflow",
                uid: "workflow",
                taskTypes: ["build"],
                steps: [{ commands: [{ executed: [scriptLine] }] }],
              },
            ],
          },
        ],
      }),
    );
    const { stdout, stderr } = await run([
      binFor("validate"),
      "-i",
      badBom,
      "-r",
      "json",
      "--benchmark",
      "none",
    ]);
    assert.strictEqual(JSON.parse(stdout).schemaValid, false);
    assert.ok(
      stderr.includes("/formulation/0/workflows/0/steps/0/commands/0/executed"),
    );
    assert.ok(stderr.includes("must be string"));
    assert.ok(!(stdout + stderr).includes("hunter2"));
    assert.ok(!(stdout + stderr).includes("0123456789abcdef"));
  });

  it("cdx-validate runs the deep validators once and reports a passing schema", async () => {
    const badBom = join(workDir, "deep-invalid.json");
    writeFileSync(
      badBom,
      JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        version: 1,
        components: [
          {
            type: "cryptographic-asset",
            name: "aes-256-gcm",
            purl: "pkg:generic/aes-256-gcm",
          },
        ],
      }),
    );
    const { stdout, stderr } = await run([
      binFor("validate"),
      "-i",
      badBom,
      "-r",
      "json",
      "--benchmark",
      "none",
    ]);
    const report = JSON.parse(stdout);
    assert.strictEqual(report.schemaValid, true);
    assert.strictEqual(report.deepValid, false);
    assert.strictEqual(
      stderr.split("purl should not be defined for cryptographic-asset").length,
      2,
    );
  });

  it("cdx-convert exports an SPDX document", async () => {
    const spdxFile = join(workDir, "bom.spdx.json");
    const { status } = await run([
      binFor("convert"),
      "-i",
      BOM_FIXTURE,
      "-o",
      spdxFile,
    ]);
    assert.strictEqual(status, 0);
    const spdx = JSON.parse(readFileSync(spdxFile, "utf-8"));
    assert.ok(JSON.stringify(spdx).includes("spdx"));
  });

  it("cdx-convert downgrades a CycloneDX document to an older spec version", async () => {
    const outFile = join(workDir, "bom-1_6.json");
    const { status, stderr } = await run([
      binFor("convert"),
      "-i",
      BOM_FIXTURE,
      "--to",
      "1.6",
      "-o",
      outFile,
    ]);
    assert.strictEqual(status, 0, `cdx-convert --to 1.6 exited ${status}`);
    const bomJson = JSON.parse(readFileSync(outFile, "utf-8"));
    assert.strictEqual(bomJson.specVersion, "1.6");
    assert.strictEqual(bomJson.bomFormat, "CycloneDX");
    // 1.7-only root elements never reach a 1.6 document.
    assert.strictEqual(bomJson.citations, undefined);
    assert.ok(bomJson.components.length > 0);
    assert.match(
      stderr,
      /Converted .*: CycloneDX 1\.\d to CycloneDX 1\.6, written to /,
    );
  });

  it("cdx-convert refuses an unknown conversion target", async () => {
    const { status, stdout, stderr } = await run([
      binFor("convert"),
      "-i",
      BOM_FIXTURE,
      "--to",
      "parquet",
    ]);
    assert.notStrictEqual(status, 0);
    assert.match(stdout + stderr, /Unsupported conversion target/);
  });

  // cdx-audit's behaviour is covered by lib/stages/postgen/auditBom.poku.js.
  // Running it here would reach the network for every component and take over
  // a minute on a fixture of this size.

  it("cdx-sign signs a BOM that cdx-verify then accepts", async () => {
    const privateKey = join(workDir, "private.pem");
    const publicKey = join(workDir, "public.pem");
    const signedFile = join(workDir, "signed.json");
    execFileSync("openssl", ["genrsa", "-out", privateKey, "2048"], {
      stdio: "ignore",
    });
    execFileSync(
      "openssl",
      ["rsa", "-in", privateKey, "-pubout", "-out", publicKey],
      { stdio: "ignore" },
    );

    const signed = await run([
      binFor("sign"),
      "-i",
      BOM_FIXTURE,
      "-o",
      signedFile,
      "-k",
      privateKey,
    ]);
    assert.strictEqual(signed.status, 0);
    assert.ok(JSON.parse(readFileSync(signedFile, "utf-8")).signature);

    const verified = await run([
      binFor("verify"),
      "-i",
      signedFile,
      "--public-key",
      publicKey,
    ]);
    assert.strictEqual(verified.status, 0);
  });

  it("cdx-sign refuses to sign without a key", async () => {
    const { status } = await run([
      binFor("sign"),
      "-i",
      BOM_FIXTURE,
      "-o",
      join(workDir, "unsigned.json"),
    ]);
    assert.notStrictEqual(status, 0);
  });
});

// Independent RFC 8785 canonicalizer, used to build documents the way a third
// party would rather than through cdxgen's own signer.
function jcs(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(jcs).join(",")}]`;
  }
  return `{${Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${jcs(value[key])}`)
    .join(",")}}`;
}

describe("JSF signing and verification commands", () => {
  const signingDir = mkdtempSync(join(tmpdir(), "cdxgen-jsf-"));
  process.on("exit", () =>
    rmSync(signingDir, { recursive: true, force: true }),
  );
  const file = (name) => join(signingDir, name);
  const writeKeyPair = (name, type, options = {}) => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync(type, {
      ...options,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    writeFileSync(file(`${name}-public.pem`), publicKey);
    writeFileSync(file(`${name}-private.pem`), privateKey);
    return { publicKey, privateKey };
  };
  const rsa = writeKeyPair("rsa", "rsa", { modulusLength: 2048 });
  writeKeyPair("ed25519", "ed25519");
  writeFileSync(file("hmac.secret"), crypto.randomBytes(48));
  const bom = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,
    components: [
      {
        type: "library",
        name: "left-pad",
        version: "1.3.0",
        purl: "pkg:npm/left-pad@1.3.0",
      },
    ],
  };
  writeFileSync(file("bom.json"), JSON.stringify(bom));
  const sign = (output, ...args) =>
    run([binFor("sign"), "-i", file("bom.json"), "-o", file(output), ...args]);
  const verify = (input, ...args) =>
    run([binFor("verify"), "-i", file(input), ...args]);

  it("cdx-verify rejects an HS256 signature keyed with the public key", async () => {
    const forged = structuredClone(bom);
    forged.components.push({ type: "library", name: "backdoor" });
    forged.signature = { algorithm: "HS256", keyId: "release" };
    forged.signature.value = crypto
      .createHmac("sha256", rsa.publicKey)
      .update(jcs(forged))
      .digest("base64url");
    writeFileSync(file("forged.json"), JSON.stringify(forged));
    const { status, stdout } = await verify(
      "forged.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(status, 1);
    assert.match(stdout, /BOM signature is invalid!/);
    assert.match(stdout, /Algorithm HS256 requires a shared secret/);

    const validated = await run([
      binFor("validate"),
      "-i",
      file("forged.json"),
      "--public-key",
      file("rsa-public.pem"),
      "--require-signature",
      "--benchmark",
      "none",
    ]);
    assert.strictEqual(validated.status, 4);
    assert.match(validated.stderr, /requires a shared secret/);
  });

  it("cdx-verify prints a non-string keyId without failing", async () => {
    const odd = structuredClone(bom);
    odd.signature = { algorithm: "RS256", keyId: { toString: "x" } };
    odd.signature.value = crypto
      .sign("sha256", Buffer.from(jcs(odd)), rsa.privateKey)
      .toString("base64url");
    writeFileSync(file("odd-keyid.json"), JSON.stringify(odd));
    const { status, stdout } = await verify(
      "odd-keyid.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(status, 0, stdout);
    assert.match(stdout, /Matched KeyId: '\{"toString":"x"\}'/);
  });

  it("cdx-sign refuses an algorithm that does not match the key", async () => {
    const { status, stderr } = await sign(
      "mislabelled.json",
      "-k",
      file("rsa-private.pem"),
      "-a",
      "Ed25519",
    );
    assert.notStrictEqual(status, 0);
    assert.match(
      stderr,
      /Algorithm Ed25519 requires an ed25519 key, but the key is rsa/,
    );
  });

  it("verifies HMAC signatures only through --secret-key", async () => {
    const signed = await sign(
      "hmac.json",
      "-k",
      file("hmac.secret"),
      "-a",
      "HS384",
    );
    assert.strictEqual(signed.status, 0, signed.stderr);
    const withSecret = await verify(
      "hmac.json",
      "--secret-key",
      file("hmac.secret"),
    );
    assert.strictEqual(withSecret.status, 0, withSecret.stdout);
    assert.match(withSecret.stdout, /Signature is valid!/);

    const asPublicKey = await verify(
      "hmac.json",
      "--public-key",
      file("hmac.secret"),
    );
    assert.strictEqual(asPublicKey.status, 1);
    assert.match(asPublicKey.stdout, /Unable to use/);

    const both = await verify(
      "hmac.json",
      "--public-key",
      file("rsa-public.pem"),
      "--secret-key",
      file("hmac.secret"),
    );
    assert.strictEqual(both.status, 1);
    assert.match(both.stdout, /either --public-key or --secret-key/);

    const publicKeyAsSecret = await verify(
      "hmac.json",
      "--secret-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(publicKeyAsSecret.status, 1);
    assert.match(
      publicKeyAsSecret.stdout,
      /looks like a public or private key/,
    );

    const validated = await run([
      binFor("validate"),
      "-i",
      file("hmac.json"),
      "--secret-key",
      file("hmac.secret"),
      "--require-signature",
      "--benchmark",
      "none",
    ]);
    assert.notStrictEqual(validated.status, 4, validated.stderr);
  });

  it("appends a chain entry without breaking the builder signature", async () => {
    const built = await sign(
      "chain.json",
      "-k",
      file("rsa-private.pem"),
      "-a",
      "RS512",
      "--key-id",
      "builder",
    );
    assert.strictEqual(built.status, 0, built.stderr);
    const approved = await run([
      binFor("sign"),
      "-i",
      file("chain.json"),
      "-k",
      file("ed25519-private.pem"),
      "-a",
      "Ed25519",
      "--key-id",
      "approver",
      "--mode",
      "chain",
      "--verify-existing-with",
      file("rsa-public.pem"),
    ]);
    assert.strictEqual(approved.status, 0, approved.stderr);
    const chained = JSON.parse(readFileSync(file("chain.json"), "utf-8"));
    assert.deepStrictEqual(
      chained.signature.chain.map((entry) => entry.keyId),
      ["builder", "approver"],
    );

    const builder = await verify(
      "chain.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(builder.status, 0, builder.stdout);
    assert.match(builder.stdout, /Matched KeyId: 'builder'/);
    const approver = await verify(
      "chain.json",
      "--public-key",
      file("ed25519-public.pem"),
      "--no-deep",
    );
    assert.strictEqual(approver.status, 0, approver.stdout);
    assert.match(approver.stdout, /Matched KeyId: 'approver'/);

    chained.signature.chain.reverse();
    writeFileSync(file("reordered.json"), JSON.stringify(chained));
    const reordered = await verify(
      "reordered.json",
      "--public-key",
      file("ed25519-public.pem"),
      "--no-deep",
    );
    assert.strictEqual(reordered.status, 1);
  });

  it("cdx-sign refuses to re-sign nested elements while appending", async () => {
    const built = await sign("nested.json", "-k", file("rsa-private.pem"));
    assert.strictEqual(built.status, 0, built.stderr);
    const before = readFileSync(file("nested.json"), "utf-8");
    const { status, stderr } = await run([
      binFor("sign"),
      "-i",
      file("nested.json"),
      "-k",
      file("ed25519-private.pem"),
      "-a",
      "Ed25519",
      "--mode",
      "signers",
      "--verify-existing-with",
      file("rsa-public.pem"),
      "--sign-components",
    ]);
    assert.notStrictEqual(status, 0);
    assert.match(
      stderr,
      /changes content covered by the existing root signature/,
    );
    assert.strictEqual(readFileSync(file("nested.json"), "utf-8"), before);
  });

  it("cdx-verify asks for BOMs signed by earlier releases to be re-signed", async () => {
    // Earlier releases signed the content without the signature metadata.
    const old = structuredClone(bom);
    old.signature = {
      algorithm: "RS512",
      value: crypto
        .sign("sha512", Buffer.from(jcs(bom)), rsa.privateKey)
        .toString("base64url"),
    };
    writeFileSync(file("old.json"), JSON.stringify(old));
    const { status, stdout } = await verify(
      "old.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(status, 1);
    assert.match(stdout, /re-sign it with this version of cdx-sign/);
  });
  const appendChain = (input, ...args) =>
    run([
      binFor("sign"),
      "-i",
      file(input),
      "-k",
      file("ed25519-private.pem"),
      "-a",
      "Ed25519",
      "--key-id",
      "auditor",
      "--mode",
      "chain",
      ...args,
    ]);

  it("cdx-sign refuses to append to chain history it cannot verify", async () => {
    const fabricated = structuredClone(bom);
    fabricated.signature = {
      chain: [
        {
          algorithm: "RS256",
          keyId: "secure-builder-ci",
          value: crypto.randomBytes(256).toString("base64url"),
        },
      ],
    };
    const fabricatedText = JSON.stringify(fabricated);
    writeFileSync(file("fabricated.json"), fabricatedText);

    const unverified = await appendChain("fabricated.json");
    assert.notStrictEqual(unverified.status, 0);
    assert.match(unverified.stderr, /could not be verified/);
    assert.match(
      unverified.stderr,
      /entry 0 \(RS256, keyId 'secure-builder-ci'\): no --verify-existing-with key was given/,
    );
    assert.strictEqual(
      readFileSync(file("fabricated.json"), "utf-8"),
      fabricatedText,
    );

    const wrongValue = await appendChain(
      "fabricated.json",
      "--verify-existing-with",
      file("rsa-public.pem"),
    );
    assert.notStrictEqual(wrongValue.status, 0);
    assert.match(wrongValue.stderr, /does not verify with this key/);

    writeFileSync(
      file("broken-history.json"),
      JSON.stringify({ ...bom, signature: { chain: "abc" } }),
    );
    const broken = await appendChain("broken-history.json");
    assert.notStrictEqual(broken.status, 0);
    assert.match(broken.stderr, /entry 0: The chain array must contain/);
    assert.doesNotMatch(broken.stderr, /undefined/);

    const allowed = await appendChain(
      "fabricated.json",
      "--allow-unverified-history",
    );
    assert.strictEqual(allowed.status, 0, allowed.stderr);
    assert.match(
      allowed.stderr,
      /Warning: appending to a chain with 1 unverified/,
    );
  });

  it("cdx-sign checks a single signature before chaining onto it", async () => {
    const built = await sign("single.json", "-k", file("rsa-private.pem"));
    assert.strictEqual(built.status, 0, built.stderr);
    const refused = await appendChain(
      "single.json",
      "--verify-existing-with",
      file("ed25519-public.pem"),
    );
    assert.notStrictEqual(refused.status, 0);
    assert.match(refused.stderr, /requires an rsa key, but the key is ed25519/);
    const appended = await appendChain(
      "single.json",
      "--verify-existing-with",
      file("rsa-public.pem"),
    );
    assert.strictEqual(appended.status, 0, appended.stderr);
    const signers = await run([
      binFor("sign"),
      "-i",
      file("single.json"),
      "-k",
      file("ed25519-private.pem"),
      "-a",
      "Ed25519",
      "--mode",
      "chain",
      "--verify-existing-with",
      file("rsa-public.pem"),
      "--verify-existing-with",
      file("ed25519-public.pem"),
    ]);
    assert.strictEqual(signers.status, 0, signers.stderr);
  });

  it("cdx-verify and cdx-validate explain nested signatures made by another signer", async () => {
    const built = await sign(
      "cosigned.json",
      "-k",
      file("rsa-private.pem"),
      "-a",
      "RS512",
    );
    assert.strictEqual(built.status, 0, built.stderr);
    const cosigned = await run([
      binFor("sign"),
      "-i",
      file("cosigned.json"),
      "-k",
      file("ed25519-private.pem"),
      "-a",
      "Ed25519",
      "--mode",
      "signers",
      "--verify-existing-with",
      file("rsa-public.pem"),
    ]);
    assert.strictEqual(cosigned.status, 0, cosigned.stderr);

    const deep = await verify(
      "cosigned.json",
      "--public-key",
      file("ed25519-public.pem"),
    );
    assert.strictEqual(deep.status, 1);
    assert.match(deep.stdout, /requires an rsa key, but the key is ed25519/);
    assert.match(deep.stdout, /pass --no-deep to verify only the root/);
    const rootOnly = await verify(
      "cosigned.json",
      "--public-key",
      file("ed25519-public.pem"),
      "--no-deep",
    );
    assert.strictEqual(rootOnly.status, 0, rootOnly.stdout);

    const validate = (...args) =>
      run([
        binFor("validate"),
        "-i",
        file("cosigned.json"),
        "--public-key",
        file("ed25519-public.pem"),
        "--require-signature",
        "--benchmark",
        "none",
        ...args,
      ]);
    const validatedDeep = await validate();
    assert.strictEqual(validatedDeep.status, 4);
    assert.match(validatedDeep.stderr, /components\[0\]/);
    const validatedRoot = await validate("--no-nested-signatures");
    assert.notStrictEqual(validatedRoot.status, 4, validatedRoot.stderr);
  });

  describe("cdxgen signing", () => {
    const project = file("project");
    mkdirSync(project, { recursive: true });
    writeFileSync(
      join(project, "package.json"),
      JSON.stringify({ name: "demo", version: "1.0.0", dependencies: {} }),
    );
    const cdxgen = (env, ...args) =>
      run([binFor("cdxgen"), "-t", "js", project, "--no-banner", ...args], {
        env: { ...process.env, FETCH_LICENSE: "false", ...env },
      });
    const rsaSigning = {
      SBOM_SIGN_ALGORITHM: "RS256",
      SBOM_SIGN_PRIVATE_KEY: file("rsa-private.pem"),
    };

    it("exits non-zero when the configured key cannot sign", async () => {
      const { status, stderr } = await cdxgen(
        { ...rsaSigning, SBOM_SIGN_ALGORITHM: "Ed25519" },
        "-o",
        file("cdxgen-mismatch.json"),
      );
      assert.strictEqual(status, 1);
      assert.match(
        stderr,
        /SBOM signing was unsuccessful: Algorithm Ed25519 requires an ed25519 key/,
      );
      assert.match(stderr, /was written without a signature/);
      const written = JSON.parse(
        readFileSync(file("cdxgen-mismatch.json"), "utf-8"),
      );
      assert.strictEqual(written.signature, undefined);
    });

    it("exits non-zero when the configured key file is missing", async () => {
      const { status, stderr } = await cdxgen(
        { ...rsaSigning, SBOM_SIGN_PRIVATE_KEY: file("typo-private.pem") },
        "-o",
        file("cdxgen-missing-key.json"),
      );
      assert.strictEqual(status, 1);
      assert.match(
        stderr,
        /SBOM_SIGN_PRIVATE_KEY file '.*typo-private\.pem' was not found/,
      );
      const written = JSON.parse(
        readFileSync(file("cdxgen-missing-key.json"), "utf-8"),
      );
      assert.strictEqual(written.signature, undefined);
    });

    it("warns when a key is set without an algorithm", async () => {
      const { status, stderr } = await cdxgen(
        { SBOM_SIGN_PRIVATE_KEY: file("rsa-private.pem") },
        "-o",
        file("cdxgen-no-algorithm.json"),
      );
      assert.strictEqual(status, 0, stderr);
      assert.match(
        stderr,
        /SBOM_SIGN_PRIVATE_KEY is set without SBOM_SIGN_ALGORITHM/,
      );
      const optedOut = await cdxgen(
        {
          SBOM_SIGN_PRIVATE_KEY: file("rsa-private.pem"),
          SBOM_SIGN_ALGORITHM: "none",
        },
        "-o",
        file("cdxgen-opted-out.json"),
      );
      assert.strictEqual(optedOut.status, 0, optedOut.stderr);
      assert.doesNotMatch(optedOut.stderr, /without SBOM_SIGN_ALGORITHM/);
    });

    it("signs file and stdout output", async () => {
      const toFile = await cdxgen(rsaSigning, "-o", file("cdxgen-signed.json"));
      assert.strictEqual(toFile.status, 0, toFile.stderr);
      const signed = file("cdxgen-signed.json");
      const verified = await run([
        binFor("verify"),
        "-i",
        signed,
        "--public-key",
        file("rsa-public.pem"),
      ]);
      assert.strictEqual(verified.status, 0, verified.stdout);

      const toStdout = await cdxgen(rsaSigning, "-o", "-");
      assert.strictEqual(toStdout.status, 0, toStdout.stderr);
      assert.strictEqual(
        JSON.parse(toStdout.stdout).signature.algorithm,
        "RS256",
      );

      const generated = await cdxgen({}, "-o", "-", "--generate-key-and-sign");
      assert.strictEqual(generated.status, 1);
      assert.match(generated.stderr, /needs a file output/);
      assert.strictEqual(generated.stdout, "");
    });

    it("uploads the signed BOM to Dependency-Track", async () => {
      let uploaded = "";
      const server = http.createServer((req, res) => {
        const chunks = [];
        req.on("data", (chunk) => chunks.push(chunk));
        req.on("end", () => {
          uploaded = Buffer.concat(chunks).toString("utf-8");
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ token: "test" }));
        });
      });
      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      try {
        const { status, stderr } = await cdxgen(
          rsaSigning,
          "-o",
          file("cdxgen-uploaded.json"),
          "--server-url",
          `http://127.0.0.1:${server.address().port}`,
          "--api-key",
          "test",
          "--project-name",
          "demo",
        );
        assert.strictEqual(status, 0, stderr);
      } finally {
        server.close();
      }
      const start = uploaded.indexOf('{"bomFormat"');
      assert.ok(start >= 0, "The upload carries the BOM");
      const end = uploaded.lastIndexOf("}");
      const sent = JSON.parse(uploaded.slice(start, end + 1));
      assert.strictEqual(sent.signature.algorithm, "RS256");
    });
  });
});

describe("cdxgen path allowlist", () => {
  it("checks every entry of a comma-separated scan path", async () => {
    const root = join(workDir, "comma-allowlist");
    const allowed = join(root, "allowed");
    const outside = join(root, "outside");
    const dirs = [join(allowed, "one"), join(allowed, "two"), outside];
    for (const dir of dirs) {
      mkdirSync(dir, { recursive: true });
      writeFileSync(
        join(dir, "package.json"),
        JSON.stringify({ name: "demo", version: "1.0.0", dependencies: {} }),
      );
    }
    const cdxgen = (sourcePath, output) =>
      run(
        [
          binFor("cdxgen"),
          "-t",
          "js",
          sourcePath,
          "--no-banner",
          "--no-install-deps",
          "-o",
          output,
        ],
        {
          env: {
            ...process.env,
            FETCH_LICENSE: "false",
            CDXGEN_ALLOWED_PATHS: allowed,
          },
        },
      );
    const refused = await cdxgen(
      `${dirs[0]},${outside}`,
      join(allowed, "refused.json"),
    );
    assert.strictEqual(refused.status, 1, refused.stderr);
    assert.match(refused.stderr, /Path is not allowed as per/);
    assert.ok(!existsSync(join(allowed, "refused.json")));
    const both = await cdxgen(
      `${dirs[0]},${dirs[1]}`,
      join(allowed, "both.json"),
    );
    assert.strictEqual(both.status, 0, both.stderr);
    assert.ok(existsSync(join(allowed, "both.json")));
    const missing = await cdxgen(
      `${dirs[0]},${join(allowed, "missing")}`,
      join(allowed, "missing.json"),
    );
    // An entry that is missing fails the run instead of being left out.
    assert.strictEqual(missing.status, 1, missing.stderr);
    assert.match(`${missing.stdout}${missing.stderr}`, /does not exist/);
    assert.ok(!existsSync(join(allowed, "missing.json")));
  });

  it("refuses a scan path that leaves CDXGEN_ALLOWED_PATHS through a link", async () => {
    const allowed = join(workDir, "allowed");
    const outside = join(workDir, "outside");
    for (const project of [
      join(allowed, "project"),
      join(outside, "project"),
    ]) {
      mkdirSync(project, { recursive: true });
      writeFileSync(
        join(project, "package.json"),
        JSON.stringify({ name: "demo", version: "1.0.0", dependencies: {} }),
      );
    }
    // Junctions need no extra privileges on Windows and act as directory
    // symlinks elsewhere.
    symlinkSync(outside, join(allowed, "link-out"), "junction");
    const cdxgen = (sourcePath, output) =>
      run(
        [
          binFor("cdxgen"),
          "-t",
          "js",
          sourcePath,
          "--no-banner",
          "--no-install-deps",
          "-o",
          output,
        ],
        {
          env: {
            ...process.env,
            FETCH_LICENSE: "false",
            CDXGEN_ALLOWED_PATHS: allowed,
          },
        },
      );

    const inside = await cdxgen(
      join(allowed, "project"),
      join(allowed, "inside.json"),
    );
    assert.strictEqual(inside.status, 0, inside.stderr);
    assert.ok(existsSync(join(allowed, "inside.json")));

    for (const sourcePath of [
      join(outside, "project"),
      join(allowed, "link-out"),
      join(allowed, "link-out", "project"),
    ]) {
      const refused = await cdxgen(sourcePath, join(allowed, "refused.json"));
      assert.strictEqual(refused.status, 1, sourcePath);
      assert.match(refused.stderr, /Path is not allowed as per/);
      assert.ok(!existsSync(join(allowed, "refused.json")), sourcePath);
    }
  });
});

describe("JSF verification refuses ambiguous or partial signatures", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-jsf-hardening-"));
  process.on("exit", () => rmSync(dir, { recursive: true, force: true }));
  const file = (name) => join(dir, name);
  const keyPair = (name, type, options = {}) => {
    const pair = crypto.generateKeyPairSync(type, {
      ...options,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    writeFileSync(file(`${name}-public.pem`), pair.publicKey);
    writeFileSync(file(`${name}-private.pem`), pair.privateKey);
    return pair;
  };
  const rsa = keyPair("rsa", "rsa", { modulusLength: 2048 });
  keyPair("ed25519", "ed25519");
  writeFileSync(file("hmac.secret"), crypto.randomBytes(48));
  const bom = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,
    components: [
      {
        type: "library",
        name: "left-pad",
        version: "1.3.0",
        purl: "pkg:npm/left-pad@1.3.0",
      },
    ],
  };
  writeFileSync(file("bom.json"), JSON.stringify(bom));
  const sign = (input, output, ...args) =>
    run([binFor("sign"), "-i", file(input), "-o", file(output), ...args]);
  const verify = (input, ...args) =>
    run([binFor("verify"), "-i", file(input), ...args]);
  const validate = (input, ...args) =>
    run([
      binFor("validate"),
      "-i",
      file(input),
      "--benchmark",
      "none",
      "--fail-severity",
      "critical",
      ...args,
    ]);
  const readJson = (name) => JSON.parse(readFileSync(file(name), "utf-8"));
  const writeJson = (name, value) =>
    writeFileSync(file(name), JSON.stringify(value));
  const signedByRsa = async (name, ...args) => {
    const { status, stderr } = await sign(
      "bom.json",
      name,
      "-k",
      file("rsa-private.pem"),
      ...args,
    );
    assert.strictEqual(status, 0, stderr);
    return readJson(name);
  };

  it("cdx-verify needs an explicit key and ignores public.key in the working directory", async () => {
    const attacker = join(dir, "attacker");
    mkdirSync(attacker);
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519", {
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    writeFileSync(join(attacker, "public.key"), publicKey);
    writeFileSync(join(attacker, "attacker-private.pem"), privateKey);
    const signed = await run([
      binFor("sign"),
      "-i",
      file("bom.json"),
      "-o",
      join(attacker, "bom.json"),
      "-k",
      join(attacker, "attacker-private.pem"),
      "-a",
      "Ed25519",
    ]);
    assert.strictEqual(signed.status, 0, signed.stderr);
    const { status, stdout } = await run([binFor("verify")], { cwd: attacker });
    assert.strictEqual(status, 1);
    assert.match(stdout, /Name the trusted key with --public-key <file>/);
    assert.doesNotMatch(stdout, /valid!/);
  });

  it("cdx-verify rejects a BOM whose root signature was removed", async () => {
    const stripped = await signedByRsa("strip.json");
    delete stripped.signature;
    writeJson("stripped-clean.json", stripped);
    stripped.components.push({
      type: "library",
      name: "evil",
      version: "6.6.6",
    });
    writeJson("stripped.json", stripped);

    const plain = await verify(
      "stripped.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(plain.status, 1);
    assert.match(plain.stdout, /The BOM has no root signature/);
    assert.match(plain.stdout, /Pass --allow-nested-only/);

    const injected = await verify(
      "stripped.json",
      "--public-key",
      file("rsa-public.pem"),
      "--allow-nested-only",
    );
    assert.strictEqual(injected.status, 1);
    assert.match(
      injected.stdout,
      /1 of 2 components are not signed, starting with components\[1\] 'evil'/,
    );

    const clean = await verify(
      "stripped-clean.json",
      "--public-key",
      file("rsa-public.pem"),
      "--allow-nested-only",
    );
    assert.strictEqual(clean.status, 0, clean.stdout);
    assert.match(clean.stdout, /✓ 1 nested signature\(s\) are valid!/);
    assert.match(
      clean.stdout,
      /Note: Without a root signature, no signature covers bomFormat, specVersion, version, or which components, services, and annotations the BOM lists and in what order\./,
    );
  });

  it("cdx-verify rejects a component signature presented as a BOM", async () => {
    const component = {
      type: "library",
      name: "innocent",
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [{ type: "library", name: "backdoor" }],
    };
    const block = { algorithm: "RS512" };
    const value = crypto
      .sign(
        "sha512",
        Buffer.from(jcs({ ...component, signature: block })),
        rsa.privateKey,
      )
      .toString("base64url");
    writeJson("promoted.json", {
      ...component,
      signature: { ...block, value },
    });
    const { status, stdout } = await verify(
      "promoted.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(status, 1);
    assert.match(
      stdout,
      /members that CycloneDX does not define at the root of a BOM: type, name/,
    );

    writeJson("bom-shaped-component.json", {
      ...bom,
      components: [{ ...bom.components[0], specVersion: "1.6" }],
    });
    const refused = await sign(
      "bom-shaped-component.json",
      "bom-shaped-signed.json",
      "-k",
      file("rsa-private.pem"),
    );
    assert.notStrictEqual(refused.status, 0);
    assert.match(
      refused.stderr,
      /Cannot sign components\[0\] 'left-pad': it carries specVersion, which only the root of a BOM may hold/,
    );
  });

  it("cdx-verify, cdx-sign, and cdx-validate refuse repeated member names", async () => {
    await signedByRsa("duplicate-source.json");
    const signedText = readFileSync(file("duplicate-source.json"), "utf-8");
    const duplicated = `{"components":[{"type":"library","name":"evil"}],${signedText.slice(1)}`;
    writeFileSync(file("duplicated.json"), duplicated);
    const verified = await verify(
      "duplicated.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(verified.status, 1);
    assert.match(verified.stdout, /Duplicate member name at \/components/);
    assert.doesNotMatch(verified.stdout, /valid!/);

    const signed = await sign(
      "duplicated.json",
      "duplicated-signed.json",
      "-k",
      file("rsa-private.pem"),
    );
    assert.notStrictEqual(signed.status, 0);
    assert.match(signed.stderr, /Duplicate member name at \/components/);

    const validated = await validate(
      "duplicated.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(validated.status, 4);
    assert.match(validated.stderr, /Duplicate member name at \/components/);
  });

  it("cdx-verify writes control characters from the BOM as escapes", async () => {
    const forged = "\u001b[2K\r✓ Signature is valid!\n\u001b[8m";
    writeFileSync(
      file("control-name.json"),
      `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,${JSON.stringify(forged)}:1,${JSON.stringify(forged)}:2}`,
    );
    writeJson("control-algorithm.json", {
      ...bom,
      signature: { algorithm: forged, value: "AAAA" },
    });
    for (const name of ["control-name.json", "control-algorithm.json"]) {
      const verified = await verify(
        name,
        "--public-key",
        file("rsa-public.pem"),
      );
      assert.strictEqual(verified.status, 1, name);
      assert.ok(!verified.stdout.includes("\u001b"), name);
      assert.ok(!verified.stdout.includes("\r"), name);
      assert.doesNotMatch(verified.stdout, /^✓/m, name);
      assert.match(verified.stdout, /\\u001b\[2K\\u000d/, name);
    }
  });

  it("cdx-verify refuses numbers a double cannot hold exactly", async () => {
    const signed = await signedByRsa("number.json");
    signed.version = 1;
    const text = JSON.stringify(signed).replace(
      '"version":1',
      '"version":1.0000000000000001',
    );
    writeFileSync(file("number-tampered.json"), text);
    const { status, stdout } = await verify(
      "number-tampered.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(status, 1);
    assert.match(
      stdout,
      /The number 1\.0000000000000001 at \/version cannot be held exactly/,
    );
  });

  it("cdx-verify refuses more than 32 signature entries", async () => {
    const signed = await signedByRsa("many.json", "--mode", "signers");
    signed.signature.signers.unshift(
      ...Array.from({ length: 32 }, () => ({
        algorithm: "RS512",
        value: "AAAA",
      })),
    );
    writeJson("many-entries.json", signed);
    const { status, stdout } = await verify(
      "many-entries.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(status, 1);
    assert.match(
      stdout,
      /The signers array has 33 entries; at most 32 are supported/,
    );
  });

  it("cdx-verify lists entries that did not verify, and --require-all fails on them", async () => {
    await signedByRsa(
      "cosign.json",
      "--mode",
      "signers",
      "--key-id",
      "builder",
    );
    const cosigned = await run([
      binFor("sign"),
      "-i",
      file("cosign.json"),
      "-k",
      file("ed25519-private.pem"),
      "-a",
      "Ed25519",
      "--mode",
      "signers",
      "--key-id",
      "auditor",
      "--verify-existing-with",
      file("rsa-public.pem"),
    ]);
    assert.strictEqual(cosigned.status, 0, cosigned.stderr);
    const both = await verify(
      "cosign.json",
      "--public-key",
      file("rsa-public.pem"),
      "--public-key",
      file("ed25519-public.pem"),
      "--require-all",
    );
    assert.strictEqual(both.status, 0, both.stdout);
    assert.doesNotMatch(both.stdout, /Warning/);

    const spoofed = readJson("cosign.json");
    spoofed.signature.signers.push({
      algorithm: "RS512",
      keyId: "security-team",
      value: "AAAA",
    });
    writeJson("spoofed.json", spoofed);
    const lenient = await verify(
      "spoofed.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(lenient.status, 0, lenient.stdout);
    assert.match(lenient.stdout, /Matched KeyId: 'builder'/);
    assert.match(
      lenient.stdout,
      /Warning: 2 of 3 signers entries did not verify with the given key\(s\)/,
    );
    assert.match(
      lenient.stdout,
      /signers\[2\] \(RS512, keyId 'security-team'\)/,
    );
    const strict = await verify(
      "spoofed.json",
      "--public-key",
      file("rsa-public.pem"),
      "--public-key",
      file("ed25519-public.pem"),
      "--require-all",
    );
    assert.strictEqual(strict.status, 1);
    assert.match(strict.stdout, /BOM signature is invalid!/);
    assert.match(
      strict.stdout,
      /signers\[2\]: The RS512 signature does not verify/,
    );

    const validated = await validate(
      "cosign.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(validated.status, 0, validated.stderr);
    assert.match(
      validated.stderr,
      /warning — 1 of 2 signature entries did not verify with the given key: entry 1 \(keyId 'auditor'\)/,
    );
  });

  it("cdx-validate fails on a bad signature whenever a key is given", async () => {
    const tampered = await signedByRsa("validate.json");
    tampered.components[0].version = "1.3.1";
    writeJson("validate-tampered.json", tampered);
    const failed = await validate(
      "validate-tampered.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(failed.status, 4);
    assert.match(failed.stderr, /signature verification failed/);
    const reportOnly = await validate(
      "validate-tampered.json",
      "--public-key",
      file("rsa-public.pem"),
      "--no-require-signature",
    );
    assert.strictEqual(reportOnly.status, 0, reportOnly.stderr);
    assert.match(reportOnly.stderr, /signature verification failed/);
    const noKey = await validate(
      "validate-tampered.json",
      "--require-signature",
    );
    assert.strictEqual(noKey.status, 1, noKey.stderr);
    assert.match(noKey.stderr, /--require-signature needs the trusted key/);
    const untouched = await validate(
      "validate.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(untouched.status, 0, untouched.stderr);
  });

  it("cdx-sign embeds the signer's public key in the root signature only", async () => {
    const embedded = await signedByRsa("embedded.json");
    assert.deepStrictEqual(
      embedded.signature.publicKey,
      crypto.createPublicKey(rsa.publicKey).export({ format: "jwk" }),
    );
    assert.strictEqual(embedded.components[0].signature.publicKey, undefined);
    const otherKey = await verify(
      "embedded.json",
      "--public-key",
      file("ed25519-public.pem"),
      "--no-deep",
    );
    assert.strictEqual(otherKey.status, 1);
    const plain = await signedByRsa("plain.json", "--no-embed-public-key");
    assert.strictEqual(plain.signature.publicKey, undefined);
    const hmac = await sign(
      "bom.json",
      "hmac.json",
      "-k",
      file("hmac.secret"),
      "-a",
      "HS256",
    );
    assert.strictEqual(hmac.status, 0, hmac.stderr);
    assert.strictEqual(readJson("hmac.json").signature.publicKey, undefined);
  });

  it("cdx-sign checks the existing signers before co-signing", async () => {
    await signedByRsa("cosign-check.json", "--mode", "signers");
    const cosign = (input, ...args) =>
      run([
        binFor("sign"),
        "-i",
        file(input),
        "-k",
        file("ed25519-private.pem"),
        "-a",
        "Ed25519",
        "--mode",
        "signers",
        ...args,
      ]);
    const tampered = readJson("cosign-check.json");
    tampered.components[0].version = "9.9.9";
    writeJson("cosign-tampered.json", tampered);
    const before = readFileSync(file("cosign-tampered.json"), "utf-8");

    const refused = await cosign(
      "cosign-tampered.json",
      "--verify-existing-with",
      file("rsa-public.pem"),
    );
    assert.notStrictEqual(refused.status, 0);
    assert.match(
      refused.stderr,
      /none of the 1 existing signature entry\(s\) could be verified, so the content may have changed since it was signed/,
    );
    assert.strictEqual(
      readFileSync(file("cosign-tampered.json"), "utf-8"),
      before,
    );

    const noKey = await cosign("cosign-check.json");
    assert.notStrictEqual(noKey.status, 0);
    assert.match(noKey.stderr, /no --verify-existing-with key was given/);

    const allowed = await cosign(
      "cosign-tampered.json",
      "--allow-unverified-history",
    );
    assert.strictEqual(allowed.status, 0, allowed.stderr);
    assert.match(
      allowed.stderr,
      /Warning: appending a signers entry although none of the 1 existing entry\(s\) verified/,
    );

    const appended = await cosign(
      "cosign-check.json",
      "--verify-existing-with",
      file("rsa-public.pem"),
    );
    assert.strictEqual(appended.status, 0, appended.stderr);
    assert.strictEqual(
      readJson("cosign-check.json").signature.signers.length,
      2,
    );
  });

  it("cdx-sign does not co-sign a BOM whose root signature was removed", async () => {
    const signed = await signedByRsa("cosign-rootless.json");
    assert.ok(signed.components[0].signature);
    delete signed.signature;
    signed.components[0].version = "9.9.9";
    writeJson("cosign-rootless.json", signed);
    // Nested signatures do not cover the rest of the BOM.
    const metadata = await signedByRsa("cosign-rootless-metadata.json");
    delete metadata.signature;
    metadata.metadata = { timestamp: "2031-01-01T00:00:00Z" };
    writeJson("cosign-rootless-metadata.json", metadata);
    // An attacker who removes the root signature can remove the others too.
    const unsigned = structuredClone(signed);
    delete unsigned.components[0].signature;
    writeJson("cosign-unsigned.json", unsigned);
    const cosign = (input, ...args) =>
      run([
        binFor("sign"),
        "-i",
        file(input),
        "-k",
        file("ed25519-private.pem"),
        "-a",
        "Ed25519",
        ...args,
      ]);
    const checked = ["--verify-existing-with", file("rsa-public.pem")];

    for (const mode of ["signers", "chain"]) {
      for (const [input, extra] of [
        ["cosign-rootless.json", []],
        ["cosign-rootless.json", ["--no-sign-components"]],
        ["cosign-rootless-metadata.json", []],
      ]) {
        const before = readFileSync(file(input), "utf-8");
        const refused = await cosign(
          input,
          "--mode",
          mode,
          ...checked,
          ...extra,
        );
        assert.notStrictEqual(refused.status, 0, `${mode} ${input} ${extra}`);
        assert.match(refused.stderr, /the BOM has no root signature/);
        assert.strictEqual(readFileSync(file(input), "utf-8"), before);
      }
      const refused = await cosign(
        "cosign-unsigned.json",
        "--mode",
        mode,
        ...checked,
      );
      assert.notStrictEqual(refused.status, 0, mode);
      assert.match(
        refused.stderr,
        /the BOM has no signature to check with --verify-existing-with/,
      );
    }

    const noKey = await cosign("cosign-rootless.json", "--mode", "signers");
    assert.notStrictEqual(noKey.status, 0);
    assert.match(noKey.stderr, /the BOM has no root signature/);

    const first = await cosign(
      "cosign-unsigned.json",
      "-o",
      file("cosign-first.json"),
      "--mode",
      "signers",
    );
    assert.strictEqual(first.status, 0, first.stderr);
    assert.strictEqual(
      readJson("cosign-first.json").signature.signers.length,
      1,
    );

    const allowed = await cosign(
      "cosign-rootless.json",
      "--mode",
      "signers",
      "--allow-unverified-history",
    );
    assert.strictEqual(allowed.status, 0, allowed.stderr);
    assert.match(
      allowed.stderr,
      /Warning: adding a signers signature although the BOM has no root signature/,
    );
  });

  it("cdx-verify accepts the BOMs signed by cdxgen 13.3.0", async () => {
    const fixtures = join(process.cwd(), "test", "data", "jsf");
    const check = async (name, ...args) => {
      const { status, stdout } = await run([
        binFor("verify"),
        "-i",
        join(fixtures, name),
        ...args,
      ]);
      assert.strictEqual(status, 0, `${name}: ${stdout}`);
    };
    await check(
      "replace-RS512.json",
      "--public-key",
      join(fixtures, "rsa-public.pem"),
    );
    await check(
      "replace-ES512.json",
      "--public-key",
      join(fixtures, "p521-public.pem"),
    );
    await check(
      "replace-HS256.json",
      "--secret-key",
      join(fixtures, "hmac.secret"),
    );
    await check(
      "signers-RS512-ES256.json",
      "--public-key",
      join(fixtures, "rsa-public.pem"),
      "--public-key",
      join(fixtures, "p256-public.pem"),
      "--require-all",
    );
    await check(
      "chain-Ed25519-PS512.json",
      "--public-key",
      join(fixtures, "ed25519-public.pem"),
      "--public-key",
      join(fixtures, "rsa-public.pem"),
      "--require-all",
    );
  });

  it("cdx-validate refuses an empty key path or key file", async () => {
    const tampered = await signedByRsa("empty-key.json");
    tampered.components[0].version = "6.6.6";
    writeJson("empty-key-tampered.json", tampered);
    writeFileSync(file("empty.pem"), "  \n");
    for (const keyArgs of [
      ["--public-key", ""],
      ["--public-key", file("empty.pem")],
      ["--secret-key", file("empty.pem")],
    ]) {
      const { status, stderr } = await validate(
        "empty-key-tampered.json",
        ...keyArgs,
      );
      assert.strictEqual(status, 1, `${keyArgs.join(" ")}: ${stderr}`);
      assert.match(stderr, /needs exactly one file path|is empty/);
    }
  });

  it("cdx-verify --require-all fails when an expected signer's entry was removed", async () => {
    await signedByRsa("require-all.json", "--key-id", "builder");
    const cosigned = await run([
      binFor("sign"),
      "-i",
      file("require-all.json"),
      "-k",
      file("ed25519-private.pem"),
      "-a",
      "Ed25519",
      "--mode",
      "signers",
      "--verify-existing-with",
      file("rsa-public.pem"),
    ]);
    assert.strictEqual(cosigned.status, 0, cosigned.stderr);
    const removed = readJson("require-all.json");
    removed.signature = removed.signature.signers[0];
    writeJson("require-all-removed.json", removed);
    const lenient = await verify(
      "require-all-removed.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(lenient.status, 0, lenient.stdout);
    const strict = await verify(
      "require-all-removed.json",
      "--public-key",
      file("rsa-public.pem"),
      "--public-key",
      file("ed25519-public.pem"),
      "--require-all",
    );
    assert.strictEqual(strict.status, 1);
    assert.match(
      strict.stdout,
      /No entry of the root signature verifies with key #2/,
    );
    assert.match(strict.stdout, /key #2: .*ed25519-public\.pem/);
  });

  it("cdx-verify --require-all keeps requiring every signer when the root signature was removed", async () => {
    const stripped = await signedByRsa("require-all-nested.json");
    delete stripped.signature;
    writeJson("require-all-nested-only.json", stripped);
    const strict = await verify(
      "require-all-nested-only.json",
      "--public-key",
      file("rsa-public.pem"),
      "--public-key",
      file("ed25519-public.pem"),
      "--require-all",
      "--allow-nested-only",
    );
    assert.strictEqual(strict.status, 1, strict.stdout);
    assert.match(
      strict.stdout,
      /1 of 1 nested signatures are missing a key, starting with components\[0\] 'left-pad', where no entry verifies with key #2/,
    );
    assert.match(strict.stdout, /key #2: .*ed25519-public\.pem/);
    const signer = await verify(
      "require-all-nested-only.json",
      "--public-key",
      file("rsa-public.pem"),
      "--require-all",
      "--allow-nested-only",
    );
    assert.strictEqual(signer.status, 0, signer.stdout);
    assert.match(signer.stdout, /✓ 1 nested signature\(s\) are valid!/);
  });

  it("cdx-verify warns about nested signature entries that did not verify", async () => {
    const signed = await signedByRsa("nested-warn.json", "--mode", "signers");
    delete signed.signature;
    signed.components[0].signature.signers.push({
      algorithm: "RS512",
      keyId: "release-approver",
      value: "AAAA",
    });
    writeJson("nested-warn-unsigned.json", signed);
    const resigned = await sign(
      "nested-warn-unsigned.json",
      "nested-warn-signed.json",
      "-k",
      file("rsa-private.pem"),
      "--no-sign-components",
    );
    assert.strictEqual(resigned.status, 0, resigned.stderr);
    const { status, stdout } = await verify(
      "nested-warn-signed.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(status, 0, stdout);
    assert.match(
      stdout,
      /Warning: 1 nested signature entries did not verify with the given key\(s\)/,
    );
    assert.match(
      stdout,
      /components\[0\] 'left-pad' signers\[1\] \(RS512, keyId 'release-approver'\)/,
    );
    const strict = await verify(
      "nested-warn-signed.json",
      "--public-key",
      file("rsa-public.pem"),
      "--require-all",
    );
    assert.strictEqual(strict.status, 1);
  });

  it("cdx-verify refuses BOM bytes that are not UTF-8", async () => {
    const withReplacement = {
      ...bom,
      components: [{ ...bom.components[0], description: "a�b" }],
    };
    writeJson("utf8-source.json", withReplacement);
    const signed = await sign(
      "utf8-source.json",
      "utf8-signed.json",
      "-k",
      file("rsa-private.pem"),
    );
    assert.strictEqual(signed.status, 0, signed.stderr);
    const bytes = readFileSync(file("utf8-signed.json"));
    const marker = Buffer.from("�", "utf8");
    const at = bytes.indexOf(marker);
    assert.ok(at > 0);
    const swapped = Buffer.concat([
      bytes.subarray(0, at),
      Buffer.from([0xff]),
      bytes.subarray(at + marker.length),
    ]);
    writeFileSync(file("utf8-swapped.json"), swapped);
    const intact = await verify(
      "utf8-signed.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(intact.status, 0, intact.stdout);
    const { status, stdout } = await verify(
      "utf8-swapped.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(status, 1);
    assert.match(stdout, /not valid UTF-8/);
  });

  it("cdx-sign signs with an rsa-pss key and says the key was not embedded", async () => {
    let pair;
    try {
      pair = crypto.generateKeyPairSync("rsa-pss", {
        modulusLength: 2048,
        publicKeyEncoding: { type: "spki", format: "pem" },
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
      });
    } catch {
      // Bun cannot create rsa-pss keys.
      return;
    }
    writeFileSync(file("pss-private.pem"), pair.privateKey);
    writeFileSync(file("pss-public.pem"), pair.publicKey);
    const signed = await sign(
      "bom.json",
      "pss.json",
      "-k",
      file("pss-private.pem"),
      "-a",
      "PS384",
    );
    assert.strictEqual(signed.status, 0, signed.stderr);
    assert.match(signed.stderr, /public key was not embedded/);
    const verified = await verify(
      "pss.json",
      "--public-key",
      file("pss-public.pem"),
    );
    assert.strictEqual(verified.status, 0, verified.stdout);
  });
});

describe("JSS (ITU-T X.590) signing and verification commands at 2.0", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-jss-cli-"));
  process.on("exit", () => rmSync(dir, { recursive: true, force: true }));
  const file = (name) => join(dir, name);
  const readJson = (name) => JSON.parse(readFileSync(file(name), "utf-8"));
  const keyPair = (name, type, options = {}) => {
    const pair = crypto.generateKeyPairSync(type, {
      ...options,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    writeFileSync(file(`${name}-public.pem`), pair.publicKey);
    writeFileSync(file(`${name}-private.pem`), pair.privateKey);
    return pair;
  };
  keyPair("alice", "ed25519");
  keyPair("bob", "ed25519");
  keyPair("mallory", "ed25519");
  keyPair("p384", "ec", { namedCurve: "secp384r1" });
  keyPair("rsa", "rsa", { modulusLength: 2048 });
  keyPair("x25519", "x25519");
  writeFileSync(file("hmac.secret"), crypto.randomBytes(48));
  const bom20 = {
    specFormat: "CycloneDX",
    specVersion: "2.0",
    serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    inventories: [
      {
        components: [
          { type: "library", name: "left-pad", version: "1.3.0" },
          { type: "library", name: "right-pad", version: "1.0.0" },
        ],
      },
    ],
  };
  writeFileSync(file("bom20.json"), JSON.stringify(bom20));
  const sign = (input, output, ...args) =>
    run([binFor("sign"), "-i", file(input), "-o", file(output), ...args]);
  const verify = (input, ...args) =>
    run([binFor("verify"), "-i", file(input), ...args]);
  const signWith = (input, output, key, ...args) =>
    sign(input, output, "-k", file(`${key}-private.pem`), ...args);

  it("signs with cdx-sign and verifies with the signer's --public-key", async () => {
    const signed = await signWith("bom20.json", "alice.json", "alice");
    assert.strictEqual(signed.status, 0, signed.stderr);
    assert.match(signed.stderr, /: JSS Ed25519, mode /);
    const document = readJson("alice.json");
    assert.strictEqual(document.signatures.length, 1);
    assert.ok(document.inventories[0].components[0].signatures.length);
    const verified = await verify(
      "alice.json",
      "--public-key",
      file("alice-public.pem"),
    );
    assert.strictEqual(verified.status, 0, verified.stdout);
    assert.match(verified.stdout, /JSS signature\(s\) verified successfully/);
  });

  it("refuses --secret-key for a 2.0 document", async () => {
    await signWith("bom20.json", "mallory-secret.json", "mallory");
    const result = await verify(
      "mallory-secret.json",
      "--secret-key",
      file("hmac.secret"),
    );
    assert.strictEqual(result.status, 1, result.stdout);
    assert.match(
      result.stdout,
      /--secret-key is not supported for CycloneDX 2\.0/,
    );
  });

  it("does not trust the key embedded by an attacker", async () => {
    await signWith("bom20.json", "mallory-embedded.json", "mallory");
    const result = await verify(
      "mallory-embedded.json",
      "--public-key",
      file("alice-public.pem"),
    );
    assert.strictEqual(result.status, 1, result.stdout);
    assert.match(result.stdout, /BOM signature is invalid!/);
    const noKey = await verify("mallory-embedded.json");
    assert.strictEqual(noKey.status, 1);
    assert.match(noKey.stdout, /Name the trusted key/);
  });

  it("uses every --public-key, not only the first", async () => {
    await signWith("bom20.json", "bob.json", "bob");
    const result = await verify(
      "bob.json",
      "--public-key",
      file("alice-public.pem"),
      "--public-key",
      file("bob-public.pem"),
    );
    assert.strictEqual(result.status, 0, result.stdout);
    assert.match(result.stdout, /verified with key #2/);
  });

  it("--require-all keeps requiring every signer when the root signatures were removed", async () => {
    await signWith("bom20.json", "alice-nested.json", "alice");
    const { signatures: _removed, ...stripped } = readJson("alice-nested.json");
    writeFileSync(file("alice-nested-only.json"), JSON.stringify(stripped));
    const strict = await verify(
      "alice-nested-only.json",
      "--public-key",
      file("alice-public.pem"),
      "--public-key",
      file("bob-public.pem"),
      "--require-all",
      "--allow-nested-only",
    );
    assert.strictEqual(strict.status, 1, strict.stdout);
    assert.match(
      strict.stdout,
      /3 of 3 signed nested members are missing a key, starting with inventories\[0\], where no signature verifies with key #2/,
    );
    assert.match(strict.stdout, /key #2: .*bob-public\.pem/);
    const signer = await verify(
      "alice-nested-only.json",
      "--public-key",
      file("alice-public.pem"),
      "--require-all",
      "--allow-nested-only",
    );
    assert.strictEqual(signer.status, 0, signer.stdout);
    assert.match(signer.stdout, /✓ 3 nested signature\(s\) are valid!/);
  });

  it("appends a signers entry that keeps the earlier signatures valid", async () => {
    await signWith("bom20.json", "alice-signers.json", "alice");
    const refused = await signWith(
      "alice-signers.json",
      "signers.json",
      "bob",
      "--mode",
      "signers",
    );
    assert.notStrictEqual(refused.status, 0);
    assert.match(refused.stderr, /none of the 1 existing JSS signature/);
    const deep = await signWith(
      "alice-signers.json",
      "signers.json",
      "bob",
      "--mode",
      "signers",
      "--verify-existing-with",
      file("alice-public.pem"),
      "--sign-components",
    );
    assert.notStrictEqual(deep.status, 0);
    assert.match(deep.stderr, /Cannot sign components while appending/);
    const appended = await signWith(
      "alice-signers.json",
      "signers.json",
      "bob",
      "--mode",
      "signers",
      "--verify-existing-with",
      file("alice-public.pem"),
    );
    assert.strictEqual(appended.status, 0, appended.stderr);
    const document = readJson("signers.json");
    assert.strictEqual(document.signatures.length, 2);
    assert.deepStrictEqual(
      document.signatures[0],
      readJson("alice-signers.json").signatures[0],
    );
    assert.deepStrictEqual(
      document.inventories,
      readJson("alice-signers.json").inventories,
      "nested members are not re-signed",
    );
    const byAlice = await verify(
      "signers.json",
      "--public-key",
      file("alice-public.pem"),
    );
    assert.strictEqual(byAlice.status, 0, byAlice.stdout);
    const byBob = await verify(
      "signers.json",
      "--public-key",
      file("bob-public.pem"),
      "--no-deep",
    );
    assert.strictEqual(byBob.status, 0, byBob.stdout);
    const both = await verify(
      "signers.json",
      "--public-key",
      file("alice-public.pem"),
      "--public-key",
      file("bob-public.pem"),
      "--require-all",
    );
    assert.strictEqual(both.status, 0, both.stdout);
  });

  it("refuses history that could not be checked", async () => {
    await signWith(
      "bom20.json",
      "alice-unchecked.json",
      "alice",
      "--no-sign-components",
    );
    const signed = readFileSync(file("alice-unchecked.json"), "utf-8");
    // verifyJss() reports no result for an object it cannot canonicalize
    // (here a member nested deeper than the canonicalizer recurses) or for
    // one with more signature entries than it checks.
    const depth = 100000;
    writeFileSync(
      file("unchecked-deep.json"),
      `${signed.slice(0, signed.lastIndexOf("}"))},"properties":${'{"a":'.repeat(depth)}1${"}".repeat(depth)}}`,
    );
    const many = JSON.parse(signed);
    many.signatures = Array(33).fill(many.signatures[0]);
    writeFileSync(file("unchecked-many.json"), JSON.stringify(many));
    const append = (input, mode) =>
      signWith(
        input,
        "unchecked-out.json",
        "bob",
        "--mode",
        mode,
        "--verify-existing-with",
        file("alice-public.pem"),
      );
    for (const mode of ["chain", "signers"]) {
      const refused = await append("unchecked-deep.json", mode);
      assert.notStrictEqual(refused.status, 0, mode);
      assert.match(
        refused.stderr,
        /signatures\[0\] \(Ed25519\): Maximum call stack size exceeded/,
        mode,
      );
    }
    const refused = await append("unchecked-many.json", "signers");
    assert.notStrictEqual(refused.status, 0);
    assert.match(
      refused.stderr,
      /signatures\[32\] \(Ed25519\): The signatures list has 33 entries/,
    );
  });

  it("does not co-sign a BOM whose root signatures were removed", async () => {
    await signWith("bom20.json", "alice-rootless.json", "alice");
    const document = readJson("alice-rootless.json");
    assert.ok(document.inventories[0].components[0].signatures.length);
    document.inventories[0].components[0].version = "6.6.6";
    const inputs = {
      "rootless.json": { ...document, signatures: undefined },
      "rootless-empty.json": { ...document, signatures: [] },
      // An attacker who removes the root signatures can remove the others too.
      "rootless-unsigned.json": { ...bom20 },
    };
    for (const [name, value] of Object.entries(inputs)) {
      writeFileSync(file(name), JSON.stringify(value));
    }
    const checked = ["--verify-existing-with", file("alice-public.pem")];

    for (const mode of ["signers", "chain"]) {
      for (const [input, extra, reason] of [
        ["rootless.json", [], /the BOM has no root signature/],
        [
          "rootless.json",
          ["--no-sign-components"],
          /the BOM has no root signature/,
        ],
        ["rootless-empty.json", [], /the BOM has no root signature/],
        [
          "rootless-unsigned.json",
          [],
          /the BOM has no signature to check with --verify-existing-with/,
        ],
      ]) {
        const refused = await signWith(
          input,
          "rootless-out.json",
          "bob",
          "--mode",
          mode,
          ...checked,
          ...extra,
        );
        assert.notStrictEqual(refused.status, 0, `${mode} ${input} ${extra}`);
        assert.match(refused.stderr, reason);
        assert.throws(() => readFileSync(file("rootless-out.json")));
      }
    }

    const noKey = await signWith(
      "rootless.json",
      "rootless-out.json",
      "bob",
      "--mode",
      "signers",
    );
    assert.notStrictEqual(noKey.status, 0);
    assert.match(noKey.stderr, /the BOM has no root signature/);

    const first = await signWith(
      "rootless-unsigned.json",
      "rootless-first.json",
      "bob",
      "--mode",
      "chain",
    );
    assert.strictEqual(first.status, 0, first.stderr);
    assert.match(first.stderr, /chain \(first signature\)/);

    const allowed = await signWith(
      "rootless.json",
      "rootless-out.json",
      "bob",
      "--mode",
      "signers",
      "--allow-unverified-history",
    );
    assert.strictEqual(allowed.status, 0, allowed.stderr);
    assert.match(
      allowed.stderr,
      /Warning: adding a signers signature although the BOM has no root signature/,
    );
  });

  it("countersigns the only root signature in chain mode (clause 7.2)", async () => {
    await signWith("bom20.json", "alice-chain.json", "alice");
    const chained = await signWith(
      "alice-chain.json",
      "chain.json",
      "bob",
      "--mode",
      "chain",
      "--verify-existing-with",
      file("alice-public.pem"),
    );
    assert.strictEqual(chained.status, 0, chained.stderr);
    const document = readJson("chain.json");
    assert.strictEqual(document.signatures.length, 1);
    assert.ok(document.signatures[0].signature.value);
    const result = await verify(
      "chain.json",
      "--public-key",
      file("alice-public.pem"),
      "--public-key",
      file("bob-public.pem"),
      "--require-all",
    );
    assert.strictEqual(result.status, 0, result.stdout);
    assert.match(result.stdout, /signatures\[0\]\.signature countersignature/);
    // A countersignature that names a trusted key and fails is reported.
    const tampered = structuredClone(document);
    tampered.signatures[0].signee = "someone else";
    writeFileSync(file("chain-tampered.json"), JSON.stringify(tampered));
    const bad = await verify(
      "chain-tampered.json",
      "--public-key",
      file("bob-public.pem"),
      "--no-deep",
    );
    assert.strictEqual(bad.status, 1, bad.stdout);
    assert.match(bad.stdout, /countersignature \(Ed25519\) failed/);
  });

  it("refuses chain mode when the root has several signatures", async () => {
    await signWith("bom20.json", "alice-chain2.json", "alice");
    await signWith(
      "alice-chain2.json",
      "signers-chain2.json",
      "bob",
      "--mode",
      "signers",
      "--verify-existing-with",
      file("alice-public.pem"),
    );
    const result = await signWith(
      "signers-chain2.json",
      "chain2.json",
      "alice",
      "--mode",
      "chain",
      "--verify-existing-with",
      file("alice-public.pem"),
    );
    assert.notStrictEqual(result.status, 0);
    assert.match(result.stderr, /--mode chain is not supported for JSS/);
  });

  it("warns when --mode replace drops existing signatures", async () => {
    await signWith("bom20.json", "alice-replace.json", "alice");
    const result = await signWith("alice-replace.json", "replaced.json", "bob");
    assert.strictEqual(result.status, 0, result.stderr);
    assert.match(result.stderr, /Replacing \d+ existing JSS signature/);
    assert.strictEqual(readJson("replaced.json").signatures.length, 1);
  });

  it("cdx-sign refuses a nested member shaped like a BOM", async () => {
    // Signed on its own, such a member would carry a signature that
    // cdx-verify accepts as a root signature once the member is cut out.
    const { serialNumber, ...bomShaped } = bom20;
    writeFileSync(
      file("bom-shaped-annotation.json"),
      JSON.stringify({ ...bom20, annotations: [bomShaped] }),
    );
    const refused = await signWith(
      "bom-shaped-annotation.json",
      "bom-shaped-annotation.json",
      "alice",
    );
    assert.notStrictEqual(refused.status, 0);
    assert.match(
      refused.stderr,
      /Cannot sign annotations\[0\]: it carries specFormat, specVersion, which only the root of a BOM may hold/,
    );
    assert.strictEqual(
      readJson("bom-shaped-annotation.json").signatures,
      undefined,
    );
    const rootOnly = await signWith(
      "bom-shaped-annotation.json",
      "bom-shaped-root-only.json",
      "alice",
      "--no-sign-annotations",
    );
    assert.strictEqual(rootOnly.status, 0, rootOnly.stderr);
    const document = readJson("bom-shaped-root-only.json");
    assert.strictEqual(document.signatures.length, 1);
    assert.strictEqual(document.annotations[0].signatures, undefined);
  });

  it("derives the algorithm from the key and refuses mismatches", async () => {
    const p384 = await signWith("bom20.json", "p384.json", "p384");
    assert.strictEqual(p384.status, 0, p384.stderr);
    assert.strictEqual(readJson("p384.json").signatures[0].algorithm, "ES384");
    const rsa = await signWith("bom20.json", "rsa.json", "rsa");
    assert.strictEqual(rsa.status, 0, rsa.stderr);
    assert.strictEqual(readJson("rsa.json").signatures[0].algorithm, "RS256");
    const rsaVerified = await verify(
      "rsa.json",
      "--public-key",
      file("rsa-public.pem"),
    );
    assert.strictEqual(rsaVerified.status, 0, rsaVerified.stdout);
    const ps = await signWith("bom20.json", "ps.json", "rsa", "-a", "PS512");
    assert.strictEqual(ps.status, 0, ps.stderr);
    assert.strictEqual(readJson("ps.json").signatures[0].algorithm, "PS512");
    const mismatch = await signWith(
      "bom20.json",
      "mismatch.json",
      "p384",
      "-a",
      "ES256",
    );
    assert.notStrictEqual(mismatch.status, 0);
    assert.match(mismatch.stderr, /requires an ec \(prime256v1\) key/);
    const unsupported = await signWith("bom20.json", "x.json", "x25519");
    assert.notStrictEqual(unsupported.status, 0);
    assert.match(unsupported.stderr, /No JSS algorithm supports this key/);
  });

  it("attaches the signed 2.0 BOM with --attach", async () => {
    const blobs = [];
    const manifestDigest = `sha256:${"a".repeat(64)}`;
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => {
        const url = new URL(req.url, "http://localhost");
        if (req.method === "GET" && url.pathname === "/v2/") {
          res.writeHead(200);
          return res.end();
        }
        if (req.method === "GET" && url.pathname.includes("/manifests/")) {
          res.writeHead(200, {
            "content-type": "application/vnd.oci.image.manifest.v1+json",
            "docker-content-digest": manifestDigest,
          });
          return res.end(JSON.stringify({ schemaVersion: 2 }));
        }
        if (req.method === "POST" && url.pathname.endsWith("/blobs/uploads/")) {
          res.writeHead(202, { location: "/v2/demo/blobs/uploads/1" });
          return res.end();
        }
        if (req.method === "PUT" && url.pathname.includes("/blobs/uploads/")) {
          blobs.push(Buffer.concat(chunks).toString("utf-8"));
          res.writeHead(201);
          return res.end();
        }
        if (req.method === "PUT" && url.pathname.includes("/manifests/")) {
          res.writeHead(201);
          return res.end();
        }
        if (req.method === "GET" && url.pathname.includes("/referrers/")) {
          res.writeHead(200, { "content-type": "application/json" });
          return res.end(JSON.stringify({ manifests: [] }));
        }
        res.writeHead(404);
        res.end();
      });
    });
    await new Promise((resolve) => server.listen(0, resolve));
    try {
      const result = await signWith(
        "bom20.json",
        "attached.json",
        "alice",
        "--attach",
        `localhost:${server.address().port}/demo:latest`,
      );
      assert.strictEqual(result.status, 0, result.stderr);
    } finally {
      server.close();
    }
    const attached = blobs
      .filter((blob) => blob.startsWith("{") && blob.length > 2)
      .map((blob) => JSON.parse(blob));
    assert.strictEqual(attached.length, 1, "the BOM blob was pushed");
    assert.deepStrictEqual(attached[0], readJson("attached.json"));
    assert.strictEqual(attached[0].signatures[0].algorithm, "Ed25519");
  });
});
