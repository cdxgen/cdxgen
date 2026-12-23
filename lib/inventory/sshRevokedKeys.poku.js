import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { collectRootfsCertificates } from "./rootfsCerts.js";
import {
  configuredRevokedKeyPaths,
  isRevokedKeyFile,
} from "./sshRevokedKeys.js";

const REPO = fileURLToPath(new URL("../../", import.meta.url));
const CERTS = join(REPO, "test", "data", "ssh-certs", "certs");
const read = (name) => readFileSync(join(CERTS, name), "utf-8").trim();

// Throwaway keys and certificates that ssh-keygen wrote for the certificate
// tests, each listed in a different place.
const trustedAndRevoked = read("user-valid.pub");
const onlyRevoked = read("user-expired.pub");
const inNamedFile = read("user-future.pub");
const onlyTrusted = read("user-forever.pub");
const hostRevoked = read("host-forever.pub");
const revokedCertificate = read("user-until-only-cert.pub");

function writeTree(root) {
  const files = {
    "etc/ssh/sshd_config":
      'RevokedKeys "/etc/ssh/banned" # refused keys\nMatch User deploy\n  RevokedKeys none\n',
    "etc/ssh/ssh_config": "Host *\n  RevokedHostKeys ~/.ssh/refused\n",
    "etc/ssh/banned": `# gone\n${inNamedFile}\n${revokedCertificate}\n`,
    "srv/keys/revoked_keys": `${onlyRevoked}\n${trustedAndRevoked}\n`,
    "root/.ssh/refused": `${hostRevoked}\n`,
    "root/.ssh/authorized_keys": `${trustedAndRevoked}\n${onlyTrusted}\n`,
  };
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(join(root, name), text);
  }
}

const values = (component, name) =>
  (component.properties || [])
    .filter((entry) => entry.name === name)
    .map((entry) => entry.value);
const places = (component) =>
  component.evidence.occurrences
    .map((occurrence) => occurrence.location.replace(/^\//, ""))
    .sort();

function assertMarks(components) {
  // Each component as its places and its marker, sorted.
  const listing = (isKind) =>
    components
      .filter(isKind)
      .map(
        (component) =>
          `${places(component).join(" ")} ${values(component, "cdx:crypto:ssh:knownHostsMarker").join()}`,
      )
      .sort();
  assert.deepStrictEqual(
    listing(
      (component) =>
        component.cryptoProperties?.relatedCryptoMaterialProperties?.type ===
        "public-key",
    ),
    [
      // The CA key that signed the revoked certificate is not revoked by it.
      "etc/ssh/banned ",
      "etc/ssh/banned revoked",
      "etc/ssh/banned revoked",
      "root/.ssh/authorized_keys ",
      // One component for the key both files list, with both facts.
      "root/.ssh/authorized_keys srv/keys/revoked_keys revoked",
      "root/.ssh/refused revoked",
      "srv/keys/revoked_keys revoked",
    ],
  );
  assert.deepStrictEqual(
    listing(
      (component) => component.cryptoProperties?.assetType === "certificate",
    ),
    ["etc/ssh/banned revoked"],
  );
}

await describe("revoked SSH key files", async () => {
  it("reads the files sshd_config and ssh_config name", () => {
    assert.deepStrictEqual(
      configuredRevokedKeyPaths(
        [
          "RevokedKeys /etc/ssh/a",
          "revokedkeys=%h/.ssh/b",
          'RevokedHostKeys "~/.ssh/c d" %d/.ssh/e',
          "RevokedKeys none",
          "RevokedKeys /etc/ssh/%u_keys",
          "#RevokedKeys /etc/ssh/commented",
          "AuthorizedKeysFile .ssh/authorized_keys",
        ].join("\n"),
      ),
      ["etc/ssh/a", ".ssh/b", ".ssh/c d", ".ssh/e"],
    );
    const named = ["etc/ssh/a", ".ssh/b"];
    assert.ok(isRevokedKeyFile("/etc/ssh/a", named));
    assert.ok(isRevokedKeyFile("home/u/.ssh/b", named));
    assert.ok(isRevokedKeyFile("x/revoked_keys"));
    for (const other of ["etc/ssh/ab", "etc/ssh/xa", "x/revoked_keys.bak"]) {
      assert.ok(!isRevokedKeyFile(other, named), other);
    }
  });

  await it("marks every key of such a file in a root file system", () => {
    const root = mkdtempSync(join(tmpdir(), "ssh-revoked-"));
    try {
      writeTree(root);
      assertMarks(collectRootfsCertificates(root).components);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  await it("marks them in a directory scan", () => {
    const work = mkdtempSync(join(tmpdir(), "ssh-revoked-cli-"));
    try {
      writeTree(join(work, "src"));
      const output = join(work, "bom.json");
      const run = spawnSync(
        process.execPath,
        [
          join(REPO, "bin", "cdxgen.js"),
          "-t",
          "js",
          "--include-crypto",
          "--no-install-deps",
          "--no-banner",
          "-o",
          output,
          join(work, "src"),
        ],
        { encoding: "utf-8", maxBuffer: 64 * 1024 * 1024 },
      );
      assert.strictEqual(run.status, 0, run.stderr);
      assertMarks(JSON.parse(readFileSync(output, "utf-8")).components);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});
