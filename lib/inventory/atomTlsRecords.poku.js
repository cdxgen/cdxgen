import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import {
  collectAtomTlsComponents,
  tlsSettingsFromRecords,
} from "./atomTlsRecords.js";
import { cryptoRecordsFile, removeReachablesChunkFiles } from "./atomUtils.js";

const record = (language, line, setting, values, extra = {}) => ({
  type: "tls-setting",
  language,
  file: "src/app",
  line,
  column: 3,
  call: `call${line}`,
  setting,
  values: values.map((value) =>
    typeof value === "string" ? { value, kind: "constant" } : value,
  ),
  objectId: "src/app:1:1",
  parentMethod: "legacy",
  purls: [],
  ...extra,
});

const settingsOf = (...records) =>
  tlsSettingsFromRecords({ version: 1, records });

const one = (language, setting, value, extra) =>
  settingsOf(record(language, 2, setting, [value], extra))[0];

await describe("TLS settings from atom's crypto records", async () => {
  await it("joins the settings of one object and keeps others apart", () => {
    const settings = settingsOf(
      record("PYTHONSRC", 2, "min-version", ["ssl.TLSVersion.TLSv1"]),
      record("PYTHONSRC", 3, "max-version", ["ssl.TLSVersion.TLSv1_2"]),
      record("PYTHONSRC", 4, "cipher-suites", ["DES-CBC3-SHA:!aNULL"]),
      record("PYTHONSRC", 5, "groups", ["prime256v1:X25519"]),
      record("PYTHONSRC", 6, "min-version", ["ssl.TLSVersion.TLSv1_3"], {
        objectId: "src/app:6:1",
      }),
    );
    assert.strictEqual(settings.length, 2);
    assert.deepStrictEqual(settings[0].versions, ["1.0", "1.1", "1.2"]);
    assert.deepStrictEqual(settings[0].ciphers, ["DES-CBC3-SHA"]);
    assert.deepStrictEqual(settings[0].groups, ["secp256r1", "x25519"]);
    assert.deepStrictEqual(
      settings[0].occurrences.map((entry) => entry.line),
      [2, 3, 4, 5],
    );
    assert.deepStrictEqual(settings[1].versions, ["1.3"]);
  });

  await it("reads the version vocabulary of each language", () => {
    const python = (value) => one("PYTHONSRC", "protocol", value)?.versions;
    assert.deepStrictEqual(python("ssl.PROTOCOL_TLSv1"), ["1.0"]);
    assert.deepStrictEqual(python("ssl.PROTOCOL_TLSv1_1"), ["1.1"]);
    for (const open of ["PROTOCOL_TLS", "PROTOCOL_TLS_CLIENT"]) {
      assert.strictEqual(python(`ssl.${open}`), undefined, open);
    }
    const context = (value) =>
      one("JAVASRC", "protocol", value, {
        call: "javax.net.ssl.SSLContext.getInstance",
      });
    assert.strictEqual(context("TLSv1").maxVersion, "1.0");
    assert.strictEqual(context("TLSv1.3").maxVersion, "1.3");
    assert.strictEqual(context("TLS"), undefined);
    assert.strictEqual(context("SSL"), undefined);
    assert.deepStrictEqual(
      one("JAVASRC", "protocols", "TlsVersion.TLS_1_0").versions,
      ["1.0"],
    );
    assert.deepStrictEqual(
      one("JAVASRC", "protocols", "TLSv1,TLSv1.2").versions,
      ["1.0", "1.2"],
    );
    assert.strictEqual(
      one("NEWC", "min-version", "TLS1_1_VERSION").minVersion,
      "1.1",
    );
    assert.strictEqual(one("NEWC", "min-version", "0x0301").minVersion, "1.0");
    assert.strictEqual(one("NEWC", "min-version", "0"), undefined);
    assert.strictEqual(
      one("NEWC", "protocol", "CURL_SSLVERSION_TLSv1").minVersion,
      "1.0",
    );
    assert.strictEqual(
      one("PHP", "protocol", "CURL_SSLVERSION_MAX_TLSv1_2").maxVersion,
      "1.2",
    );
    assert.deepStrictEqual(
      one("PHP", "protocol", "STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT").versions,
      ["1.0"],
    );
    assert.strictEqual(
      one("RUBYSRC", "min-version", "OpenSSL::SSL::TLS1_VERSION").minVersion,
      "1.0",
    );
    assert.strictEqual(
      one("RUBYSRC", "max-version", ":TLS1_2").maxVersion,
      "1.2",
    );
  });

  await it("states nothing the source does not fix", () => {
    for (const kind of ["parameter", "unknown"]) {
      assert.deepStrictEqual(
        settingsOf(
          record("PYTHONSRC", 2, "min-version", [{ value: "TLSv1", kind }]),
        ),
        [],
      );
    }
    assert.deepStrictEqual(
      settingsOf(
        record("PYTHONSRC", 2, "options", ["ssl.OP_NO_TLSv1"]),
        record("PYTHONSRC", 3, "context", []),
      ),
      [],
    );
    assert.deepStrictEqual(tlsSettingsFromRecords({ version: 2 }), []);
    assert.deepStrictEqual(tlsSettingsFromRecords(undefined), []);
  });

  await it("builds protocol components from the file beside the slices", () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-atom-tls-"));
    try {
      const slices = join(dir, "c-reachables.slices.json");
      assert.deepStrictEqual(collectAtomTlsComponents(slices, dir), []);
      writeFileSync(
        cryptoRecordsFile(slices),
        JSON.stringify({
          version: 1,
          records: [
            record("NEWC", 2, "min-version", ["TLS1_VERSION"]),
            record("NEWC", 3, "groups", ["X25519MLKEM768:X25519"]),
          ],
        }),
      );
      const components = collectAtomTlsComponents(slices, dir);
      const protocol = components.find(
        (component) => component.cryptoProperties.assetType === "protocol",
      );
      assert.strictEqual(
        protocol["bom-ref"],
        "crypto/protocol/tls-config/c:src%2Fapp:2:3",
      );
      assert.strictEqual(
        protocol.cryptoProperties.protocolProperties.version,
        "1.0",
      );
      const property = (name) =>
        protocol.properties.find((entry) => entry.name === name)?.value;
      assert.strictEqual(property("cdx:crypto:tls:configSource"), "atom");
      assert.strictEqual(
        property("cdx:crypto:tls:configuredGroups"),
        "X25519MLKEM768,x25519",
      );
      const x25519 = components.find(
        (component) => component.name.toLowerCase() === "x25519",
      );
      assert.strictEqual(x25519.evidence.occurrences[0].line, 3);
      assert.ok(
        components.some(
          (component) => component.name.toLowerCase() === "x25519",
        ),
      );
      removeReachablesChunkFiles(slices);
      assert.deepStrictEqual(collectAtomTlsComponents(slices, dir), []);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
