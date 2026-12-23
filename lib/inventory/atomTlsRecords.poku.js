import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import {
  collectAtomTlsCrypto,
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
        use: "client",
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
        record("PYTHONSRC", 2, "options", ["ssl.OP_NO_TICKET"]),
        record("PYTHONSRC", 3, "context", []),
      ),
      [],
    );
    assert.deepStrictEqual(tlsSettingsFromRecords({ version: 2 }), []);
    assert.deepStrictEqual(tlsSettingsFromRecords(undefined), []);
  });

  await it("states the maximum of a Java context only for clients", () => {
    const context = (use, extra) =>
      one("JAVASRC", "protocol", "TLSv1.2", {
        call: "javax.net.ssl.SSLContext.getInstance",
        ...(use ? { use } : {}),
        ...extra,
      });
    assert.strictEqual(context("client").maxVersion, "1.2");
    assert.strictEqual(context("server"), undefined);
    assert.deepStrictEqual(context().versions, ["1.2"]);
    assert.strictEqual(context().maxVersion, undefined);
    assert.strictEqual(
      context("client", { conditional: true }).maxVersion,
      undefined,
    );
  });

  await it("takes the newest version from a complete list only", () => {
    const list = (values, extra) =>
      one("JAVASRC", "protocols", values, extra).maxVersion;
    assert.strictEqual(list("TLSv1,TLSv1.2"), "1.2");
    assert.strictEqual(list("SSLv2Hello,TLSv1.2"), "1.2");
    assert.strictEqual(list("TLSv1.2,TLSv9"), undefined);
    assert.strictEqual(list("TLSv1.2", { conditional: true }), undefined);
    assert.strictEqual(
      settingsOf(
        record("JAVASRC", 2, "protocols", [
          "TLSv1.2",
          { value: "other", kind: "unknown" },
        ]),
      )[0].maxVersion,
      undefined,
    );
    assert.strictEqual(
      one("PYTHONSRC", "protocol", "ssl.PROTOCOL_TLSv1").maxVersion,
      "1.0",
    );
    assert.strictEqual(
      one("PHP", "protocol", "STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT").maxVersion,
      "1.2",
    );
  });

  await it("switches versions off and back on with options", () => {
    const options = (...records) => settingsOf(...records)[0];
    const off = (line, ...names) => record("PYTHONSRC", line, "options", names);
    const old = off(2, "ssl.OP_NO_TLSv1", "ssl.OP_NO_TLSv1_1");
    const floor = options(old);
    assert.strictEqual(floor.minVersion, "1.2");
    assert.strictEqual(floor.maxVersion, undefined);
    assert.deepStrictEqual(floor.disabledVersions, ["1.0", "1.1"]);

    const back = options(
      old,
      record("PYTHONSRC", 3, "options-cleared", ["ssl.OP_NO_TLSv1"]),
    );
    assert.strictEqual(back.minVersion, undefined);
    assert.deepStrictEqual(back.disabledVersions, ["1.1"]);

    const top = options(off(2, "SSL_OP_NO_TLSv1_3"));
    assert.strictEqual(top.maxVersion, "1.2");

    const ranged = options(
      record("PYTHONSRC", 2, "min-version", ["ssl.TLSVersion.TLSv1"]),
      record("PYTHONSRC", 3, "max-version", ["ssl.TLSVersion.TLSv1_3"]),
      off(4, "ssl.OP_NO_TLSv1", "ssl.OP_NO_TLSv1_3"),
    );
    assert.strictEqual(ranged.minVersion, "1.1");
    assert.strictEqual(ranged.maxVersion, "1.2");
    assert.deepStrictEqual(ranged.versions, ["1.1", "1.2"]);

    // a value the source does not fix may clear anything
    assert.strictEqual(
      options(
        old,
        record("PYTHONSRC", 3, "options-cleared", [
          { value: "~mask", kind: "unknown" },
        ]),
      ),
      undefined,
    );
    assert.strictEqual(
      options(
        old,
        record("PYTHONSRC", 3, "options-replaced", ["ssl.OP_NO_COMPRESSION"]),
      ),
      undefined,
    );
    assert.strictEqual(options({ ...old, conditional: true }), undefined);
  });

  await it("states one setting for each value the callers pass", () => {
    const pin = (version, via) =>
      record("JAVASRC", 9, "protocols", [version], { via });
    const settings = settingsOf(
      record("JAVASRC", 8, "groups", ["x25519"]),
      pin("TLSv1", "src/app:20:1"),
      pin("TLSv1.2", "src/app:21:1"),
    );
    assert.deepStrictEqual(
      settings.map((setting) => [setting.variant, setting.versions]),
      [
        ["v1", ["1.0"]],
        ["v2", ["1.2"]],
      ],
    );
    assert.ok(settings.every((setting) => setting.groups.length === 1));
    assert.strictEqual(
      settingsOf(pin("TLSv1", "src/app:20:1"), pin("TLSv1", "src/app:21:1"))
        .length,
      1,
    );
  });

  await it("identifies Java suite names and links their library", () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-atom-tls-"));
    try {
      const slices = join(dir, "java-reachables.slices.json");
      const purl = "pkg:maven/org.example/tls@1.0.0?type=jar";
      writeFileSync(
        cryptoRecordsFile(slices),
        JSON.stringify({
          version: 1,
          records: [
            record(
              "JAVASRC",
              2,
              "cipher-suites",
              ["TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_NO_SUCH_SUITE"],
              { purls: [purl] },
            ),
          ],
        }),
      );
      const { components, providesByPurl } = collectAtomTlsCrypto(slices, dir);
      const protocol = components.find(
        (component) => component.cryptoProperties.assetType === "protocol",
      );
      assert.deepStrictEqual(
        protocol.cryptoProperties.protocolProperties.cipherSuites.map(
          (suite) => [suite.name, suite.identifiers],
        ),
        [["TLS_RSA_WITH_3DES_EDE_CBC_SHA", ["0x00,0x0A"]]],
      );
      assert.deepStrictEqual([...providesByPurl[purl]], [protocol["bom-ref"]]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  await it("builds protocol components from the file beside the slices", () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-atom-tls-"));
    try {
      const slices = join(dir, "c-reachables.slices.json");
      assert.deepStrictEqual(collectAtomTlsCrypto(slices, dir).components, []);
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
      const { components } = collectAtomTlsCrypto(slices, dir);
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
      assert.deepStrictEqual(collectAtomTlsCrypto(slices, dir).components, []);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
