// The cbom command is picked from the name the binary is invoked under, and
// a cdxgen installation may expose that name through an alias the operator
// links or renames it to (`cbom-cli`). The gate recognises `cbom` and `cbom`
// followed by `-`, `_` or `.` and a suffix, and nothing that only contains the
// word.

import { assert, describe, it } from "poku";

import {
  applyPostConstructionOverrides,
  isCbomCommandName,
} from "./cliOptions.js";

describe("the cbom command-name gate", () => {
  it("turns the crypto pass on for an alias of the cbom command", async () => {
    const options = {
      projectType: [],
      specVersion: 1.5,
      includeCrypto: false,
      evidence: false,
      deep: false,
    };
    applyPostConstructionOverrides(options, {
      invokedCommandName: "cbom-cli",
      userSetSpecVersion: false,
    });
    assert.equal(options.includeCrypto, true);
    assert.equal(options.evidence, true);
    assert.equal(options.specVersion, 1.7);
    assert.equal(options.deep, true);
  });

  it("keeps working for the exact cbom name", () => {
    const options = { projectType: [], specVersion: 1.5, includeCrypto: false };
    applyPostConstructionOverrides(options, {
      invokedCommandName: "cbom",
      userSetSpecVersion: false,
    });
    assert.equal(options.includeCrypto, true);
    assert.equal(options.specVersion, 1.7);
    assert.equal(options.deep, true);
  });

  it("keeps the saasbom command free of the crypto pass", () => {
    const options = { projectType: [], specVersion: 1.5, includeCrypto: false };
    applyPostConstructionOverrides(options, {
      invokedCommandName: "saasbom-cli",
      userSetSpecVersion: false,
    });
    assert.equal(options.includeCrypto, false);
    assert.equal(options.evidence, true);
    assert.equal(options.deep, true);
  });

  it("honours a spec version the user asked for", () => {
    const options = { projectType: [], specVersion: 1.5, includeCrypto: false };
    applyPostConstructionOverrides(options, {
      invokedCommandName: "cbom-cli",
      userSetSpecVersion: true,
    });
    assert.equal(options.specVersion, 1.5);
  });

  it("leaves a plain cdxgen run alone", () => {
    const options = {
      projectType: [],
      specVersion: 1.5,
      includeCrypto: false,
      evidence: false,
      deep: false,
    };
    applyPostConstructionOverrides(options, {
      invokedCommandName: "cdxgen",
      userSetSpecVersion: false,
    });
    assert.equal(options.includeCrypto, false);
    assert.equal(options.evidence, false);
    assert.equal(options.deep, false);
  });

  it("matches cbom and its suffixed aliases without regard to case", () => {
    for (const name of ["cbom", "CBOM", "cbom-cli", "cbom_cli", "cbom.js"]) {
      assert.equal(isCbomCommandName(name), true, name);
    }
  });

  it("does not match a name that only contains the word", () => {
    for (const name of [
      "cbomb",
      "xcbomx",
      "my-cbom-lint",
      "cbom-",
      "cboms",
      "",
      undefined,
    ]) {
      assert.equal(isCbomCommandName(name), false, String(name));
    }
    const options = { projectType: [], specVersion: 1.5, includeCrypto: false };
    applyPostConstructionOverrides(options, {
      invokedCommandName: "my-cbom-lint",
      userSetSpecVersion: false,
    });
    assert.equal(options.includeCrypto, false);
  });
});
