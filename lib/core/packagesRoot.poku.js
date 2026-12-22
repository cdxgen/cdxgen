import { assert, describe, it } from "poku";

import {
  caxaExecutable,
  isStandaloneExecutable,
  packagesRoot,
} from "./packagesRoot.js";
import { dirNameStr } from "./paths.js";

describe("packagesRoot", () => {
  it("is the cdxgen root outside an executable", () => {
    assert.strictEqual(isStandaloneExecutable, false);
    assert.strictEqual(packagesRoot, dirNameStr);
    assert.strictEqual(caxaExecutable, undefined);
  });
});
