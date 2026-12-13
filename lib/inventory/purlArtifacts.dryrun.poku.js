/**
 * Dry-run enforcement of the purl artifact resolution. The switch is global
 * to the process, so this file holds nothing else.
 *
 * The real fetchBatch is loaded, and the shared client's dry-run hook refuses
 * the registry request the way a real dry run would.
 */
import esmock from "esmock";
import { assert, it } from "poku";

import {
  DRY_RUN_ERROR_CODE,
  getRecordedActivities,
  resetRecordedActivities,
  setDryRunMode,
} from "../core/activity.js";

it("blocks and records the registry request of a dry run", async () => {
  const mod = await esmock("./purlArtifacts.js", {});
  resetRecordedActivities();
  setDryRunMode(true);
  try {
    await assert.rejects(
      () => mod.resolvePurlArtifact("pkg:npm/test-pkg@1.0.0"),
      (err) => err.code === DRY_RUN_ERROR_CODE,
    );
    const blocked = getRecordedActivities().find(
      (entry) =>
        entry.kind === "network" &&
        entry.status === "blocked" &&
        entry.target?.includes("registry.npmjs.org/test-pkg"),
    );
    assert.ok(blocked, "the blocked registry request is recorded");
  } finally {
    setDryRunMode(false);
    resetRecordedActivities();
  }
});
