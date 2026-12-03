import { assert, it } from "poku";

import {
  recordGradleInvocationFailure,
  resetGradleFailureCauses,
} from "../../ecosystems/gradleutils.js";
import { applyBuildFailureAnnotation } from "./buildFailure.js";

// The failure state is process-wide module state, so the tests hold
// sequential top-level its and reset it at the start of each.

const bomWithTool = () => ({
  bomFormat: "CycloneDX",
  specVersion: 1.6,
  serialNumber: "urn:uuid:12345678-1234-1234-1234-123456789abc",
  metadata: {
    timestamp: "2026-01-01T00:00:00Z",
    tools: {
      components: [{ type: "application", name: "cdxgen", version: "test" }],
    },
  },
  components: [],
});

await it("records a failed gradle build as a document annotation", () => {
  resetGradleFailureCauses();
  recordGradleInvocationFailure(
    { status: 1, stderr: "Cannot find a Java installation" },
    { command: "gradle dependencies" },
  );
  const bomJson = bomWithTool();
  const result = applyBuildFailureAnnotation(bomJson, { specVersion: 1.6 });
  assert.equal(result.annotations?.length, 1);
  assert.ok(
    result.annotations[0].text.includes(
      "The Gradle build that cdxgen started failed",
    ),
    result.annotations[0].text,
  );
  assert.ok(
    result.annotations[0].text.includes("cdx:build:outcome"),
    "the structured facts travel in the annotation text",
  );
  // The annotation subject is the document itself.
  assert.deepEqual(result.annotations[0].subjects, [bomJson.serialNumber]);
});

await it("writes a metadata property below the annotation-supported versions", () => {
  resetGradleFailureCauses();
  recordGradleInvocationFailure(
    { status: 1, stderr: "JAVA_HOME is set to an invalid directory" },
    { command: "gradle dependencies" },
  );
  const bomJson = { ...bomWithTool(), specVersion: 1.4 };
  const result = applyBuildFailureAnnotation(bomJson, { specVersion: 1.4 });
  assert.equal(result.annotations, undefined);
  const properties = result.metadata.properties || [];
  assert.ok(
    properties.some(
      (p) => p.name === "cdx:build:outcome" && p.value === "invocation-failed",
    ),
  );
  assert.ok(
    properties.some((p) => p.name === "cdx:build:cause"),
    properties.map((p) => p.name).join(", "),
  );
});

await it("leaves a clean BOM alone", () => {
  resetGradleFailureCauses();
  const bomJson = bomWithTool();
  const result = applyBuildFailureAnnotation(bomJson, { specVersion: 1.6 });
  assert.equal(result.annotations, undefined);
  assert.equal(result.metadata.properties, undefined);
});
