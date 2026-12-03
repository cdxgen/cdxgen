import {
  gradleInvocationFailureCauseText,
  hasGradleInvocationFailure,
} from "../../ecosystems/gradleutils.js";
import { normalizeCycloneDxSpecVersion } from "../../inventory/bomUtils.js";
import {
  buildDocumentAnnotation,
  warnMissingAnnotator,
} from "./annotationBuilder.js";

/**
 * Record a package-manager invocation whose output the BOM cannot be trusted
 * on, as annotations on the finished document.
 *
 * The case at hand is a gradle build that failed outright: cdxgen still
 * writes the BOM with whatever it collected, which a CI pipeline reads as a
 * complete result. The annotation says otherwise, the same way the opt-in
 * introspection verdict does for the runs that ask for it. A document at a
 * spec version that predates annotations carries a metadata property instead.
 *
 * @param {Object} bomJson The finished CycloneDX BOM
 * @param {Object} options CLI options
 * @returns {Object} The same BOM, annotated when a build failure was recorded
 */
export function applyBuildFailureAnnotation(bomJson, options) {
  if (!bomJson || !hasGradleInvocationFailure()) {
    return bomJson;
  }
  const properties = [
    { name: "cdx:build:tool", value: "gradle" },
    { name: "cdx:build:outcome", value: "invocation-failed" },
    {
      name: "cdx:build:cause",
      value: gradleInvocationFailureCauseText(),
    },
  ];
  const annotationsSupported =
    normalizeCycloneDxSpecVersion(
      options?.specVersion || bomJson?.specVersion,
    ) >= 1.5;
  if (!annotationsSupported) {
    bomJson.metadata = bomJson.metadata || {};
    bomJson.metadata.properties = [
      ...(bomJson.metadata.properties || []),
      ...properties,
    ];
    return bomJson;
  }
  const annotation = buildDocumentAnnotation({
    bomJson,
    message:
      "A Gradle build that cdxgen started failed, so the dependency resolution of the affected Gradle projects may be missing from the components and the dependency graph.",
    properties,
  });
  if (!annotation) {
    warnMissingAnnotator("the gradle build failure");
    return bomJson;
  }
  bomJson.annotations = [...(bomJson.annotations || []), annotation];
  return bomJson;
}
