// A Go checksum: `h1:` and the padded base64 of a 32-byte SHA-256.
const GO_SUM_PATTERN = /^h1:[A-Za-z0-9+/]{43}=$/;

/**
 * Convert a Go checksum (`h1:` followed by the base64 SHA-256) to the
 * integrity string components carry.
 *
 * Anything else after `h1:` is not a checksum and yields no integrity string,
 * so text from the scanned project cannot become an integrity string of
 * arbitrary length.
 *
 * @param {string} [sum] Go checksum
 * @returns {string|undefined} `sha256-…`, or undefined without a checksum
 */
export function goSumIntegrity(sum) {
  return typeof sum === "string" && GO_SUM_PATTERN.test(sum)
    ? `sha256-${sum.slice(3)}`
    : undefined;
}

/**
 * Record on a Go module that its SHA-256 is the `h1:` checksum of go.sum: a
 * hash over the sorted list of the module's files and their hashes, which
 * never matches the SHA-256 of a downloaded module zip.
 *
 * @param {Object} component Component whose hash came from an `h1:` checksum
 * @returns {Object} The same component
 */
export function labelGoModuleHash(component) {
  component.properties = component.properties || [];
  component.properties.push({
    name: "cdx:go:hashSource",
    value: "go-module-h1",
  });
  return component;
}
