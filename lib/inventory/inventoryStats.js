function toProperties(propertiesOrObject) {
  if (Array.isArray(propertiesOrObject)) {
    return propertiesOrObject;
  }
  if (Array.isArray(propertiesOrObject?.properties)) {
    return propertiesOrObject.properties;
  }
  return [];
}

/**
 * Return the value of a named CycloneDX property.
 *
 * @param {Object[]|Object} propertiesOrObject Property array or an object with a `properties` array
 * @param {string} propertyName Property name to look up
 * @returns {string|undefined} First matching property value, or undefined when absent
 */
export function getPropertyValue(propertiesOrObject, propertyName) {
  return toProperties(propertiesOrObject).find(
    (property) => property?.name === propertyName,
  )?.value;
}

function hasPropertyValue(propertiesOrObject, propertyName, valuePredicate) {
  const propertyValue = getPropertyValue(propertiesOrObject, propertyName);
  if (typeof valuePredicate === "function") {
    return valuePredicate(propertyValue);
  }
  return propertyValue === valuePredicate;
}

function isFileComponent(component) {
  return component?.type === "file";
}

function isCryptographicAssetComponent(component) {
  return component?.type === "cryptographic-asset";
}

/**
 * Filter file components down to those with a mark that no OS package
 * provides. A container or rootfs scan marks the executables and libraries of
 * the packages as well, and lists them in the `provides` of their package.
 *
 * @param {Object[]} components CycloneDX components
 * @param {Object[]} dependencies CycloneDX dependencies of the same BOM
 * @param {string} propertyName Property whose value is `true` on a marked file
 * @returns {Object[]} Marked file components without a package
 */
function unpackagedFileComponents(components, dependencies, propertyName) {
  const providedRefs = new Set();
  for (const dependency of dependencies || []) {
    for (const ref of dependency?.provides || []) {
      providedRefs.add(ref);
    }
  }
  return (components || []).filter(
    (component) =>
      isFileComponent(component) &&
      hasPropertyValue(component, propertyName, "true") &&
      !providedRefs.has(component["bom-ref"]),
  );
}

/**
 * Filter components down to unpackaged executable file components.
 *
 * @param {Object[]} [components=[]] CycloneDX components
 * @param {Object[]} [dependencies=[]] CycloneDX dependencies of the same BOM
 * @returns {Object[]} File components flagged `internal:is_executable=true`
 *   that no package provides
 */
export function getUnpackagedExecutableComponents(
  components = [],
  dependencies = [],
) {
  return unpackagedFileComponents(
    components,
    dependencies,
    "internal:is_executable",
  );
}

/**
 * Filter components down to unpackaged shared-library file components.
 *
 * @param {Object[]} [components=[]] CycloneDX components
 * @param {Object[]} [dependencies=[]] CycloneDX dependencies of the same BOM
 * @returns {Object[]} File components flagged `internal:is_shared_library=true`
 *   that no package provides
 */
export function getUnpackagedSharedLibraryComponents(
  components = [],
  dependencies = [],
) {
  return unpackagedFileComponents(
    components,
    dependencies,
    "internal:is_shared_library",
  );
}

/**
 * Filter components down to source-derived (js-ast) cryptographic-asset components.
 *
 * @param {Object[]} [components=[]] CycloneDX components
 * @returns {Object[]} Crypto assets whose `cdx:crypto:sourceType` starts with `js-ast:`, or names the JWK files the scan read (`jwk-file`)
 */
export function getSourceDerivedCryptoComponents(components = []) {
  return (components || []).filter(
    (component) =>
      isCryptographicAssetComponent(component) &&
      hasPropertyValue(
        component,
        "cdx:crypto:sourceType",
        (propertyValue) =>
          // The JWK files the scan read are source-derived too, and their
          // source type names the file kind, not a call (issue 5015).
          propertyValue?.startsWith("js-ast:") || propertyValue === "jwk-file",
      ),
  );
}

/**
 * Compute counts and lists of unpackaged executables and shared libraries.
 *
 * @param {Object[]} [components=[]] CycloneDX components
 * @param {Object[]} [dependencies=[]] CycloneDX dependencies of the same BOM
 * @returns {{unpackagedExecutables: Object[], unpackagedSharedLibraries: Object[], unpackagedExecutableCount: number, unpackagedSharedLibraryCount: number}} Container file inventory stats
 */
export function getContainerFileInventoryStats(
  components = [],
  dependencies = [],
) {
  const unpackagedExecutables = getUnpackagedExecutableComponents(
    components,
    dependencies,
  );
  const unpackagedSharedLibraries = getUnpackagedSharedLibraryComponents(
    components,
    dependencies,
  );
  return {
    unpackagedExecutables,
    unpackagedSharedLibraries,
    unpackagedExecutableCount: unpackagedExecutables.length,
    unpackagedSharedLibraryCount: unpackagedSharedLibraries.length,
  };
}
