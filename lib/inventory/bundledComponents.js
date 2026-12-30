// The components that installed npm packages carry in compiled programs and
// archives, as the later stages of a scan see them.

/**
 * Property of a component that an npm package ships. Its value is the purl of
 * the npm package, and it is repeated for each package that ships the
 * component.
 */
export const BUNDLED_IN_PROPERTY = "cdx:npm:bundledIn";

/**
 * Property of an npm package that ships programs packed with UPX. Its value
 * lists the files. What they were built from cannot be read, so the BOM does
 * not have it.
 */
export const PACKED_EXECUTABLES_PROPERTY = "cdx:npm:packedExecutables";

/**
 * The purls of the npm packages that ship a component.
 *
 * @param {Object} component Component
 * @returns {string[]} Empty for a component no npm package ships
 */
export function bundledIn(component) {
  return (component?.properties || [])
    .filter((property) => property?.name === BUNDLED_IN_PROPERTY)
    .map((property) => property.value);
}

/**
 * The scope of a component that several packages ship: it is needed when one
 * of them is needed.
 *
 * @param {Object[]} owners Components of the npm packages that ship it
 * @returns {string|undefined} CycloneDX scope
 */
export function scopeOfOwners(owners) {
  const scopes = new Set(owners.map((owner) => owner?.scope || "required"));
  return ["required", "optional", "excluded"].find((scope) =>
    scopes.has(scope),
  );
}

/**
 * Raise the scope of the bundled components whose npm package became required
 * after they were collected. Their own scope never says more than that of the
 * packages that ship them.
 *
 * @param {Object[]} components Components of the BOM, changed in place
 */
export function inheritBundledScopes(components) {
  let byPurl;
  for (const component of components || []) {
    const purls = bundledIn(component);
    if (!purls.length || component.scope !== "optional") {
      continue;
    }
    byPurl ??= new Map(components.map((each) => [each.purl, each]));
    const owners = purls.map((purl) => byPurl.get(purl)).filter(Boolean);
    if (owners.length && scopeOfOwners(owners) === "required") {
      component.scope = "required";
    }
  }
}
