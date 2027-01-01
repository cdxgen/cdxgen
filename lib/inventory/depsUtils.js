import { DEBUG_MODE } from "../core/activity.js";
import { createExternalReferenceAdder } from "../core/integrity.js";
import { DEFAULT_CDX_SPEC_VERSION } from "./bomUtils.js";
import { rewriteRefs } from "./cryptoMerge.js";
import { isUnregisteredSourceAlgorithm } from "./unregisteredAlgorithms.js";

/**
 * Merges two CycloneDX dependency arrays into a single deduplicated list.
 * For each unique ref, the dependsOn and provides sets from both arrays are
 * combined. Self-referential entries pointing to the parent component are
 * removed from all dependsOn and provides lists.
 *
 * @param {Object[]} dependencies First array of dependency objects
 * @param {Object[]} newDependencies Second array of dependency objects to merge
 * @param {Object} parentComponent Parent component whose bom-ref is used to filter self-references
 * @returns {Object[]} Merged and deduplicated array of dependency objects
 */
export function mergeDependencies(
  dependencies,
  newDependencies,
  parentComponent = {},
) {
  if (!parentComponent && DEBUG_MODE) {
    console.log(
      "Unable to determine parent component. Dependencies will be flattened.",
    );
  }
  let providesFound = false;
  // Refs come from scanned files, so the tables have no prototype: a ref
  // such as "constructor" or "__proto__" is an ordinary key. Key order is the
  // same as for a plain object.
  const deps_map = Object.create(null);
  const provides_map = Object.create(null);
  const parentRef = parentComponent?.["bom-ref"]
    ? parentComponent["bom-ref"]
    : undefined;
  const combinedDeps = dependencies.concat(newDependencies || []);
  for (const adep of combinedDeps) {
    if (!deps_map[adep.ref]) {
      deps_map[adep.ref] = new Set();
    }
    if (!provides_map[adep.ref]) {
      provides_map[adep.ref] = new Set();
    }
    if (adep["dependsOn"]) {
      for (const eachDepends of adep["dependsOn"]) {
        if (!eachDepends) {
          continue;
        }
        if (parentRef) {
          if (eachDepends.toLowerCase() !== parentRef.toLowerCase()) {
            deps_map[adep.ref].add(eachDepends);
          }
        } else {
          deps_map[adep.ref].add(eachDepends);
        }
      }
    }
    if (adep["provides"]) {
      providesFound = true;
      for (const eachProvides of adep["provides"]) {
        // Add the entry unless it is the parent itself:
        // when there is no parentRef every entry is kept (!parentRef is true),
        // when parentRef exists only entries that differ from it are kept.
        if (
          !parentRef ||
          eachProvides?.toLowerCase() !== parentRef?.toLowerCase()
        ) {
          provides_map[adep.ref].add(eachProvides);
        }
      }
    }
  }
  const retlist = [];
  for (const akey of Object.keys(deps_map)) {
    if (providesFound) {
      retlist.push({
        ref: akey,
        dependsOn: Array.from(deps_map[akey]).sort(),
        provides: Array.from(provides_map[akey]).sort(),
      });
    } else {
      retlist.push({
        ref: akey,
        dependsOn: Array.from(deps_map[akey]).sort(),
      });
    }
  }
  return retlist;
}

const NPM_NON_RUNTIME_SCOPE_PROPERTIES = new Set([
  "cdx:npm:package:development",
  "cdx:npm:package:optional",
  "cdx:npm:package:peer",
  "cdx:npm:package:type-only",
]);

function hasNonRuntimeNpmScope(component) {
  return (component?.properties || []).some(
    (property) =>
      NPM_NON_RUNTIME_SCOPE_PROPERTIES.has(property.name) &&
      property.value === "true",
  );
}

function normalizeBomRef(ref) {
  const refString = String(ref || "");
  try {
    return decodeURIComponent(refString).toLowerCase();
  } catch {
    return refString.toLowerCase();
  }
}

function isNpmTypesOnlyComponent(component) {
  if (!component) {
    return false;
  }
  if (component.group === "@types") {
    return true;
  }
  const purlOrRef = component.purl || component["bom-ref"];
  if (typeof purlOrRef !== "string") {
    return false;
  }
  const normalized = normalizeBomRef(purlOrRef);
  return (
    normalized.startsWith("pkg:npm/%40types/") ||
    normalized.startsWith("pkg:npm/@types/")
  );
}

/**
 * Marks npm @types packages as excluded from runtime scope.
 *
 * @param {Object[]} components CycloneDX component objects
 * @returns {Object[]} The same component array with scopes updated in place
 */
export function markNpmTypesPackagesAsExcluded(components = []) {
  if (!components?.length) {
    return components;
  }
  for (const component of components) {
    if (isNpmTypesOnlyComponent(component)) {
      component.scope = "excluded";
    }
  }
  return components;
}

/**
 * Propagates required scope through a dependency graph.
 *
 * If component A has `scope: "required"` and dependency metadata says A depends
 * on B, B is also runtime-relevant. Keep packages optional when lockfile/parser
 * metadata explicitly identifies them as development, optional, or peer-only.
 *
 * @param {Object[]} components CycloneDX component objects
 * @param {Object[]} dependencies CycloneDX dependency entries
 * @returns {Object[]} The same component array with scopes updated in place
 */
export function propagateRequiredScopeFromDependencies(
  components = [],
  dependencies = [],
) {
  if (!components?.length || !dependencies?.length) {
    return components;
  }
  const componentByRef = new Map();
  for (const component of components) {
    for (const ref of [component?.["bom-ref"], component?.purl]) {
      if (ref) {
        componentByRef.set(normalizeBomRef(ref), component);
      }
    }
  }
  if (!componentByRef.size) {
    return components;
  }
  const dependencyMap = new Map();
  for (const dependency of dependencies || []) {
    const ref = normalizeBomRef(dependency?.ref);
    if (!ref) {
      continue;
    }
    const dependsOn = (dependency.dependsOn || [])
      .map((depRef) => normalizeBomRef(depRef))
      .filter(Boolean);
    dependencyMap.set(
      ref,
      Array.from(new Set([...(dependencyMap.get(ref) || []), ...dependsOn])),
    );
  }
  const requiredStack = [];
  const visited = new Set();
  for (const component of components) {
    if (component?.scope === "required") {
      const ref = normalizeBomRef(component["bom-ref"] || component.purl);
      if (ref) {
        requiredStack.push(ref);
      }
    }
  }
  while (requiredStack.length) {
    const requiredRef = requiredStack.pop();
    if (visited.has(requiredRef)) {
      continue;
    }
    visited.add(requiredRef);
    for (const childRef of dependencyMap.get(requiredRef) || []) {
      const childComponent = componentByRef.get(childRef);
      if (!childComponent || hasNonRuntimeNpmScope(childComponent)) {
        continue;
      }
      if (childComponent.scope !== "required") {
        childComponent.scope = "required";
      }
      requiredStack.push(childRef);
    }
  }
  return components;
}

function isTypeOnlyExcludedComponent(component) {
  if (component?.scope !== "excluded") {
    return false;
  }
  return (
    isNpmTypesOnlyComponent(component) ||
    (component.properties || []).some(
      (property) =>
        property.name === "cdx:npm:package:type-only" &&
        property.value === "true",
    )
  );
}

/**
 * Scopes the dependencies of type-only npm packages as optional.
 *
 * A package imported only for its TypeScript types, like an `@types` package,
 * is erased at compile time, and so is what it depends on unless a runtime
 * package depends on it too. A component below a type-only package becomes
 * optional when no dependency path from a root of the graph reaches it without
 * passing through a type-only package. A component that already has a scope,
 * from its manifest or from usage evidence, keeps it.
 *
 * @param {Object[]} components CycloneDX component objects
 * @param {Object[]} dependencies CycloneDX dependency entries
 * @returns {Object[]} The same component array with scopes updated in place
 */
export function markTypeOnlyDependenciesOptional(
  components = [],
  dependencies = [],
) {
  if (!components?.length || !dependencies?.length) {
    return components;
  }
  const componentByRef = new Map();
  const typeOnlyRefs = new Set();
  for (const component of components) {
    for (const ref of [component?.["bom-ref"], component?.purl]) {
      if (!ref) {
        continue;
      }
      const normalizedRef = normalizeBomRef(ref);
      componentByRef.set(normalizedRef, component);
      if (isTypeOnlyExcludedComponent(component)) {
        typeOnlyRefs.add(normalizedRef);
      }
    }
  }
  if (!typeOnlyRefs.size) {
    return components;
  }
  const childrenByRef = new Map();
  const dependentRefs = new Set();
  for (const dependency of dependencies) {
    const ref = normalizeBomRef(dependency?.ref);
    if (!ref) {
      continue;
    }
    if (!childrenByRef.has(ref)) {
      childrenByRef.set(ref, new Set());
    }
    for (const dependsOnRef of dependency.dependsOn || []) {
      const childRef = normalizeBomRef(dependsOnRef);
      if (childRef && childRef !== ref) {
        childrenByRef.get(ref).add(childRef);
        dependentRefs.add(childRef);
      }
    }
  }
  const walk = (startRefs) => {
    const seen = new Set();
    const stack = [...startRefs];
    while (stack.length) {
      const ref = stack.pop();
      if (seen.has(ref)) {
        continue;
      }
      seen.add(ref);
      for (const childRef of childrenByRef.get(ref) || []) {
        if (!typeOnlyRefs.has(childRef)) {
          stack.push(childRef);
        }
      }
    }
    return seen;
  };
  // Every ref nothing depends on is a root, so a partial graph errs towards
  // keeping a component rather than scoping it optional.
  const runtimeRefs = walk(
    [...childrenByRef.keys()].filter(
      (ref) => !dependentRefs.has(ref) && !typeOnlyRefs.has(ref),
    ),
  );
  for (const ref of walk(typeOnlyRefs)) {
    if (typeOnlyRefs.has(ref) || runtimeRefs.has(ref)) {
      continue;
    }
    const component = componentByRef.get(ref);
    if (component && !component.scope) {
      component.scope = "optional";
    }
  }
  return components;
}

function serviceIdentityKey(service) {
  if (service?.["bom-ref"]) {
    return service["bom-ref"].toLowerCase();
  }
  return `${service?.group || ""}:${service?.name || ""}:${service?.version || ""}`.toLowerCase();
}

/**
 * Add services[].data[] entries to an index keyed by flow + classification +
 * name, so that repeated classifications of the same payload do not
 * accumulate duplicates. The first entry for a key is kept.
 *
 * @param {Map<string, Object>} index Index to add to
 * @param {Array} entries Data entries
 * @returns {Map<string, Object>} The index
 */
function addServiceData(index, entries = []) {
  for (const entry of entries) {
    if (!entry?.flow || !entry?.classification) {
      continue;
    }
    const key = `${entry.flow}|${entry.classification}|${entry.name || ""}`;
    if (!index.has(key)) {
      index.set(key, entry);
    }
  }
  return index;
}

function serviceDataIndex(entries) {
  return addServiceData(new Map(), entries);
}

const uniqueListIndexes = new WeakMap();

/**
 * Append an entry to a list unless an entry with the same key is already in
 * it. The keys of each list are kept in an index, so the check costs the same
 * however long the list grows, where scanning the list per append would be
 * quadratic. The list must only be changed by appending: a list whose length
 * differs from the last call, because other code appended to it, is indexed
 * again.
 *
 * @param {Object[]} list List to append to, changed in place
 * @param {(entry: Object) => string} keyOf Key of an entry
 * @param {Object} entry Entry to append
 * @returns {boolean} true when the entry was appended
 */
export function appendUnique(list, keyOf, entry) {
  let index = uniqueListIndexes.get(list);
  if (index?.keyOf !== keyOf || index.length !== list.length) {
    index = { keyOf, keys: new Set(list.map(keyOf)), length: list.length };
    uniqueListIndexes.set(list, index);
  }
  const key = keyOf(entry);
  if (index.keys.has(key)) {
    return false;
  }
  index.keys.add(key);
  index.length = list.push(entry);
  return true;
}

const namedValueKey = (property) =>
  JSON.stringify([property?.name, property?.value]);

/**
 * Append a `{ name, value }` property unless the same name and value pair is
 * already in the list. Empty values are not appended. The check goes through
 * `appendUnique()`, so it does not scan the list on every call.
 *
 * @param {Object[]} properties Property list, changed in place
 * @param {string} name Property name
 * @param {*} value Property value, converted to a string
 * @returns {void}
 */
export function appendUniqueProperty(properties, name, value) {
  if (value === undefined || value === null || value === "") {
    return;
  }
  appendUnique(properties, namedValueKey, { name, value: String(value) });
}

function servicePropertyKey(prop) {
  return JSON.stringify([prop?.name, prop?.value]);
}

function mergeServiceProperties(existingProps = [], newProps = []) {
  const merged = [...existingProps];
  // A Set of the name/value pairs already present keeps the merge linear in
  // the property count, which a scanned image or project controls.
  const seen = new Set(merged.map(servicePropertyKey));
  for (const newProp of newProps) {
    const key = servicePropertyKey(newProp);
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    merged.push(newProp);
  }
  return merged;
}

function normalizeServiceEndpoints(endpoints) {
  if (Array.isArray(endpoints)) {
    return endpoints.filter(
      (endpoint) => typeof endpoint === "string" && endpoint,
    );
  }
  if (typeof endpoints === "string" && endpoints) {
    return [endpoints];
  }
  return [];
}

/**
 * The key of the place an evidence occurrence names: its location with the
 * line, offset and symbol. The additionalContext is not part of it.
 *
 * @param {Object} occurrence CycloneDX evidence occurrence
 * @returns {string} Key that is equal for two occurrences of one place
 */
function evidenceOccurrenceKey(occurrence) {
  return JSON.stringify([
    occurrence?.location,
    occurrence?.line,
    occurrence?.offset,
    occurrence?.symbol,
  ]);
}

/**
 * Merge CycloneDX services using bom-ref or group/name/version identity.
 *
 * @param {Object[]|Object} services Existing service list
 * @param {Object[]|Object} newServices New service list
 * @returns {Object[]} Merged and deduplicated services
 */
export function mergeServices(services, newServices) {
  const combined = []
    .concat(services || [])
    .concat(newServices || [])
    .filter(Boolean);
  // The endpoints, properties, tags, data, occurrences and nested services of
  // every duplicate are gathered into per-service indexes and written back
  // once at the end. Rebuilding each list per duplicate would cost the
  // product of the duplicate count and the list length, and a scanned
  // project decides both.
  const serviceMap = new Map();
  for (const service of combined) {
    const key = serviceIdentityKey(service);
    const state = serviceMap.get(key);
    if (!state) {
      const properties = mergeServiceProperties([], service.properties || []);
      serviceMap.set(key, {
        endpoints: new Set(normalizeServiceEndpoints(service.endpoints)),
        propertyKeys: new Set(properties.map(servicePropertyKey)),
        service: {
          ...service,
          properties,
          services: Array.isArray(service.services)
            ? mergeServices([], service.services)
            : undefined,
        },
      });
      continue;
    }
    const existing = state.service;
    existing.description = existing.description || service.description;
    existing.group = existing.group || service.group;
    existing.name = existing.name || service.name;
    existing.version = existing.version || service.version;
    existing.provider = existing.provider || service.provider;
    existing.trustZone = existing.trustZone || service.trustZone;
    if (service.authenticated === true) {
      existing.authenticated = true;
    } else if (
      typeof existing.authenticated === "undefined" &&
      typeof service.authenticated !== "undefined"
    ) {
      existing.authenticated = service.authenticated;
    }
    if (service["x-trust-boundary"] === true) {
      existing["x-trust-boundary"] = true;
    } else if (
      typeof existing["x-trust-boundary"] === "undefined" &&
      typeof service["x-trust-boundary"] !== "undefined"
    ) {
      existing["x-trust-boundary"] = service["x-trust-boundary"];
    }
    for (const endpoint of normalizeServiceEndpoints(service.endpoints)) {
      state.endpoints.add(endpoint);
    }
    for (const property of service.properties || []) {
      const propertyKey = servicePropertyKey(property);
      if (!state.propertyKeys.has(propertyKey)) {
        state.propertyKeys.add(propertyKey);
        existing.properties.push(property);
      }
    }
    // Carry the richer fields through a collision too. Without these, a dosai service that collided
    // with one derived from endpoints lost precisely what schema 4.0.0 adds: its bom-ref, its data
    // classifications, and its evidence.
    existing["bom-ref"] = existing["bom-ref"] || service["bom-ref"];
    if (Array.isArray(service.data) && service.data.length) {
      state.data ??= serviceDataIndex(existing.data || []);
      addServiceData(state.data, service.data);
    }
    if (service.evidence) {
      if (!existing.evidence) {
        existing.evidence = service.evidence;
      } else {
        if (!state.occurrences) {
          const list = [...(existing.evidence.occurrences || [])];
          state.occurrences = {
            keys: new Set(list.map(evidenceOccurrenceKey)),
            list,
          };
        }
        for (const occurrence of service.evidence.occurrences || []) {
          const occurrenceKey = evidenceOccurrenceKey(occurrence);
          if (!state.occurrences.keys.has(occurrenceKey)) {
            state.occurrences.keys.add(occurrenceKey);
            state.occurrences.list.push(occurrence);
          }
        }
      }
    }
    if (Array.isArray(service.tags) && service.tags.length) {
      state.tags ??= new Set(existing.tags || []);
      for (const tag of service.tags) {
        state.tags.add(tag);
      }
    }
    if (Array.isArray(service.services) && service.services.length) {
      state.children ??= [...(existing.services || [])];
      for (const child of service.services) {
        state.children.push(child);
      }
    }
  }
  const merged = [];
  for (const state of serviceMap.values()) {
    const service = state.service;
    service.endpoints = Array.from(state.endpoints);
    if (state.data) {
      service.data = Array.from(state.data.values());
    }
    if (state.occurrences?.list.length) {
      service.evidence = {
        ...service.evidence,
        occurrences: state.occurrences.list,
      };
    }
    if (state.tags) {
      service.tags = Array.from(state.tags);
    }
    if (state.children) {
      service.services = mergeServices([], state.children);
    }
    merged.push(service);
  }
  return merged;
}

// Descriptive fields, each listed with the raw spellings that collectors set
// before component conversion. Conversion prefers the converted `licenses`
// over a raw `license`, and a raw `author` over `authors`, so a field is only
// filled in, under the spelling the duplicate uses, when the retained
// component has no spelling of it.
const DESCRIPTIVE_FIELDS = [
  ["description"],
  ["publisher"],
  ["copyright"],
  ["authors", "author"],
  ["licenses", "license"],
];

const hasFieldValue = (value) =>
  value !== undefined &&
  value !== null &&
  value !== "" &&
  !(Array.isArray(value) && !value.length);

// Most comparisons a first merge into a list may make by searching it.
const MAX_UNINDEXED_COMPARISONS = 4096;

/**
 * Create the function that trimComponents uses to union the lists of one kind,
 * such as properties, in which two fields identify an entry.
 *
 * A short list is searched the first time it is merged into, which is the only
 * time for most lists. From the second time on, or when the list and the new
 * entries are long, its entries are looked up in an index that is kept for the
 * rest of the run. Searching the list for every duplicate sighting, or for
 * every entry of a long list, or copying it, is quadratic in the number of
 * entries, and the scanned project decides that number.
 *
 * @param {(a: Array, b: Object) => boolean} holds Searches a list for an entry
 * @param {(a: Object) => Array} keyOf Returns the two identifying fields
 * @returns {(a: Array, b: Array, c?: boolean) => Array} Adds the new entries that
 * the list does not hold yet and returns the list. With copyFirst, a list that
 * was not merged into before is left alone, and a copy of it is merged into
 * and returned.
 */
function createListMerger(holds, keyOf) {
  // Per list merged into: undefined after the first merge, then the values of
  // the second field seen for each value of the first
  const indexes = new Map();
  const addToIndex = (index, entry) => {
    const [first, second] = keyOf(entry);
    let seconds = index.get(first);
    if (!seconds) {
      seconds = new Set();
      index.set(first, seconds);
    }
    if (seconds.has(second)) {
      return false;
    }
    seconds.add(second);
    return true;
  };
  return (list, newEntries, copyFirst = false) => {
    if (
      !indexes.has(list) &&
      list.length * newEntries.length <= MAX_UNINDEXED_COMPARISONS
    ) {
      if (copyFirst) {
        list = [...list];
      }
      indexes.set(list, undefined);
      for (const newEntry of newEntries) {
        if (!holds(list, newEntry)) {
          list.push(newEntry);
        }
      }
      return list;
    }
    if (copyFirst && !indexes.has(list)) {
      list = [...list];
    }
    let index = indexes.get(list);
    if (!index) {
      index = new Map();
      for (const entry of list) {
        addToIndex(index, entry);
      }
      indexes.set(list, index);
    }
    for (const newEntry of newEntries) {
      if (addToIndex(index, newEntry)) {
        list.push(newEntry);
      }
    }
    return list;
  };
}

/**
 * The external reference counterpart of createListMerger. A reference is
 * identified by its type and url, and the duplicate's hashes are kept.
 *
 * @returns {(a: Array, b: Array, c?: boolean) => Array} Adds the new
 * references to the list, or to a copy of it, and returns that list
 */
function createExternalReferenceMerger() {
  const adders = new Map();
  return (list, newEntries, copyFirst = false) => {
    let add = adders.get(list);
    if (!add) {
      if (copyFirst) {
        list = [...list];
      }
      add = createExternalReferenceAdder(list, (ref) =>
        JSON.stringify([ref?.type, ref?.url]),
      );
      adders.set(list, add);
    }
    newEntries.forEach(add);
    return list;
  };
}

/**
 * Create the index of the identity entries that the merge in trimComponents()
 * keeps for one run: for a list of entries the first entry of each field, and
 * for an entry the set of method values it holds, built when the entry first
 * receives methods and kept up to date by the merge. The scanned project
 * decides how many entries and methods a duplicate adds, so neither the list
 * nor the methods of an entry may be scanned again for every sighting.
 *
 * @returns {{firstByField: function(Object[]): Map<string, Object>, methodValuesOf: function(Object): Set}}
 */
function createIdentityIndex() {
  const firstByFieldOfList = new WeakMap();
  const methodValues = new WeakMap();
  return {
    firstByField(identities) {
      let firstByField = firstByFieldOfList.get(identities);
      if (!firstByField) {
        firstByField = new Map();
        for (const identity of identities) {
          if (!firstByField.has(identity?.field)) {
            firstByField.set(identity?.field, identity);
          }
        }
        firstByFieldOfList.set(identities, firstByField);
      }
      return firstByField;
    },
    methodValuesOf(identity) {
      let values = methodValues.get(identity);
      if (!values) {
        values = new Set(identity.methods.map((method) => method?.value));
        methodValues.set(identity, values);
      }
      return values;
    },
  };
}

/**
 * Carry the descriptive metadata of a duplicate sighting over to the retained
 * component. A lockfile is usually parsed first and knows only the identity,
 * while a manifest seen later, such as a gemspec, knows the description,
 * authors, licenses, and project links (discussion 4389).
 *
 * The retained sighting keeps its own values. Lists are not unioned because
 * two sightings spell the same fact differently: one license as an SPDX id and
 * as a name, or as an expression that must never share the `licenses` array
 * with license objects. External references are unioned, since each one is a
 * distinct link.
 *
 * @param {object} existingComponent Retained component, updated in place
 * @param {object} comp Duplicate sighting of the same component
 * @param {Function} mergeExternalReferences List merger from createListMerger
 */
function mergeDescriptiveFields(
  existingComponent,
  comp,
  mergeExternalReferences,
) {
  for (const spellings of DESCRIPTIVE_FIELDS) {
    if (
      spellings.some((spelling) => hasFieldValue(existingComponent[spelling]))
    ) {
      continue;
    }
    for (const spelling of spellings) {
      if (hasFieldValue(comp[spelling])) {
        existingComponent[spelling] = comp[spelling];
        break;
      }
    }
  }
  if (!comp.externalReferences?.length) {
    return;
  }
  // A copy, as the array may be shared with another sighting
  existingComponent.externalReferences = mergeExternalReferences(
    existingComponent.externalReferences || [],
    comp.externalReferences,
    true,
  );
}

// Every bom-ref a trimComponents call dropped, with the ref it kept, across
// all the callers of a run. Most callers do not hold the dependency list, so
// the final pass of dedupeBom reads this log to repair dependency entries
// that still name a dropped ref (issue 4930).
const droppedRefAliases = new Map();

/**
 * Take the bom-ref aliases trimComponents recorded since the last call, and
 * forget them.
 *
 * @returns {Map<string, string>} dropped bom-ref to the bom-ref that was kept
 */
export function takeDroppedRefAliases() {
  const taken = new Map(droppedRefAliases);
  droppedRefAliases.clear();
  return taken;
}

/**
 * Make every dependency entry name components of the BOM. A ref that no
 * component carries is rewritten through the aliases when the alias target
 * exists; entries that end up with the same ref are merged, and a dependsOn
 * or provides list never holds a ref twice. Refs with no alias and no
 * component are left as they are and counted, so the caller can report them.
 *
 * @param {object[]} components BOM components (nested components included)
 * @param {object|undefined} parentComponent metadata component
 * @param {object[]} dependencies dependency entries, changed in place
 * @param {Map<string, string>} aliases dropped bom-ref to kept bom-ref
 * @returns {{dependencies: object[], unresolved: number}} the repaired list
 *   and how many refs still resolve to nothing
 */
export function reconcileDependencyRefs(
  components,
  parentComponent,
  dependencies,
  aliases,
) {
  const known = new Set();
  const collect = (list) => {
    for (const component of list || []) {
      if (component?.["bom-ref"]) {
        known.add(component["bom-ref"]);
      }
      if (component?.components?.length) {
        collect(component.components);
      }
    }
  };
  collect(components);
  collect(parentComponent ? [parentComponent] : []);
  let unresolved = 0;
  const resolve = (ref) => {
    if (typeof ref !== "string" || known.has(ref)) {
      return ref;
    }
    // An alias can itself have been dropped by a later merge: follow the chain.
    let target = aliases.get(ref);
    for (let hops = 0; target && !known.has(target) && hops < 16; hops++) {
      target = aliases.get(target);
    }
    if (target && known.has(target)) {
      return target;
    }
    unresolved++;
    return ref;
  };
  const byRef = new Map();
  const output = [];
  for (const dependency of dependencies || []) {
    if (!dependency || typeof dependency.ref !== "string") {
      output.push(dependency);
      continue;
    }
    dependency.ref = resolve(dependency.ref);
    for (const field of ["dependsOn", "provides"]) {
      if (Array.isArray(dependency[field])) {
        dependency[field] = [
          ...new Set(dependency[field].map((ref) => resolve(ref))),
        ];
      }
    }
    const existing = byRef.get(dependency.ref);
    if (existing) {
      for (const field of ["dependsOn", "provides"]) {
        if (dependency[field]?.length) {
          existing[field] = [
            ...new Set([...(existing[field] || []), ...dependency[field]]),
          ];
        }
      }
      continue;
    }
    byRef.set(dependency.ref, dependency);
    output.push(dependency);
  }
  if (dependencies) {
    dependencies.length = 0;
    dependencies.push(...output);
  }
  return { dependencies: output, unresolved };
}

// The properties whose values are comma-joined sets of tokens: the kinds a
// file was recognised as and the runtimes or modalities of an AI asset. Two
// collectors that see one component each write their own list, so a merged
// component can name the same entry twice. Every other property keeps its
// value as written, because in other ecosystems a repeated entry carries
// meaning (call chains, coordinates, version lists).
const COMMA_SET_PROPERTIES = new Set([
  "cdx:file:kind",
  "cdx:ai:kind",
  "cdx:ai:modality",
  "cdx:ai:runtime",
]);

// Remove repeated entries from a comma-joined set, preserving the separator
// style the value already uses. A value without a repeated entry is returned
// unchanged, including one with empty entries.
const dedupeCommaSeparatedValue = (value) => {
  if (typeof value !== "string" || !value.includes(",")) {
    return value;
  }
  const separator = value.includes(", ") ? ", " : ",";
  const entries = value.split(",").map((entry) => entry.trim());
  const seen = new Set();
  let repeated = false;
  const kept = [];
  for (const entry of entries) {
    if (entry && seen.has(entry)) {
      repeated = true;
      continue;
    }
    seen.add(entry);
    kept.push(entry);
  }
  return repeated ? kept.join(separator) : value;
};

// Dedupe the allow-listed properties of a component in place. The array
// keeps its identity, so an index built over it stays valid.
const dedupeSetPropertyValues = (properties) => {
  if (!Array.isArray(properties)) {
    return;
  }
  for (let index = 0; index < properties.length; index += 1) {
    const property = properties[index];
    if (
      typeof property?.value !== "string" ||
      !COMMA_SET_PROPERTIES.has(property.name)
    ) {
      continue;
    }
    const value = dedupeCommaSeparatedValue(property.value);
    if (value !== property.value) {
      properties[index] = { ...property, value };
    }
  }
};

/**
 * Trim duplicate components by retaining all the properties. When two
 * sightings of one component spell their bom-refs differently (case, or two
 * ref schemes for the same identity), the first sighting's ref survives and
 * every reference to the dropped ref, in the remaining components and in
 * the dependency entries, is rewritten through an alias map.
 *
 * @param {Array} components Components
 * @param {Array} [dependencies] Dependency entries, rewritten in place
 *
 * @returns {Array} Filtered components
 */
export function trimComponents(components, dependencies = []) {
  // The keys come from the scanned manifests. In a plain object, a key such as
  // `__proto__` would resolve to Object.prototype and the merge below would
  // write to it.
  const keyCache = new Map();
  // One alias per dropped bom-ref: the ref the trim keeps. Crypto references
  // are rewritten at the end through this map (issue 4930).
  const aliases = new Map();
  // One merger per kind of list for the whole run, so that the lists of a
  // component with many duplicates are indexed, and copied, only once.
  const mergeProperties = createListMerger(
    (properties, newprop) =>
      properties.some(
        (prop) =>
          prop?.name === newprop?.name && prop?.value === newprop?.value,
      ),
    (prop) => [prop?.name, prop?.value],
  );
  const mergeHashes = createListMerger(
    (hashes, newhash) =>
      hashes.some(
        (hash) =>
          hash?.alg === newhash?.alg && hash?.content === newhash?.content,
      ),
    (hash) => [hash?.alg, hash?.content],
  );
  const identityIndex = createIdentityIndex();
  const mergeExternalReferences = createExternalReferenceMerger();
  // The first sighting of a place keeps its additionalContext.
  const mergeOccurrences = createListMerger(
    (occurrences, newOccurrence) => {
      const key = evidenceOccurrenceKey(newOccurrence);
      return occurrences.some(
        (occurrence) => evidenceOccurrenceKey(occurrence) === key,
      );
    },
    (occurrence) => [evidenceOccurrenceKey(occurrence)],
  );
  for (const comp of components) {
    // Without a purl or a bom-ref a component is known by its group, name and
    // version. The name and version alone merged `io.netty:common@1` with
    // `org.foo:common@1`. The separator is one no purl or name holds.
    const exactKey =
      comp.purl ||
      comp["bom-ref"] ||
      `${comp.group || ""}\u0000${comp.name}\u0000${comp.version}`;
    // xt_MARK.h and xt_mark.h are two files of the Linux headers, while the
    // names of most packages do not depend on the case.
    const key = comp.type === "file" ? exactKey : exactKey.toLowerCase();
    if (!keyCache.has(key)) {
      keyCache.set(key, comp);
    } else {
      const existingComponent = keyCache.get(key);
      if (
        comp["bom-ref"] &&
        existingComponent["bom-ref"] &&
        comp["bom-ref"] !== existingComponent["bom-ref"]
      ) {
        aliases.set(comp["bom-ref"], existingComponent["bom-ref"]);
        droppedRefAliases.set(comp["bom-ref"], existingComponent["bom-ref"]);
      }
      // Both sightings name one component. When only the later one carries a
      // purl, for instance cdxgen's own copy of a package that a third-party
      // document listed under the purl as its bom-ref but without a purl, the
      // purl is kept: dropping it would hide the package from every scanner
      // that matches on purls.
      if (!existingComponent.purl && comp.purl) {
        existingComponent.purl = comp.purl;
      }
      mergeDescriptiveFields(existingComponent, comp, mergeExternalReferences);
      // We need to retain any properties that differ
      if (comp.properties) {
        if (existingComponent.properties) {
          mergeProperties(existingComponent.properties, comp.properties);
        } else {
          existingComponent.properties = comp.properties;
        }
      }
      if (comp.hashes) {
        if (existingComponent.hashes) {
          // A copy, as the array may be shared with another sighting
          existingComponent.hashes = mergeHashes(
            existingComponent.hashes,
            comp.hashes,
            true,
          );
        } else {
          existingComponent.hashes = comp.hashes;
        }
      }
      // Retain all component.evidence.identity
      if (comp?.evidence?.identity) {
        if (!existingComponent.evidence) {
          existingComponent.evidence = { identity: [] };
        } else if (!existingComponent?.evidence?.identity) {
          existingComponent.evidence.identity = [];
        } else if (
          existingComponent?.evidence?.identity &&
          !Array.isArray(existingComponent.evidence.identity)
        ) {
          existingComponent.evidence.identity = [
            existingComponent.evidence.identity,
          ];
        }
        // comp.evidence.identity can be an array or object
        // Merge the evidence.identity based on methods or objects
        const isIdentityArray = Array.isArray(comp.evidence.identity);
        const identities = isIdentityArray
          ? comp.evidence.identity
          : [comp.evidence.identity];
        const firstByField = identityIndex.firstByField(
          existingComponent.evidence.identity,
        );
        for (const aident of identities) {
          let methodBasedMerge = false;
          if (aident?.methods?.length) {
            // The methods go to the first retained identity of the field
            const existIdent = firstByField.get(aident.field);
            if (existIdent) {
              if (!existIdent.methods) {
                existIdent.methods = [];
              }
              if (aident.tools?.length) {
                existIdent.tools = Array.from(
                  new Set([...(existIdent.tools || []), ...aident.tools]),
                );
              }
              const knownValues = identityIndex.methodValuesOf(existIdent);
              for (const amethod of aident.methods) {
                if (!knownValues.has(amethod?.value)) {
                  knownValues.add(amethod?.value);
                  existIdent.methods.push(amethod);
                }
              }
              methodBasedMerge = true;
            }
          }
          if (!methodBasedMerge && aident.field && aident.confidence) {
            existingComponent.evidence.identity.push(aident);
            if (!firstByField.has(aident.field)) {
              firstByField.set(aident.field, aident);
            }
          }
        }
        if (!isIdentityArray) {
          const firstIdentity = existingComponent.evidence.identity[0];
          let identConfidence = firstIdentity?.confidence;
          // We need to set the confidence to the max of all confidences
          if (firstIdentity?.methods?.length > 1) {
            for (const aidentMethod of firstIdentity.methods) {
              if (
                aidentMethod?.confidence &&
                aidentMethod.confidence > identConfidence
              ) {
                identConfidence = aidentMethod.confidence;
              }
            }
          }
          firstIdentity.confidence = identConfidence;
          existingComponent.evidence = {
            ...existingComponent.evidence,
            identity: firstIdentity,
          };
        }
      }
      // Each sighting can name another place the component is used in
      if (comp.evidence?.occurrences?.length) {
        existingComponent.evidence = {
          ...existingComponent.evidence,
          // A copy, as the array may be shared with another sighting
          occurrences: mergeOccurrences(
            existingComponent.evidence?.occurrences || [],
            comp.evidence.occurrences,
            true,
          ),
        };
      }
      // If the component is required in any of the child projects, then make it required
      if (
        existingComponent?.scope !== "required" &&
        comp?.scope === "required"
      ) {
        existingComponent.scope = "required";
      }
    }
  }
  const kept = Array.from(keyCache.values());
  // One pass over the result, so a component gives the same values whether
  // it was seen once or merged from many sightings.
  for (const component of kept) {
    dedupeSetPropertyValues(component.properties);
  }
  if (aliases.size) {
    rewriteRefs(kept, dependencies, aliases);
  }
  return kept;
}

/**
 * Filter out invalid cryptographic-asset components from a component list.
 * Removes algorithm components without a valid cryptoProperties.oid and
 * certificate components without cryptoProperties.algorithmProperties.
 *
 * @param {Object[] | undefined | null} components Array of CycloneDX components
 * @returns {Object[]} Filtered array with invalid crypto components removed
 */
export function filterInvalidCryptoComponents(components) {
  if (!components?.length) {
    return [];
  }
  return components.filter((comp) => {
    if (comp.type !== "cryptographic-asset") {
      return true;
    }
    if (!comp.cryptoProperties) {
      if (DEBUG_MODE) {
        console.log(
          `Removing cryptographic-asset '${comp.name}' without cryptoProperties`,
        );
      }
      return false;
    }
    if (
      comp.cryptoProperties.assetType === "algorithm" &&
      !comp.cryptoProperties.oid &&
      // A hybrid combiner is a pair of algorithms and has no OID.
      comp.cryptoProperties.algorithmProperties?.primitive !== "combiner" &&
      // A known algorithm the source scan has no OID for keeps its name.
      !isUnregisteredSourceAlgorithm(comp)
    ) {
      if (DEBUG_MODE) {
        console.log(
          `Removing cryptographic-asset algorithm '${comp.name}' without OID`,
        );
      }
      return false;
    }
    if (
      comp.cryptoProperties.assetType === "certificate" &&
      !comp.cryptoProperties.algorithmProperties
    ) {
      if (DEBUG_MODE) {
        console.log(
          `Removing cryptographic-asset certificate '${comp.name}' without algorithmProperties`,
        );
      }
      return false;
    }
    return true;
  });
}

/**
 * Method to check if a given dependency tree is partial or not.
 *
 * @param {Array} dependencies List of dependencies
 * @param {Number} componentsCount Number of components
 * @returns {Boolean} True if the dependency tree lacks any non-root parents without children. False otherwise.
 */
export function isPartialTree(dependencies, componentsCount = 1) {
  if (componentsCount <= 1) {
    return false;
  }
  if (dependencies?.length <= 1) {
    return true;
  }
  let isCbom = false;
  let parentsWithChildsCount = 0;
  for (const adep of dependencies) {
    // Producers such as protobuf omit empty dependsOn lists
    if (adep?.dependsOn?.length > 0) {
      parentsWithChildsCount++;
    }
    if (!isCbom && adep?.provides?.length > 0) {
      isCbom = true;
    }
  }
  return (
    !isCbom &&
    parentsWithChildsCount <
      Math.min(Math.round(componentsCount / 3), componentsCount)
  );
}

/**
 * Re-compute and set the scope based on the dependency tree
 *
 * @param {Array} pkgList List of components
 * @param {Array} dependencies List of dependencies
 *
 * @returns {Array} Updated list
 */
export function recomputeScope(pkgList, dependencies) {
  const requiredPkgs = {};
  if (!pkgList || !dependencies) {
    return pkgList;
  }
  for (const pkg of pkgList) {
    if (!pkg.scope || !pkg["bom-ref"]) {
      continue;
    }
    if (pkg.scope === "required") {
      requiredPkgs[pkg["bom-ref"]] = true;
    }
  }
  for (const adep of dependencies) {
    if (requiredPkgs[adep.ref]) {
      for (const ado of adep.dependsOn || []) {
        requiredPkgs[ado] = true;
      }
    }
  }
  // Prevent marking every component as optional
  if (!Object.keys(requiredPkgs).length) {
    return pkgList;
  }
  for (const pkg of pkgList) {
    if (requiredPkgs[pkg["bom-ref"]]) {
      pkg.scope = "required";
    } else if (!pkg.scope) {
      pkg.scope = "optional";
    }
  }
  return pkgList;
}

/**
 * Whether a CycloneDX spec version can carry `provides` on a dependency.
 * CycloneDX 1.6 introduced the field, and an unset version is the default
 * spec version.
 *
 * @param {number|undefined} specVersion Spec version of the BOM being built
 * @returns {boolean} True when `provides` is allowed
 */
export function specVersionAllowsProvides(specVersion) {
  return (specVersion || DEFAULT_CDX_SPEC_VERSION) >= 1.6;
}

/**
 * The dependency row that makes the subject of a scan provide every
 * cryptographic asset no other dependency row provides: the crypto found in
 * the subject's own tree, as opposed to the crypto attributed to an
 * installed library. For a container or rootfs subject this includes the
 * trust-store certificates and every other asset the image scan lists. The
 * row is built while the BOM is assembled, before the TLS and SSH facts of
 * the subject exist, so it lists everything unclaimed;
 * scopeSubjectCryptoProvides narrows it once the facts are written (#5083).
 *
 * @param {string|undefined} subjectRef bom-ref of the metadata component
 * @param {Object[]} components Every component of the BOM
 * @param {Object[][]} dependencyLists Dependency rows whose `provides` already claim assets
 * @param {number|undefined} specVersion Spec version of the BOM being built
 * @returns {{ref: string, provides: string[]}|undefined} The row, or undefined when there is nothing to provide
 */
export function subjectCryptoProvidesRow(
  subjectRef,
  components,
  dependencyLists,
  specVersion,
) {
  if (!subjectRef || !specVersionAllowsProvides(specVersion)) {
    return undefined;
  }
  const providedRefs = new Set();
  for (const dependencies of dependencyLists) {
    for (const dependency of dependencies || []) {
      for (const ref of dependency.provides || []) {
        providedRefs.add(ref);
      }
    }
  }
  const provides = new Set();
  for (const component of components || []) {
    const ref = component?.["bom-ref"];
    if (
      component?.type !== "cryptographic-asset" ||
      !ref ||
      providedRefs.has(ref)
    ) {
      continue;
    }
    provides.add(ref);
  }
  return provides.size
    ? { ref: subjectRef, provides: [...provides] }
    : undefined;
}

// The protocols whose facts a subject can carry, by the property prefix.
const SUBJECT_PROTOCOL_FACT_PREFIXES = {
  "cdx:crypto:tls:": "tls",
  "cdx:crypto:ssh:": "ssh",
  "cdx:crypto:ipsec:": "ipsec",
};

// The reader that wrote an asset from a configuration file, and the
// protocol that file configures. Every other reader (nginx, apache, the
// JS and Go analyzers) reads TLS settings.
const SUBJECT_SCOPED_PROTOCOLS = new Set(["ssh", "ipsec"]);
const CONFIG_SOURCE_PROTOCOLS = { openssh: "ssh", ipsec: "ipsec" };

// The daemon protocols an asset belongs to, empty when it is not theirs alone.
function assetScopedProtocols(component) {
  const { assetType, protocolProperties } = component?.cryptoProperties || {};
  let protocols;
  if (assetType === "protocol") {
    protocols = [protocolProperties?.type];
  } else if (component?.evidence?.occurrences?.length) {
    // A configuration names its algorithms without an occurrence, so this
    // one was also found in the code, a key or a certificate.
    return [];
  } else {
    protocols = (component?.properties || [])
      .filter((property) => property.name === "cdx:crypto:tls:configSource")
      .map((property) => CONFIG_SOURCE_PROTOCOLS[property.value]);
  }
  return protocols.every((protocol) => SUBJECT_SCOPED_PROTOCOLS.has(protocol))
    ? protocols
    : [];
}

/**
 * Settle the subject's `provides` row once the TLS and SSH facts have been
 * written and every producer (the evidence phase included) has added its
 * crypto. Crypto assets no other row claims join the row, as
 * subjectCryptoProvidesRow does while the BOM is assembled, and the row is
 * then narrowed to the crypto that is the subject's own.
 *
 * A project subject provides what its tree configures for TLS (the protocol
 * assets and the algorithms a TLS configuration names, whether or not the
 * subject carries a TLS fact: an nginx.conf under a JavaScript tree is the
 * project's own), and an SSH or IPsec protocol asset, with the algorithms
 * read from that configuration, only when the subject's own facts are about
 * that protocol. A Go module's TLS default therefore never reaches the
 * asset of an sshd_config the scan happened to see, which stays unclaimed
 * (#5083). A container or rootfs subject aggregates everything its image
 * lists and is left as it is.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @param {number|undefined} specVersion Spec version of the BOM being built
 * @returns {Object} The same BOM, with the subject's provides row settled
 */
export function scopeSubjectCryptoProvides(bomJson, specVersion) {
  const subject = bomJson?.metadata?.component;
  const subjectRef = subject?.["bom-ref"];
  if (
    !subjectRef ||
    subject.type === "container" ||
    !specVersionAllowsProvides(specVersion)
  ) {
    return bomJson;
  }
  // The evidence phase leaves the subject's row out when its pool is over the
  // provides budget and says so; settling must not list it again.
  if (
    subject.properties?.some(
      (property) =>
        property?.name === "cdx:crypto:providesOmitted" &&
        String(property.value).split(",").includes("subject"),
    )
  ) {
    return bomJson;
  }
  const dependencies = bomJson.dependencies || [];
  const unclaimed = subjectCryptoProvidesRow(
    subjectRef,
    bomJson.components,
    [dependencies],
    specVersion,
  );
  let row = dependencies.find((dependency) => dependency?.ref === subjectRef);
  const candidates = new Set([
    ...(row?.provides || []),
    ...(unclaimed?.provides || []),
  ]);
  if (!candidates.size) {
    return bomJson;
  }
  const protocols = new Set(["tls"]);
  for (const property of subject.properties || []) {
    for (const [prefix, protocol] of Object.entries(
      SUBJECT_PROTOCOL_FACT_PREFIXES,
    )) {
      if (String(property?.name || "").startsWith(prefix)) {
        protocols.add(protocol);
      }
    }
  }
  const byRef = new Map();
  for (const component of bomJson.components || []) {
    if (component?.["bom-ref"]) {
      byRef.set(component["bom-ref"], component);
    }
  }
  const kept = [...candidates].filter((ref) => {
    // Only the daemon protocols are scoped; every other protocol asset
    // (TLS and its relatives) stays with the project.
    const scoped = assetScopedProtocols(byRef.get(ref));
    return !scoped.length || scoped.some((protocol) => protocols.has(protocol));
  });
  if (kept.length) {
    if (!row) {
      row = { ref: subjectRef, dependsOn: [] };
      dependencies.push(row);
      bomJson.dependencies = dependencies;
    }
    row.provides = kept;
  } else if (row) {
    delete row.provides;
  }
  return bomJson;
}
