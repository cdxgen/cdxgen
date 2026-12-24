// Matching PHP code against the class and function names composer components
// declare (`internal:DeclaredNames`, `cdx:composer:namesFrom`). PHP names are
// case-insensitive, so every name is indexed and looked up in lower case. The
// names come from the scanned project's files, so they are only ever map keys.

import { readDataJson } from "../core/dataFiles.js";
import { occurrenceLocationKey } from "../inventory/occurrenceKey.js";
import { splitPurlLoose } from "../inventory/purl.js";

const MAX_NAME_LENGTH = 1024;

// `cdx:composer:namesFrom` of names read from the code of the package
const READ_FROM_FILES = new Set(["installed-files", "installed-files-partial"]);

// Keyed by the imports map `initFromSbom` returns, which every slice reader gets
const namesByImportsMap = new WeakMap();
const userTypesCache = new WeakMap();

// Type names of the language, which an old package may also use for a class
const RESERVED_TYPES = new Set(
  (
    "array bool boolean callable double false float int integer iterable mixed " +
    "never null object parent resource self static string true void"
  ).split(" "),
);

let builtinClasses;

// A class PHP or a common extension declares, which a polyfill declares again.
// A callsites record marks it `builtin`; usages and data-flow slices do not.
function isBuiltinClass(name) {
  builtinClasses ??= new Set(
    Object.values(readDataJson("php-builtin-classes.json"))
      .flat()
      .map((value) => value.toLowerCase()),
  );
  return builtinClasses.has(name);
}

/**
 * The spelling PHP names are compared in: lower case, without a leading
 * namespace separator.
 *
 * @param {string} name class, function or namespace name
 * @returns {string} comparable name
 */
export function phpName(name) {
  const text = `${name ?? ""}`.trim().toLowerCase();
  return text.startsWith("\\") ? text.slice(1) : text;
}

// One package per name; a name a second package declares belongs to none
function addName(names, name, packageName, purl) {
  const entry = names.get(name);
  if (!entry) {
    names.set(name, { packageName, purls: new Set([purl]) });
  } else if (entry.packageName === packageName) {
    entry.purls.add(purl);
  } else {
    entry.packageName = undefined;
  }
}

/**
 * Index the declared names of one component under an imports map. Class and
 * function names are matched whole. Entries ending in a backslash are namespace
 * prefixes and join the component's PSR prefixes in the imports map. Names
 * guessed from file names are kept apart and are only ever class names.
 *
 * @param {Object<string, string[]>} purlImportsMap imports by purl, extended in place
 * @param {Object} component CycloneDX component with a purl
 */
export function addPhpDeclaredNames(purlImportsMap, component) {
  const properties = Array.isArray(component.properties)
    ? component.properties
    : [];
  // A component merged from several locks has the properties of each
  const valuesOf = (name) =>
    properties
      .filter((property) => property?.name === name)
      .map((property) => property.value)
      .filter((value) => typeof value === "string");
  const sources = valuesOf("cdx:composer:namesFrom");
  const isRead = sources.some((source) => READ_FROM_FILES.has(source));
  const isGuess = !isRead && sources.includes("file-names");
  const declared = valuesOf("internal:DeclaredNames");
  if ((!isGuess && !isRead) || !declared.length) {
    return;
  }
  const parts = splitPurlLoose(component.purl);
  if (parts?.type !== "composer") {
    return;
  }
  const packageName = `${parts.namespace ?? ""}/${parts.name}`.toLowerCase();
  let index = namesByImportsMap.get(purlImportsMap);
  if (!index) {
    index = {
      classes: new Map(),
      functions: new Map(),
      guesses: new Map(),
      packages: new Map(),
    };
    namesByImportsMap.set(purlImportsMap, index);
  }
  if (!index.packages.has(packageName)) {
    index.packages.set(packageName, new Set());
  }
  index.packages.get(packageName).add(component.purl);
  const prefixes = [];
  for (const entry of declared.flatMap((value) => value.split(","))) {
    let name = phpName(entry);
    if (!name || name.length > MAX_NAME_LENGTH) {
      continue;
    }
    let names = isGuess ? index.guesses : index.classes;
    const isFunction = name.endsWith("()");
    if (isFunction || name.endsWith("\\")) {
      if (isGuess) {
        continue;
      }
      if (!isFunction) {
        prefixes.push(entry.trim());
        continue;
      }
      names = index.functions;
      name = name.slice(0, -2);
    }
    addName(names, name, packageName, component.purl);
  }
  // A component known only by its names still takes part in the lookups
  purlImportsMap[component.purl] = (
    purlImportsMap[component.purl] || []
  ).concat(prefixes);
}

/**
 * The declared names indexed under an imports map.
 *
 * @param {Object} purlImportsMap imports by purl
 * @returns {Object|undefined} `{classes, functions, guesses, packages}` maps
 */
export function phpDeclaredNames(purlImportsMap) {
  return purlImportsMap ? namesByImportsMap.get(purlImportsMap) : undefined;
}

// undefined when no package declares the name, empty when several do
function purlsOf(names, name) {
  const entry = names?.get(name);
  if (!entry) {
    return undefined;
  }
  return entry.packageName ? [...entry.purls] : [];
}

/**
 * The purls declaring the whole name of a type from a slice: its class, or,
 * for a namespaced name without a member, a function.
 *
 * @param {Object} names index from `phpDeclaredNames`
 * @param {string} typeName type, possibly followed by a member
 * @returns {string[]|undefined} purls, empty when two packages declare the
 *   name, undefined when none does
 */
export function phpDeclaredTypePurls(names, typeName) {
  const type = phpName(typeName);
  const name = type.split("->")[0].split("::")[0].split(".")[0].split("(")[0];
  return (
    purlsOf(names?.classes, name) ??
    (name === type && name.includes("\\")
      ? purlsOf(names?.functions, name)
      : undefined)
  );
}

/**
 * The purls a callsites record is credited to by the names of the BOM. The
 * installed class file decides first, then an exact declared name, then the
 * namespace prefixes, and a guess only when nothing else covers a class. A
 * function without a namespace is only matched by a declared function.
 *
 * @param {Object} record callsites record
 * @param {Object} lookup
 * @param {Object} [lookup.names] index from `phpDeclaredNames`
 * @param {Function} [lookup.classResolver] composer class file lookup
 * @param {Map<string, Set<string>>} lookup.purlsByComposerName purls by `vendor/name`
 * @param {Function} lookup.prefixClaim purls of the longest prefix covering a
 *   name: empty when packages share it, undefined when none covers it
 * @returns {string[]} purls
 */
export function phpRecordPurls(
  record,
  { names, classResolver, purlsByComposerName, prefixClaim },
) {
  const isFunction = record.kind === "call" && !record.path;
  const name = phpName(record.module);
  if (!isFunction) {
    const holders = (classResolver?.(record.module) || []).filter((holder) =>
      purlsByComposerName.has(holder),
    );
    if (holders.length === 1) {
      return [...purlsByComposerName.get(holders[0])];
    }
  }
  const declared = purlsOf(
    isFunction ? names?.functions : names?.classes,
    name,
  );
  if (declared) {
    return declared;
  }
  const claimed =
    !isFunction || name.includes("\\") ? prefixClaim(name) : undefined;
  if (claimed) {
    return claimed;
  }
  return (!isFunction && purlsOf(names?.guesses, name)) || [];
}

/**
 * Whether a type is one the scanned code defines, in any letter case.
 *
 * @param {Object<string, boolean>} userDefinedTypesMap the application's types
 * @param {string} typeName type name
 * @returns {boolean} true when the application defines it
 */
export function isPhpUserType(userDefinedTypesMap, typeName) {
  if (!userDefinedTypesMap) {
    return false;
  }
  let lowered = userTypesCache.get(userDefinedTypesMap);
  if (!lowered) {
    lowered = new Set(Object.keys(userDefinedTypesMap).map(phpName));
    userTypesCache.set(userDefinedTypesMap, lowered);
  }
  return lowered.has(phpName(typeName));
}

/**
 * The purls of a class without a namespace. Only a declared class counts:
 * guesses, functions and prefixes do not, since a slice does not say which
 * names are PHP's own.
 *
 * @param {string} className class name
 * @param {Object} purlImportsMap imports by purl
 * @param {Object<string, boolean>} userDefinedTypesMap the application's types
 * @param {Function} [classResolver] composer class file lookup
 * @returns {string[]} purls
 */
export function phpGlobalClassPurls(
  className,
  purlImportsMap,
  userDefinedTypesMap,
  classResolver,
) {
  const names = phpDeclaredNames(purlImportsMap);
  const name = phpName(className);
  const purls = purlsOf(names?.classes, name);
  if (
    !purls ||
    name.includes("\\") ||
    RESERVED_TYPES.has(name) ||
    isBuiltinClass(name) ||
    isPhpUserType(userDefinedTypesMap, name)
  ) {
    return [];
  }
  // As for a callsites record, the installed class file decides first
  const holders = classResolver?.(className) || [];
  const held =
    holders.length === 1 ? names.packages.get(holders[0]) : undefined;
  return held ? [...held] : purls;
}

// `A` of `A->b` and `A::b`; a bare name in a method position is a function
function classOfMember(value) {
  if (typeof value !== "string" || value.length > MAX_NAME_LENGTH) {
    return undefined;
  }
  const arrow = value.indexOf("->");
  const colons = value.indexOf("::");
  const end =
    arrow < 0 || colons < 0 ? Math.max(arrow, colons) : Math.min(arrow, colons);
  return end > 0 ? value.slice(0, end) : undefined;
}

// Names with a namespace, `$` or `<` are not a class without a namespace
const CLASS_NAME = /^\\?[A-Za-z_\u0080-\uffff][\w\u0080-\uffff]*$/;

/**
 * The uses of classes without a namespace in the usages of one slice, which
 * `isFilterableType` drops: types of values and parameters, and the class part
 * of method calls. Entries the scanned code defines are skipped.
 *
 * @param {Object[]} usages usages of an object slice
 * @param {string} fileName file of the slice
 * @returns {Map<string, Set<string>>} class name -> occurrence keys
 */
export function phpGlobalClassUses(usages, fileName) {
  const uses = new Map();
  const add = (className, line) => {
    if (!line || !className || !CLASS_NAME.test(className)) {
      return;
    }
    let keys = uses.get(className);
    if (!keys) {
      keys = new Set();
      uses.set(className, keys);
    }
    keys.add(occurrenceLocationKey(fileName, line));
  };
  const addType = (type, line) => {
    if (typeof type === "string" && type.length <= MAX_NAME_LENGTH) {
      add(type, line);
    }
  };
  for (const usage of usages) {
    for (const value of [usage?.targetObj, usage?.definedBy]) {
      if (!value || value.isExternal === false) {
        continue;
      }
      addType(value.typeFullName, value.lineNumber);
      add(classOfMember(value.resolvedMethod), value.lineNumber);
      add(classOfMember(value.name), value.lineNumber);
    }
    for (const field of usage?.fields || []) {
      if (field?.isExternal !== false) {
        addType(field?.typeFullName, field?.lineNumber);
      }
    }
    for (const call of [
      ...(usage?.invokedCalls || []),
      ...(usage?.argToCalls || []),
      ...(usage?.procedures || []),
    ]) {
      if (!call || call.isExternal === false) {
        continue;
      }
      add(classOfMember(call.resolvedMethod), call.lineNumber);
      add(classOfMember(call.callName), call.lineNumber);
      for (const type of call.paramTypes || []) {
        addType(type, call.lineNumber);
      }
    }
  }
  return uses;
}
