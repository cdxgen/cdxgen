/**
 * PEP 440 version comparison, and the constraint syntax python lock files
 * record for a dependency.
 */

const VERSION_PATTERN =
  /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|beta|preview|pre|rc|a|b|c)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$/;

const PRE_RELEASE_RANK = {
  a: 0,
  alpha: 0,
  b: 1,
  beta: 1,
  c: 2,
  rc: 2,
  pre: 2,
  preview: 2,
};

const CLAUSE_PATTERN = /^(===|==|~=|!=|<=|>=|<|>|\^|~|=)?\s*(\S+)$/;

// Longer strings are not versions or constraints anyone wrote.
const MAX_VERSION_LENGTH = 256;
const MAX_CONSTRAINT_LENGTH = 1024;

/**
 * Parse a PEP 440 version.
 *
 * @param {string} text Version
 * @returns {{epoch: number, release: number[], pre?: number[], post?: number, dev?: number, local?: string[]}|undefined}
 *   The parts, or undefined when the text is not a PEP 440 version
 */
export function parsePep440Version(text) {
  if (typeof text !== "string" || text.length > MAX_VERSION_LENGTH) {
    return undefined;
  }
  const match = VERSION_PATTERN.exec(text.trim().toLowerCase());
  if (!match) {
    return undefined;
  }
  const isPost = match[5] !== undefined || match[6] !== undefined;
  return {
    epoch: Number(match[1] || 0),
    release: match[2].split(".").map(Number),
    pre: match[3]
      ? [PRE_RELEASE_RANK[match[3]], Number(match[4] || 0)]
      : undefined,
    post: isPost ? Number(match[5] || match[7] || 0) : undefined,
    dev: match[8] ? Number(match[9] || 0) : undefined,
    local: match[10]?.split(/[-_.]/),
  };
}

function compareReleases(left, right) {
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i++) {
    const difference = (left[i] || 0) - (right[i] || 0);
    if (difference) {
      return Math.sign(difference);
    }
  }
  return 0;
}

// Where a version without a pre-release sorts: a development release of the
// final version comes before its pre-releases, every other one after them.
function preReleaseKey(version) {
  if (version.pre) {
    return version.pre;
  }
  return version.dev !== undefined && version.post === undefined
    ? [Number.NEGATIVE_INFINITY, 0]
    : [Number.POSITIVE_INFINITY, 0];
}

function compareLocals(left, right) {
  if (!left || !right) {
    return Number(Boolean(left)) - Number(Boolean(right));
  }
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    if (left[i] === undefined || right[i] === undefined) {
      return left[i] === undefined ? -1 : 1;
    }
    if (left[i] === right[i]) {
      continue;
    }
    const leftIsNumber = /^\d+$/.test(left[i]);
    const rightIsNumber = /^\d+$/.test(right[i]);
    if (leftIsNumber !== rightIsNumber) {
      return leftIsNumber ? 1 : -1;
    }
    const order = leftIsNumber
      ? Math.sign(Number(left[i]) - Number(right[i]))
      : left[i] < right[i]
        ? -1
        : 1;
    if (order) {
      return order;
    }
  }
  return 0;
}

/**
 * Compare two parsed PEP 440 versions.
 *
 * @param {Object} left Version from {@link parsePep440Version}
 * @param {Object} right Version from {@link parsePep440Version}
 * @returns {number} -1, 0 or 1
 */
export function comparePep440Versions(left, right) {
  const leftPre = preReleaseKey(left);
  const rightPre = preReleaseKey(right);
  const compare = (a, b) => (a === b ? 0 : a < b ? -1 : 1);
  return (
    compare(left.epoch, right.epoch) ||
    compareReleases(left.release, right.release) ||
    compare(leftPre[0], rightPre[0]) ||
    compare(leftPre[1], rightPre[1]) ||
    compare(left.post ?? -1, right.post ?? -1) ||
    compare(
      left.dev ?? Number.POSITIVE_INFINITY,
      right.dev ?? Number.POSITIVE_INFINITY,
    ) ||
    compareLocals(left.local, right.local)
  );
}

function hasReleasePrefix(version, epoch, prefix) {
  return (
    version.epoch === epoch &&
    prefix.every((segment, i) => (version.release[i] || 0) === segment)
  );
}

// The first release after every release that starts with `prefix`.
function nextRelease(prefix) {
  return [...prefix.slice(0, -1), prefix.at(-1) + 1];
}

/**
 * Whether a version satisfies one clause, such as `>=1.2`, `==1.*`, `~=2.1`
 * or, in the syntax of poetry, `^1.2`, `~1.2` and a bare `1.2`.
 *
 * @param {Object} version Version from {@link parsePep440Version}
 * @param {string} versionText The version as it is written
 * @param {string} clause One clause of a constraint
 * @returns {boolean|undefined} undefined when the clause cannot be read
 */
function satisfiesClause(version, versionText, clause) {
  if (clause === "*") {
    return true;
  }
  const match = CLAUSE_PATTERN.exec(clause);
  if (!match) {
    return undefined;
  }
  const operator = !match[1] || match[1] === "=" ? "==" : match[1];
  if (operator === "===") {
    return versionText.toLowerCase() === match[2].toLowerCase();
  }
  if (match[2].endsWith(".*")) {
    const wildcard = parsePep440Version(match[2].slice(0, -2));
    if (!wildcard || !["==", "!="].includes(operator)) {
      return undefined;
    }
    return (
      hasReleasePrefix(version, wildcard.epoch, wildcard.release) ===
      (operator === "==")
    );
  }
  const stated = parsePep440Version(match[2]);
  if (!stated) {
    return undefined;
  }
  // A local label only counts when the clause names one.
  const candidate = stated.local ? version : { ...version, local: undefined };
  const order = comparePep440Versions(candidate, stated);
  switch (operator) {
    case "==":
      return order === 0;
    case "!=":
      return order !== 0;
    case ">=":
      return order >= 0;
    case "<=":
      return order <= 0;
    case ">":
      // `>1.7` does not admit 1.7.post1.
      return (
        order > 0 &&
        (stated.post !== undefined ||
          version.post === undefined ||
          comparePep440Versions(
            { ...stated, local: undefined },
            { ...version, post: undefined, dev: undefined, local: undefined },
          ) !== 0)
      );
    case "<":
      // `<1.7` does not admit 1.7rc1 or 1.7.dev1.
      return (
        order < 0 &&
        (stated.pre !== undefined ||
          stated.dev !== undefined ||
          comparePep440Versions(candidate, { ...stated, dev: 0 }) < 0)
      );
    case "~=":
      return stated.release.length < 2
        ? undefined
        : order >= 0 &&
            hasReleasePrefix(
              version,
              stated.epoch,
              stated.release.slice(0, -1),
            );
    default: {
      // `^` keeps the first segment that is not zero, `~` the minor version.
      const firstNonZero = stated.release.findIndex((segment) => segment > 0);
      const kept =
        operator === "~"
          ? Math.min(stated.release.length, 2)
          : firstNonZero === -1
            ? stated.release.length
            : firstNonZero + 1;
      return (
        order >= 0 &&
        version.epoch === stated.epoch &&
        compareReleases(
          version.release,
          nextRelease(stated.release.slice(0, kept)),
        ) < 0
      );
    }
  }
}

/**
 * Whether a version satisfies a constraint: clauses joined by commas, with
 * alternatives separated by `||` as poetry writes them.
 *
 * @param {string} version Version
 * @param {string} constraint Constraint. An empty one admits every version
 * @returns {boolean|undefined} undefined when the version, or a clause the
 *   answer depends on, cannot be read
 */
export function satisfiesPep440Constraint(version, constraint) {
  if (
    typeof constraint !== "string" ||
    constraint.length > MAX_CONSTRAINT_LENGTH
  ) {
    return undefined;
  }
  if (!constraint.trim()) {
    return true;
  }
  const parsed = parsePep440Version(version);
  if (!parsed) {
    return undefined;
  }
  let result = false;
  for (const alternative of constraint.split("||")) {
    const answers = alternative
      .split(",")
      .map((clause) => clause.trim())
      .filter(Boolean)
      .map((clause) => satisfiesClause(parsed, version.trim(), clause));
    if (answers.every((answer) => answer === true)) {
      return true;
    }
    if (!answers.includes(false)) {
      result = undefined;
    }
  }
  return result;
}
