/**
 * The globs of `GOPRIVATE`, `GONOPROXY` and `GONOSUMDB`, matched the way the
 * go command does.
 */

/**
 * Match one path element of a Go module pattern against one element of a
 * module path, the way Go's `path.Match` does: `*` and `?` do not cross a `/`,
 * and a bracketed character class is allowed.
 *
 * @param {string} pattern One pattern element
 * @param {string} name One module path element
 * @returns {boolean}
 */
function matchGoPathElement(pattern, name) {
  let p = 0;
  let n = 0;
  let starP = -1;
  let starN = -1;
  while (n < name.length) {
    if (p < pattern.length) {
      const c = pattern[p];
      if (c === "*") {
        starP = p;
        starN = n;
        p++;
        continue;
      }
      if (c === "?") {
        p++;
        n++;
        continue;
      }
      if (c === "[") {
        let i = p + 1;
        let negate = false;
        if (i < pattern.length && "^".indexOf(pattern[i]) > -1) {
          negate = pattern[i] === "^";
          i++;
        }
        let matched = false;
        let first = true;
        while (i < pattern.length && (first || pattern[i] !== "]")) {
          first = false;
          let lo = pattern[i];
          if (lo === "\\" && i + 1 < pattern.length) {
            i++;
            lo = pattern[i];
          }
          let hi = lo;
          if (
            i + 2 < pattern.length &&
            pattern[i + 1] === "-" &&
            pattern[i + 2] !== "]"
          ) {
            hi = pattern[i + 2];
            i += 2;
          }
          if (name[n] >= lo && name[n] <= hi) {
            matched = true;
          }
          i++;
        }
        if (i < pattern.length && pattern[i] === "]") {
          if (matched !== negate) {
            p = i + 1;
            n++;
            continue;
          }
        } else {
          // An unterminated class matches nothing rather than silently
          // swallowing the rest of the pattern.
          return false;
        }
      } else if (c === "\\" && p + 1 < pattern.length) {
        if (pattern[p + 1] === name[n]) {
          p += 2;
          n++;
          continue;
        }
      } else if (c === name[n]) {
        p++;
        n++;
        continue;
      }
    }
    if (starP !== -1) {
      p = starP + 1;
      starN++;
      n = starN;
      continue;
    }
    return false;
  }
  while (p < pattern.length && pattern[p] === "*") {
    p++;
  }
  return p === pattern.length;
}

/**
 * Whether one glob covers a module. Like Go's `module.MatchPrefixPatterns`, a
 * glob with N path elements is matched against the first N elements of the
 * module path, so `example.com/org` covers `example.com/org/tool` and not
 * `example.com/orgs`.
 *
 * @param {string} glob One entry of the comma-separated list
 * @param {string} modulePath Full module path
 * @returns {boolean}
 */
export function matchesGoPrivateGlob(glob, modulePath) {
  const trimmed = glob.trim();
  const text = trimmed.endsWith("/") ? trimmed.slice(0, -1) : trimmed;
  if (!text) {
    return false;
  }
  const globParts = text.split("/");
  const parts = modulePath.split("/");
  return (
    globParts.length <= parts.length &&
    globParts.every((part, i) => matchGoPathElement(part, parts[i]))
  );
}
