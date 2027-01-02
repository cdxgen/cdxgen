// The structure of a masked Python or JavaScript/TypeScript source: its
// brackets, its blocks and the variables each block declares. The resolver of
// model names reads scope and assignment order from here. Everything works on
// the skeleton view of aiSourceMask.js, where strings and comments are blank.
// The text comes from the scanned project and may be hostile, so no walk may
// read the same stretch of it once per caller: a walk has a limit, steps over
// what was read before, or keeps its answer.

// Longest expression read, in characters outside nested brackets.
const MAX_EXPRESSION_STEPS = 4000;
// Deepest nesting of blocks or brackets that is followed.
const MAX_NESTING = 200;
// Characters all expressions of one file may take to read, for each character
// of the file. Real sources stay far below it.
const EXPRESSION_STEPS_PER_CHARACTER = 12;
// Most branches, and most assignments, that are collected for one name.
const MAX_ARMS = 64;
const MAX_DEFINITIONS = 32;
// Most assignments that one use is given when every branch makes one.
const MAX_FOUND = 256;
// Most scopes of a JavaScript source. Each one takes several hundred bytes of
// memory, and a file of the largest size read can open millions of them.
const MAX_SCOPES = 1_000_000;
// Characters read backwards from a brace to find what opens it.
const MAX_HEADER_CHARS = 300;
// Blanks and string contents up to this length are read again for each caller.
// Where a longer one ends is looked up.
const MAX_SHORT_RUN = 32;

const IDENTIFIER_START = /[A-Za-z_$]/u;
const IDENTIFIER_CHAR = /[\w$]/u;
const BLANK = /\s/u;
const IDENTIFIER_AT = /[A-Za-z_$][\w$]*/uy;

const PYTHON_CHAIN_STARTERS = new Map([
  ["if", "arm"],
  ["for", "loop"],
  ["while", "loop"],
  ["try", "arm"],
]);
const PYTHON_CHAIN_FOLLOWERS = new Set(["elif", "else", "except"]);

// How many of the sorted offsets are below an offset.
const countBelow = (offsets, offset) => {
  let low = 0;
  let high = offsets.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (offsets[middle] < offset) {
      low = middle + 1;
    } else {
      high = middle;
    }
  }
  return low;
};

/**
 * Finds the ends of the runs of more than MAX_SHORT_RUN blanks in a text. They
 * are read once, at the first question.
 *
 * @param {number} length Length of the text
 * @param {(index: number) => boolean} isInRun Whether the character at an
 *   offset belongs to a run
 * @returns {(index: number) => number[]} Start and end of the run that holds
 *   an offset, which has to be inside a long run
 */
const createRunFinder = (length, isInRun) => {
  let starts;
  let ends;
  const readRuns = () => {
    starts = [];
    ends = [];
    // A long run holds at least one of the offsets looked at.
    for (let index = MAX_SHORT_RUN; index < length; ) {
      let end = index;
      if (isInRun(index)) {
        let start = index;
        while (start > 0 && isInRun(start - 1)) {
          start -= 1;
        }
        while (end < length && isInRun(end)) {
          end += 1;
        }
        if (end - start > MAX_SHORT_RUN) {
          starts.push(start);
          ends.push(end);
        }
      }
      index = end + MAX_SHORT_RUN + 1;
    }
  };
  return (index) => {
    if (!starts) {
      readRuns();
    }
    const run = countBelow(starts, index + 1) - 1;
    return [starts[run], ends[run]];
  };
};

/**
 * Create the structure index of a masked source. The brackets are read at
 * once; the blocks and variables are built on first use.
 *
 * @param {{code: string, skeleton: string}} masked Views from maskSource
 * @param {"python"|"javascript"} language Language of the source
 * @returns {Object} Index with the readers used by the model reference resolver
 */
export const createSourceStructure = (masked, language) => {
  const { skeleton } = masked;
  const length = skeleton.length;
  const python = language === "python";

  // ---------------------------------------------------------------------------
  // Brackets and expressions
  // ---------------------------------------------------------------------------

  // Offset of the matching bracket plus one, or zero where there is none.
  const partners = new Int32Array(length);
  const opens = [];
  const openParents = [];
  const closes = [];
  const pairBrackets = () => {
    const stack = [];
    const closers = new Map([
      [")", "("],
      ["]", "["],
      ["}", "{"],
    ]);
    for (let index = 0; index < length; index += 1) {
      const char = skeleton[index];
      if (char === "(" || char === "[" || char === "{") {
        openParents.push(stack.length ? stack.at(-1) : -1);
        stack.push(opens.length);
        opens.push(index);
      } else if (char === ")" || char === "]" || char === "}") {
        const open = stack.length ? opens[stack.at(-1)] : -1;
        if (open >= 0 && skeleton[open] === closers.get(char)) {
          partners[open] = index + 1;
          partners[index] = open + 1;
          closes.push(index);
          stack.pop();
        }
      }
    }
  };
  pairBrackets();

  const partnerOf = (index) => partners[index] - 1;

  const isBlank = (index) => {
    const code = skeleton.charCodeAt(index);
    return (
      code === 32 ||
      (code >= 9 && code <= 13) ||
      (code > 127 && BLANK.test(skeleton[index]))
    );
  };
  const isSpace = (index) => skeleton[index] !== "\n" && isBlank(index);
  const blankRunAt = createRunFinder(length, isBlank);
  const spaceRunAt = createRunFinder(length, isSpace);

  const skipBlanks = (index, end = length) => {
    const limit = Math.min(end, index + MAX_SHORT_RUN);
    while (index < limit && isBlank(index)) {
      index += 1;
    }
    return index === limit && index < end && isBlank(index)
      ? Math.min(blankRunAt(index)[1], end)
      : index;
  };

  // Like skipBlanks, but stops at a line break.
  const skipSpaces = (index) => {
    const limit = index + MAX_SHORT_RUN;
    while (index < limit && isSpace(index)) {
      index += 1;
    }
    return index === limit && isSpace(index) ? spaceRunAt(index)[1] : index;
  };

  // Offset of the last non-blank character at or before an offset, or -1.
  const previousCode = (index) => {
    const limit = index - MAX_SHORT_RUN;
    while (index > limit && index >= 0 && isBlank(index)) {
      index -= 1;
    }
    return index === limit && isBlank(index) ? blankRunAt(index)[0] - 1 : index;
  };

  // The word that ends at an offset.
  const wordEndingAt = (index) => {
    let start = index;
    while (start >= 0 && IDENTIFIER_CHAR.test(skeleton[start])) {
      start -= 1;
    }
    return { start: start + 1, word: skeleton.slice(start + 1, index + 1) };
  };

  const identifierAt = (index) => {
    IDENTIFIER_AT.lastIndex = index;
    return IDENTIFIER_AT.exec(skeleton)?.[0];
  };

  // The innermost bracket that is open at an offset, or -1. It is the last
  // one that opened, or the one around the last one that closed.
  const enclosingOpen = (offset) => {
    const open = opens[countBelow(opens, offset) - 1] ?? -1;
    const close = closes[countBelow(closes, offset) - 1] ?? -1;
    if (close < open || close < 0) {
      return open;
    }
    return opens[openParents[countBelow(opens, partnerOf(close))]] ?? -1;
  };

  const readStringEnd = (index) => {
    const quote = skeleton[index];
    const triple = python && skeleton.startsWith(quote.repeat(3), index);
    if (triple) {
      const close = skeleton.indexOf(quote.repeat(3), index + 3);
      return close === -1 ? length : close + 3;
    }
    let cursor = index + 1;
    while (cursor < length && skeleton[cursor] !== quote) {
      if (skeleton[cursor] === "\n" && quote !== "`") {
        return cursor;
      }
      cursor += 1;
    }
    return Math.min(cursor + 1, length);
  };

  const longStringEnds = new Map();
  // Offset just past the string literal that opens at an offset. The contents
  // are blank, so the next quote of the same kind closes it.
  const stringEnd = (index) => {
    const known = longStringEnds.get(index);
    if (known !== undefined) {
      return known;
    }
    const end = readStringEnd(index);
    if (end - index > MAX_SHORT_RUN) {
      longStringEnds.set(index, end);
    }
    return end;
  };

  // Whether a JavaScript expression goes on after the line break at an
  // offset, by the last character before it and the first one after it.
  const continuesAfterLine = (index, next) => {
    const before = skeleton[previousCode(index)] || "";
    if ("=+-*/%&|^?:,.<>!~".includes(before)) {
      return true;
    }
    return (
      "=.?:+-*/%&|^,<>([".includes(skeleton[next] || " ") ||
      /^(?:as|satisfies)\s/u.test(skeleton.slice(next, next + 10))
    );
  };

  const maxExpressionSteps =
    MAX_EXPRESSION_STEPS * 100 + length * EXPRESSION_STEPS_PER_CHARACTER;
  let expressionSteps = 0;

  /**
   * Find the end of the expression that starts at an offset: the comma,
   * semicolon, closing bracket or line end that follows it.
   *
   * @param {number} start Offset of the expression
   * @param {{ bracketed?: boolean, colon?: boolean }} [mode] `bracketed` when
   *   line breaks do not end the expression, `colon` when a colon does
   * @returns {number} Offset after the expression, or -1 when it is too long
   */
  const expressionEnd = (start, mode = {}) => {
    let index = start;
    // Whether the last character that is not blank is a backslash.
    let continued = false;
    for (let steps = 0; steps < MAX_EXPRESSION_STEPS; steps += 1) {
      expressionSteps += 1;
      if (expressionSteps > maxExpressionSteps) {
        return -1;
      }
      if (index >= length) {
        return length;
      }
      const char = skeleton[index];
      if (!isBlank(index)) {
        continued = char === "\\";
      }
      if (char === "(" || char === "[" || char === "{") {
        const close = partnerOf(index);
        if (close < 0) {
          return -1;
        }
        index = close + 1;
      } else if (
        char === ")" ||
        char === "]" ||
        char === "}" ||
        char === "," ||
        char === ";" ||
        (mode.colon && char === ":")
      ) {
        return index;
      } else if (char === '"' || char === "'" || char === "`") {
        index = stringEnd(index);
      } else if (char === "\n" && !mode.bracketed) {
        if (python) {
          if (!continued) {
            return index;
          }
          index += 1;
        } else {
          const next = skipBlanks(index);
          if (next > start && previousCode(index) >= start) {
            if (!continuesAfterLine(index, next)) {
              return index;
            }
          }
          index = Math.max(next, index + 1);
        }
      } else if (isBlank(index)) {
        index = skipSpaces(index + 1);
      } else {
        index += 1;
      }
    }
    return -1;
  };

  // Split the contents of a bracket at its commas.
  const splitItems = (open) => {
    const close = partnerOf(open);
    const items = [];
    if (close < 0) {
      return items;
    }
    let start = open + 1;
    let index = start;
    while (index < close) {
      const char = skeleton[index];
      if (char === "(" || char === "[" || char === "{") {
        index = Math.max(partnerOf(index), index) + 1;
      } else if (char === ",") {
        items.push({ end: index, start: skipBlanks(start, index) });
        index += 1;
        start = index;
      } else {
        index += 1;
      }
    }
    items.push({ end: close, start: skipBlanks(start, close) });
    return items.filter((item) => item.start < item.end);
  };

  // ---------------------------------------------------------------------------
  // Blocks and variables
  // ---------------------------------------------------------------------------

  const blocks = [];
  const createBlock = (kind, start, end, parent, details = {}) => {
    const block = {
      end,
      instance: undefined,
      kind,
      name: undefined,
      parent,
      start,
      variables: undefined,
      ...details,
    };
    block.chain ??= {
      arms: [],
      // Code that always runs: a `with` body, a `try` without handlers.
      exhaustive: kind === "plain",
      start: details.headerStart ?? start,
    };
    block.chain.arms.push(block);
    blocks.push(block);
    return block;
  };
  const moduleBlock = createBlock("module", -1, length + 1, undefined);

  const addDefinition = (holder, name, definition) => {
    let definitions = holder.get(name);
    if (!definitions) {
      definitions = [];
      holder.set(name, definitions);
    }
    const last = definitions.at(-1);
    if (last && last.index > definition.index) {
      definitions.unsorted = true;
    }
    definitions.push(definition);
  };
  const declare = (scope, name, definition) => {
    scope.variables ??= new Map();
    addDefinition(scope.variables, name, definition);
  };
  const sorted = (definitions) => {
    if (definitions.unsorted) {
      definitions.sort((a, b) => a.index - b.index);
      definitions.unsorted = false;
    }
    return definitions;
  };

  const nearest = (block, kinds) => {
    let current = block;
    for (let depth = 0; current && depth < MAX_NESTING; depth += 1) {
      if (kinds.includes(current.kind)) {
        return current;
      }
      current = current.parent;
    }
    return undefined;
  };
  const functionScopeOf = (block) =>
    nearest(block, ["function", "module"]) ?? moduleBlock;
  const classOf = (block) => nearest(block, ["class"]);

  // The innermost block that holds an offset.
  const blockAt = (offset) => {
    let low = 0;
    let high = blocks.length - 1;
    while (low < high) {
      const middle = (low + high + 1) >> 1;
      if (blocks[middle].start <= offset) {
        low = middle;
      } else {
        high = middle - 1;
      }
    }
    let block = blocks[low];
    for (let depth = 0; depth < MAX_NESTING; depth += 1) {
      if (!block.parent || block.end > offset) {
        return block;
      }
      block = block.parent;
    }
    return moduleBlock;
  };

  const declareInstance = (block, name, definition) => {
    const owner = classOf(block);
    if (owner) {
      owner.instance ??= new Map();
      addDefinition(owner.instance, name, definition);
    }
  };

  // Record an assignment to `name`, `self.name`, `name.key` or `name["key"]`.
  const assignTo = (start, end, definition, scopeFor) => {
    const name = identifierAt(start);
    if (!name) {
      return;
    }
    let after = skipBlanks(start + name.length, end);
    if (after >= end) {
      declare(scopeFor(name, definition.block), name, definition);
      return;
    }
    let key;
    if (skeleton[after] === ".") {
      after = skipBlanks(after + 1, end);
      if (skeleton[after] === "#") {
        after += 1;
      }
      key = identifierAt(after);
      after += key?.length ?? 0;
    } else if (skeleton[after] === "[" && partnerOf(after) > after) {
      key = masked.code
        .slice(after + 1, partnerOf(after))
        .trim()
        .match(/^(["'`])([\w-]{1,80})\1$/u)?.[2];
      after = partnerOf(after) + 1;
    }
    if (!key || skipBlanks(after, end) < end) {
      return;
    }
    if (name === "self" || name === "cls" || name === "this") {
      declareInstance(definition.block, key, definition);
    } else {
      declare(scopeFor(name, definition.block), `${name}.${key}`, definition);
    }
  };

  // --- Python ----------------------------------------------------------------

  const pythonScopeFor = (name, block) => {
    block.scope ??= nearest(block, ["function", "class", "module"]);
    const { scope } = block;
    return !scope || scope.globals?.has(name) ? moduleBlock : scope;
  };

  // Read one logical line, with the places of its top-level colon, equals
  // signs and semicolons.
  const readPythonLine = (start) => {
    const line = { colon: -1, end: length, equals: [], semicolons: [] };
    // Whether the last character that is not blank is a backslash.
    let continued = false;
    let index = start;
    while (index < length) {
      const char = skeleton[index];
      if (!isBlank(index)) {
        continued = char === "\\";
      }
      if (char === "(" || char === "[" || char === "{") {
        index = Math.max(partnerOf(index), index) + 1;
      } else if (char === '"' || char === "'") {
        index = stringEnd(index);
      } else if (char === "\n") {
        if (!continued) {
          line.end = index;
          return line;
        }
        index += 1;
      } else if (char === ":" && skeleton[index + 1] === "=") {
        index += 2;
      } else if (char === "=" && skeleton[index + 1] === "=") {
        index += 2;
      } else {
        if (char === ":" && line.colon === -1) {
          line.colon = index;
        } else if (char === ";") {
          line.semicolons.push(index);
        } else if (char === "=" && !/[<>!]/u.test(skeleton[index - 1])) {
          line.equals.push(index);
        }
        index += 1;
      }
    }
    return line;
  };

  const declarePythonTargets = (start, end, value, block) => {
    const first = skipBlanks(start, end);
    const bracketed =
      /[([]/u.test(skeleton[first] || "") &&
      previousCode(end - 1) === partnerOf(first);
    const items = bracketed ? splitItems(first) : [];
    if (!bracketed) {
      let cursor = first;
      while (cursor < end) {
        const itemEnd = Math.min(
          Math.max(expressionEnd(cursor), cursor + 1),
          end,
        );
        items.push({ end: itemEnd, start: skipBlanks(cursor, itemEnd) });
        if (items.length > MAX_ARMS) {
          return;
        }
        cursor = itemEnd + 1;
      }
    }
    const index = value?.[1] ?? end;
    const unpacks = bracketed || items.length > 1 || skeleton[end - 1] === ",";
    for (const [position, item] of items.entries()) {
      assignTo(
        item.start,
        previousCode(item.end - 1) + 1,
        { block, index, pick: unpacks ? position : undefined, value },
        pythonScopeFor,
      );
    }
  };

  // `equals` holds the equals signs of the statement.
  const readPythonAssignment = (start, end, equals, colon, block) => {
    if (!equals.length) {
      return;
    }
    const first = equals[0];
    const operator = skeleton[first - 1];
    if ("+-*/%&|^@".includes(operator) || /[<>]/u.test(operator)) {
      let targetEnd = first - 1;
      while (/[+\-*/%&|^@<>]/u.test(skeleton[targetEnd - 1])) {
        targetEnd -= 1;
      }
      declarePythonTargets(start, targetEnd, undefined, block);
      return;
    }
    const typed = colon > start && colon < first;
    // Every part between two equals signs is a target as long as it looks
    // like one, so a keyword default of a lambda stays part of the value.
    let last = first;
    const targets = [[start, typed ? colon : first]];
    for (const at of typed ? [] : equals.slice(1, MAX_ARMS)) {
      const target = skeleton.slice(last + 1, at).trimStart();
      if (
        !/^[\w.,()[\]\s]{0,200}$/u.test(target) ||
        /\blambda\b/u.test(target)
      ) {
        break;
      }
      targets.push([last + 1, at]);
      last = at;
    }
    for (const [from, to] of targets) {
      declarePythonTargets(from, to, [last + 1, end], block);
    }
  };

  // Declare the parameters between two offsets on a function block.
  const declarePythonParameters = (block, items) => {
    for (const [position, item] of items.entries()) {
      let { start } = item;
      while (skeleton[start] === "*") {
        start += 1;
      }
      const name = identifierAt(start);
      if (!name) {
        continue;
      }
      let equals = start + name.length;
      while (equals < item.end && skeleton[equals] !== "=") {
        const close = partnerOf(equals);
        equals = Math.max(close, equals) + 1;
      }
      declare(block, name, {
        block,
        index: block.start,
        name,
        parameter: true,
        position: start === item.start ? position : undefined,
        type: [start + name.length, Math.min(equals, item.end)],
        value: equals < item.end ? [equals + 1, item.end] : undefined,
      });
    }
  };

  // Declare names a block gives no value of its own: what `with` and `except`
  // bind, and the targets of a loop over the expression `iterated`.
  const declareBoundNames = (text, block, scope, iterated) => {
    const names = [...text.matchAll(/[A-Za-z_]\w*/gu)];
    for (const match of names) {
      declare(scope, match[0], {
        block,
        index: block.start,
        iterated: names.length === 1 ? iterated : undefined,
      });
    }
  };

  // The decorators above the next definition, as the offsets of their `@`.
  let pendingDecorators = [];

  const openPythonBlock = (word, start, line, parent, indent) => {
    const lastChain = parent.lastChild?.chain;
    const inline = skipBlanks(line.colon + 1, line.end) < line.end;
    const details = { headerStart: start, indent };
    const end = inline ? line.end : length;
    const blockStart = line.colon + 1;
    const header = skeleton.slice(
      start,
      Math.min(line.colon, start + MAX_HEADER_CHARS),
    );
    let block;
    if (word === "def" || word === "class") {
      const named = header.match(/^(?:async\s+)?(?:def|class)\s+(\w+)/u);
      const paren = skeleton.slice(start, line.colon).indexOf("(");
      const open = paren === -1 ? -1 : start + paren;
      const items = open === -1 ? [] : splitItems(open);
      block = createBlock(
        word === "def" ? "function" : "class",
        blockStart,
        end,
        parent,
        { ...details, name: named?.[1], parametersOpen: open },
      );
      if (word === "def") {
        block.decorators = pendingDecorators;
        block.returns = masked.code.slice(
          open === -1 ? line.colon : Math.max(partnerOf(open), start) + 1,
          line.colon,
        );
        declarePythonParameters(block, items);
      } else {
        block.bases = items.map((item) => skeleton.slice(item.start, item.end));
      }
      if (named) {
        declare(pythonScopeFor(named[1], parent), named[1], {
          block: parent,
          index: blockStart,
          body: word === "def" ? block : undefined,
          owner: word === "class" ? block : undefined,
        });
      }
    } else if (word === "with" || word === "finally" || word === "match") {
      block = createBlock("plain", blockStart, end, parent, details);
    } else if (word === "case") {
      const chain =
        parent.lastChild?.kind === "arm" ? parent.lastChild.chain : undefined;
      block = createBlock("arm", blockStart, end, parent, {
        ...details,
        chain,
      });
      if (/^case\s+_\s*$/u.test(header)) {
        block.chain.exhaustive = true;
      }
    } else if (PYTHON_CHAIN_FOLLOWERS.has(word) && lastChain) {
      if (word !== "elif" && parent.lastChild.kind !== "loop") {
        lastChain.exhaustive = true;
      }
      block = createBlock(
        parent.lastChild.kind === "loop" ? "loop" : "arm",
        blockStart,
        end,
        parent,
        { ...details, chain: lastChain },
      );
    } else {
      block = createBlock(
        PYTHON_CHAIN_STARTERS.get(word) ?? "arm",
        blockStart,
        end,
        parent,
        details,
      );
      if (word === "try") {
        block.chain.exhaustive = true;
      }
    }
    const scope = pythonScopeFor("", parent);
    if (word === "for") {
      const from = header.match(/^(?:async\s+)?for\s+/u)?.[0].length ?? 0;
      const names = header.slice(from);
      const until = names.search(/\sin\s/u);
      if (from && until !== -1) {
        declareBoundNames(names.slice(0, until), block, scope, [
          start + from + until + 4,
          line.colon,
        ]);
      }
    } else if (word === "with" || word === "except") {
      for (const match of header.matchAll(/\sas\s+\(?(\w+)/gu)) {
        declareBoundNames(match[1], block, scope);
      }
    }
    parent.lastChild = block;
    return { block, inline };
  };

  const PYTHON_HEADER =
    /(?:async\s+)?(def|class|if|elif|else|for|while|try|except|finally|with|match|case)\b/uy;

  const readPythonStatements = (start, line, block) => {
    const { equals } = line;
    let from = start;
    let nextEquals = 0;
    for (const end of [...line.semicolons, line.end]) {
      if (end <= from) {
        continue;
      }
      const statement = skipBlanks(from, end);
      while (equals[nextEquals] <= statement) {
        nextEquals += 1;
      }
      const firstEquals = nextEquals;
      while (equals[nextEquals] < end) {
        nextEquals += 1;
      }
      const globals = skeleton.startsWith("global ", statement)
        ? skeleton.slice(statement + 7, end).match(/\w+/gu)
        : undefined;
      if (globals) {
        const scope = functionScopeOf(block);
        scope.globals ??= new Set();
        for (const name of globals) {
          scope.globals.add(name);
        }
      } else {
        readPythonAssignment(
          statement,
          end,
          equals.slice(firstEquals, nextEquals),
          line.colon,
          block,
        );
      }
      from = end + 1;
    }
  };

  // Offsets of the blanks in front of every `if` and `for`.
  let clauses;

  // The iterated expression of a comprehension, up to its next clause.
  const comprehensionSource = (start, end) => {
    const stop = expressionEnd(start, { bracketed: true });
    if (stop < 0) {
      return undefined;
    }
    clauses ??= Array.from(
      skeleton.matchAll(/\s(?:if|for)(?=\s)/gu),
      (match) => match.index,
    );
    const clause = clauses[countBelow(clauses, start)];
    return [start, clause < Math.min(stop, end) ? clause : stop];
  };

  const addComprehensions = (pending) => {
    let loop = -1;
    for (const match of skeleton.matchAll(/(?<![\w.])for(?=\s)|\sin(?=\s)/gu)) {
      if (match[0] === "for") {
        loop = match.index;
        continue;
      }
      if (loop < 0) {
        continue;
      }
      const names = skeleton.slice(loop + 3, match.index).trim();
      const open = enclosingOpen(loop);
      loop = -1;
      if (
        /^[\w\s,()]{1,200}$/u.test(names) &&
        open >= 0 &&
        partnerOf(open) > open
      ) {
        pending.push({
          end: partnerOf(open),
          kind: "comprehension",
          iterated: comprehensionSource(match.index + 4, partnerOf(open)),
          names,
          start: open + 1,
        });
      }
    }
  };

  // Scopes that are expressions: comprehensions and lambdas.
  const addPythonExpressionScopes = (pending) => {
    addComprehensions(pending);
    for (const match of skeleton.matchAll(/(?<![\w.])lambda\b/gu)) {
      const from = match.index + 6;
      const items = [];
      let cursor = skipBlanks(from);
      while (items.length < MAX_ARMS) {
        const end = expressionEnd(cursor, { bracketed: true, colon: true });
        if (end < 0) {
          break;
        }
        items.push({ end, start: cursor });
        cursor = skipBlanks(end + 1);
        if (skeleton[end] !== ",") {
          break;
        }
      }
      const colon = items.at(-1)?.end ?? -1;
      const end =
        skeleton[colon] === ":"
          ? expressionEnd(colon + 1, { bracketed: enclosingOpen(colon) >= 0 })
          : -1;
      if (end > colon) {
        pending.push({
          end,
          items: items.filter((item) => item.start < item.end),
          kind: "function",
          start: colon + 1,
        });
      }
    }
  };

  const buildPython = () => {
    const stack = [moduleBlock];
    moduleBlock.indent = -1;
    let position = 0;
    while (position < length) {
      const start = skipSpaces(position);
      if (start >= length || skeleton[start] === "\n") {
        position = start + 1;
        continue;
      }
      const indent = start - position;
      while (stack.length > 1 && indent <= stack.at(-1).indent) {
        stack.pop().end = position;
      }
      const line = readPythonLine(start);
      PYTHON_HEADER.lastIndex = start;
      const word = PYTHON_HEADER.exec(skeleton)?.[1];
      const isHeader =
        word && line.colon > start && !(line.equals[0] < line.colon);
      if (isHeader) {
        const { block, inline } = openPythonBlock(
          word,
          start,
          line,
          stack.at(-1),
          indent,
        );
        if (inline) {
          readPythonStatements(line.colon + 1, { ...line, colon: -1 }, block);
        } else {
          stack.push(block);
        }
      } else {
        readPythonStatements(start, line, stack.at(-1));
      }
      if (skeleton[start] !== "@") {
        pendingDecorators = [];
      } else if (pendingDecorators.length < MAX_DEFINITIONS) {
        pendingDecorators.push(start);
      }
      position = line.end + 1;
    }
    const pending = [];
    addPythonExpressionScopes(pending);
    insertScopes(pending);
    for (const entry of pending) {
      if (entry.names) {
        declareBoundNames(
          entry.names,
          entry.block,
          entry.block,
          entry.iterated,
        );
      } else {
        declarePythonParameters(entry.block, entry.items);
      }
    }
    for (const match of skeleton.matchAll(/(?<![\w.])([A-Za-z_]\w*)\s*:=/gu)) {
      const from = match.index + match[0].length;
      const end = expressionEnd(from, {
        bracketed: enclosingOpen(match.index) >= 0,
        colon: true,
      });
      if (end > from) {
        const block = blockAt(match.index);
        declare(pythonScopeFor(match[1], block), match[1], {
          block,
          index: end,
          value: [from, end],
        });
      }
    }
  };

  // --- JavaScript ------------------------------------------------------------

  // Add blocks that were found out of order and link every block to its
  // parent again. Scopes nest, because each one is a bracket or a part of it.
  const insertScopes = (pending) => {
    for (const entry of pending) {
      entry.block = createBlock(
        entry.kind,
        entry.start,
        entry.end,
        undefined,
        entry.details,
      );
    }
    blocks.sort((a, b) => a.start - b.start || b.end - a.end);
    const stack = [];
    for (const block of blocks) {
      while (stack.length && stack.at(-1).end <= block.start) {
        stack.pop();
      }
      if (block !== moduleBlock) {
        block.parent = stack.at(-1) ?? moduleBlock;
      }
      stack.push(block);
    }
  };

  // The parenthesis of the parameters in front of an arrow or a function
  // body that has a return type, as in `(a: A): Promise<B> {`.
  const parametersBeforeReturnType = (index) => {
    const limit = Math.max(0, index - MAX_HEADER_CHARS);
    for (let cursor = index; cursor >= limit; cursor -= 1) {
      const char = skeleton[cursor];
      if (char === ";" || char === "{" || char === "}" || char === "=") {
        return -1;
      }
      if (char === ")") {
        const next = skipBlanks(cursor + 1);
        return skeleton[next] === ":" && skipBlanks(next + 1) <= index
          ? partnerOf(cursor)
          : -1;
      }
    }
    return -1;
  };

  // The variable a function expression is assigned to: `const ask = (`.
  const assignedName = (start) => {
    let before = previousCode(start - 1);
    let last = wordEndingAt(before);
    while (last.word === "async" || last.word === "function") {
      before = previousCode(last.start - 1);
      last = wordEndingAt(before);
    }
    if (skeleton[before] !== "=" || /[=!<>]/u.test(skeleton[before - 1])) {
      return undefined;
    }
    return wordEndingAt(previousCode(before - 1)).word || undefined;
  };

  const functionName = (word, paren) =>
    word && word !== "function" && word !== "async"
      ? word
      : assignedName(paren);

  const arrowScope = (arrow) => {
    const before = previousCode(arrow - 1);
    if (skeleton[before] === ")" && partnerOf(before) >= 0) {
      const open = partnerOf(before);
      return { kind: "function", name: assignedName(open), open };
    }
    const typed = parametersBeforeReturnType(before);
    if (typed >= 0) {
      return { kind: "function", name: assignedName(typed), open: typed };
    }
    const { start } = wordEndingAt(before);
    return {
      kind: "function",
      name: assignedName(start),
      single: [start, before + 1],
    };
  };

  // What the brace at an offset opens; undefined for an object literal.
  const describeBrace = (open) => {
    const before = previousCode(open - 1);
    const char = skeleton[before];
    if (before < 0 || char === ";" || char === "{" || char === "}") {
      return { kind: "plain" };
    }
    if (char === ")" && partnerOf(before) >= 0) {
      const paren = partnerOf(before);
      const keyword = wordEndingAt(previousCode(paren - 1));
      if (keyword.word === "if") {
        const previous = wordEndingAt(previousCode(keyword.start - 1));
        return previous.word === "else"
          ? { follows: previous.start, kind: "arm" }
          : { headerStart: keyword.start, kind: "arm" };
      }
      if (keyword.word === "catch") {
        return { ends: true, follows: keyword.start, kind: "arm" };
      }
      if (["await", "for", "while"].includes(keyword.word)) {
        return { headerStart: keyword.start, kind: "loop" };
      }
      if (keyword.word === "switch") {
        return { headerStart: keyword.start, kind: "switch" };
      }
      return {
        kind: "function",
        name: functionName(keyword.word, paren),
        open: paren,
      };
    }
    if (char === ">" && skeleton[before - 1] === "=") {
      return arrowScope(before - 1);
    }
    const last = wordEndingAt(before);
    if (last.word === "else") {
      return { ends: true, follows: last.start, kind: "arm" };
    }
    if (last.word === "catch") {
      return { ends: true, follows: last.start, kind: "arm" };
    }
    if (last.word === "try") {
      return { ends: true, headerStart: last.start, kind: "arm" };
    }
    if (last.word === "finally" || last.word === "do") {
      return { kind: "plain" };
    }
    return describeDeclarationBrace(open, before);
  };

  // The class or enum a header declares. Nothing but its name, its base and
  // what it implements may follow, so no call and no assignment does.
  const declaredOwner = (header) => {
    const equals = header.lastIndexOf("=");
    const clean =
      Math.max(equals, header.lastIndexOf("("), header.lastIndexOf(")")) + 1;
    const bases = [...header.matchAll(/\bextends\s+([\w$]+)/gu)].filter(
      (match) => match.index + match[0].length >= clean,
    );
    for (const match of header.matchAll(
      /\b(class|enum)\b(?:\s+([A-Za-z_$][\w$]*))?/gu,
    )) {
      const end = match.index + match[0].length;
      const base = /\s/u.test(header[end] ?? "")
        ? bases.find(({ index }) => index > end)
        : undefined;
      if (equals < end && (base || clean <= end)) {
        return {
          bases: base ? [base[1]] : [],
          kind: match[1],
          name: match[2] === "extends" ? undefined : match[2],
        };
      }
    }
    return undefined;
  };

  const describeDeclarationBrace = (open, before) => {
    const limit = Math.max(0, open - MAX_HEADER_CHARS);
    let start = before;
    while (start > limit && !/[;{}]/u.test(skeleton[start - 1])) {
      start -= 1;
    }
    const header = skeleton.slice(start, open);
    const owner = /[=(]\s*$/u.test(header) ? undefined : declaredOwner(header);
    if (owner) {
      return owner;
    }
    if (/[\w$>\]]/u.test(skeleton[before])) {
      const typed = parametersBeforeReturnType(before);
      if (typed >= 0) {
        const { word } = wordEndingAt(previousCode(typed - 1));
        return {
          kind: "function",
          name: functionName(word, typed),
          open: typed,
        };
      }
    }
    return undefined;
  };

  // Where the labels of a switch body start, each with its own arm.
  const switchArms = (open, close) => {
    const labels = [];
    let index = open + 1;
    while (index < close) {
      const char = skeleton[index];
      if (char === "(" || char === "[" || char === "{") {
        index = Math.max(partnerOf(index), index) + 1;
      } else if (IDENTIFIER_START.test(char)) {
        const word = identifierAt(index);
        if (word === "case" || word === "default") {
          labels.push({ start: index, word });
        }
        index += word.length;
      } else {
        index += 1;
      }
    }
    const chain = {
      arms: [],
      exhaustive: labels.some((label) => label.word === "default"),
      start: open + 1,
    };
    return labels.map((label, position) => ({
      details: { chain },
      end: labels[position + 1]?.start ?? close,
      kind: "arm",
      start: label.start,
    }));
  };

  // Functions whose body is an expression, `(a) => b`. In `a => b => c` the
  // outer body ends where the inner one does, so the last arrow is read first.
  const addArrowExpressions = (pending) => {
    const arrows = Array.from(
      skeleton.matchAll(/=>/gu),
      (match) => match.index,
    );
    const ends = new Map();
    for (const index of arrows.reverse()) {
      const start = skipBlanks(index + 2);
      if (skeleton[start] === "{") {
        continue;
      }
      if (pending.length >= MAX_SCOPES) {
        break;
      }
      const head =
        skeleton[start] === "("
          ? partnerOf(start) + 1
          : start + (identifierAt(start)?.length ?? 0);
      const end =
        ends.get(skipBlanks(head)) ??
        expressionEnd(start, { bracketed: enclosingOpen(index) >= 0 });
      if (end > start) {
        ends.set(index, end);
        const scope = arrowScope(index);
        pending.push({
          ...scope,
          details: {
            name: scope.name,
            parametersOpen: scope.open,
            result: [start, end],
          },
          end,
          start,
        });
      }
    }
  };

  const collectJavaScriptScopes = () => {
    const pending = [];
    const byClose = new Map();
    for (const open of opens) {
      const close = partnerOf(open);
      if (skeleton[open] !== "{" || close < 0) {
        continue;
      }
      if (pending.length >= MAX_SCOPES) {
        break;
      }
      const found = describeBrace(open);
      if (!found) {
        continue;
      }
      const followed =
        found.follows === undefined
          ? undefined
          : byClose.get(previousCode(found.follows - 1))?.details.chain;
      let chain = followed;
      chain ??= {
        arms: [],
        exhaustive: found.kind === "plain",
        start: found.headerStart ?? found.follows ?? open,
      };
      if (found.ends && (followed || found.follows === undefined)) {
        chain.exhaustive = true;
      }
      const entry = {
        ...found,
        details: {
          bases: found.bases,
          chain,
          name: found.name,
          parametersOpen: found.open,
        },
        end: close,
        kind: found.kind === "switch" ? "plain" : found.kind,
        start: open + 1,
      };
      if (found.kind === "switch") {
        chain.exhaustive = true;
        for (const arm of switchArms(open, close)) {
          pending.push(arm);
        }
      }
      pending.push(entry);
      byClose.set(close, entry);
    }
    addArrowExpressions(pending);
    return pending;
  };

  // The equals signs that declarations, parameters and fields have read.
  const readEquals = new Set();

  // Offset after a type annotation: the `=`, comma or end that follows it.
  const typeEnd = (start, end) => {
    let index = start;
    const limit = Math.min(end, start + MAX_HEADER_CHARS);
    while (index < limit) {
      const char = skeleton[index];
      if (char === "(" || char === "[" || char === "{") {
        index = Math.max(partnerOf(index), index) + 1;
      } else if (char === "=" && skeleton[index + 1] === ">") {
        index += 2;
      } else if (
        char === "=" ||
        char === "," ||
        char === ";" ||
        char === ")" ||
        char === "}"
      ) {
        return index;
      } else if (
        char === "\n" &&
        !/[|&:<,]/u.test(skeleton[previousCode(index)]) &&
        !/[|&=]/u.test(skeleton[skipBlanks(index)] || "")
      ) {
        return index;
      } else {
        index += 1;
      }
    }
    return index;
  };

  // Declare the names of a destructuring pattern.
  const declarePattern = (open, scope, base) => {
    const object = skeleton[open] === "{";
    for (const [position, item] of splitItems(open).entries()) {
      const key = identifierAt(item.start);
      if (!key) {
        continue;
      }
      let cursor = skipBlanks(item.start + key.length, item.end);
      let name = key;
      if (object && skeleton[cursor] === ":") {
        cursor = skipBlanks(cursor + 1, item.end);
        name = identifierAt(cursor);
        cursor = skipBlanks(cursor + (name?.length ?? 0), item.end);
      }
      let fallback;
      if (skeleton[cursor] === "=") {
        readEquals.add(cursor);
        fallback = [cursor + 1, item.end];
      }
      if (name) {
        declare(scope, name, {
          ...base,
          fallback,
          ...(object ? { key } : { pick: position }),
        });
      }
    }
  };

  const declareParameter = (item, block, position) => {
    const modifiers = skeleton
      .slice(item.start, Math.min(item.end, item.start + 80))
      .match(/^(?:(?:public|private|protected|readonly|override)\s+)+/u)?.[0];
    let cursor = item.start + (modifiers?.length ?? 0);
    const base = { block, index: block.start, parameter: true, position };
    const pattern = skeleton[cursor] === "{" || skeleton[cursor] === "[";
    const open = cursor;
    const name = pattern ? undefined : identifierAt(cursor);
    if (pattern) {
      cursor = partnerOf(cursor) + 1;
    } else if (name) {
      cursor += name.length;
    } else {
      return;
    }
    cursor = skipBlanks(cursor, item.end);
    if (skeleton[cursor] === "?") {
      cursor = skipBlanks(cursor + 1, item.end);
    }
    if (skeleton[cursor] === ":") {
      cursor = typeEnd(cursor + 1, item.end);
    }
    if (skeleton[cursor] === "=" && cursor < item.end) {
      readEquals.add(cursor);
      base.value = [cursor + 1, item.end];
    }
    if (pattern) {
      declarePattern(open, block, base);
      return;
    }
    base.name = name;
    declare(block, name, base);
    if (modifiers) {
      declareInstance(block, name, base);
    }
  };

  const declareScopeDetails = (entry) => {
    const { block } = entry;
    if (entry.kind === "function") {
      const items =
        entry.open === undefined
          ? [{ end: entry.single[1], start: entry.single[0] }]
          : splitItems(entry.open);
      for (const [position, item] of items.entries()) {
        declareParameter(item, block, position);
      }
    } else if (entry.kind === "class" || entry.kind === "enum") {
      if (block.name) {
        declare(block.parent, block.name, {
          block: block.parent,
          index: block.start,
          owner: block,
        });
      }
      if (entry.kind === "class") {
        declareClassFields(block);
      } else {
        declareEnumMembers(block);
      }
    }
  };

  const declareEnumMembers = (block) => {
    for (const item of splitItems(block.start - 1)) {
      const name = identifierAt(item.start);
      const equals = name
        ? skipBlanks(item.start + name.length, item.end)
        : item.end;
      if (name && skeleton[equals] === "=") {
        readEquals.add(equals);
        declare(block, name, {
          block,
          index: item.end,
          value: [equals + 1, item.end],
        });
      }
    }
  };

  const CLASS_MEMBER =
    /(?:(?:public|private|protected|static|readonly|declare|override|accessor|abstract|async)\s+)*#?([A-Za-z_$][\w$]*)\s*[!?]?\s*/uy;

  const declareClassFields = (block) => {
    let index = block.start;
    while (index < block.end) {
      const char = skeleton[index];
      if (char === "(" || char === "[" || char === "{") {
        index = Math.max(partnerOf(index), index) + 1;
        continue;
      }
      CLASS_MEMBER.lastIndex = index;
      const match = /[#\w$]/u.test(char)
        ? CLASS_MEMBER.exec(skeleton)
        : undefined;
      if (!match) {
        index += 1;
        continue;
      }
      index += match[0].length;
      if (skeleton[index] === ":") {
        index = typeEnd(index + 1, block.end);
      }
      if (skeleton[index] === "=" && skeleton[index + 1] !== ">") {
        const from = index + 1;
        const end = expressionEnd(from);
        readEquals.add(index);
        index = Math.max(end, from);
        if (end > from) {
          declare(block, match[1], { block, index: end, value: [from, end] });
        }
      }
    }
  };

  // The names and patterns that declarations have read. Inside what a broken
  // declaration takes for its type or value, the next one stops at them.
  const readTargets = new Set();

  const readDeclaration = (start, keyword) => {
    const block = blockAt(start);
    const scopeOf = (holder) =>
      keyword === "var" ? functionScopeOf(holder) : holder;
    let index = skipBlanks(start);
    for (let count = 0; count < MAX_ARMS; count += 1) {
      const pattern = skeleton[index] === "{" || skeleton[index] === "[";
      const target = index;
      if (readTargets.has(target)) {
        return;
      }
      readTargets.add(target);
      const name = pattern ? undefined : identifierAt(index);
      if (pattern ? partnerOf(index) < 0 : !name) {
        return;
      }
      index = pattern ? partnerOf(index) + 1 : index + name.length;
      index = skipBlanks(index);
      if (skeleton[index] === "!") {
        index = skipBlanks(index + 1);
      }
      if (skeleton[index] === ":") {
        index = typeEnd(index + 1, length);
      }
      const loopWord = identifierAt(index);
      const definition = { block, index };
      let scope = scopeOf(block);
      if (loopWord === "of" || loopWord === "in") {
        // A loop variable belongs to the body and has no known value.
        const header = enclosingOpen(index);
        if (header < 0) {
          return;
        }
        const body = skipBlanks(partnerOf(header) + 1);
        definition.iterated =
          loopWord === "of" && !pattern
            ? [index + 2, partnerOf(header)]
            : undefined;
        definition.block = skeleton[body] === "{" ? blockAt(body + 1) : block;
        definition.index = body + 1;
        scope = scopeOf(definition.block);
      } else if (skeleton[index] === "=" && skeleton[index + 1] !== "=") {
        readEquals.add(index);
        const from = index + 1;
        const end = expressionEnd(from);
        definition.value = end > from ? [from, end] : undefined;
        index = Math.max(end, from);
        definition.index = index;
      }
      if (pattern) {
        declarePattern(target, scope, definition);
      } else {
        declare(scope, name, definition);
      }
      index = skipBlanks(index);
      if (skeleton[index] !== ",") {
        return;
      }
      index = skipBlanks(index + 1);
    }
  };

  // The last assignment asked about, and the characters read for its answer.
  let lastAttribute = { isAttribute: false, start: -1, steps: 0 };

  // Whether an assignment is an attribute of a JSX tag, as in
  // `<Chat model="x">`, and so no assignment at all. In `a = b = c` each walk
  // meets the start of the one before it and goes on with its answer.
  const isJsxAttribute = (start) => {
    let index = start - 1;
    let steps = 0;
    let isAttribute = false;
    while (index > 0 && steps < MAX_HEADER_CHARS) {
      if (index === lastAttribute.start - 1) {
        steps += lastAttribute.steps;
        isAttribute = lastAttribute.isAttribute && steps < MAX_HEADER_CHARS;
        break;
      }
      const char = skeleton[index];
      if (char === "}" || char === ")") {
        index = partnerOf(index);
        if (index < 0) {
          break;
        }
      } else if (char === "<") {
        isAttribute = IDENTIFIER_START.test(skeleton[index + 1]);
        break;
      } else if (";{(,>".includes(char)) {
        break;
      }
      index -= 1;
      steps += 1;
    }
    lastAttribute = { isAttribute, start, steps };
    return isAttribute;
  };

  const isConditionalStatement = (start) => {
    const before = previousCode(start - 1);
    const char = skeleton[before];
    if (char === ")") {
      const { word } = wordEndingAt(previousCode(partnerOf(before) - 1));
      return ["if", "for", "while"].includes(word);
    }
    return /[&|?]/u.test(char || "") || wordEndingAt(before).word === "else";
  };

  const javaScriptScopeFor = (name, block) =>
    lookup(name, block)?.scope ?? moduleBlock;

  const readJavaScriptAssignments = () => {
    for (const match of skeleton.matchAll(
      /(?<![\w$.#])((?:this\s*\.\s*#?)?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[[^\]\n]{1,80}\])?)\s*(\?\?|\|\||&&|[-+*/%])?=(?![=>])/gu,
    )) {
      const equals = match.index + match[0].length - 1;
      if (readEquals.has(equals) || isJsxAttribute(match.index)) {
        continue;
      }
      const end = expressionEnd(equals + 1);
      const arithmetic = match[2] && /^[-+*/%]$/u.test(match[2]);
      assignTo(
        match.index,
        match.index + match[1].length,
        {
          block: blockAt(match.index),
          conditional:
            Boolean(match[2] && !arithmetic) ||
            isConditionalStatement(match.index),
          index: Math.max(end, equals + 1),
          value: arithmetic || end <= equals ? undefined : [equals + 1, end],
        },
        javaScriptScopeFor,
      );
    }
  };

  const buildJavaScript = () => {
    const pending = collectJavaScriptScopes();
    insertScopes(pending);
    for (const entry of pending) {
      declareScopeDetails(entry);
    }
    for (const match of skeleton.matchAll(
      /(?<![\w$.])(const|let|var)\s+(?=[\w${[])/gu,
    )) {
      readDeclaration(match.index + match[0].length, match[1]);
    }
    readJavaScriptAssignments();
  };

  let built = false;
  const build = () => {
    if (!built) {
      built = true;
      if (python) {
        buildPython();
      } else {
        buildJavaScript();
      }
    }
  };

  // ---------------------------------------------------------------------------
  // Assignments that reach a use
  // ---------------------------------------------------------------------------

  // Find the block that declares a name, from a block outwards. The body of a
  // class is no scope for the names used in its methods.
  const lookup = (name, from) => {
    let block = from;
    let crossed = false;
    for (let depth = 0; block && depth < MAX_NESTING; depth += 1) {
      const owner = block.kind === "class" || block.kind === "enum";
      if (block.variables?.has(name) && !(owner && (crossed || !python))) {
        return { definitions: sorted(block.variables.get(name)), scope: block };
      }
      if (block.kind === "function") {
        crossed = true;
        if (block.globals?.has(name)) {
          block = moduleBlock;
          continue;
        }
      }
      block = block.parent;
    }
    return undefined;
  };

  // The child of `ancestor` that holds `block`: null when they are the same,
  // undefined when `block` is not inside it.
  const childToward = (ancestor, block) => {
    if (block === ancestor) {
      return null;
    }
    let current = block;
    for (let depth = 0; current && depth < MAX_NESTING; depth += 1) {
      if (current.parent === ancestor) {
        return current;
      }
      current = current.parent;
    }
    return undefined;
  };

  const lastBefore = (definitions, offset) => {
    let low = 0;
    let high = definitions.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (definitions[middle].index < offset) {
        low = middle + 1;
      } else {
        high = middle;
      }
    }
    return low - 1;
  };

  const UNKNOWN = { complete: true, found: [{}] };

  const NOTHING = { complete: false, found: [] };

  /**
   * Collect the assignments whose value can still be held at an offset of a
   * block. An assignment in straight-line code ends the search; branches add
   * what each of them assigns last. The answer is the same for every offset
   * between two assignments, so it is kept with them.
   *
   * @param {Object[]} definitions Assignments of one variable, by offset
   * @param {Object} block Block to search
   * @param {number} before Offset of the use
   * @returns {{ complete: boolean, found: Object[] }} Assignments, and whether
   *   every path through the block passes one
   */
  const reaching = (definitions, block, before) => {
    const position = lastBefore(definitions, before);
    if (position < 0 || definitions[position].index < block.start) {
      return NOTHING;
    }
    definitions.reached ??= new Map();
    let answers = definitions.reached.get(block);
    if (!answers) {
      answers = new Map();
      definitions.reached.set(block, answers);
    }
    let answer = answers.get(position);
    if (!answer) {
      answer = searchBlock(definitions, block, position);
      answers.set(position, answer);
    }
    return answer;
  };

  const searchBlock = (definitions, block, last) => {
    const found = [];
    let position = last;
    let passed = 0;
    while (position >= 0 && definitions[position].index >= block.start) {
      const definition = definitions[position];
      const child = childToward(block, definition.block);
      if (child === null) {
        found.push(definition);
        if (!definition.conditional) {
          return { complete: true, found };
        }
        position -= 1;
      } else if (child === undefined) {
        // Nested deeper than blocks are followed.
        passed += 1;
        position -= 1;
      } else {
        const { arms, exhaustive, start } = child.chain;
        if (arms.length > MAX_ARMS) {
          return UNKNOWN;
        }
        let complete = exhaustive;
        for (const arm of arms) {
          const result = reaching(definitions, arm, arm.end + 1);
          found.push(...result.found);
          complete &&= result.complete;
          if (found.length > MAX_FOUND) {
            return UNKNOWN;
          }
        }
        if (complete) {
          return { complete, found };
        }
        position = Math.min(
          position - 1,
          lastBefore(definitions, Math.min(start, child.start)),
        );
      }
      if (found.length + passed > MAX_DEFINITIONS) {
        return UNKNOWN;
      }
    }
    return { complete: false, found };
  };

  // The assignments a use sees: those before it in its own function, or the
  // last ones of the outer scope when the use sits in a nested function that
  // runs later.
  const reachingUse = (definitions, scope, offset) => {
    const found = [];
    let block = blockAt(offset);
    let before = offset;
    for (let depth = 0; block && depth < MAX_NESTING; depth += 1) {
      if (found.length > MAX_FOUND) {
        return UNKNOWN;
      }
      const result = reaching(definitions, block, before);
      found.push(...result.found);
      if (result.complete || block === scope) {
        return { complete: result.complete, found };
      }
      if (block.kind === "function") {
        const outer = reaching(definitions, scope, length + 1);
        found.push(...outer.found);
        return { complete: outer.complete, found };
      }
      // An assignment in the header of the block, `if (m := "x"):`, runs
      // before its body.
      const header = definitions[lastBefore(definitions, block.start + 1)];
      if (
        header?.block === block.parent &&
        header.index > (block.headerStart ?? block.start)
      ) {
        found.push(header);
        return { complete: true, found };
      }
      if (block.kind === "loop") {
        // What a pass through the loop assigns is there in the next one.
        found.push(...reaching(definitions, block, block.end + 1).found);
      }
      before = block.chain.start;
      block = block.parent;
    }
    return UNKNOWN;
  };

  /**
   * The assignments that a name can hold at an offset.
   *
   * @param {string} name Variable, or `name.key` for an assigned member
   * @param {number} offset Offset of the use
   * @returns {{ complete: boolean, found: Object[] }|undefined} Assignments, or
   *   undefined when the file declares no such name
   */
  const definitionsAt = (name, offset) => {
    build();
    const variable = lookup(name, blockAt(offset));
    if (!variable) {
      return undefined;
    }
    return reachingUse(variable.definitions, variable.scope, offset);
  };

  /**
   * The assignments of a member of a class, such as a class attribute, an
   * enum member or `self.name`.
   *
   * @param {Object} owner Class or enum block
   * @param {string} key Member name
   * @param {number} [offset] Offset of a use through `self` or `this`
   * @param {boolean} [onInstance] Whether assignments in methods count
   * @returns {{ complete: boolean, found: Object[] }} Assignments
   */
  const memberDefinitions = (owner, key, offset, onInstance) => {
    const assigned = onInstance && owner.instance?.get(key);
    if (assigned && offset !== undefined) {
      const method = childToward(owner, blockAt(offset));
      const own = method && reachingUse(sorted(assigned), method, offset);
      if (own?.complete) {
        return own;
      }
    }
    owner.members ??= new Map();
    const member = `${assigned ? "instance" : "class"}.${key}`;
    let answer = owner.members.get(member);
    if (!answer) {
      answer = collectMember(owner, key, assigned ? sorted(assigned) : []);
      owner.members.set(member, answer);
    }
    return answer;
  };

  // What the methods of a class, or else its body, assign to a member.
  const collectMember = (owner, key, assigned) => {
    const found = [];
    let complete = false;
    const methods = new Set(
      assigned
        .slice(0, MAX_ARMS)
        .map((definition) => childToward(owner, definition.block))
        .filter(Boolean),
    );
    for (const candidate of methods) {
      const result = reaching(assigned, candidate, candidate.end + 1);
      found.push(...result.found);
      complete ||=
        result.complete && ["__init__", "constructor"].includes(candidate.name);
    }
    if (!complete && owner.variables?.has(key)) {
      const result = reaching(
        sorted(owner.variables.get(key)),
        owner,
        owner.end + 1,
      );
      found.push(...result.found);
      complete = result.complete;
    }
    return found.length > MAX_FOUND ? UNKNOWN : { complete, found };
  };

  let functionsByName;
  /**
   * The functions of the source by name, and the classes by theirs. Two
   * functions of one name share an entry.
   *
   * @returns {Map<string, Object[]>} Blocks by name
   */
  const namedBlocks = () => {
    build();
    if (!functionsByName) {
      functionsByName = new Map();
      for (const block of blocks) {
        if (
          block.name &&
          (block.kind === "function" || block.kind === "class")
        ) {
          if (!functionsByName.has(block.name)) {
            functionsByName.set(block.name, []);
          }
          functionsByName.get(block.name).push(block);
        }
      }
    }
    return functionsByName;
  };

  let returns;
  /**
   * The expressions that a function returns.
   *
   * @param {Object} block Function block
   * @returns {number[][]} Start and end of each expression
   */
  const returnsOf = (block) => {
    if (block.result) {
      return [block.result];
    }
    if (!returns) {
      returns = new Map();
      for (const match of skeleton.matchAll(/(?<![\w$.])return\b/gu)) {
        const owner = functionScopeOf(blockAt(match.index));
        const from = match.index + match[0].length;
        const end = expressionEnd(from);
        if (end > from) {
          if (!returns.has(owner)) {
            returns.set(owner, []);
          }
          returns.get(owner).push([from, end]);
        }
      }
    }
    return returns.get(block) ?? [];
  };

  return {
    classAt: (offset) => {
      build();
      return classOf(blockAt(offset));
    },
    definitionsAt,
    enclosingOpen,
    expressionEnd,
    identifierAt,
    language,
    masked,
    memberDefinitions,
    namedBlocks,
    opens,
    partnerOf,
    previousCode,
    returnsOf,
    skipBlanks,
    splitItems,
    stringEnd,
    wordEndingAt,
  };
};
