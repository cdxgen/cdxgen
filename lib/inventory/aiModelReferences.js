// Resolves the value of a model argument that is not a literal. A constant, a
// parameter default, a class attribute, a member of an object or the default
// of an environment read names a model as clearly as a literal does, as long
// as it can be followed inside the same file. Anything that is computed gives
// nothing: a name is either read from the source or not reported.

// The model names of one lookup table or list that are all reported when the
// key is only known at run time. A longer one is a catalogue to choose from,
// not the models a program uses.
const MAX_TABLE_ENTRIES = 64;
// Most calls of one function whose arguments are read, and most `return`
// statements.
const MAX_CALL_SITES = 32;

// Most steps followed from a use to a string, counting names, members and
// nested expressions.
const MAX_DEPTH = 16;
// The work allowed for one argument, for all the arguments of one file, and
// for all the files of a project. A step is about the reading of one character.
// Looking up a name, a class or an expression counts as LOOKUP_STEPS, and going
// over a value that is known already as KNOWN_STEPS.
const MAX_STEPS = 700_000;
const MAX_FILE_STEPS = 50_000_000;
const MAX_PROJECT_STEPS = 600_000_000;
const LOOKUP_STEPS = 100;
const KNOWN_STEPS = 10;
// Most questions between files of the project that wait for each other.
const MAX_WAITING_FILES = 8;
// Longest type annotation that is read.
const MAX_TYPE_CHARS = 300;

// How a name was found, weakest hold on the value last: a value further down
// can be replaced at run time without editing the code.
const SOURCE_RANK = new Map(
  [
    "literal",
    "constant",
    "fallback",
    "parameter-default",
    "argument-default",
    "environment-default",
  ].map((source, rank) => [source, rank]),
);

// Values that only the running program knows, with the source of a string
// that stands in for each of them.
const OVERRIDE_SOURCES = new Map([
  ["environment-read", "environment-default"],
  ["argument", "argument-default"],
  ["parameter", "parameter-default"],
  ["unknown", "fallback"],
]);

// Calls that run a function they are given with the arguments that follow it:
// `executor.submit(ask, "gpt-4o")`, `functools.partial(ask, model="gpt-4o")`.
const RUNS_ARGUMENT = new Set([
  "partial",
  "run_in_executor",
  "run_in_threadpool",
  "run_sync",
  "setTimeout",
  "submit",
  "to_thread",
]);

// `\x2d` and `\u002d`.
const CHARACTER_ESCAPE = /\\x([\da-f]{2})|\\u([\da-f]{4})/giu;

const UNKNOWN = [{ kind: "unknown" }];
const ENVIRONMENT = [{ kind: "environment" }];

const JS_ENVIRONMENTS = new Set(["process.env", "Bun.env", "Deno.env"]);
// Values that carry nothing but their kind.
const PLAIN_KINDS = new Set([...OVERRIDE_SOURCES.keys(), "environment"]);
const PYTHON_WORD_OPERATORS = new Set([
  "and",
  "else",
  "for",
  "if",
  "in",
  "is",
  "lambda",
  "not",
  "or",
  "await",
  "yield",
]);

const atLeast = (nodes, source) =>
  nodes.map((node) =>
    node.kind === "string" &&
    SOURCE_RANK.get(node.source) < SOURCE_RANK.get(source)
      ? { ...node, source }
      : node,
  );

// Values one of which is used. When another of them is only known at run
// time, for instance an environment variable, a string is its default.
const anyOf = (nodes) => {
  const override = ["environment-read", "argument"].find((kind) =>
    nodes.some((node) => node.kind === kind),
  );
  return override ? atLeast(nodes, OVERRIDE_SOURCES.get(override)) : nodes;
};

// An empty string counts as no value in `os.getenv("M", "") or "x"`.
const falsyAsMissing = (node) => {
  if (node.kind !== "string" || node.value) {
    return node;
  }
  return {
    kind:
      node.source === "environment-default" ? "environment-read" : "unknown",
  };
};

const hasString = (nodes) => nodes.some((node) => node.kind === "string");

// `left || right`, `left ?? right` and `left or right`.
const eitherOf = (tested, right) => {
  const left = tested.map(falsyAsMissing);
  const known = left.filter((node) => !OVERRIDE_SOURCES.has(node.kind));
  if (left.length && known.length === left.length) {
    return left;
  }
  const missing = [...OVERRIDE_SOURCES.keys()].find((kind) =>
    left.some((node) => node.kind === kind),
  );
  return [
    ...left,
    ...atLeast(right, OVERRIDE_SOURCES.get(missing) ?? "fallback"),
  ];
};

// What tells a value apart from the others of a list.
const identityOf = (node) => {
  if (node.kind === "string") {
    return `${node.valueIndex ?? node.value}:${node.source}`;
  }
  if (node.kind === "object" || node.kind === "list") {
    return `${node.kind} ${node.open}`;
  }
  return PLAIN_KINDS.has(node.kind) ? node.kind : node;
};

// Drop the values that are listed twice, and those a list has too many of.
const distinct = (nodes) => {
  if (nodes.length < 2) {
    return nodes;
  }
  const byIdentity = new Map(nodes.map((node) => [identityOf(node), node]));
  return [...byIdentity.values()].slice(0, MAX_TABLE_ENTRIES);
};

// Keep a list short while it is put together.
const bounded = (nodes) =>
  nodes.length > MAX_TABLE_ENTRIES ? distinct(nodes) : nodes;

// Keep what a function gives for each argument.
const remembered = (read) => {
  const known = new Map();
  return (key) => {
    if (!known.has(key)) {
      known.set(key, read(key));
    }
    return known.get(key);
  };
};

/**
 * Create the allowance of work for one argument. The files of a project share
 * one, so that a question that other files help to answer costs no more than
 * any other.
 *
 * @returns {{ left: number, projectLeft: number, truncated: number, waiting: number }}
 *   `left` is the number of steps that the argument may still take and
 *   `projectLeft` that of the project, `truncated` counts the values that were
 *   given up, and `waiting` the files that wait for an answer
 */
export const createBudget = () => ({
  left: MAX_STEPS,
  projectLeft: MAX_PROJECT_STEPS,
  truncated: 0,
  waiting: 0,
});

/**
 * Create the resolver of one source file.
 *
 * @param {Object} structure Index from createSourceStructure
 * @param {Map<string, {module: string, imported?: string}>} bindings Names the
 *   file imports
 * @param {(binding: Object) => Object|undefined} [importedFile] Finds the file
 *   of the project that a binding comes from, as the resolver of that file and
 *   the `name` it is exported under. Its `budget` is the one of the project
 * @returns {{ items: Function, stringsOf: Function, stringsOfMember: Function, unquoted: Function }}
 *   Resolver. `stringsOf(start, end)` returns the strings an expression can
 *   be, as `{ value, valueIndex, source }`, and `stringsOfMember(start, end,
 *   key)` those of one member of the object it is. `items(open)` reads the
 *   arguments of a call and `unquoted(start, end)` a plain string literal.
 */
export const createModelReferenceResolver = (
  structure,
  bindings,
  importedFile,
) => {
  const { masked, partnerOf, previousCode, skipBlanks, splitItems } = structure;
  const { code, skeleton } = masked;
  const python = structure.language === "python";
  const results = new Map();
  const itemCache = new Map();
  const budget = importedFile?.budget ?? createBudget();
  let fileStepsLeft = MAX_FILE_STEPS;

  // Every walk pays for what it visits, and ends when this returns false. A
  // value that was cut short is not kept, as `truncated` tells.
  const charge = (steps = LOOKUP_STEPS) => {
    budget.left -= steps;
    if (budget.left < 0) {
      budget.truncated += 1;
      return false;
    }
    return true;
  };

  const tooDeep = (depth) => {
    if (depth > MAX_DEPTH) {
      budget.truncated += 1;
      return true;
    }
    return false;
  };

  // The values that each of several sources gives, until the steps run out.
  const collect = (sources, valuesOf) => {
    const nodes = [];
    for (const source of sources) {
      if (budget.left < 0) {
        break;
      }
      nodes.push(...valuesOf(source));
    }
    return bounded(nodes);
  };

  const unquoted = (start, end) => {
    const match = code.slice(start, end).match(/^(["'`])([^"'`\\\n]*)\1$/u);
    return match?.[2];
  };

  /**
   * Read the arguments of a call, or the entries of an object or dict.
   *
   * @param {number} open Offset of the opening bracket
   * @returns {{ name?: string, start: number, end: number, spread: boolean }[]}
   *   Items, where `start` is the offset of the value
   */
  const items = (open) => {
    if (itemCache.has(open)) {
      return itemCache.get(open);
    }
    const call = skeleton[open] === "(";
    const read = splitItems(open).map((item) => {
      const end = previousCode(item.end - 1) + 1;
      const spread = skeleton.slice(item.start, item.start + 3);
      if (spread.startsWith("**") || spread === "...") {
        const width = spread === "..." ? 3 : 2;
        return { end, spread: true, start: item.start + width };
      }
      const quoted = /["']/u.test(skeleton[item.start]);
      const word = quoted ? undefined : structure.identifierAt(item.start);
      const nameEnd = quoted
        ? structure.stringEnd(item.start)
        : item.start + (word?.length ?? 0);
      const after = skipBlanks(nameEnd, end);
      const separator = call ? python && "=" : ":";
      if (
        nameEnd > item.start &&
        after < end &&
        skeleton[after] === separator &&
        skeleton[after + 1] !== "="
      ) {
        return {
          end,
          name: quoted ? unquoted(item.start, nameEnd) : word,
          spread: false,
          start: skipBlanks(after + 1, end),
        };
      }
      // `{ model }` names the property and the variable at once.
      const shorthand = !call && !python && word && nameEnd === end;
      return {
        end,
        name: shorthand ? word : undefined,
        spread: false,
        start: item.start,
      };
    });
    itemCache.set(open, read);
    return read;
  };

  // Where the items of a bracket are by name, the last of each, and which of
  // them are spread.
  const itemIndex = remembered((open) => {
    const byName = new Map();
    const spreads = [];
    for (const [position, item] of items(open).entries()) {
      if (item.spread) {
        spreads.push(position);
      } else if (item.name !== undefined) {
        byName.set(item.name, position);
      }
    }
    return { byName, spreads };
  });

  const itemNamed = (open, name) =>
    items(open)[itemIndex(open).byName.get(name)];

  // --- Names -----------------------------------------------------------------

  const evaluateDefinition = (definition, depth) => {
    if (!charge()) {
      return UNKNOWN;
    }
    if (definition.owner) {
      return [{ kind: "class", owner: definition.owner }];
    }
    if (definition.body) {
      return isProperty(definition.body)
        ? returnedBy(definition.body, depth)
        : UNKNOWN;
    }
    let nodes = definition.parameter ? [{ kind: "parameter" }] : UNKNOWN;
    if (definition.iterated) {
      nodes = collect(evaluate(...definition.iterated, depth), (node) =>
        elementsOf(node, depth),
      );
    } else if (definition.value) {
      const [start, end] = definition.value;
      nodes =
        definition.pick === undefined
          ? evaluate(start, end, depth)
          : evaluateElement(start, end, definition.pick, depth);
      if (definition.parameter) {
        const given = nodes.some((node) => node.kind !== "unknown");
        nodes = given ? nodes : [{ kind: "parameter" }];
      }
    }
    if (definition.parameter) {
      nodes = [
        ...atLeast(nodes, "parameter-default"),
        ...declaredOptions(definition, depth),
        ...annotatedClass(definition, depth),
        ...argumentsGiven(definition, depth),
      ];
    }
    if (definition.key) {
      nodes = memberOf(nodes, definition.key, undefined, depth);
    }
    if (definition.fallback) {
      nodes = eitherOf(nodes, evaluate(...definition.fallback, depth));
    }
    return nodes;
  };

  // --- Functions -------------------------------------------------------------

  const isProperty = remembered((block) =>
    (block.decorators ?? []).some((at) =>
      /^@\s*(?:functools\.)?(?:cached_)?property\b/u.test(
        skeleton.slice(at, at + 40),
      ),
    ),
  );

  // What a function of the file returns.
  const returnedBy = (block, depth) => {
    const nodes = collect(
      structure.returnsOf(block).slice(0, MAX_CALL_SITES),
      ([start, end]) => evaluate(start, end, depth),
    );
    return nodes.length ? atLeast(nodes, "constant") : UNKNOWN;
  };

  const functionNamed = remembered((name) => {
    const functions = (structure.namedBlocks().get(name) ?? []).filter(
      (block) => block.kind === "function" && block.parent?.kind !== "class",
    );
    return functions.length === 1 ? functions[0] : undefined;
  });

  // The first function of a name in each block, with its place among all.
  const methodsNamed = remembered((name) => {
    const methods = new Map();
    for (const [place, block] of (
      structure.namedBlocks().get(name) ?? []
    ).entries()) {
      if (block.kind === "function" && !methods.has(block.parent)) {
        methods.set(block.parent, { block, place });
      }
    }
    return methods;
  });

  const methodOf = (nodes, name) =>
    nodes
      .map((node) => node.owner && methodsNamed(name).get(node.owner))
      .filter(Boolean)
      .sort((a, b) => a.place - b.place)[0]?.block;

  let callSites;
  const addCallSite = (name, site) => {
    if (structure.namedBlocks().has(name)) {
      if (!callSites.has(name)) {
        callSites.set(name, []);
      }
      const sites = callSites.get(name);
      if (sites.length < MAX_CALL_SITES) {
        sites.push(site);
      }
    }
  };

  // The calls of the functions and classes of this file, by name. `shift` is
  // the number of arguments in front of those that the function gets.
  const readCallSites = () => {
    callSites = new Map();
    for (const open of structure.opens) {
      if (skeleton[open] !== "(") {
        continue;
      }
      const { start, word } = structure.wordEndingAt(previousCode(open - 1));
      if (!word || isDeclaration(start)) {
        continue;
      }
      if (RUNS_ARGUMENT.has(word)) {
        for (const [position, item] of items(open).slice(0, 2).entries()) {
          const name = structure.identifierAt(item.start);
          if (!item.name && name && item.start + name.length === item.end) {
            addCallSite(name, { open, shift: position + 1, start: item.start });
          }
        }
      }
      addCallSite(word, { open, shift: 0, start });
    }
  };

  const isDeclaration = (start) =>
    /(?:^|\W)(?:def|function|class)\s+$/u.test(
      skeleton.slice(Math.max(0, start - 12), start),
    );

  // Whether a call of `name` at an offset calls this function rather than
  // one of the same name that belongs to something else.
  const callsFunction = (site, block, depth) => {
    if (site.open === block.parametersOpen) {
      return false;
    }
    const before = previousCode(site.start - 1);
    const owner = block.parent?.kind === "class" ? block.parent : undefined;
    const constructs = ["__init__", "constructor"].includes(block.name);
    if (!owner || constructs) {
      return skeleton[before] !== ".";
    }
    if (skeleton[before] !== ".") {
      return false;
    }
    const receiver = structure.wordEndingAt(previousCode(before - 1));
    return evaluateName(receiver.word, receiver.start, depth).some(
      (node) => node.owner === owner,
    );
  };

  // The values that the calls in this file give a parameter.
  const argumentsGiven = (definition, depth) => {
    const { block, name, position } = definition;
    if (!block.name || position === undefined || depth > MAX_DEPTH) {
      return [];
    }
    if (!callSites) {
      readCallSites();
    }
    const constructs = ["__init__", "constructor"].includes(block.name);
    const called = constructs ? block.parent?.name : block.name;
    if (
      !constructs &&
      block.parent?.kind !== "class" &&
      !functionNamed(called)
    ) {
      return [];
    }
    const receives =
      python &&
      block.parametersOpen >= 0 &&
      /^(?:self|cls)$/u.test(
        structure.identifierAt(skipBlanks(block.parametersOpen + 1)) ?? "",
      );
    const index = position - (receives ? 1 : 0);
    return collect(callSites.get(called) ?? [], (site) => {
      const item = callsFunction(site, block, depth + 1)
        ? argumentAt(site, name, index)
        : undefined;
      return item
        ? atLeast(evaluate(item.start, item.end, depth + 1), "constant").filter(
            (node) => !OVERRIDE_SOURCES.has(node.kind),
          )
        : [];
    });
  };

  // What a call gives the parameter of a name and position.
  const argumentAt = ({ open, shift }, name, index) => {
    const given = items(open);
    const named = python ? itemIndex(open).byName.get(name) : undefined;
    if (named >= shift) {
      return given[named];
    }
    const at = shift + index;
    if (index < 0 || at >= given.length || !charge(index)) {
      return undefined;
    }
    for (let before = shift; before <= at; before += 1) {
      if (given[before].spread || (python && given[before].name)) {
        return undefined;
      }
    }
    return given[at];
  };

  // `config: Config` is an object of that class, with the defaults of its
  // fields.
  const annotatedClass = (definition, depth) => {
    const [from, to] = definition.type ?? [0, 0];
    if (!python || to <= from || to - from > MAX_TYPE_CHARS) {
      return [];
    }
    const name = code
      .slice(from, to)
      .replace(/\s+/gu, " ")
      .match(
        /^\s*:\s*["']?(?:Optional\[\s*)?([A-Za-z_]\w*)\s*\]?(?:\s*\|\s*None)?["']?\s*$/u,
      )?.[1];
    if (
      !name ||
      !(structure.namedBlocks().has(name) || bindings.get(name)?.imported)
    ) {
      return [];
    }
    return collect(
      evaluateName(name, definition.block.start, depth + 1),
      (node) => {
        if (node.kind === "class") {
          return [{ default: true, kind: "instance", owner: node.owner }];
        }
        return node.kind === "foreign" && node.node.kind === "class"
          ? foreign(node, node.file.called(node.node))
          : [];
      },
    );
  };

  // `@click.option("--model", default="x")` above the function, by the name of
  // the parameter.
  const optionsOf = remembered((block) => {
    const options = new Map();
    for (const at of block.decorators ?? []) {
      const head = skeleton
        .slice(at, at + 80)
        .match(/^@\s*(?:\w+\s*\.\s*)?(?:option|argument)\s*\(/u)?.[0];
      const open = at + (head?.length ?? 0) - 1;
      const fallback = head && itemNamed(open, "default");
      if (!fallback) {
        continue;
      }
      const names = items(open)
        .filter((item) => !item.name)
        .map((item) => unquoted(item.start, item.end) ?? "")
        .flatMap((flag) => flag.split("/"))
        .map((flag) => flag.replace(/^--?/u, "").replaceAll("-", "_"));
      for (const name of new Set(names)) {
        if (!options.has(name)) {
          options.set(name, []);
        }
        options.get(name).push(fallback);
      }
    }
    return options;
  });

  const declaredOptions = (definition, depth) =>
    collect(
      optionsOf(definition.block).get(definition.name) ?? [],
      (fallback) =>
        atLeast(
          evaluate(fallback.start, fallback.end, depth),
          "argument-default",
        ).filter((node) => node.kind === "string"),
    );

  const evaluateDefinitions = (found, depth) =>
    anyOf(
      atLeast(
        collect(new Set(found), (definition) =>
          evaluateDefinition(definition, depth),
        ),
        "constant",
      ),
    );

  // One element of `a, b = x, y`, or of the list a name is unpacked from.
  const evaluateElement = (start, end, position, depth) => {
    const elements = [];
    let cursor = skipBlanks(start, end);
    while (cursor < end && elements.length <= position + 1) {
      const stop = structure.expressionEnd(cursor);
      if (stop <= cursor || !charge(stop - cursor)) {
        return UNKNOWN;
      }
      elements.push([cursor, Math.min(stop, end)]);
      cursor = skipBlanks(stop + 1, end);
    }
    if (elements.length > 1) {
      return elements[position]
        ? evaluate(...elements[position], depth)
        : UNKNOWN;
    }
    return collect(evaluate(start, end, depth), (node) =>
      elementOf(node, position, depth),
    );
  };

  const elementOf = (node, position, depth) => {
    if (node.kind === "foreign") {
      return foreign(node, node.file.elementOf(node.node, position));
    }
    if (node.kind === "arguments" && node.unpacked) {
      return position === 0 ? [{ ...node, unpacked: false }] : UNKNOWN;
    }
    const item =
      node.kind === "list" ? items(node.open).at(position) : undefined;
    return item && !item.spread
      ? atLeast(evaluate(item.start, item.end, depth), "constant")
      : UNKNOWN;
  };

  // The values of a lookup table or a list, when all of them can be read.
  const elementsOf = (node, depth) => {
    if (node.kind === "foreign") {
      return foreign(node, node.file.elementsOf(node.node));
    }
    const open =
      node.kind === "values" || node.kind === "list" ? node.open : undefined;
    const entries = open === undefined ? [] : items(open);
    if (!entries.length || entries.length > MAX_TABLE_ENTRIES) {
      return UNKNOWN;
    }
    let readable = true;
    const nodes = collect(entries, (entry) => {
      const values = entry.spread
        ? UNKNOWN
        : evaluate(entry.start, entry.end, depth);
      readable &&= values.every(({ kind }) =>
        ["string", "object"].includes(kind),
      );
      return values;
    });
    return readable ? atLeast(nodes, "constant") : UNKNOWN;
  };

  // `TABLE[key]` with a key that only the running program knows.
  const anyElementOf = (nodes, depth) =>
    collect(nodes, (node) =>
      elementsOf(
        node.kind === "object" ? { kind: "values", open: node.open } : node,
        depth,
      ),
    );

  // --- Members ---------------------------------------------------------------

  // The last entry of a name counts, and a spread after it before that.
  const memberOfObject = (open, key, depth) => {
    const entries = items(open);
    const { byName, spreads } = itemIndex(open);
    const last = byName.get(key) ?? -1;
    for (let index = spreads.length - 1; spreads[index] > last; index -= 1) {
      if (!charge()) {
        return UNKNOWN;
      }
      const { end, start } = entries[spreads[index]];
      const inner = memberOf(
        evaluate(start, end, depth),
        key,
        undefined,
        depth,
      );
      if (hasString(inner)) {
        return inner;
      }
    }
    return last < 0
      ? UNKNOWN
      : atLeast(
          evaluate(entries[last].start, entries[last].end, depth),
          "constant",
        );
  };

  // The names of the classes a class is made from, and whether it reads its
  // fields from the environment first, as pydantic-settings does.
  const basesOf = remembered(({ bases = [] }) => ({
    names: [...new Set(bases)].filter((base) =>
      /^[A-Za-z_$][\w$]*$/u.test(base),
    ),
    settings: bases.some((base) => /(?:^|\.)BaseSettings$/u.test(base)),
  }));

  // A member of a class, or else of the classes it is made from. Each of them
  // is asked once, in whatever number of ways it is reached.
  const memberOfClass = (owner, key, offset, onInstance, depth) => {
    const nodes = [];
    const seen = new Set();
    const pending = [owner];
    while (pending.length && charge()) {
      const current = pending.pop();
      if (seen.has(current)) {
        continue;
      }
      seen.add(current);
      const { complete, found } = structure.memberDefinitions(
        current,
        key,
        current === owner ? offset : undefined,
        onInstance,
      );
      const { names, settings } = basesOf(current);
      const own = evaluateDefinitions(found, depth);
      const parents = complete
        ? []
        : collect(names, (name) => evaluateName(name, current.start, depth + 1))
            .filter((node) => node.kind === "class" && node.owner !== current)
            .map((node) => node.owner);
      nodes.push(
        ...(settings ? atLeast(own, "environment-default") : own),
        ...(own.length || parents.length ? [] : UNKNOWN),
      );
      pending.push(...parents.reverse());
    }
    return nodes.length ? bounded(nodes) : UNKNOWN;
  };

  const memberOf = (nodes, key, offset, depth) => {
    if (tooDeep(depth)) {
      return UNKNOWN;
    }
    return collect(nodes, (node) => {
      if (!charge(KNOWN_STEPS)) {
        return UNKNOWN;
      }
      switch (node.kind) {
        case "object":
          return memberOfObject(node.open, key, depth + 1);
        case "class":
          return memberOfClass(
            node.owner,
            key,
            undefined,
            false,
            depth + 1,
          ).map((member) => ({ ...member, member: true }));
        case "instance": {
          const given =
            node.open === undefined ? undefined : itemNamed(node.open, key);
          if (given) {
            return evaluate(given.start, given.end, depth + 1);
          }
          const members = memberOfClass(
            node.owner,
            key,
            node.own ? offset : undefined,
            true,
            depth + 1,
          );
          return node.default ? atLeast(members, "parameter-default") : members;
        }
        case "foreign":
          return foreign(node, node.file.memberOf(node.node, key));
        case "module":
          return exported(key);
        case "environment":
          return [{ kind: "environment-read" }];
        case "arguments":
          return argumentDefault(node, key, depth + 1);
        case "string":
          // `Models.MINI.value` is the string of the enum member.
          return python && key === "value" && node.member ? [node] : UNKNOWN;
        case "parameter":
          return [node];
        default:
          return UNKNOWN;
      }
    });
  };

  // --- Command-line arguments ------------------------------------------------

  let declaredArguments;
  // The options that `add_argument` declares, by the attribute they set.
  const readDeclaredArguments = () => {
    declaredArguments = new Map();
    for (const match of skeleton.matchAll(
      /(?<![\w.])([A-Za-z_]\w*)\s*\.\s*add_argument\s*\(/gu,
    )) {
      const args = items(match.index + match[0].length - 1);
      const named = (name) => args.find((item) => item.name === name);
      const dest = named("dest");
      const flags = args
        .filter((item) => !item.name && !item.spread)
        .map((item) => unquoted(item.start, item.end))
        .filter(Boolean);
      const flag = flags.find((name) => name.startsWith("--")) ?? flags[0];
      const key = dest
        ? unquoted(dest.start, dest.end)
        : flag?.replace(/^--?/u, "").replaceAll("-", "_");
      if (!key) {
        continue;
      }
      if (!declaredArguments.has(key)) {
        declaredArguments.set(key, []);
      }
      declaredArguments
        .get(key)
        .push({ fallback: named("default"), parser: match[1] });
    }
  };

  const argumentDefault = (node, key, depth) => {
    if (!declaredArguments) {
      readDeclaredArguments();
    }
    const declared = (declaredArguments.get(key) ?? []).slice(0, MAX_DEPTH);
    const own = declared.filter((option) => option.parser === node.parser);
    const defaults = collect(
      (own.length ? own : declared).filter((option) => option.fallback),
      ({ fallback }) => evaluate(fallback.start, fallback.end, depth),
    );
    return hasString(defaults)
      ? atLeast(defaults, "argument-default")
      : [{ kind: "argument" }];
  };

  // --- Paths and calls -------------------------------------------------------

  const importedFrom = (name, modules, imported) => {
    const binding = bindings.get(name);
    return Boolean(
      binding &&
        modules.includes(binding.module) &&
        (imported === undefined
          ? !binding.imported || ["*", "default"].includes(binding.imported)
          : binding.imported === imported),
    );
  };

  const evaluateName = (name, offset, depth) => {
    if (tooDeep(depth) || !charge(LOOKUP_STEPS + name.length)) {
      return UNKNOWN;
    }
    if (name === "self" || name === "this" || name === "cls") {
      const owner = structure.classAt(offset);
      return owner ? [{ kind: "instance", own: true, owner }] : UNKNOWN;
    }
    const defined = structure.definitionsAt(name, offset);
    const imported = defined ? undefined : importedValue(name);
    if (imported) {
      return imported;
    }
    if (defined) {
      return defined.found.length
        ? evaluateDefinitions(defined.found, depth + 1)
        : UNKNOWN;
    }
    const environment = python
      ? importedFrom(name, ["os"], "environ")
      : importedFrom(name, ["process", "node:process"], "env");
    return environment ? ENVIRONMENT : UNKNOWN;
  };

  // Values of another file keep the resolver of that file, which answers the
  // questions about them. Strings need nothing more.
  const foreign = (holder, nodes) =>
    nodes.map((node) => {
      if (node.kind === "string") {
        return {
          ...node,
          origin: node.origin ?? {
            index: node.valueIndex,
            source: holder.file.source,
          },
          valueIndex: undefined,
        };
      }
      return node.kind === "foreign" || OVERRIDE_SOURCES.has(node.kind)
        ? node
        : { file: holder.file, kind: "foreign", node };
    });

  // A name imported from another file of the project.
  const importedValue = (name) => {
    const binding = bindings.get(name);
    const file = binding && importedFile?.(binding);
    if (!file) {
      return undefined;
    }
    return foreign({ file: file.resolver }, file.exported());
  };

  // The environment a path starts with, as the offset after it.
  const environmentPrefix = (start, end) => {
    const text = skeleton.slice(start, Math.min(end, start + 80));
    if (python) {
      const match = text.match(/^([A-Za-z_]\w*)\s*\.\s*environ\b/u);
      return match && isOsModule(match[1]) ? start + match[0].length : -1;
    }
    const match = text.match(
      /^(?:import\s*\.\s*meta\s*\.\s*env|(?:globalThis\s*\.\s*)?([A-Za-z]+)\s*\??\.\s*env)\b/u,
    );
    return match && (!match[1] || JS_ENVIRONMENTS.has(`${match[1]}.env`))
      ? start + match[0].length
      : -1;
  };

  const isOsModule = (name) => name === "os" || importedFrom(name, ["os"]);

  // The default of `os.getenv("M", "x")` and of its relatives.
  const environmentRead = (open, depth) => {
    const args = items(open);
    const fallback =
      itemNamed(open, "default") ??
      (args[1]?.name || args[1]?.spread ? undefined : args[1]);
    const values =
      fallback && python ? evaluate(fallback.start, fallback.end, depth) : [];
    return hasString(values)
      ? atLeast(values, "environment-default")
      : [{ kind: "environment-read" }];
  };

  // The value of a call, for the few calls whose result is known.
  const evaluateCall = (path, nodes, receiver, open, depth) => {
    const args = items(open);
    const name = path.at(-1);
    if (receiver && !args.length && /^(?:strip|trim)$/u.test(name)) {
      return receiver;
    }
    if (!python && path.join(".") === "Object.values" && args.length === 1) {
      return tableValues(evaluate(args[0].start, args[0].end, depth));
    }
    if (python && receiver && name === "values") {
      return tableValues(receiver);
    }
    if (python && /^(?:Field|field|Option|Argument)$/u.test(name)) {
      return declaredDefault(name, open, depth);
    }
    if (
      python &&
      ((path.length === 2 && name === "getenv" && isOsModule(path[0])) ||
        (path.length === 1 && importedFrom(name, ["os"], "getenv")))
    ) {
      return environmentRead(open, depth);
    }
    if (name === "get" && receiver) {
      if (receiver.some((node) => node.kind === "environment")) {
        return environmentRead(open, depth);
      }
      const key = args[0] && unquoted(args[0].start, args[0].end);
      if (
        python &&
        args[0] &&
        receiver.every((node) => node.kind === "object")
      ) {
        const member = key
          ? memberOf(receiver, key, undefined, depth)
          : evaluateIndex(
              receiver,
              args[0].start,
              args[0].end,
              undefined,
              depth,
            );
        return args[1]
          ? eitherOf(member, evaluate(args[1].start, args[1].end, depth))
          : member;
      }
    }
    if (python && /^parse_(?:known_)?args$/u.test(name) && path.length > 1) {
      return [
        {
          kind: "arguments",
          parser: path.at(-2),
          unpacked: name === "parse_known_args",
        },
      ];
    }
    if (
      (path.join(".") === "Object.freeze" ||
        (path.length === 1 && name === (python ? "str" : "String"))) &&
      args.length === 1
    ) {
      return evaluate(args[0].start, args[0].end, depth);
    }
    if (python && path.length === 1 && name === "dict") {
      return [{ kind: "object", open }];
    }
    const made = nodes
      .filter((node) => node.kind === "class")
      .map(({ owner }) => ({ kind: "instance", open, owner }));
    if (made.length) {
      return made;
    }
    if (path.length === 1 && name === "cls") {
      return nodes.map((node) =>
        node.kind === "instance" ? { ...node, open, own: false } : node,
      );
    }
    if (!python && /(?:^|\.)useState$/u.test(path.join("."))) {
      return [{ kind: "list", open }];
    }
    const called =
      path.length === 1
        ? !nodes.some((node) => node.kind === "parameter") &&
          functionNamed(name)
        : receiver && methodOf(receiver, name);
    if (called) {
      return returnedBy(called, depth);
    }
    const isForeign = (node) => node.kind === "foreign";
    const elsewhere = bounded([
      ...collect(nodes.filter(isForeign), (node) =>
        foreign(node, node.file.called(node.node)),
      ),
      ...collect((receiver ?? []).filter(isForeign), (node) =>
        foreign(node, node.file.calledMember(node.node, name)),
      ),
    ]).filter((node) => node.kind !== "unknown");
    return elsewhere.length ? elsewhere : UNKNOWN;
  };

  const tableValues = (nodes) =>
    nodes.map((node) =>
      node.kind === "object" ? { kind: "values", open: node.open } : UNKNOWN[0],
    );

  // The default that a field of a data class, a pydantic model or a typer
  // command declares.
  const declaredDefault = (name, open, depth) => {
    const args = items(open);
    const first = args[0]?.name || args[0]?.spread ? undefined : args[0];
    const fallback =
      itemNamed(open, "default") ?? (name === "field" ? undefined : first);
    if (fallback) {
      return atLeast(
        evaluate(fallback.start, fallback.end, depth),
        /^[OA]/u.test(name) ? "argument-default" : "parameter-default",
      );
    }
    const factory = itemNamed(open, "default_factory");
    const head = factory
      ? skeleton.slice(factory.start, factory.end).match(/^lambda\s*:/u)
      : undefined;
    return head
      ? evaluate(factory.start + head[0].length, factory.end, depth)
      : UNKNOWN;
  };

  const evaluateIndex = (nodes, start, end, offset, depth) => {
    const key = unquoted(start, end);
    if (key !== undefined) {
      return memberOf(nodes, key, offset, depth);
    }
    const text = skeleton.slice(start, Math.min(end, start + 8));
    if (/^-?\d{1,6}$/u.test(text)) {
      return collect(nodes, (node) => elementOf(node, Number(text), depth));
    }
    const keys = evaluate(start, end, depth);
    return keys.length && keys.every((node) => node.kind === "string")
      ? collect(keys, (node) => memberOf(nodes, node.value, offset, depth))
      : nodes.some((node) => node.kind === "environment")
        ? [{ kind: "environment-read" }]
        : anyElementOf(nodes, depth);
  };

  // `name`, `name.member`, `name["key"]` and calls on them.
  const evaluatePath = (start, end, depth) => {
    const root = structure.identifierAt(start);
    let cursor = root ? start + root.length : end;
    let path = root ? [root] : [];
    let nodes;
    let receiver;
    const environmentEnd = environmentPrefix(start, end);
    if (environmentEnd > 0) {
      nodes = ENVIRONMENT;
      cursor = environmentEnd;
      path = ["environment"];
    } else if (root) {
      nodes = evaluateName(root, start, depth);
    } else {
      return UNKNOWN;
    }
    cursor = skipBlanks(cursor, end);
    for (let parts = 0; cursor < end; parts += 1) {
      if (parts > MAX_DEPTH) {
        return UNKNOWN;
      }
      const char = skeleton[cursor];
      if (char === "!" && !python) {
        cursor += 1;
      } else if (char === "." || (char === "?" && !python)) {
        cursor += char === "?" ? 2 : 1;
        cursor = skipBlanks(cursor, end);
        if (/[([]/u.test(skeleton[cursor] || "")) {
          continue;
        }
        cursor += skeleton[cursor] === "#" ? 1 : 0;
        const name = structure.identifierAt(cursor);
        if (!name) {
          return UNKNOWN;
        }
        receiver = nodes;
        nodes = memberValue(path, nodes, name, start, depth);
        path.push(name);
        cursor += name.length;
      } else if (char === "[" || char === "(") {
        const close = partnerOf(cursor);
        if (close < cursor || close >= end || !charge()) {
          return UNKNOWN;
        }
        if (char === "[") {
          if (!charge(close - cursor)) {
            return UNKNOWN;
          }
          const from = skipBlanks(cursor + 1, close);
          const to = previousCode(close - 1) + 1;
          const key = unquoted(from, to);
          nodes = key
            ? memberValue(path, nodes, key, start, depth)
            : evaluateIndex(nodes, from, to, start, depth + 1);
          path.push(key ?? "[]");
        } else {
          nodes = evaluateCall(path, nodes, receiver, cursor, depth + 1);
          path.push("()");
        }
        receiver = undefined;
        cursor = close + 1;
      } else {
        return UNKNOWN;
      }
      cursor = skipBlanks(cursor, end);
    }
    return nodes;
  };

  // A member, by the assignments to it (`CONFIG["model"] = "x"`) when they
  // decide the value, and by the object that holds it otherwise.
  const memberValue = (path, nodes, key, offset, depth) => {
    const own = ["self", "this", "cls"].includes(path[0]);
    const assigned =
      path.length === 1 && !own
        ? structure.definitionsAt(`${path[0]}.${key}`, offset)
        : undefined;
    const values = assigned?.found.length
      ? evaluateDefinitions(assigned.found, depth + 1)
      : [];
    return assigned?.complete
      ? values
      : bounded([...values, ...memberOf(nodes, key, offset, depth + 1)]);
  };

  // --- Expressions -----------------------------------------------------------

  // The operators outside brackets and strings, with their offsets, or
  // undefined when the expression is too long to read.
  const readOperators = (start, end) => {
    const operators = [];
    let index = start;
    while (index < end) {
      if (!charge(1)) {
        return undefined;
      }
      const char = skeleton[index];
      if (char === "(" || char === "[" || char === "{") {
        index = Math.max(partnerOf(index), index) + 1;
      } else if (char === '"' || char === "'" || char === "`") {
        const after = structure.stringEnd(index);
        charge(after - index);
        index = after;
      } else if (/[A-Za-z_$]/u.test(char)) {
        const word = structure.identifierAt(index);
        charge(word.length);
        if (python ? PYTHON_WORD_OPERATORS.has(word) : word === "in") {
          operators.push({ at: index, text: word });
        } else if (!python && (word === "as" || word === "satisfies")) {
          operators.push({ at: index, text: "as" });
          return operators;
        }
        index += word.length;
      } else if (char === "?" && skeleton[index + 1] === ".") {
        index += 2;
      } else if ("?|&".includes(char) && skeleton[index + 1] === char) {
        operators.push({ at: index, text: char + char });
        index += 2;
      } else {
        if (!/[\s\w.#]/u.test(char)) {
          operators.push({ at: index, text: char });
        }
        index += 1;
      }
    }
    return operators;
  };

  // The two arms of a conditional expression, or undefined.
  const conditionalArms = (start, end, operators) => {
    if (python) {
      const test = operators.findIndex((operator) => operator.text === "if");
      const other = operators.find(
        (operator, index) => index > test && operator.text === "else",
      );
      return test >= 0 && other
        ? [
            [start, operators[test].at],
            [other.at + 4, end],
          ]
        : undefined;
    }
    const test = operators.findIndex((operator) => operator.text === "?");
    if (test < 0) {
      return undefined;
    }
    let depth = 0;
    for (const operator of operators.slice(test + 1)) {
      if (operator.text === "?") {
        depth += 1;
      } else if (operator.text === ":") {
        if (depth === 0) {
          return [
            [operators[test].at + 1, operator.at],
            [operator.at + 1, end],
          ];
        }
        depth -= 1;
      }
    }
    return undefined;
  };

  const evaluateOperators = (start, end, operators, depth) => {
    const arms = conditionalArms(start, end, operators);
    if (arms) {
      return anyOf(arms.flatMap(([from, to]) => evaluate(from, to, depth)));
    }
    const alternatives = operators.filter(({ text }) =>
      python ? text === "or" : text === "||" || text === "??",
    );
    if (alternatives.length) {
      let nodes = [];
      let from = start;
      for (const operator of [...alternatives, undefined]) {
        const next = evaluate(from, operator?.at ?? end, depth);
        nodes = from === start ? next : bounded(eitherOf(nodes, next));
        if (budget.left < 0) {
          break;
        }
        from = operator ? operator.at + 2 : end;
      }
      return nodes;
    }
    const last = operators.at(-1);
    if (last.text === (python ? "and" : "&&")) {
      return [...UNKNOWN, ...evaluate(last.at + last.text.length, end, depth)];
    }
    return UNKNOWN;
  };

  const evaluateString = (start, end) => {
    const prefix = python
      ? skeleton.slice(start, start + 3).match(/^[rRuUfF]{1,2}(?=["'])/u)?.[0]
      : undefined;
    const from = start + (prefix?.length ?? 0);
    if (structure.stringEnd(from) !== end) {
      return UNKNOWN;
    }
    const width =
      python && skeleton.startsWith(skeleton[from].repeat(3), from) ? 3 : 1;
    const text = code
      .slice(from + width, end - width)
      .replaceAll(CHARACTER_ESCAPE, (_escape, byte, unit) =>
        String.fromCharCode(Number.parseInt(byte ?? unit, 16)),
      );
    const computed =
      text.includes("\\") ||
      (skeleton[from] === "`" && text.includes("${")) ||
      (/f/iu.test(prefix ?? "") && text.includes("{"));
    return computed
      ? UNKNOWN
      : [
          {
            kind: "string",
            source: "literal",
            value: text.trim(),
            valueIndex: from + width,
          },
        ];
  };

  const evaluateTerm = (start, end, depth) => {
    const char = skeleton[start];
    if (
      /["'`]/u.test(char) ||
      (python && /^[A-Za-z]{1,2}["']/u.test(skeleton.slice(start, start + 3)))
    ) {
      return evaluateString(start, end);
    }
    if (char === "{" || char === "[") {
      return partnerOf(start) === end - 1
        ? [{ kind: char === "{" ? "object" : "list", open: start }]
        : UNKNOWN;
    }
    const word = structure.identifierAt(start);
    if (word === "new" || word === "await") {
      return evaluate(start + word.length, end, depth);
    }
    return evaluatePath(start, end, depth);
  };

  const evaluateRange = (start, end, depth) => {
    if (skeleton[start] === "(" && partnerOf(start) === end - 1) {
      return items(start).length > 1
        ? [{ kind: "list", open: start }]
        : evaluate(start + 1, end - 1, depth);
    }
    let operators = readOperators(start, end);
    if (!operators) {
      return UNKNOWN;
    }
    if (operators.at(-1)?.text === "as") {
      end = previousCode(operators.pop().at - 1) + 1;
      if (!operators.length) {
        return evaluate(start, end, depth);
      }
    }
    // A trailing `!` only tells TypeScript that the value is not null.
    operators = operators.filter(
      ({ at, text }) => python || text !== "!" || at === start,
    );
    return operators.length
      ? evaluateOperators(start, end, operators, depth)
      : evaluateTerm(start, end, depth);
  };

  /**
   * Evaluate the expression between two offsets.
   *
   * @param {number} start Offset of the expression
   * @param {number} end Offset after it
   * @param {number} [depth] Steps taken so far
   * @returns {Object[]} The values it can have
   */
  const evaluate = (start, end, depth = 0) => {
    const from = skipBlanks(start, end);
    const to = previousCode(end - 1) + 1;
    if (!charge(KNOWN_STEPS + from - start + end - to) || to <= from) {
      return UNKNOWN;
    }
    const key = `${from}:${to}`;
    const known = results.get(key);
    if (known) {
      return known;
    }
    if (tooDeep(depth) || !charge()) {
      return UNKNOWN;
    }
    // An expression that leads back to itself has no value of its own.
    results.set(key, UNKNOWN);
    const before = budget.truncated;
    const nodes = distinct(evaluateRange(from, to, depth + 1));
    if (budget.truncated === before) {
      results.set(key, nodes);
    } else {
      results.delete(key);
    }
    return nodes;
  };

  // Run one question of the caller with a fresh allowance of steps.
  const ask = (question) => {
    if (fileStepsLeft <= 0 || budget.projectLeft <= 0) {
      return [];
    }
    budget.left = MAX_STEPS;
    const nodes = question();
    fileStepsLeft -= MAX_STEPS - budget.left;
    budget.projectLeft -= MAX_STEPS - budget.left;
    return nodes.filter((node) => node.kind === "string");
  };

  // What another file asks about a value of this one, at its own expense.
  const answer = (question) => {
    if (budget.waiting >= MAX_WAITING_FILES) {
      budget.truncated += 1;
      return UNKNOWN;
    }
    budget.waiting += 1;
    try {
      return charge() ? question() : UNKNOWN;
    } finally {
      budget.waiting -= 1;
    }
  };
  const exported = (name) => {
    const block = functionNamed(name);
    return block
      ? [{ block, kind: "function" }]
      : evaluateName(name, skeleton.length, 0);
  };
  const asNodes = (node) => (node ? [node] : UNKNOWN);

  return {
    calledMember: (node, name) =>
      answer(() => {
        const method =
          node?.kind === "module"
            ? functionNamed(name)
            : methodOf(asNodes(node), name);
        return method ? returnedBy(method, 1) : UNKNOWN;
      }),
    called: (node) =>
      answer(() =>
        node?.kind === "class"
          ? [{ kind: "instance", owner: node.owner }]
          : node?.kind === "function"
            ? returnedBy(node.block, 1)
            : UNKNOWN,
      ),
    elementOf: (node, position) => answer(() => elementOf(node, position, 1)),
    elementsOf: (node) => answer(() => anyElementOf(asNodes(node), 1)),
    exported: (name) => answer(() => exported(name)),
    memberOf: (node, key) =>
      answer(() => memberOf(asNodes(node), key, undefined, 1)),
    items,
    stringsOf: (start, end) => ask(() => evaluate(start, end)),
    stringsOfMember: (start, end, key) =>
      ask(() => memberOf(evaluate(start, end), key, undefined, 0)),
    unquoted,
  };
};
