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
export declare const createBudget: () => {
    left: number;
    projectLeft: number;
    truncated: number;
    waiting: number;
};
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
export declare const createModelReferenceResolver: (structure: Object, bindings: Map<string, {
    module: string;
    imported?: string;
}>, importedFile?: (binding: Object) => Object | undefined) => {
    items: Function;
    stringsOf: Function;
    stringsOfMember: Function;
    unquoted: Function;
};
//# sourceMappingURL=aiModelReferences.d.ts.map