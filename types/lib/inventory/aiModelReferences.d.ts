/**
 * Create the resolver of one source file.
 *
 * @param {Object} structure Index from createSourceStructure
 * @param {Map<string, {module: string, imported?: string}>} bindings Names the
 *   file imports
 * @param {(binding: Object) => Object|undefined} [importedFile] Finds the file
 *   of the project that a binding comes from, as the resolver of that file and
 *   the `name` it is exported under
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