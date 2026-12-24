export declare const MAX_COMPUTED_MEMBER_VALUES = 32;
export declare const unwrapTypeWrappers: (node: any) => any;
/**
 * The container of string literals a `const` initializer states: an array or
 * object, possibly nested, frozen or typed, whose every element is a string
 * literal.
 *
 * @param {object} initNode The declarator's initializer
 * @param {function(): boolean} canFreeze False when the file declares its own `Object`
 * @returns {object|undefined} `{tree, frozen}`, or undefined for anything else
 */
export declare const stringContainerOfInit: (initNode: {
    "": Function;
}, canFreeze: any) => object | undefined;
/**
 * The container a TypeScript enum states when every member has a string
 * literal initializer. The compiler rejects writes to enum members.
 *
 * @param {object} enumNode The TSEnumDeclaration
 * @returns {object|undefined} `{tree, frozen, isEnum}`
 */
export declare const stringContainerOfEnum: (enumNode: object) => object | undefined;
/**
 * Whether one reference to a container leaves it unchanged and unshared: a
 * read that ends at a string, a read-only method, or a use that only copies
 * the strings out. A write, an alias, a call that receives the object and an
 * export all answer false.
 *
 * @param {object} referencePath Babel path of the identifier
 * @param {object} container The container the identifier refers to
 * @param {function(object): boolean} isWriteTarget Whether the end of a member chain is written
 * @returns {boolean} True when the reference cannot change the container
 */
export declare const isReadOnlyContainerReference: (referencePath: object, container: {
    "": Function;
}, isWriteTarget: any) => boolean;
/**
 * What a member read of a container by index yields. A step whose index resolves picks
 * that entry; any other computed step can pick every entry.
 *
 * @param {object} memberNode The member expression
 * @param {function(object): object|undefined} containerOf The container a root identifier refers to
 * @param {function(object): *} resolveIndex The fixed value of an index, or undefined
 * @returns {{values: string[], chosen: boolean}|undefined} The strings, with
 *   `chosen` set when the code picks among them at run time; undefined when
 *   this is no indexed read of a string in a container
 */
export declare const readStringContainer: (memberNode: {
    "": Function;
    "": Function;
}, containerOf: any, resolveIndex: any) => {
    values: string[];
    chosen: boolean;
} | undefined;
//# sourceMappingURL=stringContainers.d.ts.map