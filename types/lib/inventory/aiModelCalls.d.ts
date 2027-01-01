/**
 * Read the callee in front of an opening parenthesis: its dotted names, and
 * the call it continues, as in `OpenAI().chat.completions.create(`.
 *
 * @param {Object} structure Index from createSourceStructure
 * @param {number} open Offset of the parenthesis
 * @returns {{ inner?: number, segments: string[], start: number }|undefined}
 *   Callee, with the parenthesis of the call it continues as `inner`
 */
export declare const calleeBefore: (structure: Object, open: number) => {
    inner?: number;
    segments: string[];
    start: number;
} | undefined;
/**
 * The model an Amazon Resource Name names, or the value itself when it is no
 * resource name.
 *
 * @param {string} value Value of a model argument
 * @returns {string|undefined} Model id; undefined for a resource, such as an
 *   application inference profile, that hides which model it runs
 */
export declare const modelOfResourceName: (value: string) => string | undefined;
/**
 * Whether a value is a path or an address of a file and no model name.
 *
 * @param {string} value Value of a model argument
 * @returns {boolean} true for `C:/models/x`, `s3://bucket/x` or `lamp.gltf`
 */
export declare const isFileReference: (value: string) => boolean;
/**
 * Find the models that the recognised calls of a source name.
 *
 * @param {Object} options Options
 * @param {Object} options.structure Index from createSourceStructure
 * @param {Object} options.resolver Resolver of the same source, from
 *   createModelReferenceResolver
 * @param {Map<string, Object>} options.bindings Names the file imports
 * @param {Set<string>} options.factoryNames Variables that hold a Vercel AI
 *   SDK provider
 * @param {(segments: string[], index: number) => Object|undefined} options.classify
 *   What the collector knows about a callee
 * @param {(segments: string[], index: number) => Object|undefined} options.classifyReceiver
 *   The same for the receiver of `from_pretrained`
 * @param {(url: string) => Object|undefined} options.classifyEndpoint The same
 *   for the URL of an HTTP request
 * @param {(binding: Object) => boolean} [options.isProjectModule] Whether an
 *   import comes from a file of the project and not from a library
 * @param {(name: string) => string|undefined} options.providerByName Provider
 *   id of a name that LangChain uses
 * @returns {{ aliases: Set<string>, sightings: { classification?: Object, index: number, kind: string, source: string, value: string, valueIndex?: number, assetType?: string, modelCreator?: string, modelFamily?: string }[] }}
 *   One sighting for each call and model, and the names that stand for a
 *   group of models
 */
export declare const scanModelCalls: (options: {
    structure: Object;
    resolver: Object;
    bindings: Map<string, Object>;
    factoryNames: Set<string>;
    classify: (segments: string[], index: number) => Object | undefined;
    classifyReceiver: (segments: string[], index: number) => Object | undefined;
    classifyEndpoint: (url: string) => Object | undefined;
    isProjectModule?: (binding: Object) => boolean;
    providerByName: (name: string) => string | undefined;
}) => {
    aliases: Set<string>;
    sightings: {
        classification?: Object;
        index: number;
        kind: string;
        source: string;
        value: string;
        valueIndex?: number;
        assetType?: string;
        modelCreator?: string;
        modelFamily?: string;
    }[];
};
//# sourceMappingURL=aiModelCalls.d.ts.map