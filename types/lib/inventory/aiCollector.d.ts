import "../core/directoryOrder.js";
export declare const defaultServiceNameForProvider: (provider: any) => string;
/**
 * The bom-ref the source collectors give the service of a provider, so a
 * service a configuration parser names and one the source collectors find
 * share one identity instead of splitting in two.
 *
 * @param {string} provider Provider id as some source named it
 * @returns {string} The service bom-ref
 */
export declare const inferenceServiceRef: (provider: string) => string;
/**
 * Create or extend the model component a seed names, and fill the facts the
 * catalogue states about the reference.
 *
 * @param {Map<string, object>} componentsByKey Shared component index
 * @param {object} seed Model seed (modelId, provider, modelCreator, ...)
 * @param {string} [occurrenceLocation] Source location of the sighting
 * @returns {object} The model component
 */
export declare const createModelComponent: (componentsByKey: Map<string, object>, seed: object, occurrenceLocation?: string) => object;
/**
 * Collect AI-related inventory from JavaScript and TypeScript sources.
 *
 * @param {string} discoveryPath directory or file being analyzed
 * @param {Object} [options={}] collection options
 * @returns {{ components: Object[], dependencies: Object[], services: Object[] }} AI inventory
 */
export declare function collectJsAiInventory(discoveryPath: string, options?: Object): {
    components: Object[];
    dependencies: Object[];
    services: Object[];
};
/**
 * Collect AI inventory from local Hugging Face repository metadata files.
 *
 * @param {string} discoveryPath directory or file being analyzed
 * @param {Object} [options={}] collection options
 * @returns {{ components: Object[], dependencies: Object[], services: Object[] }} AI inventory
 */
export declare function collectHuggingFaceRepoAiInventory(discoveryPath: string, options?: Object): {
    components: Object[];
    dependencies: Object[];
    services: Object[];
};
/**
 * Collect AI-related inventory from Python sources.
 *
 * @param {string} discoveryPath directory or file being analyzed
 * @param {Object} [options={}] collection options
 * @returns {{ components: Object[], dependencies: Object[], services: Object[] }} AI inventory
 */
export declare function collectPythonAiInventory(discoveryPath: string, options?: Object): {
    components: Object[];
    dependencies: Object[];
    services: Object[];
};
/**
 * Collect AI-related inventory from notebook sources.
 *
 * @param {string} discoveryPath directory or file being analyzed
 * @param {Object} [options={}] collection options
 * @returns {{ components: Object[], dependencies: Object[], services: Object[] }} AI inventory
 */
export declare function collectNotebookAiInventory(discoveryPath: string, options?: Object): {
    components: Object[];
    dependencies: Object[];
    services: Object[];
};
/**
 * Collect AI-related inventory from prompt and agent configuration files.
 *
 * @param {string} discoveryPath directory or file being analyzed
 * @param {Object} [options={}] collection options
 * @returns {{ components: Object[], dependencies: Object[], services: Object[] }} AI inventory
 */
export declare function collectPromptConfigAiInventory(discoveryPath: string, options?: Object): {
    components: Object[];
    dependencies: Object[];
    services: Object[];
};
//# sourceMappingURL=aiCollector.d.ts.map