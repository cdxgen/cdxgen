/** Project types treated as AI-related inventory for collection and parsing. */
export declare const AI_INVENTORY_PROJECT_TYPES: string[];
/**
 * Set of file-kind labels that identify AI instruction and agent-definition
 * files (for example copilot instructions, crew agents/tasks, custom tools).
 */
export declare const AI_INSTRUCTION_FILE_KINDS: Set<string>;
/** Constant label used to classify AI skill definition files. */
export declare const AI_SKILL_FILE_KIND = "skill-file";
/** Constant label used to classify MCP (Model Context Protocol) config files. */
export declare const MCP_CONFIG_FILE_KIND = "mcp-config";
/**
 * Read a property value from an inventory subject.
 *
 * @param {Object} subject component or service
 * @param {string} name property name
 * @returns {string|undefined} matching property value
 */
export declare function inventoryPropertyValue(subject: Object, name: string): string | undefined;
/**
 * Determine whether CLI project type options include an AI inventory selector.
 *
 * @param {string|string[]|undefined} optionValue raw CLI option value
 * @param {string} type AI inventory type
 * @returns {boolean} true when the requested type is enabled
 */
export declare function optionIncludesAiInventoryProjectType(optionValue: string | string[] | undefined, type: string): boolean;
/**
 * Determine whether every project type the scan selects is an AI inventory
 * type, so a combination such as `-t ai,mcp` is an AI scan of two kinds
 * rather than a JavaScript one with AI extras. A mixed selection such as
 * `-t js,ai` is a JavaScript scan: the JavaScript components stay in the BOM
 * next to the AI inventory.
 *
 * @param {object} options CLI options
 * @returns {boolean} true when at least one type is selected and every selected type is an AI inventory type
 */
export declare function isAiInventoryOnlyScan(options: object): boolean;
/**
 * Classify an inventory subject into AI inventory types.
 *
 * @param {Object} subject component or service
 * @returns {string[]} matching inventory types
 */
export declare function inventoryTypesForSubject(subject: Object): string[];
/**
 * Check whether a subject belongs to a specific AI inventory type.
 *
 * @param {Object} subject component or service
 * @param {string} type AI inventory type
 * @returns {boolean} true when the subject matches
 */
export declare function matchesAiInventoryType(subject: Object, type: string): boolean;
/**
 * Check whether a subject should be excluded by an AI inventory type filter.
 *
 * @param {Object} subject component or service
 * @param {string} type AI inventory type
 * @returns {boolean} true when the subject matches the exclusion
 */
export declare function matchesAiInventoryExcludeType(subject: Object, type: string): boolean;
/**
 * Filter components or services by requested AI inventory types.
 *
 * @param {Object[]} subjects inventory subjects
 * @param {string[]} types allowed AI inventory types
 * @returns {Object[]} filtered subjects
 */
export declare function filterInventorySubjectsByTypes(subjects: Object[], types: string[]): Object[];
/**
 * Filter dependency edges to include only retained AI inventory subjects.
 *
 * @param {Object[]} dependencies dependency edges
 * @param {Object[]} components retained components
 * @param {Object[]} services retained services
 * @returns {Object[]} filtered dependency edges
 */
export declare function filterInventoryDependencies(dependencies: Object[], components: Object[], services: Object[]): Object[];
/**
 * Collect AI inventory subjects and dependency edges for the requested types.
 *
 * @param {string} discoveryPath directory or file being analyzed
 * @param {Object} options collection options
 * @param {string[]} types requested inventory types
 * @returns {{ components: Object[], dependencies: Object[], services: Object[] }} AI inventory
 */
export declare function collectAiInventory(discoveryPath: string, options: Object, types: string[]): {
    components: Object[];
    dependencies: Object[];
    services: Object[];
};
/**
 * Summarize collected AI inventory counts for reporting.
 *
 * @param {{ components?: Object[], services?: Object[] }} inventory collected AI inventory
 * @returns {{
 *   aiComponentCount: number,
 *   aiServiceCount: number,
 *   instructionCount: number,
 *   mcpConfigCount: number,
 *   skillComponentCount: number,
 * }} summary counts
 */
export declare function summarizeAiInventory(inventory: {
    components?: Object[];
    services?: Object[];
}): {
    aiComponentCount: number;
    aiServiceCount: number;
    instructionCount: number;
    mcpConfigCount: number;
    skillComponentCount: number;
};
//# sourceMappingURL=aiInventory.d.ts.map