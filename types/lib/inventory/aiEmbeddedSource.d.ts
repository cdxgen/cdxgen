export type AiTextSource = {
    /**
     * Language of the code; undefined for
     * configuration, prose and shell text, where a model may be unquoted
     */
    language: string | undefined;
    /**
     * Views of
     * the text, as maskSource returns them
     */
    masked: {
        code: string;
        raw: string;
        skeleton: string;
    };
    /**
     * Line of the file an offset of
     * the views stands for; absent when the offsets are those of the file
     */
    lineAt?: (index: number) => number;
};
export type ConfigModel = {
    index: number;
    kind: string;
    value: string;
    valueIndex: number;
};
/**
 * The texts to scan for a file, masked and ready for the collector.
 *
 * @param {string} filePath Path of the file, whose extension decides
 * @param {string} raw Content of the file
 * @returns {AiTextSource[]} At least one text
 */
export declare const textSourcesOf: (filePath: string, raw: string) => AiTextSource[];
/**
 * Whether a model read from configuration, prose or shell text is declared
 * there. A quoted value is. An unquoted one is when it is the whole value of a
 * key that starts its line, or an entry of a YAML flow mapping, and not when
 * the key is a word in a sentence, a type annotation or a schema property.
 *
 * @param {string} filePath Path of the file
 * @param {string} text Text the match was found in
 * @param {{index: number, value: string, valueIndex: number}} match Model
 *   found by the collector
 * @returns {boolean} true when the text declares the model
 */
export declare const isDeclaredInConfig: (filePath: string, text: string, match: {
    index: number;
    value: string;
    valueIndex: number;
}) => boolean;
/**
 * The models that YAML gives as a mapping, `model:` with a `name` or `id`
 * below it. The value counts when it has the form of a Hub id, when it
 * starts with the name of a known family or when a setting of an inference
 * call stands next to it, since `model:` also heads
 * the description of cars and database tables.
 *
 * @param {string} filePath Path of the file
 * @param {string} text Text of the file with its comments blanked
 * @returns {ConfigModel[]} Models found
 */
export declare const modelsInMappings: (filePath: string, text: string) => ConfigModel[];
//# sourceMappingURL=aiEmbeddedSource.d.ts.map