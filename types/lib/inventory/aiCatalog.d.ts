export declare const catalogMakerId: (maker: any) => string;
/**
 * Display name of a maker: the hand table, else the catalogue's own display
 * name when the maker has a catalogue, else the namespace as given.
 *
 * @param {string} maker Maker id
 * @returns {string|undefined} Display name
 */
export declare const catalogMakerDisplayName: (maker: string) => string | undefined;
/**
 * The first twelve characters of the catalogue digest, recorded on a model
 * the catalogue confirmed.
 *
 * @type {string}
 */
export declare const CATALOG_DIGEST: string;
/**
 * The providers an environment variable name names. A source file that reads
 * `NANO_GPT_API_KEY` uses the provider the catalogue holds that key for.
 *
 * @param {string} name Environment variable name
 * @returns {string[]} The cdxgen provider ids, biggest catalogue first
 */
export declare const providersByEnvironmentVariable: (name: string) => string[];
/**
 * The providers a piece of evidence names, with the plan and region variants
 * dropped when the provider they extend is named too: an environment
 * variable a catalogue gives to a service and its coding plan names the
 * service.
 *
 * @param {string[]} ids Provider ids the evidence names
 * @returns {string[]} The ids that are no variant of another named id
 */
export declare const baseProvidersNamed: (ids: string[]) => string[];
/**
 * The providers an npm package name names: an AI SDK package of the provider
 * or a native `@opencode/ai/providers/*` entrypoint.
 *
 * @param {string} name Package name
 * @returns {string[]} The cdxgen provider ids, biggest catalogue first
 */
export declare const providersByNpmPackage: (name: string) => string[];
/**
 * The providers that answer on a host. A host that a plan or sign-in variant
 * shares with its base provider names every provider behind it, because a
 * host alone cannot separate them; the caller decides with the rest of the
 * evidence.
 *
 * @param {string} host Host name
 * @returns {string[]} The cdxgen provider ids, biggest catalogue first
 */
export declare const providersByHost: (host: string) => string[];
/**
 * The provider a name names: a catalogue provider id or a display name, when
 * exactly one provider carries it. An OpenAI-compatible client that names
 * itself `name: "minimax"` names its provider this way.
 *
 * @param {string} name Provider id or display name
 * @returns {string|undefined} The cdxgen provider id
 */
export declare const catalogProviderByName: (name: string) => string | undefined;
/**
 * Parse a model reference written as `provider/model#variant`. Only the
 * first segment is the provider, because a model id may itself carry
 * slashes (`openrouter/anthropic/claude-haiku-4-5` names the provider
 * openrouter and the model anthropic/claude-haiku-4-5). A bare name names
 * no provider.
 *
 * @param {string} reference Model reference as written in a configuration or
 *   in source
 * @returns {{ provider?: string, model: string, variant?: string }} The
 *   provider, the model id and the variant
 */
export declare function parseModelReference(reference: string): {
    provider?: string;
    model: string;
    variant?: string;
};
/**
 * Resolve a model reference against the catalogue.
 *
 * The lookup is by provider and id, because the same id means different
 * things on different providers (`openai/gpt-5.2` is a model on a routing
 * gateway and a Hugging Face organisation and repository everywhere else).
 * The lookup order is: the provider-specific alias, the
 * reference as an index key, the model part as a bare canonical id, the
 * canonical model the provider serves under exactly that part, then the same
 * for the id without its service-tier suffix. A reference that resolves
 * carries the catalogue entry; one that does not names, at most, the one
 * canonical model its bare name resembles, which is never emitted as a
 * fact of its own.
 *
 * @param {string} reference Model reference, `provider/model#variant` or a bare id
 * @param {{ provider?: string }} [context] The provider the code names, when
 *   the reference itself does not
 * @returns {{
 *   provider?: string, modelId: string, variant?: string, serviceTier?: string,
 *   known: boolean, indexedAs?: string, canonicalId?: string,
 *   entry?: object, nameMatch?: string,
 * }|undefined} The resolution, or undefined for an empty reference
 */
export declare function resolveCatalogModel(reference: string, context?: {
    provider?: string;
}): {
    provider?: string;
    modelId: string;
    variant?: string;
    serviceTier?: string;
    known: boolean;
    indexedAs?: string;
    canonicalId?: string;
    entry?: object;
    nameMatch?: string;
} | undefined;
/**
 * Whether a bare model name is a placeholder no catalogue lists, so it
 * should not be emitted as a model at all.
 *
 * @param {string} modelName Bare model name, no provider segment
 * @returns {boolean} true when the name is a placeholder
 */
export declare const isPlaceholderModelName: (modelName: string) => boolean;
//# sourceMappingURL=aiCatalog.d.ts.map