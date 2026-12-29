/**
 * The catalogue of messages cdxgen reports when something goes wrong.
 *
 * Every entry has a code, one sentence on what happened and one on what to do.
 * A code is `CDX` and four digits, taken from the range of its area in
 * {@link MESSAGE_AREAS}. A code never changes its meaning and is never given to
 * another message, so it can be searched for and matched in a script.
 * `docs/MESSAGES.md` is generated from this file by
 * `contrib/gen-messages-doc.mjs`.
 *
 * Texts hold no version of a tool and no image tag. Such things are values that
 * the caller passes in, and container images come from {@link containerImage}.
 */
/** The areas of the catalogue and the range of numbers each one owns. */
export declare const MESSAGE_AREAS: Readonly<{
    cli: {
        title: string;
        from: number;
        to: number;
    };
    output: {
        title: string;
        from: number;
        to: number;
    };
    java: {
        title: string;
        from: number;
        to: number;
    };
    javascript: {
        title: string;
        from: number;
        to: number;
    };
    python: {
        title: string;
        from: number;
        to: number;
    };
    compiled: {
        title: string;
        from: number;
        to: number;
    };
    scripting: {
        title: string;
        from: number;
        to: number;
    };
    containers: {
        title: string;
        from: number;
        to: number;
    };
    network: {
        title: string;
        from: number;
        to: number;
    };
    analysis: {
        title: string;
        from: number;
        to: number;
    };
}>;
/**
 * The reference of a cdxgen container image at the tag of this release.
 *
 * @param {string} [variant] Name after `cdxgen-`, such as `temurin-java21`.
 *   Without one the default image is named.
 * @returns {string} Image reference with its tag
 */
export declare function containerImage(variant?: string): string;
/**
 * The page that describes a code.
 *
 * @param {string} code Message code
 * @returns {string} URL of the heading in the generated documentation
 */
export declare function messageDocUrl(code: string): string;
/** Every message, keyed by its code. */
export declare const MESSAGES: Readonly<{
    [k: string]: Readonly<{
        code: string;
        area: string;
        severity: string;
        what: string;
        action: string;
        image?: string | undefined;
        doc: string;
    }>;
}>;
/**
 * Fill the placeholders of a catalogue entry.
 *
 * A placeholder without a value takes a neutral word and is listed in
 * `missing`, which tests use to find a call site that passes too little. The
 * `{image}` placeholder has a default image for the entries that name one.
 *
 * @param {string} code Message code
 * @param {Object} [values] Values by placeholder name
 * @returns {{code: string, what: string, action: string, text: string, missing: string[]}}
 *   The filled message. `text` is the code and the two sentences on two lines.
 * @throws {Error} When the code is not in the catalogue
 */
export declare function formatMessage(code: string, values?: Object): {
    code: string;
    what: string;
    action: string;
    text: string;
    missing: string[];
};
/**
 * Record a catalogue message as a note. Notes of one code are folded together.
 *
 * @param {string} code Message code
 * @param {Object} [values] Values by placeholder name
 * @param {Object} [context] Where the problem happened
 * @param {string} [context.ecosystem] Ecosystem that was being scanned
 * @param {string} [context.subject] Path, module or image concerned
 * @param {boolean} [context.decision] Whether the user has to decide something,
 *   which keeps the note from being folded
 * @returns {{code: string, what: string, action: string, text: string, missing: string[]}}
 *   The filled message
 */
export declare function reportMessage(code: string, values?: Object, { ecosystem, subject, decision }?: {
    ecosystem?: string;
    subject?: string;
    decision?: boolean;
}): {
    code: string;
    what: string;
    action: string;
    text: string;
    missing: string[];
};
/**
 * Report what ended a command. A catalogue value has a length limit, so a
 * longer reason is also printed whole.
 *
 * @param {string} code Message code, whose text has a `{reason}` placeholder
 * @param {{reason: string}} values Values by placeholder name
 * @returns {void}
 */
export declare function reportFailure(code: string, values: {
    reason: string;
}): void;
//# sourceMappingURL=messages.d.ts.map