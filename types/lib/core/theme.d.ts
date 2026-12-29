/**
 * Colours, symbols and bar glyphs for terminal output, named by meaning.
 *
 * Layer 0: imports nothing outside `lib/core`.
 */
export type Theme = {
    /**
     * Whether the style functions add colour
     */
    color: boolean;
    /**
     * Whether the symbols are unicode
     */
    unicode: boolean;
    /**
     * Style for a good outcome
     */
    success: (s: string) => string;
    /**
     * Style for something to check
     */
    warning: (s: string) => string;
    /**
     * Style for a failure
     */
    failure: (s: string) => string;
    /**
     * Style for secondary text
     */
    muted: (s: string) => string;
    /**
     * Style for highlights
     */
    accent: (s: string) => string;
    /**
     * Style for emphasis
     */
    strong: (s: string) => string;
    /**
     * Characters by meaning
     */
    symbols: {
        success: string;
        warning: string;
        failure: string;
        skipped: string;
        note: string;
        bullet: string;
        ellipsis: string;
        separator: string;
        times: string;
        frames: readonly string[];
    };
    /**
     * Six distinct fill characters
     */
    barParts: readonly string[];
    /**
     * Style for the bar part at an index
     */
    barStyle: (index: number, s: string) => string;
};
/**
 * @typedef {object} Theme
 * @property {boolean} color Whether the style functions add colour
 * @property {boolean} unicode Whether the symbols are unicode
 * @property {(s: string) => string} success Style for a good outcome
 * @property {(s: string) => string} warning Style for something to check
 * @property {(s: string) => string} failure Style for a failure
 * @property {(s: string) => string} muted Style for secondary text
 * @property {(s: string) => string} accent Style for highlights
 * @property {(s: string) => string} strong Style for emphasis
 * @property {{success: string, warning: string, failure: string, skipped: string, note: string, bullet: string, ellipsis: string, separator: string, times: string, frames: readonly string[]}} symbols Characters by meaning
 * @property {readonly string[]} barParts Six distinct fill characters
 * @property {(index: number, s: string) => string} barStyle Style for the bar part at an index
 */
/**
 * Build a theme. Without colour every style function returns its input.
 *
 * @param {object} [options] Theme inputs
 * @param {boolean} [options.color] Add colour and bold
 * @param {boolean} [options.unicode] Use unicode symbols
 * @param {16|256} [options.depth] Number of colours the terminal has
 * @returns {Theme} Theme
 */
export declare function resolveTheme({ color, unicode, depth, }?: {
    color?: boolean;
    unicode?: boolean;
    depth?: 16 | 256;
}): Theme;
/**
 * Draw one bar for a value out of a maximum, padded to the width. Unicode bars
 * are exact to an eighth of a cell. A value above zero always shows something.
 *
 * @param {Theme} theme Theme
 * @param {number} value Value to draw
 * @param {number} max Value that fills the whole width
 * @param {number} width Width in cells
 * @returns {string} Bar of exactly `width` cells
 */
export declare function renderBar(theme: Theme, value: number, max: number, width: number): string;
/**
 * Draw one bar divided in proportion to several values. Every value above zero
 * gets at least one cell; when there are more such values than cells, the
 * smallest are left out.
 *
 * @param {Theme} theme Theme
 * @param {{value: number, tone?: string}[]} parts Values, in drawing order. A
 *   tone names the role of the theme to draw with instead of a bar colour
 * @param {number} width Width in cells
 * @returns {string} Bar of exactly `width` cells
 */
export declare function renderShareBar(theme: Theme, parts: {
    value: number;
    tone?: string;
}[], width: number): string;
/**
 * Cells of one part of a share bar, also used as its mark in the legend.
 *
 * @param {Theme} theme Theme
 * @param {{tone?: string}} part Part
 * @param {number} index Position of the part in the bar
 * @param {number} [cells=1] Number of cells
 * @returns {string} Styled cells
 */
export declare function partStyle(theme: Theme, part: {
    tone?: string;
}, index: number, cells?: number): string;
/**
 * Cut text to a width, ending in the ellipsis when something was removed.
 * Escape sequences take no width and are kept whole.
 *
 * @param {string} text Text of a single line
 * @param {number} width Width in cells
 * @param {Theme} theme Theme that names the ellipsis
 * @returns {string} Text no wider than `width`
 */
export declare function fitText(text: string, width: number, theme: Theme): string;
/**
 * Write a count with commas between the thousands.
 *
 * @param {number} n Count
 * @returns {string} Grouped digits, "0" for a value that is not a number
 */
export declare function formatCount(n: number): string;
/**
 * Write a duration as `0.4s`, `7.3s`, `2m 05s` or `1h 02m`.
 *
 * @param {number} ms Milliseconds
 * @returns {string} Short duration
 */
export declare function formatDuration(ms: number): string;
//# sourceMappingURL=theme.d.ts.map