import "../core/directoryOrder.js";
/**
 * The open blocks and brackets of a file, innermost last. How many of each type
 * are open is counted, so that a closer without an opener, of which a file can
 * hold any number, is answered without looking through the frames.
 *
 * @param {Object[]} frames Array that holds the frames
 * @returns {{push: Function, pop: Function, close: Function}} The operations
 *   that change `frames`
 */
export declare function trackFrames(frames: Object[]): {
    push: Function;
    pop: Function;
    close: Function;
};
/**
 * The modules and classes a Ruby source file declares, with the scope each is
 * written in: `module A; class B::C` gives `A` at the top level and `B::C`
 * inside `A`. `Name = Struct.new(...)`, `Class.new`, `Module.new` and
 * `Data.define` count as declarations. Comments, strings, heredocs, regular
 * expressions and everything after `__END__` are skipped. What a singleton
 * class or a method body holds is left out, since no constant path names it.
 *
 * This is a single pass over the text that keeps track of the open blocks,
 * not a parser, so a file with unusual syntax can yield fewer names.
 *
 * @param {string} text Ruby source
 * @returns {{scope: string[], path: string, absolute: boolean}[]} Declarations
 *   in source order, `scope` holding the path of each enclosing module, the
 *   outermost first
 */
export declare function scanRubyConstants(text: string): {
    scope: string[];
    path: string;
    absolute: boolean;
}[];
/**
 * The constants the Ruby files of a project declare, by file. Tests, examples,
 * templates and `vendor`, where Bundler installs gems, are left out.
 *
 * @param {string} directory Project directory
 * @returns {Map<string, string[]>} Full constant names by the path of the file
 *   relative to the project
 */
export declare function readProjectConstants(directory: string): Map<string, string[]>;
/**
 * The constants the library files of an installed gem declare, the ones it
 * reopens included.
 *
 * @param {{directory: string, requirePaths: string[]}} gem Installed gem
 * @param {{bytes: number}} [scan] Bytes left for all gems, counted down
 * @returns {Map<string, {inOwnFile: boolean}>} Full constant names;
 *   `inOwnFile` when a file named after the constant declares it, such as
 *   `rack/attack.rb` for `Rack::Attack`
 */
export declare function readGemConstants(gem: {
    directory: string;
    requirePaths: string[];
}, scan?: {
    bytes: number;
}): Map<string, {
    inOwnFile: boolean;
}>;
/**
 * The directories of installed gems by their names. A gem home holds `gems`
 * and, for the gems of git sources, `bundler/gems`; a Bundler path such as
 * `vendor/bundle` holds one home per Ruby, `ruby/3.4.0`.
 *
 * @param {(string|undefined)[]} homes Gem homes or Bundler paths, the
 *   preferred ones first. One can list several, as GEM_PATH does
 * @returns {{gems: Map<string, Object>, gitGems: Map<string, Object>}}
 *   Gems by `<name>-<version>[-<platform>]` and git checkouts by
 *   `<repository>-<revision>`
 */
export declare function listInstalledGems(homes: (string | undefined)[]): {
    gems: Map<string, Object>;
    gitGems: Map<string, Object>;
};
/**
 * The constants each gem of a BOM defines, read from the installed files.
 *
 * Gems reopen the modules of other gems and the classes of Ruby. A constant
 * is given to one gem only: the one that declares it, or for a constant that
 * several declare the one `definingGem` finds. One that stays unclear is given
 * to none. A constant of the Ruby runtime is only given to the gem Ruby ships
 * it as, and one named after a gem of the BOM that has no installed files is
 * left to that gem.
 *
 * Only the outermost names are returned: `Rack` stands for everything below it
 * that no other gem defines. Nested names would tell a reader nothing more, and
 * atom searches the calls of the project once for each name.
 *
 * @param {Object[]} components Gem components with name, version, purl and
 *   properties
 * @param {(string|undefined)[]} homes Gem homes or Bundler paths
 * @param {number} [maxBytes] Bytes of Ruby source to read at most. The gems
 *   after that count as not installed
 * @returns {Map<Object, string[]>} Sorted constant names by component, without
 *   the components that define none
 */
export declare function collectGemConstants(components: Object[], homes: (string | undefined)[], maxBytes?: number): Map<Object, string[]>;
//# sourceMappingURL=rubyConstants.d.ts.map