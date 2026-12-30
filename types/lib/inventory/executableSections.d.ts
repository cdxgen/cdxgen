/**
 * Read bytes at a position of an open file.
 *
 * @param {{fd: number, size: number, budget?: {left: number}}} file Open file
 *   and its size. `budget` bounds the bytes all reads of the file may add up
 *   to, because a small file can name the same bytes as many sections.
 * @param {number} offset Position of the first byte
 * @param {number} length Number of bytes
 * @returns {Buffer|undefined} The bytes, or undefined when the file does not
 *   hold all of them or its budget is used up
 */
export declare function readFileRange(file: {
    fd: number;
    size: number;
    budget?: {
        left: number;
    };
}, offset: number, length: number): Buffer | undefined;
/**
 * Leave out the ranges that overlap an earlier one. The sections of a program
 * share no bytes, so an overlap is found in a malformed file only.
 *
 * @param {{offset: number, size: number}[]} ranges Ranges of one file
 * @returns {{offset: number, size: number}[]} Ranges in the order of the file
 */
export declare function distinctRanges(ranges: {
    offset: number;
    size: number;
}[]): {
    offset: number;
    size: number;
}[];
/**
 * Whether the first bytes of a file are those of an ELF, Mach-O or PE file.
 *
 * @param {Buffer} head First eight bytes of the file
 * @returns {"elf"|"macho"|"fat"|"pe"|undefined} The container format
 */
export declare function executableFormat(head: Buffer): "elf" | "macho" | "fat" | "pe" | undefined;
/**
 * List the sections of an ELF, Mach-O or PE file.
 *
 * @param {{fd: number, size: number}} file Open file and its size
 * @returns {{format: string, sections: {name: string, offset: number, size: number}[], writableSegments: {name: string, offset: number, size: number}[]}[]}
 *   one entry for each image, which is one except for a fat Mach-O. Offsets
 *   count from the start of the file, and every range lies inside it.
 *   `writableSegments` is filled for ELF only, whose section table can be
 *   stripped. A file of another format, or a malformed one, gives none.
 */
export declare function readExecutableImages(file: {
    fd: number;
    size: number;
}): {
    format: string;
    sections: {
        name: string;
        offset: number;
        size: number;
    }[];
    writableSegments: {
        name: string;
        offset: number;
        size: number;
    }[];
}[];
//# sourceMappingURL=executableSections.d.ts.map