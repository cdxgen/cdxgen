/**
 * Whether a program was packed with UPX.
 *
 * @param {{fd: number, size: number}} file Open file and its size
 * @param {string} format Container format from executableFormat
 * @returns {boolean} False as well when more than 64 KB of other data were
 *   appended to a packed ELF or Mach-O file
 */
export declare function isUpxPacked(file: {
    fd: number;
    size: number;
}, format: string): boolean;
//# sourceMappingURL=upxHeader.d.ts.map