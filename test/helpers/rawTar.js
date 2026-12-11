// Builds ustar archives from raw 512-byte blocks, without the tar package, so
// that a test of untrusted archives does not depend on what the package
// writes or refuses to write.

const BLOCK = 512;

const writeField = (block, offset, length, text) => {
  block.write(text, offset, length, "latin1");
};

const octal = (value, width) =>
  `${value.toString(8).padStart(width - 1, "0")}\0`;

/**
 * One 512-byte header block.
 *
 * @param {{ path: string, size?: number, type?: string, linkpath?: string }} entry
 *   `type` is the single typeflag character, "0" for a file by default
 * @returns {Buffer} The header block
 */
export const rawHeader = ({ path, size = 0, type = "0", linkpath = "" }) => {
  const block = Buffer.alloc(BLOCK);
  writeField(block, 0, 100, path);
  writeField(block, 100, 8, octal(type === "5" ? 0o755 : 0o644, 8));
  writeField(block, 108, 8, octal(0, 8));
  writeField(block, 116, 8, octal(0, 8));
  writeField(block, 124, 12, octal(size, 12));
  writeField(block, 136, 12, octal(0, 12));
  writeField(block, 148, 8, "        ");
  writeField(block, 156, 1, type);
  writeField(block, 157, 100, linkpath);
  writeField(block, 257, 6, "ustar\0");
  writeField(block, 263, 2, "00");
  let sum = 0;
  for (const byte of block) {
    sum += byte;
  }
  writeField(block, 148, 8, `${octal(sum, 7)} `);
  return block;
};

const padTo = (data) => Buffer.alloc((BLOCK - (data.length % BLOCK)) % BLOCK);

/**
 * A header block followed by the body padded to whole blocks.
 *
 * @param {{ path: string, type?: string, linkpath?: string, size?: number }} entry
 *   `size` overrides the size the header states, which is the body length by default
 * @param {string|Buffer} [body] Entry content
 * @returns {Buffer} The entry
 */
export const rawEntry = (entry, body = "") => {
  const data = Buffer.from(body);
  return Buffer.concat([
    rawHeader({ size: data.length, ...entry }),
    data,
    padTo(data),
  ]);
};

/**
 * A PAX extended header entry that sets attributes of the next entry, or of
 * every later one when `global` is true.
 *
 * @param {Record<string, string|number>} attributes PAX attributes
 * @param {boolean} [global] Write a global header
 * @returns {Buffer} The PAX entry
 */
export const rawPax = (attributes, global = false) => {
  const records = Object.entries(attributes).map(([key, value]) => {
    const body = ` ${key}=${value}\n`;
    let length = body.length + 1;
    while (String(length).length + body.length !== length) {
      length = String(length).length + body.length;
    }
    return `${length}${body}`;
  });
  return rawEntry(
    { path: "PaxHeader", type: global ? "g" : "x" },
    records.join(""),
  );
};

/**
 * The end of an archive, two zero blocks.
 *
 * @returns {Buffer} Terminator
 */
export const rawEnd = () => Buffer.alloc(BLOCK * 2);

/**
 * An archive of the given entries, terminated.
 *
 * @param {Buffer[]} parts Entries from rawEntry or rawPax
 * @returns {Buffer} The tar archive
 */
export const rawArchive = (parts) => Buffer.concat([...parts, rawEnd()]);
