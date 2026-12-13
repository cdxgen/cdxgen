// The PEM text encoding of RFC 7468: the label on the encapsulation
// delimiter line names the type of the base64 body that follows.

const PEM_BEGIN = /-----BEGIN ([A-Z0-9 ]+)-----/;

// A PEM bundle yields at most this many blocks (the macOS system keychain
// reports 158 certificates, JDK truststores 144; large public bundles stay
// under 700).
const MAX_PEM_BLOCKS = 2000;

/**
 * Split PEM text into labelled blocks without decoding them. Only the label
 * line and the matching END line matter; the caller decides which labels to
 * parse. Bounded by block count.
 *
 * @param {string} text file contents
 * @returns {{label: string, body: string}[]} blocks in file order
 */
export function splitPemBlocks(text) {
  if (typeof text !== "string" || !text.includes("-----BEGIN ")) {
    return [];
  }
  const blocks = [];
  const lines = text.split(/\r?\n/);
  let label;
  let body = [];
  for (const line of lines) {
    const begin = PEM_BEGIN.exec(line);
    if (begin) {
      label = begin[1];
      body = [];
      continue;
    }
    if (label && line.includes("-----END ")) {
      blocks.push({ label, body: body.join("") });
      label = undefined;
      body = [];
      continue;
    }
    if (label) {
      body.push(line.trim());
    }
    if (blocks.length >= MAX_PEM_BLOCKS) {
      return blocks;
    }
  }
  return blocks;
}
