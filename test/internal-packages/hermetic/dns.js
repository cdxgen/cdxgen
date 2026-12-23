/**
 * A DNS server that answers every name with one address and logs the name.
 * IPv6 and other query types get an empty answer, so that clients use IPv4.
 */

import { createSocket } from "node:dgram";
import { createServer } from "node:net";

const TYPE_A = 1;

/**
 * The reply to one query, or undefined for a packet that is not one.
 *
 * @param {Buffer} query Wire format of the query
 * @param {string} address IPv4 address to answer with
 * @returns {{name: string, reply: Buffer}|undefined}
 */
export function answerQuery(query, address) {
  if (query.length < 17 || query.readUInt16BE(4) < 1) {
    return undefined;
  }
  const labels = [];
  let at = 12;
  while (at < query.length && query[at]) {
    labels.push(query.toString("latin1", at + 1, at + 1 + query[at]));
    at += query[at] + 1;
  }
  const end = at + 5;
  if (end > query.length) {
    return undefined;
  }
  const answers = query.readUInt16BE(at + 1) === TYPE_A ? 1 : 0;
  const header = Buffer.alloc(12);
  query.copy(header, 0, 0, 2);
  // A response with recursion available.
  header.writeUInt16BE(0x8180, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(answers, 6);
  const record = answers
    ? Buffer.from([
        // A pointer to the name of the question, type A, class IN.
        0xc0,
        12,
        0,
        TYPE_A,
        0,
        1,
        // One minute to live, four bytes of address.
        0,
        0,
        0,
        60,
        0,
        4,
        ...address.split(".").map(Number),
      ])
    : Buffer.alloc(0);
  return {
    name: labels.join("."),
    reply: Buffer.concat([header, query.subarray(12, end), record]),
  };
}

/**
 * Listen on port 53 over UDP and TCP.
 *
 * @param {(record: Object) => void} record Receives one record per query
 * @param {string} [address] IPv4 address to answer with
 * @returns {Promise<() => void>} Closes the server
 */
export async function startDns(record, address = "127.0.0.1") {
  const handle = (query) => {
    const answer = answerQuery(query, address);
    if (answer) {
      record({ transport: "dns", host: answer.name });
    }
    return answer?.reply;
  };
  const udp = createSocket("udp4");
  udp.on("message", (query, peer) => {
    const reply = handle(query);
    if (reply) {
      udp.send(reply, peer.port, peer.address);
    }
  });
  const tcp = createServer((socket) => {
    socket.on("error", () => socket.destroy());
    socket.on("data", (data) => {
      // Queries are small enough to arrive in one piece on loopback.
      const reply = handle(data.subarray(2));
      if (reply) {
        const length = Buffer.alloc(2);
        length.writeUInt16BE(reply.length);
        socket.write(Buffer.concat([length, reply]));
      }
    });
  });
  await new Promise((resolve) => udp.bind(53, address, resolve));
  await new Promise((resolve) => tcp.listen(53, address, resolve));
  return () => {
    udp.close();
    tcp.close();
  };
}
