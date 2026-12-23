/**
 * The HTTP and HTTPS recorder of the hermetic harness. Every name resolves to
 * it, so a request to any registry ends here.
 */

import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";

import { answer } from "./responses.js";

const BODY_LIMIT = 1024 * 1024;

/**
 * @param {Object} options
 * @param {ReturnType<import("./certs.js").createAuthority>} options.authority
 * @param {(record: Object) => void} options.record Receives each record
 * @param {Object} options.catalog What to answer with, see `responses.js`
 * @returns {Promise<() => void>} Closes the servers
 */
export async function startRecorder({ authority, record, catalog }) {
  const handle = (secure) => (request, response) => {
    const chunks = [];
    let size = 0;
    request.on("data", (chunk) => {
      if (size < BODY_LIMIT) {
        chunks.push(chunk);
        size += chunk.length;
      }
    });
    request.on("end", () => {
      const host = String(request.headers.host || "").replace(/:\d+$/, "");
      const body = Buffer.concat(chunks);
      record({
        transport: "http",
        client: request.headers["user-agent"],
        host,
        port: secure ? 443 : 80,
        method: request.method,
        path: request.url,
        headers: request.headers,
        ...(body.length && { body: body.toString("base64") }),
      });
      let result;
      try {
        result = answer({ host, request, body, catalog });
      } catch (err) {
        process.stderr.write(`recorder: ${err.stack}\n`);
      }
      const {
        status = 404,
        headers = {},
        content = "not found\n",
      } = result || {};
      const data = Buffer.from(content);
      response.writeHead(status, {
        ...headers,
        "content-length": data.length,
      });
      response.end(request.method === "HEAD" ? undefined : data);
    });
  };
  const secure = createHttpsServer(
    {
      // For a client that sends no server name, such as one given an address.
      ...(await authority.fallback()),
      SNICallback: (name, done) => {
        record({ transport: "tls", host: name });
        authority.contextFor(name).then(
          (context) => done(null, context),
          (err) => done(err),
        );
      },
    },
    handle(true),
  );
  secure.on("tlsClientError", (err, socket) => {
    process.stderr.write(
      `recorder: TLS handshake for ${socket.servername || "no server name"} failed: ${err.code || err.message}\n`,
    );
  });
  const plain = createHttpServer(handle(false));
  await new Promise((resolve) => secure.listen(443, "127.0.0.1", resolve));
  await new Promise((resolve) => plain.listen(80, "127.0.0.1", resolve));
  return () => {
    secure.close();
    plain.close();
    secure.closeAllConnections();
    plain.closeAllConnections();
  };
}
