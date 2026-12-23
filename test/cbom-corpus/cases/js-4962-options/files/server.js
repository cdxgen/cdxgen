const tls = require("node:tls");
const crypto = require("node:crypto");

const { SSL_OP_NO_TLSv1_1 } = crypto.constants;

function start(options) {
  tls.createServer(options);
}

start({ minVersion: "TLSv1", secureOptions: SSL_OP_NO_TLSv1_1 });
