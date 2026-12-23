const tls = require("node:tls");
const crypto = require("node:crypto");

tls.connect(443, "example.com", {
  minVersion: "TLSv1",
  secureOptions: crypto.constants.SSL_OP_NO_TLSv1_1,
});
