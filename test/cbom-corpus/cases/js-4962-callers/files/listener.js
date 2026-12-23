const tls = require("node:tls");

exports.listen = (minVersion) => {
  tls.createServer({ minVersion });
};
