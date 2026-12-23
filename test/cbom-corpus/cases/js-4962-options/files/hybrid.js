const tls = require("node:tls");

tls.createServer({ ecdhCurve: "X25519MLKEM768" });
