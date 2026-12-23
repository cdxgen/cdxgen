const tls = require("node:tls");
const https = require("node:https");
tls.createServer({ ecdhCurve: "P-256:X25519", minVersion: "TLSv1", ciphers: "DES-CBC3-SHA" });
https.request({ host: "example.com", ecdhCurve: "P-256", minVersion: "TLSv1.1" });
