const https = require("node:https");
const base = require("./tls-base");

const options = { ...base.options, host: "example.com" };
options.maxVersion = "TLSv1.2";
https.get(options);
https.request("https://example.com/", { minVersion: process.env.MIN_VERSION });
