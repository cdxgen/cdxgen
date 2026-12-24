import tls from "node:tls";

// tls.createServer({ minVersion: "TLSv1", ciphers: "RC4-SHA" });
function createServer(options) {
  return options;
}
createServer({ minVersion: "TLSv1", ciphers: "RC4-MD5" });
tls.createServer({
  minVersion: "TLSv1.3",
  ecdhCurve: "X25519MLKEM768:x25519",
  ciphers: "TLS_AES_256_GCM_SHA384",
});
