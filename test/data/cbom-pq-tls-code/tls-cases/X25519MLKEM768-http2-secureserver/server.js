const http2 = require('node:http2');
const server = http2.createSecureServer({ ecdhCurve: 'X25519MLKEM768' });
