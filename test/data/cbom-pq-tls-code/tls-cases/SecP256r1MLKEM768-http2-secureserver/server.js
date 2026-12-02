const http2 = require('node:http2');
const server = http2.createSecureServer({ ecdhCurve: 'SecP256r1MLKEM768' });
