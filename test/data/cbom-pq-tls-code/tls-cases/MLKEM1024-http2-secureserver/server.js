const http2 = require('node:http2');
const server = http2.createSecureServer({ ecdhCurve: 'MLKEM1024' });
