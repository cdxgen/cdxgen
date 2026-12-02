const http2 = require('node:http2');
const server = http2.createSecureServer({ ecdhCurve: 'SecP384r1MLKEM1024' });
