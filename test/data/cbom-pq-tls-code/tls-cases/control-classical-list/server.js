const tls = require('node:tls');
const server = tls.createServer({ ecdhCurve: 'X25519:P-256' }, (socket) => {});
