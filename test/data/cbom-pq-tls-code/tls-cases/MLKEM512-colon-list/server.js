const tls = require('node:tls');
const server = tls.createServer({ ecdhCurve: 'MLKEM512:X25519' }, (socket) => {});
