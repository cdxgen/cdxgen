const tls = require('node:tls');
const server = tls.createServer({ ecdhCurve: 'X25519MLKEM768:X25519' }, (socket) => {});
