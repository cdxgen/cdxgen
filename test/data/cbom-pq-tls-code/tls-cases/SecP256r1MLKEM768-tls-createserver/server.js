const tls = require('node:tls');
const server = tls.createServer({ ecdhCurve: 'SecP256r1MLKEM768' }, (socket) => {});
