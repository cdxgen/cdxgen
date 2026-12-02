const tls = require('node:tls');
const server = tls.createServer({ ecdhCurve: 'MLKEM768' }, (socket) => {});
