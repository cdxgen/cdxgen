const tls = require('node:tls');
const server = tls.createServer({ ecdhCurve: process.env.TLS_GROUPS || 'MLKEM768' }, (socket) => {});
