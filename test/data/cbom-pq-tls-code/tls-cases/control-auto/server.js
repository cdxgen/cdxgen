const tls = require('node:tls');
const server = tls.createServer({ ecdhCurve: 'auto' }, (socket) => {});
