const tls = require('node:tls');
const server = tls.createServer({ ecdhCurve: 'MLKEM1024' }, (socket) => {});
