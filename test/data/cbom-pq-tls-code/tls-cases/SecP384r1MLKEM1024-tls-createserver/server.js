const tls = require('node:tls');
const server = tls.createServer({ ecdhCurve: 'SecP384r1MLKEM1024' }, (socket) => {});
