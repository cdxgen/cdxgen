const tls = require('node:tls');
const socket = tls.connect({ ecdhCurve: 'MLKEM1024', host: 'pq.test' });
