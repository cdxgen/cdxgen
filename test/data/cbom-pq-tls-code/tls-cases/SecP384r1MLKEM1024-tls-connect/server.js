const tls = require('node:tls');
const socket = tls.connect({ ecdhCurve: 'SecP384r1MLKEM1024', host: 'pq.test' });
