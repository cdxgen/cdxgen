const tls = require('node:tls');
const socket = tls.connect({ ecdhCurve: 'MLKEM512', host: 'pq.test' });
