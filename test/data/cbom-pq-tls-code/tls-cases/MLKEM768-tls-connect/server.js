const tls = require('node:tls');
const socket = tls.connect({ ecdhCurve: 'MLKEM768', host: 'pq.test' });
