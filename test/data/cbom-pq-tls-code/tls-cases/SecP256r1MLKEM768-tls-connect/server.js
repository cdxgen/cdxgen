const tls = require('node:tls');
const socket = tls.connect({ ecdhCurve: 'SecP256r1MLKEM768', host: 'pq.test' });
