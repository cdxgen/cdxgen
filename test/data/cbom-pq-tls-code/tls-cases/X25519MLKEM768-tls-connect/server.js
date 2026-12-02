const tls = require('node:tls');
const socket = tls.connect({ ecdhCurve: 'X25519MLKEM768', host: 'pq.test' });
