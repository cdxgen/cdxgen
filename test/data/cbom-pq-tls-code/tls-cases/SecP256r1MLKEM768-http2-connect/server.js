const http2 = require('node:http2');
const client = http2.connect('https://pq.test', { ecdhCurve: 'SecP256r1MLKEM768' });
