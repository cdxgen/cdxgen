const https = require('node:https');
const server = https.createServer({ ecdhCurve: 'SecP256r1MLKEM768' }, (req, res) => {});
