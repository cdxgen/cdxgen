const https = require('node:https');
const server = https.createServer({ ecdhCurve: 'X25519MLKEM768' }, (req, res) => {});
