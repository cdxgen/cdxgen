const https = require('node:https');
const server = https.createServer({ ecdhCurve: 'MLKEM768' }, (req, res) => {});
