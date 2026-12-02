const https = require('node:https');
const server = https.createServer({ ecdhCurve: 'MLKEM512' }, (req, res) => {});
