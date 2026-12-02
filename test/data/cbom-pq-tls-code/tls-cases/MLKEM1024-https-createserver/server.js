const https = require('node:https');
const server = https.createServer({ ecdhCurve: 'MLKEM1024' }, (req, res) => {});
