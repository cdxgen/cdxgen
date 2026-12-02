const https = require('node:https');
const server = https.createServer({ ecdhCurve: 'SecP384r1MLKEM1024' }, (req, res) => {});
