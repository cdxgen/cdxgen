const { generateKeyPairSync } = require('node:crypto');
const kp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
