const { generateKeyPairSync } = require('node:crypto');
const kp = generateKeyPairSync('rsa', { modulusLength: 2048 });
