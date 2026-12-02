const { promisify } = require('node:util');
const generateKeyPair = promisify(require('node:crypto').generateKeyPair);
generateKeyPair('ML-DSA-44').then((kp) => console.log(kp.publicKey.asymmetricKeyType));
