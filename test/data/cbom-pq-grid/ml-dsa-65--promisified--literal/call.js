const { promisify } = require('node:util');
const generateKeyPair = promisify(require('node:crypto').generateKeyPair);
generateKeyPair('ml-dsa-65').then((kp) => console.log(kp.publicKey.asymmetricKeyType));
