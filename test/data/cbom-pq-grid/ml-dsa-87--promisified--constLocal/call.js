const ALG = 'ml-dsa-87';
const { promisify } = require('node:util');
const generateKeyPair = promisify(require('node:crypto').generateKeyPair);
generateKeyPair(ALG).then((kp) => console.log(kp.publicKey.asymmetricKeyType));
