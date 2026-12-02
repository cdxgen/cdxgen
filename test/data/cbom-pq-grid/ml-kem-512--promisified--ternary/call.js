const { promisify } = require('node:util');
const generateKeyPair = promisify(require('node:crypto').generateKeyPair);
generateKeyPair(process.env.KEM_ALGORITHM ? process.env.KEM_ALGORITHM : 'ml-kem-512').then((kp) => console.log(kp.publicKey.asymmetricKeyType));
