const { promisify } = require('node:util');
const generateKeyPair = promisify(require('node:crypto').generateKeyPair);
generateKeyPair('ml-kem-' + '1024').then((kp) => console.log(kp.publicKey.asymmetricKeyType));
