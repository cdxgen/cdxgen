import { privateEncrypt, publicDecrypt, constants } from 'node:crypto';

// ESM named imports of the raw RSA primitives.
export function signBlock(privateKey, block) {
  return privateEncrypt(privateKey, block);
}
export function openBlock(publicKey, sig) {
  return publicDecrypt({ key: publicKey, padding: constants.RSA_PKCS1_PADDING }, sig);
}
