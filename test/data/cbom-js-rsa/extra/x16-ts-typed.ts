import { publicEncrypt, privateDecrypt, KeyObject, RsaPublicKey } from 'node:crypto';

// TypeScript: typed options and a type assertion around the key.
export function seal(publicKey: KeyObject, secret: Buffer): Buffer {
  const options: RsaPublicKey = { key: publicKey };
  return publicEncrypt(options, secret);
}
export function open(privateKey: KeyObject, sealed: Buffer): Buffer {
  return privateDecrypt(privateKey as KeyObject, sealed);
}
