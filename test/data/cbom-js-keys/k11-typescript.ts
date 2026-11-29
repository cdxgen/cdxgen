import { generateKeyPairSync, sign, KeyObject } from 'node:crypto';

// TypeScript, named imports, an explicitly typed binding.
const pair: { privateKey: KeyObject; publicKey: KeyObject } = generateKeyPairSync('ml-dsa-65');

export function signIt(data: Buffer): Buffer {
  return sign(null, data, pair.privateKey);
}
