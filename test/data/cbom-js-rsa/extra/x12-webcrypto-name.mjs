const { subtle } = globalThis.crypto;

// WebCrypto algorithm objects behind names.
const OAEP = { name: 'RSA-OAEP' };
const GEN = { name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
export async function run(data) {
  const pair = await subtle.generateKey(GEN, true, ['sign', 'verify']);
  const sig = await subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, pair.privateKey, data);
  const enc = await subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' }, true, ['encrypt', 'decrypt']);
  const ct = await subtle.encrypt(OAEP, enc.publicKey, data);
  const pk1 = await subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, data);
  return { sig, ct, pk1 };
}
