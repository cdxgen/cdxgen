// Browser-style WebCrypto: no import, the global crypto object.
const { subtle } = globalThis.crypto;

export async function agree(privateKey, publicKey) {
  return subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
}

export async function agreeX448(privateKey, publicKey) {
  return globalThis.crypto.subtle.deriveBits({ name: 'X448', public: publicKey }, privateKey, 448);
}

export async function aead(key, iv, data) {
  return window.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);
}
