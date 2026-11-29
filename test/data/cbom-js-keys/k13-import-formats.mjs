import * as jose from 'jose';

// The halves an import loads follow from its format and algorithm.
export async function rawPublic(bytes) {
  return crypto.subtle.importKey('raw', bytes, { name: 'Ed25519' }, false, ['verify']);
}

export async function rawSecret(bytes) {
  return crypto.subtle.importKey('raw', bytes, { name: 'AES-GCM' }, false, ['encrypt']);
}

export async function anyHalf(jwk) {
  return jose.importJWK(jwk, 'ES256');
}

export async function certificate(pem) {
  return jose.importX509(pem, 'RS256');
}
