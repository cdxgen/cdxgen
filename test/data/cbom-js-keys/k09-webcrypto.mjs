import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';

const { subtle } = webcrypto;

// Imported from a file, generated, and derived.
export async function signer() {
  const der = readFileSync('/etc/app/signing.p8');
  return subtle.importKey('pkcs8', der, { name: 'ECDSA', namedCurve: 'P-384' }, false, ['sign']);
}

export async function ephemeral() {
  return subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey']);
}

export async function session(peerPublicKey) {
  const mine = await ephemeral();
  return subtle.deriveKey(
    { name: 'ECDH', public: peerPublicKey },
    mine.privateKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}
