import * as jose from 'jose';

// jose key import and generation.
export async function fromEnv(payload) {
  const key = await jose.importPKCS8(process.env.JOSE_PKCS8, 'ES256');
  return new jose.SignJWT(payload).setProtectedHeader({ alg: 'ES256' }).sign(key);
}

export async function hardCoded(payload) {
  const secret = new TextEncoder().encode('jose-inline-secret-4918');
  return new jose.SignJWT(payload).setProtectedHeader({ alg: 'HS256' }).sign(secret);
}

export async function fresh() {
  return jose.generateKeyPair('ES384');
}
