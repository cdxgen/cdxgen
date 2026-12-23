import { createHash, createHmac, generateKeyPairSync, pbkdf2Sync } from "node:crypto";

const bits: number = 3072;
export const keys = generateKeyPairSync("rsa", { modulusLength: bits });
export const digest = (data: string): string => createHash("sha1").update(data).digest("hex");
export const tag = (key: Buffer, data: string): Buffer => createHmac("sha256", key).update(data).digest();
export const derive = (password: string, salt: Buffer): Buffer =>
  pbkdf2Sync(password, salt, 600000, 32, "sha512");
