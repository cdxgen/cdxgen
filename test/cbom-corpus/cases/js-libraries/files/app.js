import bcrypt from "bcryptjs";
import argon2 from "argon2";
import CryptoJS from "crypto-js";
import forge from "node-forge";
import nacl from "tweetnacl";
import { sha256 } from "@noble/hashes/sha2.js";
import md5 from "md5";
import webpush from "web-push";

export async function store(password, data, key, nonce) {
  await bcrypt.hash(password, 12);
  await argon2.hash(password);
  CryptoJS.SHA1(data);
  CryptoJS.HmacSHA256(data, key);
  CryptoJS.AES.encrypt(data, key);
  forge.md.sha512.create();
  nacl.sign.detached(data, key);
  sha256(data);
  md5(data);
  webpush.generateVAPIDKeys();
}

const hash = (value) => value.length;
export const size = (value) => hash(value);
