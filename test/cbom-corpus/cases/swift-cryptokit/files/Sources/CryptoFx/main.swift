import CommonCrypto
import CryptoKit
import Foundation
import Security

let data = Data("message".utf8)
let key = SymmetricKey(size: .bits256)

let digest = SHA256.hash(data: data)
let tag = HMAC<SHA384>.authenticationCode(for: data, using: key)

let box = try AES.GCM.seal(data, using: key)

var rsaError: Unmanaged<CFError>?
let rsaAttributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 3072]
let rsaKey = SecKeyCreateRandomKey(rsaAttributes as CFDictionary, &rsaError)

let ecKey = P384.Signing.PrivateKey()
let signature = try ecKey.signature(for: data)

var derived = [UInt8](repeating: 0, count: 32)
let password = "passphrase"
let salt = [UInt8](repeating: 1, count: 16)
CCKeyDerivationPBKDF(
  CCPBKDFAlgorithm(kCCPBKDF2), password, password.utf8.count, salt, salt.count,
  CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512), 600_000, &derived, derived.count)

var cipherText = [UInt8](repeating: 0, count: 64)
var moved = 0
let rawKey = [UInt8](repeating: 2, count: kCCKeySizeAES256)
let iv = [UInt8](repeating: 3, count: kCCBlockSizeAES128)
CCCrypt(
  CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
  rawKey, kCCKeySizeAES256, iv, derived, derived.count, &cipherText, cipherText.count, &moved)

let kemKey = try MLKEM768.PrivateKey()

print(digest, tag, box.ciphertext.count, rsaKey != nil, signature, moved, kemKey.publicKey)
