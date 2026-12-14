import CryptoKit
import CommonCrypto
import Foundation

func weakDigest(_ data: Data) -> String {
  let digest = Insecure.MD5.hash(data: data)
  return digest.map { String(format: "%02x", $0) }.joined()
}

func agree() throws -> SharedSecret {
  let mine = P256.KeyAgreement.PrivateKey()
  let theirs = P256.KeyAgreement.PrivateKey()
  return try mine.sharedSecretFromKeyAgreement(with: theirs.publicKey)
}

func desEncrypt(_ input: [UInt8], key: [UInt8]) -> [UInt8] {
  var out = [UInt8](repeating: 0, count: input.count + kCCBlockSizeDES)
  var moved = 0
  CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmDES), CCOptions(kCCOptionPKCS7Padding),
          key, kCCKeySizeDES, nil, input, input.count, &out, out.count, &moved)
  return Array(out.prefix(moved))
}

print(weakDigest(Data(CommandLine.arguments[0].utf8)))
_ = try? agree()
_ = desEncrypt([1, 2, 3], key: [UInt8](repeating: 0, count: 8))
