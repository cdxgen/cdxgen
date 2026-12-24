import Foundation

// A type and two functions of this program with the names of CryptoKit and
// CommonCrypto symbols. None of them computes anything.
enum SHA512 {
  static func hash(data: Data) -> Int { data.count }
}

func CC_SHA1(_ text: String) -> Int { text.count }

func CCHmac(_ algorithm: String) -> String { algorithm }

// Names in comments, such as SHA256.hash(data:) or kCCAlgorithmDES, are not uses.
let supported = ["RSA-1024", "AES-128-CBC", "SHA-1"]
let note = "Insecure.SHA1.hash(data:) is not allowed"

print(cacheKey(url: "/a"), SHA512.hash(data: Data()), CC_SHA1("x"), CCHmac("x"), supported, note)
