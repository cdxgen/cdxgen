import CryptoKit
import Foundation

// MD5 as a cache key protects nothing, and it is still a use of MD5.
func cacheKey(url: String) -> String {
  Insecure.MD5.hash(data: Data(url.utf8)).description
}
