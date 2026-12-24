require "digest"

# A method of this program with the name of an OpenSSL one. It makes no key.
module Vault
  def self.generate_key(name)
    "#{name}-placeholder"
  end
end

class Cipher
  def self.new(name)
    name.length
  end
end

# MD5 as a cache key protects nothing, and it is still a use of MD5.
def cache_key(url)
  Digest::MD5.hexdigest(url)
end

# Names in comments, such as OpenSSL::PKey::RSA.new(1024) or SHA1, are not uses.
SUPPORTED = ["RSA-1024", "des-ede3-cbc", "SHA1"].freeze
NOTE = "OpenSSL::Cipher.new('rc4') is not allowed"

puts cache_key("/a")
puts Vault.generate_key("ML-KEM-768")
puts Cipher.new("aes-128-cbc") + SUPPORTED.length + NOTE.length
