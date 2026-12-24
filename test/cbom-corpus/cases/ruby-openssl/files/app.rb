require "openssl"
require "securerandom"

data = "message"
key = SecureRandom.random_bytes(32)

digest = OpenSSL::Digest::SHA256.hexdigest(data)
tag = OpenSSL::HMAC.hexdigest("SHA384", key, data)

cipher = OpenSSL::Cipher.new("aes-256-gcm")
cipher.encrypt
cipher.key = key
cipher.iv = SecureRandom.random_bytes(12)
sealed = cipher.update(data) + cipher.final

rsa = OpenSSL::PKey::RSA.new(3072)
ec = OpenSSL::PKey::EC.generate("secp384r1")
signature = ec.sign("SHA384", data)

derived = OpenSSL::KDF.pbkdf2_hmac(
  key, salt: SecureRandom.random_bytes(16), iterations: 600_000,
  length: 32, hash: "SHA512"
)

pq = OpenSSL::PKey.generate_key("ML-DSA-65")

puts digest.length + tag.length + sealed.length + signature.length + derived.length
puts rsa.n.num_bits, pq.public_to_pem.lines.first
