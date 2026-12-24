use aws_lc_rs::{aead, digest, hmac};

static SUITE: &aead::Algorithm = &aead::CHACHA20_POLY1305;

fn literal(key: &[u8]) {
    let _ = aead::UnboundKey::new(&aead::AES_256_GCM, key);
}

fn constant(key: &[u8]) {
    let _ = aead::UnboundKey::new(SUITE, key);
}

fn parameter(algorithm: &'static digest::Algorithm, data: &[u8]) {
    let _ = digest::digest(algorithm, data);
}

fn conditional(key: &[u8], long: bool) {
    let algorithm = if long {
        hmac::HMAC_SHA512
    } else {
        hmac::HMAC_SHA256
    };
    let _ = hmac::Key::new(algorithm, key);
}

fn main() {
    let key = [0u8; 32];
    let long = std::env::args().count() > 1;
    literal(&key);
    constant(&key);
    parameter(&digest::SHA384, &key);
    conditional(&key, long);
}
