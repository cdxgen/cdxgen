use aes_gcm::{Aes256Gcm, KeyInit};

// A module of this crate with the names the rsa crate uses.
mod rsa {
    pub struct RsaPrivateKey;

    impl RsaPrivateKey {
        pub fn new(_rng: &mut u8, _bits: usize) -> RsaPrivateKey {
            RsaPrivateKey
        }
    }
}

fn main() {
    // "ChaCha20Poly1305" is only a word in this message.
    println!("ChaCha20Poly1305 is not used");
    let mut rng = 0u8;
    let _ = rsa::RsaPrivateKey::new(&mut rng, 512);
    let _ = Aes256Gcm::new_from_slice(&[0u8; 32]);
}
