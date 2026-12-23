use aes_gcm::{Aes128Gcm, KeyInit};
use aws_lc_rs::agreement::{EphemeralPrivateKey, X25519};
use aws_lc_rs::rand::SystemRandom;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::CryptoProvider;

fn main() {
    let provider = CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519],
        ..default_provider()
    };
    let _ = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap();
    let rng = SystemRandom::new();
    let _ = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
    let mut r = rsa::rand_core::OsRng;
    let _ = rsa::RsaPrivateKey::new(&mut r, 1024).unwrap();
    let _ = Aes128Gcm::new_from_slice(&[0u8; 16]).unwrap();
}
