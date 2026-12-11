//! ECDH P-256, HKDF-SHA256 and AES-256-CTR as used by the D3200.

use aes::Aes256;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use hkdf::Hkdf;
use p256::{ecdh::EphemeralSecret, PublicKey};
use rand_core::OsRng;
use sha2::Sha256;

use crate::proto::{BLOCKS_PER_SLICE, CHUNK_SIZE};

type Aes256Ctr = Ctr128BE<Aes256>;

const HKDF_SALT: [u8; 3] = [0x01, 0x02, 0x03];
const HKDF_INFO: [u8; 3] = [0x01, 0x02, 0x03];
pub const FILE_KEY_MAGIC: &[u8; 14] = b"soundcored3200";

pub struct KeyPair {
    secret: Option<EphemeralSecret>,
    pub public: Vec<u8>,
}

impl KeyPair {
    pub fn generate() -> Self {
        let secret = EphemeralSecret::random(&mut OsRng);
        let public = PublicKey::from(&secret).to_sec1_bytes().to_vec();
        Self {
            secret: Some(secret),
            public,
        }
    }

    pub fn shared_secret(mut self, peer_public: &[u8]) -> anyhow::Result<[u8; 32]> {
        let peer = PublicKey::from_sec1_bytes(peer_public)
            .map_err(|e| anyhow::anyhow!("invalid peer public key: {e}"))?;
        let secret = self
            .secret
            .take()
            .ok_or_else(|| anyhow::anyhow!("keypair already consumed"))?;
        let shared = secret.diffie_hellman(&peer);
        let mut out = [0u8; 32];
        out.copy_from_slice(shared.raw_secret_bytes());
        Ok(out)
    }
}

/// HKDF-SHA256 with the device's fixed salt/info, 32 bytes out.
/// Used identically for the session key (2E/01) and the binding key (0B/88).
pub fn derive_key(shared_secret: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(&HKDF_SALT), shared_secret);
    let mut key = [0u8; 32];
    hk.expand(&HKDF_INFO, &mut key)
        .expect("32 bytes is a valid HKDF output length");
    key
}

pub fn aes_ctr(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut buf = data.to_vec();
    let k = cipher::generic_array::GenericArray::from_slice(key);
    let i = cipher::generic_array::GenericArray::from_slice(iv);
    let mut cipher = Aes256Ctr::new(k, i);
    cipher.apply_keystream(&mut buf);
    buf
}

/// Unwrap the 46-byte per-file key from a 1A/07 response.
/// Plaintext is `"soundcored3200" || file_key(32)`.
pub fn unwrap_file_key(
    session_key: &[u8; 32],
    wrapped: &[u8; 46],
    session_nonce: &[u8; 16],
) -> anyhow::Result<[u8; 32]> {
    let plain = aes_ctr(session_key, session_nonce, wrapped);
    if &plain[..14] != FILE_KEY_MAGIC {
        anyhow::bail!("file key magic mismatch — session key wrong?");
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&plain[14..46]);
    Ok(key)
}

/// Decrypt one 160-byte slice. Counter starts at `seq * 10` in the last 4 bytes (big endian).
pub fn decrypt_slice(file_key: &[u8; 32], audio_nonce: &[u8; 16], seq: u32, chunk: &[u8]) -> Vec<u8> {
    let mut iv = [0u8; 16];
    iv[..12].copy_from_slice(&audio_nonce[..12]);
    iv[12..].copy_from_slice(&(seq.wrapping_mul(BLOCKS_PER_SLICE)).to_be_bytes());
    let plain = aes_ctr(file_key, &iv, chunk);
    plain[..CHUNK_SIZE.min(plain.len())].to_vec()
}

/// Build the 0B/8B ciphertext: AES-CTR(binding_key, nonce, account_id || ts).
pub fn auth_ciphertext(
    binding_key: &[u8; 32],
    account_id: &[u8; 40],
    unix_ts: u32,
    nonce: &[u8; 16],
) -> Vec<u8> {
    let mut plain = Vec::with_capacity(44);
    plain.extend_from_slice(account_id);
    plain.extend_from_slice(&unix_ts.to_le_bytes());
    aes_ctr(binding_key, nonce, &plain)
}

pub fn random_nonce() -> [u8; 16] {
    let mut n = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut n);
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_is_stable() {
        let k1 = derive_key(&[7u8; 32]);
        let k2 = derive_key(&[7u8; 32]);
        assert_eq!(k1, k2);
        assert_ne!(k1, derive_key(&[8u8; 32]));
    }

    #[test]
    fn ctr_roundtrip() {
        let key = [1u8; 32];
        let iv = [2u8; 16];
        let data = b"hello world, this is a test".to_vec();
        let ct = aes_ctr(&key, &iv, &data);
        assert_ne!(ct, data);
        assert_eq!(aes_ctr(&key, &iv, &ct), data);
    }
}
