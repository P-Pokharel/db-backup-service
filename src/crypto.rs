//! Encryption of secrets stored in the database: connection passwords and
//! URIs (`db_connections.password_enc` and `uri_enc`).
//!
//! Each value is encrypted with XChaCha20-Poly1305 under `MASTER_KEY` and
//! stored as `nonce (24 bytes) || ciphertext+tag`. The column name is bound in
//! as associated data, so a ciphertext copied into a different column fails
//! to decrypt instead of being silently used as the wrong secret.
//!
//! Losing `MASTER_KEY` makes every stored connection secret unreadable (they
//! would have to be entered again); it does not affect backup files, which
//! are encrypted separately (see `backup::encryption`).

use anyhow::{Context, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use std::{env, sync::Arc};

const NONCE_LEN: usize = 24;

/// What a ciphertext is for. Used as associated data.
#[derive(Clone, Copy)]
pub enum Purpose {
    ConnectionPassword,
    ConnectionUri,
}

impl Purpose {
    fn aad(self) -> &'static [u8] {
        match self {
            Purpose::ConnectionPassword => b"db_connections.password_enc",
            Purpose::ConnectionUri => b"db_connections.uri_enc",
        }
    }
}

/// Cheap to clone. Deliberately not `Debug`.
#[derive(Clone)]
pub struct MasterKey(Arc<XChaCha20Poly1305>);

impl MasterKey {
    /// Reads `MASTER_KEY`: 32 random bytes, base64-encoded
    /// (`openssl rand -base64 32`).
    pub fn from_env() -> anyhow::Result<Self> {
        let encoded = env::var("MASTER_KEY")
            .context("MASTER_KEY must be set (generate one with: openssl rand -base64 32)")?;
        let bytes = STANDARD
            .decode(encoded.trim())
            .context("MASTER_KEY must be base64 (generate one with: openssl rand -base64 32)")?;
        Self::from_bytes(&bytes)
    }

    fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        if bytes.len() != 32 {
            bail!("MASTER_KEY must decode to exactly 32 bytes, got {}", bytes.len());
        }
        let cipher = XChaCha20Poly1305::new_from_slice(bytes).map_err(|_| anyhow!("invalid key length"))?;
        Ok(Self(Arc::new(cipher)))
    }

    pub fn encrypt(&self, plaintext: &str, purpose: Purpose) -> anyhow::Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|e| anyhow!("OS random number generator failed: {e}"))?;
        let ciphertext = self
            .0
            .encrypt(
                &XNonce::from(nonce),
                Payload { msg: plaintext.as_bytes(), aad: purpose.aad() },
            )
            .map_err(|_| anyhow!("encryption failed"))?;

        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn decrypt(&self, blob: &[u8], purpose: Purpose) -> anyhow::Result<String> {
        if blob.len() < NONCE_LEN {
            bail!("stored secret is too short to be valid");
        }
        let (nonce, ciphertext) = blob.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at NONCE_LEN");
        let plaintext = self
            .0
            .decrypt(&XNonce::from(nonce), Payload { msg: ciphertext, aad: purpose.aad() })
            .map_err(|_| {
                anyhow!("stored secret could not be decrypted: MASTER_KEY has changed or the data is corrupt")
            })?;
        String::from_utf8(plaintext).context("decrypted secret is not UTF-8")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> MasterKey {
        MasterKey::from_bytes(&[7u8; 32]).unwrap()
    }

    #[test]
    fn round_trip() {
        let k = key();
        let blob = k.encrypt("s3cret", Purpose::ConnectionPassword).unwrap();
        assert_eq!(k.decrypt(&blob, Purpose::ConnectionPassword).unwrap(), "s3cret");
    }

    #[test]
    fn nonces_differ() {
        let k = key();
        let a = k.encrypt("same", Purpose::ConnectionPassword).unwrap();
        let b = k.encrypt("same", Purpose::ConnectionPassword).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn wrong_purpose_or_key_fails() {
        let blob = key().encrypt("x", Purpose::ConnectionPassword).unwrap();
        assert!(key().decrypt(&blob, Purpose::ConnectionUri).is_err());
        let other = MasterKey::from_bytes(&[8u8; 32]).unwrap();
        assert!(other.decrypt(&blob, Purpose::ConnectionPassword).is_err());
    }

    #[test]
    fn rejects_bad_key_length() {
        assert!(MasterKey::from_bytes(&[0u8; 16]).is_err());
    }
}
