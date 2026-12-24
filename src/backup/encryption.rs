//! Encryption of backup files, in the standard age format (<https://age-encryption.org>).
//!
//! Two modes, chosen by environment variable (exactly one must be set):
//!
//! * `BACKUP_AGE_RECIPIENTS`: one or more age public keys (`age1...`),
//!   comma-separated. Recommended: the server holds only public keys, so
//!   neither it nor anyone who breaks into it can read existing backups.
//!   Restore with `age -d -i key.txt backup.dump.age > backup.dump`.
//! * `BACKUP_PASSPHRASE`: a passphrase (at least 16 characters). Simpler, but
//!   the server can then decrypt every backup. Restore with
//!   `age -d backup.dump.age > backup.dump` and type the passphrase.

use age::{Encryptor, Recipient, secrecy::SecretString};
use anyhow::{Context, bail};
use std::{env, str::FromStr};

const MIN_PASSPHRASE_LEN: usize = 16;

pub enum BackupEncryption {
    Recipients(Vec<Box<dyn Recipient + Send + Sync>>),
    Passphrase(SecretString),
}

impl BackupEncryption {
    pub fn from_env() -> anyhow::Result<Self> {
        let recipients = env::var("BACKUP_AGE_RECIPIENTS").ok().filter(|v| !v.trim().is_empty());
        let passphrase = env::var("BACKUP_PASSPHRASE").ok().filter(|v| !v.is_empty());
        let encryption = match (recipients, passphrase) {
            (Some(_), Some(_)) => bail!("set only one of BACKUP_AGE_RECIPIENTS and BACKUP_PASSPHRASE"),
            (None, None) => bail!(
                "backups must be encrypted: set BACKUP_AGE_RECIPIENTS (age public keys, recommended) \
                 or BACKUP_PASSPHRASE"
            ),
            (Some(list), None) => Self::Recipients(
                list.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(parse_recipient)
                    .collect::<anyhow::Result<_>>()?,
            ),
            (None, Some(passphrase)) => {
                if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
                    bail!("BACKUP_PASSPHRASE must be at least {MIN_PASSPHRASE_LEN} characters");
                }
                Self::Passphrase(SecretString::from(passphrase))
            }
        };
        // Fail at startup rather than at the first backup, e.g. for recipient
        // types age refuses to mix.
        encryption.encryptor().context("invalid backup encryption settings")?;
        Ok(encryption)
    }

    /// A fresh encryptor; each one makes a file with its own random key.
    ///
    /// In passphrase mode this runs scrypt (around a second of CPU), so call
    /// it from a blocking thread.
    pub fn encryptor(&self) -> anyhow::Result<Encryptor> {
        match self {
            Self::Recipients(list) => {
                Ok(Encryptor::with_recipients(list.iter().map(|r| r.as_ref() as &dyn Recipient))?)
            }
            Self::Passphrase(p) => Ok(Encryptor::with_user_passphrase(p.clone())),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Recipients(list) => format!("age, {} public key(s)", list.len()),
            Self::Passphrase(_) => "age, passphrase".into(),
        }
    }
}

// Classic X25519 keys are deprecated in favour of post-quantum ones, but
// still secure today and what most existing age setups use.
#[allow(deprecated)]
fn parse_recipient(s: &str) -> anyhow::Result<Box<dyn Recipient + Send + Sync>> {
    if let Ok(r) = age::x25519::Recipient::from_str(s) {
        return Ok(Box::new(r));
    }
    if let Ok(r) = age::pq::Recipient::from_str(s) {
        return Ok(Box::new(r));
    }
    bail!("BACKUP_AGE_RECIPIENTS: {s:?} is not an age public key (expected age1...)")
}
