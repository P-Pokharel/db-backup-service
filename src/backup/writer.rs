//! Streams a dump tool's output to an encrypted file:
//!
//! ```text
//! tool stdout → [gzip] → age encryption → SHA-256 + byte count → file
//! ```
//!
//! Nothing is buffered in memory beyond small chunks, so dumps of any size
//! work. This is blocking code: run it with `spawn_blocking`.

use super::encryption::BackupEncryption;
use flate2::{Compression, write::GzEncoder};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{self, BufWriter, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

pub struct Written {
    /// Size of the encrypted file.
    pub size_bytes: u64,
    /// Hex SHA-256 of the encrypted file, for checking copies later
    /// (e.g. after moving it to object storage) without decrypting.
    pub sha256: String,
}

/// Writes `input` to a new file at `path` (which must not exist), readable
/// only by the service's own user. `progress` tracks bytes written so far.
pub fn write_encrypted(
    mut input: impl Read,
    path: &Path,
    gzip: bool,
    encryption: &BackupEncryption,
    progress: Arc<AtomicU64>,
) -> anyhow::Result<Written> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let sink = HashingWriter {
        inner: BufWriter::with_capacity(1 << 20, file),
        hasher: Sha256::new(),
        progress,
    };

    let mut encrypted = encryption.encryptor()?.wrap_output(sink)?;
    if gzip {
        let mut gz = GzEncoder::new(encrypted, Compression::default());
        io::copy(&mut input, &mut gz)?;
        encrypted = gz.finish()?;
    } else {
        io::copy(&mut input, &mut encrypted)?;
    }
    let sink = encrypted.finish()?;

    let size_bytes = sink.progress.load(Ordering::Relaxed);
    let sha256 = hex(&sink.hasher.finalize());
    let file: File = sink.inner.into_inner().map_err(io::IntoInnerError::into_error)?;
    file.sync_all()?;
    Ok(Written { size_bytes, sha256 })
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    progress: Arc<AtomicU64>,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.progress.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::SecretString;
    use std::io::Read;

    #[test]
    fn round_trips_through_age_and_gzip() {
        let identity = age::pq::Identity::generate();
        let encryption = BackupEncryption::Recipients(vec![Box::new(identity.to_public())]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.sql.gz.age");
        let data = b"CREATE TABLE t (id int);\n".repeat(10_000);

        let progress = Arc::new(AtomicU64::new(0));
        let written = write_encrypted(&data[..], &path, true, &encryption, progress.clone()).unwrap();

        let on_disk = std::fs::read(&path).unwrap();
        assert_eq!(written.size_bytes, on_disk.len() as u64);
        assert_eq!(written.sha256, hex(&Sha256::digest(&on_disk)));
        assert_eq!(progress.load(Ordering::Relaxed), written.size_bytes);

        let decryptor = age::Decryptor::new(&on_disk[..]).unwrap();
        let reader = decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity)).unwrap();
        let mut plain = Vec::new();
        flate2::read::GzDecoder::new(reader).read_to_end(&mut plain).unwrap();
        assert_eq!(plain, data);
    }

    #[test]
    fn passphrase_mode_and_refuses_to_overwrite() {
        let encryption = BackupEncryption::Passphrase(SecretString::from("correct horse battery staple".to_string()));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.dump.age");
        let progress = Arc::new(AtomicU64::new(0));
        write_encrypted(&b"hello"[..], &path, false, &encryption, progress.clone()).unwrap();

        let on_disk = std::fs::read(&path).unwrap();
        let decryptor = age::Decryptor::new(&on_disk[..]).unwrap();
        let identity = age::scrypt::Identity::new(SecretString::from("correct horse battery staple".to_string()));
        let mut plain = Vec::new();
        decryptor
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .unwrap()
            .read_to_end(&mut plain)
            .unwrap();
        assert_eq!(plain, b"hello");

        assert!(write_encrypted(&b"again"[..], &path, false, &encryption, progress).is_err());
    }
}
