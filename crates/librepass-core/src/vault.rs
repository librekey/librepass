//! Encrypted, atomic, file-backed [`Storage`] for `librekey-core`.
//!
//! The whole authenticator snapshot (PIN material, resident credentials,
//! sign counters) is persisted as one file:
//!
//! ```text
//! "LPRV" | version u8 | flags u8 | reserved u16 | iterations u32
//! salt [16] | nonce [12] | body
//! ```
//!
//! * `flags & 1 != 0` means `body` is AES-256-GCM ciphertext whose key is
//!   PBKDF2-HMAC-SHA256(passphrase, salt, iterations), with the 40-byte
//!   header as additional authenticated data.
//! * Otherwise `body` is the raw snapshot (development / simulation mode).
//!
//! Commits are serialized into memory first and only published with an atomic
//! `write tmp -> fsync -> rename`, matching the snapshot semantics the
//! `librekey-core` storage trait expects. A fresh nonce is generated for
//! every commit.
//!
//! The snapshot is stored in the core's *embedded* layout: this storage does
//! not provide a dedicated large-blob region ([`Storage::supports_large_blobs`]
//! is `false`), so the core keeps the large-blob array inside the snapshot
//! (magic `"LKS\x06"`, [`LEGACY_MAGIC_LKS6`]) instead of using the split
//! layout (`"LKS\x07"`, [`STATE_MAGIC`]). That keeps the vault file format
//! unchanged; [`FileStorage::has_legacy_snapshot`] relies on it when deciding
//! which snapshots are safe to keep.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use librekey_core::crypto::hmac_sha256;
use librekey_core::error::StorageError;
use librekey_core::state::{
    LEGACY_MAGIC_LKS5, LEGACY_MAGIC_LKS6, MAX_STATE_LEN, STATE_MAGIC,
};
use librekey_core::storage::{PAGE_SIZE, Storage};
use zeroize::Zeroize;

use crate::error::VaultError;

/// Vault file magic.
pub const MAGIC: [u8; 4] = *b"LPRV";
/// Current vault format version.
pub const VERSION: u8 = 1;
/// Header length: magic(4) + version(1) + flags(1) + reserved(2) +
/// iterations(4) + salt(16) + nonce(12).
pub const HEADER_LEN: usize = 40;
/// Flag bit: body is AES-256-GCM encrypted.
pub const FLAG_ENCRYPTED: u8 = 0x01;
/// Default PBKDF2-HMAC-SHA256 work factor.
pub const DEFAULT_ITERATIONS: u32 = 100_000;
/// Maximum snapshot size accepted by the vault (matches `librekey-core`).
pub const CAPACITY: usize = MAX_STATE_LEN;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

/// Metadata about a vault file, readable without a passphrase.
#[derive(Debug, Clone)]
pub struct VaultStatus {
    pub path: PathBuf,
    pub exists: bool,
    pub encrypted: bool,
    pub iterations: u32,
    /// Total on-disk file size in bytes.
    pub file_size: u64,
    /// Size of the (plaintext) snapshot in bytes.
    pub snapshot_size: usize,
}

fn random_bytes(out: &mut [u8]) -> Result<(), VaultError> {
    getrandom::fill(out).map_err(|e| VaultError::Random(e.to_string()))
}

/// PBKDF2-HMAC-SHA256 producing a single 32-byte block (CTAP2/WebAuthn only
/// ever need one block here).
fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; KEY_LEN] {
    let mut msg = Vec::with_capacity(salt.len() + 4);
    msg.extend_from_slice(salt);
    msg.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &msg);
    let mut t = u;
    for _ in 1..iterations.max(1) {
        u = hmac_sha256(password, &u);
        for (tb, ub) in t.iter_mut().zip(u.iter()) {
            *tb ^= *ub;
        }
    }
    t
}

fn parse_header(data: &[u8]) -> Result<(u8, u32, [u8; SALT_LEN], [u8; NONCE_LEN]), VaultError> {
    if data.len() < HEADER_LEN {
        return Err(VaultError::Format("file shorter than header".into()));
    }
    if data[0..4] != MAGIC {
        return Err(VaultError::Format("bad magic".into()));
    }
    if data[4] != VERSION {
        return Err(VaultError::Format(format!(
            "unsupported version {}",
            data[4]
        )));
    }
    let flags = data[5];
    if flags & !FLAG_ENCRYPTED != 0 {
        return Err(VaultError::Format(format!("unknown flags 0x{flags:02x}")));
    }
    let iterations = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&data[12..28]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&data[28..40]);
    Ok((flags, iterations, salt, nonce))
}

/// Inspect a vault file without opening (or decrypting) it.
pub fn vault_status(path: &Path) -> Result<VaultStatus, VaultError> {
    if !path.exists() {
        return Ok(VaultStatus {
            path: path.to_path_buf(),
            exists: false,
            encrypted: false,
            iterations: 0,
            file_size: 0,
            snapshot_size: 0,
        });
    }
    let data = fs::read(path)?;
    let (flags, iterations, _, _) = parse_header(&data)?;
    let encrypted = flags & FLAG_ENCRYPTED != 0;
    let body_len = data.len() - HEADER_LEN;
    let snapshot_size = if encrypted {
        body_len.saturating_sub(16) // GCM tag
    } else {
        body_len
    };
    Ok(VaultStatus {
        path: path.to_path_buf(),
        exists: true,
        encrypted,
        iterations,
        file_size: data.len() as u64,
        snapshot_size,
    })
}

/// File-backed `Storage` implementation holding the decrypted snapshot in
/// memory between commits.
pub struct FileStorage {
    path: PathBuf,
    key: Option<[u8; KEY_LEN]>,
    salt: [u8; SALT_LEN],
    iterations: u32,
    committed: Vec<u8>,
    pending: Option<Vec<u8>>,
}

impl FileStorage {
    /// Open (or prepare to create) the vault at `path`.
    ///
    /// * Encrypted vault + `None` passphrase → [`VaultError::PassphraseRequired`].
    /// * Encrypted vault + wrong passphrase → [`VaultError::DecryptFailed`].
    /// * Plaintext (or missing) vault + `Some(passphrase)` → the vault is
    ///   upgraded to encryption immediately with the default work factor.
    pub fn open(path: impl Into<PathBuf>, passphrase: Option<&str>) -> Result<Self, VaultError> {
        Self::open_with_iterations(path, passphrase, DEFAULT_ITERATIONS)
    }

    /// Like [`FileStorage::open`] but with an explicit PBKDF2 work factor
    /// (mostly useful for tests).
    pub fn open_with_iterations(
        path: impl Into<PathBuf>,
        passphrase: Option<&str>,
        iterations: u32,
    ) -> Result<Self, VaultError> {
        let path = path.into();
        let iterations = iterations.max(1);

        if path.exists() {
            let data = fs::read(&path)?;
            let (flags, header_iterations, salt, nonce) = parse_header(&data)?;
            let body = &data[HEADER_LEN..];
            if flags & FLAG_ENCRYPTED != 0 {
                let passphrase = passphrase.ok_or(VaultError::PassphraseRequired)?;
                let key = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, header_iterations);
                let cipher = Aes256Gcm::new_from_slice(&key)
                    .map_err(|_| VaultError::Format("invalid key".into()))?;
                let plaintext = cipher
                    .decrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: body,
                            aad: &data[..HEADER_LEN],
                        },
                    )
                    .map_err(|_| VaultError::DecryptFailed)?;
                return Ok(Self {
                    path,
                    key: Some(key),
                    salt,
                    iterations: header_iterations,
                    committed: plaintext,
                    pending: None,
                });
            }

            let mut storage = Self {
                path,
                key: None,
                salt,
                iterations: header_iterations.max(1),
                committed: body.to_vec(),
                pending: None,
            };
            if let Some(passphrase) = passphrase {
                storage.encrypt_with_passphrase(passphrase)?;
            }
            return Ok(storage);
        }

        // Brand new vault.
        let mut salt = [0u8; SALT_LEN];
        random_bytes(&mut salt)?;
        let key = passphrase.map(|p| pbkdf2_hmac_sha256(p.as_bytes(), &salt, iterations));
        Ok(Self {
            path,
            key,
            salt,
            iterations,
            committed: Vec::new(),
            pending: None,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// True when the decrypted snapshot uses a state layout the linked
    /// `librekey-core` can no longer read (an `LKS` + ASCII version such as
    /// `LKS4`). Such a snapshot would otherwise leave the runtime locked in
    /// the "state corrupt" state, so [`Self::reset_legacy_snapshot`] discards
    /// it instead.
    ///
    /// Layouts the core still reads are never legacy: v7 (split), v6 and v5
    /// (embedded). This vault stores the embedded v6 layout (see the module
    /// docs); a v5 vault is migrated to it by the next commit.
    pub fn has_legacy_snapshot(&self) -> bool {
        let bytes = &self.committed;
        if bytes.len() < 4 {
            return false;
        }
        let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if matches!(
            magic,
            STATE_MAGIC | LEGACY_MAGIC_LKS6 | LEGACY_MAGIC_LKS5
        ) {
            return false;
        }
        // Since v6 the version is a raw byte, so only an `LKS` + ASCII digit
        // magic can be legacy: a pre-v6 layout (`LKS4` and older). Any other
        // content is left for the engine to judge rather than wiped.
        &bytes[..3] == b"LKS" && bytes[3].is_ascii_digit()
    }

    /// Apply the firmware's "format bump wipes old state" policy on the host
    /// for snapshots the linked core cannot read: discard the legacy snapshot
    /// and persist an empty snapshot using the same encryption settings
    /// (passphrase/key/salt untouched), so the next engine commit writes a
    /// fresh snapshot in the current layout.
    /// Returns `Ok(true)` when a legacy snapshot was reset.
    pub fn reset_legacy_snapshot(&mut self) -> Result<bool, VaultError> {
        if !self.has_legacy_snapshot() {
            return Ok(false);
        }
        self.committed.zeroize();
        self.committed.clear();
        if let Some(pending) = self.pending.as_mut() {
            pending.zeroize();
        }
        self.pending = None;
        self.write_vault(&[])?;
        Ok(true)
    }

    /// True when the vault is (or will be) encrypted at rest.
    pub fn is_encrypted(&self) -> bool {
        self.key.is_some()
    }

    /// Number of PBKDF2 iterations recorded in the vault header.
    pub fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Encrypt a plaintext vault in place with `passphrase`.
    pub fn encrypt_with_passphrase(&mut self, passphrase: &str) -> Result<(), VaultError> {
        if self.key.is_some() {
            return Err(VaultError::AlreadyEncrypted);
        }
        let mut salt = [0u8; SALT_LEN];
        random_bytes(&mut salt)?;
        self.salt = salt;
        self.key = Some(pbkdf2_hmac_sha256(
            passphrase.as_bytes(),
            &salt,
            self.iterations,
        ));
        self.write_vault(&self.committed.clone())
    }

    /// Serialize + encrypt + atomically replace the vault file.
    fn write_vault(&self, snapshot: &[u8]) -> Result<(), VaultError> {
        if snapshot.len() > CAPACITY {
            return Err(VaultError::TooLarge {
                size: snapshot.len(),
                capacity: CAPACITY,
            });
        }
        let mut header = [0u8; HEADER_LEN];
        header[0..4].copy_from_slice(&MAGIC);
        header[4] = VERSION;
        let body: Vec<u8> = if let Some(key) = &self.key {
            header[5] = FLAG_ENCRYPTED;
            header[8..12].copy_from_slice(&self.iterations.to_be_bytes());
            header[12..28].copy_from_slice(&self.salt);
            let mut nonce = [0u8; NONCE_LEN];
            random_bytes(&mut nonce)?;
            header[28..40].copy_from_slice(&nonce);
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|_| VaultError::Format("invalid key".into()))?;
            cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: snapshot,
                        aad: &header,
                    },
                )
                .map_err(|_| VaultError::Format("encryption failed".into()))?
        } else {
            snapshot.to_vec()
        };

        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut tmp_os = self.path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp = PathBuf::from(tmp_os);

        {
            let mut options = fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&tmp)?;
            file.write_all(&header)?;
            file.write_all(&body)?;
            file.sync_all()?;
        }
        fs::rename(&tmp, &self.path)?;
        // Best-effort directory fsync so the rename itself is durable.
        #[cfg(unix)]
        if let Some(parent) = self.path.parent()
            && let Ok(dir) = fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

impl Drop for FileStorage {
    fn drop(&mut self) {
        if let Some(key) = self.key.as_mut() {
            key.zeroize();
        }
        self.committed.zeroize();
        if let Some(pending) = self.pending.as_mut() {
            pending.zeroize();
        }
    }
}

impl Storage for FileStorage {
    fn capacity(&self) -> usize {
        CAPACITY
    }

    fn state_len(&mut self) -> usize {
        self.committed.len()
    }

    fn begin_commit(&mut self, total_len: usize) -> Result<(), StorageError> {
        if total_len > CAPACITY {
            return Err(StorageError::Full);
        }
        self.pending = Some(vec![0u8; total_len]);
        Ok(())
    }

    fn write_page(&mut self, index: usize, page: &[u8; PAGE_SIZE]) -> Result<(), StorageError> {
        let Some(pending) = self.pending.as_mut() else {
            return Err(StorageError::Io);
        };
        let start = index * PAGE_SIZE;
        if start >= pending.len() {
            return Err(StorageError::Io);
        }
        let end = (start + PAGE_SIZE).min(pending.len());
        pending[start..end].copy_from_slice(&page[..end - start]);
        Ok(())
    }

    fn finish_commit(&mut self) -> Result<(), StorageError> {
        let Some(pending) = self.pending.take() else {
            return Err(StorageError::Io);
        };
        if let Err(e) = self.write_vault(&pending) {
            // Keep the previously committed snapshot intact on failure.
            return Err(match e {
                VaultError::TooLarge { .. } => StorageError::Full,
                VaultError::Io(_) | VaultError::Random(_) | VaultError::Format(_) => {
                    StorageError::Io
                }
                _ => StorageError::Io,
            });
        }
        self.committed = pending;
        Ok(())
    }

    fn abort_commit(&mut self) {
        if let Some(pending) = self.pending.as_mut() {
            pending.zeroize();
        }
        self.pending = None;
    }

    fn read_state(&mut self, offset: usize, out: &mut [u8]) -> Result<usize, StorageError> {
        if offset >= self.committed.len() {
            return Ok(0);
        }
        let n = out.len().min(self.committed.len() - offset);
        out[..n].copy_from_slice(&self.committed[offset..offset + n]);
        Ok(n)
    }

    fn wipe(&mut self) -> Result<(), StorageError> {
        self.committed.zeroize();
        self.committed.clear();
        if let Some(pending) = self.pending.as_mut() {
            pending.zeroize();
        }
        self.pending = None;
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(StorageError::Io),
        }
    }
}
