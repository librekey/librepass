//! Vault tests: encryption at rest, passphrase handling, tamper detection,
//! atomic persistence and wipe semantics.

use librekey_core::storage::Storage;
use librepass_core::device::Device;
use librepass_core::platform::PresenceMode;
use librepass_core::vault::{vault_status, FileStorage, DEFAULT_ITERATIONS, HEADER_LEN, MAGIC};
use librepass_core::webauthn::{
    login, register, verify_assertion, AssertionOptions, Registration, RegistrationOptions,
};
use librepass_core::{Error, VaultError};

fn register_alice(device: &mut Device) -> Registration {
    let mut opts = RegistrationOptions::new("example.com", "alice-1");
    opts.rp_name = "Example".into();
    register(device, &opts).expect("register")
}

#[test]
fn encrypted_vault_roundtrip_and_failure_modes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");

    // 1. Create an encrypted vault and store a credential.
    let registration = {
        let mut device = Device::open(&path, Some("correct horse"), PresenceMode::Auto).unwrap();
        register_alice(&mut device)
    };

    // 2. Header metadata without a passphrase.
    let status = vault_status(&path).unwrap();
    assert!(status.exists);
    assert!(status.encrypted);
    assert_eq!(status.iterations, DEFAULT_ITERATIONS);
    assert!(status.file_size > HEADER_LEN as u64);
    assert!(status.snapshot_size > 0);
    let raw = std::fs::read(&path).unwrap();
    assert_eq!(&raw[..4], &MAGIC);
    assert_eq!(raw.len() as u64, status.file_size);

    // 3. The temporary file used for atomic replace is gone.
    let mut tmp = path.clone().into_os_string();
    tmp.push(".tmp");
    assert!(!std::path::Path::new(&tmp).exists());

    // 4. Opening an encrypted vault without a passphrase is refused.
    match FileStorage::open(&path, None) {
        Err(VaultError::PassphraseRequired) => {}
        other => panic!("expected PassphraseRequired, got {:?}", other.err()),
    }

    // 5. A wrong passphrase fails to decrypt and leaves the file untouched.
    match Device::open(&path, Some("wrong passphrase"), PresenceMode::Auto) {
        Err(Error::Vault(VaultError::DecryptFailed)) => {}
        other => panic!("expected DecryptFailed, got {:?}", other.err()),
    }
    assert_eq!(std::fs::read(&path).unwrap(), raw, "failed open must not modify the vault");

    // 6. The right passphrase restores the credential and login verifies.
    let mut device = Device::open(&path, Some("correct horse"), PresenceMode::Auto).unwrap();
    let assertion = login(&mut device, &AssertionOptions::new("example.com")).expect("login");
    assert_eq!(assertion.credential_id, registration.credential_id);
    assert_eq!(assertion.user_handle.as_deref(), Some(b"alice-1".as_slice()));
    let verified = verify_assertion(
        "example.com",
        &assertion.client_data_json,
        &assertion.authenticator_data,
        &assertion.signature,
        &registration.public_key_cose,
    )
    .expect("verify");
    assert!(verified.user_present);
    assert_eq!(verified.sign_count, 1);
}

#[test]
fn plaintext_vault_upgrades_to_encrypted_when_passphrase_is_given() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");

    let registration = {
        let mut device = Device::open(&path, None, PresenceMode::Auto).unwrap();
        register_alice(&mut device)
    };
    let status = vault_status(&path).unwrap();
    assert!(status.exists);
    assert!(!status.encrypted);

    // Opening a plaintext vault with a passphrase encrypts it immediately,
    // keeping the stored credential.
    let storage = FileStorage::open(&path, Some("pw")).unwrap();
    assert!(storage.is_encrypted());
    drop(storage);

    let status = vault_status(&path).unwrap();
    assert!(status.encrypted);
    assert!(matches!(
        FileStorage::open(&path, None),
        Err(VaultError::PassphraseRequired)
    ));

    let mut device = Device::open(&path, Some("pw"), PresenceMode::Auto).unwrap();
    let assertion = login(&mut device, &AssertionOptions::new("example.com")).expect("login");
    assert_eq!(assertion.credential_id, registration.credential_id);
    verify_assertion(
        "example.com",
        &assertion.client_data_json,
        &assertion.authenticator_data,
        &assertion.signature,
        &registration.public_key_cose,
    )
    .expect("verify after upgrade");
}

#[test]
fn tampering_with_ciphertext_or_header_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");
    {
        let mut device = Device::open(&path, Some("pw"), PresenceMode::Auto).unwrap();
        register_alice(&mut device);
    }

    // Flip one bit in the ciphertext body.
    let original = std::fs::read(&path).unwrap();
    let mut raw = original.clone();
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    std::fs::write(&path, &raw).unwrap();
    assert!(matches!(
        FileStorage::open(&path, Some("pw")),
        Err(VaultError::DecryptFailed)
    ));

    // Flip one bit in the authenticated header (iterations field).
    let mut raw = original;
    raw[11] ^= 0x01;
    std::fs::write(&path, &raw).unwrap();
    // The header change derives a different key / fails the AAD check.
    assert!(matches!(
        FileStorage::open(&path, Some("pw")),
        Err(VaultError::DecryptFailed) | Err(VaultError::Format(_))
    ));

}

#[test]
fn corrupt_magic_and_truncated_file_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");

    std::fs::write(&path, b"NOPE").unwrap();
    assert!(matches!(vault_status(&path), Err(VaultError::Format(_))));
    assert!(matches!(FileStorage::open(&path, None), Err(VaultError::Format(_))));

    let mut raw = vec![0u8; HEADER_LEN - 1];
    raw[..4].copy_from_slice(&MAGIC);
    std::fs::write(&path, &raw).unwrap();
    assert!(matches!(vault_status(&path), Err(VaultError::Format(_))));
}

#[test]
fn every_commit_uses_a_fresh_nonce() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");

    let mut device = Device::open(&path, Some("pw"), PresenceMode::Auto).unwrap();
    register_alice(&mut device);
    let first = std::fs::read(&path).unwrap();
    register_alice(&mut device);
    let second = std::fs::read(&path).unwrap();

    let nonce1 = &first[28..40];
    let nonce2 = &second[28..40];
    assert_ne!(nonce1, nonce2, "nonce must change on every commit");
    assert_ne!(first[HEADER_LEN..], second[HEADER_LEN..]);
}

#[test]
fn wipe_deletes_the_vault_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");
    {
        let mut device = Device::open(&path, None, PresenceMode::Auto).unwrap();
        register_alice(&mut device);
    }
    assert!(path.exists());
    let mut storage = FileStorage::open(&path, None).unwrap();
    storage.wipe().unwrap();
    assert!(!path.exists());
    assert!(!vault_status(&path).unwrap().exists);
    // Wiping twice is harmless.
    storage.wipe().unwrap();
}

#[test]
fn vault_status_on_missing_file() {
    let dir = tempfile::tempdir().unwrap();
    let status = vault_status(&dir.path().join("nope.dat")).unwrap();
    assert!(!status.exists);
    assert!(!status.encrypted);
    assert_eq!(status.file_size, 0);
}

#[cfg(unix)]
#[test]
fn vault_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");
    let mut device = Device::open(&path, Some("pw"), PresenceMode::Auto).unwrap();
    register_alice(&mut device);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "vault must be written with mode 0600");
}