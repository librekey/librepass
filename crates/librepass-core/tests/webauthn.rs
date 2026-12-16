//! WebAuthn simulation tests: register → login → verify, persistence across
//! device restarts, credProtect / non-resident semantics, presence policies
//! and capacity limits.

use std::time::Duration;

use librepass_core::device::Device;
use librepass_core::error::{DeviceError, Error};
use librepass_core::info::DeviceInfo;
use librepass_core::platform::PresenceMode;
use librepass_core::webauthn::{
    AssertionExpectation, AssertionOptions, RegistrationExpectation, RegistrationOptions, login,
    login_all, parse_attestation_object, parse_cose_es256_key, register, verify_assertion,
    verify_assertion_expected, verify_registration,
};
use librepass_core::{b64url_decode, b64url_encode};

fn ctap_code(err: Error) -> Option<u8> {
    match err {
        Error::Device(DeviceError::Ctap { code, .. }) => Some(code),
        _ => None,
    }
}

fn demo_device() -> (tempfile::TempDir, Device) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");
    let device = Device::open(&path, None, PresenceMode::Auto).unwrap();
    (dir, device)
}

fn reg(device: &mut Device, rp_id: &str, user_id: &str) -> librepass_core::webauthn::Registration {
    let mut opts = RegistrationOptions::new(rp_id, user_id);
    opts.rp_name = "Example RP".into();
    opts.user_name = format!("{user_id}@example.com");
    opts.user_display_name = "Alice Example".into();
    register(device, &opts).expect("register")
}

#[test]
fn register_login_verify_roundtrip() {
    let (_dir, mut device) = demo_device();
    let registration = reg(&mut device, "example.com", "alice-1");

    // Attestation object structure (librekey emits packed self-attestation).
    let parsed = parse_attestation_object(&registration.attestation_object).unwrap();
    assert_eq!(parsed.fmt, "packed");
    assert_eq!(registration.fmt, "packed");
    assert_eq!(parsed.credential_id.len(), 32);
    assert_eq!(parsed.credential_id, registration.credential_id);
    assert_eq!(parsed.sign_count, 0);
    assert_eq!(parsed.flags & 0x01, 0x01, "UP flag set");
    assert_eq!(parsed.flags & 0x40, 0x40, "AT flag set");
    assert_eq!(parsed.flags & 0x04, 0, "UV flag clear (no PIN)");
    let (x, y) = parse_cose_es256_key(&registration.public_key_cose).unwrap();
    assert_eq!((parsed.x, parsed.y), (x, y));
    assert_eq!(
        parsed.rp_id_hash,
        librekey_core::crypto::sha256(b"example.com")
    );

    // Discoverable login: no allowList, user handle returned.
    let first = login(&mut device, &AssertionOptions::new("example.com")).expect("login");
    assert_eq!(first.credential_id, registration.credential_id);
    assert_eq!(first.user_handle.as_deref(), Some(b"alice-1".as_slice()));
    assert_eq!(first.user_name.as_deref(), Some("alice-1@example.com"));
    assert_eq!(first.user_display_name.as_deref(), Some("Alice Example"));
    assert_eq!(first.sign_count, 1);

    let verified = verify_assertion(
        "example.com",
        &first.client_data_json,
        &first.authenticator_data,
        &first.signature,
        &registration.public_key_cose,
    )
    .expect("assertion verifies");
    assert!(verified.user_present);
    assert!(!verified.user_verified);
    assert_eq!(verified.sign_count, 1);
    assert_eq!(
        verified.rp_id_hash,
        hex::encode(librekey_core::crypto::sha256(b"example.com"))
    );

    // Second login with allowCredentials: sign counter increments.
    let mut opts = AssertionOptions::new("example.com");
    opts.allow_credentials = Some(vec![registration.credential_id.clone()]);
    let second = login(&mut device, &opts).expect("login with allowList");
    assert_eq!(second.sign_count, 2);
    let verified2 = verify_assertion(
        "example.com",
        &second.client_data_json,
        &second.authenticator_data,
        &second.signature,
        &registration.public_key_cose,
    )
    .expect("second assertion verifies");
    assert_eq!(verified2.sign_count, 2);

    // Verification failures: wrong RP, tampered signature, wrong key.
    assert!(
        verify_assertion(
            "evil.example",
            &second.client_data_json,
            &second.authenticator_data,
            &second.signature,
            &registration.public_key_cose,
        )
        .is_err()
    );
    let mut bad_sig = second.signature.clone();
    bad_sig[10] ^= 0xFF;
    assert!(
        verify_assertion(
            "example.com",
            &second.client_data_json,
            &second.authenticator_data,
            &bad_sig,
            &registration.public_key_cose,
        )
        .is_err()
    );
    let mut wrong_cose = registration.public_key_cose.clone();
    // Flip a byte inside the x coordinate (near the end of the COSE map).
    let n = wrong_cose.len();
    wrong_cose[n - 5] ^= 0x01;
    assert!(
        verify_assertion(
            "example.com",
            &second.client_data_json,
            &second.authenticator_data,
            &second.signature,
            &wrong_cose,
        )
        .is_err()
    );
}

#[test]
fn browser_shaped_json_matches_verification() {
    let (_dir, mut device) = demo_device();

    let mut reg_opts = RegistrationOptions::new("example.com", "bob-42");
    reg_opts.challenge = vec![0xAA; 32];
    let registration = register(&mut device, &reg_opts).unwrap();
    let reg_json = registration.to_json_value();
    assert_eq!(reg_json["type"], "public-key");
    assert_eq!(reg_json["authenticatorAttachment"], "cross-platform");
    let id = reg_json["id"].as_str().unwrap();
    assert_eq!(id, reg_json["rawId"].as_str().unwrap());
    assert_eq!(id, b64url_encode(&registration.credential_id));
    let response = &reg_json["response"];
    let client_data = b64url_decode(response["clientDataJSON"].as_str().unwrap()).unwrap();
    let attestation = b64url_decode(response["attestationObject"].as_str().unwrap()).unwrap();
    assert_eq!(attestation, registration.attestation_object);
    let client: serde_json::Value = serde_json::from_slice(&client_data).unwrap();
    assert_eq!(client["type"], "webauthn.create");
    assert_eq!(client["challenge"], b64url_encode(&[0xAA; 32]));
    assert_eq!(client["origin"], "https://example.com");
    assert_eq!(client["crossOrigin"], false);
    assert_eq!(response["transports"][0], "usb");
    let cose = b64url_decode(reg_json["publicKeyCose"].as_str().unwrap()).unwrap();
    assert_eq!(cose, registration.public_key_cose);

    let assertion = login(&mut device, &AssertionOptions::new("example.com")).unwrap();
    let a_json = assertion.to_json_value();
    assert_eq!(a_json["id"], id);
    let a_resp = &a_json["response"];
    let cdj = b64url_decode(a_resp["clientDataJSON"].as_str().unwrap()).unwrap();
    let auth_data = b64url_decode(a_resp["authenticatorData"].as_str().unwrap()).unwrap();
    let signature = b64url_decode(a_resp["signature"].as_str().unwrap()).unwrap();
    let user_handle = b64url_decode(a_resp["userHandle"].as_str().unwrap()).unwrap();
    assert_eq!(user_handle, b"bob-42");
    let client: serde_json::Value = serde_json::from_slice(&cdj).unwrap();
    assert_eq!(client["type"], "webauthn.get");
    verify_assertion("example.com", &cdj, &auth_data, &signature, &cose)
        .expect("json assertion verifies");
}

#[test]
fn credentials_persist_across_device_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");

    let registration = {
        let mut device = Device::open(&path, Some("pw"), PresenceMode::Auto).unwrap();
        reg(&mut device, "example.com", "alice-1")
    };

    // Fresh process / fresh Device: state is reloaded from the vault.
    let mut device = Device::open(&path, Some("pw"), PresenceMode::Auto).unwrap();
    let assertion =
        login(&mut device, &AssertionOptions::new("example.com")).expect("login after restart");
    assert_eq!(assertion.credential_id, registration.credential_id);
    assert_eq!(assertion.sign_count, 1);
    verify_assertion(
        "example.com",
        &assertion.client_data_json,
        &assertion.authenticator_data,
        &assertion.signature,
        &registration.public_key_cose,
    )
    .unwrap();

    // And a third open continues the sign counter.
    drop(device);
    let mut device = Device::open(&path, Some("pw"), PresenceMode::Auto).unwrap();
    let assertion = login(&mut device, &AssertionOptions::new("example.com")).unwrap();
    assert_eq!(assertion.sign_count, 2);
}

#[test]
fn exclude_list_prevents_duplicate_registration() {
    let (_dir, mut device) = demo_device();
    let registration = reg(&mut device, "example.com", "alice-1");

    let mut opts = RegistrationOptions::new("example.com", "alice-1");
    opts.exclude_credentials = vec![registration.credential_id.clone()];
    let err = register(&mut device, &opts).unwrap_err();
    assert_eq!(ctap_code(err), Some(0x19), "CTAP2_ERR_CREDENTIAL_EXCLUDED");

    // A different RP is not affected by the excludeList entry.
    let opts = RegistrationOptions::new("other.example", "alice-1");
    assert!(register(&mut device, &opts).is_ok());
}

#[test]
fn non_resident_credentials_require_allow_list() {
    let (_dir, mut device) = demo_device();
    let mut opts = RegistrationOptions::new("example.com", "non-resident-1");
    opts.resident = false;
    let registration = register(&mut device, &opts).unwrap();

    // Discoverable flow cannot find it.
    let err = login(&mut device, &AssertionOptions::new("example.com")).unwrap_err();
    assert_eq!(ctap_code(err), Some(0x2E), "CTAP2_ERR_NO_CREDENTIALS");

    // allowList flow works and verifies.
    let mut login_opts = AssertionOptions::new("example.com");
    login_opts.allow_credentials = Some(vec![registration.credential_id.clone()]);
    let assertion = login(&mut device, &login_opts).unwrap();
    assert_eq!(assertion.credential_id, registration.credential_id);
    verify_assertion(
        "example.com",
        &assertion.client_data_json,
        &assertion.authenticator_data,
        &assertion.signature,
        &registration.public_key_cose,
    )
    .unwrap();
}

#[test]
fn cred_protect_levels_are_enforced() {
    let (_dir, mut device) = demo_device();

    // Level 2: credential may only be used with an allowList.
    let mut opts = RegistrationOptions::new("protected.example", "user-2");
    opts.cred_protect = Some(2);
    let level2 = register(&mut device, &opts).unwrap();

    let err = login(&mut device, &AssertionOptions::new("protected.example")).unwrap_err();
    assert_eq!(
        ctap_code(err),
        Some(0x2E),
        "level 2 hidden from discoverable login"
    );

    let mut allow = AssertionOptions::new("protected.example");
    allow.allow_credentials = Some(vec![level2.credential_id.clone()]);
    assert!(login(&mut device, &allow).is_ok());

    // Level 3: requires user verification, which the clientPIN-less simulator
    // cannot provide, so even allowList logins are refused with PIN_REQUIRED.
    let mut opts = RegistrationOptions::new("protected3.example", "user-3");
    opts.cred_protect = Some(3);
    let level3 = register(&mut device, &opts).unwrap();
    let mut allow = AssertionOptions::new("protected3.example");
    allow.allow_credentials = Some(vec![level3.credential_id]);
    let err = login(&mut device, &allow).unwrap_err();
    assert_eq!(ctap_code(err), Some(0x36), "CTAP2_ERR_PIN_REQUIRED");
}

#[test]
fn presence_policy_deny_refuses_operations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");
    let mut device = Device::open(&path, None, PresenceMode::Deny).unwrap();

    let err = register(
        &mut device,
        &RegistrationOptions::new("example.com", "alice-1"),
    )
    .unwrap_err();
    let code = ctap_code(err).expect("CTAP error from deny policy");
    assert!(
        code == 0x27 || code == 0x2F,
        "expected OPERATION_DENIED or USER_ACTION_TIMEOUT, got 0x{code:02x}"
    );
    // Nothing was stored: a fresh device sees an empty credential store.
    drop(device);

    let mut device = Device::open(&path, None, PresenceMode::Auto).unwrap();
    let err = login(&mut device, &AssertionOptions::new("example.com")).unwrap_err();
    assert_eq!(ctap_code(err), Some(0x2E));
}

#[test]
fn interactive_presence_can_approve_and_cancel() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");

    // Approve from a helper thread once the core reports it is waiting.
    let mut device = Device::open(&path, None, PresenceMode::Interactive).unwrap();
    let signal = device.platform().signal();
    let approver = std::thread::spawn(move || {
        for _ in 0..2000 {
            if signal.is_waiting() {
                assert!(
                    !signal.request_text().is_empty(),
                    "request describes the operation"
                );
                assert!(signal.request_text().contains("example.com"));
                signal.approve();
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("device never asked for confirmation");
    });
    let registration = register(
        &mut device,
        &RegistrationOptions::new("example.com", "alice-1"),
    )
    .expect("approved registration");
    approver.join().unwrap();

    // Cancel the login: the operation is aborted with KEEPALIVE_CANCEL.
    let signal = device.platform().signal();
    let canceller = std::thread::spawn(move || {
        for _ in 0..2000 {
            if signal.is_waiting() {
                signal.cancel();
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("device never asked for confirmation");
    });
    let err = login(&mut device, &AssertionOptions::new("example.com")).unwrap_err();
    canceller.join().unwrap();
    assert_eq!(ctap_code(err), Some(0x2D), "CTAP2_ERR_KEEPALIVE_CANCEL");

    // The credential itself is intact.
    let signal = device.platform().signal();
    let approver = std::thread::spawn(move || {
        for _ in 0..2000 {
            if signal.is_waiting() {
                signal.approve();
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("device never asked for confirmation");
    });
    let assertion =
        login(&mut device, &AssertionOptions::new("example.com")).expect("approved login");
    approver.join().unwrap();
    assert_eq!(assertion.credential_id, registration.credential_id);
}

#[test]
fn resident_credential_store_is_bounded() {
    use librekey_core::state::MAX_CREDENTIALS;

    let (_dir, mut device) = demo_device();
    let mut ids = Vec::new();
    for i in 0..MAX_CREDENTIALS {
        let r = register(
            &mut device,
            &RegistrationOptions::new("example.com", format!("user-{i}")),
        )
        .unwrap();
        ids.push(r.credential_id);
    }
    let err = register(
        &mut device,
        &RegistrationOptions::new("example.com", "one-too-many"),
    )
    .unwrap_err();
    assert_eq!(ctap_code(err), Some(0x28), "CTAP2_ERR_KEY_STORE_FULL");

    // Still usable after the failure.
    let assertion = login(&mut device, &AssertionOptions::new("example.com")).unwrap();
    assert!(ids.contains(&assertion.credential_id));
}

#[test]
fn get_info_reports_expected_capabilities() {
    let (_dir, mut device) = demo_device();
    let raw = device.get_info().expect("getInfo");
    let info = DeviceInfo::parse(&raw).expect("parse getInfo");
    assert!(info.versions.iter().any(|v| v == "FIDO_2_0"));
    assert!(info.versions.iter().any(|v| v == "FIDO_2_1"));
    assert!(info.extensions.iter().any(|e| e == "credProtect"));
    assert_eq!(info.aaguid_ascii().as_deref(), Some("librekey passkey"));
    assert_eq!(info.options.get("rk"), Some(&true));
    assert_eq!(info.options.get("up"), Some(&true));
    assert_eq!(info.options.get("plat"), Some(&false));
    assert_eq!(info.max_msg_size, 1024);
    assert!(info.pin_uv_auth_protocols.contains(&1) || info.pin_uv_auth_protocols.contains(&2));
    assert!(info.algorithms.iter().any(|a| a.contains("ES256")));
    assert_eq!(
        info.remaining_discoverable_credentials,
        librekey_core::state::MAX_CREDENTIALS as u64
    );

    // The JSON serialization of DeviceInfo is stable and parseable.
    let json = serde_json::to_value(&info).unwrap();
    assert_eq!(json["versions"][0], "FIDO_2_1");
}
// ---------------------------------------------------------------------------
// RP policy verification & multi-credential assertions
// ---------------------------------------------------------------------------

fn assertion_err(result: Result<impl std::fmt::Debug, Error>) -> String {
    match result {
        Ok(v) => panic!("expected verification failure, got {v:?}"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn assertion_expectation_binds_challenge_origin_uv_and_counter() {
    let (_dir, mut device) = demo_device();
    let registration = reg(&mut device, "example.com", "alice-1");

    let challenge = b"rp-challenge-0123456789abcdef".to_vec();
    let mut opts = AssertionOptions::new("example.com");
    opts.challenge = challenge.clone();
    let first = login(&mut device, &opts).expect("login");

    let ok = verify_assertion_expected(
        &first.client_data_json,
        &first.authenticator_data,
        &first.signature,
        &registration.public_key_cose,
        &AssertionExpectation::new("example.com")
            .origin("https://example.com")
            .challenge(&challenge),
    )
    .expect("assertion satisfies RP policy");
    assert!(ok.user_present);
    assert!(!ok.user_verified);
    assert_eq!(ok.sign_count, 1);
    assert_eq!(ok.client_data_type, "webauthn.get");
    assert_eq!(ok.origin, "https://example.com");
    assert_eq!(ok.challenge, b64url_encode(&challenge));

    // Wrong challenge.
    let err = assertion_err(verify_assertion_expected(
        &first.client_data_json,
        &first.authenticator_data,
        &first.signature,
        &registration.public_key_cose,
        &AssertionExpectation::new("example.com").challenge(b"another-challenge"),
    ));
    assert!(err.contains("challenge mismatch"), "{err}");

    // Wrong origin.
    let err = assertion_err(verify_assertion_expected(
        &first.client_data_json,
        &first.authenticator_data,
        &first.signature,
        &registration.public_key_cose,
        &AssertionExpectation::new("example.com").origin("https://evil.example"),
    ));
    assert!(err.contains("origin mismatch"), "{err}");

    // UV required but the assertion was made without verification.
    let err = assertion_err(verify_assertion_expected(
        &first.client_data_json,
        &first.authenticator_data,
        &first.signature,
        &registration.public_key_cose,
        &AssertionExpectation::new("example.com").require_uv(true),
    ));
    assert!(err.contains("UV"), "{err}");

    // Wrong ceremony type (a registration clientData is not an assertion).
    let err = assertion_err(verify_assertion_expected(
        &registration.client_data_json,
        &first.authenticator_data,
        &first.signature,
        &registration.public_key_cose,
        &AssertionExpectation::new("example.com"),
    ));
    assert!(err.contains("webauthn.get"), "{err}");

    // Signature counter must strictly increase once the RP has a baseline.
    let second = login(&mut device, &AssertionOptions::new("example.com")).expect("login");
    assert_eq!(second.sign_count, 2);
    verify_assertion_expected(
        &second.client_data_json,
        &second.authenticator_data,
        &second.signature,
        &registration.public_key_cose,
        &AssertionExpectation::new("example.com").last_sign_count(first.sign_count),
    )
    .expect("counter advanced");
    let err = assertion_err(verify_assertion_expected(
        &first.client_data_json,
        &first.authenticator_data,
        &first.signature,
        &registration.public_key_cose,
        &AssertionExpectation::new("example.com").last_sign_count(1),
    ));
    assert!(err.contains("signCount did not increase"), "{err}");
}

#[test]
fn registration_verification_checks_rp_policy() {
    let (_dir, mut device) = demo_device();
    let challenge = b"registration-challenge-abc".to_vec();
    let mut opts = RegistrationOptions::new("example.com", "alice-1");
    opts.challenge = challenge.clone();
    let registration = register(&mut device, &opts).expect("register");

    let ok = verify_registration(
        &registration.client_data_json,
        &registration.attestation_object,
        &RegistrationExpectation::new("example.com")
            .origin("https://example.com")
            .challenge(&challenge),
    )
    .expect("registration satisfies RP policy");
    assert_eq!(ok.fmt, "packed");
    assert_eq!(ok.credential_id, b64url_encode(&registration.credential_id));
    assert_eq!(
        ok.public_key_cose,
        b64url_encode(&registration.public_key_cose)
    );
    assert_eq!(
        ok.rp_id_hash,
        hex::encode(librekey_core::crypto::sha256(b"example.com"))
    );
    assert!(ok.user_present);
    assert!(!ok.user_verified);
    assert_eq!(ok.client_data_type, "webauthn.create");
    assert_eq!(ok.origin, "https://example.com");
    assert_eq!(ok.challenge, b64url_encode(&challenge));

    let err = assertion_err(verify_registration(
        &registration.client_data_json,
        &registration.attestation_object,
        &RegistrationExpectation::new("example.com").challenge(b"other"),
    ));
    assert!(err.contains("challenge mismatch"), "{err}");

    let err = assertion_err(verify_registration(
        &registration.client_data_json,
        &registration.attestation_object,
        &RegistrationExpectation::new("example.com").require_uv(true),
    ));
    assert!(err.contains("UV"), "{err}");

    let err = assertion_err(verify_registration(
        &registration.client_data_json,
        &registration.attestation_object,
        &RegistrationExpectation::new("other.example"),
    ));
    assert!(err.contains("rpIdHash mismatch"), "{err}");

    // An assertion clientData cannot satisfy a registration check.
    let assertion = login(&mut device, &AssertionOptions::new("example.com")).unwrap();
    let err = assertion_err(verify_registration(
        &assertion.client_data_json,
        &registration.attestation_object,
        &RegistrationExpectation::new("example.com"),
    ));
    assert!(err.contains("webauthn.create"), "{err}");
}

#[test]
fn login_all_returns_every_discoverable_credential() {
    let (_dir, mut device) = demo_device();
    let alice = reg(&mut device, "example.com", "alice-1");
    let bob = reg(&mut device, "example.com", "bob-2");

    // Single-result login only returns the first assertion but reports the count.
    let first = login(&mut device, &AssertionOptions::new("example.com")).expect("login");
    assert_eq!(first.credential_count, Some(2));

    let all = login_all(&mut device, &AssertionOptions::new("example.com")).expect("login_all");
    assert_eq!(all.len(), 2, "both discoverable credentials returned");
    let mut ids: Vec<Vec<u8>> = all.iter().map(|a| a.credential_id.clone()).collect();
    ids.sort();
    let mut expected = vec![alice.credential_id.clone(), bob.credential_id.clone()];
    expected.sort();
    assert_eq!(ids, expected);

    let mut handles: Vec<Vec<u8>> = all.iter().filter_map(|a| a.user_handle.clone()).collect();
    handles.sort();
    assert_eq!(handles, vec![b"alice-1".to_vec(), b"bob-2".to_vec()]);

    for a in &all {
        let key = if a.credential_id == alice.credential_id {
            &alice.public_key_cose
        } else {
            &bob.public_key_cose
        };
        verify_assertion(
            "example.com",
            &a.client_data_json,
            &a.authenticator_data,
            &a.signature,
            key,
        )
        .expect("each assertion verifies with its own credential key");
    }

    // Discoverable assertions share the authenticator's global signature counter
    // (CTAP 2.1), so a second login_all advances each matching credential by the
    // number of assertions returned (one per credential).
    let counters = |list: &[librepass_core::webauthn::Assertion]| -> Vec<(Vec<u8>, u32)> {
        let mut v: Vec<(Vec<u8>, u32)> = list
            .iter()
            .map(|a| (a.credential_id.clone(), a.sign_count))
            .collect();
        v.sort();
        v
    };
    let before = counters(&all);
    let again = login_all(&mut device, &AssertionOptions::new("example.com")).expect("login_all");
    let after = counters(&again);
    assert_eq!(before.len(), after.len());
    let delta = after.len() as u32;
    for ((id_a, n_a), (id_b, n_b)) in before.iter().zip(after.iter()) {
        assert_eq!(id_a, id_b);
        assert_eq!(
            *n_b,
            *n_a + delta,
            "global counter for credential {} advanced by one per assertion",
            hex::encode(&id_a[..4])
        );
    }

    // An allowList login matches at most one credential: no getNextAssertion.
    let mut allow = AssertionOptions::new("example.com");
    allow.allow_credentials = Some(vec![alice.credential_id.clone()]);
    let single = login_all(&mut device, &allow).expect("allowList login_all");
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].credential_id, alice.credential_id);
    assert_eq!(single[0].credential_count, None);
    verify_assertion(
        "example.com",
        &single[0].client_data_json,
        &single[0].authenticator_data,
        &single[0].signature,
        &alice.public_key_cose,
    )
    .unwrap();

    // No credentials for an unknown RP: error, not an empty list.
    let err = login_all(&mut device, &AssertionOptions::new("unknown.example")).unwrap_err();
    assert_eq!(ctap_code(err), Some(0x2E), "CTAP2_ERR_NO_CREDENTIALS");
}

#[test]
fn onboard_pin_uv_ceremonies_through_desktop_platform() {
    use librekey_core::platform::PinPurpose;
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");
    let mut device = Device::open(&path, None, PresenceMode::Auto).unwrap();
    device.engine_mut().set_uv_mode(true).unwrap();

    // Answer exactly the given PIN purposes once each (request transitions
    // SetFirst -> ConfirmNew, and later Verify), then stop.
    fn answer(
        signal: Arc<librepass_core::platform::PresenceSignal>,
        purposes: &'static [PinPurpose],
        pin: &'static [u8],
    ) {
        std::thread::spawn(move || {
            let mut handled: Option<PinPurpose> = None;
            let mut answered = 0usize;
            for _ in 0..4000 {
                match signal.pin_request() {
                    Some(req) => {
                        if handled != Some(req.purpose) && purposes.contains(&req.purpose) {
                            assert!(signal.submit_pin(pin), "PIN fits");
                            handled = Some(req.purpose);
                            answered += 1;
                        }
                    }
                    None => {
                        handled = None;
                        if answered >= purposes.len() {
                            break;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(
                answered,
                purposes.len(),
                "all expected PIN prompts answered"
            );
        });
    }

    // First UV ceremony provisions the PIN on the "device".
    answer(
        device.platform().signal(),
        &[PinPurpose::SetFirst, PinPurpose::ConfirmNew],
        b"1234",
    );
    let mut opts = RegistrationOptions::new("example.com", "alice-1");
    opts.user_verification = true;
    let registration = register(&mut device, &opts).expect("uv register provisions PIN");
    let verified = verify_registration(
        &registration.client_data_json,
        &registration.attestation_object,
        &RegistrationExpectation::new("example.com").require_uv(true),
    )
    .expect("registration reports UV");
    assert!(verified.user_verified);
    assert!(device.engine().state().pin_set);

    // Later UV login verifies the PIN (Verify prompt) and reports UV.
    answer(device.platform().signal(), &[PinPurpose::Verify], b"1234");
    let mut login_opts = AssertionOptions::new("example.com");
    login_opts.user_verification = true;
    let assertion = login(&mut device, &login_opts).expect("uv login");
    let verified = verify_assertion_expected(
        &assertion.client_data_json,
        &assertion.authenticator_data,
        &assertion.signature,
        &registration.public_key_cose,
        &AssertionExpectation::new("example.com").require_uv(true),
    )
    .expect("assertion satisfies UV policy");
    assert!(verified.user_verified);

    // A wrong PIN consumes a retry and fails the ceremony.
    answer(device.platform().signal(), &[PinPurpose::Verify], b"9999");
    let err = login(&mut device, &login_opts).unwrap_err();
    assert_eq!(ctap_code(err), Some(0x31), "CTAP2_ERR_PIN_INVALID");
    assert_eq!(device.engine().state().pin_retries, 7);
}
