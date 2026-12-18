//! End-to-end CLI authentication flows: onboard PIN (uv=true), RP-policy
//! verification of registrations/assertions, excludeList and getNextAssertion.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

fn librepass() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_librepass"));
    cmd.env_remove("LIBREPASS_PIN")
        .env_remove("LIBREPASS_PASSPHRASE")
        .env_remove("LIBREPASS_DATA_DIR");
    cmd
}

fn run(dir: &Path, args: &[&str]) -> Output {
    librepass()
        .arg("--data-dir")
        .arg(dir)
        .args(args)
        .output()
        .expect("spawn librepass")
}

fn ok(dir: &Path, args: &[&str]) -> String {
    let out = run(dir, args);
    assert!(
        out.status.success(),
        "librepass {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn fail(dir: &Path, args: &[&str]) -> String {
    let out = run(dir, args);
    assert!(
        !out.status.success(),
        "librepass {args:?} unexpectedly succeeded:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn challenge(seed: &str) -> String {
    URL_SAFE_NO_PAD.encode(seed.as_bytes())
}

/// `--credential-id=<id>`: base64url may start with `-` (value 62, ~1/64 of
/// IDs), and a separate `--credential-id -abc…` argument is parsed as a flag.
fn id_arg(id: &str) -> String {
    format!("--credential-id={id}")
}

#[test]
fn uv_register_login_verify_and_duplicate_exclusion() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();

    // Fresh vault: clientPIN mode, uv=true is refused with guidance.
    let status = ok(dir, &["pin", "status"]);
    assert!(status.contains("UV mode: clientPIN"), "{status}");
    let err = fail(
        dir,
        &[
            "register",
            "--rp-id",
            "example.com",
            "--user-id",
            "alice",
            "--uv",
            "--pin",
            "1234",
        ],
    );
    assert!(err.contains("pin onboard"), "{err}");

    // Switch to onboard PIN mode.
    ok(dir, &["pin", "onboard"]);
    let status = ok(dir, &["pin", "status"]);
    assert!(status.contains("UV mode: onboard PIN"), "{status}");
    assert!(status.contains("PIN set: no"), "{status}");

    // First uv=true registration provisions the PIN (SetFirst + ConfirmNew).
    let reg_challenge = challenge("cli-registration-challenge-0001");
    let reg_text = ok(
        dir,
        &[
            "register",
            "--rp-id",
            "example.com",
            "--user-id",
            "alice",
            "--challenge",
            &reg_challenge,
            "--uv",
            "--pin",
            "1234",
        ],
    );
    let registration: serde_json::Value = serde_json::from_str(&reg_text).unwrap();
    let cred_id = registration["id"].as_str().unwrap().to_string();
    let cose = registration["publicKeyCose"].as_str().unwrap().to_string();
    let reg_path = dir.join("registration.json");
    std::fs::write(&reg_path, &reg_text).unwrap();

    // RP verifies the registration against its policy.
    let verified = ok(
        dir,
        &[
            "verify-registration",
            "--registration",
            reg_path.to_str().unwrap(),
            "--rp-id",
            "example.com",
            "--challenge",
            &reg_challenge,
            "--origin",
            "https://example.com",
            "--require-uv",
        ],
    );
    let verified: serde_json::Value = serde_json::from_str(&verified).unwrap();
    assert_eq!(verified["user_present"], true);
    assert_eq!(verified["user_verified"], true);
    assert_eq!(verified["client_data_type"], "webauthn.create");
    assert_eq!(verified["credential_id"], cred_id);

    // A wrong challenge fails registration verification.
    let err = fail(
        dir,
        &[
            "verify-registration",
            "--registration",
            reg_path.to_str().unwrap(),
            "--rp-id",
            "example.com",
            "--challenge",
            &challenge("some-other-challenge"),
            "--origin",
            "https://example.com",
        ],
    );
    assert!(err.contains("challenge mismatch"), "{err}");

    // Duplicate registration for the same user/RP is refused by the RP's
    // automatically populated excludeList.
    let err = fail(
        dir,
        &[
            "register",
            "--rp-id",
            "example.com",
            "--user-id",
            "alice",
            "--uv",
            "--pin",
            "1234",
        ],
    );
    assert!(
        err.contains("0x19"),
        "expected CTAP2_ERR_CREDENTIAL_EXCLUDED: {err}"
    );

    // uv=true login: Verify prompt, then RP verifies challenge/origin/UV.
    let login_challenge = challenge("cli-assertion-challenge-0002");
    let login_text = ok(
        dir,
        &[
            "login",
            "--rp-id",
            "example.com",
            &id_arg(&cred_id),
            "--challenge",
            &login_challenge,
            "--uv",
            "--pin",
            "1234",
        ],
    );
    let assertion: serde_json::Value = serde_json::from_str(&login_text).unwrap();
    assert_eq!(assertion["id"], cred_id);
    let assertion_path = dir.join("assertion.json");
    std::fs::write(&assertion_path, &login_text).unwrap();

    let verified = ok(
        dir,
        &[
            "verify-assertion",
            "--rp-id",
            "example.com",
            "--cose-key",
            &cose,
            "--assertion",
            assertion_path.to_str().unwrap(),
            "--challenge",
            &login_challenge,
            "--origin",
            "https://example.com",
            "--require-uv",
        ],
    );
    let verified: serde_json::Value = serde_json::from_str(&verified).unwrap();
    assert_eq!(verified["user_present"], true);
    assert_eq!(verified["user_verified"], true);
    assert_eq!(verified["sign_count"], 1);
    assert_eq!(verified["client_data_type"], "webauthn.get");

    // Wrong origin and a non-increasing counter are rejected.
    let err = fail(
        dir,
        &[
            "verify-assertion",
            "--rp-id",
            "example.com",
            "--cose-key",
            &cose,
            "--assertion",
            assertion_path.to_str().unwrap(),
            "--origin",
            "https://phish.example",
        ],
    );
    assert!(err.contains("origin mismatch"), "{err}");
    let err = fail(
        dir,
        &[
            "verify-assertion",
            "--rp-id",
            "example.com",
            "--cose-key",
            &cose,
            "--assertion",
            assertion_path.to_str().unwrap(),
            "--last-sign-count",
            "1",
        ],
    );
    assert!(err.contains("signCount did not increase"), "{err}");

    // Wrong PIN consumes a retry and fails the ceremony.
    let err = fail(
        dir,
        &[
            "login",
            "--rp-id",
            "example.com",
            &id_arg(&cred_id),
            "--uv",
            "--pin",
            "9999",
        ],
    );
    assert!(
        err.contains("0x31"),
        "expected CTAP2_ERR_PIN_INVALID: {err}"
    );

    // Interactive `pin change` (non-TTY stdin: one PIN per line).
    let mut child = librepass()
        .arg("--data-dir")
        .arg(dir)
        .args(["pin", "change"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"1234\n5678\n5678\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "pin change failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("onboard PIN changed"));

    // The new PIN works, the old one no longer does.
    ok(
        dir,
        &[
            "login",
            "--rp-id",
            "example.com",
            &id_arg(&cred_id),
            "--uv",
            "--pin",
            "5678",
        ],
    );
    let err = fail(
        dir,
        &[
            "login",
            "--rp-id",
            "example.com",
            &id_arg(&cred_id),
            "--uv",
            "--pin",
            "1234",
        ],
    );
    assert!(
        err.contains("0x31"),
        "expected CTAP2_ERR_PIN_INVALID: {err}"
    );

    // Back to clientPIN mode: uv=true is refused again.
    ok(dir, &["pin", "client"]);
    let err = fail(
        dir,
        &[
            "login",
            "--rp-id",
            "example.com",
            &id_arg(&cred_id),
            "--uv",
            "--pin",
            "5678",
        ],
    );
    assert!(err.contains("pin onboard"), "{err}");
}

#[test]
fn login_all_returns_each_discoverable_passkey() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    ok(dir, &["pin", "onboard"]);

    let alice = ok(
        dir,
        &["register", "--rp-id", "example.com", "--user-id", "alice"],
    );
    let bob = ok(
        dir,
        &["register", "--rp-id", "example.com", "--user-id", "bob"],
    );
    let alice_id = serde_json::from_str::<serde_json::Value>(&alice).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let bob_id = serde_json::from_str::<serde_json::Value>(&bob).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Default login returns a single browser-shaped assertion.
    let single = ok(dir, &["login", "--rp-id", "example.com"]);
    let single: serde_json::Value = serde_json::from_str(&single).unwrap();
    assert!(single["response"]["authenticatorData"].is_string());

    // `--all` follows up with getNextAssertion and returns both passkeys.
    let all = ok(dir, &["login", "--rp-id", "example.com", "--all"]);
    let all: serde_json::Value = serde_json::from_str(&all).unwrap();
    let creds = all["credentials"].as_array().unwrap();
    assert_eq!(creds.len(), 2, "{all}");
    let mut ids: Vec<String> = creds
        .iter()
        .map(|c| c["id"].as_str().unwrap().to_string())
        .collect();
    ids.sort();
    let mut expected = vec![alice_id.clone(), bob_id.clone()];
    expected.sort();
    assert_eq!(ids, expected);

    // allowList restricts the login to one credential.
    let allow = ok(
        dir,
        &[
            "login",
            "--rp-id",
            "example.com",
            &id_arg(&alice_id),
            "--all",
        ],
    );
    let allow: serde_json::Value = serde_json::from_str(&allow).unwrap();
    assert_eq!(allow["credentials"].as_array().unwrap().len(), 1);
    assert_eq!(allow["credentials"][0]["id"], alice_id);
}
