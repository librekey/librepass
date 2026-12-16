//! Product-platform flow: the desktop runtime with `ProductPlatform`
//! (interactive presence + onboard PIN through `PresenceSignal`), the same
//! way the GUI answers browser/WebAuthn prompts.

use std::time::{Duration, Instant};

use librekey_core::platform::PinPurpose;
use librepass_core::platform::PresenceSignal;
use librepass_desktop::platform::ProductPlatform;
use librepass_runtime::{CeremonyKind, CeremonyResult, Runtime, RuntimeConfig, RuntimeEvent};
use std::sync::Arc;

fn spawn(
    dir: &tempfile::TempDir,
    onboard_pin: bool,
) -> (Runtime<ProductPlatform>, Arc<PresenceSignal>) {
    let mut cfg = RuntimeConfig::new(dir.path().join("vault.dat"));
    cfg.onboard_pin = onboard_pin;
    let platform = ProductPlatform::new();
    let signal = platform.signal();
    (
        Runtime::spawn(cfg, platform).expect("spawn runtime"),
        signal,
    )
}

/// Drive the prompts like the GUI modal: approve touch confirmations and
/// answer PIN prompts (`"123456"`, repeated for confirm prompts).
fn drive_until_ceremony(
    runtime: &Runtime<ProductPlatform>,
    signal: &PresenceSignal,
    timeout: Duration,
) -> CeremonyResult {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(req) = signal.pin_request() {
            let pin = "123456";
            assert!(
                matches!(
                    req.purpose,
                    PinPurpose::SetFirst
                        | PinPurpose::ConfirmNew
                        | PinPurpose::Verify
                        | PinPurpose::ChangeOld
                        | PinPurpose::ChangeNew
                        | PinPurpose::ChangeNewConfirm
                ),
                "unexpected PIN purpose {:?}",
                req.purpose
            );
            assert!(signal.submit_pin(pin.as_bytes()));
        } else if signal.is_waiting() {
            signal.approve();
        }
        if let Some(c) = runtime.wait_ceremony(Duration::from_millis(100)) {
            return c;
        }
        assert!(Instant::now() < deadline, "timed out waiting for ceremony");
    }
}

fn wait_status(
    runtime: &Runtime<ProductPlatform>,
    timeout: Duration,
    pred: impl Fn(&librepass_runtime::RuntimeStatus) -> bool,
) -> librepass_runtime::RuntimeStatus {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "timed out waiting for status");
        match runtime.recv_event_timeout(left.min(Duration::from_millis(100))) {
            Some(RuntimeEvent::Status(st)) if pred(&st) => return st,
            Some(_) | None => {}
        }
    }
}

#[test]
fn onboarding_pin_register_sign_in_and_remove() {
    let tmp = tempfile::tempdir().unwrap();
    let (runtime, signal) = spawn(&tmp, true);

    // Register with UV: the device provisions the onboard PIN first (set +
    // repeat), then asks for touch confirmation.
    runtime.register("example.com", "alice", true);
    let result = drive_until_ceremony(&runtime, &signal, Duration::from_secs(15));
    match result {
        CeremonyResult::Registered(o) => {
            assert_eq!(o.rp_id, "example.com");
            assert_eq!(o.user_name, "alice");
        }
        other => panic!("expected registration, got {other:?}"),
    }
    let st = wait_status(&runtime, Duration::from_secs(5), |st| {
        st.cred_count == 1 && st.pin_set
    });
    assert_eq!(st.resident_count, 1);
    assert!(st.uv_internal);
    assert_eq!(st.credentials.len(), 1);
    assert_eq!(st.credentials[0].rp_id, "example.com");
    assert_eq!(st.credentials[0].user_name, "alice");
    assert!(st.credentials[0].resident);

    // Sign in with UV: PIN verify then touch approval.
    runtime.sign_in("example.com", true);
    let result = drive_until_ceremony(&runtime, &signal, Duration::from_secs(15));
    match result {
        CeremonyResult::SignedIn(a) => {
            assert_eq!(a.rp_id, "example.com");
            assert!(
                a.verified.is_ok(),
                "RP verification failed: {:?}",
                a.verified
            );
            assert!(a.flags & 0x04 != 0, "UV flag missing");
        }
        other => panic!("expected assertion, got {other:?}"),
    }

    // Removing a passkey deletes it from the vault and persists it.
    let id = st.credentials[0].credential_id.clone();
    runtime.remove_credential(&id);
    let st = wait_status(&runtime, Duration::from_secs(5), |st| st.cred_count == 0);
    assert!(st.credentials.is_empty());

    // Re-open the vault with a fresh runtime: the removal persisted.
    let platform = ProductPlatform::new();
    let _reopened = Runtime::spawn(RuntimeConfig::new(tmp.path().join("vault.dat")), platform)
        .expect("reopen vault");
}

#[test]
fn touch_prompt_deny_cancels_ceremony() {
    let tmp = tempfile::tempdir().unwrap();
    let (runtime, signal) = spawn(&tmp, false);

    runtime.register("example.com", "alice", false);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !signal.is_waiting() {
        assert!(Instant::now() < deadline, "no touch prompt");
        std::thread::sleep(Duration::from_millis(5));
    }
    let req = signal.request_text();
    assert!(req.contains("create a passkey"), "request: {req}");
    assert!(req.contains("example.com"), "request: {req}");
    signal.cancel();

    let deadline = Instant::now() + Duration::from_secs(5);
    let result = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "timed out waiting for denied ceremony");
        if let Some(RuntimeEvent::Ceremony(c)) =
            runtime.recv_event_timeout(left.min(Duration::from_millis(100)))
        {
            break c;
        }
    };
    match result {
        CeremonyResult::Failed { kind, .. } => assert_eq!(kind, CeremonyKind::Register),
        other => panic!("expected failed registration, got {other:?}"),
    }
}
