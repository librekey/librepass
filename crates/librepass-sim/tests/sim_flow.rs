//! End-to-end simulator flow: the real device thread + board platform driven
//! purely through simulated keypad presses and OLED state observations
//! (no GPUI window involved).

use std::time::{Duration, Instant};

use librekey_core::platform::PinPurpose;
use librepass_sim::board::{Key, ScreenState};
use librepass_sim::sim::{
    CeremonyKind, CeremonyResult, LogLevel, Sim, SimConfig, SimEvent, SimStatus,
};

fn spawn_sim(dir: &tempfile::TempDir) -> Sim {
    let vault = dir.path().join("vault.dat");
    Sim::spawn(SimConfig::new(vault)).expect("spawn simulator")
}

/// Poll `sim.state()` until `pred` matches or the timeout expires.
fn wait_state(sim: &Sim, timeout: Duration, pred: impl Fn(&ScreenState) -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if pred(&sim.state()) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Consume events until a log line containing `needle` arrives.
/// Returns `(level, text)` of that line, plus the last status seen.
fn wait_log(
    sim: &Sim,
    timeout: Duration,
    needle: &str,
) -> Option<(LogLevel, String, Option<SimStatus>)> {
    let deadline = Instant::now() + timeout;
    let mut status = None;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        match sim.recv_event_timeout(left.min(Duration::from_millis(100))) {
            Some(SimEvent::Log(level, text)) => {
                if text.contains(needle) {
                    return Some((level, text, status));
                }
            }
            Some(SimEvent::Status(st)) => status = Some(st),
            Some(_) => {}
            None => {}
        }
    }
}

/// Consume events until a WebAuthn ceremony result arrives.
fn wait_ceremony(sim: &Sim, timeout: Duration) -> Option<CeremonyResult> {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        match sim.recv_event_timeout(left.min(Duration::from_millis(100))) {
            Some(SimEvent::Ceremony(c)) => return Some(c),
            Some(_) => {}
            None => {}
        }
    }
}

fn is_pin(state: &ScreenState, purpose: PinPurpose) -> bool {
    matches!(state, ScreenState::Pin { purpose: p, .. } if *p == purpose)
}

fn is_touch(state: &ScreenState, needle: &str) -> bool {
    matches!(state, ScreenState::Touch { line1, line2 }
        if line1.contains(needle) || line2.contains(needle))
}

/// Register with UV on a fresh vault: the engine asks for a new PIN, a
/// confirmation, then touch confirmation — all answered on the virtual keypad.
fn provision_pin_and_register(sim: &Sim, rp: &str, user: &str, pin: &str) {
    sim.register(rp, user, true);

    assert!(
        wait_state(sim, Duration::from_secs(5), |s| matches!(
            s,
            ScreenState::Pin {
                purpose: PinPurpose::SetFirst,
                ..
            }
        )),
        "expected New PIN prompt, state = {:?}",
        sim.state()
    );
    sim.type_keys(pin);
    sim.tap(Key::KHash);

    assert!(
        wait_state(sim, Duration::from_secs(5), |s| matches!(
            s,
            ScreenState::Pin {
                purpose: PinPurpose::ConfirmNew,
                ..
            }
        )),
        "expected Repeat PIN prompt, state = {:?}",
        sim.state()
    );
    sim.type_keys(pin);
    sim.tap(Key::KHash);

    assert!(
        wait_state(sim, Duration::from_secs(5), |s| {
            matches!(s, ScreenState::Touch { line1, .. } if line1.contains("Register?"))
        }),
        "expected Register touch prompt, state = {:?}",
        sim.state()
    );
    // Confirm with # (touch prompt).
    sim.tap(Key::KHash);

    let (level, text, _status) =
        wait_log(sim, Duration::from_secs(5), "Passkey created").expect("register log");
    assert_eq!(level, LogLevel::Ok, "unexpected log: {text}");
    assert!(text.contains(rp), "log missing rp: {text}");
}

#[test]
fn uv_register_provisions_onboard_pin_then_plain_register() {
    let tmp = tempfile::tempdir().unwrap();
    let sim = spawn_sim(&tmp);

    // Initial status: onboard PIN mode, no PIN, empty vault.
    let status = loop {
        match sim.recv_event_timeout(Duration::from_secs(2)) {
            Some(SimEvent::Status(st)) => break st,
            Some(_) => continue,
            None => panic!("no initial status event"),
        }
    };
    assert!(status.uv_internal);
    assert!(!status.pin_set);
    assert_eq!(status.cred_count, 0);

    provision_pin_and_register(&sim, "example.com", "alice", "1234");

    // Status reflects the provisioned PIN and credential.
    let status = loop {
        match sim.recv_event_timeout(Duration::from_secs(2)) {
            Some(SimEvent::Status(st)) if st.cred_count == 1 => break st,
            Some(_) => continue,
            None => panic!("no status after register"),
        }
    };
    assert!(status.pin_set);
    assert_eq!(status.cred_count, 1);
    assert_eq!(status.resident_count, 1);
    assert_eq!(status.pin_retries, 8);

    // A non-UV registration asks for touch only (no PIN prompt), using
    // long-press-free interaction: `*` denies, `#` confirms.
    sim.register("shop.example", "bob", false);
    assert!(
        wait_state(&sim, Duration::from_secs(5), |s| {
            matches!(s, ScreenState::Touch { line1, line2 }
                if line1.contains("Register?") && line2 == "shop.example")
        }),
        "expected plain touch prompt, state = {:?}",
        sim.state()
    );
    sim.tap(Key::KHash);
    let (level, _, _) = wait_log(
        &sim,
        Duration::from_secs(5),
        "Passkey created for shop.example",
    )
    .expect("log");
    assert_eq!(level, LogLevel::Ok);
}

#[test]
fn sign_in_with_pin_change_pin_from_menu_and_deny() {
    let tmp = tempfile::tempdir().unwrap();
    let sim = spawn_sim(&tmp);
    provision_pin_and_register(&sim, "example.com", "alice", "1234");
    // Drain the status event so later status waits start clean.
    std::thread::sleep(Duration::from_millis(50));

    // --- sign in with UV: PIN verify, then touch confirmation -------------
    sim.sign_in("example.com", true);
    assert!(
        wait_state(&sim, Duration::from_secs(5), |s| is_pin(
            s,
            PinPurpose::Verify
        )),
        "expected Enter PIN prompt, state = {:?}",
        sim.state()
    );
    sim.type_keys("1234");
    sim.tap(Key::KHash);
    assert!(
        wait_state(&sim, Duration::from_secs(5), |s| is_touch(s, "Sign in?")),
        "expected Sign in touch prompt, state = {:?}",
        sim.state()
    );
    sim.tap(Key::KHash);
    let (level, text, _) =
        wait_log(&sim, Duration::from_secs(5), "Signed in to example.com").expect("login log");
    assert_eq!(level, LogLevel::Ok, "unexpected log: {text}");
    assert!(text.contains("alice"), "log missing user: {text}");

    // --- open the settings menu from idle: hold # for >= 0.7 s ------------
    assert!(
        wait_state(&sim, Duration::from_secs(2), |s| matches!(
            s,
            ScreenState::Idle
        )),
        "expected idle screen, state = {:?}",
        sim.state()
    );
    sim.hold(Key::KHash, 850);
    assert!(
        wait_state(&sim, Duration::from_secs(2), |s| matches!(
            s,
            ScreenState::Menu { index: 0 }
        )),
        "expected settings menu, state = {:?}",
        sim.state()
    );
    // Item 0 = Change PIN -> select with #.
    sim.tap(Key::KHash);
    assert!(
        wait_state(&sim, Duration::from_secs(5), |s| is_pin(
            s,
            PinPurpose::ChangeOld
        )),
        "expected Old PIN prompt, state = {:?}",
        sim.state()
    );
    sim.type_keys("1234");
    sim.tap(Key::KHash);

    assert!(
        wait_state(&sim, Duration::from_secs(5), |s| is_pin(
            s,
            PinPurpose::ChangeNew
        )),
        "expected New PIN prompt, state = {:?}",
        sim.state()
    );
    sim.type_keys("4321");
    sim.tap(Key::KHash);

    assert!(
        wait_state(&sim, Duration::from_secs(5), |s| is_pin(
            s,
            PinPurpose::ChangeNewConfirm
        )),
        "expected Repeat PIN prompt, state = {:?}",
        sim.state()
    );
    sim.type_keys("4321");
    sim.tap(Key::KHash);

    let (level, _, _) =
        wait_log(&sim, Duration::from_secs(5), "Onboard PIN updated").expect("change pin log");
    assert_eq!(level, LogLevel::Ok);

    // --- old PIN is now rejected (retries decrement) -----------------------
    sim.sign_in("example.com", true);
    assert!(wait_state(&sim, Duration::from_secs(5), |s| is_pin(
        s,
        PinPurpose::Verify
    )));
    sim.type_keys("1234");
    sim.tap(Key::KHash);
    let (level, text, _) =
        wait_log(&sim, Duration::from_secs(5), "Sign-in failed").expect("failed login log");
    assert_eq!(level, LogLevel::Err);
    assert!(
        text.contains("PIN_INVALID") || text.contains("0x31"),
        "{text}"
    );

    // --- new PIN works, but `*` denies the touch prompt --------------------
    sim.sign_in("example.com", true);
    assert!(wait_state(&sim, Duration::from_secs(5), |s| is_pin(
        s,
        PinPurpose::Verify
    )));
    sim.type_keys("4321");
    sim.tap(Key::KHash);
    assert!(wait_state(&sim, Duration::from_secs(5), |s| is_touch(
        s, "Sign in?"
    )));
    sim.tap(Key::KStar);
    let (level, text, _) =
        wait_log(&sim, Duration::from_secs(5), "Sign-in failed").expect("deny log");
    assert_eq!(level, LogLevel::Err);
    assert!(
        text.contains("OPERATION_DENIED")
            || text.contains("0x27")
            || text.contains("KEEPALIVE_CANCEL")
            || text.contains("0x2d"),
        "{text}"
    );
}
#[test]
fn tcp_bridge_answers_ctaphid_init_and_get_info() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = SimConfig::new(tmp.path().join("vault.dat"));
    cfg.tcp_addr = Some("127.0.0.1:0".to_string());
    let sim = Sim::spawn(cfg).expect("spawn simulator with TCP bridge");

    // The bound address (random port for :0) is announced in the log.
    let mut addr = None;
    let deadline = Instant::now() + Duration::from_secs(3);
    while addr.is_none() && Instant::now() < deadline {
        if let Some((_, text, _)) =
            wait_log(&sim, Duration::from_millis(200), "TCP bridge listening on")
        {
            addr = text.rsplit(' ').next().map(str::to_string);
        }
    }
    let addr = addr.expect("bridge listening log");
    let mut stream = TcpStream::connect(&addr).expect("connect to bridge");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream.set_nodelay(true).unwrap();

    // Standard CTAPHID wire format: INIT = 0x86 on the broadcast channel.
    let nonce = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    // CTAPHID_INIT payload is exactly the 8-byte nonce.
    for pkt in librepass_core::device::frame_message(0xFFFF_FFFF, 0x06, &nonce) {
        stream.write_all(&pkt).unwrap();
    }
    let mut rep = [0u8; 64];
    stream.read_exact(&mut rep).expect("INIT response");
    assert_eq!(rep[4], 0x86);
    assert_eq!(&rep[7..15], &nonce);
    let cid = u32::from_be_bytes([rep[15], rep[16], rep[17], rep[18]]);

    // CBOR getInfo (0x04) on the allocated channel: payload [0x90, 0x04, 0xa0].
    let mut getinfo = [0u8; 64];
    getinfo[..4].copy_from_slice(&cid.to_be_bytes());
    getinfo[4] = 0x90;
    getinfo[5..7].copy_from_slice(&3u16.to_be_bytes());
    getinfo[7] = 0x04;
    getinfo[8] = 0xa0;
    stream.write_all(&getinfo).unwrap();
    let mut resp = [0u8; 64];
    stream.read_exact(&mut resp).expect("CBOR response");
    if resp[4] == 0xBB {
        // keepalive first — skip until the response
        stream.read_exact(&mut resp).expect("CBOR response");
    }
    assert_eq!(resp[4], 0x90);
    assert_eq!(resp[7], 0x00, "CTAP2_OK");
}

/// The relying-party view of the ceremonies: registration carries a usable
/// COSE public key, assertions verify against it, the status list shows the
/// passkey, and removing it updates the vault and blocks later sign-in.
#[test]
fn ceremony_results_verify_and_passkeys_can_be_removed() {
    let tmp = tempfile::tempdir().unwrap();
    let sim = spawn_sim(&tmp);

    // --- registration with UV on a fresh vault ------------------------------
    provision_pin_and_register(&sim, "example.com", "alice", "1234");
    let reg = match wait_ceremony(&sim, Duration::from_secs(2)).expect("registration ceremony") {
        CeremonyResult::Registered(o) => o,
        other => panic!("expected registration outcome, got {other:?}"),
    };
    assert_eq!(reg.rp_id, "example.com");
    assert_eq!(reg.user_name, "alice");
    assert_eq!(reg.credential_id.len(), 32);
    assert_eq!(reg.fmt, "packed");
    assert_eq!(reg.flags & 0x01, 0x01, "UP flag set");
    assert_eq!(reg.flags & 0x04, 0x04, "UV flag set (PIN was entered)");
    assert_eq!(reg.flags & 0x40, 0x40, "AT flag set");
    let (x, y) =
        librepass_core::webauthn::parse_cose_es256_key(&reg.public_key_cose).expect("COSE key");
    assert_eq!(x.len(), 32);
    assert_eq!(y.len(), 32);
    assert_eq!(
        reg.rp_id_hash,
        hex::encode(librekey_core::crypto::sha256(b"example.com"))
    );
    assert!(reg.aaguid.len() == 32, "aaguid hex: {}", reg.aaguid);
    assert!(
        reg.client_data_json.contains("\"webauthn.create\""),
        "{}",
        reg.client_data_json
    );
    assert_eq!(reg.origin, "https://example.com");
    assert!(!reg.challenge.is_empty() && reg.challenge.len() >= 40);
    assert!(
        reg.client_data_json
            .contains(&format!("\"challenge\":\"{}\"", reg.challenge)),
        "{}",
        reg.client_data_json
    );

    // --- sign in without UV: touch only, then the RP verifies the assertion --
    sim.sign_in("example.com", false);
    assert!(
        wait_state(&sim, Duration::from_secs(5), |s| is_touch(s, "Sign in?")),
        "expected Sign in touch prompt, state = {:?}",
        sim.state()
    );
    sim.tap(Key::KHash);
    let (level, text, pending_status) =
        wait_log(&sim, Duration::from_secs(5), "Signed in to example.com").expect("login log");
    assert_eq!(level, LogLevel::Ok, "unexpected log: {text}");
    assert!(
        text.contains("RP verified"),
        "log missing verification: {text}"
    );

    let assertion = match wait_ceremony(&sim, Duration::from_secs(2)).expect("assertion ceremony") {
        CeremonyResult::SignedIn(o) => o,
        other => panic!("expected assertion outcome, got {other:?}"),
    };
    assert_eq!(assertion.rp_id, "example.com");
    assert_eq!(assertion.user_name.as_deref(), Some("alice"));
    assert_eq!(assertion.credential_id, reg.credential_id);
    assert!(assertion.signature_len > 60, "ES256 DER signature");
    assert_eq!(assertion.flags & 0x01, 0x01, "UP flag set");
    assert_eq!(assertion.flags & 0x04, 0x00, "no UV requested");
    let v = assertion.verified.as_ref().expect("RP verification");
    assert!(v.user_present);
    assert!(!v.user_verified);
    assert_eq!(v.sign_count, assertion.sign_count);
    assert_eq!(v.rp_id_hash, reg.rp_id_hash);
    assert_eq!(assertion.origin, "https://example.com");
    assert!(!assertion.challenge.is_empty());
    assert_ne!(
        assertion.challenge, reg.challenge,
        "each ceremony uses a fresh challenge"
    );
    assert!(
        assertion.client_data_json.contains("\"webauthn.get\""),
        "{}",
        assertion.client_data_json
    );

    // --- status carries the passkey list (RP ID resolved in this session) ----
    // The status snapshot emitted after registration may already have been
    // consumed while waiting for the login log; reuse it when present and fall
    // back to a freshly published snapshot otherwise.
    let status = match pending_status.filter(|st| st.cred_count == 1 && !st.credentials.is_empty())
    {
        Some(st) => st,
        None => loop {
            match sim.recv_event_timeout(Duration::from_secs(2)) {
                Some(SimEvent::Status(st)) if st.cred_count == 1 && !st.credentials.is_empty() => {
                    break st;
                }
                Some(_) => continue,
                None => panic!("no status with credentials"),
            }
        },
    };
    assert_eq!(status.credentials.len(), 1);
    assert_eq!(status.credentials[0].rp_id, "example.com");
    assert_eq!(status.credentials[0].user_name, "alice");
    assert!(status.credentials[0].resident);
    assert_eq!(status.credentials[0].cred_protect, 1);
    assert_eq!(status.credentials[0].credential_id, reg.credential_id);

    // --- remove the passkey --------------------------------------------------
    sim.remove_credential(&reg.credential_id);
    let (level, text, _) =
        wait_log(&sim, Duration::from_secs(5), "Passkey removed").expect("remove log");
    assert_eq!(level, LogLevel::Ok, "{text}");
    let status = loop {
        match sim.recv_event_timeout(Duration::from_secs(2)) {
            Some(SimEvent::Status(st)) if st.cred_count == 0 => break st,
            Some(_) => continue,
            None => panic!("no status after removal"),
        }
    };
    assert!(status.credentials.is_empty());

    // Removing an unknown credential is reported, not silently ignored.
    sim.remove_credential(&[0x99; 32]);
    let (level, _, _) =
        wait_log(&sim, Duration::from_secs(5), "Remove failed").expect("remove err");
    assert_eq!(level, LogLevel::Err);

    // --- a failed ceremony is reported as CeremonyResult::Failed ------------
    sim.sign_in("example.com", false);
    let (level, _, _) =
        wait_log(&sim, Duration::from_secs(5), "Sign-in failed").expect("failed login log");
    assert_eq!(level, LogLevel::Err);
    match wait_ceremony(&sim, Duration::from_secs(2)).expect("failed ceremony") {
        CeremonyResult::Failed { kind, message } => {
            assert_eq!(kind, CeremonyKind::SignIn);
            assert!(!message.is_empty());
        }
        other => panic!("expected failure outcome, got {other:?}"),
    }
}
