//! TCP transport tests: CTAPHID framing (standard wire format), getInfo and a
//! makeCredential round-trip with interactive user-presence confirmation
//! (keepalive forwarding + response after approval).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use librekey_core::authenticator::hid_cmd;
use librekey_core::cbor::Writer;
use librepass_core::device::{Device, frame_message};
use librepass_core::info::DeviceInfo;
use librepass_core::platform::PresenceMode;
use librepass_core::transport::tcp;
use librepass_core::webauthn::{AssertionOptions, login, verify_assertion};

fn spawn_server(
    device: Device,
) -> (
    std::net::SocketAddr,
    Arc<AtomicBool>,
    std::thread::JoinHandle<()>,
) {
    let device = Arc::new(Mutex::new(device));
    let listener = tcp::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let s2 = Arc::clone(&shutdown);
    let handle = std::thread::spawn(move || tcp::serve(device, listener, s2).unwrap());
    (addr, shutdown, handle)
}

/// Send a message in standard CTAPHID wire format (`frame_message` already
/// emits standard frames: initial packet `0x80 | cmd`, continuation bare seq).
fn send_message(stream: &mut TcpStream, cid: u32, cmd: u8, payload: &[u8]) {
    for pkt in frame_message(cid, cmd, payload) {
        stream.write_all(&pkt).unwrap();
    }
}

/// Reassemble one response message from standard wire reports, transparently
/// consuming keepalive packets. Returns `(cmd, payload)`.
fn recv_message(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut data = Vec::new();
    let mut total = 0usize;
    let mut cmd = 0u8;
    loop {
        let mut rep = [0u8; 64];
        stream.read_exact(&mut rep).expect("read report");
        let b = rep[4];
        if b == 0xBB {
            continue; // keepalive
        }
        if b & 0x80 != 0 {
            cmd = b;
            total = u16::from_be_bytes([rep[5], rep[6]]) as usize;
            data.clear();
            let n = total.min(57);
            data.extend_from_slice(&rep[7..7 + n]);
        } else {
            let need = total - data.len();
            let n = need.min(59);
            data.extend_from_slice(&rep[5..5 + n]);
        }
        if data.len() >= total {
            return (cmd, data);
        }
    }
}

fn ctaphid_init(stream: &mut TcpStream) -> u32 {
    let nonce = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    // CTAPHID_INIT payload is exactly the 8-byte nonce.
    send_message(stream, 0xFFFF_FFFF, hid_cmd::INIT, &nonce);
    let (cmd, data) = recv_message(stream);
    assert_eq!(cmd, 0x86);
    assert_eq!(&data[..8], &nonce);
    assert_eq!(data[12], 2, "CTAPHID protocol version");
    u32::from_be_bytes([data[8], data[9], data[10], data[11]])
}

#[test]
fn tcp_init_ping_getinfo_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");
    let device = Device::open(&path, None, PresenceMode::Auto).unwrap();
    let (addr, shutdown, handle) = spawn_server(device);

    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let cid = ctaphid_init(&mut stream);
    assert_ne!(cid, 0xFFFF_FFFF);
    assert_ne!(cid, 0);

    // PING echo.
    send_message(&mut stream, cid, hid_cmd::PING, b"hello-librepass");
    let (cmd, data) = recv_message(&mut stream);
    assert_eq!(cmd, 0x81);
    assert_eq!(data, b"hello-librepass");

    // getInfo (CTAP2 0x04 with empty CBOR map) over CTAPHID_CBOR (0x90).
    send_message(&mut stream, cid, hid_cmd::CBOR, &[0x04, 0xa0]);
    let (cmd, data) = recv_message(&mut stream);
    assert_eq!(cmd, 0x90);
    assert_eq!(data[0], 0x00, "CTAP2_OK status");
    let info = DeviceInfo::parse(&data[1..]).expect("getInfo CBOR");
    assert!(info.versions.iter().any(|v| v == "FIDO_2_0"));
    assert_eq!(info.options.get("rk"), Some(&true));

    // Unknown CTAP2 command returns an error status byte.
    send_message(&mut stream, cid, hid_cmd::CBOR, &[0x99, 0xa0]);
    let (cmd, data) = recv_message(&mut stream);
    assert!(
        cmd == 0x90 || cmd == 0xBF,
        "unexpected reply cmd 0x{cmd:02x}"
    );
    assert_ne!(data[0], 0x00, "unknown command must not succeed");

    // A message on an unknown channel yields CTAPHID ERROR INVALID_CHANNEL.
    send_message(&mut stream, 0x1234_5678, hid_cmd::PING, b"x");
    let (cmd, data) = recv_message(&mut stream);
    assert_eq!(cmd, 0xBF);
    assert_eq!(data[0], 0x0B);

    // A second connection gets its own channel on the same authenticator.
    let mut stream2 = TcpStream::connect(addr).unwrap();
    stream2
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let cid2 = ctaphid_init(&mut stream2);
    send_message(&mut stream2, cid2, hid_cmd::CBOR, &[0x04, 0xa0]);
    let (cmd, data) = recv_message(&mut stream2);
    assert_eq!(cmd, 0x90);
    assert_eq!(data[0], 0x00);

    shutdown.store(true, Ordering::Relaxed);
    handle.join().unwrap();
}

/// Build authenticatorMakeCredential parameters (CTAP2 §6.1) for `rp_id`.
fn make_credential_params(rp_id: &str, user_id: &[u8], client_data_hash: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 1024];
    let n = {
        let mut w = Writer::new(&mut buf);
        w.map(5).unwrap();
        w.uint(1).unwrap();
        w.bytes(client_data_hash).unwrap();
        w.uint(2).unwrap();
        w.map(2).unwrap();
        w.text("id").unwrap();
        w.text(rp_id).unwrap();
        w.text("name").unwrap();
        w.text(rp_id).unwrap();
        w.uint(3).unwrap();
        w.map(3).unwrap();
        w.text("id").unwrap();
        w.bytes(user_id).unwrap();
        w.text("name").unwrap();
        w.text("alice@example.com").unwrap();
        w.text("displayName").unwrap();
        w.text("Alice").unwrap();
        w.uint(4).unwrap();
        w.array(1).unwrap();
        w.map(2).unwrap();
        w.text("type").unwrap();
        w.text("public-key").unwrap();
        w.text("alg").unwrap();
        w.int(-7).unwrap();
        w.uint(7).unwrap();
        w.map(2).unwrap();
        w.text("rk").unwrap();
        w.bool(true).unwrap();
        w.text("uv").unwrap();
        w.bool(false).unwrap();
        w.len()
    };
    buf.truncate(n);
    buf
}

#[test]
fn tcp_interactive_make_credential_with_presence_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");
    let device = Device::open(&path, Some("pw"), PresenceMode::Interactive).unwrap();
    let signal = device.platform().signal();
    let (addr, shutdown, handle) = spawn_server(device);

    // Approver thread: waits until the core asks for touch, then confirms.
    let approver = std::thread::spawn(move || {
        for _ in 0..3000 {
            if signal.is_waiting() {
                assert!(
                    signal.request_text().contains("example.com"),
                    "{}",
                    signal.request_text()
                );
                signal.approve();
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("authenticator never asked for user presence");
    });

    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let cid = ctaphid_init(&mut stream);

    let client_data = br#"{"type":"webauthn.create","challenge":"test","origin":"https://example.com","crossOrigin":false}"#;
    let hash = librekey_core::crypto::sha256(client_data);
    let params = make_credential_params("example.com", b"alice-1", &hash);
    let mut payload = vec![0x01u8]; // CTAP2 authenticatorMakeCredential
    payload.extend_from_slice(&params);
    send_message(&mut stream, cid, hid_cmd::CBOR, &payload);
    let (cmd, data) = recv_message(&mut stream);
    assert_eq!(
        cmd, 0x90,
        "expected CTAPHID_CBOR reply (got CTAPHID cmd 0x{cmd:02x}, code 0x{:02x})",
        data[0]
    );
    assert_eq!(data[0], 0x00, "CTAP2_OK");
    approver.join().unwrap();

    shutdown.store(true, Ordering::Relaxed);
    handle.join().unwrap();

    // The credential created over TCP was persisted to the vault: parse the
    // attestation object and use the credential from a fresh device.
    let parsed =
        librepass_core::webauthn::parse_attestation_object(&data[1..]).expect("attestation object");
    assert_eq!(parsed.credential_id.len(), 32);

    let mut device = Device::open(&path, Some("pw"), PresenceMode::Auto).unwrap();
    let mut opts = AssertionOptions::new("example.com");
    opts.allow_credentials = Some(vec![parsed.credential_id.clone()]);
    let assertion = login(&mut device, &opts).expect("login with credential created over TCP");
    verify_assertion(
        "example.com",
        &assertion.client_data_json,
        &assertion.authenticator_data,
        &assertion.signature,
        &parsed.cose_key,
    )
    .expect("assertion verifies");
}

#[test]
fn tcp_interactive_cancel_aborts_operation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");
    let device = Device::open(&path, None, PresenceMode::Interactive).unwrap();
    let signal = device.platform().signal();
    let (addr, shutdown, handle) = spawn_server(device);

    let canceller = std::thread::spawn(move || {
        for _ in 0..3000 {
            if signal.is_waiting() {
                signal.cancel();
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("authenticator never asked for user presence");
    });

    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let cid = ctaphid_init(&mut stream);
    let hash = librekey_core::crypto::sha256(b"client-data");
    let params = make_credential_params("example.com", b"alice-1", &hash);
    let mut payload = vec![0x01u8];
    payload.extend_from_slice(&params);
    send_message(&mut stream, cid, hid_cmd::CBOR, &payload);
    let (cmd, data) = recv_message(&mut stream);
    canceller.join().unwrap();

    // Cancellation is reported as a non-zero CTAP2 status (KEEPALIVE_CANCEL).
    assert!(
        cmd == 0x90 || cmd == 0xBF,
        "unexpected reply cmd 0x{cmd:02x}"
    );
    assert_eq!(
        data[0], 0x2D,
        "CTAP2_ERR_KEEPALIVE_CANCEL (got cmd 0x{cmd:02x}, code 0x{:02x})",
        data[0]
    );

    shutdown.store(true, Ordering::Relaxed);
    handle.join().unwrap();
}
