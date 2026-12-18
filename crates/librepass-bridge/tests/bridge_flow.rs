//! End-to-end bridge tests: a real CTAPHID-over-TCP upstream (with an
//! onboard-PIN device) behind the native-messaging bridge, exercising the
//! same JSON requests the browser extension sends.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use librekey_core::platform::PinPurpose;
use librepass_bridge::{Bridge, read_native_frame, serve_native, write_native_frame};
use librepass_core::transport::tcp;
use librepass_core::webauthn::{
    AssertionExpectation, RegistrationExpectation, verify_assertion_expected, verify_registration,
};
use librepass_core::{Device, PresenceMode, b64url_decode, b64url_encode};
use serde_json::{Value, json};

struct Upstream {
    addr: String,
    shutdown: Arc<AtomicBool>,
    pin_stop: Arc<AtomicBool>,
    server: Option<JoinHandle<()>>,
    pin_responder: Option<JoinHandle<()>>,
    _dir: tempfile::TempDir,
}

impl Upstream {
    fn spawn() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.dat");
        let mut device = Device::open(&path, None, PresenceMode::Auto).unwrap();
        device.engine_mut().set_uv_mode(true).unwrap();
        let signal = device.platform().signal();

        // Answer every onboard-PIN prompt (SetFirst/ConfirmNew, then Verify)
        // with "1234" so UV ceremonies complete without a human at the keypad.
        let pin_stop = Arc::new(AtomicBool::new(false));
        let pin_stop_thread = Arc::clone(&pin_stop);
        let pin_responder = thread::spawn(move || {
            while !pin_stop_thread.load(Ordering::Relaxed) {
                if let Some(request) = signal.pin_request() {
                    let pin: &[u8] = match request.purpose {
                        PinPurpose::SetFirst
                        | PinPurpose::ConfirmNew
                        | PinPurpose::Verify
                        | PinPurpose::ChangeOld
                        | PinPurpose::ChangeNew
                        | PinPurpose::ChangeNewConfirm => b"1234",
                    };
                    signal.submit_pin(pin);
                }
                thread::sleep(Duration::from_millis(3));
            }
        });

        let device = Arc::new(std::sync::Mutex::new(device));
        let listener = tcp::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_thread = Arc::clone(&shutdown);
        let (ready_tx, ready_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            ready_tx.send(()).unwrap();
            tcp::serve(device, listener, shutdown_thread).unwrap();
        });
        ready_rx.recv().unwrap();
        // Give the listener a moment: `bind` happens before `spawn`, so the
        // socket is already accepting connections as soon as serve() runs.
        thread::sleep(Duration::from_millis(10));

        Self {
            addr,
            shutdown,
            pin_stop,
            server: Some(server),
            pin_responder: Some(pin_responder),
            _dir: dir,
        }
    }

    fn bridge(&self) -> Bridge {
        Bridge::new(self.addr.clone())
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        self.pin_stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.server.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.pin_responder.take() {
            let _ = handle.join();
        }
    }
}

fn ok_result(response: &Value) -> &Value {
    assert_eq!(response["ok"], true, "expected ok response, got {response}");
    &response["result"]
}

fn error_name(response: &Value) -> &str {
    assert_eq!(
        response["ok"], false,
        "expected error response, got {response}"
    );
    response["error"]["name"].as_str().unwrap_or("")
}

fn create_request(origin: &str, rp_id: &str, attestation: &str) -> Value {
    json!({
        "id": "create-1",
        "op": "create",
        "options": {
            "origin": origin,
            "rpId": rp_id,
            "rpName": "Example",
            "userId": b64url_encode(b"alice-uid"),
            "userName": "alice",
            "userDisplayName": "Alice Example",
            "challenge": b64url_encode(&[7u8; 32]),
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "excludeCredentials": [],
            "authenticatorSelection": {
                "residentKey": "required",
                "userVerification": "required"
            },
            "attestation": attestation
        }
    })
}

#[test]
fn browser_flow_register_then_sign_in_and_verify() {
    let upstream = Upstream::spawn();
    let bridge = upstream.bridge();

    // --- status -------------------------------------------------------------
    let status = bridge.handle(&json!({"id": "s", "op": "status"}));
    let result = ok_result(&status);
    assert_eq!(result["upstream"], upstream.addr);
    assert_eq!(result["connected"], true);
    assert!(result["channel"].as_u64().unwrap() > 0);

    // --- registration (attestation: none) ----------------------------------
    let create_challenge = [7u8; 32];
    let user_id = b"alice-uid";
    let response = bridge.handle(&create_request(
        "https://example.com",
        "example.com",
        "none",
    ));
    let credential = ok_result(&response).clone();
    assert_eq!(credential["type"], "public-key");
    assert_eq!(credential["authenticatorAttachment"], "cross-platform");
    let credential_id = credential["id"].as_str().unwrap().to_string();
    assert_eq!(credential["rawId"], credential_id);
    assert!(
        credential.get("authenticatorData").is_some(),
        "internal authenticatorData convenience field present"
    );
    assert!(credential.get("publicKeyCose").is_some());

    let client_data = b64url_decode(credential["response"]["clientDataJSON"].as_str().unwrap())
        .expect("clientDataJSON base64url");
    let attestation_object = b64url_decode(
        credential["response"]["attestationObject"]
            .as_str()
            .unwrap(),
    )
    .expect("attestationObject base64url");
    let verified = verify_registration(
        &client_data,
        &attestation_object,
        &RegistrationExpectation::new("example.com")
            .origin("https://example.com")
            .challenge(&create_challenge)
            .require_uv(true),
    )
    .expect("RP verifies registration");
    assert_eq!(verified.fmt, "none", "attestation requested as none");
    assert_eq!(verified.credential_id, credential_id);
    assert!(verified.user_verified);
    assert_eq!(credential["response"]["transports"], json!(["usb"]));

    // --- authentication with allowCredentials ------------------------------
    let get_challenge = [9u8; 32];
    let response = bridge.handle(&json!({
        "id": "get-1",
        "op": "get",
        "options": {
            "origin": "https://example.com",
            "rpId": "example.com",
            "challenge": b64url_encode(&get_challenge),
            "allowCredentials": [{"type": "public-key", "id": credential_id}],
            "userVerification": "required"
        }
    }));
    let assertion = ok_result(&response).clone();
    assert_eq!(assertion["id"], credential_id.as_str());
    assert_eq!(assertion["rawId"], credential_id.as_str());
    let assertion_cd =
        b64url_decode(assertion["response"]["clientDataJSON"].as_str().unwrap()).unwrap();
    let authenticator_data =
        b64url_decode(assertion["response"]["authenticatorData"].as_str().unwrap()).unwrap();
    let signature = b64url_decode(assertion["response"]["signature"].as_str().unwrap()).unwrap();
    let cose = b64url_decode(&verified.public_key_cose).unwrap();
    let verified_assertion = verify_assertion_expected(
        &assertion_cd,
        &authenticator_data,
        &signature,
        &cose,
        &AssertionExpectation::new("example.com")
            .origin("https://example.com")
            .challenge(&get_challenge)
            .require_uv(true),
    )
    .expect("RP verifies assertion");
    assert!(verified_assertion.user_verified);
    assert!(verified_assertion.user_present);

    // --- discoverable sign-in (no allowCredentials) ------------------------
    let discoverable_challenge = [11u8; 32];
    let response = bridge.handle(&json!({
        "id": "get-2",
        "op": "get",
        "options": {
            "origin": "https://example.com",
            "rpId": "example.com",
            "challenge": b64url_encode(&discoverable_challenge),
            "userVerification": "required"
        }
    }));
    let assertion = ok_result(&response).clone();
    assert_eq!(assertion["id"], credential_id.as_str());
    assert_eq!(assertion["response"]["userHandle"], b64url_encode(user_id));
    let assertion_cd =
        b64url_decode(assertion["response"]["clientDataJSON"].as_str().unwrap()).unwrap();
    let authenticator_data =
        b64url_decode(assertion["response"]["authenticatorData"].as_str().unwrap()).unwrap();
    let signature = b64url_decode(assertion["response"]["signature"].as_str().unwrap()).unwrap();
    verify_assertion_expected(
        &assertion_cd,
        &authenticator_data,
        &signature,
        &cose,
        &AssertionExpectation::new("example.com")
            .origin("https://example.com")
            .challenge(&discoverable_challenge)
            .require_uv(true),
    )
    .expect("RP verifies discoverable assertion");
}

#[test]
fn exclude_list_maps_to_invalid_state() {
    let upstream = Upstream::spawn();
    let bridge = upstream.bridge();

    let first = bridge.handle(&create_request(
        "https://example.com",
        "example.com",
        "none",
    ));
    let credential_id = ok_result(&first)["id"].as_str().unwrap().to_string();

    let mut request = create_request("https://example.com", "example.com", "none");
    request["options"]["excludeCredentials"] = json!([{"type": "public-key", "id": credential_id}]);
    let second = bridge.handle(&request);
    assert_eq!(error_name(&second), "InvalidStateError", "{second}");
}

#[test]
fn direct_attestation_keeps_packed_fmt() {
    let upstream = Upstream::spawn();
    let bridge = upstream.bridge();

    let response = bridge.handle(&create_request(
        "https://direct.example",
        "direct.example",
        "direct",
    ));
    let credential = ok_result(&response);
    let client_data =
        b64url_decode(credential["response"]["clientDataJSON"].as_str().unwrap()).unwrap();
    let attestation_object = b64url_decode(
        credential["response"]["attestationObject"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let verified = verify_registration(
        &client_data,
        &attestation_object,
        &RegistrationExpectation::new("direct.example")
            .origin("https://direct.example")
            .require_uv(true),
    )
    .expect("RP verifies packed self-attestation");
    assert_eq!(verified.fmt, "packed");
}

#[test]
fn invalid_options_are_rejected_like_a_browser() {
    let upstream = Upstream::spawn();
    let bridge = upstream.bridge();

    // RP ID must be a registrable suffix of the origin host.
    let response = bridge.handle(&create_request(
        "https://good.example",
        "evil.example",
        "none",
    ));
    assert_eq!(error_name(&response), "SecurityError", "{response}");

    // HTTP is only a secure context on localhost.
    let response = bridge.handle(&create_request("http://example.com", "example.com", "none"));
    assert_eq!(error_name(&response), "SecurityError", "{response}");

    // Missing ES256 in pubKeyCredParams.
    let mut unsupported = create_request("https://example.com", "example.com", "none");
    unsupported["options"]["pubKeyCredParams"] = json!([{"type": "public-key", "alg": -257}]);
    let response = bridge.handle(&unsupported);
    assert_eq!(error_name(&response), "NotSupportedError", "{response}");

    // Conditional mediation (autofill) is intentionally unsupported.
    let response = bridge.handle(&json!({
        "id": "cond",
        "op": "get",
        "options": {
            "origin": "https://example.com",
            "rpId": "example.com",
            "challenge": b64url_encode(&[1u8; 32]),
            "mediation": "conditional"
        }
    }));
    assert_eq!(error_name(&response), "NotSupportedError", "{response}");

    // Malformed base64url challenge.
    let mut bad = create_request("https://example.com", "example.com", "none");
    bad["options"]["challenge"] = json!("***not-base64***");
    let response = bridge.handle(&bad);
    assert_eq!(error_name(&response), "TypeError", "{response}");
}

#[test]
fn status_reports_unreachable_upstream() {
    let bridge = Bridge::new("127.0.0.1:1");
    let response = bridge.handle(&json!({"id": "s", "op": "status"}));
    assert_eq!(error_name(&response), "NotAllowedError", "{response}");
    let message = response["error"]["message"].as_str().unwrap();
    assert!(message.contains("127.0.0.1:1"), "{message}");
}

#[test]
fn native_messaging_frames_roundtrip() {
    let upstream = Upstream::spawn();
    let bridge = upstream.bridge();

    let mut input = Vec::new();
    write_native_frame(&mut input, br#"{"id":11,"op":"status"}"#).unwrap();
    write_native_frame(&mut input, br#"{"id":"x","op":"bogus"}"#).unwrap();

    let mut output = Vec::new();
    let mut reader = &input[..];
    serve_native(&bridge, &mut reader, &mut output).unwrap();

    let mut cursor = &output[..];
    let first = read_native_frame(&mut cursor).unwrap().unwrap();
    let first: Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(first["id"], 11);
    assert_eq!(first["ok"], true);
    assert_eq!(first["result"]["connected"], true);

    let second = read_native_frame(&mut cursor).unwrap().unwrap();
    let second: Value = serde_json::from_slice(&second).unwrap();
    assert_eq!(second["id"], "x");
    assert_eq!(second["ok"], false);
    assert_eq!(second["error"]["name"], "TypeError");

    assert!(read_native_frame(&mut cursor).unwrap().is_none());
}
