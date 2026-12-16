//! WebAuthn simulation on top of the CTAP2 authenticator.
//!
//! These helpers play the role of both the browser and the platform
//! authenticator: they build `clientDataJSON`, hash it, call CTAP2
//! `authenticatorMakeCredential` / `authenticatorGetAssertion` through the
//! [`Device`], and return browser-shaped WebAuthn JSON that can be fed to an
//! RP's verification library (e.g. SimpleWebAuthn, py_webauthn, webauthn-rs)
//! or checked with [`verify_assertion`].

use librekey_core::cbor::Writer;
use librekey_core::crypto;
use librekey_core::ctap2::{CMD_GET_ASSERTION, CMD_MAKE_CREDENTIAL};
use serde::Serialize;

use librekey_core::platform::Platform;

use crate::b64url_encode;
use crate::cbor::Value;
use crate::device::Device;
use crate::error::Error;

/// CTAP2 inbound message budget (`librekey-core` `MAX_MSG`).
const MAX_REQUEST_CBOR: usize = 1024;

/// Generate a random 32-byte WebAuthn challenge.
pub fn random_challenge() -> Result<Vec<u8>, Error> {
    let mut challenge = [0u8; 32];
    getrandom::fill(&mut challenge)
        .map_err(|e| Error::Protocol(format!("random source failed: {e}")))?;
    Ok(challenge.to_vec())
}

fn encode_cbor(
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), librekey_core::cbor::Error>,
) -> Result<Vec<u8>, Error> {
    let mut buf = vec![0u8; MAX_REQUEST_CBOR];
    let mut w = Writer::new(&mut buf);
    f(&mut w).map_err(|e| Error::Protocol(format!("CBOR encode failed: {e:?}")))?;
    let n = w.len();
    buf.truncate(n);
    Ok(buf)
}

#[derive(Serialize)]
struct CreateClientData<'a> {
    #[serde(rename = "type")]
    ty: &'a str,
    challenge: String,
    origin: &'a str,
    #[serde(rename = "crossOrigin")]
    cross_origin: bool,
}

#[derive(Serialize)]
struct GetClientData<'a> {
    #[serde(rename = "type")]
    ty: &'a str,
    challenge: String,
    origin: &'a str,
    #[serde(rename = "crossOrigin")]
    cross_origin: bool,
}

// ---------------------------------------------------------------------------
// Registration (makeCredential)
// ---------------------------------------------------------------------------

/// Parameters for simulating a WebAuthn registration ceremony.
#[derive(Debug, Clone)]
pub struct RegistrationOptions {
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    /// WebAuthn origin (defaults to `https://{rp_id}`).
    pub origin: String,
    /// Challenge bytes. Empty means "generate 32 random bytes".
    pub challenge: Vec<u8>,
    /// Discoverable credential (`rk`). Passkeys are resident by default.
    pub resident: bool,
    /// Optional `credProtect` extension level (1..=3).
    pub cred_protect: Option<u8>,
    /// Request user verification (`uv = true`). In the simulator's onboard
    /// PIN mode this prompts on the device: a fresh vault enters
    /// `SetFirst`/`ConfirmNew` to provision the PIN, a provisioned vault
    /// verifies it.
    pub user_verification: bool,
    /// Credential IDs already registered for this RP (`excludeList`).
    pub exclude_credentials: Vec<Vec<u8>>,
}

impl RegistrationOptions {
    pub fn new(rp_id: impl Into<String>, user_id: impl Into<Vec<u8>>) -> Self {
        let rp_id = rp_id.into();
        let user_id = user_id.into();
        let user_name = String::from_utf8_lossy(&user_id).into_owned();
        let origin = format!("https://{rp_id}");
        Self {
            rp_name: rp_id.clone(),
            rp_id,
            user_id,
            user_name: user_name.clone(),
            user_display_name: user_name,
            origin,
            challenge: Vec::new(),
            resident: true,
            cred_protect: None,
            user_verification: false,
            exclude_credentials: Vec::new(),
        }
    }
}

/// Result of a simulated registration.
#[derive(Debug, Clone)]
pub struct Registration {
    /// Credential ID (raw bytes, 32 bytes for LibreKey/LibrePass).
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    /// WebAuthn attestation object (CBOR `{fmt, authData, attStmt}`).
    pub attestation_object: Vec<u8>,
    /// Authenticator data embedded in the attestation object.
    pub authenticator_data: Vec<u8>,
    /// COSE-encoded ES256 credential public key.
    pub public_key_cose: Vec<u8>,
    pub sign_count: u32,
    pub rp_id_hash: [u8; 32],
    pub fmt: String,
}

impl Registration {
    /// Browser-shaped WebAuthn `PublicKeyCredential` JSON, plus a
    /// `publicKeyCose` convenience field (unpadded base64url of the COSE key)
    /// so the result can be verified without re-parsing the attestation.
    pub fn to_json_value(&self) -> serde_json::Value {
        let id = b64url_encode(&self.credential_id);
        serde_json::json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "authenticatorAttachment": "cross-platform",
            "response": {
                "clientDataJSON": b64url_encode(&self.client_data_json),
                "attestationObject": b64url_encode(&self.attestation_object),
                "transports": ["usb"],
            },
            "publicKeyCose": b64url_encode(&self.public_key_cose),
        })
    }
}

/// Simulate `navigator.credentials.create()` against the authenticator.
pub fn register<P: Platform>(
    device: &mut Device<P>,
    opts: &RegistrationOptions,
) -> Result<Registration, Error> {
    if opts.user_id.is_empty() || opts.user_id.len() > 64 {
        return Err(Error::InvalidInput(
            "user id must be 1..=64 bytes (CTAP2 limit)".into(),
        ));
    }
    let challenge = if opts.challenge.is_empty() {
        random_challenge()?
    } else {
        opts.challenge.clone()
    };
    let client_data_json = serde_json::to_vec(&CreateClientData {
        ty: "webauthn.create",
        challenge: b64url_encode(&challenge),
        origin: &opts.origin,
        cross_origin: false,
    })?;
    let client_data_hash = crypto::sha256(&client_data_json);

    let mut entries = 4usize; // clientDataHash, rp, user, pubKeyCredParams
    if !opts.exclude_credentials.is_empty() {
        entries += 1;
    }
    if opts.cred_protect.is_some() {
        entries += 1;
    }
    entries += 1; // options

    let params = encode_cbor(|w| {
        w.map(entries)?;
        // 1: clientDataHash
        w.uint(1)?;
        w.bytes(&client_data_hash)?;
        // 2: rp
        w.uint(2)?;
        w.map(2)?;
        w.text("id")?;
        w.text(&opts.rp_id)?;
        w.text("name")?;
        w.text(&opts.rp_name)?;
        // 3: user
        w.uint(3)?;
        w.map(3)?;
        w.text("id")?;
        w.bytes(&opts.user_id)?;
        w.text("name")?;
        w.text(&opts.user_name)?;
        w.text("displayName")?;
        w.text(&opts.user_display_name)?;
        // 4: pubKeyCredParams
        w.uint(4)?;
        w.array(1)?;
        w.map(2)?;
        w.text("type")?;
        w.text("public-key")?;
        w.text("alg")?;
        w.int(-7)?; // ES256
        // 5: excludeList
        if !opts.exclude_credentials.is_empty() {
            w.uint(5)?;
            w.array(opts.exclude_credentials.len())?;
            for cred_id in &opts.exclude_credentials {
                w.map(2)?;
                w.text("id")?;
                w.bytes(cred_id)?;
                w.text("type")?;
                w.text("public-key")?;
            }
        }
        // 6: extensions
        if let Some(level) = opts.cred_protect {
            w.uint(6)?;
            w.map(1)?;
            w.text("credProtect")?;
            w.uint(level as u64)?;
        }
        // 7: options
        w.uint(7)?;
        w.map(2)?;
        w.text("rk")?;
        w.bool(opts.resident)?;
        w.text("uv")?;
        w.bool(opts.user_verification)?;
        Ok(())
    })?;

    let resp = device.ctap2(CMD_MAKE_CREDENTIAL, &params)?;
    let parsed = parse_attestation_object(&resp)?;

    Ok(Registration {
        credential_id: parsed.credential_id,
        client_data_json,
        attestation_object: resp,
        authenticator_data: parsed.authenticator_data,
        public_key_cose: parsed.cose_key,
        sign_count: parsed.sign_count,
        rp_id_hash: parsed.rp_id_hash,
        fmt: parsed.fmt,
    })
}

// ---------------------------------------------------------------------------
// Authentication (getAssertion)
// ---------------------------------------------------------------------------

/// Parameters for simulating a WebAuthn authentication ceremony.
#[derive(Debug, Clone)]
pub struct AssertionOptions {
    pub rp_id: String,
    pub origin: String,
    /// Challenge bytes. Empty means "generate 32 random bytes".
    pub challenge: Vec<u8>,
    /// Allowed credential IDs. `None` performs a discoverable-credential
    /// lookup (`allowList` omitted) and returns the resident user handle.
    pub allow_credentials: Option<Vec<Vec<u8>>>,
    /// Request user verification (`uv = true`): the device prompts for the
    /// onboard PIN before asking for touch confirmation.
    pub user_verification: bool,
}

impl AssertionOptions {
    pub fn new(rp_id: impl Into<String>) -> Self {
        let rp_id = rp_id.into();
        let origin = format!("https://{rp_id}");
        Self {
            rp_id,
            origin,
            challenge: Vec::new(),
            allow_credentials: None,
            user_verification: false,
        }
    }
}

/// Result of a simulated authentication.
#[derive(Debug, Clone)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    /// `numberOfCredentials` when several credentials matched.
    pub credential_count: Option<u32>,
    pub sign_count: u32,
}

impl Assertion {
    /// Browser-shaped WebAuthn assertion JSON.
    pub fn to_json_value(&self) -> serde_json::Value {
        let id = b64url_encode(&self.credential_id);
        serde_json::json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "authenticatorAttachment": "cross-platform",
            "response": {
                "clientDataJSON": b64url_encode(&self.client_data_json),
                "authenticatorData": b64url_encode(&self.authenticator_data),
                "signature": b64url_encode(&self.signature),
                "userHandle": self.user_handle.as_deref().map(b64url_encode),
            },
        })
    }
}

/// Simulate `navigator.credentials.get()` against the authenticator.
pub fn login<P: Platform>(
    device: &mut Device<P>,
    opts: &AssertionOptions,
) -> Result<Assertion, Error> {
    let challenge = if opts.challenge.is_empty() {
        random_challenge()?
    } else {
        opts.challenge.clone()
    };
    let client_data_json = serde_json::to_vec(&GetClientData {
        ty: "webauthn.get",
        challenge: b64url_encode(&challenge),
        origin: &opts.origin,
        cross_origin: false,
    })?;
    let client_data_hash = crypto::sha256(&client_data_json);

    let allow = opts
        .allow_credentials
        .as_ref()
        .filter(|list| !list.is_empty());
    let entries = if allow.is_some() { 4 } else { 3 };
    let params = encode_cbor(|w| {
        w.map(entries)?;
        // 1: rpId
        w.uint(1)?;
        w.text(&opts.rp_id)?;
        // 2: clientDataHash
        w.uint(2)?;
        w.bytes(&client_data_hash)?;
        // 3: allowList
        if let Some(list) = allow {
            w.uint(3)?;
            w.array(list.len())?;
            for cred_id in list {
                w.map(2)?;
                w.text("id")?;
                w.bytes(cred_id)?;
                w.text("type")?;
                w.text("public-key")?;
            }
        }
        // 5: options
        w.uint(5)?;
        w.map(2)?;
        w.text("up")?;
        w.bool(true)?;
        w.text("uv")?;
        w.bool(opts.user_verification)?;
        Ok(())
    })?;

    let resp = device.ctap2(CMD_GET_ASSERTION, &params)?;
    let v = Value::parse(&resp)
        .map_err(|e| Error::Protocol(format!("invalid getAssertion CBOR: {e:?}")))?;

    let credential_id = v
        .get(1)
        .and_then(|c| c.get_text("id"))
        .and_then(Value::as_bytes)
        .ok_or_else(|| Error::Protocol("getAssertion response missing credential id".into()))?
        .to_vec();
    let authenticator_data = v
        .get(2)
        .and_then(Value::as_bytes)
        .ok_or_else(|| Error::Protocol("getAssertion response missing authData".into()))?
        .to_vec();
    let signature = v
        .get(3)
        .and_then(Value::as_bytes)
        .ok_or_else(|| Error::Protocol("getAssertion response missing signature".into()))?
        .to_vec();

    let user = v.get(4);
    let user_handle = user
        .and_then(|u| u.get_text("id"))
        .and_then(Value::as_bytes)
        .map(|b| b.to_vec());
    let user_name = user
        .and_then(|u| u.get_text("name"))
        .and_then(Value::as_text)
        .map(str::to_string);
    let user_display_name = user
        .and_then(|u| u.get_text("displayName"))
        .and_then(Value::as_text)
        .map(str::to_string);
    let credential_count = v.get(5).and_then(Value::as_u64).map(|n| n as u32);

    if authenticator_data.len() < 37 {
        return Err(Error::Protocol("authenticator data too short".into()));
    }
    let sign_count = u32::from_be_bytes([
        authenticator_data[33],
        authenticator_data[34],
        authenticator_data[35],
        authenticator_data[36],
    ]);

    Ok(Assertion {
        credential_id,
        client_data_json,
        authenticator_data,
        signature,
        user_handle,
        user_name,
        user_display_name,
        credential_count,
        sign_count,
    })
}

// ---------------------------------------------------------------------------
// Parsing & verification
// ---------------------------------------------------------------------------

/// Decoded contents of an attestation object.
#[derive(Debug, Clone)]
pub struct ParsedAttestation {
    pub fmt: String,
    pub authenticator_data: Vec<u8>,
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    /// Raw COSE credential public key bytes.
    pub cose_key: Vec<u8>,
    pub x: [u8; 32],
    pub y: [u8; 32],
}

/// Parse a WebAuthn attestation object / CTAP2 makeCredential response.
pub fn parse_attestation_object(attestation_object: &[u8]) -> Result<ParsedAttestation, Error> {
    let v = Value::parse(attestation_object)
        .map_err(|e| Error::Protocol(format!("invalid attestation object: {e:?}")))?;
    let fmt = v
        .get(1)
        .and_then(Value::as_text)
        .ok_or_else(|| Error::Protocol("attestation object missing fmt".into()))?
        .to_string();
    let auth_data = v
        .get(2)
        .and_then(Value::as_bytes)
        .ok_or_else(|| Error::Protocol("attestation object missing authData".into()))?;
    if v.get(3).is_none() {
        return Err(Error::Protocol("attestation object missing attStmt".into()));
    }
    parse_attestation_auth_data(&fmt, auth_data)
}

fn parse_attestation_auth_data(fmt: &str, auth_data: &[u8]) -> Result<ParsedAttestation, Error> {
    if auth_data.len() < 37 + 18 {
        return Err(Error::Protocol("authenticator data too short".into()));
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&auth_data[..32]);
    let flags = auth_data[32];
    if flags & 0x40 == 0 {
        return Err(Error::Protocol(
            "AT flag not set in authenticator data".into(),
        ));
    }
    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let mut aaguid = [0u8; 16];
    aaguid.copy_from_slice(&auth_data[37..53]);
    let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cred_start = 55;
    let cred_end = cred_start + cred_len;
    if auth_data.len() < cred_end {
        return Err(Error::Protocol("truncated credential id".into()));
    }
    let credential_id = auth_data[cred_start..cred_end].to_vec();
    let cose_rest = &auth_data[cred_end..];
    let (_, cose_len) = Value::parse_prefix(cose_rest)
        .map_err(|e| Error::Protocol(format!("invalid credential public key CBOR: {e:?}")))?;
    let cose_key = cose_rest[..cose_len].to_vec();
    let (x, y) = parse_cose_es256_key(&cose_key)?;
    Ok(ParsedAttestation {
        fmt: fmt.to_string(),
        authenticator_data: auth_data.to_vec(),
        rp_id_hash,
        flags,
        sign_count,
        aaguid,
        credential_id,
        cose_key,
        x,
        y,
    })
}

/// Extract `(x, y)` from a COSE ES256 (EC2 / P-256 / SHA-256) public key.
pub fn parse_cose_es256_key(cose: &[u8]) -> Result<([u8; 32], [u8; 32]), Error> {
    let v = Value::parse(cose).map_err(|e| Error::Protocol(format!("invalid COSE key: {e:?}")))?;
    let kty = v.get(1).and_then(Value::as_i64);
    let alg = v.get(3).and_then(Value::as_i64);
    let crv = v.get(-1).and_then(Value::as_i64);
    if kty != Some(2) || alg != Some(-7) || crv != Some(1) {
        return Err(Error::Protocol(
            "unsupported credential key (expected EC2/P-256/ES256)".into(),
        ));
    }
    let x = v
        .get(-2)
        .and_then(Value::as_bytes)
        .ok_or_else(|| Error::Protocol("COSE key missing x".into()))?;
    let y = v
        .get(-3)
        .and_then(Value::as_bytes)
        .ok_or_else(|| Error::Protocol("COSE key missing y".into()))?;
    if x.len() != 32 || y.len() != 32 {
        return Err(Error::Protocol(
            "COSE key coordinates must be 32 bytes".into(),
        ));
    }
    let mut xa = [0u8; 32];
    let mut ya = [0u8; 32];
    xa.copy_from_slice(x);
    ya.copy_from_slice(y);
    Ok((xa, ya))
}

/// Outcome of a successful assertion verification.
#[derive(Debug, Clone, Serialize)]
pub struct VerifiedAssertion {
    pub user_present: bool,
    pub user_verified: bool,
    pub sign_count: u32,
    pub rp_id_hash: String,
}

/// Verify a WebAuthn assertion: rpIdHash, UP flag, and the ES256 signature
/// over `authenticatorData || SHA-256(clientDataJSON)`.
pub fn verify_assertion(
    rp_id: &str,
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
    cose_key: &[u8],
) -> Result<VerifiedAssertion, Error> {
    if authenticator_data.len() < 37 {
        return Err(Error::Protocol("authenticator data too short".into()));
    }
    let expected_rp_hash = crypto::sha256(rp_id.as_bytes());
    if authenticator_data[..32] != expected_rp_hash {
        return Err(Error::Protocol("rpIdHash mismatch".into()));
    }
    let flags = authenticator_data[32];
    let sign_count = u32::from_be_bytes([
        authenticator_data[33],
        authenticator_data[34],
        authenticator_data[35],
        authenticator_data[36],
    ]);
    let (x, y) = parse_cose_es256_key(cose_key)?;
    let client_data_hash = crypto::sha256(client_data_json);
    let mut msg = Vec::with_capacity(authenticator_data.len() + 32);
    msg.extend_from_slice(authenticator_data);
    msg.extend_from_slice(&client_data_hash);
    if !crypto::verify_der(&x, &y, &msg, signature) {
        return Err(Error::Protocol("assertion signature is invalid".into()));
    }
    Ok(VerifiedAssertion {
        user_present: flags & 0x01 != 0,
        user_verified: flags & 0x04 != 0,
        sign_count,
        rp_id_hash: hex::encode(&authenticator_data[..32]),
    })
}
