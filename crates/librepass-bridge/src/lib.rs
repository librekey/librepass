//! Chrome native-messaging bridge for LibrePass WebAuthn.
//!
//! The browser extension intercepts `navigator.credentials.create/get` in the
//! page and forwards the WebAuthn options (origin, challenge, RP, allow/exclude
//! lists, ...) to this process over Chrome's native-messaging protocol. The
//! bridge validates the options like a browser would, runs the requested CTAP2
//! ceremony over one of two transports and returns browser-shaped
//! `PublicKeyCredential` JSON:
//!
//! * **TCP (route 1)** — CTAPHID to `librepass run --transport tcp` (or the
//!   desktop app's TCP bridge) at `--upstream` / `LIBREPASS_TCP_ADDR`;
//! * **BLE (route 2)** — directly to an ESP32 LibreKey board over the FIDO
//!   BLE GATT service via [`librepass_hardware::ble_host`] (scan, connect,
//!   Just Works pairing with no passkey, FIDO `MSG` frames). The link is kept
//!   open for the lifetime of the native-messaging host.
//!
//! [`Transport::Auto`] (the default for the native-messaging binary) tries TCP
//! first and falls back to BLE when no TCP bridge is listening.
//!
//! Two pieces are exposed:
//!
//! * [`Bridge`] — transport-agnostic request handler (`handle(&Value) -> Value`),
//!   usable from tests or any IPC front-end;
//! * [`read_native_frame`] / [`write_native_frame`] — the 4-byte little-endian
//!   length-prefixed JSON framing used by Chrome native messaging.
//!
//! Request shapes (`op`):
//!
//! * `create` with `options` — `PublicKeyCredentialCreationOptions` flattened
//!   into JSON (binary fields are unpadded base64url);
//! * `get` with `options` — `PublicKeyCredentialRequestOptions`;
//! * `status` — connect to the upstream TCP bridge and report readiness.
//!
//! Responses are `{id, ok: true, result}` or
//! `{id, ok: false, error: {name, message}}`, where `error.name` is a
//! `DOMException` name the page shim rethrows (`InvalidStateError`,
//! `NotAllowedError`, `NotSupportedError`, `SecurityError`, `TypeError`).

use std::io::{self, Read, Write};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};

use librepass_core::error::DeviceError;
use librepass_core::transport::tcp::TcpDevice;
use librepass_core::webauthn::{self, AssertionOptions, Ctap2Channel, RegistrationOptions};
use librepass_core::{b64url_decode, b64url_encode};

mod ble;
pub use ble::{
    BleConnection, BleCtap2, BleTransport, DEFAULT_BLE_SCAN_SECS, parse_ble_ctap_response,
};

/// Default address of the CTAPHID-over-TCP bridge (`librepass run` /
/// desktop `--tcp`).
pub const DEFAULT_UPSTREAM: &str = "127.0.0.1:3210";

/// Which transport the bridge uses to reach a CTAP2 authenticator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Transport {
    /// Try the TCP bridge first; fall back to a BLE LibreKey board when no
    /// TCP bridge is listening. Default for the native-messaging binary.
    #[default]
    Auto,
    /// CTAPHID-over-TCP only.
    Tcp,
    /// BLE LibreKey only (direct, no TCP daemon).
    Ble,
}

impl Transport {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Transport::Auto),
            "tcp" => Some(Transport::Tcp),
            "ble" => Some(Transport::Ble),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Transport::Auto => "auto (tcp -> ble)",
            Transport::Tcp => "tcp",
            Transport::Ble => "ble",
        }
    }
}

/// Prefix/hint used for BLE failures (Chinese text, mirrors the desktop UI).
pub(crate) fn ble_hint_text(error: &str) -> String {
    let hint = librepass_hardware::ble_host::ble_error_hint(error);
    format!("{error}（{hint}）")
}

/// Native-messaging host name used in `chrome.runtime.connectNative`.
pub const NATIVE_HOST_NAME: &str = "com.librepas.webauthn_bridge";

/// Upper bound for one native-messaging frame (defensive; Chrome limits
/// browser-to-host messages to 4 GiB in theory and 1 MiB in practice reading
/// from the host).
const MAX_FRAME_LEN: usize = 8 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// A browser-shaped error: `name` becomes a `DOMException` name in the shim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeError {
    pub name: &'static str,
    pub message: String,
}

impl BridgeError {
    fn new(name: &'static str, message: impl Into<String>) -> Self {
        Self {
            name,
            message: message.into(),
        }
    }

    pub fn type_error(message: impl Into<String>) -> Self {
        Self::new("TypeError", message)
    }

    pub fn not_supported(message: impl Into<String>) -> Self {
        Self::new("NotSupportedError", message)
    }

    pub fn security(message: impl Into<String>) -> Self {
        Self::new("SecurityError", message)
    }

    pub fn not_allowed(message: impl Into<String>) -> Self {
        Self::new("NotAllowedError", message)
    }

    pub fn invalid_state(message: impl Into<String>) -> Self {
        Self::new("InvalidStateError", message)
    }
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.name, self.message)
    }
}

impl std::error::Error for BridgeError {}

// ---------------------------------------------------------------------------
// Browser option DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CredentialDescriptor {
    #[serde(rename = "type", default)]
    #[allow(dead_code)]
    ty: Option<String>,
    id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PubKeyCredParam {
    #[serde(rename = "type", default)]
    ty: Option<String>,
    #[serde(default)]
    alg: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthenticatorSelection {
    #[serde(default)]
    resident_key: Option<String>,
    #[serde(default)]
    require_resident_key: Option<bool>,
    #[serde(default)]
    user_verification: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    authenticator_attachment: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateOptions {
    origin: String,
    #[serde(default)]
    rp_id: Option<String>,
    #[serde(default)]
    rp_name: Option<String>,
    #[serde(default)]
    user_id: String,
    #[serde(default)]
    user_name: Option<String>,
    #[serde(default)]
    user_display_name: Option<String>,
    #[serde(default)]
    challenge: String,
    #[serde(default)]
    pub_key_cred_params: Vec<PubKeyCredParam>,
    #[serde(default)]
    exclude_credentials: Vec<CredentialDescriptor>,
    #[serde(default)]
    authenticator_selection: Option<AuthenticatorSelection>,
    #[serde(default)]
    attestation: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    timeout: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetOptions {
    origin: String,
    #[serde(default)]
    rp_id: Option<String>,
    #[serde(default)]
    challenge: String,
    #[serde(default)]
    allow_credentials: Option<Vec<CredentialDescriptor>>,
    #[serde(default)]
    user_verification: Option<String>,
    #[serde(default)]
    mediation: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    timeout: Option<u64>,
}

// ---------------------------------------------------------------------------
// Validation / conversion
// ---------------------------------------------------------------------------

struct Origin {
    host: String,
}

fn parse_origin(origin: &str) -> Result<Origin, BridgeError> {
    let (scheme, rest) = if let Some(r) = origin.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = origin.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(BridgeError::security(format!(
            "WebAuthn requires an http(s) origin, got {origin:?}"
        )));
    };
    let authority = rest.trim_end_matches('/');
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return Err(BridgeError::security(format!(
            "origin must not contain a path, query or credentials: {origin:?}"
        )));
    }
    let host = if authority.starts_with('[') {
        // IPv6 literal: keep the brackets so it round-trips as an RP ID.
        let end = authority
            .find(']')
            .ok_or_else(|| BridgeError::security(format!("malformed IPv6 origin: {origin:?}")))?;
        authority[..=end].to_ascii_lowercase()
    } else {
        authority
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    if host.is_empty() {
        return Err(BridgeError::security(format!(
            "origin has no host: {origin:?}"
        )));
    }
    let local = host == "localhost" || host == "127.0.0.1" || host == "[::1]";
    if scheme != "https" && !local {
        return Err(BridgeError::security(
            "WebAuthn requires a secure context (HTTPS or localhost)",
        ));
    }
    Ok(Origin { host })
}

fn resolve_rp_id(origin: &Origin, rp_id: Option<&str>) -> Result<String, BridgeError> {
    let rp = match rp_id.filter(|s| !s.is_empty()) {
        Some(rp) => rp.trim().to_ascii_lowercase(),
        None => origin.host.clone(),
    };
    if rp.contains('/')
        || rp.contains(' ')
        || rp.contains('?')
        || rp.contains('#')
        || rp.contains("://")
        || (!rp.starts_with('[') && rp.contains(':'))
    {
        return Err(BridgeError::security(format!(
            "invalid rpId {rp:?} (must be a domain, not a URL or origin)"
        )));
    }
    if rp.starts_with('[') {
        if rp != origin.host {
            return Err(BridgeError::security(format!(
                "rpId {rp:?} is not valid for origin host {:?}",
                origin.host
            )));
        }
        return Ok(rp);
    }
    if rp != origin.host && !origin.host.ends_with(&format!(".{rp}")) {
        return Err(BridgeError::security(format!(
            "rpId {rp:?} is not a registrable domain suffix of the origin host {:?}",
            origin.host
        )));
    }
    Ok(rp)
}

fn decode_bytes(value: &str, what: &str) -> Result<Vec<u8>, BridgeError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(BridgeError::type_error(format!("{what} is empty")));
    }
    b64url_decode(trimmed)
        .map_err(|_| BridgeError::type_error(format!("{what} is not valid base64url")))
}

fn decode_descriptors(
    list: &[CredentialDescriptor],
    what: &str,
) -> Result<Vec<Vec<u8>>, BridgeError> {
    list.iter()
        .map(|d| decode_bytes(&d.id, what))
        .collect::<Result<Vec<_>, _>>()
}

/// Map a WebAuthn `userVerification` hint to the CTAP `uv` option.
///
/// LibrePass is a passkey manager with an onboard PIN; both `required` and
/// `preferred` ask the device to verify the user (PIN prompt), while
/// `discouraged` only asks for touch.
fn uv_flag(value: Option<&str>) -> Result<bool, BridgeError> {
    match value.unwrap_or("preferred") {
        "required" | "preferred" => Ok(true),
        "discouraged" => Ok(false),
        other => Err(BridgeError::type_error(format!(
            "invalid userVerification value {other:?}"
        ))),
    }
}

fn resident_flag(selection: Option<&AuthenticatorSelection>) -> Result<bool, BridgeError> {
    let Some(sel) = selection else {
        // Passkey manager default: create a discoverable credential even when
        // the RP leaves authenticatorSelection out.
        return Ok(true);
    };
    if let Some(rk) = sel.resident_key.as_deref() {
        return match rk {
            "required" | "preferred" => Ok(true),
            "discouraged" => Ok(false),
            other => Err(BridgeError::type_error(format!(
                "invalid residentKey value {other:?}"
            ))),
        };
    }
    Ok(sel.require_resident_key.unwrap_or(true))
}

impl CreateOptions {
    fn into_registration(self) -> Result<RegistrationOptions, BridgeError> {
        let origin = parse_origin(&self.origin)?;
        let rp_id = resolve_rp_id(&origin, self.rp_id.as_deref())?;
        let rp_name = self
            .rp_name
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| rp_id.clone());
        let challenge = decode_bytes(&self.challenge, "challenge")?;
        if self.pub_key_cred_params.is_empty() {
            return Err(BridgeError::not_supported(
                "pubKeyCredParams is empty; ES256 (alg -7) is required",
            ));
        }
        let es256 = self
            .pub_key_cred_params
            .iter()
            .any(|p| p.ty.as_deref().unwrap_or("public-key") == "public-key" && p.alg == Some(-7));
        if !es256 {
            return Err(BridgeError::not_supported(
                "no supported public key algorithm (LibrePass supports ES256 / -7)",
            ));
        }
        let user_id = decode_bytes(&self.user_id, "user.id")?;
        if user_id.is_empty() || user_id.len() > 64 {
            return Err(BridgeError::type_error("user.id must be 1..=64 bytes"));
        }
        let user_name = self
            .user_name
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| String::from_utf8_lossy(&user_id).into_owned());
        let user_display_name = self
            .user_display_name
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| user_name.clone());
        let exclude_credentials =
            decode_descriptors(&self.exclude_credentials, "excludeCredentials.id")?;
        let resident = resident_flag(self.authenticator_selection.as_ref())?;
        let user_verification = uv_flag(
            self.authenticator_selection
                .as_ref()
                .and_then(|s| s.user_verification.as_deref()),
        )?;
        Ok(RegistrationOptions {
            rp_id,
            rp_name,
            user_id,
            user_name,
            user_display_name,
            origin: self.origin.trim_end_matches('/').to_string(),
            challenge,
            resident,
            cred_protect: None,
            user_verification,
            exclude_credentials,
        })
    }
}

impl GetOptions {
    fn into_assertion(self) -> Result<AssertionOptions, BridgeError> {
        if self.mediation.as_deref() == Some("conditional") {
            return Err(BridgeError::not_supported(
                "conditional mediation (passkey autofill) is not supported by the LibrePass bridge; \
                 use the normal passkey button flow",
            ));
        }
        let origin = parse_origin(&self.origin)?;
        let rp_id = resolve_rp_id(&origin, self.rp_id.as_deref())?;
        let challenge = decode_bytes(&self.challenge, "challenge")?;
        let allow_credentials = match self.allow_credentials {
            Some(list) if !list.is_empty() => {
                Some(decode_descriptors(&list, "allowCredentials.id")?)
            }
            _ => None,
        };
        Ok(AssertionOptions {
            rp_id,
            origin: self.origin.trim_end_matches('/').to_string(),
            challenge,
            allow_credentials,
            user_verification: uv_flag(self.user_verification.as_deref())?,
        })
    }
}

fn map_device_error(error: DeviceError, target: &str) -> BridgeError {
    match error {
        DeviceError::Ctap {
            code,
            name,
            context,
            ..
        } => {
            let message = format!("CTAP error 0x{code:02x} ({name}){context}");
            match code {
                0x19 => BridgeError::invalid_state(
                    "This authenticator already has a credential for this account",
                ),
                0x26 | 0x2b | 0x2c => BridgeError::not_supported(message),
                0x35 | 0x36 => BridgeError::not_allowed(format!(
                    "{message}. This vault is in clientPIN mode; run `librepass pin onboard` once \
                     (CLI) or use the desktop app, which defaults to onboard PIN mode"
                )),
                _ => BridgeError::not_allowed(message),
            }
        }
        DeviceError::Timeout => BridgeError::not_allowed(format!(
            "Timed out waiting for the LibrePass device at {target} to confirm the request \
             (approve touch / enter PIN on the device)"
        )),
        DeviceError::Protocol(message) => {
            BridgeError::not_allowed(format!("LibrePass transport at {target} failed: {message}"))
        }
    }
}

fn connect_error(upstream: &str) -> impl Fn(librepass_core::Error) -> BridgeError + '_ {
    move |error| {
        BridgeError::not_allowed(format!(
            "Cannot connect to the LibrePass TCP bridge at {upstream} ({error}). \
             Start LibrePass with `--transport tcp --listen {upstream}` (CLI) or `--tcp {upstream}` (desktop), \
             or power a LibreKey board in its BOOT discovery window to use the BLE transport."
        ))
    }
}

/// One open authenticator channel (either transport).
enum Channel {
    Tcp { device: TcpDevice, upstream: String },
    Ble { channel: BleCtap2, label: String },
}

impl Channel {
    fn target(&self) -> &str {
        match self {
            Channel::Tcp { upstream, .. } => upstream,
            Channel::Ble { label, .. } => label,
        }
    }
}

impl Ctap2Channel for Channel {
    fn ctap2(&mut self, cmd: u8, params: &[u8]) -> Result<Vec<u8>, DeviceError> {
        match self {
            Channel::Tcp { device, .. } => device.ctap2(cmd, params),
            Channel::Ble { channel, .. } => channel.ctap2(cmd, params),
        }
    }
}

// ---------------------------------------------------------------------------
// Bridge
// ---------------------------------------------------------------------------

/// Request handler bound to one upstream CTAPHID-over-TCP address plus an
/// optional direct-BLE LibreKey transport.
#[derive(Clone)]
pub struct Bridge {
    upstream: String,
    transport: Transport,
    ble: Arc<BleTransport>,
}

impl std::fmt::Debug for Bridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge")
            .field("upstream", &self.upstream)
            .field("transport", &self.transport)
            .field("ble", &self.ble)
            .finish()
    }
}

impl Bridge {
    /// TCP-only bridge bound to `upstream` (kept for callers/tests that only
    /// probe or drive the TCP daemon).
    pub fn new(upstream: impl Into<String>) -> Self {
        Self::with_transport(upstream, Transport::Tcp, None, DEFAULT_BLE_SCAN_SECS)
    }

    /// Bridge with an explicit transport selection.
    ///
    /// `ble_name` optionally filters BLE devices by advertising name / id /
    /// address substring (e.g. `"LibreKey-C6"`); `ble_scan_secs` is the
    /// discovery scan window used when connecting to a board.
    pub fn with_transport(
        upstream: impl Into<String>,
        transport: Transport,
        ble_name: Option<String>,
        ble_scan_secs: u64,
    ) -> Self {
        Self {
            upstream: upstream.into(),
            transport,
            ble: Arc::new(BleTransport::new(ble_name, ble_scan_secs)),
        }
    }

    pub fn upstream(&self) -> &str {
        &self.upstream
    }

    pub fn transport(&self) -> Transport {
        self.transport
    }

    /// Handle one JSON request and produce one JSON response.
    pub fn handle(&self, request: &Value) -> Value {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let op = request.get("op").and_then(Value::as_str).unwrap_or("");
        let result = match op {
            "create" => self.create(request.get("options")),
            "get" => self.get(request.get("options")),
            "status" | "ping" => self.status(),
            other => Err(BridgeError::type_error(format!(
                "unknown bridge op {other:?}"
            ))),
        };
        match result {
            Ok(result) => json!({"id": id, "ok": true, "result": result}),
            Err(error) => json!({
                "id": id,
                "ok": false,
                "error": {"name": error.name, "message": error.message},
            }),
        }
    }

    fn open_tcp(&self) -> Result<Channel, BridgeError> {
        let device = TcpDevice::connect(&self.upstream).map_err(connect_error(&self.upstream))?;
        Ok(Channel::Tcp {
            device,
            upstream: self.upstream.clone(),
        })
    }

    fn open_ble(&self) -> Result<Channel, BridgeError> {
        let conn = self
            .ble
            .ensure_connected()
            .map_err(|message| BridgeError::not_allowed(format!("LibreKey BLE: {message}")))?;
        let label = if conn.link.name.is_empty() {
            format!("BLE {}", conn.link.address)
        } else if conn.link.address.is_empty() {
            format!("BLE {}", conn.link.name)
        } else {
            format!("BLE {} ({})", conn.link.name, conn.link.address)
        };
        Ok(Channel::Ble {
            channel: BleCtap2::new(conn.control),
            label,
        })
    }

    fn open_channel(&self) -> Result<Channel, BridgeError> {
        match self.transport {
            Transport::Tcp => self.open_tcp(),
            Transport::Ble => self.open_ble(),
            Transport::Auto => match TcpDevice::connect(&self.upstream) {
                Ok(device) => Ok(Channel::Tcp {
                    device,
                    upstream: self.upstream.clone(),
                }),
                Err(tcp_error) => self.open_ble().map_err(|ble_error| {
                    BridgeError::not_allowed(format!(
                        "Cannot connect to the LibrePass TCP bridge at {} ({tcp_error}); \
                         LibreKey BLE fallback also unavailable: {}",
                        self.upstream, ble_error.message
                    ))
                }),
            },
        }
    }

    fn tcp_status(&self) -> Result<Value, BridgeError> {
        let mut device =
            TcpDevice::connect(&self.upstream).map_err(connect_error(&self.upstream))?;
        let channel = device
            .init()
            .map_err(|e| map_device_error(e, &self.upstream))?;
        Ok(json!({
            "transport": "tcp",
            "upstream": self.upstream,
            "connected": true,
            "channel": channel,
        }))
    }

    /// Probe the selected transport: TCP bridge (CTAPHID_INIT) or a BLE
    /// LibreKey board (scan/connect/JUST WORKS pairing + FIDO PING verify).
    pub fn status(&self) -> Result<Value, BridgeError> {
        match self.transport {
            Transport::Tcp => self.tcp_status(),
            Transport::Ble => self
                .ble
                .status()
                .map_err(|message| BridgeError::not_allowed(format!("LibreKey BLE: {message}"))),
            Transport::Auto => match self.tcp_status() {
                Ok(status) => Ok(status),
                Err(tcp_error) => self.ble.status().map_err(|ble_error| {
                    BridgeError::not_allowed(format!(
                        "{}; LibreKey BLE fallback also unavailable: {}",
                        tcp_error.message, ble_error
                    ))
                }),
            },
        }
    }

    fn create(&self, options: Option<&Value>) -> Result<Value, BridgeError> {
        let options = parse_options::<CreateOptions>(options, "create")?;
        let attestation = options
            .attestation
            .clone()
            .unwrap_or_else(|| "none".to_string());
        if !matches!(
            attestation.as_str(),
            "none" | "direct" | "indirect" | "enterprise"
        ) {
            return Err(BridgeError::type_error(format!(
                "invalid attestation value {attestation:?}"
            )));
        }
        let registration = options.into_registration()?;
        let mut channel = self.open_channel()?;
        let target = channel.target().to_string();
        let is_ble = matches!(channel, Channel::Ble { .. });
        let created = webauthn::register(&mut channel, &registration)
            .map_err(|e| map_core_error(e, &target))?;

        let mut credential = created.to_json_value();
        if is_ble
            && let Some(response) = credential
                .get_mut("response")
                .and_then(Value::as_object_mut)
        {
            response.insert("transports".to_string(), json!(["ble"]));
        }
        // Internal convenience field for the page shim's
        // AuthenticatorAttestationResponse.getAuthenticatorData(); stripped
        // from the credential's toJSON()/JSON serialization by the extension.
        if let Some(object) = credential.as_object_mut() {
            object.insert(
                "authenticatorData".to_string(),
                Value::String(b64url_encode(&created.authenticator_data)),
            );
        }
        // RPs asking for `attestation: "none"` expect fmt "none" with an empty
        // attStmt; LibrePass emits a packed self-attestation, so anonymize it.
        if attestation == "none" || attestation == "indirect" {
            let stripped = webauthn::strip_attestation_to_none(&created.attestation_object)
                .map_err(|e| map_core_error(e, &target))?;
            if let Some(response) = credential
                .get_mut("response")
                .and_then(Value::as_object_mut)
            {
                response.insert(
                    "attestationObject".to_string(),
                    Value::String(b64url_encode(&stripped)),
                );
            }
        }
        Ok(credential)
    }

    fn get(&self, options: Option<&Value>) -> Result<Value, BridgeError> {
        let options = parse_options::<GetOptions>(options, "get")?;
        let assertion_options = options.into_assertion()?;
        let mut channel = self.open_channel()?;
        let target = channel.target().to_string();
        let assertion = webauthn::login(&mut channel, &assertion_options)
            .map_err(|e| map_core_error(e, &target))?;
        Ok(assertion.to_json_value())
    }
}

fn parse_options<T: for<'de> Deserialize<'de>>(
    options: Option<&Value>,
    operation: &str,
) -> Result<T, BridgeError> {
    let value = options.ok_or_else(|| {
        BridgeError::type_error(format!("{operation} request is missing its options object"))
    })?;
    serde_json::from_value(value.clone())
        .map_err(|e| BridgeError::type_error(format!("invalid {operation} options: {e}")))
}

/// Convert a core error coming from the WebAuthn layer.
fn map_core_error(error: librepass_core::Error, target: &str) -> BridgeError {
    match error {
        librepass_core::Error::Device(device) => map_device_error(device, target),
        other => BridgeError::not_allowed(other.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Chrome native messaging framing
// ---------------------------------------------------------------------------

/// Read one native-messaging frame: a 4-byte host-endian length followed by
/// that many UTF-8 JSON bytes. Returns `Ok(None)` on clean EOF.
pub fn read_native_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let len = u32::from_ne_bytes(len_buf) as usize;
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("native message too large: {len} bytes"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Write one native-messaging frame and flush it.
pub fn write_native_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "native message exceeds 4 GiB"))?;
    writer.write_all(&len.to_ne_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Serve native-messaging frames on `reader`/`writer` until EOF.
pub fn serve_native<R: Read, W: Write>(
    bridge: &Bridge,
    reader: &mut R,
    writer: &mut W,
) -> io::Result<()> {
    while let Some(frame) = read_native_frame(reader)? {
        let response = match serde_json::from_slice::<Value>(&frame) {
            Ok(request) => bridge.handle(&request),
            Err(error) => {
                let err = BridgeError::type_error(format!("invalid JSON request: {error}"));
                json!({"id": Value::Null, "ok": false, "error": {"name": err.name, "message": err.message}})
            }
        };
        let bytes = serde_json::to_vec(&response)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_native_frame(writer, &bytes)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_parsing() {
        assert_eq!(Transport::parse("ble"), Some(Transport::Ble));
        assert_eq!(Transport::parse(" TCP "), Some(Transport::Tcp));
        assert_eq!(Transport::parse("Auto"), Some(Transport::Auto));
        assert_eq!(Transport::parse("usb"), None);
        assert_eq!(Bridge::new("127.0.0.1:1").transport(), Transport::Tcp);
        let bridge = Bridge::with_transport("127.0.0.1:1", Transport::Auto, None, 3);
        assert_eq!(bridge.transport(), Transport::Auto);
        assert_eq!(bridge.upstream(), "127.0.0.1:1");
    }
}
