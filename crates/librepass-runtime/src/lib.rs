//! Authenticator runtime shared by the LibrePass front-ends (`librepass-sim`
//! and `librepass-desktop`).
//!
//! Runs a [`Device`] on a dedicated thread and exchanges commands, status
//! snapshots, WebAuthn ceremony outcomes and log lines with the UI thread.
//! The runtime is generic over the platform seam (`P: DevicePlatform`), so a
//! board emulator (keypad + OLED) and a native desktop prompt UI can drive
//! the exact same authenticator and transports.
//!
//! ```text
//!  UI thread                          device thread
//!  ─────────                          ─────────────
//!  Runtime::register/sign_in  ──────▶  webauthn::register / login (blocks while
//!  events_rx.try_recv()       ◀──────  the user answers prompts on the platform)
//! ```
//!
//! Optional host transports (`--tcp`, virtual FIDO HID) share the same
//! `Arc<Mutex<Device<P>>>` with the device thread.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use librekey_core::cbor::Writer;
use librekey_core::crypto;
use librekey_core::platform::Platform;
use librekey_core::state::State;
use librepass_core::webauthn::{
    self, Assertion, AssertionExpectation, AssertionOptions, RegistrationExpectation,
    RegistrationOptions, verify_assertion_expected, verify_registration,
};
use librepass_core::{Device, Error, FileStorage};

/// Severity of a runtime log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Ok,
    Err,
}

/// Which WebAuthn ceremony a result belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyKind {
    Register,
    SignIn,
}

/// Registration outcome shown in the relying-party view.
#[derive(Debug, Clone)]
pub struct RegistrationOutcome {
    pub rp_id: String,
    pub user_name: String,
    /// 32-byte credential ID.
    pub credential_id: Vec<u8>,
    /// COSE-encoded ES256 credential public key.
    pub public_key_cose: Vec<u8>,
    pub sign_count: u32,
    /// Attestation statement format (`none` for LibreKey/LibrePass).
    pub fmt: String,
    /// AAGUID in hex (32 chars).
    pub aaguid: String,
    /// authenticatorData flags: `0x01` UP, `0x04` UV, `0x40` AT.
    pub flags: u8,
    /// `SHA-256(rpId)` in hex.
    pub rp_id_hash: String,
    /// Decoded `clientDataJSON` (`{"type":"webauthn.create",...}`).
    pub client_data_json: String,
    /// `origin` from `clientDataJSON` (e.g. `https://example.com`).
    pub origin: String,
    /// `challenge` from `clientDataJSON` (base64url).
    pub challenge: String,
}

/// Outcome of RP-side assertion verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedInfo {
    pub user_present: bool,
    pub user_verified: bool,
    pub sign_count: u32,
    pub rp_id_hash: String,
}

/// Assertion outcome shown in the relying-party view.
#[derive(Debug, Clone)]
pub struct AssertionOutcome {
    pub rp_id: String,
    pub user_name: Option<String>,
    pub credential_id: Vec<u8>,
    pub sign_count: u32,
    /// authenticatorData flags: `0x01` UP, `0x04` UV.
    pub flags: u8,
    pub signature_len: usize,
    /// Decoded `clientDataJSON` (`{"type":"webauthn.get",...}`).
    pub client_data_json: String,
    /// `origin` from `clientDataJSON` (e.g. `https://example.com`).
    pub origin: String,
    /// `challenge` from `clientDataJSON` (base64url).
    pub challenge: String,
    /// Result of [`verify_assertion_expected`] with the credential's public key.
    pub verified: Result<VerifiedInfo, String>,
}

/// Outcome of the last WebAuthn ceremony (the relying-party view).
#[derive(Debug, Clone)]
pub enum CeremonyResult {
    Registered(RegistrationOutcome),
    SignedIn(AssertionOutcome),
    Failed { kind: CeremonyKind, message: String },
}

/// One passkey stored in the vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialRow {
    pub credential_id: Vec<u8>,
    /// RP ID when known in this session, otherwise `rp#<hash8>`.
    pub rp_id: String,
    pub user_name: String,
    pub resident: bool,
    pub cred_protect: u8,
    pub sign_count: u32,
}

/// Events sent from the device thread to the UI.
#[derive(Debug)]
pub enum RuntimeEvent {
    Log(LogLevel, String),
    Status(RuntimeStatus),
    /// A WebAuthn ceremony finished (or failed): the relying-party result.
    Ceremony(CeremonyResult),
}

/// Vault / authenticator summary shown in the UI.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeStatus {
    pub cred_count: usize,
    pub resident_count: usize,
    pub pin_set: bool,
    pub uv_internal: bool,
    pub pin_retries: u8,
    /// Passkeys in the vault (newest last).
    pub credentials: Vec<CredentialRow>,
}

impl RuntimeStatus {
    fn from_device<P: Platform>(device: &Device<P>, rp_names: &HashMap<[u8; 32], String>) -> Self {
        let state = device.engine().state();
        let creds = &state.creds[..state.cred_count.min(state.creds.len())];
        let credentials: Vec<CredentialRow> = creds
            .iter()
            .map(|c| {
                let rp_id = rp_names
                    .get(&c.rp_id_hash)
                    .cloned()
                    .unwrap_or_else(|| format!("rp#{}", hex::encode(&c.rp_id_hash[..4])));
                let user_name = if !c.user_name().is_empty() {
                    String::from_utf8_lossy(c.user_name()).into_owned()
                } else {
                    String::from_utf8_lossy(c.user_id()).into_owned()
                };
                CredentialRow {
                    credential_id: c.cred_id.to_vec(),
                    rp_id,
                    user_name,
                    resident: c.is_resident(),
                    cred_protect: c.cred_protect(),
                    sign_count: c.sign_count,
                }
            })
            .collect();
        Self {
            cred_count: state.cred_count,
            resident_count: creds.iter().filter(|c| c.is_resident()).count(),
            pin_set: state.pin_set,
            uv_internal: state.uv_internal(),
            pin_retries: state.pin_retries,
            credentials,
        }
    }
}

/// Settings for [`Runtime::spawn`].
#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    pub vault_path: PathBuf,
    pub passphrase: Option<String>,
    /// Switch the vault to onboard PIN (`uv = true`, device PIN) mode.
    pub onboard_pin: bool,
    /// Optional `host:port` for the CTAPHID-over-TCP bridge.
    pub tcp_addr: Option<String>,
    /// Expose the passkey as a virtual FIDO HID device (Linux `/dev/uhid`;
    /// macOS needs the Apple virtual-HID entitlement).
    pub hid: bool,
    /// If `hid` is set but the device cannot be opened (for example the udev
    /// rule is not installed yet), log the reason and keep running instead of
    /// failing `Runtime::spawn`.
    pub hid_optional: bool,
}

impl RuntimeConfig {
    pub fn new(vault_path: impl Into<PathBuf>) -> Self {
        Self {
            vault_path: vault_path.into(),
            passphrase: None,
            onboard_pin: true,
            tcp_addr: None,
            hid: false,
            hid_optional: false,
        }
    }
}

/// Platform side effects surfaced to the runtime loop.
#[derive(Debug)]
pub enum HostEvent {
    /// Start the authenticator's onboard "Change PIN" workflow.
    StartChangePin,
    /// Emit a log line (e.g. a board menu screen was shown).
    Notice { level: LogLevel, text: String },
}

/// Platform seam used by the runtime: the core [`Platform`] plus optional
/// per-tick hooks (`idle`, `take_host_event`) for board-specific UI.
pub trait DevicePlatform: Platform {
    /// Called each loop tick while the device is not waiting for a user
    /// prompt (keypad scanning, toast expiry, ...). Default: no-op.
    fn idle(&mut self) {}

    /// Poll platform-specific host actions (board menu selections).
    fn take_host_event(&mut self) -> Option<HostEvent> {
        None
    }

    /// The authenticator refused to start the onboard PIN change workflow
    /// (for example no PIN set yet). Boards show the error tag on screen.
    fn change_pin_refused(&mut self, _error: librekey_core::error::CtapError) {}
}

enum RuntimeCommand {
    Register {
        rp: String,
        user: String,
        require_uv: bool,
    },
    SignIn {
        rp: String,
        require_uv: bool,
    },
    StartChangePin,
    RemoveCredential {
        credential_id: Vec<u8>,
    },
}

/// A thread serving a host transport, with the flag it stops on.
struct Transport {
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for Transport {
    fn drop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
        // The HID thread destroys the virtual device on its way out and the
        // TCP thread closes its listener; both poll the flag every few
        // milliseconds. Waiting for that makes "the runtime is gone" and
        // "the device is gone" the same moment. Without this the threads —
        // and the virtual FIDO HID device, which only they could destroy —
        // outlived the runtime until the process exited.
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// UI-side handle of the running authenticator.
pub struct Runtime<P: DevicePlatform> {
    cmd_tx: Sender<RuntimeCommand>,
    events_rx: Receiver<RuntimeEvent>,
    vault_path: PathBuf,
    /// Backend name when the virtual FIDO HID device is being served.
    hid_backend: Option<&'static str>,
    /// Local `host:port` when the CTAPHID-over-TCP bridge is listening.
    tcp_addr: Option<String>,
    /// Threads serving the host transports; stopped and joined when the
    /// runtime is dropped.
    _transports: Vec<Transport>,
    _platform: std::marker::PhantomData<P>,
}

fn lock_device<P: Platform>(device: &Mutex<Device<P>>) -> MutexGuard<'_, Device<P>> {
    match device.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn log(tx: &Sender<RuntimeEvent>, level: LogLevel, text: impl Into<String>) {
    let _ = tx.send(RuntimeEvent::Log(level, text.into()));
}

fn short_id(bytes: &[u8]) -> String {
    let n = bytes.len().min(6);
    hex::encode(&bytes[..n])
}

fn start_change_pin<P: DevicePlatform>(device: &mut Device<P>, tx: &Sender<RuntimeEvent>) {
    let now = device.now_ms();
    match device.engine_mut().start_change_pin(now) {
        Ok(()) => log(
            tx,
            LogLevel::Info,
            "Change PIN started — answer the PIN prompts on the device",
        ),
        Err(e) => {
            device.engine_mut().platform_mut().change_pin_refused(e);
            log(tx, LogLevel::Err, format!("Change PIN refused: {e:?}"));
        }
    }
}

/// Extract a string field from the compact `clientDataJSON` we just produced.
fn json_string_field<'a>(json: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":\"");
    match json.find(&needle) {
        Some(pos) => {
            let rest = &json[pos + needle.len()..];
            rest.find('"').map(|end| &rest[..end]).unwrap_or("")
        }
        None => "",
    }
}

/// Encode an ES256 (EC2 / P-256 / SHA-256) public key as a COSE_Key map.
fn encode_es256_cose(x: &[u8; 32], y: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let mut buf = [0u8; 96];
    let mut w = Writer::new(&mut buf);
    let encoded = (|| -> Result<(), librekey_core::cbor::Error> {
        w.map(5)?;
        w.int(1)?;
        w.int(2)?; // kty = EC2
        w.int(3)?;
        w.int(-7)?; // alg = ES256
        w.int(-1)?;
        w.int(1)?; // crv = P-256
        w.int(-2)?;
        w.bytes(x)?;
        w.int(-3)?;
        w.bytes(y)?;
        Ok(())
    })();
    encoded.map_err(|e| Error::Protocol(format!("CBOR encode failed: {e:?}")))?;
    let n = w.len();
    Ok(buf[..n].to_vec())
}

/// Play the relying party: look the credential up in the vault, rebuild its
/// COSE public key from the stored P-256 scalar and run the full RP-side
/// verification — ceremony challenge, origin, rpIdHash, signature, UP/UV flags
/// and signature-counter monotonicity against the RP-tracked counter.
fn verify_login(
    state: &State,
    rp_id: &str,
    origin: &str,
    challenge: &[u8],
    require_uv: bool,
    last_sign_count: u32,
    a: &Assertion,
) -> Result<VerifiedInfo, String> {
    let index = state
        .find_by_cred_id(&a.credential_id)
        .ok_or_else(|| "credential not found in the vault".to_string())?;
    let cred = &state.creds[index];
    let (x, y) = crypto::public_key_xy(&cred.private_key)
        .map_err(|e| format!("public key derivation failed: {e:?}"))?;
    let cose = encode_es256_cose(&x, &y).map_err(|e| e.to_string())?;
    let verified = verify_assertion_expected(
        &a.client_data_json,
        &a.authenticator_data,
        &a.signature,
        &cose,
        &AssertionExpectation::new(rp_id)
            .origin(origin)
            .challenge(challenge)
            .require_uv(require_uv)
            .last_sign_count(last_sign_count),
    )
    .map_err(|e| e.to_string())?;
    Ok(VerifiedInfo {
        user_present: verified.user_present,
        user_verified: verified.user_verified,
        sign_count: verified.sign_count,
        rp_id_hash: verified.rp_id_hash,
    })
}

fn run_command<P: DevicePlatform>(
    device: &mut Device<P>,
    cmd: RuntimeCommand,
    rp_names: &mut HashMap<[u8; 32], String>,
    rp_sign_counts: &mut HashMap<Vec<u8>, u32>,
    tx: &Sender<RuntimeEvent>,
) {
    match cmd {
        RuntimeCommand::Register {
            rp,
            user,
            require_uv,
        } => {
            rp_names
                .entry(crypto::sha256(rp.as_bytes()))
                .or_insert_with(|| rp.clone());
            log(
                tx,
                LogLevel::Info,
                format!(
                    "Register passkey · rp={rp} user={user}{}",
                    if require_uv {
                        " · require PIN (uv)"
                    } else {
                        ""
                    }
                ),
            );
            let mut opts = RegistrationOptions::new(rp.clone(), user.clone().into_bytes());
            opts.user_name = user.clone();
            opts.user_display_name = user.clone();
            opts.user_verification = require_uv;
            let challenge = match webauthn::random_challenge() {
                Ok(c) => c,
                Err(e) => {
                    log(tx, LogLevel::Err, format!("Registration failed: {e}"));
                    let _ = tx.send(RuntimeEvent::Ceremony(CeremonyResult::Failed {
                        kind: CeremonyKind::Register,
                        message: e.to_string(),
                    }));
                    return;
                }
            };
            opts.challenge = challenge.clone();
            let origin = opts.origin.clone();
            match webauthn::register(device, &opts) {
                Ok(reg) => {
                    // RP-side registration verification (silent on success; a
                    // failure here would mean the authenticator misbehaved).
                    if let Err(e) = verify_registration(
                        &reg.client_data_json,
                        &reg.attestation_object,
                        &RegistrationExpectation::new(&rp)
                            .origin(&origin)
                            .challenge(&challenge)
                            .require_uv(require_uv),
                    ) {
                        log(
                            tx,
                            LogLevel::Err,
                            format!("RP registration verification failed: {e}"),
                        );
                    }
                    rp_sign_counts.insert(reg.credential_id.clone(), reg.sign_count);
                    log(
                        tx,
                        LogLevel::Ok,
                        format!(
                            "Passkey created for {rp} · user {user} · cred {}… · signCount {}",
                            short_id(&reg.credential_id),
                            reg.sign_count
                        ),
                    );
                    let parsed = webauthn::parse_attestation_object(&reg.attestation_object).ok();
                    let client_data = String::from_utf8_lossy(&reg.client_data_json).into_owned();
                    let origin = json_string_field(&client_data, "origin").to_string();
                    let challenge = json_string_field(&client_data, "challenge").to_string();
                    let outcome = RegistrationOutcome {
                        rp_id: rp.clone(),
                        user_name: user.clone(),
                        credential_id: reg.credential_id.clone(),
                        public_key_cose: reg.public_key_cose.clone(),
                        sign_count: reg.sign_count,
                        fmt: reg.fmt.clone(),
                        aaguid: parsed
                            .as_ref()
                            .map(|p| hex::encode(p.aaguid))
                            .unwrap_or_default(),
                        flags: parsed.as_ref().map(|p| p.flags).unwrap_or(0),
                        rp_id_hash: hex::encode(reg.rp_id_hash),
                        client_data_json: client_data,
                        origin,
                        challenge,
                    };
                    let _ = tx.send(RuntimeEvent::Ceremony(CeremonyResult::Registered(outcome)));
                }
                Err(e) => {
                    log(tx, LogLevel::Err, format!("Registration failed: {e}"));
                    let _ = tx.send(RuntimeEvent::Ceremony(CeremonyResult::Failed {
                        kind: CeremonyKind::Register,
                        message: e.to_string(),
                    }));
                }
            }
        }
        RuntimeCommand::SignIn { rp, require_uv } => {
            rp_names
                .entry(crypto::sha256(rp.as_bytes()))
                .or_insert_with(|| rp.clone());
            log(
                tx,
                LogLevel::Info,
                format!(
                    "Sign in · rp={rp}{}",
                    if require_uv {
                        " · require PIN (uv)"
                    } else {
                        ""
                    }
                ),
            );
            let mut opts = AssertionOptions::new(rp.clone());
            opts.user_verification = require_uv;
            let challenge = match webauthn::random_challenge() {
                Ok(c) => c,
                Err(e) => {
                    log(tx, LogLevel::Err, format!("Sign-in failed: {e}"));
                    let _ = tx.send(RuntimeEvent::Ceremony(CeremonyResult::Failed {
                        kind: CeremonyKind::SignIn,
                        message: e.to_string(),
                    }));
                    return;
                }
            };
            opts.challenge = challenge.clone();
            let origin = opts.origin.clone();
            match webauthn::login(device, &opts) {
                Ok(a) => {
                    let user = a
                        .user_name
                        .clone()
                        .unwrap_or_else(|| "(resident)".to_string());
                    let last_count = rp_sign_counts.get(&a.credential_id).copied().unwrap_or(0);
                    let verified = verify_login(
                        device.engine().state(),
                        &rp,
                        &origin,
                        &challenge,
                        require_uv,
                        last_count,
                        &a,
                    );
                    if let Ok(v) = &verified {
                        // The RP stores the latest counter and requires every
                        // future assertion to report a strictly larger one.
                        rp_sign_counts.insert(a.credential_id.clone(), v.sign_count);
                    }
                    let verify_note = match &verified {
                        Ok(v) => format!(
                            " · RP verified ✓ (signature, rpIdHash, challenge, origin, UP={}{}, signCount {})",
                            v.user_present,
                            if v.user_verified { ", UV" } else { "" },
                            v.sign_count
                        ),
                        Err(e) => format!(" · RP verification failed: {e}"),
                    };
                    log(
                        tx,
                        if verified.is_ok() {
                            LogLevel::Ok
                        } else {
                            LogLevel::Err
                        },
                        format!(
                            "Signed in to {rp} · user {user} · cred {}… · signCount {}{verify_note}",
                            short_id(&a.credential_id),
                            a.sign_count
                        ),
                    );
                    let client_data = String::from_utf8_lossy(&a.client_data_json).into_owned();
                    let origin = json_string_field(&client_data, "origin").to_string();
                    let challenge = json_string_field(&client_data, "challenge").to_string();
                    let outcome = AssertionOutcome {
                        rp_id: rp.clone(),
                        user_name: a.user_name.clone(),
                        credential_id: a.credential_id.clone(),
                        sign_count: a.sign_count,
                        flags: a.authenticator_data.get(32).copied().unwrap_or(0),
                        signature_len: a.signature.len(),
                        client_data_json: client_data,
                        origin,
                        challenge,
                        verified,
                    };
                    let _ = tx.send(RuntimeEvent::Ceremony(CeremonyResult::SignedIn(outcome)));
                }
                Err(e) => {
                    log(tx, LogLevel::Err, format!("Sign-in failed: {e}"));
                    let _ = tx.send(RuntimeEvent::Ceremony(CeremonyResult::Failed {
                        kind: CeremonyKind::SignIn,
                        message: e.to_string(),
                    }));
                }
            }
        }
        RuntimeCommand::StartChangePin => start_change_pin(device, tx),
        RuntimeCommand::RemoveCredential { credential_id } => {
            let removed = {
                let state = device.engine_mut().state_mut();
                match state.find_by_cred_id(&credential_id) {
                    Some(index) => {
                        let c = state.creds[index];
                        let user = if !c.user_name().is_empty() {
                            String::from_utf8_lossy(c.user_name()).into_owned()
                        } else {
                            String::from_utf8_lossy(c.user_id()).into_owned()
                        };
                        let id = c.cred_id.to_vec();
                        state.remove_credential(index);
                        Some((user, id))
                    }
                    None => None,
                }
            };
            match removed {
                Some((user, id)) => match device.engine_mut().commit_state() {
                    Ok(()) => log(
                        tx,
                        LogLevel::Ok,
                        format!("Passkey removed · user {user} · cred {}…", short_id(&id)),
                    ),
                    Err(e) => log(
                        tx,
                        LogLevel::Err,
                        format!("Remove failed: cannot save vault ({e:?})"),
                    ),
                },
                None => log(
                    tx,
                    LogLevel::Err,
                    "Remove failed: no such credential in the vault",
                ),
            }
        }
    }
}

fn publish_status<P: Platform>(
    device: &Device<P>,
    rp_names: &HashMap<[u8; 32], String>,
    last: &mut Option<RuntimeStatus>,
    tx: &Sender<RuntimeEvent>,
) {
    let status = RuntimeStatus::from_device(device, rp_names);
    if last.as_ref() != Some(&status) {
        let _ = tx.send(RuntimeEvent::Status(status.clone()));
        *last = Some(status);
    }
}

fn device_loop<P: DevicePlatform>(
    device: Arc<Mutex<Device<P>>>,
    cmd_rx: Receiver<RuntimeCommand>,
    tx: Sender<RuntimeEvent>,
) {
    let mut last_status: Option<RuntimeStatus> = None;
    let mut rp_names: HashMap<[u8; 32], String> = HashMap::new();
    let mut rp_sign_counts: HashMap<Vec<u8>, u32> = HashMap::new();
    loop {
        // 1. Run queued operations (each blocks until the user answers or it
        //    completes; prompts are driven through the platform).
        loop {
            match cmd_rx.try_recv() {
                Ok(cmd) => {
                    let mut dev = lock_device(&device);
                    run_command(&mut dev, cmd, &mut rp_names, &mut rp_sign_counts, &tx);
                    publish_status(&dev, &rp_names, &mut last_status, &tx);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }

        // 2. Advance the engine (keepalives/timeouts, prompt polling while an
        //    operation is waiting for the user) and let the platform idle-poll.
        let mut dev = lock_device(&device);
        let _reports = dev.poll();
        if !dev.is_waiting_for_user() {
            dev.engine_mut().platform_mut().idle();
        }

        // 3. Local "Change PIN" workflow finished?
        if let Some(res) = dev.engine_mut().take_change_pin_result() {
            match res {
                Ok(()) => log(&tx, LogLevel::Ok, "Onboard PIN updated"),
                Err(e) => log(&tx, LogLevel::Err, format!("PIN change failed: {e:?}")),
            }
        }

        // 4. Platform host actions (board menu selections, ...).
        if let Some(event) = dev.engine_mut().platform_mut().take_host_event() {
            match event {
                HostEvent::StartChangePin => start_change_pin(&mut dev, &tx),
                HostEvent::Notice { level, text } => log(&tx, level, text),
            }
        }

        publish_status(&dev, &rp_names, &mut last_status, &tx);
        drop(dev);
        thread::sleep(Duration::from_millis(4));
    }
}

impl<P: DevicePlatform + Send + 'static> Runtime<P> {
    /// Open the vault and start the device thread with `platform`.
    ///
    /// The vault is opened (and decrypted) synchronously so passphrase
    /// errors surface before any window is shown.
    pub fn spawn(cfg: RuntimeConfig, platform: P) -> Result<Self, Error> {
        let mut storage = FileStorage::open(&cfg.vault_path, cfg.passphrase.as_deref())?;
        let legacy_reset = storage.reset_legacy_snapshot().unwrap_or(false);
        let mut device = Device::from_storage(storage, platform);
        let mut onboard_warning: Option<String> = None;
        if cfg.onboard_pin && !device.engine().state().uv_internal() {
            match device.engine_mut().set_uv_mode(true) {
                Ok(()) => {}
                Err(e) if device.engine().is_state_corrupt() => {
                    // A genuinely damaged snapshot must not prevent the app
                    // from starting; report it and stay in clientPIN mode so
                    // the authenticator reset flow remains reachable.
                    onboard_warning = Some(format!(
                        "认证器持久化状态损坏，无法启用 onboard PIN 模式（{e:?}）；请重置认证器或删除 vault.dat"
                    ));
                }
                Err(e) => {
                    return Err(Error::Protocol(format!(
                        "cannot enable onboard PIN mode: {e:?}"
                    )));
                }
            }
        }
        let device = Arc::new(Mutex::new(device));

        let (cmd_tx, cmd_rx) = channel();
        let (events_tx, events_rx) = channel();
        if legacy_reset {
            let _ = events_tx.send(RuntimeEvent::Log(
                LogLevel::Err,
                "检测到旧版认证器状态快照，已按固件策略重置为全新状态（原凭据需重新注册）"
                    .to_string(),
            ));
        }
        if let Some(warning) = onboard_warning {
            let _ = events_tx.send(RuntimeEvent::Log(LogLevel::Err, warning));
        }

        // Initial status snapshot for the UI.
        {
            let dev = lock_device(&device);
            let st = RuntimeStatus::from_device(&dev, &HashMap::new());
            let _ = events_tx.send(RuntimeEvent::Status(st.clone()));
            let _ = events_tx.send(RuntimeEvent::Log(
                LogLevel::Info,
                format!(
                    "Authenticator ready · {} · PIN {} · {} credential(s){}",
                    if st.uv_internal {
                        "onboard PIN mode"
                    } else {
                        "clientPIN mode"
                    },
                    if st.pin_set { "set" } else { "not set" },
                    st.cred_count,
                    if st.pin_set {
                        format!(" · {} retries", st.pin_retries)
                    } else {
                        String::new()
                    }
                ),
            ));
        }

        let mut transports: Vec<Transport> = Vec::new();

        let mut tcp_addr: Option<String> = None;
        if let Some(addr) = &cfg.tcp_addr {
            let listener = librepass_core::transport::tcp::bind(addr)?;
            let local = listener
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| addr.clone());
            tcp_addr = Some(local.clone());
            let shutdown = Arc::new(AtomicBool::new(false));
            let dev = Arc::clone(&device);
            let stop = Arc::clone(&shutdown);
            let handle = thread::Builder::new()
                .name("librepass-tcp".into())
                .spawn(move || {
                    let _ = librepass_core::transport::tcp::serve(dev, listener, stop);
                })
                .map_err(|e| Error::Protocol(format!("cannot spawn TCP bridge thread: {e}")))?;
            transports.push(Transport {
                shutdown,
                handle: Some(handle),
            });
            let _ = events_tx.send(RuntimeEvent::Log(
                LogLevel::Info,
                format!("CTAPHID-over-TCP bridge listening on {local}"),
            ));
        }

        let mut hid_backend: Option<&'static str> = None;
        if cfg.hid {
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
            let dev = Arc::clone(&device);
            let shutdown = Arc::new(AtomicBool::new(false));
            let stop = Arc::clone(&shutdown);
            let log_tx = events_tx.clone();
            // Set once the open succeeded; suppresses the duplicate "stopped"
            // error line when `open()` itself fails (reported via `ready`).
            let started = Arc::new(AtomicBool::new(false));
            let started_flag = Arc::clone(&started);
            let handle = thread::Builder::new()
                .name("librepass-hid".into())
                .spawn(move || {
                    let result = librepass_core::transport::hid::serve(dev, stop, ready_tx);
                    if started_flag.load(std::sync::atomic::Ordering::Relaxed) {
                        match result {
                            Ok(()) => log(&log_tx, LogLevel::Info, "Virtual HID device closed"),
                            Err(e) => log(
                                &log_tx,
                                LogLevel::Err,
                                format!("Virtual HID device stopped: {e}"),
                            ),
                        }
                    }
                })
                .map_err(|e| Error::Protocol(format!("cannot spawn virtual HID thread: {e}")))?;
            transports.push(Transport {
                shutdown,
                handle: Some(handle),
            });
            match ready_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(backend)) => {
                    started.store(true, std::sync::atomic::Ordering::Relaxed);
                    hid_backend = Some(backend);
                    log(
                        &events_tx,
                        LogLevel::Info,
                        format!(
                            "Virtual FIDO HID device exposed via {backend} — hosts now see “LibrePass Virtual Passkey”"
                        ),
                    );
                }
                Ok(Err(reason)) => {
                    let message = format!("virtual HID unavailable: {reason}");
                    if cfg.hid_optional {
                        log(
                            &events_tx,
                            LogLevel::Err,
                            format!(
                                "{message} — continuing without a virtual HID device (install packaging/linux/70-librepass.rules and restart)"
                            ),
                        );
                    } else {
                        return Err(Error::Unsupported(message));
                    }
                }
                Err(_) => {
                    let message = "virtual HID device did not start within 5 seconds".to_string();
                    if cfg.hid_optional {
                        log(&events_tx, LogLevel::Err, message);
                    } else {
                        return Err(Error::Protocol(message));
                    }
                }
            }
        }

        thread::Builder::new()
            .name("librepass-device".into())
            .spawn(move || device_loop(device, cmd_rx, events_tx))
            .map_err(|e| Error::Protocol(format!("cannot spawn device thread: {e}")))?;

        Ok(Self {
            cmd_tx,
            events_rx,
            vault_path: cfg.vault_path,
            hid_backend,
            tcp_addr,
            _transports: transports,
            _platform: std::marker::PhantomData,
        })
    }

    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }

    /// Backend name of the virtual FIDO HID device if it was exposed
    /// (`Some("linux-uhid")` on Linux), otherwise `None`.
    pub fn hid_backend(&self) -> Option<&'static str> {
        self.hid_backend
    }

    /// Local `host:port` of the CTAPHID-over-TCP bridge if it is running.
    pub fn tcp_addr(&self) -> Option<&str> {
        self.tcp_addr.as_deref()
    }

    // ---- operations -------------------------------------------------------

    pub fn register(&self, rp: &str, user: &str, require_uv: bool) {
        let _ = self.cmd_tx.send(RuntimeCommand::Register {
            rp: rp.to_string(),
            user: user.to_string(),
            require_uv,
        });
    }

    pub fn sign_in(&self, rp: &str, require_uv: bool) {
        let _ = self.cmd_tx.send(RuntimeCommand::SignIn {
            rp: rp.to_string(),
            require_uv,
        });
    }

    pub fn change_pin(&self) {
        let _ = self.cmd_tx.send(RuntimeCommand::StartChangePin);
    }

    /// Delete one passkey from the vault.
    pub fn remove_credential(&self, credential_id: &[u8]) {
        let _ = self.cmd_tx.send(RuntimeCommand::RemoveCredential {
            credential_id: credential_id.to_vec(),
        });
    }

    // ---- state observation -----------------------------------------------

    pub fn try_recv_event(&self) -> Option<RuntimeEvent> {
        self.events_rx.try_recv().ok()
    }

    /// Blocking receive of the next event (used by tests).
    pub fn recv_event_timeout(&self, timeout: Duration) -> Option<RuntimeEvent> {
        self.events_rx.recv_timeout(timeout).ok()
    }

    /// Wait until a WebAuthn ceremony result arrives (used by front-ends and
    /// tests that drive the runtime directly).
    pub fn wait_ceremony(&self, timeout: Duration) -> Option<CeremonyResult> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return None;
            }
            match self
                .events_rx
                .recv_timeout(left.min(Duration::from_millis(100)))
            {
                Ok(RuntimeEvent::Ceremony(c)) => return Some(c),
                Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_fields_are_extracted() {
        let json = r#"{"type":"webauthn.get","challenge":"abc123","origin":"https://example.com","crossOrigin":false}"#;
        assert_eq!(json_string_field(json, "origin"), "https://example.com");
        assert_eq!(json_string_field(json, "challenge"), "abc123");
        assert_eq!(json_string_field(json, "type"), "webauthn.get");
        assert_eq!(json_string_field(json, "missing"), "");
    }

    #[test]
    fn es256_cose_round_trips() {
        let x = [0x11u8; 32];
        let y = [0x22u8; 32];
        let cose = encode_es256_cose(&x, &y).unwrap();
        let (px, py) = webauthn::parse_cose_es256_key(&cose).unwrap();
        assert_eq!(px, x);
        assert_eq!(py, y);
    }

    /// Minimal headless platform for `Runtime::spawn` tests.
    struct TestPlatform;

    impl librekey_core::platform::Rng for TestPlatform {
        fn fill_random(&mut self, out: &mut [u8]) {
            for (i, b) in out.iter_mut().enumerate() {
                *b = b.wrapping_add((i as u8).wrapping_mul(31).wrapping_add(17));
            }
        }
    }

    impl librekey_core::platform::PromptSink for TestPlatform {
        fn set_prompt(&mut self, _prompt: librekey_core::platform::Prompt<'_>) {}
    }

    impl librekey_core::platform::UserInput for TestPlatform {
        fn poll_user(&mut self) -> librekey_core::platform::UserEvent {
            librekey_core::platform::UserEvent::None
        }
    }

    impl librekey_core::platform::UiPlatform for TestPlatform {}

    impl DevicePlatform for TestPlatform {}

    #[test]
    fn legacy_vault_snapshot_is_reset_instead_of_fatal() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("vault.dat");
        // Plaintext LPRV container carrying an older LKS4 snapshot.
        let mut file = vec![0u8; 40];
        file[0..4].copy_from_slice(b"LPRV");
        file[4] = 1;
        file.extend_from_slice(b"LKS4");
        file.extend_from_slice(&[0u8; 16]);
        std::fs::write(&path, &file).unwrap();

        let mut cfg = RuntimeConfig::new(&path);
        cfg.onboard_pin = true;
        let runtime =
            Runtime::spawn(cfg, TestPlatform).expect("legacy state must be reset, not fatal");
        // The fresh snapshot committed by enabling onboard PIN mode uses the
        // layout the linked core writes for this vault (large-blob array
        // embedded in the snapshot). Pin the magic: if the core's layout for
        // this storage changes, `FileStorage::has_legacy_snapshot` must be
        // revisited.
        let raw = std::fs::read(&path).unwrap();
        let header_len = librepass_core::vault::HEADER_LEN;
        assert_eq!(
            &raw[header_len..header_len + 4],
            &librekey_core::state::LEGACY_MAGIC_LKS6,
            "vault should hold a fresh snapshot in the embedded layout"
        );
        assert!(
            !raw.windows(4).any(|w| w == b"LKS4"),
            "the unreadable LKS4 snapshot must be gone"
        );
        drop(runtime);
    }

    #[test]
    fn snapshot_committed_by_the_engine_is_kept_across_restarts() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("vault.dat");

        // First start: enabling onboard PIN mode commits a fresh snapshot.
        let mut cfg = RuntimeConfig::new(&path);
        cfg.onboard_pin = true;
        drop(Runtime::spawn(cfg, TestPlatform).expect("fresh vault must start"));
        let first = std::fs::read(&path).unwrap();
        assert!(
            first.len() > librepass_core::vault::HEADER_LEN,
            "a snapshot must have been committed"
        );
        let storage = FileStorage::open(&path, None).unwrap();
        assert!(
            !storage.has_legacy_snapshot(),
            "a snapshot written by this build must not count as legacy"
        );
        drop(storage);

        // Second start: onboard PIN mode is already enabled, so nothing is
        // committed and the vault must be byte-for-byte untouched. Mistaking
        // the engine's own layout for a legacy one would reset the snapshot
        // here and lose every passkey.
        let mut cfg = RuntimeConfig::new(&path);
        cfg.onboard_pin = true;
        drop(Runtime::spawn(cfg, TestPlatform).expect("restart must succeed"));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            first,
            "a restart must not rewrite the vault"
        );
    }

    #[test]
    fn short_id_truncates() {
        assert_eq!(short_id(&[0xab, 0xcd, 0xef]), "abcdef");
        let full = [1u8; 32];
        assert_eq!(short_id(&full), "010101010101");
    }

    /// hidraw nodes of the virtual FIDO HID device that exist right now.
    #[cfg(target_os = "linux")]
    fn librepass_hidraw_nodes() -> usize {
        let Ok(entries) = std::fs::read_dir("/sys/class/hidraw") else {
            return 0;
        };
        entries
            .filter_map(Result::ok)
            .filter(|entry| {
                std::fs::read_to_string(entry.path().join("device/uevent"))
                    .map(|uevent| uevent.contains("HID_NAME=LibrePass Virtual Passkey"))
                    .unwrap_or(false)
            })
            .count()
    }

    fn answers(address: &str) -> bool {
        std::net::TcpStream::connect(address).is_ok()
    }

    /// Dropping the runtime stops its transports: the TCP bridge releases
    /// its port and the virtual FIDO HID device is withdrawn. They used to
    /// outlive the runtime until the process exited, so every runtime created
    /// in a process left another identical security key behind for the next
    /// one.
    #[test]
    fn dropping_the_runtime_stops_its_transports() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = RuntimeConfig::new(tmp.path().join("vault.dat"));
        cfg.tcp_addr = Some("127.0.0.1:0".to_string());
        cfg.hid = cfg!(target_os = "linux");
        // Without a usable /dev/uhid the device part is skipped, not failed.
        cfg.hid_optional = true;
        let nodes_before = librepass_hidraw_nodes();

        let runtime = Runtime::spawn(cfg, TestPlatform).expect("runtime must start");
        let address = runtime.tcp_addr().expect("tcp address").to_string();
        assert!(answers(&address), "the TCP bridge is not listening");
        let exposes_device = runtime.hid_backend().is_some();
        if exposes_device {
            // udev publishes the hidraw node a moment after the device exists.
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while librepass_hidraw_nodes() <= nodes_before && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(20));
            }
            assert!(
                librepass_hidraw_nodes() > nodes_before,
                "the virtual device has no hidraw node"
            );
        }

        drop(runtime);

        assert!(!answers(&address), "the TCP bridge kept listening");
        assert!(
            std::net::TcpListener::bind(&address).is_ok(),
            "the TCP port was not released"
        );
        if exposes_device {
            assert_eq!(
                librepass_hidraw_nodes(),
                nodes_before,
                "the virtual FIDO HID device was left behind"
            );
        }
    }
}
