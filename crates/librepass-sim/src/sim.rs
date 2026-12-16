//! Simulator controller: runs the [`Device`] on a dedicated thread and
//! exchanges key state / screen snapshots / commands / events with the UI.
//!
//! ```text
//!  UI thread                          device thread
//!  ─────────                          ─────────────
//!  SharedBoard.key_down/up  ───────▶  SimPlatform::poll_at (keypad scan)
//!  SharedBoard.snapshot()   ◀───────  screen / ScreenState / LED / generation
//!  Sim::register/sign_in    ───────▶  webauthn::register / login (blocks while
//!  events_rx.try_recv()     ◀───────  the user answers prompts on the keypad)
//! ```
//!
//! Key state travels through atomics, so a blocking `webauthn::register`
//! call on the device thread still receives keypad events through the
//! platform's `poll_user`. Events (log lines, status snapshots) travel over
//! an mpsc channel.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use librepass_core::webauthn::{self, AssertionOptions, RegistrationOptions};
use librepass_core::{Device, Error, FileStorage};

use crate::board::display::DisplayBuffer;
use crate::board::{
    BoardSnapshot, Key, MenuAction, MsgTag, ScreenState, SharedBoard, SimPlatform, error_tag,
};

/// Severity of a simulator log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Ok,
    Err,
}

/// Events sent from the device thread to the UI.
#[derive(Debug)]
pub enum SimEvent {
    Log(LogLevel, String),
    Status(SimStatus),
}

/// Vault / authenticator summary shown in the console panel.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimStatus {
    pub cred_count: usize,
    pub resident_count: usize,
    pub pin_set: bool,
    pub uv_internal: bool,
    pub pin_retries: u8,
}

impl SimStatus {
    fn from_device(device: &Device<SimPlatform>) -> Self {
        let state = device.engine().state();
        let creds = &state.creds[..state.cred_count.min(state.creds.len())];
        Self {
            cred_count: state.cred_count,
            resident_count: creds.iter().filter(|c| c.is_resident()).count(),
            pin_set: state.pin_set,
            uv_internal: state.uv_internal(),
            pin_retries: state.pin_retries,
        }
    }
}

/// Settings for [`Sim::spawn`].
#[derive(Clone, Debug)]
pub struct SimConfig {
    pub vault_path: PathBuf,
    pub passphrase: Option<String>,
    /// Switch the vault to onboard PIN (`uv = true`, keypad PIN) mode.
    pub onboard_pin: bool,
    /// Optional `host:port` for the CTAPHID-over-TCP bridge.
    pub tcp_addr: Option<String>,
}

impl SimConfig {
    pub fn new(vault_path: impl Into<PathBuf>) -> Self {
        Self {
            vault_path: vault_path.into(),
            passphrase: None,
            onboard_pin: true,
            tcp_addr: None,
        }
    }
}

enum SimCommand {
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
}

/// UI-side handle of the simulated device.
pub struct Sim {
    shared: Arc<SharedBoard>,
    cmd_tx: Sender<SimCommand>,
    events_rx: Receiver<SimEvent>,
    vault_path: PathBuf,
}

fn lock_device(device: &Mutex<Device<SimPlatform>>) -> MutexGuard<'_, Device<SimPlatform>> {
    match device.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn log(tx: &Sender<SimEvent>, level: LogLevel, text: impl Into<String>) {
    let _ = tx.send(SimEvent::Log(level, text.into()));
}

fn short_id(bytes: &[u8]) -> String {
    let n = bytes.len().min(6);
    hex::encode(&bytes[..n])
}

fn start_change_pin(device: &mut Device<SimPlatform>, tx: &Sender<SimEvent>) {
    let now = device.now_ms();
    match device.engine_mut().start_change_pin(now) {
        Ok(()) => log(
            tx,
            LogLevel::Info,
            "Change PIN started — answer the prompts on the OLED with the keypad",
        ),
        Err(e) => {
            let tag = error_tag(e);
            device.engine_mut().platform_mut().show_message(tag, now);
            let (l1, l2) = tag.lines();
            log(
                tx,
                LogLevel::Err,
                format!("Change PIN refused: {l1} / {l2} ({e:?})"),
            );
        }
    }
}

fn run_command(device: &mut Device<SimPlatform>, cmd: SimCommand, tx: &Sender<SimEvent>) {
    match cmd {
        SimCommand::Register {
            rp,
            user,
            require_uv,
        } => {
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
            match webauthn::register(device, &opts) {
                Ok(reg) => log(
                    tx,
                    LogLevel::Ok,
                    format!(
                        "Passkey created for {rp} · user {user} · cred {}… · signCount {}",
                        short_id(&reg.credential_id),
                        reg.sign_count
                    ),
                ),
                Err(e) => log(tx, LogLevel::Err, format!("Registration failed: {e}")),
            }
        }
        SimCommand::SignIn { rp, require_uv } => {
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
            match webauthn::login(device, &opts) {
                Ok(a) => {
                    let user = a
                        .user_name
                        .clone()
                        .unwrap_or_else(|| "(resident)".to_string());
                    log(
                        tx,
                        LogLevel::Ok,
                        format!(
                            "Signed in to {rp} · user {user} · cred {}… · signCount {}",
                            short_id(&a.credential_id),
                            a.sign_count
                        ),
                    );
                }
                Err(e) => log(tx, LogLevel::Err, format!("Sign-in failed: {e}")),
            }
        }
        SimCommand::StartChangePin => start_change_pin(device, tx),
    }
}

fn publish_status(
    device: &Device<SimPlatform>,
    last: &mut Option<SimStatus>,
    tx: &Sender<SimEvent>,
) {
    let status = SimStatus::from_device(device);
    if last.as_ref() != Some(&status) {
        let _ = tx.send(SimEvent::Status(status.clone()));
        *last = Some(status);
    }
}

fn device_loop(
    device: Arc<Mutex<Device<SimPlatform>>>,
    cmd_rx: Receiver<SimCommand>,
    tx: Sender<SimEvent>,
) {
    let mut last_status: Option<SimStatus> = None;
    loop {
        // 1. Run queued operations (each blocks until the user answers or it
        //    completes; prompts are driven through the platform's shared keys).
        loop {
            match cmd_rx.try_recv() {
                Ok(cmd) => {
                    let mut dev = lock_device(&device);
                    run_command(&mut dev, cmd, &tx);
                    publish_status(&dev, &mut last_status, &tx);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }

        // 2. Advance the engine (keepalives/timeouts, prompt polling while an
        //    operation is waiting for the user) and idle-poll the board so the
        //    keypad menu and toast expiry keep working when idle.
        let mut dev = lock_device(&device);
        let _reports = dev.poll();
        if !dev.is_waiting_for_user() {
            dev.engine_mut().platform_mut().idle_poll();
        }

        // 3. Local "Change PIN" workflow finished?
        if let Some(res) = dev.engine_mut().take_change_pin_result() {
            match res {
                Ok(()) => log(&tx, LogLevel::Ok, "Onboard PIN updated"),
                Err(e) => log(&tx, LogLevel::Err, format!("PIN change failed: {e:?}")),
            }
        }

        // 4. Menu commands selected on the keypad.
        match dev.engine_mut().platform_mut().take_menu_action() {
            Some(MenuAction::ChangePin) => start_change_pin(&mut dev, &tx),
            Some(MenuAction::About) => {
                let now = dev.now_ms();
                dev.engine_mut()
                    .platform_mut()
                    .show_message(MsgTag::About, now);
                log(&tx, LogLevel::Info, "About screen shown on OLED");
            }
            _ => {}
        }

        publish_status(&dev, &mut last_status, &tx);
        drop(dev);
        thread::sleep(Duration::from_millis(4));
    }
}

impl Sim {
    /// Open the vault and start the device thread.
    ///
    /// The vault is opened (and decrypted) synchronously so passphrase
    /// errors surface before any window is shown.
    pub fn spawn(cfg: SimConfig) -> Result<Self, Error> {
        let storage = FileStorage::open(&cfg.vault_path, cfg.passphrase.as_deref())?;
        let shared = Arc::new(SharedBoard::new());
        let platform = SimPlatform::new(Arc::clone(&shared));
        let mut device = Device::from_storage(storage, platform);
        if cfg.onboard_pin && !device.engine().state().uv_internal() {
            device
                .engine_mut()
                .set_uv_mode(true)
                .map_err(|e| Error::Protocol(format!("cannot enable onboard PIN mode: {e:?}")))?;
        }
        let device = Arc::new(Mutex::new(device));

        let (cmd_tx, cmd_rx) = channel();
        let (events_tx, events_rx) = channel();

        // Initial status snapshot for the console panel.
        {
            let dev = lock_device(&device);
            let _ = events_tx.send(SimEvent::Status(SimStatus::from_device(&dev)));
            let st = SimStatus::from_device(&dev);
            let _ = events_tx.send(SimEvent::Log(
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

        if let Some(addr) = &cfg.tcp_addr {
            let listener = librepass_core::transport::tcp::bind(addr)?;
            let local = listener
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| addr.clone());
            let shutdown = Arc::new(AtomicBool::new(false));
            let dev = Arc::clone(&device);
            thread::Builder::new()
                .name("librepass-sim-tcp".into())
                .spawn(move || {
                    let _ = librepass_core::transport::tcp::serve(dev, listener, shutdown);
                })
                .map_err(|e| Error::Protocol(format!("cannot spawn TCP bridge thread: {e}")))?;
            let _ = events_tx.send(SimEvent::Log(
                LogLevel::Info,
                format!("CTAPHID-over-TCP bridge listening on {local}"),
            ));
        }

        thread::Builder::new()
            .name("librepass-sim-device".into())
            .spawn(move || device_loop(device, cmd_rx, events_tx))
            .map_err(|e| Error::Protocol(format!("cannot spawn device thread: {e}")))?;

        Ok(Self {
            shared,
            cmd_tx,
            events_rx,
            vault_path: cfg.vault_path,
        })
    }

    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }

    // ---- keypad input (from the UI or tests) -----------------------------

    pub fn key_down(&self, key: Key) {
        self.shared.key_down(key);
    }

    pub fn key_up(&self, key: Key) {
        self.shared.key_up(key);
    }

    pub fn release_all(&self) {
        self.shared.release_all();
    }

    /// Press `key` for a moment and release it (convenience for tests).
    pub fn tap(&self, key: Key) {
        self.key_down(key);
        thread::sleep(Duration::from_millis(45));
        self.key_up(key);
        thread::sleep(Duration::from_millis(45));
    }

    /// Hold `key` for at least `ms` milliseconds, then release.
    pub fn hold(&self, key: Key, ms: u64) {
        self.key_down(key);
        thread::sleep(Duration::from_millis(ms));
        self.key_up(key);
        thread::sleep(Duration::from_millis(45));
    }

    /// Tap a sequence of characters (`0-9`, `*`, `#`).
    pub fn type_keys(&self, keys: &str) {
        for c in keys.chars() {
            if let Some(k) = Key::from_char(c) {
                self.tap(k);
            }
        }
    }

    // ---- operations -------------------------------------------------------

    pub fn register(&self, rp: &str, user: &str, require_uv: bool) {
        let _ = self.cmd_tx.send(SimCommand::Register {
            rp: rp.to_string(),
            user: user.to_string(),
            require_uv,
        });
    }

    pub fn sign_in(&self, rp: &str, require_uv: bool) {
        let _ = self.cmd_tx.send(SimCommand::SignIn {
            rp: rp.to_string(),
            require_uv,
        });
    }

    pub fn change_pin(&self) {
        let _ = self.cmd_tx.send(SimCommand::StartChangePin);
    }

    // ---- state observation -----------------------------------------------

    pub fn snapshot(&self) -> BoardSnapshot {
        self.shared.snapshot()
    }

    pub fn screen(&self) -> (u32, DisplayBuffer) {
        let snap = self.shared.snapshot();
        (snap.generation, snap.screen)
    }

    pub fn state(&self) -> ScreenState {
        self.shared.snapshot().state
    }

    pub fn try_recv_event(&self) -> Option<SimEvent> {
        self.events_rx.try_recv().ok()
    }

    /// Blocking receive of the next event (used by tests).
    pub fn recv_event_timeout(&self, timeout: Duration) -> Option<SimEvent> {
        self.events_rx.recv_timeout(timeout).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_id_truncates() {
        assert_eq!(short_id(&[0xab, 0xcd, 0xef]), "abcdef");
        let full = [1u8; 32];
        assert_eq!(short_id(&full), "010101010101");
    }
}
