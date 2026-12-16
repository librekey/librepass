//! Simulator controller: a thin wrapper around [`librepass_runtime::Runtime`]
//! wired to the board platform (virtual 4x3 keypad + 128x64 OLED).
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
//! The generic device loop, WebAuthn ceremonies, vault persistence and host
//! transports live in `librepass-runtime`; this module adds the board-specific
//! keypad / framebuffer plumbing.

use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use librepass_core::Error;

use crate::board::{BoardSnapshot, DisplayBuffer, Key, ScreenState, SharedBoard, SimPlatform};

pub use librepass_runtime::{
    AssertionOutcome, CeremonyKind, CeremonyResult, CredentialRow, LogLevel, RegistrationOutcome,
    RuntimeConfig, RuntimeEvent, RuntimeStatus, VerifiedInfo,
};

/// Configuration for [`Sim::spawn`] (alias of the runtime config).
pub type SimConfig = RuntimeConfig;
/// Events sent from the device thread to the simulator UI.
pub type SimEvent = RuntimeEvent;
/// Vault / authenticator summary shown in the console panel.
pub type SimStatus = RuntimeStatus;

/// Simulator handle: runtime + shared board state.
pub struct Sim {
    inner: librepass_runtime::Runtime<SimPlatform>,
    shared: Arc<SharedBoard>,
}

impl Sim {
    /// Open the vault and start the device thread with the board platform.
    ///
    /// The vault is opened (and decrypted) synchronously so passphrase
    /// errors surface before any window is shown.
    pub fn spawn(cfg: SimConfig) -> Result<Self, Error> {
        let shared = Arc::new(SharedBoard::new());
        let platform = SimPlatform::new(Arc::clone(&shared));
        let inner = librepass_runtime::Runtime::spawn(cfg, platform)?;
        Ok(Self { inner, shared })
    }

    pub fn vault_path(&self) -> &Path {
        self.inner.vault_path()
    }

    /// Backend name of the virtual FIDO HID device if it was exposed
    /// (`Some("linux-uhid")` on Linux), otherwise `None`.
    pub fn hid_backend(&self) -> Option<&'static str> {
        self.inner.hid_backend()
    }

    /// Local `host:port` of the CTAPHID-over-TCP bridge if it is running.
    pub fn tcp_addr(&self) -> Option<&str> {
        self.inner.tcp_addr()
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
        self.inner.register(rp, user, require_uv);
    }

    pub fn sign_in(&self, rp: &str, require_uv: bool) {
        self.inner.sign_in(rp, require_uv);
    }

    pub fn change_pin(&self) {
        self.inner.change_pin();
    }

    /// Delete one passkey from the vault (RP-side "remove passkey").
    pub fn remove_credential(&self, credential_id: &[u8]) {
        self.inner.remove_credential(credential_id);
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
        self.inner.try_recv_event()
    }

    /// Blocking receive of the next event (used by tests).
    pub fn recv_event_timeout(&self, timeout: Duration) -> Option<SimEvent> {
        self.inner.recv_event_timeout(timeout)
    }
}
