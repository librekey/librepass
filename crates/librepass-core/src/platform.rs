//! Desktop implementation of the `librekey-core` [`Platform`] seam:
//! OS randomness, the prompt/event user-interaction model, and a configurable
//! presence policy.
//!
//! `librekey-core` tells the platform what it is waiting for via
//! [`Platform::set_prompt`] (`Prompt::Touch` for a physical confirmation,
//! `Prompt::Pin` for onboard PIN entry) and polls semantic [`UserEvent`]s via
//! [`Platform::poll_user`]. On a desktop the "touch button" becomes a terminal
//! confirmation (or an automatic approval in simulation mode).

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use librekey_core::platform::{Operation, Platform, Prompt, UserEvent};

/// How the software authenticator answers touch prompts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresenceMode {
    /// Automatically confirm: hands-free simulation and automated tests.
    Auto,
    /// Wait for the user to approve/cancel through a [`PresenceSignal`]
    /// (wired to a terminal prompt by the CLI or to a test thread).
    Interactive,
    /// Always decline (exercises the denial path).
    Deny,
}

const DECISION_NONE: u8 = 0;
const DECISION_CONFIRM: u8 = 1;
const DECISION_CANCEL: u8 = 2;

/// Shared "touch the authenticator" signal.
///
/// While the core waits for a touch confirmation, the signal becomes
/// *waiting* and carries a human-readable request description. A UI thread
/// (the CLI's stdin prompt, or a test) observes [`PresenceSignal::is_waiting`]
/// and calls [`PresenceSignal::approve`] or [`PresenceSignal::cancel`].
#[derive(Debug)]
pub struct PresenceSignal {
    waiting: AtomicBool,
    decision: AtomicU8,
    request: Mutex<String>,
}

impl Default for PresenceSignal {
    fn default() -> Self {
        Self::new()
    }
}

impl PresenceSignal {
    pub fn new() -> Self {
        Self {
            waiting: AtomicBool::new(false),
            decision: AtomicU8::new(DECISION_NONE),
            request: Mutex::new(String::new()),
        }
    }

    /// True while the authenticator is waiting for a user decision.
    pub fn is_waiting(&self) -> bool {
        self.waiting.load(Ordering::SeqCst)
    }

    /// Description of the current request (operation, RP, user).
    pub fn request_text(&self) -> String {
        self.request
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Approve the pending operation.
    pub fn approve(&self) {
        self.decision.store(DECISION_CONFIRM, Ordering::SeqCst);
    }

    /// Decline the pending operation.
    pub fn cancel(&self) {
        self.decision.store(DECISION_CANCEL, Ordering::SeqCst);
    }

    /// Drop any unconsumed decision and request.
    pub fn reset(&self) {
        self.decision.store(DECISION_NONE, Ordering::SeqCst);
        self.waiting.store(false, Ordering::SeqCst);
    }

    fn set_request(&self, text: String) {
        if let Ok(mut g) = self.request.lock() {
            *g = text;
        }
        self.waiting.store(true, Ordering::SeqCst);
    }

    fn clear_request(&self) {
        self.waiting.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self.request.lock() {
            g.clear();
        }
    }

    fn clear_decision(&self) {
        self.decision.store(DECISION_NONE, Ordering::SeqCst);
    }

    fn take_decision(&self) -> u8 {
        self.decision.swap(DECISION_NONE, Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptState {
    None,
    Touch,
    Pin,
}

/// Desktop platform: `getrandom` for randomness, configurable presence.
pub struct DesktopPlatform {
    mode: PresenceMode,
    signal: Arc<PresenceSignal>,
    prompt: PromptState,
}

impl DesktopPlatform {
    pub fn new(mode: PresenceMode) -> Self {
        Self {
            mode,
            signal: Arc::new(PresenceSignal::new()),
            prompt: PromptState::None,
        }
    }

    pub fn mode(&self) -> PresenceMode {
        self.mode
    }

    /// Shared signal used to approve/cancel operations in
    /// [`PresenceMode::Interactive`].
    pub fn signal(&self) -> Arc<PresenceSignal> {
        Arc::clone(&self.signal)
    }
}

fn describe_touch(
    operation: Operation,
    rp_id: Option<&str>,
    user_name: Option<&str>,
) -> String {
    let action = match operation {
        Operation::MakeCredential => "create a passkey",
        Operation::GetAssertion => "sign in",
        Operation::Reset => "reset the authenticator",
    };
    match (rp_id, user_name) {
        (Some(rp), Some(user)) => format!("{action} for {rp} (user: {user})"),
        (Some(rp), None) => format!("{action} for {rp}"),
        _ => action.to_string(),
    }
}

impl Platform for DesktopPlatform {
    fn fill_random(&mut self, out: &mut [u8]) {
        if getrandom::fill(out).is_err() {
            // getrandom only fails when the OS entropy source is unavailable;
            // there is no safe fallback for key material generation.
            panic!("librepass: operating system random number generator failed");
        }
    }

    fn set_prompt(&mut self, prompt: Prompt<'_>) {
        match prompt {
            Prompt::None => {
                self.prompt = PromptState::None;
                self.signal.clear_request();
            }
            Prompt::Touch {
                operation,
                rp_id,
                user_name,
                ..
            } => {
                self.prompt = PromptState::Touch;
                // A fresh prompt must never inherit a stale decision from an
                // earlier (e.g. timed-out) request.
                self.signal.clear_decision();
                self.signal.set_request(describe_touch(operation, rp_id, user_name));
            }
            Prompt::Pin { .. } => {
                // Onboard PIN entry is not exposed by the desktop simulator;
                // the authenticator runs in clientPIN mode (uv requests are
                // rejected with CTAP2_ERR_PIN_NOT_SET / PIN_REQUIRED).
                self.prompt = PromptState::Pin;
                self.signal.set_request("enter the authenticator PIN (not supported by this UI)".into());
            }
        }
    }

    fn poll_user(&mut self) -> UserEvent {
        match (self.mode, self.prompt) {
            (PresenceMode::Auto, PromptState::Touch) => UserEvent::Confirm,
            (PresenceMode::Deny, PromptState::Touch) => UserEvent::Deny,
            (PresenceMode::Interactive, PromptState::Touch) => match self.signal.take_decision() {
                DECISION_CONFIRM => UserEvent::Confirm,
                DECISION_CANCEL => UserEvent::Cancel,
                _ => UserEvent::None,
            },
            _ => UserEvent::None,
        }
    }
}

/// Spawn a background thread that turns terminal input into presence
/// decisions for `signal`: **Enter** approves, `no`/`n`/`cancel` declines.
/// On end-of-file no decisions are produced (operations time out).
pub fn spawn_stdin_presence(signal: Arc<PresenceSignal>) {
    std::thread::spawn(move || {
        use std::io::{BufRead, Write};
        let stdin = std::io::stdin();
        let mut lines = stdin.lock().lines();
        let mut eof = false;
        loop {
            if !eof && signal.is_waiting() {
                let request = signal.request_text();
                let request = if request.is_empty() {
                    "confirm the operation".to_string()
                } else {
                    request
                };
                let _ = write!(
                    std::io::stderr(),
                    "librepass: {} — press Enter to approve, or type 'no' + Enter to cancel: ",
                    request
                );
                let _ = std::io::stderr().flush();
                match lines.next() {
                    Some(Ok(line)) => {
                        let answer = line.trim().to_ascii_lowercase();
                        if answer == "no" || answer == "n" || answer == "cancel" {
                            signal.cancel();
                        } else {
                            signal.approve();
                        }
                        // Wait until the core has consumed the decision so the
                        // prompt is not printed twice for the same request.
                        for _ in 0..50 {
                            if !signal.is_waiting() {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                    Some(Err(_)) | None => {
                        eof = true;
                        let _ = writeln!(std::io::stderr());
                    }
                }
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    });
}