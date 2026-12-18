//! Desktop implementation of the `librekey-core` [`Platform`] seam:
//! OS randomness, the prompt/event user-interaction model, and a configurable
//! presence policy.
//!
//! `librekey-core` tells the platform what it is waiting for via
//! [`PromptSink::set_prompt`] (`Prompt::Touch` for a physical confirmation,
//! `Prompt::Pin` for onboard PIN entry) and polls semantic [`UserEvent`]s via
//! [`UserInput::poll_user`]. On a desktop the "touch button" becomes a terminal
//! confirmation (or an automatic approval in simulation mode).

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use librekey_core::platform::{
    Operation, PinBuffer, PinInput, PinPurpose, Prompt, PromptSink, Rng, UiPlatform, UserEvent,
    UserInput,
};

/// Onboard PIN prompt currently shown by the authenticator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinRequest {
    pub purpose: PinPurpose,
    /// Remaining PIN retries (only meaningful for [`PinPurpose::Verify`]).
    pub retries_left: u8,
    pub min_len: u8,
    pub max_len: u8,
}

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
    pin_request: Mutex<Option<PinRequest>>,
    pin_input: Mutex<Option<PinInput>>,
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
            pin_request: Mutex::new(None),
            pin_input: Mutex::new(None),
        }
    }

    /// True while the authenticator is waiting for a user decision.
    pub fn is_waiting(&self) -> bool {
        self.waiting.load(Ordering::SeqCst)
    }

    /// Description of the current request (operation, RP, user).
    pub fn request_text(&self) -> String {
        self.request.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Approve the pending operation.
    pub fn approve(&self) {
        self.decision.store(DECISION_CONFIRM, Ordering::SeqCst);
    }

    /// Decline the pending operation.
    pub fn cancel(&self) {
        self.decision.store(DECISION_CANCEL, Ordering::SeqCst);
    }

    /// Drop any unconsumed decision, request and pending PIN input.
    pub fn reset(&self) {
        self.decision.store(DECISION_NONE, Ordering::SeqCst);
        self.waiting.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self.pin_request.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.pin_input.lock() {
            *g = None;
        }
    }

    /// The onboard PIN prompt the authenticator is waiting for, if any.
    pub fn pin_request(&self) -> Option<PinRequest> {
        *self.pin_request.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// True while the authenticator is waiting for onboard PIN entry.
    pub fn pin_waiting(&self) -> bool {
        self.pin_request().is_some()
    }

    /// Answer the pending PIN prompt with `pin`. Returns `false` (and leaves
    /// the prompt pending) when the PIN exceeds the 63-byte buffer.
    pub fn submit_pin(&self, pin: &[u8]) -> bool {
        match PinBuffer::new(pin) {
            Some(buf) => {
                *self.pin_input.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(PinInput::Entered(buf));
                true
            }
            None => false,
        }
    }

    /// Cancel the pending PIN prompt.
    pub fn cancel_pin(&self) {
        *self.pin_input.lock().unwrap_or_else(|e| e.into_inner()) = Some(PinInput::Cancel);
    }

    fn set_pin_request(&self, request: PinRequest) {
        if let Ok(mut g) = self.pin_request.lock() {
            *g = Some(request);
        }
    }

    fn clear_pin_request(&self) {
        if let Ok(mut g) = self.pin_request.lock() {
            *g = None;
        }
    }

    fn clear_pin_input(&self) {
        if let Ok(mut g) = self.pin_input.lock() {
            *g = None;
        }
    }

    fn take_pin_input(&self) -> Option<PinInput> {
        self.pin_input
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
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

fn describe_touch(operation: Operation, rp_id: Option<&str>, user_name: Option<&str>) -> String {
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

impl Rng for DesktopPlatform {
    fn fill_random(&mut self, out: &mut [u8]) {
        if getrandom::fill(out).is_err() {
            // getrandom only fails when the OS entropy source is unavailable;
            // there is no safe fallback for key material generation.
            panic!("librepass: operating system random number generator failed");
        }
    }
}

impl PromptSink for DesktopPlatform {
    fn set_prompt(&mut self, prompt: Prompt<'_>) {
        match prompt {
            Prompt::None => {
                self.prompt = PromptState::None;
                self.signal.clear_request();
                self.signal.clear_pin_request();
                self.signal.clear_pin_input();
            }
            Prompt::Touch {
                operation,
                rp_id,
                user_name,
                ..
            } => {
                self.prompt = PromptState::Touch;
                self.signal.clear_pin_request();
                // A fresh prompt must never inherit a stale decision from an
                // earlier (e.g. timed-out) request.
                self.signal.clear_decision();
                self.signal
                    .set_request(describe_touch(operation, rp_id, user_name));
            }
            Prompt::Pin {
                purpose,
                retries_left,
                min_len,
                max_len,
                ..
            } => {
                // Onboard PIN entry: the UI/CLI observes
                // `PresenceSignal::pin_request` and answers with
                // `submit_pin` / `cancel_pin`.
                self.prompt = PromptState::Pin;
                self.signal.clear_request();
                self.signal.clear_pin_input();
                self.signal.set_pin_request(PinRequest {
                    purpose,
                    retries_left,
                    min_len,
                    max_len,
                });
            }
        }
    }
}

impl UserInput for DesktopPlatform {
    fn poll_user(&mut self) -> UserEvent {
        match (self.mode, self.prompt) {
            (PresenceMode::Auto, PromptState::Touch) => UserEvent::Confirm,
            (PresenceMode::Deny, PromptState::Touch) => UserEvent::Deny,
            (PresenceMode::Interactive, PromptState::Touch) => match self.signal.take_decision() {
                DECISION_CONFIRM => UserEvent::Confirm,
                DECISION_CANCEL => UserEvent::Cancel,
                _ => UserEvent::None,
            },
            // PIN prompts are answered the same way regardless of the touch
            // presence mode: only an explicit submit/cancel produces an event.
            (_, PromptState::Pin) => match self.signal.take_pin_input() {
                Some(PinInput::Entered(buf)) => UserEvent::Pin(PinInput::Entered(buf)),
                Some(PinInput::Cancel) => UserEvent::Pin(PinInput::Cancel),
                None => UserEvent::None,
            },
            _ => UserEvent::None,
        }
    }
}

/// `DesktopPlatform` keeps the default transport mask and clock; everything
/// it customises lives in [`PromptSink`] and [`UserInput`].
impl UiPlatform for DesktopPlatform {
    /// The product GUI shows every touch prompt (including a pending
    /// `authenticatorReset`) in a window, so it counts as a display. Without
    /// one the core only accepts a reset during the first seconds after
    /// start-up (CTAP 2.1 §6.6).
    fn has_display(&self) -> bool {
        true
    }
}

/// Spawn a background thread that turns terminal input into presence
/// decisions for `signal`: **Enter** approves, `no`/`n`/`cancel` declines.
/// On end-of-file no decisions are produced (operations time out).
///
/// The stdin lock is only held for the duration of one read so that a PIN
/// responder thread can share the terminal for `Prompt::Pin`.
pub fn spawn_stdin_presence(signal: Arc<PresenceSignal>) {
    std::thread::spawn(move || {
        use std::io::{BufRead, Write};
        let mut eof = false;
        loop {
            // While an onboard PIN prompt is pending its own responder owns
            // stdin; reading here too would race for the same terminal line.
            if !eof && signal.is_waiting() && !signal.pin_waiting() {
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
                let mut line = String::new();
                let read = {
                    let stdin = std::io::stdin();
                    let mut lock = stdin.lock();
                    lock.read_line(&mut line)
                };
                match read {
                    Ok(0) | Err(_) => {
                        eof = true;
                        let _ = writeln!(std::io::stderr());
                    }
                    Ok(_) => {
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
                }
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    });
}
