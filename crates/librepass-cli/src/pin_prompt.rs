//! Terminal responder for onboard PIN prompts (`Prompt::Pin`).
//!
//! The authenticator (via `DesktopPlatform`) publishes a [`PinRequest`] on the
//! shared `PresenceSignal` while it waits for PIN entry. This module answers
//! those prompts either from a fixed PIN (`--pin` / `LIBREPASS_PIN`, for
//! non-interactive runs and tests) or by asking on the terminal (hidden input
//! when stdin is a TTY).

use std::io::{BufRead, IsTerminal, Write};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use librekey_core::platform::PinPurpose;
use librepass_core::platform::{PinRequest, PresenceSignal};

/// How onboard PIN prompts are answered.
pub enum PinAnswerer {
    /// Ask on stderr/stdin; an empty line or `cancel` aborts the prompt.
    Prompt,
    /// Always answer with this PIN (covers `SetFirst` + `ConfirmNew`).
    Fixed(String),
}

fn describe(request: &PinRequest) -> String {
    match request.purpose {
        PinPurpose::SetFirst => format!(
            "choose an onboard PIN ({}–{} bytes): ",
            request.min_len, request.max_len
        ),
        PinPurpose::ConfirmNew => "repeat the new PIN: ".to_string(),
        PinPurpose::Verify => format!("onboard PIN ({} tries left): ", request.retries_left),
        PinPurpose::ChangeOld => "current onboard PIN: ".to_string(),
        PinPurpose::ChangeNew => format!(
            "new onboard PIN ({}–{} bytes): ",
            request.min_len, request.max_len
        ),
        PinPurpose::ChangeNewConfirm => "repeat the new PIN: ".to_string(),
    }
}

/// Spawn the background responder thread; it exits with the process.
pub fn spawn_pin_responder(signal: Arc<PresenceSignal>, answerer: PinAnswerer) {
    let _ = thread::Builder::new()
        .name("librepass-pin".into())
        .spawn(move || {
            let mut handled: Option<PinRequest> = None;
            loop {
                let Some(request) = signal.pin_request() else {
                    handled = None;
                    thread::sleep(Duration::from_millis(10));
                    continue;
                };
                if handled == Some(request) {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                handled = Some(request);
                match &answerer {
                    PinAnswerer::Fixed(pin) => {
                        if !signal.submit_pin(pin.as_bytes()) {
                            eprintln!(
                                "librepass: the configured PIN is longer than 63 bytes; cancelling"
                            );
                            signal.cancel_pin();
                        }
                    }
                    PinAnswerer::Prompt => {
                        eprint!("librepass: {}", describe(&request));
                        let _ = std::io::stderr().flush();
                        let input = if std::io::stdin().is_terminal() {
                            rpassword::read_password().ok()
                        } else {
                            let mut line = String::new();
                            let read = std::io::stdin().lock().read_line(&mut line);
                            match read {
                                Ok(0) | Err(_) => None,
                                Ok(_) => Some(line.trim_end_matches(['\r', '\n']).to_string()),
                            }
                        };
                        match input {
                            Some(pin) if !pin.is_empty() && !pin.eq_ignore_ascii_case("cancel") => {
                                if !signal.submit_pin(pin.as_bytes()) {
                                    eprintln!("librepass: PIN too long; cancelling");
                                    signal.cancel_pin();
                                }
                            }
                            _ => signal.cancel_pin(),
                        }
                    }
                }
                // Give the authenticator a tick to consume the answer before
                // reacting to the same request again.
                thread::sleep(Duration::from_millis(10));
            }
        });
}
