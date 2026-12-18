//! Answering the virtual device's keypad prompts while the browser waits.
//!
//! Chrome sends a CTAP2 request, the authenticator asks for a PIN and/or
//! touch on its own screen, and the test plays the person holding the key:
//! PIN digits followed by `#`, then `#` to confirm or `*` to decline.

use std::time::{Duration, Instant};

use librepass_sim::board::{Key, ScreenState};
use librepass_sim::sim::Sim;

/// PIN given to the device the first time it asks for one.
pub const PIN: &str = "1234";

/// What the "user" does when the device asks for touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Touch {
    /// Press `#`: confirm.
    Approve,
    /// Press `*`: decline.
    Deny,
}

/// One line of what the device showed and how it was answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub prompt: String,
    pub answer: String,
}

/// A compact picture of the screen that changes whenever the prompt or the
/// number of entered digits changes, but not on LED or toast animation.
fn signature(state: &ScreenState) -> String {
    match state {
        ScreenState::Idle => "idle".into(),
        ScreenState::Menu { index } => format!("menu:{index}"),
        ScreenState::Touch { line1, line2 } => format!("touch:{line1}|{line2}"),
        ScreenState::Pin {
            purpose,
            len,
            notice,
            ..
        } => format!("pin:{purpose:?}:{len}:{notice:?}"),
        ScreenState::Message { line1, line2 } => format!("message:{line1}|{line2}"),
    }
}

fn describe(state: &ScreenState) -> String {
    match state {
        ScreenState::Touch { line1, line2 } if line2.is_empty() => line1.clone(),
        other => other.summary(),
    }
}

fn sleep(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

/// Block until the screen differs from `previous`.
fn wait_for_change(sim: &Sim, previous: &str, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        let state = sim.state();
        if signature(&state) != previous {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "the device kept showing `{}` for {timeout:?}",
                describe(&state)
            ));
        }
        sleep(5);
    }
}

/// Answer whichever prompt is on screen. `Ok(None)` when the device is idle
/// (nothing to answer right now).
pub fn answer_one(sim: &Sim, touch: Touch) -> Result<Option<Step>, String> {
    let state = sim.state();
    let step = match &state {
        ScreenState::Idle => return Ok(None),
        ScreenState::Pin { .. } => {
            let step = Step {
                prompt: format!("PIN {}", describe(&state)),
                answer: format!("type {PIN}, #"),
            };
            sim.type_keys(PIN);
            sim.tap(Key::KHash);
            step
        }
        ScreenState::Touch { .. } => {
            let step = Step {
                prompt: describe(&state),
                answer: match touch {
                    Touch::Approve => "# (confirm)".into(),
                    Touch::Deny => "* (decline)".into(),
                },
            };
            sim.tap(match touch {
                Touch::Approve => Key::KHash,
                Touch::Deny => Key::KStar,
            });
            step
        }
        ScreenState::Message { line1, line2 } => Step {
            prompt: format!("message {line1} {line2}"),
            answer: "wait for it to disappear".into(),
        },
        // The settings menu only opens on a long press of `#`; the test never holds keys.
        ScreenState::Menu { .. } => {
            return Err(format!("unexpected settings menu: {}", state.summary()));
        }
    };
    // Do not answer the same prompt twice: wait until it has been consumed.
    wait_for_change(sim, &signature(&state), Duration::from_secs(5))?;
    Ok(Some(step))
}
