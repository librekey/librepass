//! Answering the virtual device's keypad prompts while the browser waits.
//!
//! Chrome sends a CTAP2 request, the authenticator asks for a PIN and/or
//! touch on its own screen, and the test plays the person holding the key:
//! PIN digits followed by `#`, then `#` to confirm or `*` to decline.
//!
//! Nothing here assumes that a key press reaches the device. A key is down
//! for 45 ms and the device thread samples the keypad every 4 ms, but on a
//! loaded machine (a build running next to the test, a slow CI runner) the
//! device thread may not get a single sample inside that window and the
//! press is lost. So every key is pressed until the screen shows that the
//! device took it.

use std::time::{Duration, Instant};

use librepass_sim::board::{Key, ScreenState};
use librepass_sim::sim::Sim;

/// PIN given to the device the first time it asks for one.
pub const PIN: &str = "1234";

/// How long one press is given to reach the device before it is repeated.
const PRESS_SETTLE: Duration = Duration::from_millis(400);

/// Presses per key before the test gives up on it.
const PRESS_ATTEMPTS: u32 = 8;

/// How long the core may take to move on after a PIN was submitted. Storing
/// a new PIN re-encrypts the vault, which takes a while in a debug build.
const SUBMIT_TIMEOUT: Duration = Duration::from_secs(15);

/// What the "user" does when the device asks for touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Touch {
    /// Press `#`: confirm.
    Approve,
    /// Press `*`: decline.
    Deny,
}

impl Touch {
    fn key(self) -> Key {
        match self {
            Touch::Approve => Key::KHash,
            Touch::Deny => Key::KStar,
        }
    }

    fn answer(self) -> &'static str {
        match self {
            Touch::Approve => "# (confirm)",
            Touch::Deny => "* (decline)",
        }
    }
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

/// Digits the device shows as entered on a PIN prompt.
fn entered_digits(state: &ScreenState) -> Option<usize> {
    match state {
        ScreenState::Pin { len, .. } => Some(*len),
        _ => None,
    }
}

/// The signature this PIN prompt has right after `#` was pressed: the entry
/// is cleared, but the core is still processing it and the next prompt is
/// not up yet. That moment is not proof that the submit was taken — it only
/// means it is under way — and typing at it would answer a prompt that is
/// about to be replaced.
fn submitted_signature(state: &ScreenState) -> Option<String> {
    match state {
        ScreenState::Pin {
            purpose, notice, ..
        } => Some(format!("pin:{purpose:?}:0:{notice:?}")),
        _ => None,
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

/// Press `key` until `done` holds for the screen, pressing it again whenever
/// the device did not take it. Returns the screen that satisfied `done`.
fn press_until(
    sim: &Sim,
    key: Key,
    done: impl Fn(&ScreenState) -> bool,
) -> Result<ScreenState, String> {
    let mut state = sim.state();
    for _ in 0..PRESS_ATTEMPTS {
        sim.tap(key);
        let settle = Instant::now() + PRESS_SETTLE;
        loop {
            state = sim.state();
            if done(&state) {
                return Ok(state);
            }
            if Instant::now() >= settle {
                break;
            }
            sleep(5);
        }
    }
    Err(format!(
        "the device did not take `{}` after {PRESS_ATTEMPTS} presses; last screen: {}",
        key.as_char(),
        describe(&state)
    ))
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
/// (nothing to answer right now). A returned step means the device has
/// consumed the answer, so the same prompt is never answered twice.
pub fn answer_one(sim: &Sim, touch: Touch) -> Result<Option<Step>, String> {
    let state = sim.state();
    let step = match &state {
        ScreenState::Idle => return Ok(None),
        ScreenState::Pin { .. } => {
            // One digit at a time, each one confirmed by the digit count
            // before the next is typed: a digit lost on the way would submit
            // a different PIN.
            let before = entered_digits(&state).unwrap_or(0);
            for (typed, ch) in PIN.chars().enumerate() {
                let key = Key::from_char(ch).expect("PIN consists of keypad characters");
                press_until(sim, key, |s| entered_digits(s) == Some(before + typed + 1))?;
            }
            // `#` submits. It is pressed again only while the prompt still
            // shows the digits — the device has not taken the submit at all.
            // Once it has, the same prompt comes back cleared (see
            // `submitted_signature`) and the key must not be pressed again:
            // a late extra `#` would land on whatever prompt comes next and
            // answer that one instead.
            let entered = signature(&sim.state());
            press_until(sim, Key::KHash, |s| signature(s) != entered)?;
            if let Some(cleared) = submitted_signature(&state) {
                let deadline = Instant::now() + SUBMIT_TIMEOUT;
                while signature(&sim.state()) == cleared {
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "the device kept showing `{}` for {SUBMIT_TIMEOUT:?} after the submit",
                            describe(&sim.state())
                        ));
                    }
                    sleep(5);
                }
            }
            Step {
                prompt: format!("PIN {}", describe(&state)),
                answer: format!("type {PIN}, #"),
            }
        }
        ScreenState::Touch { .. } => {
            let asked = signature(&state);
            press_until(sim, touch.key(), |s| signature(s) != asked)?;
            Step {
                prompt: describe(&state),
                answer: touch.answer().into(),
            }
        }
        ScreenState::Message { line1, line2 } => {
            wait_for_change(sim, &signature(&state), Duration::from_secs(5))?;
            Step {
                prompt: format!("message {line1} {line2}"),
                answer: "wait for it to disappear".into(),
            }
        }
        // The settings menu only opens on a long press of `#`; the test never holds keys.
        ScreenState::Menu { .. } => {
            return Err(format!("unexpected settings menu: {}", state.summary()));
        }
    };
    Ok(Some(step))
}
