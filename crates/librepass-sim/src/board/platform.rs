//! Host port of LibreKey's CH32V203 board platform: a 4x3 keypad and a
//! 128x64 SSD1306 screen implementing the `librekey-core` [`Platform`] seam.
//!
//! Unlike the firmware (`firmware/ch32v203/src/board.rs`), there is no
//! hardware here:
//!
//! * the raw 12-bit keypad mask lives in a shared [`SharedBoard`] that the
//!   GPUI thread writes (`key_down` / `key_up`) and the device thread reads;
//! * the rendered [`DisplayBuffer`], the structured [`ScreenState`] and the
//!   status LED code are published back into the same [`SharedBoard`] after
//!   every state change so the UI can paint the virtual OLED;
//! * there are no separate confirm/cancel buttons — the phone keypad alone
//!   drives everything (`#` confirm / select / submit, `*` deny / back /
//!   backspace, long `#` opens the menu or cancels, long `*` clears the PIN).
//!
//! Controls:
//! * Idle: long-press `#` opens the settings menu (`Change PIN`, `About`,
//!   `Back`). In the menu `2`/`8` move, `#` selects, `*` back.
//! * Touch prompt: `#` = Confirm, `*` = Deny.
//! * PIN prompt: digits append, `*` backspace, `#` submit, long `*` clear,
//!   long `#` cancel.

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use librekey_core::error::CtapError;
use librekey_core::platform::{
    Operation, PinBuffer, PinInput, PinPurpose, Prompt, PromptSink, Rng, TransportId, UiPlatform,
    UserEvent, UserInput,
};
use librekey_core::ui::{self, LedMode, UiProfile, UiView};
use librepass_runtime::{DevicePlatform, HostEvent, LogLevel};

use super::display::{
    DisplayBuffer, PinNotice, render_idle, render_menu, render_message, render_pin, render_touch,
};
use super::keypad::{Key, KeyEvent, KeypadScanner};
use super::menu::{Menu, MenuAction};
use super::pin_entry::{PinAction, PinEntry};

/// How long a transient status message (toast) stays on screen.
pub const MESSAGE_MS: u64 = 2_000;
const RP_MAX: usize = 32;
const USER_MAX: usize = 16;

/// Structured description of what the OLED is showing. Published next to the
/// framebuffer so the console panel (and tests) can reason about the screen
/// without OCR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScreenState {
    Idle,
    Menu {
        index: u8,
    },
    Touch {
        line1: String,
        line2: String,
    },
    Pin {
        purpose: PinPurpose,
        title: String,
        sub: String,
        len: usize,
        notice: PinNotice,
    },
    Message {
        line1: String,
        line2: String,
    },
}

impl ScreenState {
    /// One-line human summary for the console status row.
    pub fn summary(&self) -> String {
        match self {
            ScreenState::Idle => "idle".into(),
            ScreenState::Menu { index } => format!("settings menu (item {})", index + 1),
            ScreenState::Touch { line1, line2 } => {
                if line2.is_empty() {
                    line1.clone()
                } else {
                    format!("{line1} — {line2}")
                }
            }
            ScreenState::Pin {
                purpose,
                title,
                len,
                notice,
                ..
            } => {
                let tail = match notice {
                    PinNotice::None => "",
                    PinNotice::TooShort => " (min 4 digits)",
                };
                format!(
                    "{title} [{}] · {len} digit(s){tail}",
                    purpose_name(*purpose)
                )
            }
            ScreenState::Message { line1, line2 } => format!("{line1} — {line2}"),
        }
    }
}

/// Human label for a PIN prompt purpose.
pub fn purpose_name(purpose: PinPurpose) -> &'static str {
    match purpose {
        PinPurpose::SetFirst => "new PIN",
        PinPurpose::ConfirmNew | PinPurpose::ChangeNewConfirm => "repeat PIN",
        PinPurpose::Verify => "enter PIN",
        PinPurpose::ChangeOld => "old PIN",
        PinPurpose::ChangeNew => "new PIN",
    }
}

/// Snapshot of everything the UI needs to paint the device.
#[derive(Clone)]
pub struct BoardSnapshot {
    /// Bumped on every published change.
    pub generation: u32,
    pub screen: DisplayBuffer,
    pub state: ScreenState,
    /// 0 = off, 1 = solid, 2 = slow blink, 3 = fast blink.
    pub led: u8,
}

struct Published {
    generation: u32,
    screen: DisplayBuffer,
    state: ScreenState,
    led: u8,
}

/// Shared state between the UI thread and the device thread.
///
/// Keys go one way (UI -> device, as a raw 12-bit active mask), the rendered
/// screen / state / LED go the other way (device -> UI).
pub struct SharedBoard {
    keys: AtomicU16,
    published: Mutex<Published>,
}

impl Default for SharedBoard {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedBoard {
    pub fn new() -> Self {
        Self {
            keys: AtomicU16::new(0),
            published: Mutex::new(Published {
                generation: 0,
                screen: {
                    let mut fb = DisplayBuffer::new();
                    render_idle(&mut fb);
                    fb
                },
                state: ScreenState::Idle,
                led: 0,
            }),
        }
    }

    /// Close a key contact (as the keypad matrix would when pressed).
    pub fn key_down(&self, key: Key) {
        self.keys.fetch_or(key.bit(), Ordering::Relaxed);
    }

    /// Open a key contact.
    pub fn key_up(&self, key: Key) {
        self.keys.fetch_and(!key.bit(), Ordering::Relaxed);
    }

    /// Release every key (e.g. when the window loses focus).
    pub fn release_all(&self) {
        self.keys.store(0, Ordering::Relaxed);
    }

    /// Raw 12-bit active mask (`bit = row * 3 + col`).
    pub fn raw_keys(&self) -> u16 {
        self.keys.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> BoardSnapshot {
        let p = match self.published.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        BoardSnapshot {
            generation: p.generation,
            screen: p.screen.clone(),
            state: p.state.clone(),
            led: p.led,
        }
    }
}

/// Owned copy of the core prompt so the platform can render without holding
/// borrows into the engine.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnedPrompt {
    None,
    Touch {
        operation: Operation,
        rp_id: [u8; RP_MAX],
        rp_len: u8,
        user: [u8; USER_MAX],
        user_len: u8,
        transport: TransportId,
    },
    Pin {
        purpose: PinPurpose,
        retries_left: u8,
        min_len: u8,
        max_len: u8,
        transport: TransportId,
    },
}

/// Transient status toast.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MsgTag {
    PinUpdated,
    PinFailed,
    PinNotSet,
    PinBlocked,
    Busy,
    About,
}

impl MsgTag {
    pub fn lines(self) -> (&'static str, &'static str) {
        match self {
            MsgTag::PinUpdated => ("PIN UPDATED", "Press any key"),
            MsgTag::PinFailed => ("PIN CHANGE", "FAILED"),
            MsgTag::PinNotSet => ("NO PIN SET", "Register + UV"),
            MsgTag::PinBlocked => ("PIN BLOCKED", "Reset device"),
            MsgTag::Busy => ("BUSY", "Try again"),
            MsgTag::About => ("LibrePass", "Passkey Sim 0.1"),
        }
    }
}

/// Map a CTAP error from a local PIN change to a toast.
pub fn error_tag(e: CtapError) -> MsgTag {
    match e {
        CtapError::PinBlocked => MsgTag::PinBlocked,
        CtapError::PinNotSet => MsgTag::PinNotSet,
        CtapError::OperationPending => MsgTag::Busy,
        _ => MsgTag::PinFailed,
    }
}

#[derive(Clone, Copy)]
struct Message {
    tag: MsgTag,
    until_ms: u64,
}

fn copy_str<const N: usize>(dst: &mut [u8; N], src: Option<&str>) -> u8 {
    let mut n = 0usize;
    if let Some(s) = src {
        for ch in s.chars() {
            let mut tmp = [0u8; 4];
            let enc = ch.encode_utf8(&mut tmp).as_bytes();
            if n + enc.len() > N {
                break;
            }
            dst[n..n + enc.len()].copy_from_slice(enc);
            n += enc.len();
        }
    }
    n as u8
}

fn split_event(ev: KeyEvent) -> (Key, bool) {
    match ev {
        KeyEvent::Pressed(k) => (k, false),
        KeyEvent::LongPressed(k) => (k, true),
    }
}

/// Board platform: `getrandom` entropy + virtual keypad + virtual OLED.
pub struct SimPlatform {
    shared: Arc<SharedBoard>,
    start: Instant,
    prompt: OwnedPrompt,
    scanner: KeypadScanner,
    pin_entry: PinEntry,
    pin_notice: PinNotice,
    menu: Menu,
    menu_action: Option<MenuAction>,
    message: Option<Message>,
    dirty: bool,
    generation: u32,
}

impl SimPlatform {
    pub fn new(shared: Arc<SharedBoard>) -> Self {
        Self {
            shared,
            start: Instant::now(),
            prompt: OwnedPrompt::None,
            scanner: KeypadScanner::new(),
            pin_entry: PinEntry::new(),
            pin_notice: PinNotice::None,
            menu: Menu::new(),
            menu_action: None,
            message: None,
            dirty: false,
            generation: 0,
        }
    }

    pub fn shared(&self) -> &Arc<SharedBoard> {
        &self.shared
    }

    /// Milliseconds since the platform was created (board clock).
    pub fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// Local counter bumped whenever the screen content changed.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn active_message(&self, now_ms: u64) -> Option<MsgTag> {
        self.message
            .as_ref()
            .filter(|m| now_ms < m.until_ms)
            .map(|m| m.tag)
    }

    /// Show a transient status message for [`MESSAGE_MS`] (cleared early by
    /// any key press).
    pub fn show_message(&mut self, tag: MsgTag, now_ms: u64) {
        self.message = Some(Message {
            tag,
            until_ms: now_ms.saturating_add(MESSAGE_MS),
        });
        self.dirty = true;
        self.sync();
    }

    /// Take a pending menu command for the device loop to execute.
    pub fn take_menu_action(&mut self) -> Option<MenuAction> {
        self.menu_action.take()
    }

    /// Borrowing [`Prompt`] view of the owned prompt for `librekey-core::ui`.
    fn as_prompt(&self) -> Prompt<'_> {
        match &self.prompt {
            OwnedPrompt::None => Prompt::None,
            OwnedPrompt::Touch {
                operation,
                rp_id,
                rp_len,
                user,
                user_len,
                transport,
            } => {
                let rp = std::str::from_utf8(&rp_id[..*rp_len as usize])
                    .ok()
                    .filter(|s| !s.is_empty());
                let un = std::str::from_utf8(&user[..*user_len as usize])
                    .ok()
                    .filter(|s| !s.is_empty());
                Prompt::Touch {
                    operation: *operation,
                    rp_id: rp,
                    user_name: un,
                    transport: *transport,
                }
            }
            OwnedPrompt::Pin {
                purpose,
                retries_left,
                min_len,
                max_len,
                transport,
            } => Prompt::Pin {
                purpose: *purpose,
                retries_left: *retries_left,
                min_len: *min_len,
                max_len: *max_len,
                transport: *transport,
            },
        }
    }

    /// Current `librekey-core::ui` view (text lines + LED pattern).
    pub fn ui_view(&self) -> UiView {
        ui::render(&self.as_prompt(), UiProfile::Display)
    }

    fn render_state(&self, fb: &mut DisplayBuffer, now_ms: u64) -> ScreenState {
        if let Some(tag) = self.active_message(now_ms) {
            let (l1, l2) = tag.lines();
            render_message(fb, l1, l2);
            return ScreenState::Message {
                line1: l1.to_string(),
                line2: l2.to_string(),
            };
        }
        match &self.prompt {
            OwnedPrompt::None => {
                if self.menu.is_open() {
                    render_menu(fb, &self.menu);
                    ScreenState::Menu {
                        index: self.menu.index(),
                    }
                } else {
                    render_idle(fb);
                    ScreenState::Idle
                }
            }
            OwnedPrompt::Touch { .. } => {
                let view = self.ui_view();
                render_touch(fb, view.line1.as_str(), view.line2.as_str());
                ScreenState::Touch {
                    line1: view.line1.as_str().to_string(),
                    line2: view.line2.as_str().to_string(),
                }
            }
            OwnedPrompt::Pin { purpose, .. } => {
                let view = self.ui_view();
                render_pin(
                    fb,
                    view.line1.as_str(),
                    view.line2.as_str(),
                    &self.pin_entry,
                    self.pin_notice,
                );
                ScreenState::Pin {
                    purpose: *purpose,
                    title: view.line1.as_str().to_string(),
                    sub: view.line2.as_str().to_string(),
                    len: self.pin_entry.len(),
                    notice: self.pin_notice,
                }
            }
        }
    }

    /// Draw the current state into `fb`. `now_ms` decides whether a toast is
    /// still visible.
    pub fn render(&self, fb: &mut DisplayBuffer, now_ms: u64) {
        let _ = self.render_state(fb, now_ms);
    }

    /// Re-render and publish the framebuffer / state / LED when dirty.
    fn sync(&mut self) {
        if !self.dirty {
            return;
        }
        self.dirty = false;
        let now = self.now_ms();
        let mut fb = DisplayBuffer::new();
        let state = self.render_state(&mut fb, now);
        let led = match self.ui_view().led {
            LedMode::Off => 0,
            LedMode::Solid => 1,
            LedMode::SlowBlink => 2,
            LedMode::FastBlink => 3,
        };
        self.generation = self.generation.wrapping_add(1);
        let mut p = match self.shared.published.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        p.generation = self.generation;
        p.screen = fb;
        p.state = state;
        p.led = led;
    }

    fn set_prompt_impl(&mut self, prompt: Prompt<'_>) {
        let new = match prompt {
            Prompt::None => OwnedPrompt::None,
            Prompt::Touch {
                operation,
                rp_id,
                user_name,
                transport,
            } => {
                let mut rp_id_buf = [0u8; RP_MAX];
                let rp_len = copy_str(&mut rp_id_buf, rp_id);
                let mut user_buf = [0u8; USER_MAX];
                let user_len = copy_str(&mut user_buf, user_name);
                OwnedPrompt::Touch {
                    operation,
                    rp_id: rp_id_buf,
                    rp_len,
                    user: user_buf,
                    user_len,
                    transport,
                }
            }
            Prompt::Pin {
                purpose,
                retries_left,
                min_len,
                max_len,
                transport,
            } => OwnedPrompt::Pin {
                purpose,
                retries_left,
                min_len,
                max_len,
                transport,
            },
        };
        if new == self.prompt {
            return;
        }
        let entering_pin = matches!(new, OwnedPrompt::Pin { .. });
        let same_pin_purpose = match (&new, &self.prompt) {
            (OwnedPrompt::Pin { purpose: a, .. }, OwnedPrompt::Pin { purpose: b, .. }) => a == b,
            _ => false,
        };
        if entering_pin {
            // A new PIN entry (first prompt, purpose change, or retry after
            // the core cleared the prompt) always starts from an empty buffer.
            if !same_pin_purpose {
                self.pin_entry.reset();
            }
            self.pin_notice = PinNotice::None;
            self.menu.close();
        } else {
            self.pin_notice = PinNotice::None;
            if !matches!(new, OwnedPrompt::None) {
                self.menu.close();
            }
        }
        self.message = None;
        self.prompt = new;
        self.dirty = true;
        self.sync();
    }

    fn pin_submit(&mut self) -> UserEvent {
        let n = self.pin_entry.len();
        let mut raw = [0u8; 63];
        raw[..n].copy_from_slice(self.pin_entry.bytes());
        self.pin_entry.reset();
        self.pin_notice = PinNotice::None;
        self.dirty = true;
        let ev = match PinBuffer::new(&raw[..n]) {
            Some(buf) => UserEvent::Pin(PinInput::Entered(buf)),
            None => UserEvent::Pin(PinInput::Cancel),
        };
        for b in raw.iter_mut() {
            // SAFETY: plain byte write kept from being optimized away.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        ev
    }

    fn pin_cancel(&mut self) -> UserEvent {
        self.pin_entry.reset();
        self.pin_notice = PinNotice::None;
        self.dirty = true;
        UserEvent::Pin(PinInput::Cancel)
    }

    fn apply_menu_action(&mut self, action: MenuAction) {
        match action {
            MenuAction::None => {}
            MenuAction::ChangePin | MenuAction::About => {
                self.menu_action = Some(action);
            }
            MenuAction::Close => {}
        }
        self.dirty = true;
    }

    /// One poll step at board time `now`. Public so tests can drive the
    /// state machine deterministically.
    pub fn poll_at(&mut self, now: u64) -> UserEvent {
        if let Some(m) = self.message
            && now >= m.until_ms
        {
            self.message = None;
            self.dirty = true;
        }

        // --- keypad --------------------------------------------------------
        let raw = self.shared.raw_keys();
        let key_ev = self.scanner.scan(raw, now);

        // Any input dismisses a visible toast first.
        if self.message.is_some() && key_ev.is_some() {
            self.message = None;
            self.dirty = true;
        }

        let out = match self.prompt {
            OwnedPrompt::Pin { max_len, .. } => {
                let mut event = UserEvent::None;
                if let Some(ev) = key_ev {
                    let (key, long) = split_event(ev);
                    match self.pin_entry.handle_key(key, long, max_len) {
                        PinAction::None => {}
                        PinAction::Updated => {
                            self.pin_notice = PinNotice::None;
                            self.dirty = true;
                        }
                        PinAction::Incomplete => {
                            self.pin_notice = PinNotice::TooShort;
                            self.dirty = true;
                        }
                        PinAction::Submit => event = self.pin_submit(),
                        PinAction::Cancel => event = self.pin_cancel(),
                    }
                }
                event
            }
            OwnedPrompt::Touch { .. } => {
                if let Some(ev) = key_ev {
                    match ev {
                        KeyEvent::Pressed(Key::KHash) => UserEvent::Confirm,
                        KeyEvent::Pressed(Key::KStar) | KeyEvent::LongPressed(Key::KStar) => {
                            UserEvent::Deny
                        }
                        _ => UserEvent::None,
                    }
                } else {
                    UserEvent::None
                }
            }
            OwnedPrompt::None => {
                if self.menu.is_open() {
                    if let Some(ev) = key_ev {
                        let (key, long) = split_event(ev);
                        let action = self.menu.handle_key(key, long);
                        self.apply_menu_action(action);
                    }
                } else if let Some(KeyEvent::LongPressed(Key::KHash)) = key_ev {
                    self.menu.open();
                    self.dirty = true;
                }
                UserEvent::None
            }
        };

        self.sync();
        out
    }

    /// Drive the board while no core prompt is pending: scans the keypad for
    /// menu navigation and expires toasts.
    pub fn idle_poll(&mut self) {
        let now = self.now_ms();
        let _ = self.poll_at(now);
    }
}

impl Rng for SimPlatform {
    fn fill_random(&mut self, out: &mut [u8]) {
        if getrandom::fill(out).is_err() {
            panic!("librepass-sim: operating system random number generator failed");
        }
    }
}

impl PromptSink for SimPlatform {
    fn set_prompt(&mut self, prompt: Prompt<'_>) {
        self.set_prompt_impl(prompt);
    }
}

impl UserInput for SimPlatform {
    fn poll_user(&mut self) -> UserEvent {
        let now = self.now_ms();
        self.poll_at(now)
    }
}

/// `SimPlatform` keeps the defaults for transport mask and clock; its
/// behaviour lives in [`PromptSink`] and [`UserInput`].
impl UiPlatform for SimPlatform {
    /// The virtual OLED shows touch prompts, so a reset is not limited to
    /// the power-up window that protects display-less boards.
    fn has_display(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use librekey_core::platform::Prompt;

    /// Press and release `key` (with enough polls for the 15 ms debounce on
    /// both edges), returning the first non-`None` semantic event produced.
    fn tap(platform: &mut SimPlatform, shared: &SharedBoard, key: Key, t0: &mut u64) -> UserEvent {
        shared.key_down(key);
        *t0 += 10;
        let a = platform.poll_at(*t0); // raw change observed
        *t0 += 25;
        let b = platform.poll_at(*t0); // stable -> Pressed
        shared.key_up(key);
        *t0 += 10;
        let c = platform.poll_at(*t0); // raw release observed
        *t0 += 25;
        let _ = platform.poll_at(*t0); // stable release
        for ev in [a, b, c] {
            if !matches!(ev, UserEvent::None) {
                return ev;
            }
        }
        UserEvent::None
    }

    #[test]
    fn idle_long_hash_opens_menu_and_navigates() {
        let shared = Arc::new(SharedBoard::new());
        let mut p = SimPlatform::new(Arc::clone(&shared));
        let mut t = 100u64;

        // Short # in idle does nothing.
        let _ = tap(&mut p, &shared, Key::KHash, &mut t);
        assert_eq!(shared.snapshot().state, ScreenState::Idle);

        // Long # (hold >= 700 ms) opens the menu.
        shared.key_down(Key::KHash);
        let _ = p.poll_at(t + 10); // raw change observed
        let _ = p.poll_at(t + 40); // Pressed(#)
        let _ = p.poll_at(t + 760); // 720 ms later -> LongPressed(#)
        shared.key_up(Key::KHash);
        t += 780;
        let _ = p.poll_at(t); // raw release observed
        let _ = p.poll_at(t + 20); // stable release
        assert_eq!(shared.snapshot().state, ScreenState::Menu { index: 0 });

        // 8 down, 2 up, # selects "Change PIN".
        let _ = tap(&mut p, &shared, Key::K8, &mut t);
        assert_eq!(shared.snapshot().state, ScreenState::Menu { index: 1 });
        let _ = tap(&mut p, &shared, Key::K2, &mut t);
        assert_eq!(shared.snapshot().state, ScreenState::Menu { index: 0 });
        let _ = tap(&mut p, &shared, Key::KHash, &mut t);
        assert_eq!(p.take_menu_action(), Some(MenuAction::ChangePin));
        assert_eq!(shared.snapshot().state, ScreenState::Idle);
    }

    #[test]
    fn touch_prompt_confirm_and_deny() {
        let shared = Arc::new(SharedBoard::new());
        let mut p = SimPlatform::new(Arc::clone(&shared));
        let mut t = 100u64;
        p.set_prompt(Prompt::Touch {
            operation: Operation::MakeCredential,
            rp_id: Some("example.com"),
            user_name: Some("alice"),
            transport: TransportId::Usb,
        });
        match shared.snapshot().state {
            ScreenState::Touch { line1, line2 } => {
                assert_eq!(line1, "[USB] Register?");
                assert_eq!(line2, "example.com");
            }
            other => panic!("unexpected state {other:?}"),
        }
        assert_eq!(shared.snapshot().led, 2); // slow blink for USB touch

        assert!(matches!(
            tap(&mut p, &shared, Key::KHash, &mut t),
            UserEvent::Confirm
        ));
        assert!(matches!(
            tap(&mut p, &shared, Key::KStar, &mut t),
            UserEvent::Deny
        ));
    }

    #[test]
    fn pin_prompt_digits_backspace_and_submit() {
        let shared = Arc::new(SharedBoard::new());
        let mut p = SimPlatform::new(Arc::clone(&shared));
        let mut t = 100u64;
        p.set_prompt(Prompt::Pin {
            purpose: PinPurpose::SetFirst,
            retries_left: 8,
            min_len: 4,
            max_len: 63,
            transport: TransportId::Usb,
        });
        match shared.snapshot().state {
            ScreenState::Pin { len, title, .. } => {
                assert_eq!(len, 0);
                assert_eq!(title, "[USB] New PIN");
            }
            other => panic!("unexpected state {other:?}"),
        }

        for key in [Key::K1, Key::K2, Key::K3] {
            assert!(matches!(tap(&mut p, &shared, key, &mut t), UserEvent::None));
        }
        // Submitting with 3 digits is rejected with a notice, no event.
        assert!(matches!(
            tap(&mut p, &shared, Key::KHash, &mut t),
            UserEvent::None
        ));
        match shared.snapshot().state {
            ScreenState::Pin { notice, .. } => assert_eq!(notice, PinNotice::TooShort),
            other => panic!("unexpected state {other:?}"),
        }
        // Backspace the 3, enter 4 and 5 -> "1245", then submit.
        let _ = tap(&mut p, &shared, Key::KStar, &mut t);
        let _ = tap(&mut p, &shared, Key::K4, &mut t);
        let _ = tap(&mut p, &shared, Key::K5, &mut t);
        match tap(&mut p, &shared, Key::KHash, &mut t) {
            UserEvent::Pin(PinInput::Entered(buf)) => assert_eq!(buf.as_bytes(), b"1245"),
            _ => panic!("expected entered PIN"),
        }
    }

    #[test]
    fn long_hash_cancels_pin() {
        let shared = Arc::new(SharedBoard::new());
        let mut p = SimPlatform::new(Arc::clone(&shared));
        p.set_prompt(Prompt::Pin {
            purpose: PinPurpose::Verify,
            retries_left: 7,
            min_len: 4,
            max_len: 63,
            transport: TransportId::Usb,
        });
        let t = 50u64;
        shared.key_down(Key::KHash);
        let _ = p.poll_at(t + 10); // raw change observed
        let _ = p.poll_at(t + 40); // Pressed(#), press_start = 90
        // 710 ms after the press was accepted -> long press -> cancel.
        assert!(matches!(
            p.poll_at(t + 800),
            UserEvent::Pin(PinInput::Cancel)
        ));
        shared.key_up(Key::KHash);
    }

    #[test]
    fn toast_expires_after_message_ms() {
        let shared = Arc::new(SharedBoard::new());
        let mut p = SimPlatform::new(Arc::clone(&shared));
        let t = p.now_ms();
        p.show_message(MsgTag::About, t);
        assert!(matches!(
            shared.snapshot().state,
            ScreenState::Message { .. }
        ));
        let _ = p.poll_at(t + MESSAGE_MS + 1);
        assert_eq!(shared.snapshot().state, ScreenState::Idle);
    }
}

impl DevicePlatform for SimPlatform {
    fn idle(&mut self) {
        self.idle_poll();
    }

    fn take_host_event(&mut self) -> Option<HostEvent> {
        match self.take_menu_action()? {
            MenuAction::ChangePin => Some(HostEvent::StartChangePin),
            MenuAction::About => {
                let now = self.now_ms();
                self.show_message(MsgTag::About, now);
                Some(HostEvent::Notice {
                    level: LogLevel::Info,
                    text: "About screen shown on OLED".into(),
                })
            }
            MenuAction::None | MenuAction::Close => None,
        }
    }

    fn change_pin_refused(&mut self, error: CtapError) {
        let tag = error_tag(error);
        let now = self.now_ms();
        self.show_message(tag, now);
    }
}
