//! Pure-logic virtual device board for LibrePass: 4x3 keypad, onboard PIN
//! entry, settings menu and a 128x64 SSD1306-style framebuffer, plus the
//! host [`Platform`] implementation that bridges them to `librekey-core`.
//!
//! Ported from the sibling LibreKey project (`crates/librekey-ui` and
//! `firmware/ch32v203/src/board.rs`), adapted for LibrePass (USB/TCP only, so
//! the menu's "Unpair BLE" slot is an "About" screen).

pub mod display;
pub mod keypad;
pub mod menu;
pub mod pin_entry;
pub mod platform;

pub use display::{
    DisplayBuffer, PinNotice, SSD1306_ADDR, SSD1306_INIT, SSD1306_PAGE_STRIDE, glyph, page_header,
    render_idle, render_menu, render_message, render_pin, render_touch,
};
pub use keypad::{DEBOUNCE_MS, Key, KeyEvent, KeypadScanner, LONG_PRESS_MS};
pub use menu::{MENU_ITEMS, Menu, MenuAction};
pub use pin_entry::{MAX_PIN_LEN, MIN_PIN_LEN, PinAction, PinEntry};
pub use platform::{
    BoardSnapshot, MESSAGE_MS, MsgTag, ScreenState, SharedBoard, SimPlatform, error_tag,
    purpose_name,
};
