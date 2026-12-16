//! LibrePass simulator: a GPUI desktop app that emulates a passkey hardware
//! token — virtual 4x3 keypad + 128x64 OLED — on top of `librepass-core`.
//!
//! * [`board`] — pure-logic board UI ported from the LibreKey firmware
//!   (keypad scanner, PIN entry, menu, SSD1306 framebuffer, `Platform` impl);
//! * [`sim`] — device thread + UI-side handle (`Sim`);
//! * [`ui`] — the GPUI window (device card + simulator console).

pub mod board;
pub mod sim;
pub mod tray;
pub mod ui;
