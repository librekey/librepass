//! LibrePass Desktop: the product GUI for the LibrePass software passkey.
//!
//! * [`platform`] — native desktop platform seam (interactive presence +
//!   onboard PIN prompts surfaced to the UI through `PresenceSignal`);
//! * [`ui`] — GPUI product window: sidebar, passkey list/detail, activity,
//!   security/settings pages, approval modal and tray pump;
//! * [`tray`] — tray icon with background residency (open / quit).

pub mod platform;
pub mod tray;
pub mod ui;
